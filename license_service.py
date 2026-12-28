"""NetDrop — Logique métier & endpoints HTTP (licences, admin, webhooks)."""

from __future__ import annotations

import collections
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, Optional

from aiohttp import web

from license_crypto import (
    code_last4,
    derive_public_key_b64,
    generate_license_code,
    hash_license_code,
    load_private_key_from_b64,
    normalize_license_code,
    sign_license_token,
    verify_license_token,
)
from license_db import (
    PLAN_DEFAULT_MAX_DEVICES,
    PLAN_DURATION_DAYS,
    PLAN_TRAFFIC_POLICY,
    VALID_PLANS,
    LicenseError,
)

logger = logging.getLogger("netdrop.license.service")

PUBLIC_CURRENCY = "FCFA"
PUBLIC_TRIAL_DAYS = 7
EUR_XAF_RATE = 655.957

DEFAULT_OFFERS: list[dict[str, Any]] = [
    {
        "plan": "starter_monthly",
        "label": "Essentiel",
        "price": 1000,
        "annual_price": 10000,
        "currency": "FCFA",
        "duration_days": 30,
        "max_devices": 1,
        "live_traffic_enabled": False,
        "daily_traffic_route_quota": 2,
        "extra_device_price": 750,
        "extra_device_period": "mois",
        "device_note": "1 appareil (PC ou téléphone)",
        "extra_device_note": "+750 FCFA/mois par appareil supplémentaire",
        "highlighted": False,
        "badge": "",
    },
    {
        "plan": "plus_monthly",
        "label": "Plus",
        "price": 2000,
        "regular_price": 2500,
        "annual_price": 25000,
        "currency": "FCFA",
        "duration_days": 30,
        "max_devices": 2,
        "live_traffic_enabled": True,
        "daily_traffic_route_quota": 30,
        "device_note": "2 appareils (ex. 1 PC + 1 téléphone)",
        "traffic_note": "Trafic GPS en direct actif sur 1 téléphone à la fois",
        "highlighted": True,
        "badge": "Populaire",
    },
    {
        "plan": "business_monthly",
        "label": "Bureau / Cyber",
        "price": 10000,
        "annual_price": 90000,
        "currency": "FCFA",
        "duration_days": 30,
        "max_devices": 15,
        "live_traffic_enabled": False,
        "daily_traffic_route_quota": 0,
        "extra_device_price": 500,
        "extra_device_period": "mois",
        "device_note": "Jusqu'à 15 postes",
        "extra_device_note": "+500 FCFA/mois par poste supplémentaire",
        "highlighted": False,
        "badge": "",
    },
    {
        "plan": "enterprise_annual",
        "label": "Entreprise Annuel",
        "price": 90000,
        "currency": "FCFA",
        "duration_days": 365,
        "max_devices": 15,
        "live_traffic_enabled": False,
        "daily_traffic_route_quota": 0,
        "extra_device_price": 5000,
        "extra_device_period": "an",
        "device_note": "15 postes inclus",
        "extra_device_note": "+5 000 FCFA/an par poste supplémentaire",
        "highlighted": True,
        "badge": "Meilleure valeur",
    },
    {
        "plan": "fleet_monthly",
        "label": "Flotte",
        "price": 1500,
        "currency": "FCFA",
        "duration_days": 30,
        "max_devices": 1,
        "live_traffic_enabled": True,
        "daily_traffic_route_quota": 50,
        "min_vehicles": 5,
        "device_note": "1 appareil par véhicule (dès 5 véhicules)",
        "traffic_note": "Trafic GPS en direct inclus (50 trajets/j)",
        "highlighted": False,
        "badge": "",
    },
]

DEFAULT_FREE_LIMITS: dict[str, Any] = {
    "max_devices": 1,
    "max_paired_devices": 1,
    "p2p_transfers_per_day": 5,
    "p2p_max_file_mb": 500,
    "video_downloads_per_day": 3,
    "video_max_height": 720,
    "video_max_concurrent": 1,
    "browser_unlimited": True,
    "live_traffic_enabled": False,
    "daily_traffic_route_quota": 0,
}

PLAN_LABELS_FR: dict[str, str] = {
    "starter_monthly": "Essentiel",
    "starter_annual": "Essentiel Annuel",
    "plus_monthly": "Plus",
    "plus_annual": "Plus Annuel",
    "business_monthly": "Bureau / Cyber",
    "enterprise_annual": "Entreprise Annuel",
    "fleet_monthly": "Flotte",
    # Plans legacy conservés pour compatibilité avec les anciennes entrées DB
    "lifetime": "À vie",
    "trial": "Essai 7 jours",
    "monthly": "Mensuel (legacy)",
    "quarterly": "Trimestriel (legacy)",
    "yearly": "Annuel (legacy)",
}


def _normalize_whatsapp_digits(raw: str) -> str:
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    if digits.startswith("00"):
        digits = digits[2:]
    if len(digits) in (8, 9) and digits.startswith("0"):
        digits = "241" + digits[1:]
    return digits


class IpRateLimiter:
    """Rate limiter en mémoire par adresse IP (fenêtre glissante)."""

    def __init__(self, max_requests: int = 5, window_seconds: int = 60) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._hits: dict[str, collections.deque[float]] = {}

    def allow(self, ip: str) -> tuple[bool, int]:
        key = str(ip or "unknown").strip() or "unknown"
        now = time.monotonic()
        dq = self._hits.setdefault(key, collections.deque())
        cutoff = now - self.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - dq[0])) + 1)
            return False, retry_after
        dq.append(now)
        return True, 0


def extract_http_client_ip(request: web.Request) -> str:
    xff = request.headers.get("X-Forwarded-For") or request.headers.get("x-forwarded-for")
    if xff:
        first = xff.split(",", 1)[0].strip()
        if first:
            return first
    real_ip = request.headers.get("X-Real-IP") or request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return str(request.remote or "unknown").strip()


def verify_admin_bearer(auth_header: str, expected_key: str) -> bool:
    if not expected_key:
        return False
    hdr = str(auth_header or "").strip()
    if not hdr.lower().startswith("bearer "):
        return False
    supplied = hdr[7:].strip()
    return hmac.compare_digest(supplied, expected_key)


def build_whatsapp_message(
    code: str,
    plan: str,
    max_devices: int,
    customer_label: str = "",
    duration_days: Optional[int] = None,
) -> str:
    label = PLAN_LABELS_FR.get(plan, plan)
    if plan == "lifetime" or duration_days is None:
        dur_text = "À vie (illimité)"
    else:
        dur_text = f"{int(duration_days)} jours"
    dev_word = "appareil" if int(max_devices) == 1 else "appareils"
    greeting = f"Bonjour {customer_label} !\n\n" if customer_label else "Bonjour !\n\n"
    return (
        f"{greeting}"
        f"Voici votre clé d'activation NetDrop Pro :\n"
        f"- Offre : {label}\n"
        f"- Durée : {dur_text}\n"
        f"- Appareils max : {int(max_devices)} {dev_word}\n\n"
        f"{code}\n\n"
        "Comment l'activer :\n"
        "1. Ouvrez NetDrop sur votre PC ou téléphone Android.\n"
        "2. Allez dans Paramètres > Licence NetDrop Pro.\n"
        "3. Collez cette clé puis cliquez sur « Activer ».\n\n"
        "La durée démarre uniquement à la première activation. Merci de votre confiance !"
    )


def _safe_json_env(env_name: str, default: Any) -> Any:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        logger.warning("Variable %s invalide (JSON attendu) — valeur par défaut utilisée.", env_name)
        return default


def _build_token_payload(lic: dict[str, Any], device_id: str) -> dict[str, Any]:
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    plan = str(lic.get("plan") or "monthly")
    policy = PLAN_TRAFFIC_POLICY.get(plan, PLAN_TRAFFIC_POLICY["free"])
    return {
        "license_id": int(lic["id"]),
        "code_last4": str(lic.get("code_last4") or ""),
        "plan": plan,
        "device_id": str(device_id),
        "expires_at": lic.get("expires_at"),
        "issued_at": now_iso,
        "max_devices": int(lic.get("max_devices") or 1),
        "devices_used": int(lic.get("devices_used") or 0),
        "live_traffic_enabled": bool(policy["live_traffic_enabled"]),
        "daily_traffic_route_quota": int(policy["daily_traffic_route_quota"]),
    }


def _verify_hmac_sha256_hex(raw_body: bytes, secret: str, signature: str) -> bool:
    if not secret or not signature:
        return False
    sig = str(signature).strip()
    if sig.lower().startswith("sha256="):
        sig = sig[7:].strip()
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.lower(), sig.lower())


class LicenseService:
    """Service orchestrant licences, signatures Ed25519, admin API et webhooks."""

    def __init__(
        self,
        store: Optional[Any] = None,
        private_key_b64: Optional[str] = None,
        admin_api_key: Optional[str] = None,
        support_whatsapp: Optional[str] = None,
        rate_limit_per_min: Optional[int] = None,
    ) -> None:
        self.store = store
        self.admin_api_key = (
            admin_api_key if admin_api_key is not None else os.environ.get("ADMIN_API_KEY", "").strip()
        )
        self.support_whatsapp = (
            support_whatsapp if support_whatsapp is not None else os.environ.get("SUPPORT_WHATSAPP", "").strip()
        )
        self.singpay_secret = os.environ.get("SINGPAY_WEBHOOK_SECRET", "").strip()
        self.lemonsqueezy_secret = os.environ.get("LEMONSQUEEZY_WEBHOOK_SECRET", "").strip()

        raw_priv = (
            private_key_b64
            if private_key_b64 is not None
            else os.environ.get("LICENSE_PRIVATE_KEY_B64", "").strip()
        )
        self._private_key: Optional[Any] = None
        self._public_key: Optional[Any] = None
        self.public_key_b64: str = ""
        if raw_priv:
            self.set_private_key_b64(raw_priv)

        if rate_limit_per_min is None:
            try:
                rate_limit_per_min = int(os.environ.get("ACTIVATE_RATE_LIMIT_PER_MIN", "5"))
            except ValueError:
                rate_limit_per_min = 5
        self.activate_limiter = IpRateLimiter(max_requests=rate_limit_per_min, window_seconds=60)

    def set_private_key_b64(self, priv_b64: str) -> None:
        self._private_key = load_private_key_from_b64(priv_b64)
        self._public_key = self._private_key.public_key()
        self.public_key_b64 = derive_public_key_b64(self._private_key)

    def _require_store(self) -> Any:
        if self.store is None:
            raise LicenseError(
                "license_db_not_configured",
                "Base de données de licences non configurée (DATABASE_URL manquant).",
                503,
            )
        return self.store

    def _require_keys(self) -> tuple[Any, Any]:
        if self._private_key is None or self._public_key is None:
            raise LicenseError(
                "signing_key_not_configured",
                "Clé Ed25519 non configurée (LICENSE_PRIVATE_KEY_B64 manquant).",
                503,
            )
        return self._private_key, self._public_key

    def _require_admin(self, request: web.Request) -> None:
        if not self.admin_api_key:
            raise LicenseError("admin_not_configured", "ADMIN_API_KEY non configurée sur le serveur.", 503)
        if not verify_admin_bearer(request.headers.get("Authorization", ""), self.admin_api_key):
            raise LicenseError("unauthorized", "Clé administrateur invalide ou manquante.", 401)

    @staticmethod
    def _error_response(err: LicenseError) -> web.Response:
        body: dict[str, Any] = {"ok": False, "error": err.code, "message": err.message}
        body.update(err.extra)
        return web.json_response(body, status=err.http_status)

    @staticmethod
    async def _read_json(request: web.Request) -> dict[str, Any]:
        try:
            data = await request.json()
        except Exception as exc:
            raise LicenseError("invalid_json", "Corps JSON invalide.", 400) from exc
        if not isinstance(data, dict):
            raise LicenseError("invalid_json", "Un objet JSON est attendu.", 400)
        return data

    def get_public_config(self) -> dict[str, Any]:
        offers = _safe_json_env("LICENSE_OFFERS_JSON", DEFAULT_OFFERS)
        free_limits = _safe_json_env("LICENSE_FREE_LIMITS_JSON", DEFAULT_FREE_LIMITS)
        wa_digits = _normalize_whatsapp_digits(self.support_whatsapp)
        wa_on = bool(wa_digits)
        sp_on = bool(self.singpay_secret)
        ls_on = bool(self.lemonsqueezy_secret)
        return {
            "ok": True,
            "currency": PUBLIC_CURRENCY,
            "eur_xaf_rate": EUR_XAF_RATE,
            "trial_days": PUBLIC_TRIAL_DAYS,
            "offers": offers,
            "free_limits": free_limits,
            "support_whatsapp": wa_digits,
            "payment_methods": {
                "whatsapp": wa_on,
                "singpay": sp_on,
                "lemonsqueezy": ls_on,
            },
            "whatsapp_enabled": wa_on,
            "singpay_enabled": sp_on,
            "lemonsqueezy_enabled": ls_on,
            "public_key_b64": self.public_key_b64,
        }

    # --- Endpoints publics ---

    async def handle_config(self, _request: web.Request) -> web.Response:
        return web.json_response(self.get_public_config())

    async def handle_activate(self, request: web.Request) -> web.Response:
        ip = extract_http_client_ip(request)
        allowed, retry_after = self.activate_limiter.allow(ip)
        if not allowed:
            return web.json_response(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": f"Trop de tentatives. Réessayez dans {retry_after} s.",
                    "retry_after": retry_after,
                },
                status=429,
                headers={"Retry-After": str(retry_after)},
            )
        try:
            store = self._require_store()
            priv_key, _ = self._require_keys()
            data = await self._read_json(request)
            norm_code = normalize_license_code(str(data.get("code") or ""))
            device_id = str(data.get("device_id") or "").strip()[:128]
            device_name = str(data.get("device_name") or device_id).strip()[:128]
            platform = str(data.get("platform") or "windows").strip().lower()
            if not norm_code or len(norm_code) < 8:
                raise LicenseError("invalid_code", "Veuillez saisir une clé de licence valide.", 400)
            if not device_id:
                raise LicenseError("missing_device_id", "Identifiant d'appareil manquant.", 400)

            lic = await store.activate_device(
                code_hash=hash_license_code(norm_code),
                device_id=device_id,
                device_name=device_name,
                platform=platform,
            )
            payload = _build_token_payload(lic, device_id)
            token = sign_license_token(payload, priv_key)
            return web.json_response({"ok": True, "token": token, "payload": payload, "license": lic})
        except LicenseError as err:
            return self._error_response(err)
        except Exception as exc:
            logger.exception("Erreur /api/license/activate : %s", exc)
            return web.json_response({"ok": False, "error": "server_error", "message": "Erreur serveur interne."}, status=500)

    async def handle_check(self, request: web.Request) -> web.Response:
        try:
            store = self._require_store()
            priv_key, pub_key = self._require_keys()
            data = await self._read_json(request)
            token = str(data.get("token") or "").strip()
            device_id = str(data.get("device_id") or "").strip()[:128]
            if not token or not device_id:
                raise LicenseError("missing_params", "Jeton ou identifiant d'appareil manquant.", 400)
            try:
                decoded = verify_license_token(token, pub_key)
            except ValueError as exc:
                raise LicenseError("invalid_token", str(exc), 401) from exc
            if str(decoded.get("device_id") or "") != device_id:
                raise LicenseError("device_mismatch", "Ce jeton appartient à un autre appareil.", 403)
            lic_id = int(decoded.get("license_id") or 0)
            if lic_id <= 0:
                raise LicenseError("invalid_token", "Identifiant de licence invalide.", 401)

            lic = await store.check_device(license_id=lic_id, device_id=device_id)
            payload = _build_token_payload(lic, device_id)
            refreshed = sign_license_token(payload, priv_key)
            return web.json_response({"ok": True, "token": refreshed, "payload": payload, "license": lic})
        except LicenseError as err:
            return self._error_response(err)
        except Exception as exc:
            logger.exception("Erreur /api/license/check : %s", exc)
            return web.json_response({"ok": False, "error": "server_error", "message": "Erreur serveur interne."}, status=500)

    async def handle_deactivate(self, request: web.Request) -> web.Response:
        try:
            store = self._require_store()
            _, pub_key = self._require_keys()
            data = await self._read_json(request)
            token = str(data.get("token") or "").strip()
            device_id = str(data.get("device_id") or "").strip()[:128]
            if not token or not device_id:
                raise LicenseError("missing_params", "Jeton ou identifiant d'appareil manquant.", 400)
            try:
                decoded = verify_license_token(token, pub_key)
            except ValueError as exc:
                raise LicenseError("invalid_token", str(exc), 401) from exc
            if str(decoded.get("device_id") or "") != device_id:
                raise LicenseError("device_mismatch", "Ce jeton appartient à un autre appareil.", 403)
            lic_id = int(decoded.get("license_id") or 0)
            if lic_id <= 0:
                raise LicenseError("invalid_token", "Identifiant de licence invalide.", 401)

            lic = await store.deactivate_device(license_id=lic_id, device_id=device_id)
            return web.json_response({"ok": True, "removed": bool(lic.pop("removed", False)), "license": lic})
        except LicenseError as err:
            return self._error_response(err)
        except Exception as exc:
            logger.exception("Erreur /api/license/deactivate : %s", exc)
            return web.json_response({"ok": False, "error": "server_error", "message": "Erreur serveur interne."}, status=500)

    # --- Création interne partagée (Admin + Webhooks) ---

    async def _issue_licenses(
        self,
        plan: str,
        quantity: int = 1,
        customer_label: str = "",
        max_devices: Optional[int] = None,
        extra_devices: int = 0,
        duration_days: Optional[int] = None,
        payment_ref: str = "",
        notes: str = "",
    ) -> list[dict[str, Any]]:
        store = self._require_store()
        eff_plan = str(plan or "starter_monthly").strip().lower()
        if eff_plan not in VALID_PLANS:
            raise LicenseError("invalid_plan", f"Plan invalide ({eff_plan}).", 400)
        qty = max(1, min(50, int(quantity or 1)))
        default_max_dev = PLAN_DEFAULT_MAX_DEVICES.get(eff_plan, 1)
        clean_extra = max(0, min(1000, int(extra_devices or 0)))
        if max_devices is not None:
            max_dev = max(1, min(1000, int(max_devices)))
        else:
            max_dev = max(1, min(1000, default_max_dev + clean_extra))
        if eff_plan == "lifetime":
            eff_days = None
        else:
            eff_days = duration_days if duration_days is not None else PLAN_DURATION_DAYS[eff_plan]

        plain_codes: list[str] = []
        records: list[dict[str, Any]] = []
        for _ in range(qty):
            code = generate_license_code()
            plain_codes.append(code)
            records.append(
                {
                    "code_hash": hash_license_code(code),
                    "code_last4": code_last4(code),
                    "customer_label": str(customer_label or "").strip()[:160],
                    "plan": eff_plan,
                    "duration_days": int(eff_days) if eff_days is not None else None,
                    "max_devices": max_dev,
                    "extra_devices": clean_extra,
                    "payment_ref": str(payment_ref or "").strip()[:160],
                    "notes": str(notes or "").strip()[:500],
                }
            )
        created = await store.create_licenses(records)
        results: list[dict[str, Any]] = []
        for code, lic in zip(plain_codes, created):
            results.append(
                {
                    "code": code,
                    "whatsapp_message": build_whatsapp_message(
                        code=code,
                        plan=eff_plan,
                        max_devices=max_dev,
                        customer_label=str(customer_label or "").strip(),
                        duration_days=int(eff_days) if eff_days is not None else None,
                    ),
                    "license": lic,
                }
            )
        return results

    # --- Endpoints Admin (protégés Bearer ADMIN_API_KEY) ---

    async def handle_admin_create(self, request: web.Request) -> web.Response:
        try:
            self._require_admin(request)
            data = await self._read_json(request)
            plan = str(data.get("plan") or "starter_monthly").strip().lower()
            custom_days = data.get("duration_days")
            eff_days = int(custom_days) if custom_days not in (None, "") else None
            raw_max_dev = data.get("max_devices_override")
            if raw_max_dev in (None, ""):
                raw_max_dev = data.get("max_devices")
            eff_max_dev = int(raw_max_dev) if raw_max_dev not in (None, "") else None
            raw_extra = data.get("extra_devices")
            eff_extra = max(0, int(raw_extra)) if raw_extra not in (None, "") else 0
            created = await self._issue_licenses(
                plan=plan,
                quantity=int(data.get("quantity") or data.get("count") or 1),
                customer_label=str(data.get("customer_label") or ""),
                max_devices=eff_max_dev,
                extra_devices=eff_extra,
                duration_days=eff_days,
                payment_ref=str(data.get("payment_ref") or ""),
                notes=str(data.get("notes") or ""),
            )
            return web.json_response({"ok": True, "created": created, "count": len(created)}, status=201)
        except LicenseError as err:
            return self._error_response(err)
        except ValueError as exc:
            return web.json_response({"ok": False, "error": "invalid_params", "message": str(exc)}, status=400)
        except Exception as exc:
            logger.exception("Erreur /api/admin/licenses/create : %s", exc)
            return web.json_response({"ok": False, "error": "server_error", "message": "Erreur serveur interne."}, status=500)

    async def handle_admin_list(self, request: web.Request) -> web.Response:
        try:
            self._require_admin(request)
            store = self._require_store()
            q = request.query.get("q") or request.query.get("search") or ""
            status = request.query.get("status") or "all"
            items = await store.list_licenses(query=q, status=status)
            return web.json_response({"ok": True, "licenses": items, "count": len(items)})
        except LicenseError as err:
            return self._error_response(err)
        except Exception as exc:
            logger.exception("Erreur GET /api/admin/licenses : %s", exc)
            return web.json_response({"ok": False, "error": "server_error", "message": "Erreur serveur interne."}, status=500)

    async def handle_admin_revoke(self, request: web.Request) -> web.Response:
        try:
            self._require_admin(request)
            store = self._require_store()
            lic_id = int(request.match_info["id"])
            lic = await store.revoke_license(lic_id)
            return web.json_response({"ok": True, "license": lic})
        except LicenseError as err:
            return self._error_response(err)
        except ValueError:
            return web.json_response({"ok": False, "error": "invalid_id", "message": "ID invalide."}, status=400)

    async def handle_admin_extend(self, request: web.Request) -> web.Response:
        try:
            self._require_admin(request)
            store = self._require_store()
            lic_id = int(request.match_info["id"])
            data = await self._read_json(request)
            days = int(data.get("days") or 30)
            lic = await store.extend_license(lic_id, days)
            return web.json_response({"ok": True, "license": lic})
        except LicenseError as err:
            return self._error_response(err)
        except ValueError:
            return web.json_response({"ok": False, "error": "invalid_params", "message": "Paramètres invalides."}, status=400)

    async def handle_admin_reset_devices(self, request: web.Request) -> web.Response:
        try:
            self._require_admin(request)
            store = self._require_store()
            lic_id = int(request.match_info["id"])
            lic = await store.reset_devices(lic_id)
            return web.json_response({"ok": True, "license": lic})
        except LicenseError as err:
            return self._error_response(err)
        except ValueError:
            return web.json_response({"ok": False, "error": "invalid_id", "message": "ID invalide."}, status=400)

    # --- Webhooks de paiement (désactivés tant que le secret env est vide) ---

    async def handle_webhook_singpay(self, request: web.Request) -> web.Response:
        if not self.singpay_secret:
            return web.json_response(
                {"ok": False, "error": "webhook_disabled", "message": "SINGPAY_WEBHOOK_SECRET non configuré."},
                status=503,
            )
        raw_body = await request.read()
        sig_hdr = request.headers.get("X-SingPay-Signature", "")
        sec_hdr = request.headers.get("X-SingPay-Secret", "")
        auth_ok = _verify_hmac_sha256_hex(raw_body, self.singpay_secret, sig_hdr) or (
            sec_hdr and hmac.compare_digest(sec_hdr.strip(), self.singpay_secret)
        ) or verify_admin_bearer(request.headers.get("Authorization", ""), self.singpay_secret)
        if not auth_ok:
            return web.json_response({"ok": False, "error": "invalid_signature", "message": "Signature SingPay invalide."}, status=401)
        try:
            store = self._require_store()
            payload = json.loads(raw_body.decode("utf-8"))
            external_ref = str(
                payload.get("reference")
                or payload.get("transaction_id")
                or payload.get("id")
                or ""
            ).strip()
            if not external_ref:
                return web.json_response({"ok": False, "error": "missing_reference"}, status=400)
            status = str(payload.get("status") or payload.get("result") or "unknown").strip().lower()
            amount = float(payload.get("amount") or 0)
            currency = str(payload.get("currency") or "XAF").strip().upper()
            is_new, evt = await store.record_payment_event_idempotent(
                provider="singpay",
                external_ref=f"singpay:{external_ref}",
                amount=amount,
                currency=currency,
                status=status,
            )
            if not is_new:
                return web.json_response({"ok": True, "duplicate": True, "event_id": evt.get("id")})

            confirmed = status in ("success", "successful", "paid", "completed", "confirmed")
            if not confirmed:
                return web.json_response({"ok": True, "processed": False, "status": status})

            plan = str(payload.get("plan") or (payload.get("metadata") or {}).get("plan") or "starter_monthly").strip().lower()
            if plan not in VALID_PLANS:
                plan = "starter_monthly"
            customer = str(
                payload.get("customer_label")
                or payload.get("client_msisdn")
                or payload.get("phone")
                or (payload.get("metadata") or {}).get("customer_label")
                or ""
            ).strip()
            created = await self._issue_licenses(
                plan=plan,
                quantity=1,
                customer_label=customer,
                max_devices=PLAN_DEFAULT_MAX_DEVICES.get(plan, 2),
                payment_ref=f"singpay:{external_ref}",
                notes="Créée automatiquement via webhook SingPay",
            )
            lic_id = int(created[0]["license"]["id"])
            await store.link_payment_event_license(int(evt["id"]), lic_id, "fulfilled")
            return web.json_response({"ok": True, "processed": True, "license_id": lic_id})
        except LicenseError as err:
            return self._error_response(err)
        except Exception as exc:
            logger.exception("Erreur webhook SingPay : %s", exc)
            return web.json_response({"ok": False, "error": "server_error"}, status=500)

    async def handle_webhook_lemonsqueezy(self, request: web.Request) -> web.Response:
        if not self.lemonsqueezy_secret:
            return web.json_response(
                {"ok": False, "error": "webhook_disabled", "message": "LEMONSQUEEZY_WEBHOOK_SECRET non configuré."},
                status=503,
            )
        raw_body = await request.read()
        sig = request.headers.get("X-Signature", "")
        if not _verify_hmac_sha256_hex(raw_body, self.lemonsqueezy_secret, sig):
            return web.json_response({"ok": False, "error": "invalid_signature", "message": "Signature LemonSqueezy invalide."}, status=401)
        try:
            store = self._require_store()
            payload = json.loads(raw_body.decode("utf-8"))
            meta = payload.get("meta") or {}
            event_name = str(meta.get("event_name") or "").strip().lower()
            custom_data = meta.get("custom_data") or {}
            data_obj = payload.get("data") or {}
            attrs = data_obj.get("attributes") or {}
            data_id = str(data_obj.get("id") or "").strip()
            event_uid = str(
                meta.get("webhook_id")
                or request.headers.get("X-Event-Id")
                or f"{event_name}:{data_id}:{attrs.get('updated_at') or ''}"
            ).strip()
            if not event_name or not data_id:
                return web.json_response({"ok": False, "error": "invalid_payload"}, status=400)

            amount = float(attrs.get("total") or attrs.get("subtotal") or 0) / 100.0
            currency = str(attrs.get("currency") or "USD").strip().upper()
            is_new, evt = await store.record_payment_event_idempotent(
                provider="lemonsqueezy",
                external_ref=f"ls:{event_uid}",
                amount=amount,
                currency=currency,
                status=event_name,
            )
            if not is_new:
                return web.json_response({"ok": True, "duplicate": True, "event_id": evt.get("id")})

            order_ref = f"ls:{attrs.get('order_id') or data_id}"
            plan = str(custom_data.get("plan") or "starter_monthly").strip().lower()
            if plan not in VALID_PLANS:
                plan = "starter_monthly"
            customer = str(
                custom_data.get("customer_label")
                or attrs.get("user_email")
                or attrs.get("user_name")
                or ""
            ).strip()

            if event_name in ("order_created", "subscription_created"):
                existing = await store.get_license_by_payment_ref(order_ref)
                if existing is not None:
                    await store.link_payment_event_license(int(evt["id"]), int(existing["id"]), "linked_existing")
                    return web.json_response({"ok": True, "processed": True, "license_id": existing["id"]})
                created = await self._issue_licenses(
                    plan=plan,
                    quantity=1,
                    customer_label=customer,
                    max_devices=PLAN_DEFAULT_MAX_DEVICES.get(plan, 2),
                    payment_ref=order_ref,
                    notes=f"Créée via LemonSqueezy ({event_name})",
                )
                lic_id = int(created[0]["license"]["id"])
                await store.link_payment_event_license(int(evt["id"]), lic_id, "fulfilled")
                return web.json_response({"ok": True, "processed": True, "license_id": lic_id})

            if event_name in ("subscription_payment_success", "subscription_updated", "subscription_resumed"):
                existing = await store.get_license_by_payment_ref(order_ref)
                if existing is None:
                    return web.json_response({"ok": True, "processed": False, "reason": "license_not_found"})
                if event_name == "subscription_payment_success":
                    add_days = PLAN_DURATION_DAYS.get(str(existing.get("plan") or "monthly")) or 30
                    updated = await store.extend_license(int(existing["id"]), add_days)
                    await store.link_payment_event_license(int(evt["id"]), int(updated["id"]), "extended")
                    return web.json_response({"ok": True, "processed": True, "action": "extended", "license_id": updated["id"]})
                return web.json_response({"ok": True, "processed": False, "event_name": event_name})

            if event_name in ("order_refunded", "subscription_cancelled", "subscription_expired"):
                existing = await store.get_license_by_payment_ref(order_ref)
                if existing is None:
                    return web.json_response({"ok": True, "processed": False, "reason": "license_not_found"})
                revoked = await store.revoke_license(int(existing["id"]))
                await store.link_payment_event_license(int(evt["id"]), int(revoked["id"]), "revoked")
                return web.json_response({"ok": True, "processed": True, "action": "revoked", "license_id": revoked["id"]})

            return web.json_response({"ok": True, "processed": False, "event_name": event_name})
        except LicenseError as err:
            return self._error_response(err)
        except Exception as exc:
            logger.exception("Erreur webhook LemonSqueezy : %s", exc)
            return web.json_response({"ok": False, "error": "server_error"}, status=500)


def register_license_routes(app: web.Application, service: LicenseService, admin_html: str) -> None:
    """Enregistre toutes les routes HTTP licences, admin et webhooks sur l'app aiohttp."""

    async def _handle_admin_page(_request: web.Request) -> web.Response:
        return web.Response(text=admin_html, content_type="text/html", charset="utf-8")

    app.router.add_get("/admin", _handle_admin_page)
    app.router.add_get("/admin/", _handle_admin_page)
    app.router.add_get("/api/license/config", service.handle_config)
    app.router.add_post("/api/license/activate", service.handle_activate)
    app.router.add_post("/api/license/check", service.handle_check)
    app.router.add_post("/api/license/deactivate", service.handle_deactivate)

    app.router.add_post("/api/admin/licenses/create", service.handle_admin_create)
    app.router.add_get("/api/admin/licenses", service.handle_admin_list)
    app.router.add_post("/api/admin/licenses/{id}/revoke", service.handle_admin_revoke)
    app.router.add_post("/api/admin/licenses/{id}/extend", service.handle_admin_extend)
    app.router.add_post("/api/admin/licenses/{id}/reset-devices", service.handle_admin_reset_devices)

    app.router.add_post("/api/webhooks/singpay", service.handle_webhook_singpay)
    app.router.add_post("/api/webhooks/lemonsqueezy", service.handle_webhook_lemonsqueezy)
