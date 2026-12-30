"""NetDrop — Couche de persistance PostgreSQL (Neon) pour licences & abonnements.

- Crée automatiquement les tables (`licenses`, `license_devices`, `payment_events`)
  au démarrage si elles n'existent pas encore.
- Aucun stockage SQLite / JSON local en production.
- Fournit également `InMemoryLicenseStore` exclusivement pour les tests unitaires
  lorsqu'aucun serveur PostgreSQL local n'est disponible.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import threading
from typing import Any, Optional

logger = logging.getLogger("netdrop.license.db")

VALID_PLANS = frozenset({
    "starter_monthly",
    "starter_annual",
    "plus_monthly",
    "plus_annual",
    "business_monthly",
    "enterprise_annual",
    "fleet_monthly",
    # Plans legacy conservés pour compatibilité avec les licences déjà créées
    "lifetime",
    "trial",
    "monthly",
    "quarterly",
    "yearly",
})
VALID_PLATFORMS = frozenset({"windows", "macos", "android"})
VALID_STATUSES = frozenset({"unused", "active", "revoked"})

MAX_DEVICE_SWAPS_30D = 2

PLAN_DURATION_DAYS: dict[str, Optional[int]] = {
    "starter_monthly": 30,
    "starter_annual": 365,
    "plus_monthly": 30,
    "plus_annual": 365,
    "business_monthly": 30,
    "enterprise_annual": 365,
    "fleet_monthly": 30,
    # Legacy
    "lifetime": None,
    "trial": 7,
    "monthly": 30,
    "quarterly": 90,
    "yearly": 365,
}

PLAN_DEFAULT_MAX_DEVICES: dict[str, int] = {
    "starter_monthly": 1,
    "starter_annual": 1,
    "plus_monthly": 2,
    "plus_annual": 2,
    "business_monthly": 15,
    "enterprise_annual": 15,
    "fleet_monthly": 1,
    # Legacy (appliqué uniquement aux nouvelles émissions ; les anciennes lignes conservent leur max_devices stocké)
    "lifetime": 15,
    "trial": 1,
    "monthly": 2,
    "quarterly": 2,
    "yearly": 2,
}

PLAN_TRAFFIC_POLICY: dict[str, dict[str, Any]] = {
    "free": {"live_traffic_enabled": False, "daily_traffic_route_quota": 8},
    "starter_monthly": {"live_traffic_enabled": False, "daily_traffic_route_quota": 2},
    "starter_annual": {"live_traffic_enabled": False, "daily_traffic_route_quota": 2},
    "trial": {"live_traffic_enabled": True, "daily_traffic_route_quota": 8},
    "plus_monthly": {"live_traffic_enabled": True, "daily_traffic_route_quota": 30},
    "plus_annual": {"live_traffic_enabled": True, "daily_traffic_route_quota": 30},
    "business_monthly": {"live_traffic_enabled": False, "daily_traffic_route_quota": 0},
    "enterprise_annual": {"live_traffic_enabled": False, "daily_traffic_route_quota": 0},
    "fleet_monthly": {"live_traffic_enabled": True, "daily_traffic_route_quota": 50},
    # Legacy
    "lifetime": {"live_traffic_enabled": True, "daily_traffic_route_quota": 30},
    "monthly": {"live_traffic_enabled": True, "daily_traffic_route_quota": 30},
    "quarterly": {"live_traffic_enabled": True, "daily_traffic_route_quota": 30},
    "yearly": {"live_traffic_enabled": True, "daily_traffic_route_quota": 30},
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS licenses (
    id SERIAL PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    code_last4 VARCHAR(8) NOT NULL,
    customer_label TEXT NOT NULL DEFAULT '',
    plan VARCHAR(32) NOT NULL CHECK (plan IN (
        'starter_monthly', 'starter_annual', 'plus_monthly', 'plus_annual',
        'business_monthly', 'enterprise_annual', 'fleet_monthly',
        'lifetime', 'trial', 'monthly', 'quarterly', 'yearly'
    )),
    duration_days INTEGER,
    max_devices INTEGER NOT NULL DEFAULT 1 CHECK (max_devices >= 1),
    extra_devices INTEGER NOT NULL DEFAULT 0 CHECK (extra_devices >= 0),
    status VARCHAR(16) NOT NULL DEFAULT 'unused' CHECK (status IN ('unused', 'active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    payment_ref TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT ''
);

-- Migrations idempotentes pour bases Neon existantes (sans perte de données ni blocage des licences legacy)
ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_plan_check;
ALTER TABLE licenses ADD CONSTRAINT licenses_plan_check
    CHECK (plan IN (
        'starter_monthly', 'starter_annual', 'plus_monthly', 'plus_annual',
        'business_monthly', 'enterprise_annual', 'fleet_monthly',
        'lifetime', 'trial', 'monthly', 'quarterly', 'yearly'
    ));
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS extra_devices INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS license_devices (
    id SERIAL PRIMARY KEY,
    license_id INTEGER NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    platform VARCHAR(16) NOT NULL DEFAULT 'windows' CHECK (platform IN ('windows', 'macos', 'android')),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (license_id, device_id)
);

CREATE TABLE IF NOT EXISTS license_device_swaps (
    id SERIAL PRIMARY KEY,
    license_id INTEGER NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    swapped_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS payment_events (
    id SERIAL PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    external_ref TEXT NOT NULL UNIQUE,
    amount NUMERIC(12, 2) NOT NULL DEFAULT 0,
    currency VARCHAR(16) NOT NULL DEFAULT 'XAF',
    status VARCHAR(32) NOT NULL DEFAULT 'received',
    license_id INTEGER REFERENCES licenses(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_trials (
    id BIGSERIAL PRIMARY KEY,
    device_fingerprint_hash TEXT NOT NULL UNIQUE,
    trial_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    trial_expires_at TIMESTAMPTZ NOT NULL,
    platform TEXT NOT NULL DEFAULT 'unknown',
    first_seen_ip_hash TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status);
CREATE INDEX IF NOT EXISTS idx_licenses_last4 ON licenses(code_last4);
CREATE INDEX IF NOT EXISTS idx_licenses_payment_ref ON licenses(payment_ref);
CREATE INDEX IF NOT EXISTS idx_license_devices_license ON license_devices(license_id);
CREATE INDEX IF NOT EXISTS idx_license_device_swaps_lic_date ON license_device_swaps(license_id, swapped_at);
CREATE INDEX IF NOT EXISTS idx_payment_events_provider ON payment_events(provider);
CREATE INDEX IF NOT EXISTS idx_device_trials_expires ON device_trials (trial_expires_at);
"""


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    return str(value)


def _is_expired(expires_at: Any, now: Optional[dt.datetime] = None) -> bool:
    if expires_at is None:
        return False
    ref = now or _utcnow()
    if isinstance(expires_at, str):
        s = expires_at.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        expires_at = dt.datetime.fromisoformat(s)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=dt.timezone.utc)
    return expires_at <= ref


def _normalize_platform(raw: str) -> str:
    p = str(raw or "windows").strip().lower()
    if p in ("mac", "darwin", "osx", "macos"):
        return "macos"
    if p in ("android", "mobile", "apk"):
        return "android"
    return "windows"


def serialize_device(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "device_id": str(row.get("device_id") or ""),
        "device_name": str(row.get("device_name") or ""),
        "platform": str(row.get("platform") or "windows"),
        "first_seen": _iso(row.get("first_seen")),
        "last_seen": _iso(row.get("last_seen")),
    }


def serialize_license(row: dict[str, Any], devices: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    now = _utcnow()
    plan = str(row.get("plan") or "starter_monthly")
    status = str(row.get("status") or "unused")
    expires_at = None if plan == "lifetime" else row.get("expires_at")
    expired = (plan != "lifetime") and (status != "revoked") and _is_expired(expires_at, now)
    effective_status = "expired" if expired else status
    dev_list = [serialize_device(d) for d in (devices or [])]
    policy = PLAN_TRAFFIC_POLICY.get(plan, PLAN_TRAFFIC_POLICY["free"])
    return {
        "id": int(row["id"]),
        "code_last4": str(row.get("code_last4") or ""),
        "customer_label": str(row.get("customer_label") or ""),
        "plan": plan,
        "duration_days": None if plan == "lifetime" else (int(row["duration_days"]) if row.get("duration_days") is not None else None),
        "max_devices": int(row.get("max_devices") or 1),
        "extra_devices": int(row.get("extra_devices") or 0),
        "live_traffic_enabled": bool(policy["live_traffic_enabled"]),
        "daily_traffic_route_quota": int(policy["daily_traffic_route_quota"]),
        "status": status,
        "effective_status": effective_status,
        "is_expired": expired,
        "created_at": _iso(row.get("created_at")),
        "activated_at": _iso(row.get("activated_at")),
        "expires_at": _iso(expires_at),
        "payment_ref": str(row.get("payment_ref") or ""),
        "notes": str(row.get("notes") or ""),
        "devices_used": len(dev_list),
        "devices": dev_list,
    }


class LicenseError(Exception):
    """Erreur métier de licence avec code HTTP associé."""

    def __init__(self, code: str, message: str, http_status: int = 400, extra: Optional[dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.extra = extra or {}


class PostgresLicenseStore:
    """Stockage persistant PostgreSQL (Neon) via psycopg 3."""

    def __init__(self, database_url: str) -> None:
        self.database_url = str(database_url or "").strip()
        if not self.database_url:
            raise ValueError("DATABASE_URL manquant.")

    def _connect(self) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(self.database_url, row_factory=dict_row, connect_timeout=10)

    def _init_schema_sync(self) -> None:
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(SCHEMA_SQL)

    async def init_schema(self) -> None:
        await asyncio.to_thread(self._init_schema_sync)
        logger.info("Schéma PostgreSQL des licences vérifié / initialisé.")

    def _ping_sync(self) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                row = cur.fetchone()
                return bool(row and row.get("ok") == 1)

    async def ping(self) -> bool:
        return await asyncio.to_thread(self._ping_sync)

    def _create_licenses_sync(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    for rec in records:
                        cur.execute(
                            """
                            INSERT INTO licenses (
                                code_hash, code_last4, customer_label, plan, duration_days,
                                max_devices, extra_devices, status, payment_ref, notes
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, 'unused', %s, %s)
                            RETURNING *
                            """,
                            (
                                rec["code_hash"],
                                rec["code_last4"],
                                rec.get("customer_label", ""),
                                rec["plan"],
                                rec.get("duration_days"),
                                int(rec.get("max_devices") or 1),
                                max(0, int(rec.get("extra_devices") or 0)),
                                rec.get("payment_ref", ""),
                                rec.get("notes", ""),
                            ),
                        )
                        row = cur.fetchone()
                        out.append(serialize_license(row, []))
        return out

    async def create_licenses(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._create_licenses_sync, records)

    def _get_license_with_devices_sync(self, license_id: int) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM licenses WHERE id = %s", (int(license_id),))
                row = cur.fetchone()
                if not row:
                    return None
                cur.execute(
                    "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                    (int(license_id),),
                )
                devs = cur.fetchall() or []
                return serialize_license(row, devs)

    async def get_license_by_id(self, license_id: int) -> Optional[dict[str, Any]]:
        return await asyncio.to_thread(self._get_license_with_devices_sync, license_id)

    def _get_license_by_payment_ref_sync(self, payment_ref: str) -> Optional[dict[str, Any]]:
        if not payment_ref:
            return None
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM licenses WHERE payment_ref = %s ORDER BY id DESC LIMIT 1",
                    (payment_ref,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                cur.execute(
                    "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                    (int(row["id"]),),
                )
                devs = cur.fetchall() or []
                return serialize_license(row, devs)

    async def get_license_by_payment_ref(self, payment_ref: str) -> Optional[dict[str, Any]]:
        return await asyncio.to_thread(self._get_license_by_payment_ref_sync, payment_ref)

    def _activate_device_sync(
        self,
        code_hash: str,
        device_id: str,
        device_name: str,
        platform: str,
    ) -> dict[str, Any]:
        now = _utcnow()
        norm_platform = _normalize_platform(platform)
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM licenses WHERE code_hash = %s FOR UPDATE", (code_hash,))
                    lic = cur.fetchone()
                    if not lic:
                        raise LicenseError("invalid_code", "Clé de licence invalide.", 404)
                    if lic["status"] == "revoked":
                        raise LicenseError("license_revoked", "Cette licence a été révoquée.", 403)
                    if lic["plan"] != "lifetime" and _is_expired(lic["expires_at"], now):
                        raise LicenseError("license_expired", "Cette licence a expiré.", 403)

                    cur.execute(
                        "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                        (lic["id"],),
                    )
                    devs = cur.fetchall() or []
                    existing = next((d for d in devs if d["device_id"] == device_id), None)

                    if existing is None and len(devs) >= int(lic["max_devices"]):
                        raise LicenseError(
                            "max_devices_reached",
                            f"Limite atteinte ({lic['max_devices']} appareils maximum). Désactivez un appareil existant ou contactez le support.",
                            409,
                            extra={
                                "max_devices": int(lic["max_devices"]),
                                "devices_used": len(devs),
                                "devices": [serialize_device(d) for d in devs],
                            },
                        )

                    # Démarrer activated_at et expires_at UNIQUEMENT au 1er usage
                    activated_at = lic["activated_at"]
                    expires_at = lic["expires_at"]
                    if lic["status"] == "unused" or activated_at is None:
                        activated_at = now
                        dur = None if lic["plan"] == "lifetime" else lic["duration_days"]
                        expires_at = (now + dt.timedelta(days=int(dur))) if dur is not None else None
                        cur.execute(
                            """
                            UPDATE licenses
                            SET status = 'active', activated_at = %s, expires_at = %s
                            WHERE id = %s
                            RETURNING *
                            """,
                            (activated_at, expires_at, lic["id"]),
                        )
                        lic = cur.fetchone()

                    if existing is not None:
                        cur.execute(
                            """
                            UPDATE license_devices
                            SET device_name = %s, platform = %s, last_seen = %s
                            WHERE id = %s
                            """,
                            (device_name or existing["device_name"], norm_platform, now, existing["id"]),
                        )
                    else:
                        cur.execute(
                            """
                            INSERT INTO license_devices (license_id, device_id, device_name, platform, first_seen, last_seen)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            """,
                            (lic["id"], device_id, device_name or device_id, norm_platform, now, now),
                        )

                    cur.execute(
                        "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                        (lic["id"],),
                    )
                    updated_devs = cur.fetchall() or []
                    return serialize_license(lic, updated_devs)

    async def activate_device(
        self,
        code_hash: str,
        device_id: str,
        device_name: str,
        platform: str,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._activate_device_sync, code_hash, device_id, device_name, platform)

    def _check_device_sync(self, license_id: int, device_id: str) -> dict[str, Any]:
        now = _utcnow()
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM licenses WHERE id = %s FOR UPDATE", (int(license_id),))
                    lic = cur.fetchone()
                    if not lic:
                        raise LicenseError("license_not_found", "Licence introuvable.", 404)
                    if lic["status"] == "revoked":
                        raise LicenseError("license_revoked", "Cette licence a été révoquée.", 403)
                    if lic["status"] != "active":
                        raise LicenseError("license_not_active", "Cette licence n'est pas active.", 403)
                    if lic["plan"] != "lifetime" and _is_expired(lic["expires_at"], now):
                        raise LicenseError("license_expired", "Cette licence a expiré.", 403)

                    cur.execute(
                        "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                        (lic["id"],),
                    )
                    devs = cur.fetchall() or []
                    existing = next((d for d in devs if d["device_id"] == device_id), None)
                    if existing is None:
                        raise LicenseError(
                            "device_not_authorized",
                            "Cet appareil n'est plus autorisé sur cette licence.",
                            403,
                            extra={"devices_used": len(devs), "max_devices": int(lic["max_devices"])},
                        )
                    cur.execute(
                        "UPDATE license_devices SET last_seen = %s WHERE id = %s",
                        (now, existing["id"]),
                    )
                    existing["last_seen"] = now
                    return serialize_license(lic, devs)

    async def check_device(self, license_id: int, device_id: str) -> dict[str, Any]:
        return await asyncio.to_thread(self._check_device_sync, license_id, device_id)

    def _deactivate_device_sync(self, license_id: int, device_id: str, admin_override: bool = False) -> dict[str, Any]:
        now = _utcnow()
        cutoff = now - dt.timedelta(days=30)
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM licenses WHERE id = %s FOR UPDATE", (int(license_id),))
                    lic = cur.fetchone()
                    if not lic:
                        raise LicenseError("license_not_found", "Licence introuvable.", 404)
                    cur.execute(
                        "SELECT id FROM license_devices WHERE license_id = %s AND device_id = %s",
                        (lic["id"], device_id),
                    )
                    exists = cur.fetchone() is not None
                    removed = False
                    if exists:
                        if not admin_override:
                            cur.execute(
                                "SELECT COUNT(*) AS cnt FROM license_device_swaps WHERE license_id = %s AND swapped_at >= %s",
                                (lic["id"], cutoff),
                            )
                            swap_row = cur.fetchone() or {}
                            swaps_used = int(swap_row.get("cnt") or 0)
                            if swaps_used >= MAX_DEVICE_SWAPS_30D:
                                raise LicenseError(
                                    "device_swap_limit_reached",
                                    "Limite de 2 changements d'appareil par période de 30 jours atteinte. En cas de perte ou de panne, contactez le support WhatsApp.",
                                    429,
                                    extra={"swaps_used": swaps_used, "max_swaps_30d": MAX_DEVICE_SWAPS_30D},
                                )
                        cur.execute(
                            "DELETE FROM license_devices WHERE license_id = %s AND device_id = %s",
                            (lic["id"], device_id),
                        )
                        removed = cur.rowcount > 0
                        if removed and not admin_override:
                            cur.execute(
                                "INSERT INTO license_device_swaps (license_id, device_id, swapped_at) VALUES (%s, %s, %s)",
                                (lic["id"], device_id, now),
                            )
                    cur.execute(
                        "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                        (lic["id"],),
                    )
                    devs = cur.fetchall() or []
                    res = serialize_license(lic, devs)
                    res["removed"] = removed
                    return res

    async def deactivate_device(self, license_id: int, device_id: str, admin_override: bool = False) -> dict[str, Any]:
        return await asyncio.to_thread(self._deactivate_device_sync, license_id, device_id, admin_override)

    def _list_licenses_sync(self, query: str = "", status: str = "all") -> list[dict[str, Any]]:
        q = str(query or "").strip().lower()
        st = str(status or "all").strip().lower()
        with self._connect() as conn:
            with conn.cursor() as cur:
                if q:
                    like = f"%{q}%"
                    cur.execute(
                        """
                        SELECT * FROM licenses
                        WHERE LOWER(customer_label) LIKE %s
                           OR LOWER(code_last4) LIKE %s
                           OR LOWER(payment_ref) LIKE %s
                           OR LOWER(notes) LIKE %s
                        ORDER BY created_at DESC, id DESC
                        """,
                        (like, like, like, like),
                    )
                else:
                    cur.execute("SELECT * FROM licenses ORDER BY created_at DESC, id DESC")
                rows = cur.fetchall() or []
                if not rows:
                    return []
                ids = [int(r["id"]) for r in rows]
                cur.execute(
                    "SELECT * FROM license_devices WHERE license_id = ANY(%s) ORDER BY first_seen ASC",
                    (ids,),
                )
                devs_by_lic: dict[int, list[dict[str, Any]]] = {}
                for d in cur.fetchall() or []:
                    devs_by_lic.setdefault(int(d["license_id"]), []).append(d)
                out: list[dict[str, Any]] = []
                for r in rows:
                    item = serialize_license(r, devs_by_lic.get(int(r["id"]), []))
                    if st and st != "all" and item["effective_status"] != st:
                        continue
                    out.append(item)
                return out

    async def list_licenses(self, query: str = "", status: str = "all") -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._list_licenses_sync, query, status)

    def _revoke_license_sync(self, license_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE licenses SET status = 'revoked' WHERE id = %s RETURNING *",
                        (int(license_id),),
                    )
                    lic = cur.fetchone()
                    if not lic:
                        raise LicenseError("license_not_found", "Licence introuvable.", 404)
                    cur.execute(
                        "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                        (lic["id"],),
                    )
                    return serialize_license(lic, cur.fetchall() or [])

    async def revoke_license(self, license_id: int) -> dict[str, Any]:
        return await asyncio.to_thread(self._revoke_license_sync, license_id)

    def _extend_license_sync(self, license_id: int, days: int) -> dict[str, Any]:
        now = _utcnow()
        add_days = int(days)
        if add_days <= 0:
            raise LicenseError("invalid_days", "Le nombre de jours doit être strictement positif.", 400)
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM licenses WHERE id = %s FOR UPDATE", (int(license_id),))
                    lic = cur.fetchone()
                    if not lic:
                        raise LicenseError("license_not_found", "Licence introuvable.", 404)
                    if lic["plan"] == "lifetime":
                        new_exp = None
                        new_dur = None
                    elif lic["status"] == "unused" and lic["activated_at"] is None:
                        new_exp = None
                        new_dur = int(lic["duration_days"] or 0) + add_days
                    else:
                        base = lic["expires_at"]
                        if base is None or _is_expired(base, now):
                            base = now
                        new_exp = base + dt.timedelta(days=add_days)
                        new_dur = int(lic["duration_days"] or 0) + add_days if lic["duration_days"] is not None else None
                    new_status = "active" if lic["status"] == "revoked" else lic["status"]
                    cur.execute(
                        """
                        UPDATE licenses
                        SET expires_at = %s, duration_days = %s, status = %s
                        WHERE id = %s
                        RETURNING *
                        """,
                        (new_exp, new_dur, new_status, lic["id"]),
                    )
                    updated = cur.fetchone()
                    cur.execute(
                        "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                        (lic["id"],),
                    )
                    return serialize_license(updated, cur.fetchall() or [])

    async def extend_license(self, license_id: int, days: int) -> dict[str, Any]:
        return await asyncio.to_thread(self._extend_license_sync, license_id, days)

    def _reset_devices_sync(self, license_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM licenses WHERE id = %s FOR UPDATE", (int(license_id),))
                    lic = cur.fetchone()
                    if not lic:
                        raise LicenseError("license_not_found", "Licence introuvable.", 404)
                    cur.execute("DELETE FROM license_devices WHERE license_id = %s", (lic["id"],))
                    return serialize_license(lic, [])

    async def reset_devices(self, license_id: int) -> dict[str, Any]:
        return await asyncio.to_thread(self._reset_devices_sync, license_id)

    def _record_payment_event_sync(
        self,
        provider: str,
        external_ref: str,
        amount: float,
        currency: str,
        status: str,
    ) -> tuple[bool, dict[str, Any]]:
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO payment_events (provider, external_ref, amount, currency, status)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (external_ref) DO NOTHING
                        RETURNING *
                        """,
                        (provider, external_ref, amount, currency, status),
                    )
                    row = cur.fetchone()
                    if row is not None:
                        return True, dict(row)
                    cur.execute("SELECT * FROM payment_events WHERE external_ref = %s", (external_ref,))
                    existing = cur.fetchone()
                    return False, dict(existing) if existing else {}

    async def record_payment_event_idempotent(
        self,
        provider: str,
        external_ref: str,
        amount: float,
        currency: str,
        status: str,
    ) -> tuple[bool, dict[str, Any]]:
        return await asyncio.to_thread(
            self._record_payment_event_sync, provider, external_ref, amount, currency, status
        )

    def _link_payment_event_sync(self, event_id: int, license_id: Optional[int], status: str) -> None:
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE payment_events SET license_id = %s, status = %s WHERE id = %s",
                        (license_id, status, int(event_id)),
                    )

    async def link_payment_event_license(self, event_id: int, license_id: Optional[int], status: str) -> None:
        await asyncio.to_thread(self._link_payment_event_sync, event_id, license_id, status)

    def _get_or_create_device_trial_sync(
        self,
        device_fingerprint_hash: str,
        platform: str = "unknown",
        first_seen_ip_hash: str = "",
        trial_days: int = 7,
        now: Optional[dt.datetime] = None,
    ) -> dict[str, Any]:
        ref_now = (now or _utcnow()).astimezone(dt.timezone.utc)
        expires_at = ref_now + dt.timedelta(days=max(1, int(trial_days)))
        plat = str(platform or "unknown").strip().lower()
        if plat not in {"windows", "android", "macos", "unknown"}:
            plat = "unknown"
        with self._connect() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO device_trials (
                            device_fingerprint_hash, trial_started_at, trial_expires_at,
                            platform, first_seen_ip_hash, last_seen_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s)
                        ON CONFLICT (device_fingerprint_hash) DO UPDATE
                        SET last_seen_at = EXCLUDED.last_seen_at
                        RETURNING id, device_fingerprint_hash, trial_started_at, trial_expires_at,
                                  platform, first_seen_ip_hash, last_seen_at
                        """,
                        (
                            str(device_fingerprint_hash).strip().lower(),
                            ref_now,
                            expires_at,
                            plat,
                            str(first_seen_ip_hash or ""),
                            ref_now,
                        ),
                    )
                    row = cur.fetchone()
                    return {
                        "id": int(row["id"]),
                        "device_fingerprint_hash": str(row["device_fingerprint_hash"]),
                        "trial_started_at": _iso(row["trial_started_at"]),
                        "trial_expires_at": _iso(row["trial_expires_at"]),
                        "platform": str(row["platform"] or "unknown"),
                        "first_seen_ip_hash": str(row["first_seen_ip_hash"] or ""),
                        "last_seen_at": _iso(row["last_seen_at"]),
                    }

    async def get_or_create_device_trial(
        self,
        device_fingerprint_hash: str,
        platform: str = "unknown",
        first_seen_ip_hash: str = "",
        trial_days: int = 7,
        now: Optional[dt.datetime] = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self._get_or_create_device_trial_sync,
            device_fingerprint_hash,
            platform,
            first_seen_ip_hash,
            trial_days,
            now,
        )

    def _get_active_license_for_device_sync(
        self, device_id: str, now: Optional[dt.datetime] = None
    ) -> Optional[dict[str, Any]]:
        clean_id = str(device_id or "").strip()
        if not clean_id:
            return None
        ref_now = (now or _utcnow()).astimezone(dt.timezone.utc)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT l.*
                    FROM licenses l
                    JOIN license_devices d ON d.license_id = l.id
                    WHERE d.device_id = %s
                      AND l.status = 'active'
                      AND (l.expires_at IS NULL OR l.expires_at > %s)
                    ORDER BY l.expires_at DESC NULLS FIRST
                    LIMIT 1
                    """,
                    (clean_id, ref_now),
                )
                lic = cur.fetchone()
                if not lic:
                    return None
                cur.execute(
                    "SELECT * FROM license_devices WHERE license_id = %s ORDER BY first_seen ASC",
                    (lic["id"],),
                )
                return serialize_license(lic, cur.fetchall() or [])

    async def get_active_license_for_device(
        self, device_id: str, now: Optional[dt.datetime] = None
    ) -> Optional[dict[str, Any]]:
        return await asyncio.to_thread(self._get_active_license_for_device_sync, device_id, now)


class InMemoryLicenseStore:
    """Store en mémoire UNIQUEMENT pour les tests automatisés sans serveur Postgres local."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._lic_seq = 0
        self._dev_seq = 0
        self._evt_seq = 0
        self._trial_seq = 0
        self._licenses: dict[int, dict[str, Any]] = {}
        self._hash_index: dict[str, int] = {}
        self._devices: dict[int, list[dict[str, Any]]] = {}
        self._swaps: dict[int, list[dt.datetime]] = {}
        self._events: dict[str, dict[str, Any]] = {}
        self._device_trials: dict[str, dict[str, Any]] = {}

    async def init_schema(self) -> None:
        return None

    async def ping(self) -> bool:
        return True

    async def create_licenses(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        now = _utcnow()
        out: list[dict[str, Any]] = []
        with self._lock:
            for rec in records:
                ch = rec["code_hash"]
                if ch in self._hash_index:
                    raise LicenseError("duplicate_code", "Hash de licence déjà présent.", 409)
                self._lic_seq += 1
                lid = self._lic_seq
                row = {
                    "id": lid,
                    "code_hash": ch,
                    "code_last4": rec["code_last4"],
                    "customer_label": rec.get("customer_label", ""),
                    "plan": rec["plan"],
                    "duration_days": rec.get("duration_days"),
                    "max_devices": int(rec.get("max_devices") or 1),
                    "extra_devices": max(0, int(rec.get("extra_devices") or 0)),
                    "status": "unused",
                    "created_at": now,
                    "activated_at": None,
                    "expires_at": None,
                    "payment_ref": rec.get("payment_ref", ""),
                    "notes": rec.get("notes", ""),
                }
                self._licenses[lid] = row
                self._hash_index[ch] = lid
                self._devices[lid] = []
                out.append(serialize_license(row, []))
        return out

    async def get_license_by_id(self, license_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._licenses.get(int(license_id))
            if not row:
                return None
            return serialize_license(row, list(self._devices.get(int(license_id), [])))

    async def get_license_by_payment_ref(self, payment_ref: str) -> Optional[dict[str, Any]]:
        if not payment_ref:
            return None
        with self._lock:
            for lid in sorted(self._licenses.keys(), reverse=True):
                row = self._licenses[lid]
                if row.get("payment_ref") == payment_ref:
                    return serialize_license(row, list(self._devices.get(lid, [])))
        return None

    async def activate_device(
        self, code_hash: str, device_id: str, device_name: str, platform: str
    ) -> dict[str, Any]:
        now = _utcnow()
        norm_platform = _normalize_platform(platform)
        with self._lock:
            lid = self._hash_index.get(code_hash)
            if lid is None:
                raise LicenseError("invalid_code", "Clé de licence invalide.", 404)
            lic = self._licenses[lid]
            if lic["status"] == "revoked":
                raise LicenseError("license_revoked", "Cette licence a été révoquée.", 403)
            if lic["plan"] != "lifetime" and _is_expired(lic["expires_at"], now):
                raise LicenseError("license_expired", "Cette licence a expiré.", 403)
            devs = self._devices[lid]
            existing = next((d for d in devs if d["device_id"] == device_id), None)
            if existing is None and len(devs) >= int(lic["max_devices"]):
                raise LicenseError(
                    "max_devices_reached",
                    f"Limite atteinte ({lic['max_devices']} appareils maximum).",
                    409,
                    extra={
                        "max_devices": int(lic["max_devices"]),
                        "devices_used": len(devs),
                        "devices": [serialize_device(d) for d in devs],
                    },
                )
            if lic["status"] == "unused" or lic["activated_at"] is None:
                lic["status"] = "active"
                lic["activated_at"] = now
                dur = None if lic["plan"] == "lifetime" else lic["duration_days"]
                lic["expires_at"] = (now + dt.timedelta(days=int(dur))) if dur is not None else None
            if existing is not None:
                existing["device_name"] = device_name or existing["device_name"]
                existing["platform"] = norm_platform
                existing["last_seen"] = now
            else:
                self._dev_seq += 1
                devs.append(
                    {
                        "id": self._dev_seq,
                        "license_id": lid,
                        "device_id": device_id,
                        "device_name": device_name or device_id,
                        "platform": norm_platform,
                        "first_seen": now,
                        "last_seen": now,
                    }
                )
            return serialize_license(lic, list(devs))

    async def check_device(self, license_id: int, device_id: str) -> dict[str, Any]:
        now = _utcnow()
        with self._lock:
            lic = self._licenses.get(int(license_id))
            if not lic:
                raise LicenseError("license_not_found", "Licence introuvable.", 404)
            if lic["status"] == "revoked":
                raise LicenseError("license_revoked", "Cette licence a été révoquée.", 403)
            if lic["status"] != "active":
                raise LicenseError("license_not_active", "Cette licence n'est pas active.", 403)
            if lic["plan"] != "lifetime" and _is_expired(lic["expires_at"], now):
                raise LicenseError("license_expired", "Cette licence a expiré.", 403)
            devs = self._devices[lic["id"]]
            existing = next((d for d in devs if d["device_id"] == device_id), None)
            if existing is None:
                raise LicenseError(
                    "device_not_authorized",
                    "Cet appareil n'est plus autorisé sur cette licence.",
                    403,
                    extra={"devices_used": len(devs), "max_devices": int(lic["max_devices"])},
                )
            existing["last_seen"] = now
            return serialize_license(lic, list(devs))

    async def deactivate_device(self, license_id: int, device_id: str, admin_override: bool = False) -> dict[str, Any]:
        now = _utcnow()
        cutoff = now - dt.timedelta(days=30)
        with self._lock:
            lic = self._licenses.get(int(license_id))
            if not lic:
                raise LicenseError("license_not_found", "Licence introuvable.", 404)
            devs = self._devices[lic["id"]]
            exists = any(d["device_id"] == device_id for d in devs)
            removed = False
            if exists:
                if not admin_override:
                    recent = [ts for ts in self._swaps.get(lic["id"], []) if ts >= cutoff]
                    self._swaps[lic["id"]] = recent
                    if len(recent) >= MAX_DEVICE_SWAPS_30D:
                        raise LicenseError(
                            "device_swap_limit_reached",
                            "Limite de 2 changements d'appareil par période de 30 jours atteinte. En cas de perte ou de panne, contactez le support WhatsApp.",
                            429,
                            extra={"swaps_used": len(recent), "max_swaps_30d": MAX_DEVICE_SWAPS_30D},
                        )
                self._devices[lic["id"]] = [d for d in devs if d["device_id"] != device_id]
                removed = True
                if not admin_override:
                    self._swaps.setdefault(lic["id"], []).append(now)
            res = serialize_license(lic, list(self._devices[lic["id"]]))
            res["removed"] = removed
            return res

    async def list_licenses(self, query: str = "", status: str = "all") -> list[dict[str, Any]]:
        q = str(query or "").strip().lower()
        st = str(status or "all").strip().lower()
        with self._lock:
            out: list[dict[str, Any]] = []
            for lid in sorted(self._licenses.keys(), reverse=True):
                row = self._licenses[lid]
                if q:
                    hay = " ".join(
                        [
                            str(row.get("customer_label") or ""),
                            str(row.get("code_last4") or ""),
                            str(row.get("payment_ref") or ""),
                            str(row.get("notes") or ""),
                        ]
                    ).lower()
                    if q not in hay:
                        continue
                item = serialize_license(row, list(self._devices.get(lid, [])))
                if st and st != "all" and item["effective_status"] != st:
                    continue
                out.append(item)
            return out

    async def revoke_license(self, license_id: int) -> dict[str, Any]:
        with self._lock:
            lic = self._licenses.get(int(license_id))
            if not lic:
                raise LicenseError("license_not_found", "Licence introuvable.", 404)
            lic["status"] = "revoked"
            return serialize_license(lic, list(self._devices[lic["id"]]))

    async def extend_license(self, license_id: int, days: int) -> dict[str, Any]:
        now = _utcnow()
        add_days = int(days)
        if add_days <= 0:
            raise LicenseError("invalid_days", "Le nombre de jours doit être strictement positif.", 400)
        with self._lock:
            lic = self._licenses.get(int(license_id))
            if not lic:
                raise LicenseError("license_not_found", "Licence introuvable.", 404)
            if lic["plan"] == "lifetime":
                lic["expires_at"] = None
                lic["duration_days"] = None
            elif lic["status"] == "unused" and lic["activated_at"] is None:
                lic["duration_days"] = int(lic["duration_days"] or 0) + add_days
            else:
                base = lic["expires_at"]
                if base is None or _is_expired(base, now):
                    base = now
                lic["expires_at"] = base + dt.timedelta(days=add_days)
                if lic["duration_days"] is not None:
                    lic["duration_days"] = int(lic["duration_days"]) + add_days
            if lic["status"] == "revoked":
                lic["status"] = "active"
            return serialize_license(lic, list(self._devices[lic["id"]]))

    async def reset_devices(self, license_id: int) -> dict[str, Any]:
        with self._lock:
            lic = self._licenses.get(int(license_id))
            if not lic:
                raise LicenseError("license_not_found", "Licence introuvable.", 404)
            self._devices[lic["id"]] = []
            return serialize_license(lic, [])

    async def record_payment_event_idempotent(
        self, provider: str, external_ref: str, amount: float, currency: str, status: str
    ) -> tuple[bool, dict[str, Any]]:
        with self._lock:
            if external_ref in self._events:
                return False, dict(self._events[external_ref])
            self._evt_seq += 1
            evt = {
                "id": self._evt_seq,
                "provider": provider,
                "external_ref": external_ref,
                "amount": amount,
                "currency": currency,
                "status": status,
                "license_id": None,
                "created_at": _iso(_utcnow()),
            }
            self._events[external_ref] = evt
            return True, dict(evt)

    async def link_payment_event_license(self, event_id: int, license_id: Optional[int], status: str) -> None:
        with self._lock:
            for evt in self._events.values():
                if int(evt["id"]) == int(event_id):
                    evt["license_id"] = license_id
                    evt["status"] = status
                    return

    # Helper pratique pour tests d'expiration
    def force_expires_at(self, license_id: int, when: Optional[dt.datetime]) -> None:
        with self._lock:
            self._licenses[int(license_id)]["expires_at"] = when

    async def get_or_create_device_trial(
        self,
        device_fingerprint_hash: str,
        platform: str = "unknown",
        first_seen_ip_hash: str = "",
        trial_days: int = 7,
        now: Optional[dt.datetime] = None,
    ) -> dict[str, Any]:
        fp = str(device_fingerprint_hash).strip().lower()
        ref_now = (now or _utcnow()).astimezone(dt.timezone.utc)
        plat = str(platform or "unknown").strip().lower()
        if plat not in {"windows", "android", "macos", "unknown"}:
            plat = "unknown"
        with self._lock:
            existing = self._device_trials.get(fp)
            if existing is not None:
                existing["last_seen_at"] = ref_now
                return {
                    "id": int(existing["id"]),
                    "device_fingerprint_hash": existing["device_fingerprint_hash"],
                    "trial_started_at": _iso(existing["trial_started_at"]),
                    "trial_expires_at": _iso(existing["trial_expires_at"]),
                    "platform": existing["platform"],
                    "first_seen_ip_hash": existing["first_seen_ip_hash"],
                    "last_seen_at": _iso(existing["last_seen_at"]),
                }
            self._trial_seq += 1
            expires_at = ref_now + dt.timedelta(days=max(1, int(trial_days)))
            row = {
                "id": self._trial_seq,
                "device_fingerprint_hash": fp,
                "trial_started_at": ref_now,
                "trial_expires_at": expires_at,
                "platform": plat,
                "first_seen_ip_hash": str(first_seen_ip_hash or ""),
                "last_seen_at": ref_now,
            }
            self._device_trials[fp] = row
            return {
                "id": int(row["id"]),
                "device_fingerprint_hash": row["device_fingerprint_hash"],
                "trial_started_at": _iso(row["trial_started_at"]),
                "trial_expires_at": _iso(row["trial_expires_at"]),
                "platform": row["platform"],
                "first_seen_ip_hash": row["first_seen_ip_hash"],
                "last_seen_at": _iso(row["last_seen_at"]),
            }

    async def get_active_license_for_device(
        self, device_id: str, now: Optional[dt.datetime] = None
    ) -> Optional[dict[str, Any]]:
        clean_id = str(device_id or "").strip()
        if not clean_id:
            return None
        ref_now = (now or _utcnow()).astimezone(dt.timezone.utc)
        with self._lock:
            matches: list[dict[str, Any]] = []
            for lid, devs in self._devices.items():
                if not any(d.get("device_id") == clean_id for d in devs):
                    continue
                lic = self._licenses.get(lid)
                if not lic or lic.get("status") != "active":
                    continue
                if _is_expired(lic.get("expires_at"), ref_now):
                    continue
                matches.append(serialize_license(lic, list(devs)))
            if not matches:
                return None
            matches.sort(key=lambda x: (x.get("expires_at") is None, x.get("expires_at") or ""), reverse=True)
            return matches[0]
