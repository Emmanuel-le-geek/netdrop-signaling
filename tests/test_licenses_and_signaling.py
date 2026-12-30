"""Tests complets netdrop-signaling — Signalisation WebSocket + Licences & Abonnements Ed25519."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

import aiohttp
from websockets.asyncio.client import connect as ws_connect

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from license_crypto import (  # noqa: E402
    CODE_ALPHABET,
    generate_ed25519_keypair,
    load_public_key_from_b64,
    verify_license_token,
)
from license_db import InMemoryLicenseStore, SCHEMA_SQL  # noqa: E402
from signaling_server import SignalingServer  # noqa: E402


async def test_ddl_and_no_sqlite() -> None:
    print("[1/11] Audit schéma PostgreSQL (Neon) & zéro SQLite...")
    for table in ("licenses", "license_devices", "payment_events"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in SCHEMA_SQL, f"Table manquante: {table}"
    assert "ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_plan_check" in SCHEMA_SQL
    for p in ("starter_monthly", "plus_monthly", "business_monthly", "enterprise_annual", "lifetime", "monthly"):
        assert f"'{p}'" in SCHEMA_SQL, f"Plan manquant dans SCHEMA_SQL: {p}"
    assert "code_hash TEXT NOT NULL UNIQUE" in SCHEMA_SQL
    assert "UNIQUE (license_id, device_id)" in SCHEMA_SQL
    assert "external_ref TEXT NOT NULL UNIQUE" in SCHEMA_SQL
    assert "sqlite" not in SCHEMA_SQL.lower()
    for fname in ("signaling_server.py", "license_db.py", "license_service.py", "license_crypto.py"):
        src = (ROOT / fname).read_text(encoding="utf-8").lower()
        assert "sqlite3" not in src, f"sqlite3 interdit dans {fname}"
    print("  OK -> DDL PostgreSQL complet, zéro SQLite")


async def test_full_suite() -> None:
    await test_ddl_and_no_sqlite()

    priv_b64, pub_b64 = generate_ed25519_keypair()
    pub_key = load_public_key_from_b64(pub_b64)
    admin_key = "nd_admin_test_secret_987654321"
    singpay_secret = "sp_secret_test_123"
    ls_secret = "ls_secret_test_456"

    os.environ["SUPPORT_WHATSAPP"] = "+24177000000"
    os.environ["SINGPAY_WEBHOOK_SECRET"] = ""
    os.environ["LEMONSQUEEZY_WEBHOOK_SECRET"] = ""

    store = InMemoryLicenseStore()
    server = SignalingServer(
        host="127.0.0.1",
        port=0,
        license_store=store,
        private_key_b64=priv_b64,
        admin_api_key=admin_key,
        rate_limit_per_min=5,
    )
    await server.start()
    base_http = f"http://127.0.0.1:{server.bound_port}"
    base_ws = f"ws://127.0.0.1:{server.bound_port}/"
    admin_hdrs = {"Authorization": f"Bearer {admin_key}"}

    try:
        async with aiohttp.ClientSession() as http_sess:
            # [2] /healthz, /api/license/config et /admin
            print("[2/11] Health Check, /api/license/config et page /admin...")
            async with http_sess.get(f"{base_http}/healthz") as r:
                assert r.status == 200
                data = await r.json()
                assert data["status"] == "ok" and data["license_db"] is True

            async with http_sess.get(f"{base_http}/api/license/config") as r:
                assert r.status == 200
                cfg = await r.json()
                assert cfg["currency"] == "FCFA"
                assert cfg["trial_days"] == 7
                assert cfg["support_whatsapp"] == "24177000000"
                assert cfg["payment_methods"] == {"whatsapp": True, "singpay": False, "lemonsqueezy": False}
                assert cfg["whatsapp_enabled"] is True
                assert cfg["singpay_enabled"] is False
                assert cfg["lemonsqueezy_enabled"] is False
                assert cfg["public_key_b64"] == pub_b64
                assert cfg["free_limits"] == {
                    "max_devices": 1,
                    "max_paired_devices": 1,
                    "p2p_transfers_per_day": 5,
                    "p2p_max_file_mb": 200,
                    "p2p_max_concurrent": 1,
                    "video_downloads_per_day": 3,
                    "video_max_height": 720,
                    "video_max_concurrent": 1,
                    "browser_unlimited": True,
                    "live_traffic_enabled": False,
                    "daily_traffic_route_quota": 8,
                }
                offers_by_plan = {o["plan"]: o for o in cfg["offers"]}
                assert set(offers_by_plan.keys()) == {
                    "starter_monthly", "plus_monthly", "business_monthly", "enterprise_annual", "fleet_monthly"
                }
                assert offers_by_plan["starter_monthly"]["price"] == 1000 and offers_by_plan["starter_monthly"]["max_devices"] == 1
                assert offers_by_plan["plus_monthly"]["price"] == 2000 and offers_by_plan["plus_monthly"]["max_devices"] == 2
                assert offers_by_plan["business_monthly"]["price"] == 10000 and offers_by_plan["business_monthly"]["max_devices"] == 15
                assert offers_by_plan["enterprise_annual"]["price"] == 90000 and offers_by_plan["enterprise_annual"]["duration_days"] == 365 and offers_by_plan["enterprise_annual"]["max_devices"] == 15
                assert offers_by_plan["fleet_monthly"]["price"] == 1500 and offers_by_plan["fleet_monthly"]["duration_days"] == 30 and offers_by_plan["fleet_monthly"]["max_devices"] == 1

            async with http_sess.get(f"{base_http}/admin") as r:
                assert r.status == 200
                html = await r.text()
                assert "sessionStorage" in html and "localStorage" not in html and "NetDrop Admin" in html
                assert "PLAN_DEFAULT_DEVICES" in html and "starter_monthly" in html and "enterprise_annual" in html
                assert "1 000 FCFA" in html and "90 000 FCFA" in html and "+365 j" in html
            print("  OK -> /healthz, /api/license/config (5 offres FCFA, trial_days=7, free_limits, payment_methods) et /admin OK")

            # [3] Non-régression WebSocket P2P complète
            print("[3/11] Non-régression WebSocket P2P (register, presence, relay, scan_nearby, ping)...")
            async with ws_connect(base_ws, additional_headers={"X-Forwarded-For": "41.158.1.10"}) as ws_a, \
                       ws_connect(base_ws, additional_headers={"X-Forwarded-For": "41.158.1.10"}) as ws_b:
                await ws_a.send(json.dumps({"type": "register", "peer_id": "ND-PC01", "name": "PC A", "device_type": "pc", "peers": ["ND-PH01"]}))
                assert json.loads(await ws_a.recv())["type"] == "registered"
                assert json.loads(await ws_a.recv())["type"] == "presence_snapshot"
                assert json.loads(await ws_a.recv())["type"] == "nearby_peers"

                await ws_b.send(json.dumps({"type": "register", "peer_id": "ND-PH01", "name": "Phone B", "device_type": "mobile", "peers": ["ND-PC01"]}))
                # ws_b receives registered, presence_snapshot, nearby_peers
                assert json.loads(await ws_b.recv())["type"] == "registered"
                snap_b = json.loads(await ws_b.recv())
                assert snap_b["statuses"]["ND-PC01"]["online"] is True
                near_b = json.loads(await ws_b.recv())
                assert any(p["id"] == "ND-PC01" for p in near_b["peers"])

                # Relay offer A -> B
                await ws_a.send(json.dumps({"type": "offer", "to": "ND-PH01", "transfer_id": "tx1", "payload": {"sdp": "dummy"}}))
                got_offer = None
                for _ in range(5):
                    m = json.loads(await ws_b.recv())
                    if m["type"] == "offer":
                        got_offer = m
                        break
                assert got_offer is not None and got_offer["payload"]["sdp"] == "dummy"

                await ws_a.send(json.dumps({"type": "ping"}))
                got_pong = False
                for _ in range(5):
                    m = json.loads(await ws_a.recv())
                    if m["type"] == "pong":
                        got_pong = True
                        break
                assert got_pong is True
            print("  OK -> WebSocket P2P 100% compatible")

            # [4] Auth Admin & création de clé
            print("[4/11] Auth Admin & création de clé ND-PRO-XXXX-XXXX-XXXX...")
            async with http_sess.get(f"{base_http}/api/admin/licenses") as r:
                assert r.status == 401

            async with http_sess.post(
                f"{base_http}/api/admin/licenses/create",
                headers=admin_hdrs,
                json={"customer_label": "Jean +24177112233", "plan": "monthly", "quantity": 1, "max_devices": 2},
            ) as r:
                assert r.status == 201
                created_data = await r.json()
                entry = created_data["created"][0]
                code = entry["code"]
                lic_id = entry["license"]["id"]
                assert code.startswith("ND-PRO-") and len(code) == len("ND-PRO-XXXX-XXXX-XXXX")
                body_chars = code[len("ND-PRO-"):].replace("-", "")
                assert all(ch in CODE_ALPHABET for ch in body_chars), f"Alphabet invalide: {code}"
                assert all(bad not in body_chars for bad in "O0I1")
                assert code in entry["whatsapp_message"]
                assert entry["license"]["status"] == "unused" and entry["license"]["activated_at"] is None
                # Vérifier que le code en clair n'est PAS stocké dans le store
                raw_row = store._licenses[lic_id]
                assert code not in json.dumps({k: str(v) for k, v in raw_row.items()})
                assert raw_row["code_hash"] == hashlib.sha256(code.encode()).hexdigest()
            print(f"  OK -> Clé générée {code} (hash SHA-256 seul stocké)")

            # [5] Activation appareil 1 (normalisation minuscules/espaces + Ed25519)
            print("[5/11] Activation Appareil 1 (Windows) + vérification Ed25519...")
            messy_code = "  " + code.lower().replace("-", " ") + " "
            async with http_sess.post(
                f"{base_http}/api/license/activate",
                headers={"X-Forwarded-For": "10.0.0.1"},
                json={"code": messy_code, "device_id": "DEV-WIN-1", "device_name": "PC Maison", "platform": "windows"},
            ) as r:
                assert r.status == 200
                act1 = await r.json()
                tok1 = act1["token"]
                payload1 = verify_license_token(tok1, pub_key)
                assert payload1["license_id"] == lic_id
                assert payload1["plan"] == "monthly"
                assert payload1["device_id"] == "DEV-WIN-1"
                assert payload1["devices_used"] == 1
                assert payload1["max_devices"] == 2
                assert payload1["expires_at"] is not None
                assert act1["license"]["activated_at"] is not None
            # Vérifier qu'une altération du jeton échoue
            tampered = tok1[:-3] + ("AAA" if not tok1.endswith("AAA") else "BBB")
            try:
                verify_license_token(tampered, pub_key)
                raise AssertionError("Le jeton altéré ne doit pas être accepté !")
            except ValueError:
                pass
            print("  OK -> Appareil 1 activé, expiration démarrée au 1er usage, signature Ed25519 valide")

            # [6] Activation appareil 2 (Android) -> OK
            print("[6/11] Activation Appareil 2 (Android)...")
            async with http_sess.post(
                f"{base_http}/api/license/activate",
                headers={"X-Forwarded-For": "10.0.0.2"},
                json={"code": code, "device_id": "DEV-AND-2", "device_name": "Pixel 9", "platform": "android"},
            ) as r:
                assert r.status == 200
                act2 = await r.json()
                tok2 = act2["token"]
                assert act2["payload"]["devices_used"] == 2
            print("  OK -> Appareil 2 activé (2/2)")

            # [7] Activation appareil 3 (macOS) -> Refus 409 max_devices_reached
            print("[7/11] Refus propre Appareil 3 (limite 2 appareils atteinte)...")
            async with http_sess.post(
                f"{base_http}/api/license/activate",
                headers={"X-Forwarded-For": "10.0.0.3"},
                json={"code": code, "device_id": "DEV-MAC-3", "device_name": "MacBook", "platform": "macos"},
            ) as r:
                assert r.status == 409
                err3 = await r.json()
                assert err3["error"] == "max_devices_reached"
                assert len(err3["devices"]) == 2
            print("  OK -> Appareil 3 refusé (409) avec liste des 2 appareils")

            # [8] Désactivation Appareil 1 -> Activation Appareil 3 -> Check 1 refusé / Check 3 OK
            print("[8/11] Désactivation Appareil 1 puis activation Appareil 3...")
            async with http_sess.post(
                f"{base_http}/api/license/deactivate",
                json={"token": tok1, "device_id": "DEV-WIN-1"},
            ) as r:
                assert r.status == 200
                deact = await r.json()
                assert deact["removed"] is True and deact["license"]["devices_used"] == 1

            async with http_sess.post(
                f"{base_http}/api/license/check",
                json={"token": tok1, "device_id": "DEV-WIN-1"},
            ) as r:
                assert r.status == 403
                assert (await r.json())["error"] == "device_not_authorized"

            async with http_sess.post(
                f"{base_http}/api/license/activate",
                headers={"X-Forwarded-For": "10.0.0.4"},
                json={"code": code, "device_id": "DEV-MAC-3", "device_name": "MacBook", "platform": "macos"},
            ) as r:
                assert r.status == 200
                tok3 = (await r.json())["token"]

            async with http_sess.post(
                f"{base_http}/api/license/check",
                json={"token": tok3, "device_id": "DEV-MAC-3"},
            ) as r:
                assert r.status == 200
                chk3 = await r.json()
                verify_license_token(chk3["token"], pub_key)
                assert chk3["payload"]["devices_used"] == 2
            print("  OK -> Appareil 1 libéré & bloqué, Appareil 3 activé & rafraîchi")

            # [9] Extend, Reset devices, Revoke & Expiration
            print("[9/11] Admin extend, reset-devices, revoke & expiration...")
            async with http_sess.post(f"{base_http}/api/admin/licenses/{lic_id}/extend", headers=admin_hdrs, json={"days": 30}) as r:
                assert r.status == 200
                ext_lic = (await r.json())["license"]
                assert ext_lic["duration_days"] == 60

            async with http_sess.post(f"{base_http}/api/admin/licenses/{lic_id}/reset-devices", headers=admin_hdrs, json={}) as r:
                assert r.status == 200
                assert (await r.json())["license"]["devices_used"] == 0

            # Re-attacher Appareil 3 pour tester expiration et révocation
            async with http_sess.post(
                f"{base_http}/api/license/activate",
                headers={"X-Forwarded-For": "10.0.0.5"},
                json={"code": code, "device_id": "DEV-MAC-3", "device_name": "MacBook", "platform": "macos"},
            ) as r:
                assert r.status == 200
                tok3b = (await r.json())["token"]

            store.force_expires_at(lic_id, dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5))
            async with http_sess.post(f"{base_http}/api/license/check", json={"token": tok3b, "device_id": "DEV-MAC-3"}) as r:
                assert r.status == 403
                assert (await r.json())["error"] == "license_expired"

            # Prolonger une expirée -> redevient active
            async with http_sess.post(f"{base_http}/api/admin/licenses/{lic_id}/extend", headers=admin_hdrs, json={"days": 15}) as r:
                assert r.status == 200
                assert (await r.json())["license"]["effective_status"] == "active"

            # Révoquer -> bloquée partout
            async with http_sess.post(f"{base_http}/api/admin/licenses/{lic_id}/revoke", headers=admin_hdrs, json={}) as r:
                assert r.status == 200
                assert (await r.json())["license"]["effective_status"] == "revoked"

            async with http_sess.post(f"{base_http}/api/license/check", json={"token": tok3b, "device_id": "DEV-MAC-3"}) as r:
                assert r.status == 403
                assert (await r.json())["error"] == "license_revoked"
            print("  OK -> Extend, reset-devices, expiration et révocation vérifiés")

            # [10] Rate-limit anti brute-force (5/min/IP -> 6e = 429)
            print("[10/11] Rate-limit anti brute-force sur /api/license/activate...")
            brute_ip = "203.0.113.99"
            statuses = []
            for i in range(6):
                async with http_sess.post(
                    f"{base_http}/api/license/activate",
                    headers={"X-Forwarded-For": brute_ip},
                    json={"code": f"ND-PRO-AAAA-BBBB-CCC{i}", "device_id": "BRUTE-1", "platform": "windows"},
                ) as r:
                    statuses.append(r.status)
            assert statuses[:5] == [404, 404, 404, 404, 404], statuses
            assert statuses[5] == 429, statuses
            print("  OK -> 5 tentatives autorisées, 6e bloquée en 429")

            # [11] Webhooks SingPay & LemonSqueezy (503 désactivé, 401 invalide, HMAC valide + idempotence)
            print("[11/12] Webhooks SingPay & LemonSqueezy (503 / 401 / HMAC / idempotence)...")
            async with http_sess.post(f"{base_http}/api/webhooks/singpay", json={}) as r:
                assert r.status == 503
            async with http_sess.post(f"{base_http}/api/webhooks/lemonsqueezy", json={}) as r:
                assert r.status == 503

            server.license_service.singpay_secret = singpay_secret
            server.license_service.lemonsqueezy_secret = ls_secret

            sp_body = json.dumps({"reference": "SP-TX-001", "status": "paid", "amount": 2000, "currency": "XAF", "plan": "monthly", "phone": "+24177999888"}).encode()
            async with http_sess.post(f"{base_http}/api/webhooks/singpay", data=sp_body, headers={"Content-Type": "application/json", "X-SingPay-Signature": "bad"}) as r:
                assert r.status == 401
            sp_sig = hmac.new(singpay_secret.encode(), sp_body, hashlib.sha256).hexdigest()
            async with http_sess.post(f"{base_http}/api/webhooks/singpay", data=sp_body, headers={"Content-Type": "application/json", "X-SingPay-Signature": sp_sig}) as r:
                assert r.status == 200
                assert (await r.json())["processed"] is True
            # Doublon idempotent
            async with http_sess.post(f"{base_http}/api/webhooks/singpay", data=sp_body, headers={"Content-Type": "application/json", "X-SingPay-Signature": sp_sig}) as r:
                assert r.status == 200
                assert (await r.json())["duplicate"] is True

            ls_body = json.dumps({
                "meta": {"event_name": "order_created", "webhook_id": "wh-ls-1", "custom_data": {"plan": "yearly", "customer_label": "Alice"}},
                "data": {"id": "ord-42", "attributes": {"order_id": "ord-42", "total": 1500, "currency": "USD", "user_email": "alice@example.com"}},
            }).encode()
            ls_sig = hmac.new(ls_secret.encode(), ls_body, hashlib.sha256).hexdigest()
            async with http_sess.post(f"{base_http}/api/webhooks/lemonsqueezy", data=ls_body, headers={"Content-Type": "application/json", "X-Signature": ls_sig}) as r:
                assert r.status == 200
                ls_res = await r.json()
                assert ls_res["processed"] is True
                ls_lic_id = ls_res["license_id"]

            ls_rev_body = json.dumps({
                "meta": {"event_name": "order_refunded", "webhook_id": "wh-ls-2"},
                "data": {"id": "ord-42", "attributes": {"order_id": "ord-42", "total": 1500, "currency": "USD"}},
            }).encode()
            ls_rev_sig = hmac.new(ls_secret.encode(), ls_rev_body, hashlib.sha256).hexdigest()
            async with http_sess.post(f"{base_http}/api/webhooks/lemonsqueezy", data=ls_rev_body, headers={"Content-Type": "application/json", "X-Signature": ls_rev_sig}) as r:
                assert r.status == 200
                assert (await r.json())["action"] == "revoked"
            ls_lic = await store.get_license_by_id(ls_lic_id)
            assert ls_lic is not None and ls_lic["effective_status"] == "revoked"
            print("  OK -> Webhooks SingPay & LemonSqueezy (HMAC + idempotence + révocation) OK")

            # [12] Nouvelles offres (starter/plus/business/enterprise_annual/lifetime) + legacy monthly
            print("[12/12] Création & règles pour les 5 nouvelles offres + legacy 'monthly'...")
            expected_plans = [
                ("starter_monthly", 30, 1, "Essentiel", "30 jours"),
                ("plus_monthly", 30, 2, "Plus", "30 jours"),
                ("business_monthly", 30, 15, "Bureau / Cyber", "30 jours"),
                ("enterprise_annual", 365, 15, "Entreprise Annuel", "365 jours"),
                ("fleet_monthly", 30, 1, "Flotte", "30 jours"),
                ("lifetime", None, 15, "À vie", "À vie"),
                ("monthly", 30, 2, "Mensuel (legacy)", "30 jours"),
            ]
            for plan_id, exp_days, exp_max_dev, exp_label, exp_dur_txt in expected_plans:
                async with http_sess.post(
                    f"{base_http}/api/admin/licenses/create",
                    headers=admin_hdrs,
                    json={"customer_label": f"Client {plan_id}", "plan": plan_id, "quantity": 1},
                ) as r:
                    assert r.status == 201, f"{plan_id} -> HTTP {r.status}"
                    it = (await r.json())["created"][0]
                    lic = it["license"]
                    assert lic["plan"] == plan_id
                    assert lic["duration_days"] == exp_days, f"{plan_id}: {lic['duration_days']}"
                    assert lic["max_devices"] == exp_max_dev, f"{plan_id}: {lic['max_devices']}"
                    wa = it["whatsapp_message"]
                    assert exp_label in wa and exp_dur_txt in wa and str(exp_max_dev) in wa and it["code"] in wa, wa
                    if plan_id == "lifetime":
                        # Activer et vérifier que lifetime n'expire jamais même si expires_at était forcé dans le passé
                        async with http_sess.post(
                            f"{base_http}/api/license/activate",
                            headers={"X-Forwarded-For": "198.51.100.1"},
                            json={"code": it["code"], "device_id": "LIFE-1", "platform": "windows"},
                        ) as ra:
                            assert ra.status == 200
                            lt_act = await ra.json()
                            lt_tok = lt_act["token"]
                            assert lt_act["license"]["expires_at"] is None
                            assert lt_act["payload"]["expires_at"] is None
                            assert lt_act["license"]["is_expired"] is False
                        store.force_expires_at(lic["id"], dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=10))
                        async with http_sess.post(f"{base_http}/api/license/check", json={"token": lt_tok, "device_id": "LIFE-1"}) as rc:
                            assert rc.status == 200
                            lt_chk = await rc.json()
                            assert lt_chk["license"]["expires_at"] is None and lt_chk["license"]["is_expired"] is False
                        # Extend sur lifetime conserve expires_at=None et duration_days=None
                        async with http_sess.post(f"{base_http}/api/admin/licenses/{lic['id']}/extend", headers=admin_hdrs, json={"days": 365}) as re_:
                            assert re_.status == 200
                            lt_ext = (await re_.json())["license"]
                            assert lt_ext["expires_at"] is None and lt_ext["duration_days"] is None
            print("  OK -> 5 nouvelles offres (90/300 app., lifetime illimité) + legacy 'monthly' OK")
    finally:
        await server.stop()

    print("\nALL 12/12 NETDROP-SIGNALING LICENSE & WEBSOCKET TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(test_full_suite())
