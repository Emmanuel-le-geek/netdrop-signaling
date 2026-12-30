"""Tests complets — Proxy Trafic TomTom Orbis + Signalements communautaires & vitesses anonymes."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from license_crypto import generate_ed25519_keypair, load_private_key_from_b64, sign_license_token  # noqa: E402
from license_db import InMemoryLicenseStore  # noqa: E402
from signaling_server import SignalingServer  # noqa: E402
from traffic_db import InMemoryTrafficStore, TRAFFIC_SCHEMA_SQL  # noqa: E402


class _FakeResp:
    def __init__(self, status: int, json_data: Any = None, body: bytes = b"", text_data: str = "") -> None:
        self.status = status
        self._json = json_data
        self._body = body
        self._text = text_data

    async def __aenter__(self) -> "_FakeResp":
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def json(self) -> Any:
        return self._json

    async def read(self) -> bytes:
        return self._body

    async def text(self) -> str:
        return self._text


class _MockTomTomSession:
    """Client aiohttp simulé pour vérifier les appels TomTom Orbis, fallbacks et caches."""

    def __init__(self, secret_key: str) -> None:
        self.secret_key = secret_key
        self.closed = False
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.force_incidents_404 = False
        self.force_tile_404 = False
        self.force_route_500_leak = False

    def get(self, url: str, params: dict[str, Any] | None = None) -> _FakeResp:
        p = dict(params or {})
        self.calls.append((url, p))

        if "calculateRoute" in url:
            if self.force_route_500_leak:
                return _FakeResp(500, text_data=f"Upstream failure for key={self.secret_key}")
            return _FakeResp(
                200,
                json_data={
                    "routes": [
                        {
                            "summary": {
                                "lengthInMeters": 4250,
                                "travelTimeInSeconds": 780,
                                "noTrafficTravelTimeInSeconds": 540,
                                "trafficDelayInSeconds": 240,
                            },
                            "legs": [
                                {
                                    "points": [
                                        {"latitude": 0.4162, "longitude": 9.4673},
                                        {"latitude": 0.4200, "longitude": 9.4700},
                                        {"latitude": 0.4250, "longitude": 9.4720},
                                        {"latitude": 0.4310, "longitude": 9.4750},
                                    ]
                                }
                            ],
                            "sections": [
                                {
                                    "sectionType": "TRAFFIC",
                                    "startPointIndex": 0,
                                    "endPointIndex": 1,
                                    "simpleCategory": "JAM",
                                    "magnitudeOfDelay": 1,
                                    "delayInSeconds": 60,
                                },
                                {
                                    "sectionType": "TRAFFIC",
                                    "startPointIndex": 1,
                                    "endPointIndex": 2,
                                    "simpleCategory": "JAM",
                                    "magnitudeOfDelay": 3,
                                    "delayInSeconds": 180,
                                },
                                {
                                    "sectionType": "TRAFFIC",
                                    "startPointIndex": 2,
                                    "endPointIndex": 3,
                                    "simpleCategory": "ROAD_CLOSURE",
                                    "magnitudeOfDelay": 4,
                                    "delayInSeconds": 0,
                                },
                            ],
                            "guidance": {
                                "instructions": [
                                    {
                                        "message": "Continuez sur Boulevard Triomphal",
                                        "maneuver": "STRAIGHT",
                                        "street": "Boulevard Triomphal",
                                        "routeOffsetInMeters": 0,
                                        "travelTimeInSeconds": 120,
                                        "point": {"latitude": 0.4162, "longitude": 9.4673},
                                    }
                                ]
                            },
                        }
                    ]
                },
            )

        if "maps/orbis/traffic/incidentDetails" in url and self.force_incidents_404:
            return _FakeResp(404, text_data="Not Found")

        if "incident" in url:
            return _FakeResp(
                200,
                json_data={
                    "incidents": [
                        {
                            "type": "Feature",
                            "geometry": {"type": "Point", "coordinates": [9.4685, 0.4192]},
                            "properties": {
                                "id": "inc-101",
                                "iconCategory": 1,
                                "delay": 320,
                                "magnitudeOfDelay": 3,
                                "from": "Carrefour Léon Mba",
                                "to": "Rond-point de la Démocratie",
                                "events": [{"description": "Accident sur la voie droite"}],
                            },
                        }
                    ]
                },
            )

        if "maps/orbis/traffic/flow/raster/tile" in url and self.force_tile_404:
            return _FakeResp(404, text_data="Not Found")

        if "tile" in url:
            return _FakeResp(200, body=b"\x89PNG\r\n\x1a\nMOCKTILE")

        return _FakeResp(404, text_data="Unknown mock URL")

    async def close(self) -> None:
        self.closed = True


async def test_ddl_and_privacy() -> None:
    print("[1/6] Audit schéma PostgreSQL trafic & anonymat strict...")
    for table in ("traffic_reports", "traffic_speed_samples"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in TRAFFIC_SCHEMA_SQL
    assert "sqlite" not in TRAFFIC_SCHEMA_SQL.lower()
    # Vérifier qu'aucune colonne d'identité n'existe dans traffic_speed_samples
    speed_block = TRAFFIC_SCHEMA_SQL.split("CREATE TABLE IF NOT EXISTS traffic_speed_samples")[1].split(");")[0]
    for forbidden in ("user_id", "device_id", "name", "email", "ip", "peer_id"):
        assert forbidden not in speed_block.lower(), f"Champ identifiant interdit dans speed_samples : {forbidden}"
    for fname in ("traffic_db.py", "traffic_service.py", "signaling_server.py"):
        src = (ROOT / fname).read_text(encoding="utf-8").lower()
        assert "sqlite3" not in src, f"sqlite3 interdit dans {fname}"
    print("  OK -> Schéma PostgreSQL conforme, vitesses strictement anonymes, zéro SQLite")


async def test_no_api_key_fallback() -> None:
    print("[2/6] Fallback propre sans TOMTOM_API_KEY...")
    server = SignalingServer(
        host="127.0.0.1",
        port=0,
        license_store=InMemoryLicenseStore(),
        traffic_store=InMemoryTrafficStore(),
        tomtom_api_key="",
    )
    await server.start()
    base = f"http://127.0.0.1:{server.bound_port}"
    try:
        async with aiohttp.ClientSession() as sess:
            async with sess.get(f"{base}/healthz") as r:
                assert r.status == 200
                data = await r.json()
                assert data["traffic_db"] is True
                assert data["traffic_enabled"] is False

            async with sess.post(
                f"{base}/api/traffic/route",
                json={"origin": [0.4162, 9.4673], "destination": [0.4310, 9.4750]},
            ) as r:
                assert r.status == 200
                data = await r.json()
                assert data["available"] is False and data["routes"] == []

            async with sess.get(f"{base}/api/traffic/incidents?bbox=9.35,0.34,9.55,0.56") as r:
                assert r.status == 200
                data = await r.json()
                assert data["available"] is False and data["incidents"] == []

            async with sess.get(f"{base}/api/traffic/tile/12/2154/2044.png") as r:
                assert r.status == 503
        print("  OK -> available:false et HTTP 503 sur tuiles sans planter")
    finally:
        await server.stop()


async def test_tomtom_proxy_cache_and_security() -> None:
    print("[3/6] Proxy TomTom Orbis (route/incidents/tile), caches, fallback & zéro fuite de clé...")
    fake_secret = "SUPER_SECRET_TOMTOM_KEY_ZZZ999"
    priv_b64, _ = generate_ed25519_keypair()
    priv_key = load_private_key_from_b64(priv_b64)
    mock_http = _MockTomTomSession(fake_secret)

    server = SignalingServer(
        host="127.0.0.1",
        port=0,
        license_store=InMemoryLicenseStore(),
        private_key_b64=priv_b64,
        traffic_store=InMemoryTrafficStore(),
        tomtom_api_key=fake_secret,
        traffic_http_client=mock_http,
        traffic_require_pro_token=True,
    )
    await server.start()
    base = f"http://127.0.0.1:{server.bound_port}"

    valid_token = sign_license_token(
        {
            "license_id": 42,
            "plan": "plus_monthly",
            "device_id": "ND-TEST-0001",
            "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)).isoformat().replace("+00:00", "Z"),
        },
        priv_key,
    )
    expired_token = sign_license_token(
        {
            "license_id": 43,
            "plan": "starter_monthly",
            "device_id": "ND-TEST-0002",
            "expires_at": (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat().replace("+00:00", "Z"),
        },
        priv_key,
    )
    pro_hdr = {"Authorization": f"Bearer {valid_token}"}

    try:
        async with aiohttp.ClientSession() as sess:
            # Contrôle d'accès Pro
            async with sess.post(
                f"{base}/api/traffic/route",
                json={"origin": [0.4162, 9.4673], "destination": [0.4310, 9.4750]},
            ) as r:
                assert r.status == 403, f"Attendu 403 sans jeton, reçu {r.status}"

            async with sess.post(
                f"{base}/api/traffic/route",
                headers={"Authorization": "Bearer forged.signature"},
                json={"origin": [0.4162, 9.4673], "destination": [0.4310, 9.4750]},
            ) as r:
                assert r.status == 401, f"Attendu 401 jeton falsifié, reçu {r.status}"

            async with sess.post(
                f"{base}/api/traffic/route",
                headers={"Authorization": f"Bearer {expired_token}"},
                json={"origin": [0.4162, 9.4673], "destination": [0.4310, 9.4750]},
            ) as r:
                assert r.status == 401, f"Attendu 401 jeton expiré, reçu {r.status}"

            # Route TomTom Orbis + normalisation + cache
            payload = {"origin": [0.4162, 9.4673], "destination": [0.4310, 9.4750], "heading": 15, "alternatives": True}
            async with sess.post(f"{base}/api/traffic/route", headers=pro_hdr, json=payload) as r:
                assert r.status == 200
                raw_txt = await r.text()
                assert fake_secret not in raw_txt, "FUITE DE CLÉ API TOMTOM !"
                assert fake_secret not in json.dumps(dict(r.headers))
                data = json.loads(raw_txt)
                assert data["available"] is True and data["cached"] is False
                route = data["routes"][0]
                assert route["geometry"]["type"] == "LineString"
                assert route["distance_m"] == 4250
                assert route["duration_s"] == 780
                assert route["free_flow_duration_s"] == 540
                assert route["traffic_delay_s"] == 240
                levels = [s["level"] for s in route["traffic_segments"]]
                assert levels == ["dense", "blocked", "closed"], f"Segments inattendus: {levels}"
                assert route["instructions"][0]["message"] == "Continuez sur Boulevard Triomphal"

            route_calls_after_first = sum(1 for u, _ in mock_http.calls if "calculateRoute" in u)
            async with sess.post(f"{base}/api/traffic/route", headers=pro_hdr, json=payload) as r:
                assert r.status == 200
                data2 = await r.json()
                assert data2["cached"] is True
            assert sum(1 for u, _ in mock_http.calls if "calculateRoute" in u) == route_calls_after_first

            # Sanitization erreur amont
            mock_http.force_route_500_leak = True
            async with sess.post(
                f"{base}/api/traffic/route",
                headers=pro_hdr,
                json={"origin": [0.45, 9.48], "destination": [0.49, 9.52]},
            ) as r:
                assert r.status == 502
                err_txt = await r.text()
                assert fake_secret not in err_txt, "FUITE DE CLÉ DANS ERREUR 502 !"
            mock_http.force_route_500_leak = False

            # Incidents TomTom v5 directs (Section J) + cache
            mock_http.force_incidents_404 = True
            async with sess.get(f"{base}/api/traffic/incidents?bbox=9.35,0.34,9.55,0.56", headers=pro_hdr) as r:
                assert r.status == 200
                raw_inc = await r.text()
                assert fake_secret not in raw_inc
                inc_data = json.loads(raw_inc)
                assert inc_data["incidents"][0]["type"] == "accident"
                assert inc_data["incidents"][0]["delay_s"] == 320
            inc_calls_1 = sum(1 for u, _ in mock_http.calls if "incident" in u)
            assert inc_calls_1 == 1  # Appel direct TomTom v5 (Section J)
            async with sess.get(f"{base}/api/traffic/incidents?bbox=9.35,0.34,9.55,0.56", headers=pro_hdr) as r:
                assert r.status == 200
                assert (await r.json())["cached"] is True
            assert sum(1 for u, _ in mock_http.calls if "incident" in u) == inc_calls_1

            # Tuiles raster dark + fallback relative0-dark sur 404 + cache HIT
            mock_http.force_tile_404 = True
            async with sess.get(f"{base}/api/traffic/tile/12/2154/2044.png", headers=pro_hdr) as r:
                assert r.status == 200
                assert r.content_type == "image/png"
                assert "max-age=90" in r.headers.get("Cache-Control", "")
                assert r.headers.get("X-Traffic-Cache") == "MISS"
                assert (await r.read()).startswith(b"\x89PNG")
            async with sess.get(f"{base}/api/traffic/tile/12/2154/2044.png", headers=pro_hdr) as r:
                assert r.status == 200
                assert r.headers.get("X-Traffic-Cache") == "HIT"

            # Rate limiting strict (route Pro max 20/min — 2 déjà consommés + 1 erreur = 3)
            got_429 = False
            for idx in range(25):
                async with sess.post(
                    f"{base}/api/traffic/route",
                    headers=pro_hdr,
                    json={"origin": [0.40 + idx * 0.002, 9.45], "destination": [0.48, 9.50]},
                ) as r:
                    if r.status == 429:
                        got_429 = True
                        break
            assert got_429, "Rate limit 429 attendu sur /api/traffic/route"

        print("  OK -> Auth Ed25519 (403/401/200), caches, fallbacks, zéro fuite de clé, rate-limit 429")
    finally:
        await server.stop()


async def test_community_reports_and_expiration() -> None:
    print("[4/6] Signalements communautaires (création, confirm, deny, expiration TTL, anti-spam)...")
    clock = [dt.datetime(2026, 12, 27, 12, 0, 0, tzinfo=dt.timezone.utc)]
    store = InMemoryTrafficStore(now_fn=lambda: clock[0])
    server = SignalingServer(
        host="127.0.0.1",
        port=0,
        license_store=InMemoryLicenseStore(),
        traffic_store=store,
        tomtom_api_key="",
    )
    await server.start()
    base = f"http://127.0.0.1:{server.bound_port}"
    try:
        async with aiohttp.ClientSession() as sess:
            # Créer accident, jam, closure
            async with sess.post(
                f"{base}/api/traffic/reports",
                json={"type": "accident", "lat": 0.418, "lng": 9.468, "heading": 90, "severity": 3, "note": "Carrefour"},
            ) as r:
                assert r.status == 201
                acc_id = (await r.json())["report"]["id"]

            async with sess.post(
                f"{base}/api/traffic/reports",
                json={"type": "jam", "lat": 0.420, "lng": 9.470, "severity": 2, "note": "Ralentissement"},
            ) as r:
                assert r.status == 201
                jam_id = (await r.json())["report"]["id"]

            async with sess.post(
                f"{base}/api/traffic/reports",
                json={"type": "closure", "lat": 0.422, "lng": 9.472, "severity": 3, "note": "Travaux"},
            ) as r:
                assert r.status == 201
                clo_id = (await r.json())["report"]["id"]

            # Vote confirm sur accident (après +10 min pour observer la prolongation)
            clock[0] += dt.timedelta(minutes=10)
            async with sess.post(f"{base}/api/traffic/reports/{acc_id}/vote", json={"vote": "confirm"}) as r:
                assert r.status == 200
                voted = await r.json()
                assert voted["status"] == "confirmed" and voted["report"]["confirmations"] == 1

            # Vérifier présence des 3 dans community
            async with sess.get(f"{base}/api/traffic/community?bbox=9.35,0.34,9.55,0.56") as r:
                assert r.status == 200
                ids = {rep["id"] for rep in (await r.json())["reports"]}
                assert {acc_id, jam_id, clo_id}.issubset(ids)

            # Votes deny -> suppression du closure (0 confirm, 2 deny => supprimé)
            async with sess.post(f"{base}/api/traffic/reports/{clo_id}/vote", json={"vote": "deny"}) as r:
                assert r.status == 200 and (await r.json())["deleted"] is False
            async with sess.post(f"{base}/api/traffic/reports/{clo_id}/vote", json={"vote": "deny"}) as r:
                assert r.status == 200
                dres = await r.json()
                assert dres["deleted"] is True and dres["status"] == "removed"

            # Expiration TTL : à T+35 min, jam (30 min) expiré mais accident (prolongé à T+70 min) actif
            clock[0] += dt.timedelta(minutes=25)  # T+35 min
            async with sess.get(f"{base}/api/traffic/community?bbox=9.35,0.34,9.55,0.56") as r:
                ids = {rep["id"] for rep in (await r.json())["reports"]}
                assert jam_id not in ids, "Le bouchon doit avoir expiré après 30 min"
                assert acc_id in ids, "L'accident confirmé doit encore être actif"
                assert clo_id not in ids, "La fermeture supprimée ne doit plus apparaître"

            # À T+80 min, accident aussi expiré
            clock[0] += dt.timedelta(minutes=45)
            async with sess.get(f"{base}/api/traffic/community?bbox=9.35,0.34,9.55,0.56") as r:
                assert (await r.json())["reports"] == []

            # Anti-spam création (> 5/min)
            got_429 = False
            for _ in range(5):
                async with sess.post(
                    f"{base}/api/traffic/reports",
                    json={"type": "hazard", "lat": 0.415, "lng": 9.465},
                ) as r:
                    if r.status == 429:
                        got_429 = True
                        break
            assert got_429, "Rate limit 429 attendu sur création de signalements"

        print("  OK -> Création, confirm, deny/suppression, TTL et anti-spam validés")
    finally:
        await server.stop()


async def test_anonymous_speed_samples() -> None:
    print("[5/6] Échantillons de vitesse anonymes, slow_cells & purge > 15 min...")
    clock = [dt.datetime(2026, 12, 27, 14, 0, 0, tzinfo=dt.timezone.utc)]
    store = InMemoryTrafficStore(now_fn=lambda: clock[0])
    server = SignalingServer(
        host="127.0.0.1",
        port=0,
        license_store=InMemoryLicenseStore(),
        traffic_store=store,
        tomtom_api_key="",
    )
    await server.start()
    base = f"http://127.0.0.1:{server.bound_port}"
    try:
        async with aiohttp.ClientSession() as sess:
            # 1 seul échantillon lent -> pas encore slow_cell
            async with sess.post(
                f"{base}/api/traffic/speed",
                json={"lat": 0.4162, "lng": 9.4673, "heading": 100, "speed_kmh": 8.0},
            ) as r:
                assert r.status == 200 and (await r.json())["accepted"] == 1
            async with sess.get(f"{base}/api/traffic/community?bbox=9.35,0.34,9.55,0.56") as r:
                assert (await r.json())["slow_cells"] == []

            # 2e échantillon lent même cellule / même cap -> slow_cell dense
            async with sess.post(
                f"{base}/api/traffic/speed",
                json={"lat": 0.4165, "lng": 9.4676, "heading": 105, "speed_kmh": 6.0},
            ) as r:
                assert r.status == 200
            # Batch rapide ailleurs (ne doit pas apparaître) + bloqué (< 5 km/h)
            async with sess.post(
                f"{base}/api/traffic/speed",
                json={
                    "samples": [
                        {"lat": 0.4301, "lng": 9.4801, "heading": 0, "speed_kmh": 45.0},
                        {"lat": 0.4302, "lng": 9.4802, "heading": 10, "speed_kmh": 50.0},
                        {"lat": 0.4401, "lng": 9.4901, "heading": 200, "speed_kmh": 2.0},
                        {"lat": 0.4402, "lng": 9.4902, "heading": 205, "speed_kmh": 4.0},
                    ]
                },
            ) as r:
                assert r.status == 200 and (await r.json())["accepted"] == 4

            async with sess.get(f"{base}/api/traffic/community?bbox=9.35,0.34,9.55,0.56") as r:
                cells = (await r.json())["slow_cells"]
                assert len(cells) == 2, f"Attendu 2 slow_cells, reçu {cells}"
                levels = {c["level"] for c in cells}
                assert levels == {"dense", "blocked"}, f"Niveaux inattendus: {levels}"

            # Avance > 15 min -> purge automatique
            clock[0] += dt.timedelta(minutes=16)
            async with sess.get(f"{base}/api/traffic/community?bbox=9.35,0.34,9.55,0.56") as r:
                assert (await r.json())["slow_cells"] == []

        print("  OK -> Aggregation slow_cells (< 12 km/h, >= 2) et purge > 15 min validées")
    finally:
        await server.stop()


async def main() -> None:
    await test_ddl_and_privacy()
    await test_no_api_key_fallback()
    await test_tomtom_proxy_cache_and_security()
    await test_community_reports_and_expiration()
    await test_anonymous_speed_samples()
    print("[6/6] Tous les tests trafic & communautaires ont réussi !")


if __name__ == "__main__":
    asyncio.run(main())
