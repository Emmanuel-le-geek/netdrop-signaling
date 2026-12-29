"""Tests automatisés — Sessions /drop/{session_id} iPhone/Safari & radar Proximité."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from signaling_server import SignalingServer  # noqa: E402


async def _run_tests() -> None:
    srv = SignalingServer(host="127.0.0.1", port=0)
    await srv.start()
    base_http = f"http://127.0.0.1:{srv.bound_port}"
    base_ws = f"ws://127.0.0.1:{srv.bound_port}/"

    try:
        async with aiohttp.ClientSession() as http:
            # 1) Page /drop, manifest PWA, icône SVG
            async with http.get(f"{base_http}/drop") as r:
                assert r.status == 200
                html = await r.text()
                assert "Choisir photos, vidéos ou fichiers" in html
                assert "bufferedAmountLowThreshold" in html
                assert "file.slice(" in html
                assert "apple-mobile-web-app-capable" in html
                assert "cdn." not in html.lower()
                assert " IA " not in html and "intelligence artificielle" not in html.lower()
            async with http.get(f"{base_http}/drop-manifest.json") as r:
                assert r.status == 200
                mf = await r.json()
                assert mf["name"] == "NetDrop" and mf["display"] == "standalone"
            async with http.get(f"{base_http}/drop-icon.svg") as r:
                assert r.status == 200
                assert "<svg" in await r.text()
            print("[OK] Pages /drop, manifest PWA et icône SVG valides")

            # 2) Création de session via API HTTP + vérification GET + 404/410
            async with http.post(
                f"{base_http}/api/drop/session",
                json={"host_peer_id": "ND-AND-1111", "host_name": "Samsung S24", "device_type": "mobile"},
            ) as r:
                assert r.status == 201
                created = await r.json()
                assert created["ok"] is True and created["session_id"]
                assert "/drop/" in created["url"]
                http_sid = created["session_id"]
            async with http.get(f"{base_http}/api/drop/session/{http_sid}") as r:
                assert r.status == 200
                info = await r.json()
                assert info["host_peer_id"] == "ND-AND-1111" and info["host_online"] is False
            async with http.get(f"{base_http}/api/drop/session/inconnue99") as r:
                assert r.status == 404
            async with http.get(f"{base_http}/drop/{http_sid}") as r:
                assert r.status == 200
                assert http_sid in await r.text()
            print("[OK] API /api/drop/session création, lecture et 404 valides")

            # 3) Appairage WebSocket complet + proximité même IP + relais bidirectionnel + expiration
            async with http.ws_connect(base_ws) as ws_host, http.ws_connect(base_ws) as ws_iphone:
                await ws_host.send_json({
                    "type": "register",
                    "peer_id": "ND-AND-HOST",
                    "name": "Galaxy A55",
                    "device_type": "mobile",
                    "local_subnet": "192.168.43.0/24",
                    "peers": [],
                })
                reg_h = await ws_host.receive_json()
                assert reg_h["type"] == "registered"
                _snap_h = await ws_host.receive_json()
                _nb_h = await ws_host.receive_json()

                await ws_host.send_json({"type": "create_drop_session"})
                dsc = await ws_host.receive_json()
                assert dsc["type"] == "drop_session_created"
                sid = dsc["session_id"]
                assert f"/drop/{sid}" in dsc["url"]

                await ws_iphone.send_json({
                    "type": "register",
                    "peer_id": "ND-WEB-IOS1",
                    "name": "iPhone (Safari)",
                    "device_type": "mobile",
                    "peers": [],
                })
                reg_i = await ws_iphone.receive_json()
                assert reg_i["type"] == "registered"
                _snap_i = await ws_iphone.receive_json()
                nb_i = await ws_iphone.receive_json()
                assert nb_i["type"] == "nearby_peers"
                assert any(p["id"] == "ND-AND-HOST" for p in nb_i["peers"]), nb_i

                # Host reçoit la mise à jour Proximité avec iPhone (Safari)
                nb_h2 = await ws_host.receive_json()
                assert nb_h2["type"] == "nearby_peers"
                assert any(p["id"] == "ND-WEB-IOS1" and p["name"] == "iPhone (Safari)" for p in nb_h2["peers"]), nb_h2

                # iPhone rejoint la session QR
                await ws_iphone.send_json({"type": "join_drop_session", "session_id": sid})
                paired = await ws_iphone.receive_json()
                assert paired["type"] == "drop_session_paired"
                assert paired["host_peer_id"] == "ND-AND-HOST"

                joined = await ws_host.receive_json()
                assert joined["type"] == "drop_peer_joined"
                assert joined["peer_id"] == "ND-WEB-IOS1" and joined["name"] == "iPhone (Safari)"
                print("[OK] Appairage QR /drop/{id} + radar À proximité (même Wi-Fi) valides")

                # Relais bidirectionnel offer / answer / ice-candidate / cancel
                await ws_iphone.send_json({
                    "type": "offer", "to": "ND-AND-HOST", "transfer_id": "t_up_1",
                    "payload": {"sdp": "v=0 offer", "type": "offer"},
                })
                got_off = await ws_host.receive_json()
                assert got_off["type"] == "offer" and got_off["from"] == "ND-WEB-IOS1"

                await ws_host.send_json({
                    "type": "answer", "to": "ND-WEB-IOS1", "transfer_id": "t_up_1",
                    "payload": {"sdp": "v=0 answer", "type": "answer"},
                })
                got_ans = await ws_iphone.receive_json()
                assert got_ans["type"] == "answer" and got_ans["from"] == "ND-AND-HOST"

                await ws_iphone.send_json({
                    "type": "ice-candidate", "to": "ND-AND-HOST", "transfer_id": "t_up_1",
                    "payload": {"candidate": "candidate:1 1 udp 1 192.168.1.5 5000 typ host"},
                })
                got_ice = await ws_host.receive_json()
                assert got_ice["type"] == "ice-candidate"

                await ws_host.send_json({"type": "cancel", "to": "ND-WEB-IOS1", "transfer_id": "t_up_1"})
                got_cancel = await ws_iphone.receive_json()
                assert got_cancel["type"] == "cancel"
                print("[OK] Relais WebRTC bidirectionnel (offer/answer/ice-candidate/cancel) valide")

                # Expiration de session
                srv.drop_sessions.expire_now_for_test(sid)
                async with http.get(f"{base_http}/api/drop/session/{sid}") as r:
                    assert r.status == 410
                await ws_iphone.send_json({"type": "join_drop_session", "session_id": sid})
                exp_msg = await ws_iphone.receive_json()
                assert exp_msg["type"] == "drop_session_expired"
                print("[OK] Expiration de session (HTTP 410 + WS drop_session_expired) valide")
    finally:
        await srv.stop()


if __name__ == "__main__":
    asyncio.run(_run_tests())
    print("\nALL DROP SESSION TESTS PASSED!")
