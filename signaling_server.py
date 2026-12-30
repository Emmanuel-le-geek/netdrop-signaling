"""NetDrop — Serveur de signalisation WebSocket P2P + API Licences & Abonnements.

Architecture unifiée HTTP + WebSocket sur le même port (compatible Render gratuit) :
- Signalisation P2P 100 % sans stockage de fichiers sur WebSocket `/` (`register`,
  `presence`, `scan_nearby`, `ping`/`pong`, relais `offer`/`answer`/`candidate`/`cancel`).
- Health Check Render sur `/healthz` et `/health`.
- API publique licences : `/api/license/config`, `/activate`, `/check`, `/deactivate`.
- API Admin protégée (Bearer `ADMIN_API_KEY`) : `/api/admin/licenses*` + page web `/admin`.
- Webhooks prêts à brancher : `/api/webhooks/singpay`, `/api/webhooks/lemonsqueezy`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
from dataclasses import dataclass, field
from typing import Any, Optional

from aiohttp import WSMsgType, web

from admin_ui import ADMIN_HTML
from drop_service import DropSessionStore, register_drop_routes
from license_db import PostgresLicenseStore
from license_service import LicenseService, register_license_routes
from traffic_db import PostgresTrafficStore
from traffic_service import TrafficService, register_traffic_routes

logger = logging.getLogger("netdrop.signaling")

RELAY_TYPES = frozenset({"offer", "answer", "ice_candidate", "ice-candidate", "candidate", "cancel", "transfer_cancel", "transfer_pause", "transfer_resume"})


@dataclass
class ClientSession:
    """Session mémoire d'un appareil actuellement connecté."""

    peer_id: str
    name: str
    websocket: web.WebSocketResponse
    device_type: str = "pc"
    public_ip: str = ""
    local_subnet: str = ""
    version: str = ""
    http_port: int = 0
    watched_peers: set[str] = field(default_factory=set)


@web.middleware
async def _cors_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    if request.method == "OPTIONS" and request.path.startswith("/api/"):
        resp = web.Response(status=204)
    else:
        resp = await handler(request)
    if request.path.startswith("/api/"):
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Signature, X-SingPay-Signature, X-SingPay-Secret, X-NetDrop-Token, X-Device-Id"
    return resp


class SignalingServer:
    """Serveur unifié aiohttp (WebSocket signalisation P2P + API Licences/Admin)."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8765,
        license_store: Optional[Any] = None,
        private_key_b64: Optional[str] = None,
        admin_api_key: Optional[str] = None,
        database_url: Optional[str] = None,
        rate_limit_per_min: Optional[int] = None,
        traffic_store: Optional[Any] = None,
        tomtom_api_key: Optional[str] = None,
        traffic_http_client: Optional[Any] = None,
        traffic_require_pro_token: Optional[bool] = None,
    ) -> None:
        self.host = host
        self.port = port
        self._clients: dict[str, ClientSession] = {}
        self._app: Optional[web.Application] = None
        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self._bound_port: Optional[int] = None
        self._stop_event: Optional[asyncio.Event] = None

        eff_db_url = database_url if database_url is not None else os.environ.get("DATABASE_URL", "").strip()
        if license_store is None and eff_db_url:
            license_store = PostgresLicenseStore(eff_db_url)
        self.license_store = license_store
        self.drop_sessions = DropSessionStore()
        self.license_service = LicenseService(
            store=self.license_store,
            private_key_b64=private_key_b64,
            admin_api_key=admin_api_key,
            rate_limit_per_min=rate_limit_per_min,
        )
        if traffic_store is None and eff_db_url:
            traffic_store = PostgresTrafficStore(eff_db_url)
        self.traffic_store = traffic_store
        self.traffic_service = TrafficService(
            store=self.traffic_store,
            license_service=self.license_service,
            tomtom_api_key=tomtom_api_key,
            http_client=traffic_http_client,
            require_pro_token=traffic_require_pro_token,
        )

    @property
    def bound_port(self) -> int:
        if self._bound_port is not None:
            return self._bound_port
        return self.port

    @property
    def connected_count(self) -> int:
        return len(self._clients)

    def _build_app(self) -> web.Application:
        app = web.Application(middlewares=[_cors_middleware], client_max_size=2**20)
        app.router.add_get("/", self._handle_root)
        app.router.add_get("/healthz", self._handle_health)
        app.router.add_get("/health", self._handle_health)
        register_drop_routes(app, self)
        register_license_routes(app, self.license_service, ADMIN_HTML)
        register_traffic_routes(app, self.traffic_service)
        return app

    async def start(self) -> None:
        """Initialise la DB (si configurée) et démarre l'écoute HTTP + WebSocket."""
        if self.license_store is not None:
            try:
                await self.license_store.init_schema()
            except Exception as exc:
                logger.error("Initialisation schéma PostgreSQL échouée (la signalisation P2P reste active) : %s", exc)
        else:
            logger.warning("DATABASE_URL absent — API licences désactivée (503), signalisation P2P active.")

        if self.traffic_store is not None:
            try:
                await self.traffic_store.init_schema()
            except Exception as exc:
                logger.error("Initialisation schéma PostgreSQL trafic échouée : %s", exc)
        else:
            logger.warning("DATABASE_URL absent — signalements communautaires désactivés (503).")

        self._app = self._build_app()
        self._runner = web.AppRunner(self._app, access_log=None)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, self.host, self.port)
        await self._site.start()
        if self._site._server is not None and self._site._server.sockets:
            for sock in self._site._server.sockets:
                addr = sock.getsockname()
                if isinstance(addr, tuple) and len(addr) >= 2:
                    self._bound_port = int(addr[1])
                    break
        logger.info("Serveur NetDrop (Signalisation + Licences) démarré sur %s:%s", self.host, self.bound_port)

    async def stop(self) -> None:
        """Arrête proprement le serveur et ferme les WebSockets actifs."""
        for sess in list(self._clients.values()):
            try:
                await sess.websocket.close(code=1001, message=b"Server shutdown")
            except Exception:
                pass
        self._clients.clear()
        await self.traffic_service.close()
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
        self._site = None
        self._app = None
        logger.info("Serveur NetDrop arrêté.")

    async def serve_forever(self) -> None:
        await self.start()
        self._stop_event = asyncio.Event()
        await self._stop_event.wait()

    async def _handle_health(self, _request: web.Request) -> web.Response:
        return web.json_response(
            {
                "status": "ok",
                "service": "netdrop-signaling",
                "clients": len(self._clients),
                "license_db": self.license_store is not None,
                "traffic_db": self.traffic_store is not None,
                "traffic_enabled": self.traffic_service.has_tomtom_key,
            }
        )

    async def _handle_root(self, request: web.Request) -> web.StreamResponse:
        upgrade = request.headers.get("Upgrade", "").lower()
        if upgrade == "websocket":
            return await self._handle_ws(request)
        return await self._handle_health(request)

    @staticmethod
    async def _safe_send(ws: web.WebSocketResponse, message: dict[str, Any]) -> bool:
        try:
            if ws.closed:
                return False
            await ws.send_str(json.dumps(message, ensure_ascii=False))
            return True
        except Exception:
            return False

    @staticmethod
    def _extract_client_ip(request: web.Request) -> str:
        xff = request.headers.get("X-Forwarded-For") or request.headers.get("x-forwarded-for")
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                return first
        real_ip = request.headers.get("X-Real-IP") or request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
        return str(request.remote or "").strip()

    def _build_nearby_peers(self, session: ClientSession) -> list[dict[str, Any]]:
        nearby: list[dict[str, Any]] = []
        for other_id, other in list(self._clients.items()):
            if other_id == session.peer_id:
                continue
            same_public = bool(session.public_ip and other.public_ip and other.public_ip == session.public_ip)
            same_subnet = bool(
                session.local_subnet and other.local_subnet and other.local_subnet == session.local_subnet
            )
            if same_public or same_subnet:
                nearby.append(
                    {
                        "id": other.peer_id,
                        "name": other.name,
                        "type": other.device_type,
                        "version": other.version,
                        "http_port": other.http_port,
                        "source": "same_subnet" if same_subnet and not same_public else "same_ip",
                    }
                )
        return nearby

    async def _notify_same_ip_peers(self, public_ip: str, local_subnet: str = "") -> None:
        if not public_ip and not local_subnet:
            return
        targets = [
            s for s in list(self._clients.values())
            if (public_ip and s.public_ip == public_ip)
            or (local_subnet and s.local_subnet and s.local_subnet == local_subnet)
        ]
        if not targets:
            return
        tasks = [
            self._safe_send(
                s.websocket,
                {"type": "nearby_peers", "peers": self._build_nearby_peers(s)},
            )
            for s in targets
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

    def _build_presence_snapshot(self, watched_peers: set[str]) -> dict[str, dict[str, Any]]:
        statuses: dict[str, dict[str, Any]] = {}
        for pid in watched_peers:
            session = self._clients.get(pid)
            if session is not None:
                statuses[pid] = {
                    "online": True,
                    "name": session.name,
                    "device_type": session.device_type,
                }
            else:
                statuses[pid] = {"online": False, "name": "", "device_type": ""}
        return statuses

    async def _notify_watchers(self, peer_id: str, name: str, online: bool, device_type: str = "pc") -> None:
        event = {
            "type": "presence",
            "peer_id": peer_id,
            "name": name,
            "device_type": device_type,
            "online": online,
        }
        tasks = []
        for other_id, session in list(self._clients.items()):
            if other_id != peer_id and peer_id in session.watched_peers:
                tasks.append(self._safe_send(session.websocket, event))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=20.0, max_msg_size=2**20)
        await ws.prepare(request)
        session: Optional[ClientSession] = None
        public_ip = self._extract_client_ip(request)
        try:
            async for msg in ws:
                if msg.type == WSMsgType.BINARY:
                    await self._safe_send(
                        ws,
                        {"type": "error", "code": "invalid_format", "message": "Messages JSON texte requis."},
                    )
                    continue
                if msg.type != WSMsgType.TEXT:
                    continue

                try:
                    data = json.loads(msg.data)
                except json.JSONDecodeError:
                    await self._safe_send(
                        ws,
                        {"type": "error", "code": "invalid_json", "message": "JSON invalide."},
                    )
                    continue

                if not isinstance(data, dict):
                    continue

                msg_type = data.get("type")

                if msg_type == "ping":
                    await self._safe_send(ws, {"type": "pong"})
                    continue

                if msg_type == "register":
                    peer_id = str(data.get("peer_id") or "").strip()
                    name = str(data.get("name") or peer_id).strip()[:64]
                    raw_type = str(data.get("device_type") or "pc").strip().lower()
                    device_type = "mobile" if raw_type == "mobile" else "pc"
                    local_subnet = str(data.get("local_subnet") or "").strip()[:32]
                    version = str(data.get("version") or "").strip()[:32]
                    try:
                        http_port = int(data.get("http_port") or 0)
                    except (TypeError, ValueError):
                        http_port = 0
                    raw_peers = data.get("peers") or []
                    watched = {
                        str(p).strip()
                        for p in raw_peers
                        if isinstance(p, str) and str(p).strip() and str(p).strip() != peer_id
                    }

                    if not peer_id:
                        await self._safe_send(
                            ws,
                            {"type": "error", "code": "missing_peer_id", "message": "peer_id manquant."},
                        )
                        continue

                    old_session = self._clients.get(peer_id)
                    new_session = ClientSession(
                        peer_id=peer_id,
                        name=name or peer_id,
                        websocket=ws,
                        device_type=device_type,
                        public_ip=public_ip,
                        local_subnet=local_subnet,
                        version=version,
                        http_port=http_port,
                        watched_peers=watched,
                    )
                    self._clients[peer_id] = new_session
                    session = new_session

                    if old_session is not None and old_session.websocket is not ws:
                        try:
                            await old_session.websocket.close(code=4001, message=b"Replaced by new connection")
                        except Exception:
                            pass

                    logger.info(
                        "Enregistré: %s (%s, type=%s) — surveille %d pair(s)",
                        peer_id,
                        session.name,
                        session.device_type,
                        len(watched),
                    )

                    await self._safe_send(
                        ws,
                        {
                            "type": "registered",
                            "peer_id": peer_id,
                            "name": session.name,
                            "device_type": session.device_type,
                        },
                    )
                    await self._safe_send(
                        ws,
                        {
                            "type": "presence_snapshot",
                            "statuses": self._build_presence_snapshot(watched),
                        },
                    )
                    await self._notify_watchers(peer_id, session.name, True, session.device_type)
                    await self._notify_same_ip_peers(session.public_ip, session.local_subnet)
                    continue

                if session is None:
                    await self._safe_send(
                        ws,
                        {"type": "error", "code": "not_registered", "message": "Envoyez register d'abord."},
                    )
                    continue

                if msg_type == "update_peers":
                    raw_peers = data.get("peers") or []
                    session.watched_peers = {
                        str(p).strip()
                        for p in raw_peers
                        if isinstance(p, str) and str(p).strip() and str(p).strip() != session.peer_id
                    }
                    await self._safe_send(
                        ws,
                        {
                            "type": "presence_snapshot",
                            "statuses": self._build_presence_snapshot(session.watched_peers),
                        },
                    )
                    continue

                if msg_type == "scan_nearby":
                    await self._safe_send(
                        ws,
                        {"type": "nearby_peers", "peers": self._build_nearby_peers(session)},
                    )
                    continue

                if msg_type == "create_drop_session":
                    sess = self.drop_sessions.create_session(
                        host_peer_id=session.peer_id,
                        host_name=session.name,
                        device_type=session.device_type,
                    )
                    scheme = request.headers.get("X-Forwarded-Proto") or ("https" if request.secure else "http")
                    host_hdr = request.headers.get("Host") or f"127.0.0.1:{self.bound_port}"
                    drop_url = f"{scheme}://{host_hdr}/drop/{sess['session_id']}"
                    await self._safe_send(
                        ws,
                        {
                            "type": "drop_session_created",
                            "session_id": sess["session_id"],
                            "url": drop_url,
                            "expires_in": sess["expires_in"],
                            "expires_at": sess["expires_at"],
                        },
                    )
                    continue

                if msg_type == "join_drop_session":
                    sid = str(data.get("session_id") or "").strip()
                    paired = self.drop_sessions.pair_guest(sid, session.peer_id, session.name)
                    if paired is None:
                        await self._safe_send(
                            ws,
                            {
                                "type": "drop_session_expired",
                                "session_id": sid,
                                "message": "Session expirée ou introuvable.",
                            },
                        )
                        continue
                    await self._safe_send(
                        ws,
                        {
                            "type": "drop_session_paired",
                            "session_id": paired["session_id"],
                            "host_peer_id": paired["host_peer_id"],
                            "host_name": paired["host_name"],
                            "device_type": paired["device_type"],
                        },
                    )
                    host_sess = self._clients.get(paired["host_peer_id"])
                    if host_sess is not None:
                        await self._safe_send(
                            host_sess.websocket,
                            {
                                "type": "drop_peer_joined",
                                "session_id": paired["session_id"],
                                "peer_id": session.peer_id,
                                "name": session.name,
                                "device_type": session.device_type,
                            },
                        )
                    continue

                if msg_type == "update_name":
                    new_name = str(data.get("name") or session.peer_id).strip()[:64]
                    if new_name and new_name != session.name:
                        session.name = new_name
                        await self._notify_watchers(session.peer_id, session.name, True, session.device_type)
                        await self._notify_same_ip_peers(session.public_ip, session.local_subnet)
                    continue

                if msg_type in RELAY_TYPES:
                    target_id = str(data.get("to") or "").strip()
                    transfer_id = str(data.get("transfer_id") or "")
                    if not target_id:
                        await self._safe_send(
                            ws,
                            {
                                "type": "error",
                                "code": "missing_target",
                                "transfer_id": transfer_id,
                                "message": "Destinataire 'to' manquant.",
                            },
                        )
                        continue

                    target = self._clients.get(target_id)
                    if target is None:
                        await self._safe_send(
                            ws,
                            {
                                "type": "error",
                                "code": "peer_offline",
                                "to": target_id,
                                "transfer_id": transfer_id,
                                "message": f"Le PC {target_id} est hors ligne.",
                            },
                        )
                        continue

                    relay_msg = {
                        "type": msg_type,
                        "from": session.peer_id,
                        "from_name": session.name,
                        "to": target_id,
                        "transfer_id": transfer_id,
                        "payload": data.get("payload"),
                    }
                    if "bytes_received" in data:
                        relay_msg["bytes_received"] = data.get("bytes_received")
                    if "file_index" in data:
                        relay_msg["file_index"] = data.get("file_index")
                    if "request_offset" in data:
                        relay_msg["request_offset"] = bool(data.get("request_offset"))
                    sent = await self._safe_send(target.websocket, relay_msg)
                    if not sent:
                        await self._safe_send(
                            ws,
                            {
                                "type": "error",
                                "code": "peer_offline",
                                "to": target_id,
                                "transfer_id": transfer_id,
                                "message": f"Impossible de joindre {target_id}.",
                            },
                        )
                    continue
        except Exception as exc:
            logger.debug("Connexion terminée avec exception (%s): %s", session.peer_id if session else "anon", exc)
        finally:
            if session is not None:
                active = self._clients.get(session.peer_id)
                if active is session:
                    del self._clients[session.peer_id]
                    logger.info("Déconnecté: %s (%s)", session.peer_id, session.name)
                    await self._notify_watchers(session.peer_id, session.name, False, session.device_type)
                    await self._notify_same_ip_peers(session.public_ip, session.local_subnet)
        return ws


def parse_args() -> argparse.Namespace:
    default_host = os.environ.get("NETDROP_HOST") or "0.0.0.0"
    default_port = int(os.environ.get("PORT") or os.environ.get("NETDROP_PORT") or "8765")
    parser = argparse.ArgumentParser(
        description="NetDrop — Serveur de signalisation WebSocket P2P & Licences"
    )
    parser.add_argument("--host", default=default_host, help=f"Adresse d'écoute (défaut: {default_host})")
    parser.add_argument("--port", type=int, default=default_port, help=f"Port d'écoute (défaut: {default_port})")
    parser.add_argument("--debug", action="store_true", help="Active les logs détaillés")
    return parser.parse_args()


async def _run_cli(host: str, port: int) -> None:
    server = SignalingServer(host=host, port=port)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    await server.start()
    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(_run_cli(args.host, args.port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
