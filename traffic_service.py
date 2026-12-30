"""NetDrop — Proxy Trafic temps réel TomTom Orbis Maps + Signalements communautaires.

- Ne divulgue JAMAIS `TOMTOM_API_KEY` au client (réponses, en-têtes, logs, erreurs).
- Si `TOMTOM_API_KEY` est absent, les endpoints TomTom renvoient proprement
  `available: false` (ou `503` sur les tuiles PNG) sans faire planter le serveur.
- Cache mémoire LRU + TTL court pour économiser le quota gratuit TomTom :
  * itinéraire : 75 s (clé arrondie ~100 m)
  * incidents  : 120 s
  * tuiles     : 90 s (max 256 tuiles)
- Protection par jeton Ed25519 Pro (optionnelle via `TRAFFIC_REQUIRE_PRO_TOKEN=1`)
  et rate limiting strict par IP / appareil (`429`).
"""

from __future__ import annotations

import collections
import datetime as dt
import logging
import math
import os
import time
from typing import Any, Callable, Optional
from urllib.parse import quote

import aiohttp
from aiohttp import web

from license_crypto import verify_license_token
from license_db import PLAN_TRAFFIC_POLICY
from license_service import IpRateLimiter, extract_http_client_ip
from traffic_db import TrafficStoreError

logger = logging.getLogger("netdrop.traffic.service")

ROUTE_CACHE_TTL_S = 75.0
INCIDENTS_CACHE_TTL_S = 150.0
TILE_CACHE_TTL_S = 90.0
TILE_CACHE_MAX_ENTRIES = 256
TRAFFIC_LOCK_TTL_SECONDS = 600  # 10 minutes
TRIAL_FREE_DAILY_ROUTE_QUOTA = 8
INCIDENTS_GRID_DEG = 0.05
DEFAULT_FREE_TIER_SOFT_LIMIT_PCT = 80.0
DEFAULT_FREE_TIER_DAILY_BUDGET = 2500
DEFAULT_FREE_TIER_DAILY_TILE_BUDGET = 6000

TRAFFIC_SEGMENT_COLORS: dict[str, str] = {
    "free": "#10B981",
    "dense": "#F59E0B",
    "blocked": "#EF4444",
    "closed": "#7F1D1D",
}

ORBIS_ROUTING_BASE = "https://api.tomtom.com/maps/orbis/routing/calculateRoute"
TOMTOM_INCIDENTS_V5_URL = "https://api.tomtom.com/traffic/services/5/incidentDetails"
LEGACY_INCIDENTS_URL = TOMTOM_INCIDENTS_V5_URL
LEGACY_ROUTING_BASE = "https://api.tomtom.com/routing/1/calculateRoute"
INCIDENTS_FIELDS = "{incidents{type,geometry{type,coordinates},properties{id,iconCategory,magnitudeOfDelay,events{description,code},from,to,length,delay}}}"
INCIDENTS_MAX_BBOX_AREA_KM2 = 8000.0
INCIDENTS_4XX_COOLDOWN_S = 300.0
ORBIS_TILE_URL = "https://api.tomtom.com/maps/orbis/traffic/flow/raster/tile"
LEGACY_TILE_URL = "https://api.tomtom.com/traffic/map/4/tile/flow/relative0-dark"

INCIDENT_ICON_CATEGORY_MAP: dict[int, str] = {
    1: "accident",
    2: "hazard",
    3: "hazard",
    4: "hazard",
    5: "hazard",
    6: "jam",
    7: "closure",
    8: "closure",
    9: "roadworks",
    10: "hazard",
    11: "hazard",
    14: "hazard",
}


class TTLCache:
    """Cache LRU borné en mémoire avec expiration TTL."""

    def __init__(self, max_entries: int = 512, now_fn: Optional[Callable[[], float]] = None) -> None:
        self.max_entries = max(1, int(max_entries))
        self._now_fn = now_fn or time.monotonic
        self._items: collections.OrderedDict[str, tuple[float, Any]] = collections.OrderedDict()

    def get(self, key: str) -> Any:
        entry = self._items.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if self._now_fn() >= expires_at:
            self._items.pop(key, None)
            return None
        self._items.move_to_end(key)
        return value

    def set(self, key: str, value: Any, ttl_seconds: float) -> None:
        if ttl_seconds <= 0:
            return
        now = self._now_fn()
        self._items[key] = (now + ttl_seconds, value)
        self._items.move_to_end(key)
        while len(self._items) > self.max_entries:
            self._items.popitem(last=False)

    def clear(self) -> None:
        self._items.clear()


def _sanitize_secret(text: str, secret: str) -> str:
    msg = str(text or "")
    if secret and secret in msg:
        return msg.replace(secret, "[REDACTED]")
    return msg


def _parse_iso_utc(raw: Any) -> Optional[dt.datetime]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def estimate_bbox_area_km2(min_lon: float, min_lat: float, max_lon: float, max_lat: float) -> float:
    """Estime la surface approximative d'une bbox EPSG:4326 en km²."""
    height_km = abs(max_lat - min_lat) * 111.32
    mid_lat = (min_lat + max_lat) / 2.0
    width_km = abs(max_lon - min_lon) * 111.32 * max(0.0, math.cos(math.radians(mid_lat)))
    return height_km * width_km


def snap_bbox_to_grid(
    min_lon: float,
    min_lat: float,
    max_lon: float,
    max_lat: float,
    grid_deg: float = INCIDENTS_GRID_DEG,
) -> tuple[str, tuple[float, float, float, float]]:
    """Arrondit une bbox vers une grille géographique stable pour partager le cache TomTom entre utilisateurs."""
    for step in (float(grid_deg), 0.02):
        if step <= 0:
            continue
        gmin_lon = max(-180.0, math.floor(min_lon / step) * step)
        gmin_lat = max(-90.0, math.floor(min_lat / step) * step)
        gmax_lon = min(180.0, math.ceil(max_lon / step) * step)
        gmax_lat = min(90.0, math.ceil(max_lat / step) * step)
        if gmax_lon <= gmin_lon:
            gmax_lon = min(180.0, gmin_lon + step)
        if gmax_lat <= gmin_lat:
            gmax_lat = min(90.0, gmin_lat + step)
        if estimate_bbox_area_km2(gmin_lon, gmin_lat, gmax_lon, gmax_lat) <= INCIDENTS_MAX_BBOX_AREA_KM2:
            key = f"g:{gmin_lon:.3f},{gmin_lat:.3f},{gmax_lon:.3f},{gmax_lat:.3f}"
            return key, (gmin_lon, gmin_lat, gmax_lon, gmax_lat)
    key = f"g:{min_lon:.3f},{min_lat:.3f},{max_lon:.3f},{max_lat:.3f}"
    return key, (min_lon, min_lat, max_lon, max_lat)


def _is_degenerate_zero_bbox(min_lon: float, min_lat: float, max_lon: float, max_lat: float) -> bool:
    mid_lon = (min_lon + max_lon) / 2.0
    mid_lat = (min_lat + max_lat) / 2.0
    return (abs(mid_lon) < 1e-5 and abs(mid_lat) < 1e-5) or (
        abs(min_lon) < 1e-6 and abs(min_lat) < 1e-6 and abs(max_lon) < 1e-6 and abs(max_lat) < 1e-6
    )


def _parse_bbox(raw: str) -> tuple[float, float, float, float]:
    parts = [p.strip() for p in str(raw or "").split(",")]
    if len(parts) != 4:
        raise TrafficStoreError("invalid_bbox", "Paramètre bbox invalide (attendu : minLon,minLat,maxLon,maxLat).", 400)
    try:
        min_lon, min_lat, max_lon, max_lat = (float(p) for p in parts)
    except ValueError as exc:
        raise TrafficStoreError("invalid_bbox", "Valeurs numériques bbox invalides.", 400) from exc
    if not all(math.isfinite(v) for v in (min_lon, min_lat, max_lon, max_lat)):
        raise TrafficStoreError("invalid_bbox", "Coordonnées bbox non finies (NaN/Inf).", 400)
    if not (-180.0 <= min_lon < max_lon <= 180.0) or not (-90.0 <= min_lat < max_lat <= 90.0):
        raise TrafficStoreError("invalid_bbox", "Limites bbox hors plage ou inversées.", 400)
    if _is_degenerate_zero_bbox(min_lon, min_lat, max_lon, max_lat):
        raise TrafficStoreError("invalid_bbox", "Coordonnées bbox (0,0) invalides.", 400)
    if (max_lon - min_lon) > 10.0 or (max_lat - min_lat) > 10.0:
        raise TrafficStoreError("bbox_too_large", "Zone bbox trop vaste (max 10°).", 400)
    return min_lon, min_lat, max_lon, max_lat


def validate_incidents_bbox(raw: str) -> tuple[float, float, float, float]:
    """Valide une bbox TomTom Incident Details v5 (ordre minLon,minLat,maxLon,maxLat et <= 8 000 km²)."""
    min_lon, min_lat, max_lon, max_lat = _parse_bbox(raw)
    area_km2 = estimate_bbox_area_km2(min_lon, min_lat, max_lon, max_lat)
    if area_km2 > INCIDENTS_MAX_BBOX_AREA_KM2:
        raise TrafficStoreError(
            "bbox_too_large",
            f"Surface bbox trop vaste ({area_km2:.0f} km² > {INCIDENTS_MAX_BBOX_AREA_KM2:.0f} km²).",
            400,
        )
    return min_lon, min_lat, max_lon, max_lat


def build_tomtom_incidents_url(
    min_lon: float,
    min_lat: float,
    max_lon: float,
    max_lat: float,
    api_key: str,
    *,
    language: str = "fr-FR",
    time_validity_filter: str = "present",
) -> str:
    """Construit l'URL officielle TomTom Traffic Incident Details v5 strictement encodée."""
    clean_key = str(api_key or "").strip()
    if not clean_key:
        raise ValueError("Clé API TomTom vide.")
    vals = (float(min_lon), float(min_lat), float(max_lon), float(max_lat))
    if not all(math.isfinite(v) for v in vals):
        raise ValueError("Coordonnées bbox non finies.")
    mn_lon, mn_lat, mx_lon, mx_lat = vals
    if not (-180.0 <= mn_lon < mx_lon <= 180.0) or not (-90.0 <= mn_lat < mx_lat <= 90.0):
        raise ValueError("Ordre bbox invalide (attendu : minLon,minLat,maxLon,maxLat).")
    if _is_degenerate_zero_bbox(mn_lon, mn_lat, mx_lon, mx_lat):
        raise ValueError("Coordonnées bbox (0,0) invalides.")
    area_km2 = estimate_bbox_area_km2(mn_lon, mn_lat, mx_lon, mx_lat)
    if area_km2 > INCIDENTS_MAX_BBOX_AREA_KM2:
        raise ValueError(f"Surface bbox trop vaste ({area_km2:.0f} km² > {INCIDENTS_MAX_BBOX_AREA_KM2:.0f} km²).")
    bbox_str = f"{mn_lon:.6f},{mn_lat:.6f},{mx_lon:.6f},{mx_lat:.6f}"
    return (
        f"{TOMTOM_INCIDENTS_V5_URL}"
        f"?bbox={quote(bbox_str, safe=',')}"
        f"&fields={quote(INCIDENTS_FIELDS, safe='')}"
        f"&language={quote(language, safe='-')}"
        f"&timeValidityFilter={quote(time_validity_filter, safe='')}"
        f"&key={quote(clean_key, safe='')}"
    )


def _extract_coord_pair(raw: Any, label: str) -> tuple[float, float]:
    if isinstance(raw, (list, tuple)) and len(raw) == 2:
        try:
            lat, lng = float(raw[0]), float(raw[1])
        except (TypeError, ValueError) as exc:
            raise TrafficStoreError("invalid_coords", f"Coordonnées {label} invalides.", 400) from exc
    elif isinstance(raw, dict) and "lat" in raw and ("lng" in raw or "lon" in raw):
        try:
            lat = float(raw["lat"])
            lng = float(raw["lng"] if "lng" in raw else raw["lon"])
        except (TypeError, ValueError) as exc:
            raise TrafficStoreError("invalid_coords", f"Coordonnées {label} invalides.", 400) from exc
    else:
        raise TrafficStoreError("invalid_coords", f"Coordonnées {label} manquantes ([lat, lng]).", 400)
    if not (-90.0 <= lat <= 90.0) or not (-180.0 <= lng <= 180.0):
        raise TrafficStoreError("invalid_coords", f"Coordonnées {label} hors plage.", 400)
    return lat, lng


def _classify_traffic_section(sec: dict[str, Any]) -> tuple[str, int, int]:
    simple_cat = str(sec.get("simpleCategory") or "").upper()
    magnitude = int(sec.get("magnitudeOfDelay") or 0)
    delay_s = int(sec.get("delayInSeconds") or 0)
    if simple_cat == "ROAD_CLOSURE" or magnitude >= 4:
        return "closed", max(magnitude, 4), delay_s
    if magnitude >= 3 or (simple_cat == "JAM" and delay_s >= 180):
        return "blocked", magnitude, delay_s
    if magnitude >= 1 or simple_cat == "JAM" or delay_s >= 30:
        return "dense", max(magnitude, 1), delay_s
    return "free", magnitude, delay_s


def _normalize_tomtom_routes(data: dict[str, Any]) -> list[dict[str, Any]]:
    routes_out: list[dict[str, Any]] = []
    for route in data.get("routes") or []:
        if not isinstance(route, dict):
            continue
        summary = route.get("summary") or {}
        legs = route.get("legs") or []
        coords: list[list[float]] = []
        for leg in legs:
            for pt in leg.get("points") or []:
                lat = pt.get("latitude")
                lng = pt.get("longitude")
                if lat is not None and lng is not None:
                    coords.append([round(float(lng), 6), round(float(lat), 6)])

        distance_m = int(round(float(summary.get("lengthInMeters") or 0)))
        duration_s = int(round(float(summary.get("travelTimeInSeconds") or 0)))
        traffic_delay_s = int(round(float(summary.get("trafficDelayInSeconds") or 0)))
        no_traffic_raw = summary.get("noTrafficTravelTimeInSeconds")
        if no_traffic_raw is not None:
            free_flow_s = int(round(float(no_traffic_raw)))
        else:
            free_flow_s = max(0, duration_s - traffic_delay_s)

        segments: list[dict[str, Any]] = []
        for sec in route.get("sections") or []:
            if not isinstance(sec, dict):
                continue
            sec_type = str(sec.get("sectionType") or "").upper()
            if sec_type and sec_type != "TRAFFIC":
                continue
            start_idx = int(sec.get("startPointIndex") or 0)
            end_idx = int(sec.get("endPointIndex") or 0)
            if end_idx <= start_idx or start_idx >= len(coords):
                continue
            end_idx = min(end_idx, len(coords) - 1)
            level, magnitude, seg_delay = _classify_traffic_section(sec)
            segments.append(
                {
                    "start_index": start_idx,
                    "end_index": end_idx,
                    "level": level,
                    "color": TRAFFIC_SEGMENT_COLORS[level],
                    "magnitude": magnitude,
                    "delay_s": seg_delay,
                    "geometry": {
                        "type": "LineString",
                        "coordinates": coords[start_idx : end_idx + 1],
                    },
                }
            )

        instructions: list[dict[str, Any]] = []
        guidance = route.get("guidance") or {}
        for ins in guidance.get("instructions") or []:
            if not isinstance(ins, dict):
                continue
            pt = ins.get("point") or {}
            pt_out = None
            if pt.get("latitude") is not None and pt.get("longitude") is not None:
                pt_out = [round(float(pt["longitude"]), 6), round(float(pt["latitude"]), 6)]
            instructions.append(
                {
                    "message": str(ins.get("message") or ins.get("street") or "").strip(),
                    "maneuver": str(ins.get("maneuver") or "").strip(),
                    "street": str(ins.get("street") or "").strip(),
                    "distance_m": int(round(float(ins.get("routeOffsetInMeters") or 0))),
                    "travel_time_s": int(round(float(ins.get("travelTimeInSeconds") or 0))),
                    "point": pt_out,
                }
            )

        routes_out.append(
            {
                "geometry": {"type": "LineString", "coordinates": coords},
                "distance_m": distance_m,
                "duration_s": duration_s,
                "free_flow_duration_s": free_flow_s,
                "traffic_delay_s": traffic_delay_s,
                "traffic_segments": segments,
                "instructions": instructions,
            }
        )
    return routes_out


def _normalize_tomtom_incidents(data: dict[str, Any]) -> list[dict[str, Any]]:
    incidents_out: list[dict[str, Any]] = []
    for inc in data.get("incidents") or []:
        if not isinstance(inc, dict):
            continue
        props = inc.get("properties") or {}
        geom = inc.get("geometry") or {}
        icon_cat = int(props.get("iconCategory") or 0)
        inc_type = INCIDENT_ICON_CATEGORY_MAP.get(icon_cat, "other")

        desc = ""
        events = props.get("events") or []
        if events and isinstance(events[0], dict):
            desc = str(events[0].get("description") or "").strip()
        if not desc:
            desc = str(props.get("description") or "").strip()

        coords_raw = geom.get("coordinates")
        geom_type = str(geom.get("type") or "")
        point: Optional[list[float]] = None
        if geom_type == "Point" and isinstance(coords_raw, list) and len(coords_raw) >= 2:
            point = [round(float(coords_raw[0]), 6), round(float(coords_raw[1]), 6)]
        elif geom_type == "LineString" and isinstance(coords_raw, list) and coords_raw:
            mid = coords_raw[len(coords_raw) // 2]
            if isinstance(mid, list) and len(mid) >= 2:
                point = [round(float(mid[0]), 6), round(float(mid[1]), 6)]

        incidents_out.append(
            {
                "id": str(props.get("id") or inc.get("id") or ""),
                "type": inc_type,
                "icon_category": icon_cat,
                "description": desc,
                "from": str(props.get("from") or "").strip(),
                "to": str(props.get("to") or "").strip(),
                "delay_s": int(round(float(props.get("delay") or 0))),
                "length_m": int(round(float(props.get("length") or 0))),
                "magnitude": int(props.get("magnitudeOfDelay") or 0),
                "coordinates": point,
                "geometry": geom if geom_type else None,
            }
        )
    return incidents_out


class TrafficService:
    """Service HTTP proxy TomTom Orbis + gestion des signalements communautaires."""

    def __init__(
        self,
        store: Optional[Any] = None,
        license_service: Optional[Any] = None,
        tomtom_api_key: Optional[str] = None,
        http_client: Optional[aiohttp.ClientSession] = None,
        require_pro_token: Optional[bool] = None,
        now_fn: Optional[Callable[[], float]] = None,
        free_tier_soft_limit_pct: Optional[float] = None,
        free_tier_daily_budget: Optional[int] = None,
        free_tier_daily_tile_budget: Optional[int] = None,
    ) -> None:
        self.store = store
        self.license_service = license_service
        self._tomtom_api_key = (
            str(tomtom_api_key).strip()
            if tomtom_api_key is not None
            else os.environ.get("TOMTOM_API_KEY", "").strip()
        )
        if require_pro_token is None:
            env_req = os.environ.get("TRAFFIC_REQUIRE_PRO_TOKEN", "0").strip().lower()
            self.require_pro_token = env_req in ("1", "true", "yes", "on")
        else:
            self.require_pro_token = bool(require_pro_token)

        if free_tier_soft_limit_pct is None:
            try:
                self.free_tier_soft_limit_pct = float(
                    os.environ.get("TOMTOM_FREE_TIER_SOFT_LIMIT_PCT", str(DEFAULT_FREE_TIER_SOFT_LIMIT_PCT))
                )
            except ValueError:
                self.free_tier_soft_limit_pct = DEFAULT_FREE_TIER_SOFT_LIMIT_PCT
        else:
            self.free_tier_soft_limit_pct = float(free_tier_soft_limit_pct)

        if free_tier_daily_budget is None:
            try:
                self.free_tier_daily_budget = max(
                    1, int(os.environ.get("TOMTOM_FREE_TIER_DAILY_BUDGET", str(DEFAULT_FREE_TIER_DAILY_BUDGET)))
                )
            except ValueError:
                self.free_tier_daily_budget = DEFAULT_FREE_TIER_DAILY_BUDGET
        else:
            self.free_tier_daily_budget = max(1, int(free_tier_daily_budget))

        if free_tier_daily_tile_budget is None:
            try:
                self.free_tier_daily_tile_budget = max(
                    1, int(os.environ.get("TOMTOM_FREE_TIER_DAILY_TILE_BUDGET", str(DEFAULT_FREE_TIER_DAILY_TILE_BUDGET)))
                )
            except ValueError:
                self.free_tier_daily_tile_budget = DEFAULT_FREE_TIER_DAILY_TILE_BUDGET
        else:
            self.free_tier_daily_tile_budget = max(1, int(free_tier_daily_tile_budget))

        self._external_http_client = http_client is not None
        self._http_client = http_client

        self._route_cache = TTLCache(max_entries=256, now_fn=now_fn)
        self._incidents_cache = TTLCache(max_entries=128, now_fn=now_fn)
        self._tile_cache = TTLCache(max_entries=TILE_CACHE_MAX_ENTRIES, now_fn=now_fn)
        self._clock_now = now_fn or time.time
        self._mono_now = now_fn or time.monotonic
        self._incidents_paused_until: float = 0.0
        self._mem_usage_daily: dict[tuple[str, str], int] = {}
        self._mem_traffic_locks: dict[int, tuple[str, float]] = {}
        self._tomtom_calls_day: str = ""
        self._tomtom_calls_count: int = 0
        self._tomtom_tile_calls_count: int = 0

        # Rate limiters stricts pour préserver le quota gratuit TomTom et éviter le spam
        self._route_limiter_pro = IpRateLimiter(max_requests=20, window_seconds=60)
        self._route_limiter_ip = IpRateLimiter(max_requests=8, window_seconds=60)
        self._incidents_limiter_pro = IpRateLimiter(max_requests=20, window_seconds=60)
        self._incidents_limiter_ip = IpRateLimiter(max_requests=8, window_seconds=60)
        self._tile_limiter_pro = IpRateLimiter(max_requests=180, window_seconds=60)
        self._tile_limiter_ip = IpRateLimiter(max_requests=90, window_seconds=60)
        self._report_write_limiter = IpRateLimiter(max_requests=5, window_seconds=60)
        self._vote_limiter = IpRateLimiter(max_requests=15, window_seconds=60)
        self._speed_limiter = IpRateLimiter(max_requests=30, window_seconds=60)
        self._community_read_limiter = IpRateLimiter(max_requests=30, window_seconds=60)

    @property
    def has_tomtom_key(self) -> bool:
        return bool(self._tomtom_api_key)

    def _today_utc_str(self) -> str:
        return dt.datetime.now(dt.timezone.utc).date().isoformat()

    def _record_tomtom_upstream_call(self, count: int = 1, kind: str = "non_tile") -> int:
        today = self._today_utc_str()
        if self._tomtom_calls_day != today:
            self._tomtom_calls_day = today
            self._tomtom_calls_count = 0
            self._tomtom_tile_calls_count = 0
        inc = max(0, int(count))
        if kind == "tile":
            self._tomtom_tile_calls_count += inc
            return self._tomtom_tile_calls_count
        self._tomtom_calls_count += inc
        return self._tomtom_calls_count

    def get_tomtom_quota_status(self) -> dict[str, Any]:
        today = self._today_utc_str()
        used = self._tomtom_calls_count if self._tomtom_calls_day == today else 0
        tile_used = self._tomtom_tile_calls_count if self._tomtom_calls_day == today else 0
        pct = (used / float(self.free_tier_daily_budget)) * 100.0 if self.free_tier_daily_budget > 0 else 100.0
        tile_pct = (
            (tile_used / float(self.free_tier_daily_tile_budget)) * 100.0
            if self.free_tier_daily_tile_budget > 0
            else 100.0
        )
        return {
            "day_utc": today,
            "calls_used": used,
            "daily_budget": self.free_tier_daily_budget,
            "usage_pct": round(pct, 2),
            "soft_limit_pct": self.free_tier_soft_limit_pct,
            "circuit_open": pct >= self.free_tier_soft_limit_pct,
            "tile_calls_used": tile_used,
            "daily_tile_budget": self.free_tier_daily_tile_budget,
            "tile_usage_pct": round(tile_pct, 2),
            "tile_circuit_open": tile_pct >= self.free_tier_soft_limit_pct,
        }

    def is_free_tier_circuit_open(self, kind: str = "non_tile") -> bool:
        st = self.get_tomtom_quota_status()
        if kind == "tile":
            return bool(st["tile_circuit_open"] or st["circuit_open"])
        return bool(st["circuit_open"])

    @staticmethod
    def _classify_account_tier(token_payload: Optional[dict[str, Any]]) -> str:
        if not isinstance(token_payload, dict):
            return "free"
        if token_payload.get("kind") == "trial_status":
            st = str(token_payload.get("status") or "").strip().lower()
            if st == "licensed":
                return "licensed"
            if st == "active":
                return "trial"
            return "free"
        plan = str(token_payload.get("plan") or "free").strip().lower()
        if not plan or plan == "free":
            return "free"
        if plan == "trial":
            return "trial"
        return "licensed"

    async def _consume_trial_free_route_quota(self, request: web.Request, token_payload: Optional[dict[str, Any]]) -> Optional[web.Response]:
        dev_id = str((token_payload or {}).get("device_id") or request.headers.get("X-Device-Id") or "").strip()[:64]
        ip = extract_http_client_ip(request)
        quota_key = f"tf:{dev_id}" if dev_id else f"tf_ip:{ip}"
        limit = TRIAL_FREE_DAILY_ROUTE_QUOTA
        if self.store is not None and hasattr(self.store, "consume_daily_route_quota"):
            allowed, used, limit = await self.store.consume_daily_route_quota(quota_key, limit)
        else:
            today = self._today_utc_str()
            mk = (today, quota_key)
            used = int(self._mem_usage_daily.get(mk, 0))
            if used >= limit:
                allowed = False
            else:
                used += 1
                self._mem_usage_daily[mk] = used
                allowed = True
        if not allowed:
            return web.json_response(
                {
                    "ok": False,
                    "error": "daily_route_quota_exceeded",
                    "message": f"Limite quotidienne atteinte ({limit} itinéraires/jour en mode essai ou gratuit).",
                    "quota_limit": limit,
                    "quota_used": used,
                },
                status=429,
            )
        return None

    async def _get_http(self) -> aiohttp.ClientSession:
        if self._http_client is None or self._http_client.closed:
            timeout = aiohttp.ClientTimeout(total=12.0)
            self._http_client = aiohttp.ClientSession(timeout=timeout)
            self._external_http_client = False
        return self._http_client

    async def close(self) -> None:
        if self._http_client is not None and not self._external_http_client and not self._http_client.closed:
            await self._http_client.close()
        self._http_client = None

    def _extract_token(self, request: web.Request) -> str:
        auth = str(request.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        hdr = str(request.headers.get("X-NetDrop-Token") or "").strip()
        if hdr:
            return hdr
        return str(request.query.get("token") or "").strip()

    def _check_access(
        self,
        request: web.Request,
        limiter_pro: IpRateLimiter,
        limiter_ip: IpRateLimiter,
        enforce_pro_env: bool = False,
    ) -> tuple[Optional[dict[str, Any]], Optional[web.Response]]:
        token = self._extract_token(request)
        ip = extract_http_client_ip(request)
        device_hint = str(request.headers.get("X-Device-Id") or "").strip()[:64]
        token_payload: Optional[dict[str, Any]] = None
        rl_key = f"ip:{ip}"

        if token:
            pub_key = getattr(self.license_service, "_public_key", None) if self.license_service else None
            if pub_key is None:
                return None, web.json_response(
                    {"ok": False, "error": "token_verification_unavailable", "message": "Vérification de jeton indisponible."},
                    status=503,
                )
            try:
                payload = verify_license_token(token, pub_key)
            except ValueError as exc:
                return None, web.json_response(
                    {"ok": False, "error": "invalid_token", "message": str(exc)},
                    status=401,
                )
            exp = _parse_iso_utc(payload.get("expires_at"))
            if exp is not None and exp <= dt.datetime.now(dt.timezone.utc):
                return None, web.json_response(
                    {"ok": False, "error": "token_expired", "message": "Jeton NetDrop Pro expiré."},
                    status=401,
                )
            token_payload = payload
            rl_key = f"pro:{payload.get('license_id')}:{payload.get('device_id') or ip}"
        elif enforce_pro_env and self.require_pro_token:
            return None, web.json_response(
                {"ok": False, "error": "pro_required", "message": "Un jeton NetDrop Pro valide est requis pour ce service."},
                status=403,
            )
        elif device_hint:
            rl_key = f"ip:{ip}|dev:{device_hint}"

        limiter = limiter_pro if token_payload is not None else limiter_ip
        allowed, retry_after = limiter.allow(rl_key)
        if not allowed:
            return None, web.json_response(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "Trop de requêtes trafic. Merci de patienter quelques secondes.",
                },
                status=429,
                headers={"Retry-After": str(retry_after)},
            )
        return token_payload, None

    @staticmethod
    def _resolve_traffic_policy(token_payload: dict[str, Any]) -> tuple[bool, int]:
        plan = str(token_payload.get("plan") or "free").strip().lower()
        default_policy = PLAN_TRAFFIC_POLICY.get(plan, PLAN_TRAFFIC_POLICY["free"])
        live_enabled = bool(
            token_payload["live_traffic_enabled"]
            if "live_traffic_enabled" in token_payload and token_payload["live_traffic_enabled"] is not None
            else default_policy["live_traffic_enabled"]
        )
        quota_val = (
            token_payload["daily_traffic_route_quota"]
            if "daily_traffic_route_quota" in token_payload and token_payload["daily_traffic_route_quota"] is not None
            else default_policy["daily_traffic_route_quota"]
        )
        try:
            daily_quota = max(0, int(quota_val))
        except (TypeError, ValueError):
            daily_quota = int(default_policy["daily_traffic_route_quota"])
        return live_enabled, daily_quota

    async def _acquire_live_lock(self, license_id: int, device_id: str) -> Optional[web.Response]:
        if license_id <= 0 or not device_id:
            return None
        if self.store is not None and hasattr(self.store, "acquire_traffic_lock"):
            allowed, _holder = await self.store.acquire_traffic_lock(
                license_id=license_id,
                device_id=device_id,
                ttl_seconds=TRAFFIC_LOCK_TTL_SECONDS,
            )
        else:
            now_ts = float(self._clock_now())
            existing = self._mem_traffic_locks.get(license_id)
            if existing is not None and existing[1] > now_ts and existing[0] != device_id:
                allowed = False
            else:
                self._mem_traffic_locks[license_id] = (device_id, now_ts + TRAFFIC_LOCK_TTL_SECONDS)
                allowed = True
        if not allowed:
            return web.json_response(
                {
                    "ok": False,
                    "error": "traffic_active_elsewhere",
                    "message": "Le trafic en direct est déjà actif sur un autre appareil lié à votre compte.",
                },
                status=409,
            )
        return None

    async def _consume_license_route_quota(self, license_id: int, daily_quota: int) -> Optional[web.Response]:
        quota_key = f"lic:{license_id}"
        if self.store is not None and hasattr(self.store, "consume_daily_route_quota"):
            allowed, used, limit = await self.store.consume_daily_route_quota(quota_key, daily_quota)
        else:
            today = dt.datetime.now(dt.timezone.utc).date().isoformat()
            mk = (today, quota_key)
            used = int(self._mem_usage_daily.get(mk, 0))
            limit = max(0, int(daily_quota))
            if used >= limit:
                allowed = False
            else:
                used += 1
                self._mem_usage_daily[mk] = used
                allowed = True
        if not allowed:
            return web.json_response(
                {
                    "ok": False,
                    "error": "daily_traffic_quota_exceeded",
                    "message": f"Quota journalier trafic atteint ({limit} trajets/jour partagés sur cette licence).",
                    "quota_limit": limit,
                    "quota_used": used,
                },
                status=429,
            )
        return None

    def _check_community_rate(self, request: web.Request, limiter: IpRateLimiter) -> Optional[web.Response]:
        ip = extract_http_client_ip(request)
        dev = str(request.headers.get("X-Device-Id") or "").strip()[:64]
        key = f"ip:{ip}|dev:{dev}" if dev else f"ip:{ip}"
        allowed, retry_after = limiter.allow(key)
        if not allowed:
            return web.json_response(
                {"ok": False, "error": "rate_limited", "message": "Trop de requêtes. Réessayez plus tard."},
                status=429,
                headers={"Retry-After": str(retry_after)},
            )
        return None

    async def handle_route(self, request: web.Request) -> web.Response:
        token_payload, err_resp = self._check_access(
            request, self._route_limiter_pro, self._route_limiter_ip, enforce_pro_env=True
        )
        if err_resp is not None:
            return err_resp

        account_tier = self._classify_account_tier(token_payload)
        if account_tier == "licensed" and token_payload is not None:
            lic_id = int(token_payload.get("license_id") or 0)
            dev_id = str(token_payload.get("device_id") or "").strip()
            live_enabled, daily_quota = self._resolve_traffic_policy(token_payload)
            if daily_quota <= 0:
                return web.json_response(
                    {
                        "ok": False,
                        "error": "live_traffic_not_included",
                        "message": "Le trafic en direct n'est pas inclus dans votre formule.",
                    },
                    status=403,
                )
            if live_enabled:
                lock_err = await self._acquire_live_lock(lic_id, dev_id)
                if lock_err is not None:
                    return lock_err
            if lic_id > 0:
                quota_err = await self._consume_license_route_quota(lic_id, daily_quota)
                if quota_err is not None:
                    return quota_err
        else:
            if self.is_free_tier_circuit_open():
                return web.json_response(
                    {
                        "ok": True,
                        "available": False,
                        "circuit_breaker": True,
                        "reason": "quota_shield_active",
                        "routes": [],
                    }
                )
            quota_err = await self._consume_trial_free_route_quota(request, token_payload)
            if quota_err is not None:
                return quota_err

        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Corps JSON invalide."}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Objet JSON attendu."}, status=400)

        try:
            orig_lat, orig_lng = _extract_coord_pair(body.get("origin"), "origin")
            dest_lat, dest_lng = _extract_coord_pair(body.get("destination"), "destination")
        except TrafficStoreError as exc:
            return web.json_response({"ok": False, "error": exc.code, "message": exc.message}, status=exc.status)

        heading: Optional[float] = None
        if body.get("heading") is not None:
            try:
                heading = float(body["heading"]) % 360.0
            except (TypeError, ValueError):
                heading = None

        want_alts = body.get("alternatives", True)
        max_alts = 2 if want_alts else 0
        if isinstance(want_alts, int) and not isinstance(want_alts, bool):
            max_alts = max(0, min(2, want_alts))

        if not self.has_tomtom_key:
            return web.json_response(
                {"ok": True, "available": False, "reason": "traffic_not_configured", "routes": []}
            )

        hdg_bucket = "" if heading is None else str(int(heading // 30.0))
        cache_key = (
            f"r:{orig_lat:.3f},{orig_lng:.3f}:{dest_lat:.3f},{dest_lng:.3f}"
            f":h{hdg_bucket}:a{max_alts}"
        )
        cached = self._route_cache.get(cache_key)
        if cached is not None:
            return web.json_response({**cached, "cached": True})

        orbis_params = {
            "apiVersion": "2",
            "traffic": "live",
            "sectionType": "traffic",
            "routeType": "efficient",
            "travelMode": "car",
            "maxAlternatives": str(max_alts),
            "key": self._tomtom_api_key,
        }
        legacy_params = {
            "traffic": "true",
            "sectionType": "traffic",
            "routeType": "fastest",
            "travelMode": "car",
            "instructionsType": "text",
            "language": "fr-FR",
            "computeTravelTimeFor": "all",
            "maxAlternatives": str(max_alts),
            "key": self._tomtom_api_key,
        }
        if heading is not None:
            hdg_str = str(int(round(heading)))
            orbis_params["vehicleHeading"] = hdg_str
            legacy_params["vehicleHeading"] = hdg_str

        coords_path = f"{orig_lat:.6f},{orig_lng:.6f}:{dest_lat:.6f},{dest_lng:.6f}/json"
        orbis_url = f"{ORBIS_ROUTING_BASE}/{coords_path}"
        legacy_url = f"{LEGACY_ROUTING_BASE}/{coords_path}"
        provider_used = "tomtom_orbis"
        try:
            session = await self._get_http()
            self._record_tomtom_upstream_call()
            async with session.get(orbis_url, params=orbis_params) as resp:
                if resp.status in (400, 404):
                    text_orbis = _sanitize_secret(await resp.text(), self._tomtom_api_key)
                    logger.warning("TomTom Orbis route HTTP %s: %s — fallback Routing v1", resp.status, text_orbis[:200])
                    self._record_tomtom_upstream_call()
                    async with session.get(legacy_url, params=legacy_params) as fb:
                        if fb.status != 200:
                            text = _sanitize_secret(await fb.text(), self._tomtom_api_key)
                            logger.warning("TomTom Routing v1 HTTP %s: %s", fb.status, text[:240])
                            return web.json_response(
                                {
                                    "ok": False,
                                    "available": True,
                                    "error": "upstream_error",
                                    "message": f"Erreur du service trafic (HTTP {fb.status}).",
                                },
                                status=502,
                            )
                        raw = await fb.json()
                        provider_used = "tomtom_v1"
                elif resp.status != 200:
                    text = _sanitize_secret(await resp.text(), self._tomtom_api_key)
                    logger.warning("TomTom route HTTP %s: %s", resp.status, text[:240])
                    return web.json_response(
                        {
                            "ok": False,
                            "available": True,
                            "error": "upstream_error",
                            "message": f"Erreur du service trafic (HTTP {resp.status}).",
                        },
                        status=502,
                    )
                else:
                    raw = await resp.json()
        except Exception as exc:
            logger.warning("TomTom route exception: %s", _sanitize_secret(str(exc), self._tomtom_api_key))
            return web.json_response(
                {"ok": False, "available": True, "error": "upstream_unavailable", "message": "Service trafic temporairement inaccessible."},
                status=502,
            )

        routes = _normalize_tomtom_routes(raw if isinstance(raw, dict) else {})
        payload = {
            "ok": True,
            "available": True,
            "provider": provider_used,
            "cached": False,
            "routes": routes,
        }
        self._route_cache.set(cache_key, payload, ROUTE_CACHE_TTL_S)
        return web.json_response(payload)

    async def handle_incidents(self, request: web.Request) -> web.Response:
        token_payload, err_resp = self._check_access(
            request, self._incidents_limiter_pro, self._incidents_limiter_ip, enforce_pro_env=True
        )
        if err_resp is not None:
            return err_resp

        account_tier = self._classify_account_tier(token_payload)
        if account_tier != "licensed" and self.is_free_tier_circuit_open():
            return web.json_response(
                {
                    "ok": True,
                    "available": False,
                    "circuit_breaker": True,
                    "reason": "quota_shield_active",
                    "incidents": [],
                }
            )

        try:
            min_lon, min_lat, max_lon, max_lat = _parse_bbox(request.query.get("bbox", ""))
        except TrafficStoreError as exc:
            return web.json_response({"ok": False, "error": exc.code, "message": exc.message}, status=exc.status)

        if not self.has_tomtom_key:
            return web.json_response(
                {"ok": True, "available": False, "reason": "traffic_not_configured", "incidents": []}
            )

        area_km2 = estimate_bbox_area_km2(min_lon, min_lat, max_lon, max_lat)
        if area_km2 > INCIDENTS_MAX_BBOX_AREA_KM2:
            return web.json_response(
                {
                    "ok": True,
                    "available": True,
                    "skipped": "bbox_too_large",
                    "area_km2": round(area_km2, 1),
                    "incidents": [],
                }
            )

        now_mono = self._mono_now()
        if now_mono < self._incidents_paused_until:
            return web.json_response(
                {
                    "ok": True,
                    "available": False,
                    "paused": True,
                    "reason": "incidents_paused_after_4xx",
                    "incidents": [],
                }
            )

        cache_key, (gmin_lon, gmin_lat, gmax_lon, gmax_lat) = snap_bbox_to_grid(
            min_lon, min_lat, max_lon, max_lat
        )
        cached = self._incidents_cache.get(cache_key)
        if cached is not None:
            return web.json_response({**cached, "cached": True})

        try:
            v5_url = build_tomtom_incidents_url(
                gmin_lon,
                gmin_lat,
                gmax_lon,
                gmax_lat,
                self._tomtom_api_key,
                language="fr-FR",
                time_validity_filter="present",
            )
        except ValueError as exc:
            return web.json_response(
                {"ok": True, "available": True, "skipped": "invalid_incidents_bbox", "message": str(exc), "incidents": []}
            )

        try:
            session = await self._get_http()
            self._record_tomtom_upstream_call()
            async with session.get(v5_url) as resp:
                if resp.status in (400, 403, 404):
                    text = _sanitize_secret(await resp.text(), self._tomtom_api_key)
                    self._incidents_paused_until = self._mono_now() + INCIDENTS_4XX_COOLDOWN_S
                    logger.warning(
                        "TomTom v5 incidentDetails HTTP %s — pause %.0fs: %s",
                        resp.status,
                        INCIDENTS_4XX_COOLDOWN_S,
                        text[:400],
                    )
                    return web.json_response(
                        {
                            "ok": True,
                            "available": False,
                            "paused": True,
                            "upstream_status": resp.status,
                            "incidents": [],
                        }
                    )
                if resp.status != 200:
                    text = _sanitize_secret(await resp.text(), self._tomtom_api_key)
                    logger.warning("TomTom v5 incidentDetails HTTP %s: %s", resp.status, text[:240])
                    return web.json_response(
                        {"ok": False, "available": True, "error": "upstream_error", "message": f"Erreur incidents trafic (HTTP {resp.status})."},
                        status=502,
                    )
                raw = await resp.json()
        except Exception as exc:
            logger.warning("TomTom v5 incidentDetails exception: %s", _sanitize_secret(str(exc), self._tomtom_api_key))
            return web.json_response(
                {"ok": False, "available": True, "error": "upstream_unavailable", "message": "Service incidents inaccessible."},
                status=502,
            )

        incidents = _normalize_tomtom_incidents(raw if isinstance(raw, dict) else {})
        payload = {
            "ok": True,
            "available": True,
            "provider": "tomtom_v5",
            "cached": False,
            "incidents": incidents,
        }
        self._incidents_cache.set(cache_key, payload, INCIDENTS_CACHE_TTL_S)
        return web.json_response(payload)

    async def handle_tile(self, request: web.Request) -> web.Response:
        token_payload, err_resp = self._check_access(
            request, self._tile_limiter_pro, self._tile_limiter_ip, enforce_pro_env=True
        )
        if err_resp is not None:
            return err_resp

        account_tier = self._classify_account_tier(token_payload)
        if account_tier == "licensed" and token_payload is not None:
            lic_id = int(token_payload.get("license_id") or 0)
            dev_id = str(token_payload.get("device_id") or "").strip()
            live_enabled, _ = self._resolve_traffic_policy(token_payload)
            if not live_enabled:
                return web.json_response(
                    {
                        "ok": False,
                        "error": "live_traffic_not_included",
                        "message": "Le trafic en direct n'est pas inclus dans votre formule.",
                    },
                    status=403,
                )
            lock_err = await self._acquire_live_lock(lic_id, dev_id)
            if lock_err is not None:
                return lock_err
        elif self.is_free_tier_circuit_open(kind="tile"):
            return web.json_response(
                {"ok": False, "available": False, "circuit_breaker": True, "error": "quota_shield_active"},
                status=503,
                headers={"X-Traffic-Circuit-Breaker": "1"},
            )

        try:
            z = int(request.match_info["z"])
            x = int(request.match_info["x"])
            y = int(request.match_info["y"])
        except (KeyError, ValueError):
            return web.json_response({"ok": False, "error": "invalid_tile", "message": "Coordonnées tuile invalides."}, status=400)
        if not (0 <= z <= 22) or not (0 <= x < (1 << z)) or not (0 <= y < (1 << z)):
            return web.json_response({"ok": False, "error": "invalid_tile", "message": "Coordonnées tuile hors plage."}, status=400)

        if not self.has_tomtom_key:
            return web.json_response(
                {"ok": False, "available": False, "error": "traffic_not_configured"},
                status=503,
            )

        cache_key = f"t:{z}/{x}/{y}"
        cached = self._tile_cache.get(cache_key)
        if cached is not None:
            return web.Response(
                body=cached,
                content_type="image/png",
                headers={"Cache-Control": "public, max-age=90", "X-Traffic-Cache": "HIT"},
            )

        orbis_url = f"{ORBIS_TILE_URL}/{quote(str(z))}/{quote(str(x))}/{quote(str(y))}"
        orbis_params = {"apiVersion": "2", "style": "dark", "tileSize": "256", "key": self._tomtom_api_key}
        legacy_url = f"{LEGACY_TILE_URL}/{z}/{x}/{y}.png"
        legacy_params = {"tileSize": "256", "key": self._tomtom_api_key}

        try:
            session = await self._get_http()
            self._record_tomtom_upstream_call(kind="tile")
            async with session.get(orbis_url, params=orbis_params) as resp:
                if resp.status in (400, 404):
                    self._record_tomtom_upstream_call(kind="tile")
                    async with session.get(legacy_url, params=legacy_params) as fb:
                        if fb.status != 200:
                            logger.warning("TomTom tile fallback HTTP %s", fb.status)
                            return web.json_response({"ok": False, "error": "upstream_error"}, status=502)
                        png_bytes = await fb.read()
                elif resp.status != 200:
                    logger.warning("TomTom tile HTTP %s", resp.status)
                    return web.json_response({"ok": False, "error": "upstream_error"}, status=502)
                else:
                    png_bytes = await resp.read()
        except Exception as exc:
            logger.warning("TomTom tile exception: %s", _sanitize_secret(str(exc), self._tomtom_api_key))
            return web.json_response({"ok": False, "error": "upstream_unavailable"}, status=502)

        self._tile_cache.set(cache_key, png_bytes, TILE_CACHE_TTL_S)
        return web.Response(
            body=png_bytes,
            content_type="image/png",
            headers={"Cache-Control": "public, max-age=90", "X-Traffic-Cache": "MISS"},
        )

    def _require_store(self) -> Optional[web.Response]:
        if self.store is None:
            return web.json_response(
                {"ok": False, "error": "traffic_db_unavailable", "message": "Base de données communautaire indisponible."},
                status=503,
            )
        return None

    async def handle_create_report(self, request: web.Request) -> web.Response:
        store_err = self._require_store()
        if store_err is not None:
            return store_err
        rl_err = self._check_community_rate(request, self._report_write_limiter)
        if rl_err is not None:
            return rl_err

        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Corps JSON invalide."}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Objet JSON attendu."}, status=400)

        try:
            report = await self.store.create_report(
                report_type=body.get("type"),
                lat=body.get("lat"),
                lng=body.get("lng") if "lng" in body else body.get("lon"),
                heading=body.get("heading"),
                severity=body.get("severity", 2),
                note=body.get("note", ""),
            )
        except TrafficStoreError as exc:
            return web.json_response({"ok": False, "error": exc.code, "message": exc.message}, status=exc.status)
        except Exception as exc:
            logger.error("Erreur création signalement : %s", exc)
            return web.json_response({"ok": False, "error": "db_error", "message": "Erreur interne."}, status=500)

        return web.json_response({"ok": True, "report": report}, status=201)

    async def handle_vote_report(self, request: web.Request) -> web.Response:
        store_err = self._require_store()
        if store_err is not None:
            return store_err
        rl_err = self._check_community_rate(request, self._vote_limiter)
        if rl_err is not None:
            return rl_err

        try:
            report_id = int(request.match_info["id"])
        except (KeyError, ValueError):
            return web.json_response({"ok": False, "error": "invalid_id", "message": "Identifiant de signalement invalide."}, status=400)

        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Corps JSON invalide."}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Objet JSON attendu."}, status=400)

        try:
            result = await self.store.vote_report(report_id, body.get("vote"))
        except TrafficStoreError as exc:
            return web.json_response({"ok": False, "error": exc.code, "message": exc.message}, status=exc.status)
        except Exception as exc:
            logger.error("Erreur vote signalement : %s", exc)
            return web.json_response({"ok": False, "error": "db_error", "message": "Erreur interne."}, status=500)

        return web.json_response({"ok": True, **result})

    async def handle_speed(self, request: web.Request) -> web.Response:
        store_err = self._require_store()
        if store_err is not None:
            return store_err
        rl_err = self._check_community_rate(request, self._speed_limiter)
        if rl_err is not None:
            return rl_err

        try:
            body = await request.json()
        except Exception:
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Corps JSON invalide."}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"ok": False, "error": "invalid_json", "message": "Objet JSON attendu."}, status=400)

        raw_samples = body.get("samples")
        if isinstance(raw_samples, list):
            candidates = raw_samples[:20]
        elif "lat" in body and ("lng" in body or "lon" in body) and "speed_kmh" in body:
            candidates = [body]
        else:
            return web.json_response(
                {"ok": False, "error": "invalid_payload", "message": "Attendu : {lat, lng, speed_kmh} ou {samples: [...]}."},
                status=400,
            )

        clean_samples: list[dict[str, Any]] = []
        for item in candidates:
            if not isinstance(item, dict):
                continue
            try:
                lat_f, lng_f = _extract_coord_pair(item, "sample")
                speed_f = float(item["speed_kmh"])
            except Exception:
                continue
            if 0.0 <= speed_f <= 250.0:
                clean_samples.append(
                    {"lat": lat_f, "lng": lng_f, "heading": item.get("heading"), "speed_kmh": speed_f}
                )

        if not clean_samples:
            return web.json_response({"ok": False, "error": "no_valid_samples", "message": "Aucun échantillon valide."}, status=400)

        try:
            accepted = await self.store.record_speed_samples(clean_samples)
        except Exception as exc:
            logger.error("Erreur enregistrement vitesse anonyme : %s", exc)
            return web.json_response({"ok": False, "error": "db_error", "message": "Erreur interne."}, status=500)

        return web.json_response({"ok": True, "accepted": accepted})

    async def handle_community(self, request: web.Request) -> web.Response:
        store_err = self._require_store()
        if store_err is not None:
            return store_err
        rl_err = self._check_community_rate(request, self._community_read_limiter)
        if rl_err is not None:
            return rl_err

        try:
            min_lon, min_lat, max_lon, max_lat = _parse_bbox(request.query.get("bbox", ""))
        except TrafficStoreError as exc:
            return web.json_response({"ok": False, "error": exc.code, "message": exc.message}, status=exc.status)

        try:
            data = await self.store.query_community(min_lon, min_lat, max_lon, max_lat)
        except Exception as exc:
            logger.error("Erreur lecture trafic communautaire : %s", exc)
            return web.json_response({"ok": False, "error": "db_error", "message": "Erreur interne."}, status=500)

        return web.json_response({"ok": True, **data})


def register_traffic_routes(app: web.Application, service: TrafficService) -> None:
    app.router.add_post("/api/traffic/route", service.handle_route)
    app.router.add_get("/api/traffic/incidents", service.handle_incidents)
    app.router.add_get(r"/api/traffic/tile/{z:\d+}/{x:\d+}/{y:\d+}.png", service.handle_tile)
    app.router.add_post("/api/traffic/reports", service.handle_create_report)
    app.router.add_post(r"/api/traffic/reports/{id:\d+}/vote", service.handle_vote_report)
    app.router.add_post("/api/traffic/speed", service.handle_speed)
    app.router.add_get("/api/traffic/community", service.handle_community)
