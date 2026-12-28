"""NetDrop — Couche de persistance PostgreSQL (Neon) pour signalements routiers & vitesses anonymes.

- Crée automatiquement les tables (`traffic_reports`, `traffic_speed_samples`) au démarrage.
- Aucun stockage SQLite / JSON local en production.
- `traffic_speed_samples` est strictement anonyme (aucun identifiant ni nom d'utilisateur)
  et auto-purgé au-delà de 15 minutes.
- Fournit `InMemoryTrafficStore` exclusivement pour les tests unitaires.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import math
import threading
from typing import Any, Callable, Optional

logger = logging.getLogger("netdrop.traffic.db")

VALID_REPORT_TYPES = frozenset({"jam", "accident", "closure", "hazard", "police"})

REPORT_TTL_MINUTES: dict[str, int] = {
    "jam": 30,
    "accident": 60,
    "closure": 240,
    "hazard": 45,
    "police": 45,
}

VOTE_EXTEND_MINUTES: dict[str, int] = {
    "jam": 15,
    "accident": 20,
    "closure": 60,
    "hazard": 15,
    "police": 15,
}

SPEED_SAMPLE_TTL_MINUTES = 15
SLOW_CELL_THRESHOLD_KMH = 12.0
SLOW_CELL_MIN_SAMPLES = 2
CELL_PRECISION = 3  # ~110 m

TRAFFIC_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS traffic_reports (
    id BIGSERIAL PRIMARY KEY,
    type TEXT NOT NULL CHECK (type IN ('jam', 'accident', 'closure', 'hazard', 'police')),
    lat DOUBLE PRECISION NOT NULL CHECK (lat BETWEEN -90 AND 90),
    lng DOUBLE PRECISION NOT NULL CHECK (lng BETWEEN -180 AND 180),
    heading DOUBLE PRECISION,
    severity SMALLINT NOT NULL DEFAULT 2 CHECK (severity BETWEEN 1 AND 3),
    note TEXT,
    confirmations INTEGER NOT NULL DEFAULT 0 CHECK (confirmations >= 0),
    denials INTEGER NOT NULL DEFAULT 0 CHECK (denials >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traffic_reports_active_bbox
    ON traffic_reports (expires_at, lat, lng);

CREATE INDEX IF NOT EXISTS idx_traffic_reports_type
    ON traffic_reports (type);

CREATE TABLE IF NOT EXISTS traffic_speed_samples (
    id BIGSERIAL PRIMARY KEY,
    geohash_or_cell TEXT NOT NULL,
    heading_bucket SMALLINT NOT NULL DEFAULT 0 CHECK (heading_bucket BETWEEN 0 AND 11),
    speed_kmh DOUBLE PRECISION NOT NULL CHECK (speed_kmh >= 0 AND speed_kmh <= 250),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_traffic_speed_samples_recorded
    ON traffic_speed_samples (recorded_at);

CREATE INDEX IF NOT EXISTS idx_traffic_speed_samples_cell
    ON traffic_speed_samples (geohash_or_cell, heading_bucket);

CREATE TABLE IF NOT EXISTS traffic_usage_daily (
    usage_date DATE NOT NULL,
    quota_key TEXT NOT NULL,
    route_count INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (usage_date, quota_key)
);

CREATE TABLE IF NOT EXISTS traffic_active_sessions (
    license_id INTEGER PRIMARY KEY,
    device_id TEXT NOT NULL,
    locked_until TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


class TrafficStoreError(Exception):
    """Erreur métier / validation de la couche trafic communautaire."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso_utc(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, str):
        return val
    if isinstance(val, dt.datetime):
        if val.tzinfo is None:
            val = val.replace(tzinfo=dt.timezone.utc)
        else:
            val = val.astimezone(dt.timezone.utc)
        return val.isoformat().replace("+00:00", "Z")
    return str(val)


def coords_to_cell(lat: float, lng: float, precision: int = CELL_PRECISION) -> str:
    """Convertit des coordonnées en cellule grille ~110 m (3 décimales)."""
    scale = 10 ** precision
    lat_q = math.floor(float(lat) * scale) / scale
    lng_q = math.floor(float(lng) * scale) / scale
    return f"{lat_q:.{precision}f},{lng_q:.{precision}f}"


def cell_to_coords(cell: str, precision: int = CELL_PRECISION) -> tuple[float, float]:
    """Retourne le centre approximatif (lat, lng) d'une cellule grille."""
    parts = str(cell).split(",", 1)
    half = 0.5 / (10 ** precision)
    return (round(float(parts[0]) + half, 5), round(float(parts[1]) + half, 5))


def heading_to_bucket(heading: Optional[float]) -> int:
    """Regroupe un cap en degrés [0, 360) en 12 tranches de 30°."""
    if heading is None:
        return 0
    try:
        h = float(heading) % 360.0
    except (TypeError, ValueError):
        return 0
    return int(h // 30.0) % 12


def serialize_report(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "type": str(row["type"]),
        "lat": round(float(row["lat"]), 6),
        "lng": round(float(row["lng"]), 6),
        "heading": None if row.get("heading") is None else round(float(row["heading"]) % 360.0, 1),
        "severity": int(row.get("severity") or 2),
        "note": str(row.get("note") or ""),
        "confirmations": int(row.get("confirmations") or 0),
        "denials": int(row.get("denials") or 0),
        "created_at": _iso_utc(row.get("created_at")),
        "expires_at": _iso_utc(row.get("expires_at")),
    }


def _should_delete_on_deny(confirmations: int, denials: int) -> bool:
    return (denials >= 3 and denials >= confirmations) or (denials >= confirmations + 2)


def _validate_report_fields(
    report_type: str,
    lat: float,
    lng: float,
    heading: Optional[float],
    severity: int,
    note: str,
) -> tuple[str, float, float, Optional[float], int, str]:
    rtype = str(report_type or "").strip().lower()
    if rtype not in VALID_REPORT_TYPES:
        raise TrafficStoreError(
            "invalid_type",
            f"Type de signalement invalide. Valeurs acceptées : {', '.join(sorted(VALID_REPORT_TYPES))}.",
            400,
        )
    try:
        lat_f = float(lat)
        lng_f = float(lng)
    except (TypeError, ValueError) as exc:
        raise TrafficStoreError("invalid_coords", "Coordonnées lat/lng invalides.", 400) from exc
    if not (-90.0 <= lat_f <= 90.0) or not (-180.0 <= lng_f <= 180.0):
        raise TrafficStoreError("invalid_coords", "Coordonnées lat/lng hors plage.", 400)

    hdg_f: Optional[float] = None
    if heading is not None:
        try:
            hdg_f = float(heading) % 360.0
        except (TypeError, ValueError):
            hdg_f = None

    try:
        sev_i = int(severity)
    except (TypeError, ValueError):
        sev_i = 2
    sev_i = max(1, min(3, sev_i))

    clean_note = str(note or "").strip()[:160]
    return rtype, lat_f, lng_f, hdg_f, sev_i, clean_note


class PostgresTrafficStore:
    """Persistance PostgreSQL (Neon) asynchrone via `asyncio.to_thread` + `psycopg`."""

    def __init__(self, database_url: str) -> None:
        self.database_url = str(database_url or "").strip()
        if not self.database_url:
            raise ValueError("DATABASE_URL manquant pour PostgresTrafficStore.")

    def _connect(self):
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(self.database_url, row_factory=dict_row, connect_timeout=10)

    async def init_schema(self) -> None:
        def _run() -> None:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(TRAFFIC_SCHEMA_SQL)
                conn.commit()
            logger.info("Schéma PostgreSQL trafic communautaire prêt.")

        await asyncio.to_thread(_run)

    async def create_report(
        self,
        report_type: str,
        lat: float,
        lng: float,
        heading: Optional[float] = None,
        severity: int = 2,
        note: str = "",
    ) -> dict[str, Any]:
        rtype, lat_f, lng_f, hdg_f, sev_i, clean_note = _validate_report_fields(
            report_type, lat, lng, heading, severity, note
        )
        ttl_min = REPORT_TTL_MINUTES[rtype]

        def _run() -> dict[str, Any]:
            now = _utc_now()
            expires = now + dt.timedelta(minutes=ttl_min)
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM traffic_reports WHERE expires_at <= %s", (now,))
                    cur.execute(
                        """
                        INSERT INTO traffic_reports
                            (type, lat, lng, heading, severity, note, confirmations, denials, created_at, expires_at)
                        VALUES (%s, %s, %s, %s, %s, %s, 0, 0, %s, %s)
                        RETURNING *
                        """,
                        (rtype, lat_f, lng_f, hdg_f, sev_i, clean_note, now, expires),
                    )
                    row = cur.fetchone()
                conn.commit()
            return serialize_report(dict(row))

        return await asyncio.to_thread(_run)

    async def vote_report(self, report_id: int, vote: str) -> dict[str, Any]:
        v = str(vote or "").strip().lower()
        if v not in ("confirm", "deny"):
            raise TrafficStoreError("invalid_vote", "Vote invalide (attendu : confirm ou deny).", 400)

        def _run() -> dict[str, Any]:
            now = _utc_now()
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM traffic_reports WHERE id = %s AND expires_at > %s FOR UPDATE",
                        (int(report_id), now),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise TrafficStoreError("report_not_found", "Signalement introuvable ou expiré.", 404)
                    rtype = str(row["type"])
                    confirmations = int(row["confirmations"])
                    denials = int(row["denials"])
                    if v == "confirm":
                        confirmations += 1
                        cur_exp = row["expires_at"]
                        if cur_exp.tzinfo is None:
                            cur_exp = cur_exp.replace(tzinfo=dt.timezone.utc)
                        max_exp = now + dt.timedelta(minutes=REPORT_TTL_MINUTES[rtype])
                        new_exp = min(max_exp, cur_exp + dt.timedelta(minutes=VOTE_EXTEND_MINUTES[rtype]))
                        cur.execute(
                            """
                            UPDATE traffic_reports
                            SET confirmations = %s, expires_at = %s
                            WHERE id = %s
                            RETURNING *
                            """,
                            (confirmations, new_exp, int(report_id)),
                        )
                        updated = cur.fetchone()
                        conn.commit()
                        return {"status": "confirmed", "deleted": False, "report": serialize_report(dict(updated))}

                    denials += 1
                    if _should_delete_on_deny(confirmations, denials):
                        cur.execute("DELETE FROM traffic_reports WHERE id = %s", (int(report_id),))
                        conn.commit()
                        return {
                            "status": "removed",
                            "deleted": True,
                            "report_id": int(report_id),
                            "confirmations": confirmations,
                            "denials": denials,
                        }
                    cur.execute(
                        "UPDATE traffic_reports SET denials = %s WHERE id = %s RETURNING *",
                        (denials, int(report_id)),
                    )
                    updated = cur.fetchone()
                    conn.commit()
                    return {"status": "denied", "deleted": False, "report": serialize_report(dict(updated))}

        return await asyncio.to_thread(_run)

    async def record_speed_samples(self, samples: list[dict[str, Any]]) -> int:
        if not samples:
            return 0
        rows_to_insert: list[tuple[str, int, float, dt.datetime]] = []
        now = _utc_now()
        for item in samples:
            lat_f = float(item["lat"])
            lng_f = float(item["lng"])
            speed_f = float(item["speed_kmh"])
            if not (-90.0 <= lat_f <= 90.0 and -180.0 <= lng_f <= 180.0):
                continue
            if not (0.0 <= speed_f <= 250.0):
                continue
            cell = coords_to_cell(lat_f, lng_f)
            bucket = heading_to_bucket(item.get("heading"))
            rows_to_insert.append((cell, bucket, speed_f, now))
        if not rows_to_insert:
            return 0

        def _run() -> int:
            cutoff = now - dt.timedelta(minutes=SPEED_SAMPLE_TTL_MINUTES)
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM traffic_speed_samples WHERE recorded_at < %s", (cutoff,))
                    cur.executemany(
                        """
                        INSERT INTO traffic_speed_samples (geohash_or_cell, heading_bucket, speed_kmh, recorded_at)
                        VALUES (%s, %s, %s, %s)
                        """,
                        rows_to_insert,
                    )
                conn.commit()
            return len(rows_to_insert)

        return await asyncio.to_thread(_run)

    async def query_community(
        self,
        min_lon: float,
        min_lat: float,
        max_lon: float,
        max_lat: float,
    ) -> dict[str, Any]:
        def _run() -> dict[str, Any]:
            now = _utc_now()
            cutoff = now - dt.timedelta(minutes=SPEED_SAMPLE_TTL_MINUTES)
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT * FROM traffic_reports
                        WHERE expires_at > %s
                          AND lat BETWEEN %s AND %s
                          AND lng BETWEEN %s AND %s
                        ORDER BY created_at DESC
                        LIMIT 200
                        """,
                        (now, float(min_lat), float(max_lat), float(min_lon), float(max_lon)),
                    )
                    reports = [serialize_report(dict(r)) for r in cur.fetchall()]

                    cur.execute("DELETE FROM traffic_speed_samples WHERE recorded_at < %s", (cutoff,))
                    cur.execute(
                        """
                        SELECT geohash_or_cell, heading_bucket,
                               COUNT(*) AS sample_count,
                               AVG(speed_kmh) AS avg_speed_kmh
                        FROM traffic_speed_samples
                        WHERE recorded_at >= %s
                        GROUP BY geohash_or_cell, heading_bucket
                        HAVING COUNT(*) >= %s AND AVG(speed_kmh) < %s
                        """,
                        (cutoff, SLOW_CELL_MIN_SAMPLES, SLOW_CELL_THRESHOLD_KMH),
                    )
                    slow_cells: list[dict[str, Any]] = []
                    for r in cur.fetchall():
                        cell = str(r["geohash_or_cell"])
                        clat, clng = cell_to_coords(cell)
                        if not (min_lat <= clat <= max_lat and min_lon <= clng <= max_lon):
                            continue
                        avg_s = round(float(r["avg_speed_kmh"]), 1)
                        slow_cells.append(
                            {
                                "cell": cell,
                                "lat": clat,
                                "lng": clng,
                                "heading_bucket": int(r["heading_bucket"]),
                                "heading_deg": int(r["heading_bucket"]) * 30,
                                "sample_count": int(r["sample_count"]),
                                "avg_speed_kmh": avg_s,
                                "level": "blocked" if avg_s < 5.0 else "dense",
                            }
                        )
                conn.commit()
            return {"reports": reports, "slow_cells": slow_cells}

        return await asyncio.to_thread(_run)

    async def consume_daily_route_quota(self, quota_key: str, limit: int) -> tuple[bool, int, int]:
        eff_limit = max(0, int(limit))
        if eff_limit <= 0:
            return False, 0, 0
        key = str(quota_key or "").strip()[:128]
        if not key:
            return False, 0, eff_limit

        def _run() -> tuple[bool, int, int]:
            today = _utc_now().date()
            with self._connect() as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO traffic_usage_daily (usage_date, quota_key, route_count, updated_at)
                            VALUES (%s, %s, 0, NOW())
                            ON CONFLICT (usage_date, quota_key) DO NOTHING
                            """,
                            (today, key),
                        )
                        cur.execute(
                            """
                            SELECT route_count FROM traffic_usage_daily
                            WHERE usage_date = %s AND quota_key = %s
                            FOR UPDATE
                            """,
                            (today, key),
                        )
                        row = cur.fetchone() or {}
                        used = int(row.get("route_count") or 0)
                        if used >= eff_limit:
                            return False, used, eff_limit
                        cur.execute(
                            """
                            UPDATE traffic_usage_daily
                            SET route_count = route_count + 1, updated_at = NOW()
                            WHERE usage_date = %s AND quota_key = %s
                            RETURNING route_count
                            """,
                            (today, key),
                        )
                        new_row = cur.fetchone() or {}
                        return True, int(new_row.get("route_count") or (used + 1)), eff_limit

        return await asyncio.to_thread(_run)

    async def acquire_traffic_lock(
        self, license_id: int, device_id: str, ttl_seconds: int = 600
    ) -> tuple[bool, Optional[str]]:
        lic_id = int(license_id)
        dev_id = str(device_id or "").strip()[:128]
        ttl = max(30, int(ttl_seconds))

        def _run() -> tuple[bool, Optional[str]]:
            now = _utc_now()
            locked_until = now + dt.timedelta(seconds=ttl)
            with self._connect() as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT device_id, locked_until FROM traffic_active_sessions WHERE license_id = %s FOR UPDATE",
                            (lic_id,),
                        )
                        row = cur.fetchone()
                        if row is not None:
                            cur_dev = str(row.get("device_id") or "")
                            exp = row.get("locked_until")
                            if exp is not None and exp.tzinfo is None:
                                exp = exp.replace(tzinfo=dt.timezone.utc)
                            if exp is not None and exp > now and cur_dev != dev_id:
                                return False, cur_dev
                        cur.execute(
                            """
                            INSERT INTO traffic_active_sessions (license_id, device_id, locked_until, updated_at)
                            VALUES (%s, %s, %s, %s)
                            ON CONFLICT (license_id) DO UPDATE
                            SET device_id = EXCLUDED.device_id,
                                locked_until = EXCLUDED.locked_until,
                                updated_at = EXCLUDED.updated_at
                            """,
                            (lic_id, dev_id, locked_until, now),
                        )
                        return True, dev_id

        return await asyncio.to_thread(_run)


class InMemoryTrafficStore:
    """Stockage mémoire déterministe pour tests unitaires uniquement (jamais en prod)."""

    def __init__(self, now_fn: Optional[Callable[[], dt.datetime]] = None) -> None:
        self._now_fn = now_fn or _utc_now
        self._lock = threading.Lock()
        self._next_id = 1
        self._reports: dict[int, dict[str, Any]] = {}
        self._speed_samples: list[dict[str, Any]] = []
        self._usage_daily: dict[tuple[str, str], int] = {}
        self._traffic_locks: dict[int, tuple[str, dt.datetime]] = {}

    async def init_schema(self) -> None:
        return None

    async def create_report(
        self,
        report_type: str,
        lat: float,
        lng: float,
        heading: Optional[float] = None,
        severity: int = 2,
        note: str = "",
    ) -> dict[str, Any]:
        rtype, lat_f, lng_f, hdg_f, sev_i, clean_note = _validate_report_fields(
            report_type, lat, lng, heading, severity, note
        )
        now = self._now_fn()
        expires = now + dt.timedelta(minutes=REPORT_TTL_MINUTES[rtype])
        with self._lock:
            expired_ids = [rid for rid, r in self._reports.items() if r["expires_at"] <= now]
            for rid in expired_ids:
                del self._reports[rid]
            rid = self._next_id
            self._next_id += 1
            row = {
                "id": rid,
                "type": rtype,
                "lat": lat_f,
                "lng": lng_f,
                "heading": hdg_f,
                "severity": sev_i,
                "note": clean_note,
                "confirmations": 0,
                "denials": 0,
                "created_at": now,
                "expires_at": expires,
            }
            self._reports[rid] = row
            return serialize_report(row)

    async def vote_report(self, report_id: int, vote: str) -> dict[str, Any]:
        v = str(vote or "").strip().lower()
        if v not in ("confirm", "deny"):
            raise TrafficStoreError("invalid_vote", "Vote invalide (attendu : confirm ou deny).", 400)
        now = self._now_fn()
        with self._lock:
            row = self._reports.get(int(report_id))
            if row is None or row["expires_at"] <= now:
                raise TrafficStoreError("report_not_found", "Signalement introuvable ou expiré.", 404)
            rtype = row["type"]
            if v == "confirm":
                row["confirmations"] += 1
                max_exp = now + dt.timedelta(minutes=REPORT_TTL_MINUTES[rtype])
                row["expires_at"] = min(max_exp, row["expires_at"] + dt.timedelta(minutes=VOTE_EXTEND_MINUTES[rtype]))
                return {"status": "confirmed", "deleted": False, "report": serialize_report(row)}

            row["denials"] += 1
            if _should_delete_on_deny(row["confirmations"], row["denials"]):
                del self._reports[int(report_id)]
                return {
                    "status": "removed",
                    "deleted": True,
                    "report_id": int(report_id),
                    "confirmations": row["confirmations"],
                    "denials": row["denials"],
                }
            return {"status": "denied", "deleted": False, "report": serialize_report(row)}

    async def record_speed_samples(self, samples: list[dict[str, Any]]) -> int:
        if not samples:
            return 0
        now = self._now_fn()
        cutoff = now - dt.timedelta(minutes=SPEED_SAMPLE_TTL_MINUTES)
        inserted = 0
        with self._lock:
            self._speed_samples = [s for s in self._speed_samples if s["recorded_at"] >= cutoff]
            for item in samples:
                lat_f = float(item["lat"])
                lng_f = float(item["lng"])
                speed_f = float(item["speed_kmh"])
                if not (-90.0 <= lat_f <= 90.0 and -180.0 <= lng_f <= 180.0):
                    continue
                if not (0.0 <= speed_f <= 250.0):
                    continue
                self._speed_samples.append(
                    {
                        "geohash_or_cell": coords_to_cell(lat_f, lng_f),
                        "heading_bucket": heading_to_bucket(item.get("heading")),
                        "speed_kmh": speed_f,
                        "recorded_at": now,
                    }
                )
                inserted += 1
        return inserted

    async def query_community(
        self,
        min_lon: float,
        min_lat: float,
        max_lon: float,
        max_lat: float,
    ) -> dict[str, Any]:
        now = self._now_fn()
        cutoff = now - dt.timedelta(minutes=SPEED_SAMPLE_TTL_MINUTES)
        with self._lock:
            active_reports = [
                serialize_report(r)
                for r in sorted(self._reports.values(), key=lambda x: x["created_at"], reverse=True)
                if r["expires_at"] > now and min_lat <= r["lat"] <= max_lat and min_lon <= r["lng"] <= max_lon
            ]
            self._speed_samples = [s for s in self._speed_samples if s["recorded_at"] >= cutoff]
            grouped: dict[tuple[str, int], list[float]] = {}
            for s in self._speed_samples:
                key = (s["geohash_or_cell"], s["heading_bucket"])
                grouped.setdefault(key, []).append(s["speed_kmh"])

            slow_cells: list[dict[str, Any]] = []
            for (cell, bucket), speeds in grouped.items():
                if len(speeds) < SLOW_CELL_MIN_SAMPLES:
                    continue
                avg_s = round(sum(speeds) / len(speeds), 1)
                if avg_s >= SLOW_CELL_THRESHOLD_KMH:
                    continue
                clat, clng = cell_to_coords(cell)
                if not (min_lat <= clat <= max_lat and min_lon <= clng <= max_lon):
                    continue
                slow_cells.append(
                    {
                        "cell": cell,
                        "lat": clat,
                        "lng": clng,
                        "heading_bucket": bucket,
                        "heading_deg": bucket * 30,
                        "sample_count": len(speeds),
                        "avg_speed_kmh": avg_s,
                        "level": "blocked" if avg_s < 5.0 else "dense",
                    }
                )
        return {"reports": active_reports, "slow_cells": slow_cells}

    async def consume_daily_route_quota(self, quota_key: str, limit: int) -> tuple[bool, int, int]:
        eff_limit = max(0, int(limit))
        if eff_limit <= 0:
            return False, 0, 0
        today_key = (self._now_fn().date().isoformat(), str(quota_key or "").strip()[:128])
        with self._lock:
            used = int(self._usage_daily.get(today_key, 0))
            if used >= eff_limit:
                return False, used, eff_limit
            new_used = used + 1
            self._usage_daily[today_key] = new_used
            return True, new_used, eff_limit

    async def acquire_traffic_lock(
        self, license_id: int, device_id: str, ttl_seconds: int = 600
    ) -> tuple[bool, Optional[str]]:
        lic_id = int(license_id)
        dev_id = str(device_id or "").strip()[:128]
        now = self._now_fn()
        with self._lock:
            existing = self._traffic_locks.get(lic_id)
            if existing is not None:
                cur_dev, exp = existing
                if exp > now and cur_dev != dev_id:
                    return False, cur_dev
            self._traffic_locks[lic_id] = (dev_id, now + dt.timedelta(seconds=max(30, int(ttl_seconds))))
            return True, dev_id
