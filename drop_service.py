"""NetDrop — Transfert web zéro-installation pour iPhone / Safari iOS (/drop).

Sert une mini-application mobile sombre autonome (PWA compatible écran d'accueil iOS)
avec streaming WebRTC DataChannel par blocs de 256 Ko (lecture `file.slice()` uniquement,
zéro chargement complet en RAM) et détection automatique "À proximité" (même Wi-Fi).
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from aiohttp import web

logger = logging.getLogger("netdrop.drop")

DEFAULT_SESSION_TTL_SECONDS = 600  # 10 minutes
MAX_EXPIRED_HISTORY = 500


@dataclass
class DropSession:
    """Session temporaire d'appairage QR Code (/drop/{session_id})."""

    session_id: str
    host_peer_id: str
    host_name: str
    device_type: str
    created_at: float
    expires_at: float
    guest_peer_id: str = ""
    guest_name: str = ""
    used_by: set[str] = field(default_factory=set)


class DropSessionStore:
    """Gestionnaire mémoire des sessions temporaires /drop/{session_id} (TTL 10 min)."""

    def __init__(self, ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS) -> None:
        self.ttl_seconds = max(30, int(ttl_seconds))
        self._sessions: dict[str, DropSession] = {}
        self._expired_ids: dict[str, float] = {}

    def _prune(self, now: Optional[float] = None) -> None:
        ts = time.time() if now is None else now
        expired_keys = [sid for sid, sess in self._sessions.items() if sess.expires_at <= ts]
        for sid in expired_keys:
            self._sessions.pop(sid, None)
            self._expired_ids[sid] = ts
        if len(self._expired_ids) > MAX_EXPIRED_HISTORY:
            oldest = sorted(self._expired_ids.items(), key=lambda kv: kv[1])[: len(self._expired_ids) - MAX_EXPIRED_HISTORY]
            for sid, _ in oldest:
                self._expired_ids.pop(sid, None)

    def create_session(
        self,
        host_peer_id: str,
        host_name: str,
        device_type: str = "mobile",
        ttl_seconds: Optional[int] = None,
    ) -> dict[str, Any]:
        now = time.time()
        self._prune(now)
        ttl = self.ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        sid = secrets.token_urlsafe(8).replace("-", "a").replace("_", "b")[:10]
        while sid in self._sessions:
            sid = secrets.token_urlsafe(8).replace("-", "a").replace("_", "b")[:10]
        clean_type = "mobile" if str(device_type or "").lower() == "mobile" else "pc"
        sess = DropSession(
            session_id=sid,
            host_peer_id=str(host_peer_id).strip(),
            host_name=str(host_name or host_peer_id).strip()[:64],
            device_type=clean_type,
            created_at=now,
            expires_at=now + ttl,
        )
        self._sessions[sid] = sess
        return {
            "session_id": sess.session_id,
            "host_peer_id": sess.host_peer_id,
            "host_name": sess.host_name,
            "device_type": sess.device_type,
            "created_at": sess.created_at,
            "expires_at": sess.expires_at,
            "expires_in": ttl,
            "guest_peer_id": sess.guest_peer_id,
            "guest_name": sess.guest_name,
        }

    def get_session(self, session_id: str) -> Optional[dict[str, Any]]:
        sid = str(session_id or "").strip()
        if not sid:
            return None
        now = time.time()
        self._prune(now)
        sess = self._sessions.get(sid)
        if sess is None:
            return None
        return {
            "session_id": sess.session_id,
            "host_peer_id": sess.host_peer_id,
            "host_name": sess.host_name,
            "device_type": sess.device_type,
            "created_at": sess.created_at,
            "expires_at": sess.expires_at,
            "expires_in": max(0, int(sess.expires_at - now)),
            "guest_peer_id": sess.guest_peer_id,
            "guest_name": sess.guest_name,
        }

    def is_expired(self, session_id: str) -> bool:
        sid = str(session_id or "").strip()
        if not sid:
            return False
        self._prune()
        return sid in self._expired_ids

    def pair_guest(self, session_id: str, guest_peer_id: str, guest_name: str) -> Optional[dict[str, Any]]:
        sid = str(session_id or "").strip()
        now = time.time()
        self._prune(now)
        sess = self._sessions.get(sid)
        if sess is None:
            return None
        sess.guest_peer_id = str(guest_peer_id).strip()
        sess.guest_name = str(guest_name or guest_peer_id).strip()[:64]
        sess.used_by.add(sess.guest_peer_id)
        return {
            "session_id": sess.session_id,
            "host_peer_id": sess.host_peer_id,
            "host_name": sess.host_name,
            "device_type": sess.device_type,
            "created_at": sess.created_at,
            "expires_at": sess.expires_at,
            "expires_in": max(0, int(sess.expires_at - now)),
            "guest_peer_id": sess.guest_peer_id,
            "guest_name": sess.guest_name,
        }

    def expire_now_for_test(self, session_id: str) -> None:
        sid = str(session_id or "").strip()
        sess = self._sessions.get(sid)
        if sess is not None:
            sess.expires_at = time.time() - 1.0
            self._prune()


DROP_ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">'
    '<rect width="128" height="128" rx="28" fill="#0B0F17"/>'
    '<rect x="10" y="10" width="108" height="108" rx="22" fill="#121826" stroke="#3B82F6" stroke-width="4"/>'
    '<path d="M64 32v44M44 58l20 20 20-20" fill="none" stroke="#60A5FA" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M36 92h56" fill="none" stroke="#3B82F6" stroke-width="9" stroke-linecap="round"/>'
    '</svg>'
)

DROP_MANIFEST_JSON = {
    "name": "NetDrop",
    "short_name": "NetDrop",
    "description": "Transfert direct de photos, vidéos et fichiers entre iPhone, Android et PC.",
    "start_url": "/drop",
    "display": "standalone",
    "background_color": "#0B0F17",
    "theme_color": "#0B0F17",
    "icons": [
        {
            "src": "/drop-icon.svg",
            "sizes": "any",
            "type": "image/svg+xml",
            "purpose": "any maskable",
        }
    ],
}


def build_drop_html(session_id: str = "") -> str:
    """Construit la mini-application web mobile autonome pour Safari iOS (zéro CDN externe)."""
    safe_sid = "".join(ch for ch in str(session_id or "") if ch.isalnum())[:32]
    return """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
<meta name="apple-mobile-web-app-title" content="NetDrop" />
<meta name="theme-color" content="#0B0F17" />
<link rel="manifest" href="/drop-manifest.json" />
<link rel="apple-touch-icon" href="/drop-icon.svg" />
<title>NetDrop — Transfert direct</title>
<style>
  :root {
    --bg: #0B0F17;
    --card: #121826;
    --card-alt: #182235;
    --border: #1E293B;
    --accent: #3B82F6;
    --accent-hover: #2563EB;
    --green: #10B981;
    --orange: #F59E0B;
    --red: #EF4444;
    --text: #F1F5F9;
    --muted: #94A3B8;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body {
    margin: 0; padding: 0; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', sans-serif;
    min-height: 100vh; overflow-x: hidden;
  }
  .wrap {
    max-width: 520px; margin: 0 auto;
    padding: calc(env(safe-area-inset-top, 12px) + 12px) 16px calc(env(safe-area-inset-bottom, 16px) + 20px);
    display: flex; flex-direction: column; gap: 14px;
  }
  .hdr {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
  }
  .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .brand img { width: 32px; height: 32px; border-radius: 9px; flex-shrink: 0; }
  .brand-name { font-size: 19px; font-weight: 700; letter-spacing: -0.02em; }
  .brand-sub { font-size: 11px; color: var(--muted); }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 5px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
    background: var(--card); border: 1px solid var(--border); color: var(--muted);
    white-space: nowrap; flex-shrink: 0;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--orange); }
  .dot.ok { background: var(--green); }
  .dot.err { background: var(--red); }
  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 14px; padding: 16px; display: flex; flex-direction: column; gap: 10px;
  }
  .card-hdr { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .card-title { margin: 0; font-size: 15px; font-weight: 700; }
  .target-box {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 10px 12px; border-radius: 10px; background: var(--card-alt); border: 1px solid var(--border);
  }
  .target-name { font-size: 14px; font-weight: 600; color: var(--text); }
  .target-sub { font-size: 11.5px; color: var(--muted); }
  .btn-pick {
    display: flex; align-items: center; justify-content: center; gap: 8px;
    width: 100%; min-height: 48px; border-radius: 12px; border: none;
    background: var(--accent); color: #FFFFFF; font-size: 15px; font-weight: 700;
    cursor: pointer; text-align: center; padding: 12px 14px;
  }
  .btn-pick:active { background: var(--accent-hover); transform: scale(0.99); }
  .btn-pick.disabled { opacity: 0.5; pointer-events: none; }
  .btn-sm {
    padding: 6px 11px; border-radius: 8px; font-size: 12px; font-weight: 600;
    border: 1px solid var(--border); background: var(--card-alt); color: var(--text);
    cursor: pointer; white-space: nowrap; flex-shrink: 0;
  }
  .btn-sm.primary { background: var(--accent); border-color: var(--accent); color: #FFFFFF; }
  .btn-sm.danger { border-color: rgba(239,68,68,0.5); color: #FCA5A5; background: rgba(239,68,68,0.12); }
  .peer-item {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 10px 12px; border-radius: 10px; background: var(--card-alt); border: 1px solid var(--border);
  }
  .peer-item.selected { border-color: var(--accent); background: rgba(59,130,246,0.12); }
  .tx-item {
    padding: 11px 12px; border-radius: 10px; background: var(--card-alt); border: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 7px;
  }
  .tx-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .tx-name { font-size: 13px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tx-meta { font-size: 11.5px; color: var(--muted); }
  .track { height: 7px; background: #0B1220; border-radius: 999px; overflow: hidden; }
  .fill { height: 100%; background: var(--accent); width: 0%; transition: width 0.15s linear; }
  .fill.done { background: var(--green); }
  .fill.paused { background: var(--orange); }
  .fill.err { background: var(--red); }
  .tx-actions { display: inline-flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .btn-sm.warn { border-color: rgba(245,158,11,0.5); color: #FCD34D; background: rgba(245,158,11,0.14); }
  .preview-img, .preview-vid { max-width: 100%; max-height: 200px; border-radius: 8px; background: #000; }
  .empty { font-size: 12.5px; color: var(--muted); text-align: center; padding: 8px 0; }
  .banner-warn {
    padding: 10px 12px; border-radius: 10px; font-size: 12.5px;
    background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.4); color: #FCD34D;
  }
  .hidden { display: none !important; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }
  .foot-tip { font-size: 11px; color: var(--muted); text-align: center; line-height: 1.45; }
</style>
</head>
<body>
<div class="wrap">
  <header class="hdr">
    <div class="brand">
      <img src="/drop-icon.svg" alt="NetDrop" />
      <div>
        <div class="brand-name">NetDrop</div>
        <div class="brand-sub">Transfert direct sans application</div>
      </div>
    </div>
    <div class="pill"><span class="dot" id="ws-dot"></span><span id="ws-label">Connexion…</span></div>
  </header>

  <div class="banner-warn hidden" id="warn-banner"></div>

  <section class="card">
    <div class="card-hdr">
      <h2 class="card-title">Appareil connecté</h2>
      <span class="brand-sub" id="my-id-label"></span>
    </div>
    <div class="target-box" id="target-box">
      <div>
        <div class="target-name" id="target-name">En attente d'un appareil…</div>
        <div class="target-sub" id="target-sub">Sélectionnez un appareil à proximité ou scannez un QR Code NetDrop.</div>
      </div>
      <span class="dot" id="target-dot"></span>
    </div>
    <label class="btn-pick disabled" id="btn-pick-label" for="file-input">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
      <span>Choisir photos, vidéos ou fichiers</span>
    </label>
    <input class="sr-only" id="file-input" type="file" multiple />
  </section>

  <section class="card">
    <div class="card-hdr">
      <h2 class="card-title">À proximité (même Wi-Fi)</h2>
      <button class="btn-sm" id="btn-scan" type="button">Actualiser</button>
    </div>
    <div id="nearby-list"><div class="empty">Recherche d'appareils sur votre Wi-Fi…</div></div>
  </section>

  <section class="card">
    <h2 class="card-title">Transferts en cours &amp; reçus</h2>
    <div id="tx-list"><div class="empty">Aucun transfert pour le moment.</div></div>
  </section>

  <div class="foot-tip">
    Astuce Safari : touchez le bouton Partager puis « Sur l'écran d'accueil » pour retrouver NetDrop instantanément.
  </div>
</div>

<script>
(function () {
  "use strict";
  var SESSION_ID = "__NETDROP_SESSION_ID__";
  var READ_BLOCK = 256 * 1024;   // 256 Ko max en RAM par tranche file.slice()
  var CHUNK_SIZE = 32 * 1024;    // 32 Ko sûr pour SCTP Safari iOS
  var SAFE_CHUNK = 16 * 1024;
  var HIGH_WATER = 1024 * 1024;  // 1 Mo backpressure iOS
  var LOW_WATER = 256 * 1024;
  var ICE_SERVERS = [
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" },
    { urls: "stun:stun.cloudflare.com:3478" }
  ];

  // SHA-256 streaming pur JS (compatible Safari HTTP/HTTPS sans bloquer la RAM)
  var K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  function Sha256() {
    this.h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalBytes = 0;
    this.w = new Uint32Array(64);
  }
  Sha256.prototype._compress = function (block, offset) {
    var w = this.w, h = this.h, i, j, t1, t2;
    for (i = 0; i < 16; i++) {
      j = offset + i * 4;
      w[i] = ((block[j] << 24) | (block[j+1] << 16) | (block[j+2] << 8) | block[j+3]) >>> 0;
    }
    for (i = 16; i < 64; i++) {
      var a = w[i-15], b = w[i-2];
      var s0 = (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) >>> 0;
      var s1 = (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10)) >>> 0;
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    var A=h[0], B=h[1], C=h[2], D=h[3], E=h[4], F=h[5], G=h[6], H=h[7];
    for (i = 0; i < 64; i++) {
      var S1 = (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7))) >>> 0;
      var ch = ((E & F) ^ ((~E) & G)) >>> 0;
      t1 = (H + S1 + ch + K[i] + w[i]) >>> 0;
      var S0 = (((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) >>> 0;
      var maj = ((A & B) ^ (A & C) ^ (B & C)) >>> 0;
      t2 = (S0 + maj) >>> 0;
      H = G; G = F; F = E; E = (D + t1) >>> 0; D = C; C = B; B = A; A = (t1 + t2) >>> 0;
    }
    h[0]=(h[0]+A)>>>0; h[1]=(h[1]+B)>>>0; h[2]=(h[2]+C)>>>0; h[3]=(h[3]+D)>>>0;
    h[4]=(h[4]+E)>>>0; h[5]=(h[5]+F)>>>0; h[6]=(h[6]+G)>>>0; h[7]=(h[7]+H)>>>0;
  };
  Sha256.prototype.update = function (u8) {
    var pos = 0, len = u8.byteLength;
    this.totalBytes += len;
    if (this.bufLen > 0) {
      var take = Math.min(64 - this.bufLen, len);
      this.buf.set(u8.subarray(0, take), this.bufLen);
      this.bufLen += take; pos += take;
      if (this.bufLen === 64) { this._compress(this.buf, 0); this.bufLen = 0; }
    }
    while (pos + 64 <= len) { this._compress(u8, pos); pos += 64; }
    if (pos < len) { this.buf.set(u8.subarray(pos), 0); this.bufLen = len - pos; }
  };
  Sha256.prototype.hex = function () {
    var bitLen = this.totalBytes * 8;
    var pad = new Uint8Array(this.bufLen < 56 ? (64 - this.bufLen) : (128 - this.bufLen));
    pad[0] = 0x80;
    var hi = Math.floor(bitLen / 0x100000000), lo = bitLen >>> 0;
    var p = pad.length;
    pad[p-8]=(hi>>>24)&255; pad[p-7]=(hi>>>16)&255; pad[p-6]=(hi>>>8)&255; pad[p-5]=hi&255;
    pad[p-4]=(lo>>>24)&255; pad[p-3]=(lo>>>16)&255; pad[p-2]=(lo>>>8)&255; pad[p-1]=lo&255;
    this.update(pad);
    var out = "";
    for (var i = 0; i < 8; i++) out += ("00000000" + this.h[i].toString(16)).slice(-8);
    return out;
  };

  function fmtBytes(b) {
    if (!b || b < 1024) return (b || 0) + " o";
    if (b < 1048576) return (b / 1024).toFixed(1) + " Ko";
    if (b < 1073741824) return (b / 1048576).toFixed(2) + " Mo";
    return (b / 1073741824).toFixed(2) + " Go";
  }
  function esc(s) {
    return String(s || "").replace(/[&<>"']/g, function (c) {
      return { "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c];
    });
  }
  function randCode(n) {
    var chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", s = "";
    for (var i = 0; i < n; i++) s += chars.charAt(Math.floor(Math.random() * chars.length));
    return s;
  }
  function detectName() {
    var ua = navigator.userAgent || "";
    if (/iPhone/i.test(ua)) return "iPhone (Safari)";
    if (/iPad/i.test(ua)) return "iPad (Safari)";
    if (/Android/i.test(ua)) return "Android (Web)";
    return "Navigateur Web";
  }
  function readSlice(blob) {
    if (blob.arrayBuffer) return blob.arrayBuffer();
    return new Promise(function (resolve, reject) {
      var fr = new FileReader();
      fr.onload = function () { resolve(fr.result); };
      fr.onerror = function () { reject(fr.error || new Error("Lecture fichier impossible")); };
      fr.readAsArrayBuffer(blob);
    });
  }
  function stripCand(c) { return String(c || "").replace(/^candidate:\\s*/i, "").trim(); }
  function ensureCand(c) { var t = String(c || "").trim(); return !t ? "" : (/^candidate:/i.test(t) ? t : "candidate:" + t); }

  var myId = "ND-WEB-" + randCode(4);
  var myName = detectName();
  var ws = null;
  var activeTarget = null; // { id, name, type }
  var nearbyPeers = [];
  var outgoing = new Map();
  var incoming = new Map();
  var earlyIce = new Map();
  var txCards = new Map();

  var wsDot = document.getElementById("ws-dot");
  var wsLabel = document.getElementById("ws-label");
  var myIdLabel = document.getElementById("my-id-label");
  var warnBanner = document.getElementById("warn-banner");
  var targetNameEl = document.getElementById("target-name");
  var targetSubEl = document.getElementById("target-sub");
  var targetDot = document.getElementById("target-dot");
  var btnPickLabel = document.getElementById("btn-pick-label");
  var fileInput = document.getElementById("file-input");
  var nearbyList = document.getElementById("nearby-list");
  var txList = document.getElementById("tx-list");

  myIdLabel.textContent = myId;

  function showWarn(msg) {
    if (!msg) { warnBanner.classList.add("hidden"); warnBanner.textContent = ""; return; }
    warnBanner.textContent = msg;
    warnBanner.classList.remove("hidden");
  }
  function setTarget(peer) {
    activeTarget = peer;
    if (peer && peer.id) {
      targetNameEl.textContent = peer.name || peer.id;
      targetSubEl.textContent = "ID " + peer.id + " • Prêt à envoyer et recevoir";
      targetDot.className = "dot ok";
      btnPickLabel.classList.remove("disabled");
    } else {
      targetNameEl.textContent = "En attente d'un appareil…";
      targetSubEl.textContent = "Sélectionnez un appareil à proximité ou scannez un QR Code NetDrop.";
      targetDot.className = "dot";
      btnPickLabel.classList.add("disabled");
    }
    renderNearby();
  }
  function renderNearby() {
    if (!nearbyPeers.length) {
      nearbyList.innerHTML = '<div class="empty">Aucun autre appareil détecté sur ce Wi-Fi.</div>';
      return;
    }
    nearbyList.innerHTML = "";
    nearbyPeers.forEach(function (p) {
      var div = document.createElement("div");
      div.className = "peer-item" + (activeTarget && activeTarget.id === p.id ? " selected" : "");
      div.innerHTML =
        '<div><div class="target-name">' + esc(p.name || p.id) + '</div>' +
        '<div class="target-sub">' + esc(p.id) + ' • Même Wi-Fi</div></div>' +
        '<button type="button" class="btn-sm primary">' +
        (activeTarget && activeTarget.id === p.id ? "Actif" : "Choisir") + '</button>';
      div.querySelector("button").addEventListener("click", function () {
        setTarget({ id: p.id, name: p.name || p.id, type: p.type || "pc" });
        showWarn("");
      });
      nearbyList.appendChild(div);
    });
  }
  function ensureTxCard(tid, name, direction, total) {
    var empty = txList.querySelector(".empty");
    if (empty) empty.remove();
    var item = txCards.get(tid);
    if (!item) {
      var el = document.createElement("div");
      el.className = "tx-item";
      el.innerHTML =
        '<div class="tx-top"><div class="tx-name"></div>' +
        '<div class="tx-actions">' +
        '<button type="button" class="btn-sm warn btn-pause hidden">⏸ Pause</button>' +
        '<button type="button" class="btn-sm danger btn-cancel">Annuler</button>' +
        '</div></div>' +
        '<div class="track"><div class="fill"></div></div>' +
        '<div class="tx-meta"></div><div class="tx-extra"></div>';
      txList.insertBefore(el, txList.firstChild);
      item = {
        el: el,
        nameEl: el.querySelector(".tx-name"),
        btnPause: el.querySelector(".btn-pause"),
        btn: el.querySelector(".btn-cancel"),
        fill: el.querySelector(".fill"),
        meta: el.querySelector(".tx-meta"),
        extra: el.querySelector(".tx-extra"),
        paused: false
      };
      item.btnPause.addEventListener("click", function () {
        if (item.btnPause.disabled) return;
        item.btnPause.disabled = true;
        setTimeout(function () { item.btnPause.disabled = false; }, 450);
        if (item.paused) resumeTransfer(tid);
        else pauseTransfer(tid);
      });
      item.btn.addEventListener("click", function () {
        if (item.btn.disabled) return;
        item.btn.disabled = true;
        item.btnPause.classList.add("hidden");
        item.btn.textContent = "Annulation…";
        item.meta.textContent = "Annulation…";
        cancelTransfer(tid);
      });
      txCards.set(tid, item);
    }
    item.nameEl.textContent = (direction === "send" ? "Envoi : " : "Réception : ") + name;
    item.meta.textContent = "Connexion… (0 / " + fmtBytes(total) + ")";
    return item;
  }
  function updateTxCard(tid, pct, metaTxt, state) {
    var item = txCards.get(tid);
    if (!item) return;
    item.fill.style.width = Math.max(0, Math.min(100, pct)).toFixed(1) + "%";
    item.meta.textContent = metaTxt;
    if (state === "active") {
      item.paused = false;
      item.fill.className = "fill";
      item.btnPause.className = "btn-sm warn btn-pause";
      item.btnPause.textContent = "⏸ Pause";
      item.btn.classList.remove("hidden");
    } else if (state === "paused") {
      item.paused = true;
      item.fill.className = "fill paused";
      item.btnPause.className = "btn-sm primary btn-pause";
      item.btnPause.textContent = "▶ Reprendre";
      item.btn.classList.remove("hidden");
    } else if (state === "done") {
      item.paused = false;
      item.fill.className = "fill done";
      item.btnPause.classList.add("hidden");
      item.btn.classList.add("hidden");
    } else if (state === "err" || state === "cancelled") {
      item.paused = false;
      item.fill.className = "fill err";
      item.btnPause.classList.add("hidden");
      item.btn.classList.add("hidden");
    }
  }
  function sendSig(obj) {
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify(obj));
      return true;
    }
    return false;
  }
  function connectWs() {
    var proto = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(proto + "//" + location.host + "/");
    ws.onopen = function () {
      wsDot.className = "dot ok";
      wsLabel.textContent = "Connecté";
      sendSig({ type: "register", peer_id: myId, name: myName, device_type: "mobile", peers: [] });
      if (SESSION_ID) {
        sendSig({ type: "join_drop_session", session_id: SESSION_ID });
      }
      sendSig({ type: "scan_nearby" });
    };
    ws.onclose = function () {
      wsDot.className = "dot err";
      wsLabel.textContent = "Hors ligne";
      setTimeout(connectWs, 2500);
    };
    ws.onmessage = function (ev) {
      var msg;
      try { msg = JSON.parse(ev.data); } catch (_e) { return; }
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "nearby_peers") {
        nearbyPeers = (msg.peers || []).filter(function (p) { return p && p.id && p.id !== myId; });
        renderNearby();
        if (!activeTarget && !SESSION_ID && nearbyPeers.length === 1) {
          setTarget(nearbyPeers[0]);
        }
        return;
      }
      if (msg.type === "drop_session_paired") {
        showWarn("");
        setTarget({ id: msg.host_peer_id, name: msg.host_name || msg.host_peer_id, type: msg.device_type || "mobile" });
        return;
      }
      if (msg.type === "drop_session_expired") {
        showWarn("Ce lien QR Code a expiré (validité 10 min). Générez un nouveau QR Code sur NetDrop.");
        return;
      }
      if (msg.type === "offer") { handleOffer(msg); return; }
      if (msg.type === "answer") {
        var tx = outgoing.get(msg.transfer_id);
        if (tx && tx.onAnswer) tx.onAnswer(msg);
        return;
      }
      if (msg.type === "ice_candidate" || msg.type === "ice-candidate" || msg.type === "candidate") {
        var tid = msg.transfer_id;
        var payload = msg.payload || msg.candidate;
        if (!tid || !payload) return;
        var tx2 = outgoing.get(tid);
        if (tx2) { addRemoteIce(tx2.pc, tx2.pendingIce, payload); return; }
        var rx2 = incoming.get(tid);
        if (rx2) { addRemoteIce(rx2.pc, rx2.pendingIce, payload); return; }
        if (!earlyIce.has(tid)) earlyIce.set(tid, []);
        earlyIce.get(tid).push(payload);
        return;
      }
      if (msg.type === "cancel" || msg.type === "transfer_cancel") {
        cleanupTransfer(msg.transfer_id, "Annulé par l'autre appareil.");
        return;
      }
      if (msg.type === "transfer_pause") {
        handleRemotePause(msg.transfer_id);
        return;
      }
      if (msg.type === "transfer_resume") {
        handleRemoteResume(msg.transfer_id, msg);
        return;
      }
      if (msg.type === "error" && msg.transfer_id) {
        cleanupTransfer(msg.transfer_id, msg.message || "Erreur de connexion.");
      }
    };
  }
  function waitIce(pc, ms) {
    if (pc.iceGatheringState === "complete") return Promise.resolve();
    return new Promise(function (resolve) {
      var done = false;
      var timer = setTimeout(finish, ms || 3500);
      function finish() {
        if (done) return;
        done = true; clearTimeout(timer);
        pc.removeEventListener("icegatheringstatechange", onState);
        resolve();
      }
      function onState() { if (pc.iceGatheringState === "complete") finish(); }
      pc.addEventListener("icegatheringstatechange", onState);
    });
  }
  function addRemoteIce(pc, queue, raw) {
    var obj = typeof raw === "string" ? { candidate: raw, sdpMid: "0", sdpMLineIndex: 0 } : raw;
    if (!obj || !obj.candidate) return;
    var norm = { candidate: ensureCand(obj.candidate), sdpMid: obj.sdpMid != null ? obj.sdpMid : "0", sdpMLineIndex: obj.sdpMLineIndex != null ? obj.sdpMLineIndex : 0 };
    if (pc.remoteDescription && pc.remoteDescription.type) {
      pc.addIceCandidate(norm).catch(function () {});
    } else {
      queue.push(norm);
    }
  }
  function flushIce(pc, queue) {
    while (queue.length) {
      pc.addIceCandidate(queue.shift()).catch(function () {});
    }
  }
  function cleanupTransfer(tid, reason) {
    var tx = outgoing.get(tid);
    if (tx) {
      tx.cancelled = true;
      tx.paused = false;
      if (tx.resumeResolver) { var rr = tx.resumeResolver; tx.resumeResolver = null; rr(); }
      outgoing.delete(tid);
      try { if (tx.channel) tx.channel.close(); } catch (_e) {}
      try { if (tx.pc) tx.pc.close(); } catch (_e) {}
      if (reason) updateTxCard(tid, 0, reason, "cancelled");
    }
    var rx = incoming.get(tid);
    if (rx) {
      rx.cancelled = true;
      rx.paused = false;
      rx.parts = [];
      incoming.delete(tid);
      try { if (rx.channel) rx.channel.close(); } catch (_e) {}
      try { if (rx.pc) rx.pc.close(); } catch (_e) {}
      if (reason) updateTxCard(tid, 0, reason, "cancelled");
    }
  }
  function pauseTransfer(tid, fromRemote) {
    var byRemote = !!fromRemote;
    var tx = outgoing.get(tid);
    if (tx && !tx.cancelled && !tx.done && !tx.paused) {
      tx.paused = true;
      if (!byRemote) {
        if (tx.channel && tx.channel.readyState === "open") {
          try { tx.channel.send(JSON.stringify({ type: "transfer_pause", transfer_id: tid })); } catch (_e) {}
        }
        sendSig({ type: "transfer_pause", to: tx.peerId, transfer_id: tid });
      } else if (tx.channel && tx.channel.readyState === "open") {
        try { tx.channel.send(JSON.stringify({ type: "transfer_pause_ack", transfer_id: tid })); } catch (_e) {}
      }
      var txPct = tx.totalBytes > 0 ? (tx.offset * 100 / tx.totalBytes) : 0;
      updateTxCard(tid, txPct, (byRemote ? "Mis en pause par l'autre appareil" : "En pause") + " (" + txPct.toFixed(0) + "%) • 0 Ko/s", "paused");
      return;
    }
    var rx = incoming.get(tid);
    if (rx && !rx.cancelled && !rx.paused) {
      rx.paused = true;
      rx.pauseAckReceived = byRemote;
      if (!byRemote) {
        if (rx.channel && rx.channel.readyState === "open") {
          try { rx.channel.send(JSON.stringify({ type: "transfer_pause", transfer_id: tid })); } catch (_e) {}
        }
        sendSig({ type: "transfer_pause", to: rx.peerId, transfer_id: tid });
      }
      var rxPct = rx.totalBytes > 0 ? (rx.received * 100 / rx.totalBytes) : 0;
      updateTxCard(tid, rxPct, (byRemote ? "Mis en pause par l'autre appareil" : "En pause") + " (" + rxPct.toFixed(0) + "%) • 0 Ko/s", "paused");
    }
  }
  function resumeTransfer(tid) {
    var tx = outgoing.get(tid);
    if (tx && !tx.cancelled && !tx.done && tx.paused) {
      if (tx.channel && tx.channel.readyState === "open") {
        try { tx.channel.send(JSON.stringify({ type: "transfer_resume", transfer_id: tid, request_offset: true })); } catch (_e) {}
      }
      sendSig({ type: "transfer_resume", to: tx.peerId, transfer_id: tid, request_offset: true });
      return;
    }
    var rx = incoming.get(tid);
    if (rx && !rx.cancelled) {
      rx.paused = false;
      rx.awaitingResumeAck = !rx.pauseAckReceived;
      rx.pauseAckReceived = false;
      var msgObj = { type: "transfer_resume", transfer_id: tid, file_index: 0, bytes_received: rx.received, payload: { file_index: 0, bytes_received: rx.received } };
      if (rx.channel && rx.channel.readyState === "open") {
        try { rx.channel.send(JSON.stringify(msgObj)); } catch (_e) {}
      }
      sendSig({ type: "transfer_resume", to: rx.peerId, transfer_id: tid, file_index: 0, bytes_received: rx.received, payload: { file_index: 0, bytes_received: rx.received } });
      var rxPct = rx.totalBytes > 0 ? (rx.received * 100 / rx.totalBytes) : 0;
      updateTxCard(tid, rxPct, rxPct.toFixed(0) + "% • " + fmtBytes(rx.received) + " / " + fmtBytes(rx.totalBytes), "active");
    }
  }
  function handleRemotePause(tid) {
    pauseTransfer(tid, true);
  }
  function handleRemoteResume(tid, msg) {
    var payload = (msg && msg.payload && typeof msg.payload === "object") ? msg.payload : {};
    var rawBytes = (msg && msg.bytes_received != null) ? msg.bytes_received : payload.bytes_received;
    var tx = outgoing.get(tid);
    if (tx && !tx.cancelled && !tx.done) {
      if (rawBytes != null && isFinite(Number(rawBytes))) {
        tx.pendingResumeOffset = Math.max(0, Math.floor(Number(rawBytes)));
      }
      tx.paused = false;
      if (tx.resumeResolver) { var rr = tx.resumeResolver; tx.resumeResolver = null; rr(); }
      return;
    }
    var rx = incoming.get(tid);
    if (rx && !rx.cancelled) {
      resumeTransfer(tid);
    }
  }
  function cancelTransfer(tid) {
    var rec = outgoing.get(tid) || incoming.get(tid);
    if (!rec || rec.cancelled) return;
    if (rec.channel && rec.channel.readyState === "open") {
      try { rec.channel.send(JSON.stringify({ type: "transfer_cancel", transfer_id: tid })); } catch (_e) {}
    }
    if (rec.peerId) {
      sendSig({ type: "transfer_cancel", to: rec.peerId, transfer_id: tid });
    }
    cleanupTransfer(tid, "Transfert annulé");
  }

  function sendFile(file) {
    if (!activeTarget || !activeTarget.id) {
      showWarn("Connectez d'abord un appareil Android ou PC.");
      return;
    }
    var tid = "web-" + randCode(6) + "-" + Date.now().toString(36);
    ensureTxCard(tid, file.name, "send", file.size);
    var pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    var channel = pc.createDataChannel("netdrop", { ordered: true });
    channel.binaryType = "arraybuffer";
    channel.bufferedAmountLowThreshold = LOW_WATER;

    var tx = {
      tid: tid, peerId: activeTarget.id, pc: pc, channel: channel,
      cancelled: false, paused: false, done: false, sdpSent: false,
      totalBytes: file.size, offset: 0, hashedBytes: 0,
      resumeResolver: null, pendingResumeOffset: null,
      pendingIce: [], waiters: {}, queue: []
    };
    outgoing.set(tid, tx);

    function waitCtrl(type, timeoutMs) {
      for (var i = 0; i < tx.queue.length; i++) {
        if (tx.queue[i].type === type) return Promise.resolve(tx.queue.splice(i, 1)[0]);
      }
      return new Promise(function (resolve, reject) {
        var timer = setTimeout(function () { delete tx.waiters[type]; reject(new Error("Délai dépassé (" + type + ")")); }, timeoutMs || 45000);
        tx.waiters[type] = function (m) { clearTimeout(timer); delete tx.waiters[type]; resolve(m); };
      });
    }
    channel.onmessage = function (ev) {
      if (typeof ev.data !== "string") return;
      try {
        var m = JSON.parse(ev.data);
        if (m.type === "cancel" || m.type === "transfer_cancel") {
          cleanupTransfer(tid, "Annulé par l'autre appareil.");
          return;
        }
        if (m.type === "transfer_pause") {
          handleRemotePause(tid);
          return;
        }
        if (m.type === "transfer_resume") {
          handleRemoteResume(tid, m);
          return;
        }
        if (tx.waiters[m.type]) tx.waiters[m.type](m);
        else tx.queue.push(m);
      } catch (_e) {}
    };
    pc.onicecandidate = function (ev) {
      if (ev.candidate && ev.candidate.candidate && tx.sdpSent) {
        sendSig({
          type: "ice_candidate", to: tx.peerId, transfer_id: tid,
          payload: { candidate: stripCand(ev.candidate.candidate), sdpMid: ev.candidate.sdpMid || "0", sdpMLineIndex: ev.candidate.sdpMLineIndex || 0 }
        });
      }
    };
    var openProm = new Promise(function (resolve, reject) {
      var tm = setTimeout(function () { reject(new Error("Canal WebRTC indisponible.")); }, 30000);
      channel.onopen = function () { clearTimeout(tm); resolve(); };
      channel.onerror = function () { clearTimeout(tm); reject(new Error("Erreur WebRTC.")); };
      pc.onconnectionstatechange = function () {
        if (pc.connectionState === "failed") { clearTimeout(tm); reject(new Error("Connexion P2P échouée.")); }
      };
    });
    var ansProm = new Promise(function (resolve, reject) {
      var tm = setTimeout(function () { reject(new Error("Aucune réponse de l'appareil.")); }, 35000);
      tx.onAnswer = function (m) { clearTimeout(tm); resolve(m); };
    });

    pc.createOffer()
      .then(function (o) { return pc.setLocalDescription(o); })
      .then(function () { return waitIce(pc, 3500); })
      .then(function () {
        tx.sdpSent = true;
        sendSig({ type: "offer", to: tx.peerId, transfer_id: tid, payload: { sdp: pc.localDescription.sdp, type: pc.localDescription.type } });
        return ansProm;
      })
      .then(function (ansMsg) {
        var ans = ansMsg.payload || {};
        return pc.setRemoteDescription(new RTCSessionDescription({ sdp: ans.sdp, type: ans.type }));
      })
      .then(function () {
        var early = earlyIce.get(tid);
        if (early) { earlyIce.delete(tid); early.forEach(function (ep) { addRemoteIce(pc, tx.pendingIce, ep); }); }
        flushIce(pc, tx.pendingIce);
        return openProm;
      })
      .then(function () {
        channel.send(JSON.stringify({
          type: "transfer_init",
          transfer_id: tid,
          sender_id: myId,
          sender_name: myName,
          manifest: {
            is_folder: false,
            root_name: file.name,
            total_bytes: file.size,
            file_count: 1,
            files: [{ index: 0, rel_path: file.name, size: file.size }]
          }
        }));
        return waitCtrl("transfer_ready", 25000);
      })
      .then(function (readyMsg) {
        var hasher = new Sha256();
        var chunk = CHUNK_SIZE;
        var offset = Math.max(0, Math.min(file.size, Number(readyMsg.resume_offset || 0)));
        tx.offset = offset;
        tx.hashedBytes = offset;
        var startedAt = Date.now();
        function waitPaused() {
          if (!tx.paused || tx.cancelled) return Promise.resolve();
          return new Promise(function (resolve) { tx.resumeResolver = resolve; });
        }
        function waitDrain() {
          if (channel.bufferedAmount < HIGH_WATER || tx.paused || tx.cancelled) return Promise.resolve();
          return new Promise(function (resolve) {
            var done = false;
            var tm = setTimeout(finish, 4000);
            function finish() {
              if (done) return;
              done = true; clearTimeout(tm);
              channel.removeEventListener("bufferedamountlow", onLow);
              resolve();
            }
            function onLow() { finish(); }
            channel.addEventListener("bufferedamountlow", onLow);
          });
        }
        function hashPrefix(limit) {
          var p = 0;
          function step() {
            if (p >= limit) return Promise.resolve();
            var e = Math.min(p + READ_BLOCK, limit);
            return readSlice(file.slice(p, e)).then(function (ab) { hasher.update(new Uint8Array(ab)); p = e; return step(); });
          }
          return step();
        }
        function onResumed() {
          if (tx.cancelled) return Promise.resolve(false);
          var targetOff = (tx.pendingResumeOffset != null) ? tx.pendingResumeOffset : offset;
          tx.pendingResumeOffset = null;
          targetOff = Math.max(0, Math.min(file.size, Math.floor(targetOff)));
          var prep = Promise.resolve();
          if (targetOff !== tx.hashedBytes) {
            hasher = new Sha256();
            prep = hashPrefix(targetOff).then(function () { tx.hashedBytes = targetOff; });
          }
          return prep.then(function () {
            offset = targetOff;
            tx.offset = offset;
            startedAt = Date.now();
            if (channel.readyState === "open") {
              try { channel.send(JSON.stringify({ type: "file_resume_ack", transfer_id: tid, index: 0, offset: offset })); } catch (_e) {}
            }
            var pct = file.size > 0 ? (offset * 100 / file.size) : 0;
            updateTxCard(tid, pct, pct.toFixed(0) + "% • " + fmtBytes(offset) + " / " + fmtBytes(file.size), "active");
            return pump();
          });
        }
        function pump() {
          if (tx.cancelled) return Promise.resolve(false);
          if (tx.paused) return waitPaused().then(onResumed);
          if (offset >= file.size) return Promise.resolve(true);
          var end = Math.min(offset + READ_BLOCK, file.size);
          return readSlice(file.slice(offset, end)).then(function (ab) {
            if (tx.cancelled) return false;
            if (tx.paused) return waitPaused().then(onResumed);
            var u8 = new Uint8Array(ab);
            var pos = 0;
            function sendSub() {
              while (pos < u8.byteLength) {
                if (tx.cancelled) return Promise.resolve(false);
                if (tx.paused) return waitPaused().then(onResumed);
                if (channel.bufferedAmount >= HIGH_WATER) return waitDrain().then(sendSub);
                var sub = u8.subarray(pos, Math.min(pos + chunk, u8.byteLength));
                try {
                  channel.send(sub);
                } catch (_err) {
                  if (chunk > SAFE_CHUNK) { chunk = SAFE_CHUNK; continue; }
                  throw _err;
                }
                hasher.update(sub);
                pos += sub.byteLength;
                offset += sub.byteLength;
                tx.offset = offset;
                tx.hashedBytes = offset;
                var sec = Math.max(0.05, (Date.now() - startedAt) / 1000);
                var pct = file.size > 0 ? (offset * 100 / file.size) : 100;
                updateTxCard(tid, pct, pct.toFixed(0) + "% • " + fmtBytes(offset) + " / " + fmtBytes(file.size) + " • " + ((offset / 1048576) / sec).toFixed(2) + " Mo/s", "active");
              }
              return pump();
            }
            return sendSub();
          });
        }
        return hashPrefix(offset).then(pump).then(function (ok) {
          if (!ok) return null;
          channel.send(JSON.stringify({ type: "file_end", index: 0, sha256: hasher.hex() }));
          return waitCtrl("file_ack", 90000);
        });
      })
      .then(function (ack) {
        if (!ack || tx.cancelled) return null;
        if (!ack.ok) throw new Error(ack.error || "Erreur de vérification SHA-256.");
        return waitCtrl("transfer_done", 90000);
      })
      .then(function (doneMsg) {
        if (!doneMsg || tx.cancelled) return;
        tx.done = true;
        outgoing.delete(tid);
        updateTxCard(tid, 100, "Envoyé • " + fmtBytes(file.size), "done");
        setTimeout(function () {
          try { channel.close(); } catch (_e) {}
          try { pc.close(); } catch (_e) {}
        }, 400);
      })
      .catch(function (err) {
        if (tx.cancelled) return;
        outgoing.delete(tid);
        updateTxCard(tid, 0, "Erreur : " + String((err && err.message) || err), "err");
        try { channel.close(); } catch (_e) {}
        try { pc.close(); } catch (_e) {}
      });
  }

  function handleOffer(msg) {
    var tid = msg.transfer_id;
    var senderId = msg.from;
    var offer = msg.payload || {};
    if (!tid || !senderId || !offer.sdp) return;
    var pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    var rx = {
      tid: tid, peerId: senderId, pc: pc, channel: null, cancelled: false,
      paused: false, pauseAckReceived: false, awaitingResumeAck: false,
      pendingIce: [], manifest: null, hasher: null, parts: [], received: 0, fileName: "fichier", startedAt: Date.now()
    };
    incoming.set(tid, rx);
    pc.onicecandidate = function (ev) {
      if (ev.candidate && ev.candidate.candidate) {
        sendSig({
          type: "ice_candidate", to: senderId, transfer_id: tid,
          payload: { candidate: stripCand(ev.candidate.candidate), sdpMid: ev.candidate.sdpMid || "0", sdpMLineIndex: ev.candidate.sdpMLineIndex || 0 }
        });
      }
    };
    pc.ondatachannel = function (ev) {
      var ch = ev.channel;
      rx.channel = ch;
      ch.binaryType = "arraybuffer";
      ch.onmessage = function (mev) { handleRxData(rx, ch, mev.data); };
    };
    var early = earlyIce.get(tid);
    if (early) { earlyIce.delete(tid); early.forEach(function (ep) { addRemoteIce(pc, rx.pendingIce, ep); }); }
    pc.setRemoteDescription(new RTCSessionDescription({ sdp: offer.sdp, type: offer.type }))
      .then(function () { flushIce(pc, rx.pendingIce); return pc.createAnswer(); })
      .then(function (ans) { return pc.setLocalDescription(ans); })
      .then(function () { return waitIce(pc, 3500); })
      .then(function () {
        sendSig({ type: "answer", to: senderId, transfer_id: tid, payload: { sdp: pc.localDescription.sdp, type: pc.localDescription.type } });
      })
      .catch(function (err) { cleanupTransfer(tid, "Erreur réception : " + String((err && err.message) || err)); });
  }

  function handleRxData(rx, ch, data) {
    if (rx.cancelled) return;
    if (typeof data === "string") {
      var m;
      try { m = JSON.parse(data); } catch (_e) { return; }
      if (m.type === "cancel" || m.type === "transfer_cancel") {
        cleanupTransfer(rx.tid, "Annulé par l'autre appareil.");
        return;
      }
      if (m.type === "transfer_pause") {
        handleRemotePause(rx.tid);
        return;
      }
      if (m.type === "transfer_pause_ack") {
        rx.pauseAckReceived = true;
        return;
      }
      if (m.type === "transfer_resume") {
        handleRemoteResume(rx.tid, m);
        return;
      }
      if (m.type === "file_resume_ack") {
        rx.awaitingResumeAck = false;
        return;
      }
      if (m.type === "transfer_init") {
        rx.manifest = m.manifest || {};
        rx.fileName = (rx.manifest.files && rx.manifest.files[0] && rx.manifest.files[0].rel_path) || rx.manifest.root_name || "fichier";
        rx.totalBytes = Number(rx.manifest.total_bytes || 0);
        rx.hasher = new Sha256();
        rx.parts = [];
        rx.received = 0;
        rx.startedAt = Date.now();
        ensureTxCard(rx.tid, rx.fileName, "receive", rx.totalBytes);
        ch.send(JSON.stringify({ type: "transfer_ready", resume_offset: 0 }));
        return;
      }
      if (m.type === "file_end") {
        var gotHash = rx.hasher ? rx.hasher.hex() : "";
        var ok = !m.sha256 || gotHash === String(m.sha256).toLowerCase();
        if (!ok) {
          ch.send(JSON.stringify({ type: "file_ack", index: 0, ok: false, error: "SHA-256 invalide" }));
          cleanupTransfer(rx.tid, "Fichier corrompu (SHA-256 invalide).");
          return;
        }
        var blob = new Blob(rx.parts, { type: "application/octet-stream" });
        rx.parts = [];
        var blobUrl = URL.createObjectURL(blob);
        var card = txCards.get(rx.tid);
        if (card) {
          var isImg = /\.(?:jpe?g|png|gif|webp|heic)$/i.test(rx.fileName);
          var isVid = /\.(?:mp4|mov|m4v|webm)$/i.test(rx.fileName);
          var html = "";
          if (isImg) html += '<img class="preview-img" src="' + blobUrl + '" alt="Aperçu" />';
          else if (isVid) html += '<video class="preview-vid" src="' + blobUrl + '" controls playsinline></video>';
          html += '<div style="margin-top:8px;"><a class="btn-sm primary" style="display:inline-block;text-decoration:none;" href="' + blobUrl + '" download="' + esc(rx.fileName) + '">Enregistrer / Ouvrir</a></div>';
          card.extra.innerHTML = html;
        }
        try {
          var a = document.createElement("a");
          a.href = blobUrl; a.download = rx.fileName;
          document.body.appendChild(a); a.click(); a.remove();
        } catch (_e) {}
        ch.send(JSON.stringify({ type: "file_ack", index: 0, ok: true }));
        ch.send(JSON.stringify({ type: "transfer_done", ok: true }));
        incoming.delete(rx.tid);
        updateTxCard(rx.tid, 100, "Reçu • " + fmtBytes(rx.received), "done");
        setTimeout(function () {
          try { ch.close(); } catch (_e) {}
          try { rx.pc.close(); } catch (_e) {}
        }, 600);
        return;
      }
      return;
    }
    if (rx.paused || rx.awaitingResumeAck) return;
    var u8 = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer || data, data.byteOffset || 0, data.byteLength);
    if (rx.hasher) rx.hasher.update(u8);
    rx.parts.push(new Uint8Array(u8));
    rx.received += u8.byteLength;
    var sec = Math.max(0.05, (Date.now() - rx.startedAt) / 1000);
    var pct = rx.totalBytes > 0 ? (rx.received * 100 / rx.totalBytes) : 0;
    updateTxCard(rx.tid, pct, pct.toFixed(0) + "% • " + fmtBytes(rx.received) + " / " + fmtBytes(rx.totalBytes) + " • " + ((rx.received / 1048576) / sec).toFixed(2) + " Mo/s", "active");
  }

  fileInput.addEventListener("change", function () {
    var files = Array.prototype.slice.call(fileInput.files || []);
    fileInput.value = "";
    files.forEach(function (f) { sendFile(f); });
  });
  document.getElementById("btn-scan").addEventListener("click", function () {
    sendSig({ type: "scan_nearby" });
  });

  connectWs();
})();
</script>
</body>
</html>""".replace("__NETDROP_SESSION_ID__", safe_sid)


def register_drop_routes(app: web.Application, server: Any) -> None:
    """Enregistre les routes /drop et /api/drop/* sur l'application aiohttp."""

    async def _handle_drop_page(request: web.Request) -> web.Response:
        sid = str(request.match_info.get("session_id") or "").strip()
        return web.Response(
            text=build_drop_html(sid),
            content_type="text/html",
            charset="utf-8",
            headers={"Cache-Control": "no-store"},
        )

    async def _handle_manifest(_request: web.Request) -> web.Response:
        return web.json_response(DROP_MANIFEST_JSON, content_type="application/manifest+json")

    async def _handle_icon(_request: web.Request) -> web.Response:
        return web.Response(text=DROP_ICON_SVG, content_type="image/svg+xml", charset="utf-8")

    async def _handle_create_session(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            body = {}
        host_peer_id = str(body.get("host_peer_id") or "").strip()
        if not host_peer_id:
            return web.json_response({"ok": False, "error": "host_peer_id requis."}, status=400)
        host_name = str(body.get("host_name") or host_peer_id).strip()[:64]
        device_type = str(body.get("device_type") or "mobile").strip().lower()
        sess = server.drop_sessions.create_session(host_peer_id, host_name, device_type)
        scheme = request.headers.get("X-Forwarded-Proto") or request.scheme or "https"
        host_hdr = request.headers.get("Host") or "netdrop-signaling.onrender.com"
        url = f"{scheme}://{host_hdr}/drop/{sess['session_id']}"
        return web.json_response(
            {
                "ok": True,
                "session_id": sess["session_id"],
                "url": url,
                "expires_in": sess["expires_in"],
                "expires_at": sess["expires_at"],
            },
            status=201,
        )

    async def _handle_get_session(request: web.Request) -> web.Response:
        sid = str(request.match_info.get("session_id") or "").strip()
        sess = server.drop_sessions.get_session(sid)
        if sess is None:
            if server.drop_sessions.is_expired(sid):
                return web.json_response({"ok": False, "error": "Session expirée."}, status=410)
            return web.json_response({"ok": False, "error": "Session introuvable."}, status=404)
        host_online = sess["host_peer_id"] in server._clients
        return web.json_response(
            {
                "ok": True,
                "session_id": sess["session_id"],
                "host_peer_id": sess["host_peer_id"],
                "host_name": sess["host_name"],
                "device_type": sess["device_type"],
                "host_online": host_online,
                "expires_in": sess["expires_in"],
                "expires_at": sess["expires_at"],
            }
        )

    app.router.add_get("/drop", _handle_drop_page)
    app.router.add_get("/drop/{session_id}", _handle_drop_page)
    app.router.add_get("/drop-manifest.json", _handle_manifest)
    app.router.add_get("/drop-icon.svg", _handle_icon)
    app.router.add_post("/api/drop/session", _handle_create_session)
    app.router.add_get("/api/drop/session/{session_id}", _handle_get_session)
