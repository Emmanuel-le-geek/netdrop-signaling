"""NetDrop — Utilitaires cryptographiques de licences (codes, SHA-256, Ed25519).

- Génération de clés lisibles sans caractères ambigus (O, 0, I, 1).
- Normalisation robuste des clés saisies par les clients.
- Hachage SHA-256 (les clés en clair ne sont JAMAIS stockées en base).
- Signature et vérification de jetons hors-ligne via Ed25519.
- CLI : `python license_crypto.py --generate-keys`
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import secrets
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

# Alphabet strictement sans O, 0, I, 1
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_CODE_GROUP_LEN = 4
_CODE_GROUPS = 3
_CODE_PREFIX = "ND-PRO"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def generate_license_code(prefix: str = _CODE_PREFIX) -> str:
    """Génère une clé au format `ND-PRO-XXXX-XXXX-XXXX` sans O/0/I/1."""
    clean_prefix = re.sub(r"[^A-Z0-9-]", "", str(prefix or _CODE_PREFIX).upper()).strip("-") or _CODE_PREFIX
    groups = [
        "".join(secrets.choice(CODE_ALPHABET) for _ in range(_CODE_GROUP_LEN))
        for _ in range(_CODE_GROUPS)
    ]
    return f"{clean_prefix}-" + "-".join(groups)


def normalize_license_code(raw: str) -> str:
    """Normalise une clé saisie (majuscules, espaces retirés, tirets normalisés)."""
    text = str(raw or "").strip().upper()
    text = text.replace("\u2013", "-").replace("\u2014", "-").replace("\u2212", "-")
    text = re.sub(r"\s+", "", text)
    compact = re.sub(r"[^A-Z0-9]", "", text)
    if compact.startswith("NDPRO") and len(compact) == 5 + (_CODE_GROUP_LEN * _CODE_GROUPS):
        body = compact[5:]
        return "ND-PRO-" + "-".join(body[i : i + _CODE_GROUP_LEN] for i in range(0, len(body), _CODE_GROUP_LEN))
    if "-" not in text and len(compact) == _CODE_GROUP_LEN * _CODE_GROUPS:
        return "ND-PRO-" + "-".join(compact[i : i + _CODE_GROUP_LEN] for i in range(0, len(compact), _CODE_GROUP_LEN))
    return re.sub(r"-+", "-", text).strip("-")


def hash_license_code(code: str) -> str:
    """Retourne le hash SHA-256 hexadécimal de la clé normalisée."""
    normalized = normalize_license_code(code)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def code_last4(code: str) -> str:
    """Retourne les 4 derniers caractères alphanumériques de la clé."""
    compact = re.sub(r"[^A-Z0-9]", "", normalize_license_code(code))
    return compact[-4:] if len(compact) >= 4 else compact


def generate_ed25519_keypair() -> tuple[str, str]:
    """Génère une paire de clés Ed25519 brutes (32 octets) encodées en base64 standard."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


def load_private_key_from_b64(b64: str) -> Ed25519PrivateKey:
    raw = base64.b64decode(str(b64 or "").strip())
    if len(raw) != 32:
        raise ValueError(f"Clé privée Ed25519 invalide ({len(raw)} octets, attendu 32).")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public_key_from_b64(b64: str) -> Ed25519PublicKey:
    raw = base64.b64decode(str(b64 or "").strip())
    if len(raw) != 32:
        raise ValueError(f"Clé publique Ed25519 invalide ({len(raw)} octets, attendu 32).")
    return Ed25519PublicKey.from_public_bytes(raw)


def derive_public_key_b64(private_key: Ed25519PrivateKey) -> str:
    pub_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(pub_raw).decode("ascii")


def sign_license_token(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    """Signe un jeton compact `<base64url_json>.<base64url_sig>` en Ed25519."""
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    sig = private_key.sign(body)
    return f"{_b64url_encode(body)}.{_b64url_encode(sig)}"


def verify_license_token(token: str, public_key: Ed25519PublicKey) -> dict[str, Any]:
    """Vérifie strictement la signature Ed25519 d'un jeton et retourne son payload."""
    parts = str(token or "").strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("Format de jeton de licence invalide.")
    try:
        body = _b64url_decode(parts[0])
        sig = _b64url_decode(parts[1])
    except Exception as exc:
        raise ValueError("Encodage base64url du jeton invalide.") from exc
    try:
        public_key.verify(sig, body)
    except InvalidSignature as exc:
        raise ValueError("Signature Ed25519 invalide.") from exc
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Payload JSON du jeton invalide.") from exc
    if not isinstance(data, dict):
        raise ValueError("Payload du jeton invalide.")
    return data


def _main() -> None:
    parser = argparse.ArgumentParser(description="Utilitaire Ed25519 pour les licences NetDrop")
    parser.add_argument("--generate-keys", action="store_true", help="Génère une nouvelle paire de clés Ed25519")
    args = parser.parse_args()
    if args.generate_keys:
        priv_b64, pub_b64 = generate_ed25519_keypair()
        print("# À ajouter dans les variables d'environnement Render (SECRET — ne JAMAIS commiter) :")
        print(f"LICENSE_PRIVATE_KEY_B64={priv_b64}")
        print("# À placer dans le client NetDrop (clé publique de vérification hors-ligne) :")
        print(f"LICENSE_PUBLIC_KEY_B64={pub_b64}")
        return
    parser.print_help()


if __name__ == "__main__":
    _main()
