"""RFC 8032 Ed25519 cryptography with optional `cryptography` fast-path and pure-Python stdlib fallback.

Allows the FastAPI control plane (`cryptography` installed) and zero-dependency
contributor desktop agents (Windows / Linux stdlib only) to share identical
RFC 8032 Ed25519 keys, signatures, and canonical serialization.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _crypto_ed25519
    from cryptography.hazmat.primitives import serialization as _crypto_serialization

    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - exercised in stdlib-only agent runtime
    _CryptoInvalidSignature = Exception
    _crypto_ed25519 = None
    _crypto_serialization = None
    HAS_CRYPTOGRAPHY = False


# --- RFC 8032 Ed25519 constants ---
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = None


def _inv(z: int) -> int:
    return pow(z, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BX = _xrecover(_BY)
_B_EXT = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _edwards_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _edwards_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _t1 = p
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    d = (-a) % _P
    e = ((x1 + y1) * (x1 + y1) - a - b) % _P
    g = (d + b) % _P
    f = (g - c) % _P
    h = (d - b) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalarmult(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    acc = _IDENTITY
    cur = p
    while e > 0:
        if e & 1:
            acc = _edwards_add(acc, cur)
        cur = _edwards_double(cur)
        e >>= 1
    return acc


def _encode_point(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = p
    zi = _inv(z)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    bits = yp | ((xp & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("Ed25519 point must be 32 bytes.")
    bits = int.from_bytes(raw, "little")
    y = bits & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Invalid Ed25519 point encoding (y >= p).")
    sign = (bits >> 255) & 1

    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == (-u) % _P:
        x = (x * _I) % _P
    elif vx2 != u:
        raise ValueError("Decoded point is not on the Ed25519 curve.")

    if x == 0 and sign == 1:
        raise ValueError("Invalid negative zero x-coordinate.")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _secret_scalar_and_prefix(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    return a, h[32:]


def _py_public_from_seed(seed: bytes) -> bytes:
    a, _prefix = _secret_scalar_and_prefix(seed)
    return _encode_point(_scalarmult(_B_EXT, a))


def _py_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _secret_scalar_and_prefix(seed)
    pub = _encode_point(_scalarmult(_B_EXT, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point = _encode_point(_scalarmult(_B_EXT, r))
    k = int.from_bytes(hashlib.sha512(r_point + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


def _py_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _decode_point(public_key)
        r_pt = _decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    # Cofactor-cleared verification: 8*S*B == 8*R + 8*k*A
    lhs = _scalarmult(_B_EXT, (8 * s) % _L)
    rhs = _edwards_add(_scalarmult(r_pt, 8), _scalarmult(a_pt, (8 * k) % _L))
    return _encode_point(lhs) == _encode_point(rhs)


# --- Public Helpers ---

ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(encoded: str) -> bytes:
    clean = encoded.strip()
    padding = "=" * (-len(clean) % 4)
    return base64.urlsafe_b64decode(clean + padding)


def canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def derive_key_id(public_key_b64: str) -> str:
    raw = b64u_decode(public_key_b64)
    digest = hashlib.sha256(raw).hexdigest()[:16]
    return f"entas-k-{digest}"


def spki_der_from_raw_public(raw_public: bytes) -> bytes:
    if len(raw_public) != 32:
        raise ValueError("Ed25519 raw public key must be 32 bytes.")
    return ED25519_SPKI_PREFIX + raw_public


def raw_public_from_spki_der(der_bytes: bytes) -> bytes:
    if len(der_bytes) != 44 or not der_bytes.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("Invalid Ed25519 SPKI DER structure.")
    return der_bytes[len(ED25519_SPKI_PREFIX) :]


def generate_ed25519_keypair() -> tuple[str, str, str]:
    """Generate (key_id, private_seed_b64u, public_key_b64u) using CSPRNG."""
    seed = secrets.token_bytes(32)
    pub = public_bytes_from_seed(seed)
    pub_b64 = b64u_encode(pub)
    return derive_key_id(pub_b64), b64u_encode(seed), pub_b64


def public_bytes_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes.")
    if HAS_CRYPTOGRAPHY and _crypto_ed25519 is not None and _crypto_serialization is not None:
        key = _crypto_ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        return key.public_key().public_bytes(
            encoding=_crypto_serialization.Encoding.Raw,
            format=_crypto_serialization.PublicFormat.Raw,
        )
    return _py_public_from_seed(seed)


def sign_ed25519(private_seed_b64: str, message: bytes) -> str:
    seed = b64u_decode(private_seed_b64)
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must decode to 32 bytes.")
    if HAS_CRYPTOGRAPHY and _crypto_ed25519 is not None:
        key = _crypto_ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        sig = key.sign(message)
        return b64u_encode(sig)
    return b64u_encode(_py_sign(seed, message))


def verify_ed25519(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    try:
        pub = b64u_decode(public_key_b64)
        sig = b64u_decode(signature_b64)
    except Exception:
        return False
    if len(pub) != 32 or len(sig) != 64:
        return False

    if HAS_CRYPTOGRAPHY and _crypto_ed25519 is not None:
        try:
            key = _crypto_ed25519.Ed25519PublicKey.from_public_bytes(pub)
            key.verify(sig, message)
            return True
        except (_CryptoInvalidSignature, ValueError):
            return False
    return _py_verify(pub, message, sig)
