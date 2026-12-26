"""Zero-dependency pure-Python RFC 8032 Ed25519 key generation and signing.

Used by AirightxAgentClient.register_agent() so any Python 3.10+ AI agent can
generate a local BYO-Ed25519 keypair and produce Proof-of-Possession signatures
without installing external native cryptography packages.

Private seed bytes stay strictly local and are never transmitted over the network.
"""

from __future__ import annotations

import base64
import hashlib
import os
from typing import Tuple

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B: Tuple[int, int, int, int] = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENTITY: Tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(p: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    return _point_add(p, p)


def _scalar_mult(
    point: Tuple[int, int, int, int], scalar: int
) -> Tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        k >>= 1
    return result


def _encode_point(point: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _P - 2, _P)
    x_aff = (x * z_inv) % _P
    y_aff = (y * z_inv) % _P
    encoded = bytearray(y_aff.to_bytes(32, "little"))
    if x_aff & 1:
        encoded[31] |= 0x80
    return bytes(encoded)


def _clamp_scalar(seed: bytes) -> Tuple[int, bytes]:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, digest[32:]


def generate_seed() -> bytes:
    """Generate a cryptographically secure 32-byte Ed25519 private seed."""
    return os.urandom(32)


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    a, _ = _clamp_scalar(seed)
    return _encode_point(_scalar_mult(_B, a))


def sign(seed: bytes, message: bytes) -> bytes:
    """Produce a deterministic 64-byte RFC 8032 Ed25519 signature."""
    a, prefix = _clamp_scalar(seed)
    pub = _encode_point(_scalar_mult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _encode_point(_scalar_mult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def b64url_encode(raw: bytes) -> str:
    """Unpadded base64url encoding matching WebCrypto & JWK conventions."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
