"""Shamir's Secret Sharing over GF(2^8), the same field that AES uses.

Every byte of the secret is the constant term of its own random polynomial.
With fewer than `threshold` shares, every possible secret is equally likely.
"""

import secrets


def _mul(a: int, b: int) -> int:
    """Multiply in GF(2^8). No tables and no branches on secret values."""
    result = 0
    for _ in range(8):
        result ^= -(b & 1) & a
        a = ((a << 1) ^ (-(a >> 7) & 0x11B)) & 0xFF
        b >>= 1
    return result


def _inv(a: int) -> int:
    """a^254 is the inverse of a, because a^255 = 1 for every non-zero a."""
    result = 1
    for _ in range(254):
        result = _mul(result, a)
    return result


def split(secret: bytes, threshold: int, count: int) -> dict[int, bytes]:
    """Return {x: share}. Any `threshold` of the shares rebuild the secret."""
    if not 1 <= threshold <= count <= 255:
        raise ValueError("need 1 <= threshold <= count <= 255")
    # rows[0] is the secret; the other rows are the random coefficients.
    rows = [secret] + [secrets.token_bytes(len(secret)) for _ in range(threshold - 1)]
    shares = {}
    for x in range(1, count + 1):
        out = bytearray(len(secret))
        for row in reversed(rows):  # Horner's method
            for i, coefficient in enumerate(row):
                out[i] = _mul(out[i], x) ^ coefficient
        shares[x] = bytes(out)
    return shares


def combine(shares: dict[int, bytes]) -> bytes:
    """Lagrange interpolation at x = 0. Pass exactly `threshold` shares."""
    if not shares or any(not 1 <= x <= 255 for x in shares):
        raise ValueError("share numbers must be 1..255")
    if len({len(s) for s in shares.values()}) != 1:
        raise ValueError("shares have different lengths")
    out = bytearray(len(next(iter(shares.values()))))
    for x, share in shares.items():
        weight = 1
        for other in shares:
            if other != x:
                weight = _mul(weight, _mul(other, _inv(other ^ x)))
        for i, byte in enumerate(share):
            out[i] ^= _mul(byte, weight)
    return bytes(out)
