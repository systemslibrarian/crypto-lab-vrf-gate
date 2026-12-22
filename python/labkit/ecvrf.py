"""ECVRF-P256-SHA256-TAI (RFC 9381) in plain Python, for this classroom game only.

It is short and slow on purpose, and not constant time: use a reviewed library for anything real.
tests/test_kit.py checks it against the three published vectors of RFC 9381 Appendix B.1.

    keygen()              -> (secret scalar x, public key: 33 bytes)
    prove(x, alpha)       -> proof pi: Gamma (33 bytes) || c (16 bytes) || s (32 bytes)
    proof_to_hash(pi)     -> beta (32 bytes)
    verify(pk, alpha, pi) -> beta, or None when the proof is not valid
"""

import hashlib
import hmac
import secrets

# The NIST P-256 curve y^2 = x^3 - 3x + b over GF(p), group order q, base point B.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
Q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B_COEFF = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
BASE = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
SUITE = b"\x01"
C_LEN = 16
PROOF_LENGTH = 33 + C_LEN + 32

# Points are (x, y) tuples, and None is the point at infinity. Arithmetic runs in
# Jacobian coordinates (X, Y, Z) with x = X / Z^2 and y = Y / Z^3.


def _double(point):
    X, Y, Z = point
    if Y == 0:
        return (0, 1, 0)
    YY = Y * Y % P
    S = 4 * X * YY % P
    ZZ = Z * Z % P
    M = 3 * (X - ZZ) * (X + ZZ) % P
    X3 = (M * M - 2 * S) % P
    return (X3, (M * (S - X3) - 8 * YY * YY) % P, 2 * Y * Z % P)


def _add(left, right):
    if left[2] == 0:
        return right
    if right[2] == 0:
        return left
    X1, Y1, Z1 = left
    X2, Y2, Z2 = right
    Z1Z1, Z2Z2 = Z1 * Z1 % P, Z2 * Z2 % P
    U1, U2 = X1 * Z2Z2 % P, X2 * Z1Z1 % P
    S1, S2 = Y1 * Z2 * Z2Z2 % P, Y2 * Z1 * Z1Z1 % P
    H, R = (U2 - U1) % P, (S2 - S1) % P
    if H == 0:
        return _double(left) if R == 0 else (0, 1, 0)
    HH = H * H % P
    HHH = H * HH % P
    V = U1 * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    return (X3, (R * (V - X3) - S1 * HHH) % P, Z1 * Z2 * H % P)


def _affine(point):
    X, Y, Z = point
    if Z == 0:
        return None
    inverse = pow(Z, -1, P)
    square = inverse * inverse % P
    return (X * square % P, Y * square * inverse % P)


def multiply(k, point):
    """k * point for an affine point; returns an affine point or None."""
    if point is None or k % Q == 0:
        return None
    result, addend = (0, 1, 0), (point[0], point[1], 1)
    for bit in bin(k % Q)[2:]:
        result = _double(result)
        if bit == "1":
            result = _add(result, addend)
    return _affine(result)


def add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    return _affine(_add((left[0], left[1], 1), (right[0], right[1], 1)))


def negate(point):
    return None if point is None else (point[0], (-point[1]) % P)


def encode_point(point):
    """SEC 1 compressed form: 0x02 or 0x03 (the parity of y), then x."""
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def decode_point(data):
    """Return the point, or None when the 33 bytes are not a point on the curve."""
    if len(data) != 33 or data[0] not in (2, 3):
        return None
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        return None
    right = (x * x * x + A * x + B_COEFF) % P
    y = pow(right, (P + 1) // 4, P)
    if y * y % P != right:
        return None
    return (x, y if (y & 1) == (data[0] & 1) else P - y)


def _encode_to_curve(public_key, alpha):
    """RFC 9381 section 5.4.1.1, try and increment, with the public key as the salt."""
    for counter in range(256):
        digest = hashlib.sha256(SUITE + b"\x01" + public_key + alpha + bytes([counter]) + b"\x00").digest()
        point = decode_point(b"\x02" + digest)
        if point is not None:
            return point
    raise ValueError("no curve point found")


def _nonce(x, h_string):
    """RFC 9381 section 5.4.2.1: the nonce of RFC 6979 section 3.2 with m = h_string."""
    h1 = int.from_bytes(hashlib.sha256(h_string).digest(), "big") % Q
    key_bytes, h_bytes = x.to_bytes(32, "big"), h1.to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + key_bytes + h_bytes, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + key_bytes + h_bytes, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < Q:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def _challenge(*points):
    """RFC 9381 section 5.4.3: the first 16 bytes of one SHA-256 over five points."""
    data = SUITE + b"\x02" + b"".join(encode_point(point) for point in points) + b"\x00"
    return hashlib.sha256(data).digest()[:C_LEN]


def keygen():
    x = secrets.randbelow(Q - 1) + 1
    return x, encode_point(multiply(x, BASE))


def prove(x, alpha):
    """RFC 9381 section 5.1."""
    Y = multiply(x, BASE)
    H = _encode_to_curve(encode_point(Y), alpha)
    gamma = multiply(x, H)
    k = _nonce(x, encode_point(H))
    c = _challenge(Y, H, gamma, multiply(k, BASE), multiply(k, H))
    s = (k + int.from_bytes(c, "big") * x) % Q
    return encode_point(gamma) + c + s.to_bytes(32, "big")


def proof_to_hash(pi):
    """RFC 9381 section 5.2: beta = SHA-256(suite || 0x03 || Gamma || 0x00)."""
    return hashlib.sha256(SUITE + b"\x03" + pi[:33] + b"\x00").digest()


def verify(public_key, alpha, pi):
    """RFC 9381 section 5.3. Returns beta for a valid proof and None otherwise."""
    Y = decode_point(public_key)
    if Y is None or len(pi) != PROOF_LENGTH:
        return None
    gamma = decode_point(pi[:33])
    c = int.from_bytes(pi[33:33 + C_LEN], "big")
    s = int.from_bytes(pi[33 + C_LEN:], "big")
    if gamma is None or s >= Q:  # RFC 9381 section 5.4.4
        return None
    H = _encode_to_curve(public_key, alpha)
    U = add(multiply(s, BASE), negate(multiply(c, Y)))
    V = add(multiply(s, H), negate(multiply(c, gamma)))
    if U is None or V is None:
        return None
    if _challenge(Y, H, gamma, U, V) != pi[33:33 + C_LEN]:
        return None
    return proof_to_hash(pi)
