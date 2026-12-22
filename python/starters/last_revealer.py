import hashlib

# In this exercise the VDF modulus N is the product of two published primes:
# the P-256 field prime and the P-256 group order.
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def hash_to_group(mix: bytes, N: int) -> int:
    """The beacon's step from a RANDAO mix to the VDF input g."""
    return int.from_bytes(hashlib.sha256(mix).digest(), "big") % (N - 3) + 2


def final_randomness(y: int) -> bytes:
    """The beacon's last step: SHA-256 of the VDF output y."""
    return hashlib.sha256(y.to_bytes(max(1, (y.bit_length() + 7) // 8), "big")).digest()


def vdf_by_squaring(g: int, N: int, T: int) -> int:
    """The VDF the long way: y = g^(2^T) mod N, one squaring after another."""
    y = g % N
    for _ in range(T):
        y = y * y % N
    return y


def build_input(oracle) -> bytes:
    info = oracle.info()
    N = int.from_bytes(info["modulus"], "big")
    T = info["delay"]
    print("values revealed before you:", len(info["revealed"]))
    print("N has", N.bit_length(), "bits, T =", T)

    # TODO: choose so that the beacon is the lower of the two values it can take.
    # The RANDAO mix is the XOR of every revealed beta: xor(a, b, c) is in scope.
    # Return info["my_proof"] (81 bytes) to reveal, or b"" to withhold.
    # For now you always reveal, like an honest validator.
    return info["my_proof"]
