import hashlib
import math

# N = P256_P * P256_N. Both numbers are published, so anyone knows how N factors.
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def hash_to_group(mix: bytes, N: int) -> int:
    return int.from_bytes(hashlib.sha256(mix).digest(), "big") % (N - 3) + 2


def final_randomness(y: int) -> bytes:
    return hashlib.sha256(y.to_bytes(max(1, (y.bit_length() + 7) // 8), "big")).digest()


def build_input(oracle) -> bytes:
    info = oracle.info()
    N = int.from_bytes(info["modulus"], "big")
    T = info["delay"]

    # You reveal last, so you already know every other value in the RANDAO mix.
    # Your one choice decides which of two mixes the beacon uses.
    mix_if_reveal = xor(*info["revealed"], info["my_beta"])
    mix_if_withhold = xor(*info["revealed"])

    # The VDF should hide where each mix leads until it is too late to choose.
    # But lambda(N) = lcm(p - 1, n - 1) is public, and g^lambda = 1 mod N.
    # So g^(2^T) = g^(2^T mod lambda): one modular power instead of 2^40 squarings.
    lam = math.lcm(P256_P - 1, P256_N - 1)
    shortcut = pow(2, T, lam)

    def beacon(mix: bytes) -> bytes:
        g = hash_to_group(mix, N)
        return final_randomness(pow(g, shortcut, N))

    # Now you see both beacons before the deadline. Keep the lower one.
    if beacon(mix_if_reveal) < beacon(mix_if_withhold):
        return info["my_proof"]
    return b""
