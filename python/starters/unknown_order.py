import hashlib


def hash_to_group(mix: bytes, N: int) -> int:
    """The beacon's step from a RANDAO mix to the VDF input g."""
    return int.from_bytes(hashlib.sha256(mix).digest(), "big") % (N - 3) + 2


def final_randomness(y: int) -> bytes:
    """The beacon's last step: SHA-256 of the VDF output y."""
    return hashlib.sha256(y.to_bytes(max(1, (y.bit_length() + 7) // 8), "big")).digest()


def build_input(oracle) -> bytes:
    info = oracle.info()
    N = int.from_bytes(info["modulus"], "big")
    T = info["delay"]
    # This N is new in every game. Its two prime factors are known only to the game.
    print("N has", N.bit_length(), "bits, T =", T)

    # TODO: try your program from the first exercise here.
    # Can you still choose the lower beacon? Why, or why not?
    # Return info["my_proof"] (81 bytes) to reveal, or b"" to withhold.
    return info["my_proof"]
