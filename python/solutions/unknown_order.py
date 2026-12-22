def build_input(oracle) -> bytes:
    info = oracle.info()

    # You still see both RANDAO mixes, exactly as in the first exercise.
    mix_if_reveal = xor(*info["revealed"], info["my_beta"])
    mix_if_withhold = xor(*info["revealed"])

    # But the beacon is SHA-256 of y = g^(2^T) mod N, and only the game knows how this N
    # factors. Without lambda(N) there is no shortcut, and 2^40 squarings in a row
    # take days. Factoring a 512-bit N takes far longer than 4 seconds too.
    # So nothing you can compute in time says which mix leads to the lower beacon.
    # Every rule is a coin flip. This one compares the mixes and wins half of the games.
    if mix_if_reveal < mix_if_withhold:
        return info["my_proof"]
    return b""
