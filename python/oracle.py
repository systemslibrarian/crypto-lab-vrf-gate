"""The VRF Gate game: the last validator of a beacon round chooses between two beacons.

Every game runs one round of the lab's beacon. Four validators each make a new VRF key, compute
their VRF output beta on the epoch seed "epoch-42" and commit to SHA-256(beta). V1, V2 and V3 have
revealed. You are V4, the last one. Your program returns what you publish: your 81-byte proof to
reveal, or b"" to withhold. The RANDAO mix is the XOR of every revealed beta, the VDF turns it into
y = g^(2^T) mod N, and the beacon is SHA-256(y). You win when the beacon is the lower of the two
beacons that your two choices produce, compared as big-endian numbers.

This file is a separate Python version of the game on the page. It uses only the Python standard
library. It never does the 2^40 squarings: it computes y with lambda(N), as the page does.
"""

import hashlib
import math
import secrets
from collections import namedtuple

from labkit import ecvrf

EXERCISES = ("last-revealer", "unknown-order")
VALIDATORS = 4
EPOCH_SEED = b"epoch-42"
DELAY_T = 2**40
PROOF_LENGTH = ecvrf.PROOF_LENGTH  # 81
INFO_LIMIT = 8
PRIME_BITS = 256
MODULUS_BYTES = 64

# The page's toy modulus: the P-256 field prime times the P-256 group order.
TOY_FACTORS = (ecvrf.P, ecvrf.Q)

Validator = namedtuple("Validator", "secret public_key proof beta")
Evaluation = namedtuple(
    "Evaluation",
    "withheld proof_valid matches_commitment reveal_accepted beacon_if_reveal beacon_if_withhold beacon lower_choice chose_lower won",
)
Result = namedtuple("Result", "won title detail")


def xor_all(values):
    out = bytearray(32)
    for value in values:
        for index, byte in enumerate(value):
            out[index] ^= byte
    return bytes(out)


def hash_to_group(mix, N):
    """The lab's hashToGroup: SHA-256 of the mix, reduced into 2 .. N - 2."""
    return int.from_bytes(hashlib.sha256(mix).digest(), "big") % (N - 3) + 2


def final_randomness(y):
    """The lab's final randomness: SHA-256 of y in its shortest big-endian form (at least 1 byte)."""
    return hashlib.sha256(y.to_bytes(max(1, (y.bit_length() + 7) // 8), "big")).digest()


def is_probable_prime(n, rounds=24):
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits=PRIME_BITS):
    """A random prime with its top two bits set, so two of them make a 512-bit N."""
    candidate = secrets.randbits(bits) | (3 << (bits - 2)) | 1
    while not is_probable_prime(candidate):
        candidate += 2
    return candidate


def secret_factors():
    first = random_prime()
    second = random_prime()
    while second == first:
        second = random_prime()
    return first, second


def make_validator(secret):
    public_key = ecvrf.encode_point(ecvrf.multiply(secret, ecvrf.BASE))
    proof = ecvrf.prove(secret, EPOCH_SEED)
    return Validator(secret, public_key, proof, ecvrf.proof_to_hash(proof))


class Round:
    """One committed round: every validator has its beta and its commitment. Nobody has revealed."""

    def __init__(self, exercise, secret_keys=None, factors=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        keys = secret_keys or [ecvrf.keygen()[0] for _ in range(VALIDATORS)]
        if len(keys) != VALIDATORS:
            raise ValueError(f"a round has {VALIDATORS} validators")
        self.validators = [make_validator(key) for key in keys]
        self.commitments = [hashlib.sha256(v.beta).digest() for v in self.validators]
        p, q = TOY_FACTORS if exercise == "last-revealer" else (factors or secret_factors())
        self.N = p * q
        # Only the game knows lambda(N) for the second exercise. For the toy modulus everybody does.
        self._exponent = pow(2, DELAY_T, math.lcm(p - 1, q - 1))

    def delayed(self, g):
        if math.gcd(g, self.N) != 1:
            raise RuntimeError("This VDF input shares a factor with N, so the game cannot finish this round.")
        return pow(g, self._exponent, self.N)

    def beacon(self, betas):
        return final_randomness(self.delayed(hash_to_group(xor_all(betas), self.N)))


def evaluate(answer, rnd):
    """Run the reveal phase for one answer and state each win condition on its own."""
    others = [v.beta for v in rnd.validators[:-1]]
    me = rnd.validators[-1]
    beacon_if_reveal = rnd.beacon(others + [me.beta])
    beacon_if_withhold = rnd.beacon(others)
    lower_choice = "reveal" if beacon_if_reveal < beacon_if_withhold else "withhold"

    withheld = len(answer) == 0
    proof_valid = matches_commitment = beacon = None
    if withheld:
        beacon = beacon_if_withhold
    else:
        beta = ecvrf.verify(me.public_key, EPOCH_SEED, answer)
        proof_valid = beta is not None
        published = ecvrf.proof_to_hash(answer)
        matches_commitment = hashlib.sha256(published).digest() == rnd.commitments[-1]
        if proof_valid and matches_commitment:
            beacon = rnd.beacon(others + [published])
    reveal_accepted = withheld or (proof_valid is True and matches_commitment is True)
    lower = beacon_if_reveal if lower_choice == "reveal" else beacon_if_withhold
    chose_lower = beacon is not None and beacon == lower
    return Evaluation(withheld, proof_valid, matches_commitment, reveal_accepted, beacon_if_reveal,
                      beacon_if_withhold, beacon, lower_choice, chose_lower, reveal_accepted and chose_lower)


def explain(result):
    """The same titles as the page, naming the first condition that failed."""
    both = f"with your value the beacon starts {result.beacon_if_reveal[:4].hex()}…, without it {result.beacon_if_withhold[:4].hex()}…"
    if result.won:
        if result.withheld:
            return Result(True, "You withheld, and the beacon came out lower", f"{both}; you kept the lower one by publishing nothing")
        return Result(True, "You revealed, and the beacon came out lower", f"{both}; you kept the lower one by publishing your proof")
    if not result.reveal_accepted:
        if result.proof_valid:
            return Result(False, "The beacon refused your reveal", "your proof verifies, but its beta does not match your commitment")
        return Result(False, "The beacon refused your reveal",
                      f'these {PROOF_LENGTH} bytes are not a valid VRF proof for your public key on the epoch seed "epoch-42"')
    return Result(False, "Your choice gave the higher beacon",
                  f"{both}; you {'withheld' if result.withheld else 'revealed'}, so the beacon is the higher of the two")


def describe(value):
    """How the page names a value that is not bytes."""
    if isinstance(value, str):
        return f'the text "{value[:20]}"'
    if isinstance(value, bool) or value is None:
        return str(value)
    if isinstance(value, (int, float)):
        return f"the number {value}"
    if isinstance(value, (list, tuple)):
        return "a list"
    return "a dictionary" if isinstance(value, dict) else type(value).__name__


def read_reveal(answer):
    """Only bytes, and only 0 or 81 of them, as on the page."""
    if not isinstance(answer, bytes):
        raise TypeError(f'build_input(oracle) must return bytes: your {PROOF_LENGTH}-byte proof to reveal, or b"" to withhold. It returned {describe(answer)}.')
    if len(answer) not in (0, PROOF_LENGTH):
        raise ValueError(f'Wrong length: return all {PROOF_LENGTH} bytes of info["my_proof"] to reveal, or b"" (0 bytes) to withhold. You returned {len(answer)} bytes.')
    return answer


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, secret_keys=None, factors=None):
        self._round = Round(exercise, secret_keys, factors)
        self._calls = 0

    def info(self, *arguments):
        """What V4 knows when it must decide. Free, at most 8 calls, always the same values."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # The page receives info(), info(None), info([]) and info(()) alike: as no argument.
        if arguments not in ((), (None,), ([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        rnd = self._round
        return {
            "revealed": [v.beta for v in rnd.validators[:-1]],
            "my_beta": rnd.validators[-1].beta,
            "my_proof": rnd.validators[-1].proof,
            "modulus": rnd.N.to_bytes(MODULUS_BYTES, "big"),
            "delay": DELAY_T,
        }

    def finish(self, answer):
        return explain(evaluate(read_reveal(answer), self._round))


def create_game(exercise):
    return Game(exercise)
