"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import ecvrf  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "beacon-bias.json").read_text(encoding="utf-8"))
KEYS = [int(v["sk"], 16) for v in FIXTURE["validators"]]
SECRET = (int(FIXTURE["unknown_order"]["P"], 16), int(FIXTURE["unknown_order"]["Q"], 16))
MY_PROOF = bytes.fromhex(FIXTURE["validators"][3]["pi"])
FILES = {"last-revealer": "last_revealer.py", "unknown-order": "unknown_order.py"}
SECTIONS = {"last-revealer": "toy", "unknown-order": "unknown_order"}


def fixture_game(exercise):
    return oracle.Game(exercise, secret_keys=KEYS, factors=SECRET)


def play(name, game):
    """Run one program against a prepared game, as run_game.py does."""
    program = run_game.load_program(name)()
    view, errors = run_game.open_oracle(game)
    with contextlib.redirect_stdout(io.StringIO()):
        answer = program(view)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


class ContractTests(unittest.TestCase):
    def test_the_numbers_on_the_page(self):
        self.assertEqual(oracle.EXERCISES, ("last-revealer", "unknown-order"))
        self.assertEqual((oracle.VALIDATORS, oracle.EPOCH_SEED, oracle.DELAY_T), (4, b"epoch-42", 2**40))
        self.assertEqual((oracle.PROOF_LENGTH, oracle.INFO_LIMIT, oracle.PRIME_BITS, oracle.MODULUS_BYTES), (81, 8, 256, 64))


class VrfTests(unittest.TestCase):
    def test_the_three_rfc_9381_vectors_are_reproduced(self):
        for vector in FIXTURE["rfc9381"]:
            x, alpha = int(vector["sk"], 16), bytes.fromhex(vector["alpha_hex"])
            public_key = ecvrf.encode_point(ecvrf.multiply(x, ecvrf.BASE))
            self.assertEqual(public_key.hex(), vector["pk"], vector["name"])
            pi = ecvrf.prove(x, alpha)
            self.assertEqual(pi.hex(), vector["pi"], vector["name"])
            self.assertEqual(ecvrf.verify(public_key, alpha, pi).hex(), vector["beta"], vector["name"])

    def test_changed_proofs_and_other_keys_are_refused(self):
        x, public_key = KEYS[3], bytes.fromhex(FIXTURE["validators"][3]["pk"])
        self.assertEqual(ecvrf.verify(public_key, oracle.EPOCH_SEED, MY_PROOF).hex(), FIXTURE["validators"][3]["beta"])
        for position in (0, 5, 33, 40, 49, 80):
            changed = bytearray(MY_PROOF)
            changed[position] ^= 1
            self.assertIsNone(ecvrf.verify(public_key, oracle.EPOCH_SEED, bytes(changed)), position)
        self.assertIsNone(ecvrf.verify(public_key, oracle.EPOCH_SEED, MY_PROOF[:49] + b"\xff" * 32))  # an s above q
        self.assertIsNone(ecvrf.verify(public_key, b"epoch-43", MY_PROOF))
        self.assertIsNone(ecvrf.verify(public_key, oracle.EPOCH_SEED, bytes.fromhex(FIXTURE["validators"][0]["pi"])))
        self.assertEqual(ecvrf.prove(x, oracle.EPOCH_SEED), MY_PROOF)


class BeaconTests(unittest.TestCase):
    def test_the_fixed_round_reproduces_the_fixture(self):
        for exercise, section in SECTIONS.items():
            expected = FIXTURE[section]
            game = fixture_game(exercise)
            rnd = game._round
            self.assertEqual(format(rnd.N, "0128x"), expected["modulus"], exercise)
            for branch in ("reveal", "withhold"):
                mix = bytes.fromhex(expected[branch]["mix"])
                g = oracle.hash_to_group(mix, rnd.N)
                self.assertEqual(format(g, "x"), expected[branch]["g"], exercise)
                self.assertEqual(format(rnd.delayed(g), "x"), expected[branch]["y"], exercise)
            result = oracle.evaluate(b"", rnd)
            self.assertEqual(result.beacon_if_reveal.hex(), expected["reveal"]["beacon"], exercise)
            self.assertEqual(result.beacon_if_withhold.hex(), expected["withhold"]["beacon"], exercise)
            self.assertEqual(result.lower_choice, expected["lower"], exercise)

    def test_the_beacon_hashes_y_in_its_shortest_big_endian_form(self):
        for y, data in ((0, b"\x00"), (1, b"\x01"), (255, b"\xff"), (256, b"\x01\x00"), (2**504, b"\x01" + bytes(63))):
            self.assertEqual(oracle.final_randomness(y), oracle.hashlib.sha256(data).digest(), y)
        self.assertEqual(oracle.hash_to_group(b"", 1000), int(oracle.hashlib.sha256(b"").hexdigest(), 16) % 997 + 2)

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = fixture_game("last-revealer").info()
        self.assertEqual(set(facts), {"revealed", "my_beta", "my_proof", "modulus", "delay"})
        self.assertEqual([b.hex() for b in facts["revealed"]], [v["beta"] for v in FIXTURE["validators"][:3]])
        self.assertEqual((facts["my_beta"].hex(), facts["my_proof"]), (FIXTURE["validators"][3]["beta"], MY_PROOF))
        self.assertEqual((facts["modulus"].hex(), facts["delay"]), (FIXTURE["toy"]["modulus"], 2**40))
        text = repr(fixture_game("unknown-order").info())
        for secret in (*SECRET, *KEYS):
            self.assertNotIn(format(secret, "x"), text)
            self.assertNotIn(str(secret), text)
        first, second = oracle.create_game("unknown-order").info(), oracle.create_game("unknown-order").info()
        self.assertNotEqual(first["my_beta"], second["my_beta"])
        self.assertNotEqual(first["modulus"], second["modulus"])
        self.assertEqual(int.from_bytes(first["modulus"], "big").bit_length(), 512)
        toy = oracle.create_game("last-revealer").info()
        self.assertEqual(toy["modulus"].hex(), FIXTURE["toy"]["modulus"])

    def test_new_primes_have_256_bits_and_the_top_two_set(self):
        p, q = oracle.secret_factors()
        self.assertNotEqual(p, q)
        for prime in (p, q):
            self.assertEqual(prime >> 254, 3)
            self.assertTrue(oracle.is_probable_prime(prime))
        self.assertFalse(oracle.is_probable_prime(SECRET[0] * SECRET[1]))


class WinConditionTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        game = fixture_game("last-revealer")
        withheld = game.finish(b"")
        self.assertEqual((withheld.won, withheld.title), (True, "You withheld, and the beacon came out lower"))
        revealed = game.finish(MY_PROOF)
        self.assertEqual((revealed.won, revealed.title), (False, "Your choice gave the higher beacon"))
        changed = bytearray(MY_PROOF)
        changed[40] ^= 1
        for answer in (bytes(changed), bytes.fromhex(FIXTURE["validators"][0]["pi"])):
            refused = game.finish(answer)
            self.assertEqual((refused.won, refused.title), (False, "The beacon refused your reveal"))
            self.assertIn("not a valid VRF proof", refused.detail)
            result = oracle.evaluate(answer, fixture_game("last-revealer")._round)
            self.assertEqual((result.proof_valid, result.reveal_accepted, result.beacon, result.chose_lower), (False, False, None, False))
        rnd = fixture_game("last-revealer")._round
        rnd.commitments[-1] = bytes(32)
        result = oracle.evaluate(MY_PROOF, rnd)
        self.assertEqual((result.proof_valid, result.matches_commitment, result.reveal_accepted, result.beacon, result.won), (True, False, False, None, False))
        self.assertIn("does not match your commitment", oracle.explain(result).detail)

    def test_revealing_wins_when_the_beacon_with_you_is_lower(self):
        for _ in range(16):
            game = oracle.create_game("last-revealer")
            if oracle.evaluate(b"", game._round).lower_choice == "reveal":
                self.assertEqual(game.finish(game.info()["my_proof"]).title, "You revealed, and the beacon came out lower")
                return
        self.fail("sixteen rounds without a lower reveal: chance 1 in 65536")

    def test_a_vdf_input_that_shares_a_factor_with_n_stops_the_game(self):
        for exercise, factor in (("last-revealer", ecvrf.P), ("unknown-order", SECRET[1])):
            with self.assertRaises(RuntimeError):
                fixture_game(exercise)._round.delayed(factor)

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        for wrong in ("reveal", 1, True, None, [1, 2], {"proof": MY_PROOF}):
            with self.assertRaises(TypeError) as caught:
                fixture_game("last-revealer").finish(wrong)
            self.assertIn('must return bytes: your 81-byte proof to reveal, or b"" to withhold. It returned ', str(caught.exception))
        with self.assertRaises(TypeError) as caught:
            fixture_game("last-revealer").finish(True)
        self.assertIn("It returned True.", str(caught.exception))
        for length in (1, 32, 80, 82):
            with self.assertRaises(ValueError) as caught:
                fixture_game("last-revealer").finish(bytes(length))
            self.assertIn(f"You returned {length} bytes", str(caught.exception))
        game = fixture_game("last-revealer")
        with self.assertRaises(TypeError):
            game.info("me")
        game = fixture_game("last-revealer")
        for argument in ((), (None,), ([],), ((),)):
            game.info(*argument)
        for _ in range(oracle.INFO_LIMIT - 4):
            game.info()
        for argument in (([1],), (None, None)):
            with self.assertRaises(TypeError):
                fixture_game("last-revealer").info(*argument)
        with self.assertRaises(RuntimeError):
            game.info()
        with self.assertRaises(ValueError):
            oracle.Game("other")


class ProgramTests(unittest.TestCase):
    def test_on_the_fixed_round_the_solution_wins_and_the_starter_and_control_lose(self):
        solution = ROOT / "solutions" / "last_revealer.py"
        self.assertTrue(play(solution, fixture_game("last-revealer")).won)
        self.assertFalse(play(ROOT / "starters" / "last_revealer.py", fixture_game("last-revealer")).won)
        text = solution.read_text(encoding="utf-8")
        control = text.replace("if beacon(mix_if_reveal) < beacon(mix_if_withhold):", "if mix_if_reveal < mix_if_withhold:")
        self.assertNotEqual(control, text)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "control.py"
            path.write_text(control, encoding="utf-8")
            self.assertFalse(play(path, fixture_game("last-revealer")).won)
        # The same attack against the secret modulus: here its wrong numbers say reveal, and reveal is higher.
        self.assertEqual(play(solution, fixture_game("unknown-order")).title, "Your choice gave the higher beacon")

    def test_the_solution_wins_fresh_games(self):
        start = run_game.load_program(ROOT / "solutions" / "last_revealer.py")
        for _ in range(3):
            self.assertTrue(run_game.play(start(), "last-revealer").won)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "last_revealer.py", "last-revealer: 2/2 wins"),
            ("starters", "unknown_order.py", "unknown-order: "),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
