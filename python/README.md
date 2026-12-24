# VRF Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-vrf-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/last_revealer.py` and read it. It has the beacon's two hash steps ready for you.
2. Run it. It always reveals, like an honest validator, so it wins about half of the games.

   ```sh
   python3 run_game.py starters/last_revealer.py --trials 20
   ```

3. Change the program until it wins every game. Then play the second exercise with the same
   program and see what changes:

   ```sh
   python3 run_game.py starters/last_revealer.py --exercise unknown-order --trials 20
   ```

   (use your own file name), and read `starters/unknown_order.py`.

On Windows, type `py` instead of `python3`.

## The game

Every game runs one round of the lab's randomness beacon with four new VRF keys
(ECVRF-P256-SHA256-TAI from RFC 9381):

1. Each validator computes its VRF output `beta` (32 bytes) on the epoch seed `"epoch-42"` and commits
   to `SHA-256(beta)`.
2. V1, V2 and V3 have revealed. You are V4, the last one. You publish your proof (reveal) or nothing
   (withhold).
3. The RANDAO mix is the XOR of every revealed `beta`.
4. The VDF input is `g = SHA-256(mix) mod (N - 3) + 2`, as a big-endian number.
5. The VDF output is `y = g^(2^T) mod N` with `T = 2^40`.
6. The beacon is `SHA-256(y)`, with `y` written big-endian in as few bytes as possible. The page
   calls this value the final randomness.

You want a low beacon. You win a game when:

- the beacon accepts what you published: `b""`, or your own 81-byte proof unchanged (any other 81
  bytes fail the VRF check against your public key and your commitment), and
- the beacon is the lower of the two values that your two choices give, comparing the 32 bytes as one
  big-endian number (which is what `<` does for two `bytes` values in Python).

An honest validator always reveals and wins half of the games.

## The two exercises

| File | N, the VDF modulus | Your program must return |
| --- | --- | --- |
| `last_revealer.py` | the page's toy modulus: the P-256 field prime times the P-256 group order (both are written in the starter) | `info["my_proof"]` to reveal, or `b""` to withhold |
| `unknown_order.py` | a new 512-bit number in every game, the product of two 256-bit primes that only the game knows | the same |

`oracle.info()` takes nothing, is free, and may be called up to 8 times per game. It returns a
dictionary:

- `"revealed"`: a list with the 32-byte `beta` of V1, V2 and V3, in that order;
- `"my_beta"`: your 32-byte `beta`;
- `"my_proof"`: your 81-byte proof (Gamma 33 bytes, c 16 bytes, s 32 bytes);
- `"modulus"`: N as 64 bytes, big-endian;
- `"delay"`: T as a whole number (2^40).

Your program must return `bytes` with exactly 0 or 81 bytes. Anything else stops the run as an error.
Your program has 4 seconds per game, as on the page: that is your reveal window. 2^40 squarings in a
row would take about 13 days at a million squarings per second. The game itself never does them: it
knows the factors of N and uses them. `xor(a, b, ...)` and the other helpers of the page are in scope
here too.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the beacon round and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the VRF code (checked against RFC 9381) and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The beacon here is a small teaching program. Its first VDF uses a modulus whose factors are public,
so it gives no delay at all. A real VDF needs a group whose order nobody knows.
