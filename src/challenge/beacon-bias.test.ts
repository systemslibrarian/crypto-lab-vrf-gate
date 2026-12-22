/// <reference types="node" />
import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { proofToHash, vrfProveScalar, vrfVerify } from '../ecvrf.js';
import { TOY_PARAMS } from '../vdf.js';
import {
  DELAY_T,
  EPOCH_SEED,
  EXERCISES,
  INFO_LIMIT,
  MODULUS_BYTES,
  PRIME_BITS,
  PROOF_LENGTH,
  VALIDATORS,
  YOU,
  committedRound,
  createBeaconChallenge,
  createSetup,
  delayedFunction,
  evaluateReveal,
  explainReveal,
  finalRandomness,
  isLower,
  publicInfo,
  randomPrime,
  readReveal,
  secretModulus,
  type BeaconEvaluation,
  type BeaconExercise,
  type BeaconSetup,
} from './beacon-bias.js';

interface Branch { mix: string; g: string; y: string; beacon: string }
interface Modulus { modulus: string; reveal: Branch; withhold: Branch; lower: 'reveal' | 'withhold' }
/** Computed with python-ecdsa and hashlib, VDF outputs by the Chinese remainder theorem. See its "computed_with". */
const fixture = JSON.parse(readFileSync(new URL('../../python/fixtures/beacon-bias.json', import.meta.url), 'utf8')) as {
  epoch_seed: string;
  delay: number;
  rfc9381: { name: string; sk: string; alpha_hex: string; pk: string; pi: string; beta: string }[];
  validators: { id: string; sk: string; pk: string; beta: string; pi: string }[];
  toy: Modulus & { p: string; n: string };
  unknown_order: Modulus & { P: string; Q: string };
};

const hex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (text: string): Uint8Array => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const big = (bytes: Uint8Array): bigint => BigInt(`0x${hex(bytes) || '0'}`);
const FIXED_SECRET = { P: BigInt(`0x${fixture.unknown_order.P}`), Q: BigInt(`0x${fixture.unknown_order.Q}`) };
const fixtureScalars = (): bigint[] => fixture.validators.map((v) => BigInt(`0x${v.sk}`));
const LONG = 60_000;

type Info = { revealed: Uint8Array[]; my_beta: Uint8Array; my_proof: Uint8Array; modulus: Uint8Array; delay: number };
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info([]) as unknown as Info;

async function fixtureSetup(exercise: BeaconExercise): Promise<BeaconSetup> {
  return createSetup(exercise, { round: await committedRound(fixtureScalars()), secret: FIXED_SECRET });
}

/* The worked attack of python/solutions/last_revealer.py, written again here with no code from the lab. */
const TOY_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const TOY_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function power(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let square = base % modulus;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * square) % modulus;
    square = (square * square) % modulus;
  }
  return result;
}
const divisor = (a: bigint, b: bigint): bigint => (b === 0n ? a : divisor(b, a % b));
const xorAll = (values: Uint8Array[]): Uint8Array => values.reduce((out, v) => out.map((byte, i) => byte ^ v[i]!), new Uint8Array(32));
const sha = async (bytes: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes.slice().buffer));
async function studentBeacon(mix: Uint8Array, N: bigint, T: number): Promise<Uint8Array> {
  const g = (big(await sha(mix)) % (N - 3n)) + 2n;
  const lambda = ((TOY_P - 1n) * (TOY_N - 1n)) / divisor(TOY_P - 1n, TOY_N - 1n);
  const y = power(g, power(2n, BigInt(T), lambda), N);
  const text = y.toString(16);
  return sha(unhex(text.length % 2 ? `0${text}` : text));
}
async function solve(given: Info, compareMixesOnly = false): Promise<Uint8Array> {
  const reveal = xorAll([...given.revealed, given.my_beta]);
  const withhold = xorAll(given.revealed);
  const N = big(given.modulus);
  const revealFirst = compareMixesOnly
    ? isLower(reveal, withhold)
    : isLower(await studentBeacon(reveal, N, given.delay), await studentBeacon(withhold, N, given.delay));
  return revealFirst ? given.my_proof : new Uint8Array();
}

describe('VRF Gate Challenge: the game contract', () => {
  it('pins the round, the delay, the proof length and the info limit', () => {
    expect(EXERCISES).toEqual(['last-revealer', 'unknown-order']);
    expect([VALIDATORS, YOU, EPOCH_SEED]).toEqual([4, 'V4', 'epoch-42']);
    expect(DELAY_T).toBe(1099511627776);
    expect(DELAY_T).toBeLessThan(Number.MAX_SAFE_INTEGER);
    expect([PROOF_LENGTH, INFO_LIMIT, PRIME_BITS, MODULUS_BYTES]).toEqual([81, 8, 256, 64]);
    expect([fixture.epoch_seed, fixture.delay]).toEqual([EPOCH_SEED, DELAY_T]);
  });

  it('discloses the three earlier betas, your beta and proof, N and T, and nothing secret', async () => {
    const setup = await fixtureSetup('last-revealer');
    const given = publicInfo(setup) as unknown as Info;
    expect(Object.keys(given).sort()).toEqual(['delay', 'modulus', 'my_beta', 'my_proof', 'revealed']);
    expect(given.revealed.map(hex)).toEqual(fixture.validators.slice(0, 3).map((v) => v.beta));
    expect(hex(given.my_beta)).toBe(fixture.validators[3]!.beta);
    expect(hex(given.my_proof)).toBe(fixture.validators[3]!.pi);
    expect(hex(given.modulus)).toBe(fixture.toy.modulus);
    expect(given.delay).toBe(DELAY_T);
    const second = publicInfo(await fixtureSetup('unknown-order')) as unknown as Info;
    expect(hex(second.modulus)).toBe(fixture.unknown_order.modulus);
    const text = JSON.stringify(second, (_key, value) => (value instanceof Uint8Array ? hex(value) : value));
    for (const secret of [fixture.unknown_order.P, fixture.unknown_order.Q, ...fixture.validators.map((v) => v.sk)]) {
      expect(text).not.toContain(secret);
    }
  }, LONG);
});

describe('VRF Gate Challenge: the fixture', () => {
  it('reproduces the three RFC 9381 Appendix B.1 vectors with the lab\'s VRF', async () => {
    for (const vector of fixture.rfc9381) {
      const output = await vrfProveScalar(BigInt(`0x${vector.sk}`), unhex(vector.alpha_hex));
      expect(hex(new Uint8Array([...output.proof.gamma, ...output.proof.c, ...output.proof.s])), vector.name).toBe(vector.pi);
      expect(hex(output.beta), vector.name).toBe(vector.beta);
      expect((await vrfVerify(unhex(vector.pk), unhex(vector.alpha_hex), output)).valid).toBe(true);
    }
  }, LONG);

  it('reproduces the fixed round: public keys, proofs and betas', async () => {
    const round = await committedRound(fixtureScalars());
    expect(round.validators.map((v) => v.id)).toEqual(['V1', 'V2', 'V3', 'V4']);
    for (const [index, validator] of round.validators.entries()) {
      const expected = fixture.validators[index]!;
      expect(hex(validator.keyPair.publicKeyBytes)).toBe(expected.pk);
      expect(hex(validator.vrfOutput!.beta)).toBe(expected.beta);
      expect(hex(await sha(validator.vrfOutput!.beta))).toBe(hex(round.commitments.get(validator.id)!));
    }
  }, LONG);

  for (const [exercise, expected] of [['last-revealer', fixture.toy], ['unknown-order', fixture.unknown_order]] as const) {
    it(`${exercise}: both beacons and the lower one equal the fixture's CRT values`, async () => {
      const setup = await fixtureSetup(exercise);
      const branchY = (branch: Branch): bigint => setup.delayed(BigInt(`0x${branch.g}`));
      expect(branchY(expected.reveal).toString(16)).toBe(expected.reveal.y);
      expect(branchY(expected.withhold).toString(16)).toBe(expected.withhold.y);
      expect(hex(await finalRandomness(BigInt(`0x${expected.withhold.y}`)))).toBe(expected.withhold.beacon);
      const result = await evaluateReveal(new Uint8Array(), setup);
      expect(hex(result.beaconIfReveal)).toBe(expected.reveal.beacon);
      expect(hex(result.beaconIfWithhold)).toBe(expected.withhold.beacon);
      expect(result.lowerChoice).toBe(expected.lower);
      expect(setup.params).toEqual({ N: BigInt(`0x${expected.modulus}`), T: DELAY_T, T_exp: 40 });
    }, LONG);
  }

  it('hashes y in its shortest big-endian form, as the lab\'s beacon does', async () => {
    const cases: [bigint, number[]][] = [[0n, [0]], [1n, [1]], [255n, [255]], [256n, [1, 0]], [2n ** 504n, [1, ...new Array(63).fill(0)]]];
    for (const [y, bytes] of cases) expect(hex(await finalRandomness(y))).toBe(hex(await sha(Uint8Array.from(bytes))));
  });

  it('uses the page\'s own toy modulus in the first exercise and the secret primes in the second', () => {
    expect(delayedFunction('last-revealer').params.N).toBe(TOY_PARAMS.N);
    expect(TOY_PARAMS.N).toBe(TOY_P * TOY_N);
    expect(delayedFunction('unknown-order', FIXED_SECRET).params.N).toBe(FIXED_SECRET.P * FIXED_SECRET.Q);
    expect(() => delayedFunction('unknown-order')).toThrow('secret primes');
  });
});

describe('VRF Gate Challenge: the attack and its control', () => {
  it('on the fixed round the worked attack withholds and wins; revealing and comparing mixes lose', async () => {
    expect(fixture.toy.lower).toBe('withhold');
    expect(isLower(unhex(fixture.toy.reveal.mix), unhex(fixture.toy.withhold.mix))).toBe(true);
    const solution = await evaluateReveal(await solve(publicInfo(await fixtureSetup('last-revealer')) as unknown as Info), await fixtureSetup('last-revealer'));
    expect([solution.withheld, solution.won]).toEqual([true, true]);
    const control = await evaluateReveal(await solve(publicInfo(await fixtureSetup('last-revealer')) as unknown as Info, true), await fixtureSetup('last-revealer'));
    expect([control.withheld, control.won]).toEqual([false, false]);
  }, LONG);

  it('the worked attack wins fresh games of the first exercise', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = await createBeaconChallenge('last-revealer');
      const outcome = await game.finish(game.parseResult(await solve(await info(game))));
      expect(outcome.won, outcome.detail).toBe(true);
    }
  }, LONG);

  it('in the second exercise the same attack meets the secret modulus and only guesses', async () => {
    const setup = await fixtureSetup('unknown-order');
    // The fixed round: the lower beacon needs a withhold, the attack's wrong numbers say reveal.
    expect(fixture.unknown_order.lower).toBe('withhold');
    const answer = await solve(publicInfo(setup) as unknown as Info);
    expect(answer.length).toBe(PROOF_LENGTH);
    expect((await evaluateReveal(answer, setup)).won).toBe(false);
  }, LONG);
});

describe('VRF Gate Challenge: fresh games', () => {
  it('every game makes new keys; the first exercise keeps the toy N, the second draws a new 512-bit N', async () => {
    const one = await info(await createBeaconChallenge('last-revealer'));
    const two = await info(await createBeaconChallenge('last-revealer'));
    expect(hex(one.my_beta)).not.toBe(hex(two.my_beta));
    expect(hex(one.revealed[0]!)).not.toBe(hex(two.revealed[0]!));
    expect(hex(one.modulus)).toBe(hex(two.modulus));
    const three = await info(await createBeaconChallenge('unknown-order'));
    const four = await info(await createBeaconChallenge('unknown-order'));
    expect(hex(three.modulus)).not.toBe(hex(four.modulus));
    expect(hex(three.my_proof)).not.toBe(hex(four.my_proof));
    for (const modulus of [three.modulus, four.modulus]) expect(big(modulus).toString(2)).toHaveLength(512);
  }, LONG);

  it('draws primes of 256 bits with the top two bits set, and two different ones', () => {
    const draws = [randomPrime(), randomPrime(), randomPrime(), randomPrime()];
    expect(new Set(draws).size).toBe(4);
    for (const prime of draws) {
      expect(prime.toString(2)).toMatch(/^11[01]{254}$/);
      expect(prime % 2n).toBe(1n);
      // Fermat checks with this file's own modular power: a composite fails one of them.
      for (const base of [2n, 3n, 5n]) expect(power(base, prime - 1n, prime)).toBe(1n);
    }
    const { P, Q } = secretModulus();
    expect(P).not.toBe(Q);
    expect((P * Q).toString(2)).toHaveLength(512);
  });
});

describe('VRF Gate Challenge: each win condition', () => {
  it('withholding is accepted, and wins exactly when the beacon without you is the lower one', async () => {
    const result = await evaluateReveal(new Uint8Array(), await fixtureSetup('last-revealer'));
    expect(result).toMatchObject({ withheld: true, proofValid: null, matchesCommitment: null, revealAccepted: true, choseLower: true, won: true });
    expect(hex(result.beacon!)).toBe(fixture.toy.withhold.beacon);
  }, LONG);

  it('your own proof is accepted, and loses here because it gives the higher beacon', async () => {
    const result = await evaluateReveal(unhex(fixture.validators[3]!.pi), await fixtureSetup('last-revealer'));
    expect(result).toMatchObject({ withheld: false, proofValid: true, matchesCommitment: true, revealAccepted: true, choseLower: false, won: false });
    expect(hex(result.beacon!)).toBe(fixture.toy.reveal.beacon);
  }, LONG);

  it('revealing wins when the beacon with you is the lower one', async () => {
    // The fixed round has the lower beacon on the withhold side, so take fresh rounds until one
    // has it on the reveal side. The chance per round is 1/2.
    for (let trial = 0; trial < 12; trial += 1) {
      const fresh = await createSetup('last-revealer');
      const mine = publicInfo(fresh) as unknown as Info;
      const outcome = await evaluateReveal(mine.my_proof, fresh);
      if (outcome.lowerChoice !== 'reveal') continue;
      expect(outcome).toMatchObject({ revealAccepted: true, choseLower: true, won: true });
      return;
    }
    throw new Error('twelve rounds without a lower reveal: chance 1 in 4096');
  }, LONG);

  it('a changed proof, another validator\'s proof, or s at least q is refused', async () => {
    const mine = unhex(fixture.validators[3]!.pi);
    const changed = mine.slice();
    changed[40] ^= 1;
    const sTooLarge = mine.slice();
    sTooLarge.set(unhex('ff'.repeat(32)), 49);
    const gammaNotAPoint = mine.slice();
    gammaNotAPoint[0] = 0x05;
    for (const answer of [changed, unhex(fixture.validators[0]!.pi), sTooLarge, gammaNotAPoint]) {
      const result = await evaluateReveal(answer, await fixtureSetup('last-revealer'));
      expect(result).toMatchObject({ proofValid: false, revealAccepted: false, beacon: null, choseLower: false, won: false });
    }
  }, LONG);

  it('a valid proof that does not match your commitment is refused', async () => {
    const setup = await fixtureSetup('last-revealer');
    setup.round.commitments.set(YOU, new Uint8Array(32));
    const result = await evaluateReveal(unhex(fixture.validators[3]!.pi), setup);
    expect(result).toMatchObject({ proofValid: true, matchesCommitment: false, revealAccepted: false, beacon: null, won: false });
    // The beta itself is still the VRF output of your key.
    expect(hex(await proofToHash(unhex(fixture.validators[3]!.pi).slice(0, 33)))).toBe(fixture.validators[3]!.beta);
  }, LONG);

  it('a VDF input that shares a factor with N stops the game instead of judging it', () => {
    expect(() => delayedFunction('last-revealer').delayed(TOY_P)).toThrow('shares a factor');
    expect(() => delayedFunction('unknown-order', FIXED_SECRET).delayed(FIXED_SECRET.Q)).toThrow('shares a factor');
  });

  it('compares beacons as big-endian numbers', () => {
    expect(isLower(unhex('00ff'), unhex('0100'))).toBe(true);
    expect(isLower(unhex('0100'), unhex('00ff'))).toBe(false);
    expect(isLower(unhex('0101'), unhex('0101'))).toBe(false);
    expect(isLower(unhex('0100'), unhex('01ff'))).toBe(true);
    expect(isLower(unhex('01ff'), unhex('0100'))).toBe(false);
  });
});

describe('VRF Gate Challenge: what the student reads', () => {
  const base: BeaconEvaluation = {
    withheld: true,
    proofValid: null,
    matchesCommitment: null,
    revealAccepted: true,
    beaconIfReveal: unhex('a1b2c3d4'.padEnd(64, '0')),
    beaconIfWithhold: unhex('0102030a'.padEnd(64, '0')),
    beacon: unhex('0102030a'.padEnd(64, '0')),
    lowerChoice: 'withhold',
    choseLower: true,
    won: true,
  };

  it('names a win by withholding and a win by revealing', () => {
    expect(explainReveal(base)).toEqual({
      title: 'You withheld, and the beacon came out lower',
      detail: 'With your value the beacon starts a1b2c3d4…, without it 0102030a…. You kept the lower one by publishing nothing.',
    });
    expect(explainReveal({ ...base, withheld: false, proofValid: true, matchesCommitment: true, lowerChoice: 'reveal' }).title)
      .toBe('You revealed, and the beacon came out lower');
  });

  it('names a refused proof, a commitment that does not match, and the higher beacon', () => {
    const refused = explainReveal({ ...base, withheld: false, proofValid: false, matchesCommitment: false, revealAccepted: false, beacon: null, choseLower: false, won: false });
    expect(refused.title).toBe('The beacon refused your reveal');
    expect(refused.detail).toContain('not a valid VRF proof for your public key on the epoch seed "epoch-42"');
    const commitment = explainReveal({ ...base, withheld: false, proofValid: true, matchesCommitment: false, revealAccepted: false, beacon: null, choseLower: false, won: false });
    expect(commitment.detail).toContain('does not match the commitment');
    const higher = explainReveal({ ...base, withheld: false, proofValid: true, matchesCommitment: true, choseLower: false, won: false });
    expect(higher).toEqual({
      title: 'Your choice gave the higher beacon',
      detail: 'With your value the beacon starts a1b2c3d4…, without it 0102030a…. You revealed, so the beacon is the higher of the two.',
    });
  });
});

describe('VRF Gate Challenge: wrong answers and misuse', () => {
  it('accepts only bytes of length 0 or 81', () => {
    expect(readReveal(new Uint8Array())).toHaveLength(0);
    expect(readReveal(new Uint8Array(81))).toHaveLength(81);
    for (const wrong of ['reveal', 1, true, [1, 2], { proof: 1 }, null]) {
      expect(() => readReveal(wrong)).toThrow('build_input(oracle) must return bytes: your 81-byte proof to reveal, or b"" to withhold.');
    }
    expect(() => readReveal(true)).toThrow('It returned True.');
    for (const length of [1, 32, 80, 82, 16384]) {
      expect(() => readReveal(new Uint8Array(length))).toThrow(`Wrong length: return all 81 bytes of info["my_proof"] to reveal, or b"" (0 bytes) to withhold. You returned ${length} bytes.`);
    }
  });

  it('refuses an argument to info() and a ninth call', async () => {
    const game = await createBeaconChallenge('last-revealer', { round: await committedRound(fixtureScalars()) });
    await expect(game.oracles.info('x')).rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
    // oracle.info(1) arrives as 1, and oracle.info(None, None) as a list of two.
    for (const argument of [[1], [null, null]]) {
      const other = await createBeaconChallenge('last-revealer', { round: await committedRound(fixtureScalars()) });
      await expect(other.oracles.info(argument)).rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
    }
    const fresh = await createBeaconChallenge('last-revealer', { round: await committedRound(fixtureScalars()) });
    for (const empty of [[], null, undefined]) expect(await fresh.oracles.info(empty)).toBeTruthy();
    for (let call = 4; call <= INFO_LIMIT; call += 1) await fresh.oracles.info([]);
    await expect(fresh.oracles.info([])).rejects.toThrow(`at most ${INFO_LIMIT} calls`);
  }, LONG);

  it('returns the same facts on every call', async () => {
    const game = await createBeaconChallenge('unknown-order', { round: await committedRound(fixtureScalars()), secret: FIXED_SECRET });
    expect(hex((await info(game)).modulus)).toBe(hex((await info(game)).modulus));
  }, LONG);
});

describe('VRF Gate Challenge: the record after a game', () => {
  it('records the choice, both checks, both beacons and the lower choice', async () => {
    const game = await createBeaconChallenge('last-revealer', { round: await committedRound(fixtureScalars()) });
    const outcome = await game.finish(game.parseResult(new Uint8Array()));
    expect(outcome.won).toBe(true);
    expect(outcome.title).toBe('You withheld, and the beacon came out lower');
    expect(outcome.record).toEqual({
      exercise: 'last-revealer',
      you: 'V4',
      choice: 'withhold',
      reveal_accepted: true,
      proof_valid: null,
      matches_commitment: null,
      beacon_if_reveal: fixture.toy.reveal.beacon,
      beacon_if_withhold: fixture.toy.withhold.beacon,
      beacon: fixture.toy.withhold.beacon,
      lower_choice: 'withhold',
      chose_lower: true,
    });
    const second = await createBeaconChallenge('unknown-order', { round: await committedRound(fixtureScalars()), secret: FIXED_SECRET });
    const lost = await second.finish(second.parseResult(unhex(fixture.validators[3]!.pi)));
    expect(lost.record).toMatchObject({ exercise: 'unknown-order', choice: 'reveal', proof_valid: true, matches_commitment: true, beacon: fixture.unknown_order.reveal.beacon, chose_lower: false });
    expect(lost.title).toBe('Your choice gave the higher beacon');
  }, LONG);
});
