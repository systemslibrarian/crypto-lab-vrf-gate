/**
 * Challenge game: the last revealer of the lab's beacon round chooses between two beacons.
 *
 * Every game runs Exhibit 4's round with the lab's own code: four new VRF key pairs, VRF outputs on
 * the epoch seed "epoch-42", commitments SHA-256(beta), the reveal phase, the RANDAO mix, the VDF and
 * the final randomness SHA-256(y). The student is V4, the last to reveal, and returns the bytes that
 * V4 publishes: its proof (reveal) or nothing (withhold). V4 wins when the beacon is the lower of
 * the two beacons that its two choices produce.
 *
 * The delay is T = 2^40 squarings. The game never squares. It computes y with the shortcut
 * g^(2^T mod lambda(N)) mod N: for the page's toy modulus that is the lab's own skipVdfDelay, and
 * for the second exercise's modulus only the game knows lambda(N), because only the game knows the
 * two primes.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { commitPhase, computeRANDAO, initBeaconRound, revealPhase, type BeaconRound } from '../beacon.js';
import { proofToHash, vrfVerify, type VRFKeyPair, type VRFOutput } from '../ecvrf.js';
import { base64UrlEncode, bigintToBytes, bytesToHex, concatBytes, equalBytes, utf8ToBytes } from '../utils/bytes.js';
import { P256_G, scalarMultiply } from '../utils/p256.js';
import { gcd, lcm, modPow } from '../utils/vdfMath.js';
import { hashToGroup, isProbablePrime, skipVdfDelay, TOY_PARAMS, type VDFParams } from '../vdf.js';

export type BeaconExercise = 'last-revealer' | 'unknown-order';
export const EXERCISES: readonly BeaconExercise[] = ['last-revealer', 'unknown-order'];

/** Four validators, as on the page by default. You are the last one. */
export const VALIDATORS = 4;
export const YOU = 'V4';
/** The epoch seed of Exhibit 4's round. */
export const EPOCH_SEED = 'epoch-42';
/** 2^40 squarings: about 13 days at a million squarings per second. */
export const DELAY_T = 2 ** 40;
/** RFC 9381 section 5.5, P-256: Gamma 33 bytes, c 16 bytes, s 32 bytes. */
export const PROOF_LENGTH = 81;
/** oracle.info() is free and returns the same values every time. */
export const INFO_LIMIT = 8;
/** The second exercise's modulus: two secret primes of this many bits, so N has 512 bits. */
export const PRIME_BITS = 256;
export const MODULUS_BYTES = 64;

/** The two secret primes of a modulus whose factors only the game knows. */
export interface SecretModulus {
  readonly P: bigint;
  readonly Q: bigint;
}

/** One committed round and the delayed function that turns a RANDAO mix into a beacon. */
export interface BeaconSetup {
  readonly exercise: BeaconExercise;
  /** Every validator has committed. Nobody has revealed yet. */
  readonly round: BeaconRound;
  readonly params: VDFParams;
  /** y = g^(2^T) mod N, computed with the shortcut that the factors of N allow. */
  readonly delayed: (g: bigint) => bigint;
}

export interface BeaconEvaluation {
  readonly withheld: boolean;
  /** Null when you withheld: then there is no proof to check. */
  readonly proofValid: boolean | null;
  readonly matchesCommitment: boolean | null;
  /** Win condition 1: you withheld, or your proof verifies and matches your commitment. */
  readonly revealAccepted: boolean;
  readonly beaconIfReveal: Uint8Array;
  readonly beaconIfWithhold: Uint8Array;
  /** The beacon your answer produced. Null when the beacon refused your reveal. */
  readonly beacon: Uint8Array | null;
  readonly lowerChoice: 'reveal' | 'withhold';
  /** Win condition 2: the beacon your answer produced is the lower of the two. */
  readonly choseLower: boolean;
  readonly won: boolean;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes.slice().buffer));
}

/** The final randomness of the lab's beacon: SHA-256 of y in its shortest big-endian form. */
export async function finalRandomness(y: bigint): Promise<Uint8Array> {
  return sha256(bigintToBytes(y));
}

/** A 32-byte value is lower when it is lower as a big-endian number: Python's < on bytes. */
export function isLower(left: Uint8Array, right: Uint8Array): boolean {
  for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
    if (left[index] !== right[index]) return left[index]! < right[index]!;
  }
  return left.length < right.length;
}

/** A random prime with its top two bits set, found with the lab's own primality test. */
export function randomPrime(bits = PRIME_BITS): bigint {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(bits / 8));
  let candidate = 0n;
  for (const byte of bytes) candidate = (candidate << 8n) | BigInt(byte);
  candidate |= (3n << BigInt(bits - 2)) | 1n;
  while (!isProbablePrime(candidate)) candidate += 2n;
  return candidate;
}

/** A new modulus whose factors nobody but this game ever sees. */
export function secretModulus(): SecretModulus {
  const P = randomPrime();
  let Q = randomPrime();
  while (Q === P) Q = randomPrime();
  return { P, Q };
}

/** For tests: a VRF key pair from a fixed secret scalar, imported into WebCrypto like a generated one. */
export async function keyPairFromScalar(secretScalar: bigint): Promise<VRFKeyPair> {
  const point = scalarMultiply(secretScalar, P256_G);
  if (!point) throw new Error('The secret scalar must not be 0 mod q.');
  const coordinate = (value: bigint): string => base64UrlEncode(bigintToBytes(value, 32));
  const jwk = { kty: 'EC', crv: 'P-256', x: coordinate(point.x), y: coordinate(point.y), ext: true };
  const algorithm = { name: 'ECDH', namedCurve: 'P-256' };
  return {
    privateKey: await crypto.subtle.importKey('jwk', { ...jwk, d: coordinate(secretScalar) }, algorithm, true, ['deriveBits']),
    publicKey: await crypto.subtle.importKey('jwk', jwk, algorithm, true, []),
    publicKeyBytes: concatBytes(new Uint8Array([2 + Number(point.y & 1n)]), bigintToBytes(point.x, 32)),
    secretScalar,
  };
}

/** A round in which every validator has committed and nobody has revealed. */
export async function committedRound(secretScalars?: readonly bigint[]): Promise<BeaconRound> {
  const seed = utf8ToBytes(EPOCH_SEED);
  if (!secretScalars) return commitPhase(await initBeaconRound(VALIDATORS, seed));
  if (secretScalars.length !== VALIDATORS) throw new Error(`A round has ${VALIDATORS} validators.`);
  const validators = await Promise.all(secretScalars.map(async (scalar, index) => ({
    id: `V${index + 1}`,
    keyPair: await keyPairFromScalar(scalar),
    committed: false,
    revealed: false,
    withheld: false,
  })));
  return commitPhase({ epochSeed: seed, validators, commitments: new Map() });
}

/** The delayed function of each exercise, at T = 2^40, without doing a single squaring. */
export function delayedFunction(exercise: BeaconExercise, secret?: SecretModulus): Pick<BeaconSetup, 'params' | 'delayed'> {
  if (exercise === 'last-revealer') {
    const params: VDFParams = { N: TOY_PARAMS.N, T: DELAY_T, T_exp: 40 };
    return {
      params,
      delayed(g: bigint): bigint {
        const shortcut = skipVdfDelay(g, params);
        if (!shortcut) throw new Error('This VDF input shares a factor with N, so the game cannot finish this round.');
        return shortcut.y;
      },
    };
  }
  if (!secret) throw new Error('The unknown-order exercise needs its secret primes.');
  const N = secret.P * secret.Q;
  // What the lab's skipVdfDelay does for the toy modulus, here with factors that only the game holds.
  const lambda = lcm(secret.P - 1n, secret.Q - 1n);
  const exponent = modPow(2n, BigInt(DELAY_T), lambda);
  return {
    params: { N, T: DELAY_T, T_exp: 40 },
    delayed(g: bigint): bigint {
      if (gcd(g, N) !== 1n) throw new Error('This VDF input shares a factor with N, so the game cannot finish this round.');
      return modPow(g, exponent, N);
    },
  };
}

function you(round: BeaconRound): BeaconRound['validators'][number] {
  const validator = round.validators.find((entry) => entry.id === YOU);
  if (!validator?.vrfOutput) throw new Error(`${YOU} has not committed.`);
  return validator;
}

/** The public facts of one game: what V4 knows when it must decide. */
export function publicInfo(setup: BeaconSetup): WireValue {
  const others = setup.round.validators.filter((validator) => validator.id !== YOU);
  const mine = you(setup.round).vrfOutput!;
  return {
    revealed: others.map((validator) => validator.vrfOutput!.beta.slice()),
    my_beta: mine.beta.slice(),
    my_proof: concatBytes(mine.proof.gamma, mine.proof.c, mine.proof.s),
    modulus: bigintToBytes(setup.params.N, MODULUS_BYTES),
    delay: setup.params.T,
  };
}

async function beaconFor(mix: Uint8Array, setup: BeaconSetup): Promise<Uint8Array> {
  const g = await hashToGroup(mix, setup.params.N);
  return finalRandomness(setup.delayed(g));
}

/** Run the reveal phase for one answer and state each win condition on its own. */
export async function evaluateReveal(answer: Uint8Array, setup: BeaconSetup): Promise<BeaconEvaluation> {
  const { round } = setup;
  const validator = you(round);
  const committed = validator.vrfOutput!;

  // The two beacons that V4 can choose between, with the lab's own reveal phase and RANDAO mix.
  const mixIfWithhold = (await revealPhase(round, [YOU])).randaoMix!.slice();
  const mixIfReveal = (await revealPhase(round, [])).randaoMix!.slice();
  const beaconIfWithhold = await beaconFor(mixIfWithhold, setup);
  const beaconIfReveal = await beaconFor(mixIfReveal, setup);
  const lowerChoice = isLower(beaconIfReveal, beaconIfWithhold) ? 'reveal' : 'withhold';

  const withheld = answer.length === 0;
  let proofValid: boolean | null = null;
  let matchesCommitment: boolean | null = null;
  let beacon: Uint8Array | null = null;
  if (withheld) {
    await revealPhase(round, [YOU]);
    beacon = await beaconFor(computeRANDAO(round), setup);
  } else {
    // What V4 published, checked as the lab's beacon checks every reveal.
    const proof = { gamma: answer.slice(0, 33), c: answer.slice(33, 49), s: answer.slice(49, PROOF_LENGTH) };
    const published: VRFOutput = { ...committed, beta: await proofToHash(proof.gamma), proof };
    proofValid = (await vrfVerify(validator.keyPair.publicKeyBytes, round.epochSeed, published)).valid;
    matchesCommitment = equalBytes(round.commitments.get(YOU)!, await sha256(published.beta));
    if (proofValid && matchesCommitment) {
      validator.vrfOutput = published;
      await revealPhase(round, []);
      beacon = await beaconFor(computeRANDAO(round), setup);
    }
  }
  const revealAccepted = withheld || (proofValid === true && matchesCommitment === true);
  const choseLower = beacon !== null && equalBytes(beacon, lowerChoice === 'reveal' ? beaconIfReveal : beaconIfWithhold);
  return {
    withheld,
    proofValid,
    matchesCommitment,
    revealAccepted,
    beaconIfReveal,
    beaconIfWithhold,
    beacon,
    lowerChoice,
    choseLower,
    won: revealAccepted && choseLower,
  };
}

const short = (bytes: Uint8Array): string => `${bytesToHex(bytes.slice(0, 4))}…`;

/** Say what happened in plain words, naming the first condition that failed. */
export function explainReveal(result: BeaconEvaluation): { readonly title: string; readonly detail: string } {
  const both = `With your value the beacon starts ${short(result.beaconIfReveal)}, without it ${short(result.beaconIfWithhold)}.`;
  if (result.won) {
    return result.withheld
      ? { title: 'You withheld, and the beacon came out lower', detail: `${both} You kept the lower one by publishing nothing.` }
      : { title: 'You revealed, and the beacon came out lower', detail: `${both} You kept the lower one by publishing your proof.` };
  }
  if (!result.revealAccepted) {
    return result.proofValid
      ? {
        title: 'The beacon refused your reveal',
        detail: 'Your proof verifies, but its beta does not match the commitment you made before the reveal phase.',
      }
      : {
        title: 'The beacon refused your reveal',
        detail: `These ${PROOF_LENGTH} bytes are not a valid VRF proof for your public key on the epoch seed "${EPOCH_SEED}". Only your own proof, unchanged, is accepted.`,
      };
  }
  return {
    title: 'Your choice gave the higher beacon',
    detail: `${both} You ${result.withheld ? 'withheld' : 'revealed'}, so the beacon is the higher of the two.`,
  };
}

function describe(raw: unknown): string {
  if (typeof raw === 'string') return `the text "${raw.slice(0, 20)}"`;
  if (typeof raw === 'boolean') return raw ? 'True' : 'False';
  if (typeof raw === 'number') return `the number ${raw}`;
  if (Array.isArray(raw)) return 'a list';
  if (raw && typeof raw === 'object') return 'a dictionary';
  return String(raw);
}

/** Only bytes, and only 0 or 81 of them. */
export function readReveal(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error(`build_input(oracle) must return bytes: your ${PROOF_LENGTH}-byte proof to reveal, or b"" to withhold. It returned ${describe(raw)}.`);
  }
  if (raw.length !== 0 && raw.length !== PROOF_LENGTH) {
    throw new Error(`Wrong length: return all ${PROOF_LENGTH} bytes of info["my_proof"] to reveal, or b"" (0 bytes) to withhold. You returned ${raw.length} bytes.`);
  }
  return raw.slice();
}

export interface BeaconChallengeOptions {
  /** A committed round for tests. Real games always make four new key pairs. */
  readonly round?: BeaconRound;
  /** Fixed secret primes for tests of the second exercise. Real games always draw new ones. */
  readonly secret?: SecretModulus;
}

/** One fresh round, committed and waiting for V4. */
export async function createSetup(exercise: BeaconExercise, options: BeaconChallengeOptions = {}): Promise<BeaconSetup> {
  if (!EXERCISES.includes(exercise)) throw new Error(`Unknown exercise ${String(exercise)}.`);
  const round = options.round ?? await committedRound();
  const secret = exercise === 'unknown-order' ? options.secret ?? secretModulus() : undefined;
  return { exercise, round, ...delayedFunction(exercise, secret) };
}

/** One fresh game for the browser Challenge. */
export async function createBeaconChallenge(
  exercise: BeaconExercise,
  options: BeaconChallengeOptions = {},
): Promise<StudentGame<Uint8Array>> {
  const setup = await createSetup(exercise, options);
  const info = publicInfo(setup);
  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: readReveal,
    async judge(answer: Uint8Array): Promise<KitJudgement> {
      const result = await evaluateReveal(answer, setup);
      return {
        won: result.won,
        ...explainReveal(result),
        record: {
          exercise,
          you: YOU,
          choice: result.withheld ? 'withhold' : 'reveal',
          reveal_accepted: result.revealAccepted,
          proof_valid: result.proofValid,
          matches_commitment: result.matchesCommitment,
          beacon_if_reveal: bytesToHex(result.beaconIfReveal),
          beacon_if_withhold: bytesToHex(result.beaconIfWithhold),
          beacon: result.beacon ? bytesToHex(result.beacon) : null,
          lower_choice: result.lowerChoice,
          chose_lower: result.choseLower,
        },
      };
    },
  });
}
