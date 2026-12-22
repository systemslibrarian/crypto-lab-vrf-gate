/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/beacon-bias.ts';
export const testFile = 'src/challenge/beacon-bias.test.ts';

const contract = 'pins the round, the delay, the proof length and the info limit';
const disclosed = 'discloses the three earlier betas, your beta and proof, N and T, and nothing secret';
const round = 'reproduces the fixed round: public keys, proofs and betas';
const toyBranches = "last-revealer: both beacons and the lower one equal the fixture's CRT values";
const secretBranches = "unknown-order: both beacons and the lower one equal the fixture's CRT values";
const encoding = "hashes y in its shortest big-endian form, as the lab's beacon does";
const moduli = "uses the page's own toy modulus in the first exercise and the secret primes in the second";
const fresh = 'every game makes new keys; the first exercise keeps the toy N, the second draws a new 512-bit N';
const primes = 'draws primes of 256 bits with the top two bits set, and two different ones';
const withhold = 'withholding is accepted, and wins exactly when the beacon without you is the lower one';
const ownProof = 'your own proof is accepted, and loses here because it gives the higher beacon';
const refused = "a changed proof, another validator's proof, or s at least q is refused";
const commitment = 'a valid proof that does not match your commitment is refused';
const sharedFactor = 'a VDF input that shares a factor with N stops the game instead of judging it';
const order = 'compares beacons as big-endian numbers';
const winTexts = 'names a win by withholding and a win by revealing';
const lossTexts = 'names a refused proof, a commitment that does not match, and the higher beacon';
const answers = 'accepts only bytes of length 0 or 81';
const infoCalls = 'refuses an argument to info() and a ninth call';
const record = 'records the choice, both checks, both beacons and the lower choice';

export const mutations = [
  // Win condition 1: the beacon accepts what you published.
  { name: 'a reveal needs no valid proof', owner: refused,
    before: 'const revealAccepted = withheld || (proofValid === true && matchesCommitment === true);',
    after: 'const revealAccepted = withheld || matchesCommitment === true;' },
  { name: 'a reveal need not match the commitment', owner: commitment,
    before: 'const revealAccepted = withheld || (proofValid === true && matchesCommitment === true);',
    after: 'const revealAccepted = withheld || proofValid === true;' },
  { name: 'a refused reveal still enters the mix', owner: refused,
    before: 'if (proofValid && matchesCommitment) {',
    after: 'if (true) {' },
  { name: 'the proof is checked against the wrong public key', owner: ownProof,
    before: 'proofValid = (await vrfVerify(validator.keyPair.publicKeyBytes, round.epochSeed, published)).valid;',
    after: 'proofValid = (await vrfVerify(round.validators[0]!.keyPair.publicKeyBytes, round.epochSeed, published)).valid;' },
  { name: 'the commitment is compared with itself', owner: commitment,
    before: 'matchesCommitment = equalBytes(round.commitments.get(YOU)!, await sha256(published.beta));',
    after: 'matchesCommitment = equalBytes(round.commitments.get(YOU)!, round.commitments.get(YOU)!);' },

  // Win condition 2: the beacon is the lower of the two.
  { name: 'the lower beacon is dropped from the win', owner: ownProof,
    before: 'won: revealAccepted && choseLower,',
    after: 'won: revealAccepted,' },
  { name: 'revealing always counts as the lower choice', owner: withhold,
    before: "const lowerChoice = isLower(beaconIfReveal, beaconIfWithhold) ? 'reveal' : 'withhold';",
    after: "const lowerChoice = 'reveal';" },
  { name: 'the beacon is compared with the wrong branch', owner: withhold,
    before: "equalBytes(beacon, lowerChoice === 'reveal' ? beaconIfReveal : beaconIfWithhold)",
    after: "equalBytes(beacon, lowerChoice === 'reveal' ? beaconIfWithhold : beaconIfReveal)" },
  { name: 'higher counts as lower', owner: order,
    before: 'if (left[index] !== right[index]) return left[index]! < right[index]!;',
    after: 'if (left[index] !== right[index]) return left[index]! > right[index]!;' },
  { name: 'only the first byte is compared', owner: order,
    before: 'for (let index = 0; index < Math.min(left.length, right.length); index += 1) {',
    after: 'for (let index = 0; index < 1; index += 1) {' },

  // The beacon itself: the mix, the delay and the final hash.
  { name: 'a withheld round still mixes your beta', owner: withhold,
    before: 'await revealPhase(round, [YOU]);',
    after: 'await revealPhase(round, []);' },
  { name: 'withholding drops the wrong validator', owner: toyBranches,
    before: 'const mixIfWithhold = (await revealPhase(round, [YOU])).randaoMix!.slice();',
    after: "const mixIfWithhold = (await revealPhase(round, ['V1'])).randaoMix!.slice();" },
  { name: 'the toy VDF runs with a shorter delay', owner: toyBranches,
    before: 'const params: VDFParams = { N: TOY_PARAMS.N, T: DELAY_T, T_exp: 40 };',
    after: 'const params: VDFParams = { N: TOY_PARAMS.N, T: 2 ** 16, T_exp: 40 };' },
  { name: 'the secret VDF uses the wrong exponent', owner: secretBranches,
    before: 'const exponent = modPow(2n, BigInt(DELAY_T), lambda);',
    after: 'const exponent = modPow(2n, BigInt(DELAY_T) - 1n, lambda);' },
  { name: 'y is hashed as 64 fixed bytes', owner: encoding,
    before: 'return sha256(bigintToBytes(y));',
    after: 'return sha256(bigintToBytes(y, 64));' },
  { name: 'the first exercise uses another modulus', owner: moduli,
    before: 'const params: VDFParams = { N: TOY_PARAMS.N, T: DELAY_T, T_exp: 40 };',
    after: 'const params: VDFParams = { N: TOY_PARAMS.N + 2n, T: DELAY_T, T_exp: 40 };' },
  { name: 'the toy shortcut failure is hidden', owner: sharedFactor,
    before: "if (!shortcut) throw new Error('This VDF input shares a factor with N, so the game cannot finish this round.');",
    after: 'if (!shortcut) return 1n;' },
  { name: 'a shared factor with the secret modulus is ignored', owner: sharedFactor,
    before: "if (gcd(g, N) !== 1n) throw new Error('This VDF input shares a factor with N, so the game cannot finish this round.');",
    after: '' },

  // Fresh values in every game.
  { name: 'every game has the same four keys', owner: fresh,
    before: 'if (!secretScalars) return commitPhase(await initBeaconRound(VALIDATORS, seed));',
    after: 'if (!secretScalars) secretScalars = [1n, 2n, 3n, 4n];' },
  { name: 'the second exercise always has the same small modulus', owner: fresh,
    before: "const secret = exercise === 'unknown-order' ? options.secret ?? secretModulus() : undefined;",
    after: "const secret = exercise === 'unknown-order' ? options.secret ?? { P: 101n, Q: 103n } : undefined;" },
  { name: 'the top bits of a prime are not set', owner: primes,
    before: 'candidate |= (3n << BigInt(bits - 2)) | 1n;',
    after: 'candidate |= 1n;' },
  { name: 'a prime is not tested for primality', owner: primes,
    before: 'while (!isProbablePrime(candidate)) candidate += 2n;',
    after: 'while (!isProbablePrime(candidate) && false) candidate += 2n;' },
  { name: 'a prime is drawn from no randomness', owner: primes,
    before: 'const bytes = globalThis.crypto.getRandomValues(new Uint8Array(bits / 8));',
    after: 'const bytes = new Uint8Array(bits / 8);' },

  // What info() discloses and the constants the page states.
  { name: 'your own beta is among the revealed ones', owner: disclosed,
    before: 'const others = setup.round.validators.filter((validator) => validator.id !== YOU);',
    after: 'const others = setup.round.validators.filter(() => true);' },
  { name: 'my_beta is another validator’s beta', owner: disclosed,
    before: 'my_beta: mine.beta.slice(),',
    after: 'my_beta: others[0]!.vrfOutput!.beta.slice(),' },
  { name: 'the proof parts are in the wrong order', owner: disclosed,
    before: 'my_proof: concatBytes(mine.proof.gamma, mine.proof.c, mine.proof.s),',
    after: 'my_proof: concatBytes(mine.proof.gamma, mine.proof.s, mine.proof.c),' },
  { name: 'the disclosed delay differs from the real one', owner: disclosed,
    before: 'delay: setup.params.T,',
    after: 'delay: 2 ** 16,' },
  { name: 'the modulus is sent in 65 bytes', owner: contract,
    before: 'export const MODULUS_BYTES = 64;',
    after: 'export const MODULUS_BYTES = 65;' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'a proof of another length', owner: contract,
    before: 'export const PROOF_LENGTH = 81;',
    after: 'export const PROOF_LENGTH = 80;' },
  { name: 'five validators', owner: contract,
    before: 'export const VALIDATORS = 4;',
    after: 'export const VALIDATORS = 5;' },
  { name: 'another epoch seed', owner: round,
    before: "export const EPOCH_SEED = 'epoch-42';",
    after: "export const EPOCH_SEED = 'epoch-43';" },
  { name: 'another delay', owner: contract,
    before: 'export const DELAY_T = 2 ** 40;',
    after: 'export const DELAY_T = 2 ** 30;' },

  // Parsing the answer and the oracle's own rules.
  { name: 'a list of numbers counts as bytes', owner: answers,
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) {' },
  { name: 'any length is accepted', owner: answers,
    before: 'if (raw.length !== 0 && raw.length !== PROOF_LENGTH) {',
    after: 'if (raw.length > 100_000) {' },
  { name: 'info() accepts an argument', owner: infoCalls,
    before: "if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');",
    after: '' },
  { name: 'info() accepts any list', owner: infoCalls,
    before: '(Array.isArray(argument) && argument.length === 0)',
    after: 'Array.isArray(argument)' },
  { name: 'info() allows one more call than the page says', owner: infoCalls,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'info() draws on a budget of zero', owner: infoCalls,
    before: 'counted: false,',
    after: 'counted: true,' },

  // What the student reads, and the record.
  { name: 'the withholding win is named as a reveal', owner: winTexts,
    before: "? { title: 'You withheld, and the beacon came out lower',",
    after: "? { title: 'You revealed, and the beacon came out lower'," },
  { name: 'the higher beacon is named as a refusal', owner: lossTexts,
    before: "title: 'Your choice gave the higher beacon',",
    after: "title: 'The beacon refused your reveal'," },
  { name: 'the refusal names no epoch seed', owner: lossTexts,
    before: 'not a valid VRF proof for your public key on the epoch seed "${EPOCH_SEED}"',
    after: 'not a valid VRF proof' },
  { name: 'the record always says chose lower', owner: record,
    before: 'chose_lower: result.choseLower,',
    after: 'chose_lower: true,' },
  { name: 'the record swaps the two beacons', owner: record,
    before: 'beacon_if_withhold: bytesToHex(result.beaconIfWithhold),',
    after: 'beacon_if_withhold: bytesToHex(result.beaconIfReveal),' },
];
