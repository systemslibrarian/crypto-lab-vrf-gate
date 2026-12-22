import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import lastRevealerSolution from '../python/solutions/last_revealer.py?raw';
import unknownOrderSolution from '../python/solutions/unknown_order.py?raw';
import lastRevealerStarter from '../python/starters/last_revealer.py?raw';
import unknownOrderStarter from '../python/starters/unknown_order.py?raw';
import { INFO_LIMIT, PROOF_LENGTH, createBeaconChallenge } from './challenge/beacon-bias.js';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(); }';

const BIAS_SUCCESS =
  'Success is the share of fresh games in which the beacon ended up the lower of its two possible values. An honest validator always reveals and wins half of the games, so 50% is the baseline. The Wilson interval shows how far a rate measured in a few games can be from the true rate. The result is about this lab’s toy beacon and nothing else.';

const INPUT_HINT = `Return bytes: all ${PROOF_LENGTH} bytes of info["my_proof"] to reveal, or b"" to withhold. Any other value or length stops the run as an error.`;

const API_HINT =
  'def build_input(oracle) -> bytes. oracle.info() takes nothing and returns a dictionary: "revealed" is a list with the 32-byte beta of V1, V2 and V3; "my_beta" is your 32-byte beta; "my_proof" is your 81-byte proof; "modulus" is N as 64 bytes, big-endian; "delay" is T as a whole number.';

const GAME =
  `V1, V2 and V3 have revealed. You are V4. Return your proof (${PROOF_LENGTH} bytes: Γ 33, c 16, s 32) to reveal, or b"" to withhold. You win when the beacon accepts what you published and the beacon is the lower of the two values that your two choices give, read as 256-bit numbers (Python’s < on two bytes values compares them this way).`;

const BUDGET =
  `Reading the round with oracle.info() is free, up to ${INFO_LIMIT} times. You get one answer per game and 4 seconds: that is your reveal window. T = 2^40 squarings would take about 13 days at a million squarings per second.`;

const READING = [
  { href: 'https://doi.org/10.17487/RFC9381', label: 'RFC 9381, section 5.1: the proof π, and section 5.3: how a verifier checks it' },
  { href: 'https://doi.org/10.1007/978-3-319-96884-1_25', label: 'Boneh, Bonneau, Bünz and Fisch (2018): Verifiable Delay Functions' },
];

export const lastRevealer: StudentExercise<Uint8Array> = {
  id: 'last-revealer',
  label: 'Bias the toy beacon as the last revealer',
  description:
    'You reveal last, so withholding your value changes the RANDAO mix. The page’s VDF should hide where each mix leads, but its modulus has public factors.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'build', explanation: BIAS_SUCCESS },
  card: {
    construction:
      'One round of the beacon in Exhibit 4. Four validators compute their VRF output β on the epoch seed "epoch-42" and commit to SHA-256(β). The RANDAO mix is the XOR of every revealed β. The VDF input is g = SHA-256(mix) mod (N − 3) + 2, the VDF output is y = g^(2^T) mod N, and the beacon is SHA-256(y). Exhibit 4 calls this value the final randomness. Here N is the page’s toy modulus: the P-256 field prime times the P-256 group order, two published numbers.',
    game: GAME,
    budget: BUDGET,
    predict:
      'Before you run anything, write down how often you can pick the lower beacon if you can compute both beacons in time, and how often if you cannot.',
    notes: [
      'Your proof is fixed by your key and the epoch seed. Any other 81 bytes are refused, so you cannot choose a different β.',
      'Both numbers whose product is N are written at the top of the starter.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: lastRevealerStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: lastRevealerSolution,
    title: 'Compute both beacons with the λ shortcut and keep the lower one',
    prediction: 'Every fresh game is won: 100% success, against 50% for an honest validator.',
    explanation:
      'You reveal last, so you know every other value in the RANDAO mix, and your one choice picks between two mixes. A VDF is meant to hide where each mix leads until the reveal window has closed. This toy modulus has published factors, so λ(N) = lcm(p − 1, n − 1) is public, and g^(2^T) = g^(2^T mod λ(N)) mod N: one modular power instead of 2^40 squarings. The program computes both beacons inside the window and keeps the lower one. A VDF over a group whose order nobody knows has no such shortcut. The second exercise shows what is left then.',
  },
  createGame: () => createBeaconChallenge('last-revealer'),
};

export const unknownOrder: StudentExercise<Uint8Array> = {
  id: 'unknown-order',
  label: 'Try again with a VDF of unknown order',
  description:
    'The same round, but every game makes a new 512-bit modulus from two secret primes. It stands in for a modulus from a setup in which nobody learns the factors.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'build', explanation: BIAS_SUCCESS },
  card: {
    construction:
      'The same beacon as in the first exercise, with one change: N is the product of two random 256-bit primes that only the game knows, so nobody else can compute λ(N). The game uses λ(N) to compute y without doing 2^40 squarings. Your program has no λ(N).',
    game: GAME,
    budget: BUDGET,
    predict: 'Before you run your program from the first exercise here, write down the success rate you expect, and why.',
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: unknownOrderStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: unknownOrderSolution,
    title: 'Without the shortcut, every rule is a coin flip',
    prediction: 'About half of the games are won, the same as an honest validator.',
    explanation:
      'You still choose between two RANDAO mixes, so you can still withhold. But the beacon is SHA-256 of a VDF output that you cannot compute inside the window: without the factors there is no λ(N), and 2^40 squarings take days. Nothing you can compute in time tells you which mix gives the lower beacon, so every rule wins about half of the games. The delay does not stop you from withholding. It stops you from knowing what withholding will do.',
  },
  createGame: () => createBeaconChallenge('unknown-order'),
};

export function mountVrfGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [lastRevealer, unknownOrder],
    kind: 'Build',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'As the last validator to reveal, steer the beacon to the lower of the two values it can take.',
    intro:
      'Exhibit 4 shows that the last validator can change the RANDAO mix by withholding its value. Now you play that validator. Your program sees every value revealed before yours and decides whether to publish its own. You then measure how often that choice gives you the beacon you want, first with the page’s toy VDF and then with a VDF whose modulus has secret factors.',
    rules:
      'Every game makes four new VRF keys. V1, V2 and V3 have revealed, and you are V4. You return your proof to reveal, or empty bytes to withhold. You win a game when the beacon accepts what you published and the beacon is the lower of the two values that your two choices give. An honest validator always reveals and wins half of the games. An exception, a wrong return type, a wrong length or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again with a new round. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped: in this game that is also the end of your reveal window.',
    traceHint:
      'This shows what your program read from the round. The secret keys of the four validators and the factors of the second modulus are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict three success rates: an honest validator, a last revealer who can compute both beacons in time, and one who cannot.',
        'Run the starter of the first exercise. It always reveals. Compare its rate with your first prediction.',
        'Write the attack for the toy beacon. Explain why computing the VDF one squaring at a time cannot finish in 4 seconds, and what you used instead.',
        'Run the same program in the second exercise and explain the new rate.',
        'Name what a real VDF must keep from everybody, and what it still cannot stop the last revealer from doing.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and your answers to steps 3, 4 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'vrf-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'vrf-gate-challenge.json',
  });
}

let workspace: StudentWorkspace | undefined;

/** #challenge, its two older names in the Crypto Lab catalog, and links that carry a program. */
const isChallengeLink = (): boolean => /^#((attack-)?challenge$|student-adversary$|share=)/.test(location.hash);

/**
 * Mount the panel once, after the exhibits have their final height. A Challenge link is followed
 * here, so that it scrolls on the finished page; the two older link names become #challenge.
 */
export function openChallenge(section: HTMLElement): void {
  workspace ??= mountVrfGateChallenge(section);
  const follow = (): void => {
    if (!isChallengeLink()) return;
    if (!location.hash.startsWith('#share=')) history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    section.scrollIntoView({ block: 'start' });
  };
  follow();
  window.addEventListener('hashchange', follow);
}
