import './style.css';

import {
  commitPhase,
  initBeaconRound,
  revealPhase,
  verifyBeaconRound,
  type BeaconRound,
} from './beacon.js';
import {
  proofToHash,
  vrfKeyGen,
  vrfProve,
  vrfVerify,
  type VRFKeyPair,
  type VRFOutput,
  type VRFProof,
} from './ecvrf.js';
import {
  bigintToBytes,
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  utf8ToBytes,
  xorBytes,
} from './utils/bytes.js';
import { powerOfTwoMod } from './utils/vdfMath.js';
import {
  TOY_PARAMS,
  hashToGroup,
  claimNegatedOutput,
  skipVdfDelay,
  vdfEval,
  vdfProve,
  vdfVerify,
  type VDFParams,
  type VDFResult,
} from './vdf.js';
import { mountExhibitStrip } from './exhibit-strip.js';
import { openChallenge } from './student-challenge.js';

interface AppState {
  vrf: {
    keyPair: VRFKeyPair | null;
    output: VRFOutput | null;
    /**
     * The exact α string the β/π/math readouts on screen were computed for. Editing α
     * without recomputing used to leave those values sitting under the new input, so the
     * page presented a β as the output for an α it had never been given.
     */
    outputAlpha: string | null;
    uniquenessRuns: string[];
    comparison: { current: string; changed: string } | null;
    /** True once the learner types their own comparison α′, so it stops auto-deriving. */
    comparisonEdited: boolean;
  };
  vdf: {
    inputHex: string;
    groupElement: bigint | null;
    result: VDFResult | null;
    /**
     * The parameters the current result was actually produced under. Verification used to
     * read the live slider instead, so moving T after evaluating made the page recompute a
     * different Fiat-Shamir prime and print "INVALID" over a perfectly good proof.
     */
    resultParams: VDFParams | null;
    shortcut: { g: bigint; y: bigint; timeMs: number; T: number } | null;
    verifyMs: number | null;
    progress: number;
    squarings: number;
    elapsedMs: number;
    etaMs: number;
  };
  beacon: {
    round: BeaconRound | null;
    logLines: string[];
    progress: number;
    squarings: number;
    summary: string;
  };
}

const problemAttempts = [
  {
    title: 'Attempt 1: block.timestamp',
    body: 'Validators can move timestamps within a permitted range and pick favorable outcomes.',
    attack: 'Grinding timestamps until the lottery or leader election looks profitable.',
  },
  {
    title: 'Attempt 2: future blockhash',
    body: 'A miner who owns that block can discard an unfavorable block and try again.',
    attack: 'Grinding future block production when the reward is worth more than the discarded block.',
  },
  {
    title: 'Attempt 3: commit-reveal',
    body: 'The last revealer sees everyone else first and can choose not to reveal.',
    attack: 'Last-reveal bias: abstain when the XOR output is not the one you wanted.',
  },
];

const deploymentCards = [
  {
    title: 'Ethereum RANDAO (VDF not shipped)',
    detail:
      'Ethereum block proposers BLS-sign the current epoch. The beacon chain verifies the reveal and XORs its hash into the randomness mix. The browser simulation uses its own VRF outputs to illustrate the contribution pattern.',
    note: 'Use: beacon-chain randomness. Status: RANDAO deployed; the VDF layer remains a research proposal, not a mainnet primitive.',
  },
  {
    title: 'Chainlink VRF (v2.5)',
    detail:
      'An on-chain verifiable randomness service built on similar principles to ECVRF, used for NFT mints, games, lotteries, and betting markets across multiple chains. v2.5 is the current version; v2 is marked deprecated in Chainlink’s own docs.',
    note: 'Use: verifiable request-response randomness. Not this exact ciphersuite.',
  },
  {
    title: 'Filecoin Leader Election',
    detail:
      'Storage providers run VRFs over epoch data to determine whether they won the right to propose a block in a given round.',
    note: 'Use: leader election proportional to storage power.',
  },
  {
    title: 'Cardano Ouroboros',
    detail:
      'Cardano’s Praos implementation evaluates its own VRF on the slot and epoch nonce. A stake-dependent threshold determines whether a pool is eligible to propose a block.',
    note: 'Use: slot leader selection. This exhibit uses P-256 and a different proof encoding.',
  },
  {
    title: 'Algorand',
    detail:
      'Participants privately determine if they are selected, revealing the proof only when selected, reducing targeted denial-of-service risk.',
    note: 'Use: private committee sampling with later reveal.',
  },
  {
    title: 'drand',
    detail:
      'A distributed randomness beacon based on threshold cryptography rather than VRFs or VDFs, useful as a contrast point for public randomness design.',
    note: 'Use: public beacon consumed by Filecoin and others.',
  },
];

const VRF_VERIFY_IDLE = 'Verification status is waiting for a proof.';
const VRF_VERIFY_RETIRED =
  'Inputs changed — nothing has been checked against them yet. Press Verify.';
const VRF_UNIQUENESS_IDLE = 'Run the deterministic check to compare five proofs.';
const VRF_COMPARE_IDLE = 'Compute the VRF to compare β for α and for your α′.';
const NEGATE_IDLE =
  'Everybody knows −1, and −1 squared is 1. So whoever has y can also make a proof for N − y. Evaluate first, then press “Claim the false output N − y”.';

const BEACON_IDLE_SUMMARY =
  'Run a beacon round to see how withholding changes the RANDAO mix, and where a VDF of unknown order would sit in the pipeline to block selective prediction. Note that this page\'s toy VDF does not block it — its modulus has published factors, so the delay is zero. Exhibit 2\'s "Skip the delay" button demonstrates that.';

const appState: AppState = {
  vrf: {
    keyPair: null,
    output: null,
    outputAlpha: null,
    uniquenessRuns: [],
    comparison: null,
    comparisonEdited: false,
  },
  vdf: {
    inputHex: '',
    groupElement: null,
    result: null,
    resultParams: null,
    shortcut: null,
    verifyMs: null,
    progress: 0,
    squarings: 0,
    elapsedMs: 0,
    etaMs: 0,
  },
  beacon: {
    round: null,
    logLines: [],
    progress: 0,
    squarings: 0,
    summary: BEACON_IDLE_SUMMARY,
  },
};

// WebCrypto and the VDF worker finish asynchronously. These revisions make every
// rendered result conditional on the controls still describing the operation that
// produced it; editing an input retires the corresponding in-flight operation.
let vrfProducerRevision = 0;
let vrfVerifierRevision = 0;
let vdfRevision = 0;
let beaconRevision = 0;

const appRoot = document.querySelector<HTMLDivElement>('#app');

if (!appRoot) {
  throw new Error('App root not found');
}

const app = appRoot;

function shortHex(value: Uint8Array | bigint | null, visible = 12): string {
  if (value === null) {
    return '—';
  }

  const hex = typeof value === 'bigint' ? value.toString(16) : bytesToHex(value);

  if (hex.length <= visible * 2) {
    return hex;
  }

  return `${hex.slice(0, visible)}...${hex.slice(-visible)}`;
}

function requireElement<T extends Element>(selector: string): T {
  const element = document.querySelector<T>(selector);

  if (!element) {
    throw new Error(`Missing element: ${selector}`);
  }

  return element;
}

function setStatus(element: HTMLElement, text: string, tone: 'neutral' | 'good' | 'bad' | 'warn'): void {
  element.textContent = text;
  element.dataset.tone = tone;
}

function serializeProof(proof: VRFProof): string {
  return JSON.stringify(
    {
      gamma: bytesToHex(proof.gamma),
      c: bytesToHex(proof.c),
      s: bytesToHex(proof.s),
    },
    null,
    2,
  );
}

function parseProof(text: string): VRFProof {
  const parsed = JSON.parse(text) as { gamma: string; c: string; s: string };

  return {
    gamma: hexToBytes(parsed.gamma),
    c: hexToBytes(parsed.c),
    s: hexToBytes(parsed.s),
  };
}

async function sha256Bytes(...parts: Uint8Array[]): Promise<Uint8Array> {
  const merged = concatBytes(...parts);
  const copy = new Uint8Array(merged.length);
  copy.set(merged);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

function currentVdfParams(explicitExp?: number): VDFParams {
  const exponent = explicitExp ?? Number(requireElement<HTMLInputElement>('#vdf-exp').value);

  return {
    ...TOY_PARAMS,
    T_exp: exponent,
    T: 1 << exponent,
  };
}

/**
 * Build the whole page.
 *
 * Every `<code>` and `<pre>` readout below is labelled by the visible
 * `.strip-label` / `.math-step-label` beside it and carries NO `aria-label`.
 * Seventeen of them used to. `aria-label` is prohibited on `code` and `pre` —
 * neither role supports an accessible name — so the browser discarded all
 * seventeen, and axe files that under `incomplete`, where a gate asserting only
 * on `violations` never sees it. Re-adding them "properly" would be worse than
 * dropping them: an accessible name REPLACES the announced content, so a screen
 * reader would hear "VRF output beta" instead of the 64 hex characters that are
 * the entire point of the element.
 */
function renderApp(): void {
  app.innerHTML = `
    <main class="page-shell" id="main-content" tabindex="-1" aria-label="VRF and VDF crypto lab">
      <header class="cl-hero">
        <div class="cl-hero-main">
          <h1 class="cl-hero-title">VRF + VDF</h1>
          <p class="cl-hero-sub">ECVRF · RFC 9381 · Wesolowski VDF</p>
          <p class="cl-hero-desc">
            Compute and publicly verify a keyed VRF output, then see how withholding changes a toy
            beacon. Its VDF illustrates a delay construction. Its public factors leave both outcomes
            predictable before the reveal deadline.
          </p>
        </div>
        <aside class="cl-hero-why" aria-label="Why it matters">
          <span class="cl-hero-why-label">WHY IT MATTERS</span>
          <p class="cl-hero-why-text">
            Blockchains pick leaders and lotteries from public randomness, so any predictable or
            grindable bias is money on the table. VRFs make randomness verifiable and unique to one
            key; VDFs are meant to delay it past the point where an attacker can preview and rig the
            outcome.
          </p>
        </aside>
        <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch to light mode" aria-pressed="false">🌙</button>
      </header>
      <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>
      <nav class="exhibit-strip" aria-label="Exhibits">
        <ol role="list">
          <li><a class="exhibit-strip-item" href="#exhibit-vrf"><span class="exhibit-strip-num" aria-hidden="true">01</span> What Is a VRF? The Public-Key Hash</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-vdf"><span class="exhibit-strip-num" aria-hidden="true">02</span> What Is a VDF? The Time-Lock</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-problem"><span class="exhibit-strip-num" aria-hidden="true">03</span> The Blockchain Randomness Problem</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-beacon"><span class="exhibit-strip-num" aria-hidden="true">04</span> Live Beacon Simulation</a></li>
          <li><a class="exhibit-strip-item" href="#exhibit-deployments"><span class="exhibit-strip-num" aria-hidden="true">05</span> Real-World Deployments</a></li>
          <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">06</span> Challenge</a></li>
        </ol>
      </nav>

      <section class="section-card primer" id="primer">
        <div class="section-heading compact">
          <p class="section-index">Start here</p>
          <h2>New to verifiable randomness?</h2>
          <p>
            Compare two tools for making a randomness contribution and its processing publicly checkable. Read the
            plain-language idea first — then expand any <strong>“See the math”</strong> panel for the
            real construction, with live values from your own run.
          </p>
        </div>
        <div class="primer-grid">
          <article class="primer-card">
            <h3>VRF — a keyed, checkable hash</h3>
            <p>
              A producer uses the secret key and input α to compute output β and proof π. A verifier uses
              the public key, α and π. A valid proof yields β, which this lab compares with the displayed
              value. Before the proof or output is known, β is pseudorandom to an observer without the secret key under the VRF assumptions.
            </p>
          </article>
          <article class="primer-card">
            <h3>VDF — verifiable sequential work</h3>
            <p>
              With suitable group parameters and a sequentiality assumption, computing the output requires
              a sequence of dependent steps. Verification takes less work. Elapsed time depends on the
              evaluator’s hardware. Exhibit 2 uses public factors, so its sequence is optional.
            </p>
          </article>
          <article class="primer-card">
            <h3>Why both?</h3>
            <p>
              A VRF proof binds a contribution to a key and an input. A VDF can limit early prediction
              if evaluating either candidate takes longer than the reveal window. Participants can
              still withhold, and the toy VDF provides no enforced delay.
            </p>
          </article>
        </div>
        <dl class="glossary" aria-label="Symbol glossary">
          <div><dt>α alpha</dt><dd>the public input being randomized</dd></div>
          <div><dt>β beta</dt><dd>the VRF output — deterministic, uniform-looking</dd></div>
          <div><dt>π pi</dt><dd>the proof that β is correct for (pk, α)</dd></div>
          <div><dt>H</dt><dd>α hashed onto a curve point</dd></div>
          <div><dt>Γ gamma</dt><dd>secret key × H; β is its hash</dd></div>
          <div><dt>RANDAO</dt><dd>in this simulation, XOR of revealed VRF outputs</dd></div>
        </dl>
      </section>

      <section class="section-card" id="exhibit-vrf">
        <div class="section-heading compact">
          <p class="section-index">Exhibit 1</p>
          <h2>What Is a VRF? The Public-Key Hash</h2>
          <p>
            The output is deterministic for the same secret key and input, yet publicly verifiable by
            anyone holding only the public key.
          </p>
        </div>
        <div class="vrf-grid">
          <article class="pane-card producer-card">
            <div class="pane-header">
              <span class="pane-label">Producer</span>
              <span class="tiny-note">Only the keyholder can compute the proof</span>
            </div>
            <div class="field-group">
              <label for="vrf-alpha">Input α</label>
              <input id="vrf-alpha" type="text" value="block-1847-leader-selection" />
            </div>
            <div class="field-group">
              <label for="vrf-alpha-compare">Compare against α′</label>
              <input id="vrf-alpha-compare" type="text" aria-describedby="vrf-alpha-compare-note" />
              <p id="vrf-alpha-compare-note" class="tiny-note">
                The suggested input follows α until you edit it. Clear this field to compare with
                the empty string. Spaces count as input.
              </p>
            </div>
            <div class="info-strip">
              <div>
                <span class="strip-label">Secret key</span>
                <strong>sk = ●●●●●●●●</strong>
              </div>
              <div>
                <span class="strip-label">Public key</span>
                <code id="vrf-public-key" class="proof-bytes">loading...</code>
              </div>
            </div>
            <div class="button-row">
              <button id="vrf-compute" type="button">Compute VRF Output</button>
              <button id="vrf-uniqueness" class="ghost-button" type="button">Run 5× Uniqueness</button>
            </div>
            <div class="result-panel">
              <div>
                <span class="strip-label">Output β</span>
                <code id="vrf-beta" class="proof-bytes beta-text">—</code>
              </div>
              <div>
                <span class="strip-label">Proof π</span>
                <pre id="vrf-proof" class="proof-box proof-text">—</pre>
              </div>
            </div>
            <details class="math-reveal">
              <summary>See the math — how this proof is built</summary>
              <p class="math-intro">
                ECVRF-P256-SHA256-TAI, exactly as RFC 9381 specifies. Every value below is from the
                input α above; change α and recompute to watch them move.
              </p>
              <ol class="math-steps">
                <li>
                  <span class="math-step-label">H = encode_to_curve(pk, α)</span>
                  <code id="vrf-math-h" class="proof-bytes">—</code>
                  <span class="math-aside" id="vrf-math-h-ctr"></span>
                </li>
                <li>
                  <span class="math-step-label">Γ = x · H <span class="math-aside">(needs the secret key)</span></span>
                  <code id="vrf-math-gamma" class="proof-bytes">—</code>
                </li>
                <li>
                  <span class="math-step-label">U = k · B and V = k · H <span class="math-aside">(k = deterministic RFC 6979 nonce)</span></span>
                  <code id="vrf-math-u" class="proof-bytes">—</code>
                  <code id="vrf-math-v" class="proof-bytes">—</code>
                </li>
                <li>
                  <span class="math-step-label">c = SHA-256(0x01‖0x02‖pk‖H‖Γ‖U‖V‖0x00) [first 16 bytes]</span>
                  <code id="vrf-math-c" class="proof-bytes">—</code>
                </li>
                <li>
                  <span class="math-step-label">s = (k + c · x) mod n</span>
                  <code id="vrf-math-s" class="proof-bytes">—</code>
                </li>
                <li>
                  <span class="math-step-label">β = SHA-256(0x01‖0x03‖Γ‖0x00)</span>
                  <code id="vrf-math-beta" class="proof-bytes beta-text">—</code>
                </li>
              </ol>
              <p class="tiny-note">
                To verify, anyone recomputes U = s·B − c·Y and V = s·H − c·Γ and checks the challenge
                matches — using only the public key. The proof leaks nothing about x.
              </p>
            </details>
            <div class="property-grid">
              <article class="property-card">
                <h3>Uniqueness</h3>
                <p id="vrf-uniqueness-result">${VRF_UNIQUENESS_IDLE}</p>
              </article>
              <article class="property-card">
                <h3>Pseudorandomness</h3>
                <p id="vrf-compare-result">${VRF_COMPARE_IDLE}</p>
              </article>
            </div>
          </article>

          <article class="pane-card verifier-card">
            <div class="pane-header">
              <span class="pane-label">Verifier</span>
              <span class="tiny-note">Check the proof for this public key and input</span>
            </div>
            <div class="field-group">
              <label for="vrf-verify-alpha">Input α</label>
              <input id="vrf-verify-alpha" type="text" />
            </div>
            <div class="field-group">
              <label for="vrf-verify-beta">Beta β</label>
              <textarea id="vrf-verify-beta" rows="3"></textarea>
            </div>
            <div class="field-group">
              <label for="vrf-verify-proof">Proof π</label>
              <textarea id="vrf-verify-proof" rows="9"></textarea>
            </div>
            <div class="button-row">
              <button id="vrf-verify" type="button">Verify</button>
              <button id="vrf-tamper" class="ghost-button" type="button">Tamper with β</button>
            </div>
            <p id="vrf-verify-status" class="status-pill" data-tone="neutral" role="status" aria-live="polite">${VRF_VERIFY_IDLE}</p>
          </article>
        </div>
      </section>

      <section class="section-card" id="exhibit-vdf">
        <div class="section-heading compact">
          <p class="section-index">Exhibit 2</p>
          <h2>What Is a VDF? The Time-Lock</h2>
          <p>
            In the construction, evaluation requires T sequential squarings that cannot be
            short-cut, and verification checks a proof far cheaper than replaying them. The
            squarings below are real; the compulsion to run them is not — this toy's modulus has
            published factors. Both halves are shown honestly.
          </p>
        </div>
        <div class="split-pane vdf-layout">
          <article class="pane-card vdf-card">
            <p class="warning-banner">TOY VDF — THE DELAY IS ZERO, NOT MERELY SHORT</p>
            <p class="warning-subnote">
              <code>N = p · n</code> is the product of the NIST P-256 field prime and curve order —
              both public constants. Knowing the factors, anyone reduces the exponent mod
              <code>λ(N)</code> and gets this same output in two short modular exponentiations, skipping
              every squaring below. The “Skip the delay” button does it, so you can check. A real
              VDF needs a modulus whose order nobody knows.
            </p>
            <div class="field-group">
              <label for="vdf-input">Input x (hex)</label>
              <textarea id="vdf-input" rows="3"></textarea>
            </div>
            <div class="slider-row">
              <label for="vdf-exp">Delay T</label>
              <input id="vdf-exp" type="range" min="12" max="18" value="16" aria-describedby="vdf-exp-label" />
              <span id="vdf-exp-label">2^16 = 65,536 squarings</span>
            </div>
            <div class="metric-grid">
              <div class="metric-card">
                <span class="strip-label">Toy modulus N</span>
                <code id="vdf-modulus" class="proof-bytes">—</code>
              </div>
              <div class="metric-card">
                <span class="strip-label">g = H(x) mod N</span>
                <code id="vdf-group" class="proof-bytes">—</code>
              </div>
            </div>
            <div class="button-row">
              <button id="vdf-evaluate" type="button">Evaluate VDF</button>
              <button id="vdf-skip" class="ghost-button" type="button">Skip the delay (λ shortcut)</button>
              <button id="vdf-verify" class="ghost-button" type="button">Verify Proof</button>
              <button id="vdf-negate" class="ghost-button" type="button">Claim the false output N − y</button>
            </div>
            <p id="vdf-skip-status" class="status-pill" data-tone="neutral" role="status" aria-live="polite">
              The factors of N are published, so the delay can be skipped outright. Press “Skip the
              delay” to get the same y from two short modular exponentiations, at any T.
            </p>
            <div class="metric-grid">
              <div class="metric-card wide">
                <span class="strip-label">2^T mod λ(N) — the exponent an adversary uses instead</span>
                <code id="vdf-skip-exponent" class="proof-bytes">Skip the delay to populate the reduced exponent.</code>
              </div>
            </div>
            <div class="progress-block">
              <div class="progress-headline">
                <span>Progress</span>
                <strong id="vdf-progress-text">0%</strong>
              </div>
              <div id="vdf-progress" class="progress-track" role="progressbar" aria-label="VDF evaluation progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
                <span class="progress-fill amber-fill"></span>
              </div>
              <div class="metric-grid timing-grid">
                <div class="metric-card">
                  <span class="strip-label">Elapsed</span>
                  <strong id="vdf-elapsed">0 ms</strong>
                </div>
                <div class="metric-card">
                  <span class="strip-label">ETA</span>
                  <strong id="vdf-eta">—</strong>
                </div>
                <div class="metric-card">
                  <span class="strip-label">Squarings</span>
                  <strong id="vdf-squarings">0</strong>
                </div>
              </div>
            </div>
          </article>

          <article class="pane-card proof-card">
            <div class="metric-grid">
              <div class="metric-card">
                <span class="strip-label">Result y</span>
                <code id="vdf-output" class="proof-bytes beta-text">—</code>
              </div>
              <div class="metric-card">
                <span class="strip-label">Prime ℓ</span>
                <code id="vdf-prime" class="proof-bytes proof-text">—</code>
              </div>
              <div class="metric-card wide">
                <span class="strip-label">Proof π</span>
                <code id="vdf-proof" class="proof-bytes proof-text">—</code>
              </div>
            </div>
            <p id="vdf-verify-status" class="status-pill" data-tone="neutral" role="status" aria-live="polite">Evaluate the VDF to produce a proof bundle.</p>
            <p id="vdf-negate-status" class="status-pill" data-tone="neutral" role="status" aria-live="polite">
              ${NEGATE_IDLE}
            </p>
            <div class="timing-callouts">
              <div class="callout-card">
                <h3>Measured in this browser</h3>
                <p id="vdf-speedup">Verification will report its cost against recomputing the chain once a proof is checked.</p>
              </div>
              <div class="callout-card">
                <h3>Real-world scaling</h3>
                <p id="vdf-estimate"></p>
              </div>
            </div>
            <details class="math-reveal">
              <summary>See the math — why verifying is fast</summary>
              <p>
                <strong>In the construction</strong> — a Wesolowski VDF over a modulus of
                <em>unknown</em> order — evaluation runs <strong id="vdf-math-t">2^16</strong> modular
                squarings <em>in sequence</em>: y = g^(2^T) mod N. Each squaring needs the one before
                it, so extra cores can’t help, and that sequential chain <em>is</em> the delay.
              </p>
              <p class="tiny-note">
                <strong>In this instance</strong>, it is not. This page's N is the product of two
                published primes, so its factorization is public, and anyone can reduce the exponent
                mod λ(N) and reach the same y in one exponentiation. The chain below is the long way
                round, taken voluntarily. See “Cryptographic fidelity” at the foot of the page.
              </p>
              <p>
                Wesolowski makes checking cheap. Hash to a prime ℓ, write 2^T = q·ℓ + r, and publish
                π = g^q mod N. The verifier confirms the identity:
              </p>
              <p class="math-equation">π<sup>ℓ</sup> · g<sup>r</sup> ≡ y (mod N)</p>
              <p>
                It also checks that the Jacobi symbol of y modulo N is +1. Every honest y is a square,
                so its symbol is +1. For this N the symbol of −1 is −1, so the check refuses N − y,
                which the identity alone would accept.
              </p>
              <div class="metric-grid">
                <div class="metric-card">
                  <span class="strip-label">r = 2^T mod ℓ</span>
                  <code id="vdf-math-r" class="proof-bytes">Verify a proof to populate r.</code>
                </div>
              </div>
              <p class="tiny-note">
                Two exponentiations stand in for all T sequential squarings — that ratio is
                what the verifier reports above. Read it as “verification versus recomputing the
                chain”, not as a delay an adversary is forced to pay: here they are not.
              </p>
            </details>
          </article>
        </div>
      </section>

      <section class="section-card" id="exhibit-problem">
        <div class="section-heading compact">
          <p class="section-index">Exhibit 3</p>
          <h2>The Blockchain Randomness Problem</h2>
          <p>Bias enters any protocol where a validator can still choose after partial information is revealed.</p>
        </div>
        <div class="attempt-grid">
          ${problemAttempts
            .map(
              (attempt) => `
                <article class="attempt-card">
                  <h3>${attempt.title}</h3>
                  <p>${attempt.body}</p>
                  <p class="attack-note">Attack: ${attempt.attack}</p>
                </article>
              `,
            )
            .join('')}
        </div>
        <div class="timeline-grid">
          <article class="timeline-card danger">
            <h3>Commit-reveal without VDF</h3>
            <pre class="timeline-block">Round: Block 100
Validators commit hashes.

Round: Block 101 reveal
A reveals r_A.
B reveals r_B.
C sees the partial XOR and asks:
  reveal -> final_1
  withhold -> final_2

If C dislikes final_1, C withholds.
Result: the final randomness is biased.</pre>
          </article>
          <article class="timeline-card good">
            <h3>RANDAO followed by a conditional VDF delay</h3>
            <pre class="timeline-block">The last participant can still reveal or withhold.
If neither VDF outcome can be computed within
the reveal window, this choice cannot use the
final delayed values. After the deadline, the
selected mix determines the VDF input.

The toy’s public factors leave both outcomes
predictable within the reveal window.</pre>
          </article>
        </div>
      </section>

      <section class="section-card" id="exhibit-beacon">
        <div class="section-heading compact">
          <p class="section-index">Exhibit 4</p>
          <h2>Live Beacon Simulation</h2>
          <p>Simulate validators, VRF commitments, withholding, RANDAO mixing, and the delayed VDF output.</p>
        </div>
        <div class="split-pane beacon-layout">
          <article class="pane-card beacon-controls">
            <div class="slider-row">
              <label for="beacon-validators">Validators</label>
              <input id="beacon-validators" type="range" min="3" max="8" value="4" aria-describedby="beacon-validators-label" />
              <span id="beacon-validators-label">4 validators</span>
            </div>
            <div class="slider-row">
              <label for="beacon-exp">VDF delay</label>
              <input id="beacon-exp" type="range" min="12" max="18" value="14" aria-describedby="beacon-exp-label" />
              <span id="beacon-exp-label">2^14 squarings</span>
            </div>
            <label class="switch-row" for="beacon-malicious">
              <span>Add malicious validator</span>
              <input id="beacon-malicious" type="checkbox" checked />
            </label>
            <button id="beacon-run" type="button">Run Full Beacon Round</button>
            <div class="progress-block compact-progress">
              <div class="progress-headline">
                <span>Beacon VDF</span>
                <strong id="beacon-progress-text">0%</strong>
              </div>
              <div id="beacon-progress" class="progress-track" role="progressbar" aria-label="Beacon VDF progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
                <span class="progress-fill green-fill"></span>
              </div>
            </div>
            <p id="beacon-summary" class="summary-copy">${appState.beacon.summary}</p>
          </article>
          <article class="pane-card beacon-log-card">
            <div class="log-heading">
              <h3>Epoch 42 Randomness Beacon</h3>
              <span class="tiny-note">Steps announce live as the round runs</span>
            </div>
            <div id="beacon-log" class="beacon-log" role="log" aria-live="polite" aria-label="Randomness beacon round log" tabindex="0"></div>
          </article>
        </div>
      </section>

      <section class="section-card" id="exhibit-deployments">
        <div class="section-heading compact">
          <p class="section-index">Exhibit 5</p>
          <h2>Real-World Deployments</h2>
          <p>VRFs and VDF-adjacent randomness beacons already shape production consensus, lotteries, and validator selection.</p>
        </div>
        <div class="deployment-grid">
          ${deploymentCards
            .map(
              (card, index) => `
                <details class="deployment-card" ${index === 0 ? 'open' : ''}>
                  <summary>${index + 1}. ${card.title}</summary>
                  <p>${card.detail}</p>
                  <p class="tiny-note">${card.note}</p>
                </details>
              `,
            )
            .join('')}
        </div>
        <!-- The table keeps a 420px floor, so below that it scrolls sideways rather
             than crushing three prose columns. A scroller has to be operable from the
             keyboard (WCAG 2.1.1) and this one holds nothing focusable, so it takes
             tabindex="0" itself — and a named region, because an unnamed tab stop
             announces nothing when you land on it. -->
        <div
          class="comparison-wrap"
          tabindex="0"
          role="region"
          aria-labelledby="comparison-caption"
        >
          <table class="comparison-table">
            <caption id="comparison-caption" class="sr-only">Comparison of VRF and VDF properties</caption>
            <thead>
              <tr>
                <th scope="col">Property</th>
                <th scope="col">VRF</th>
                <th scope="col">VDF</th>
              </tr>
            </thead>
            <tbody>
              <tr><th scope="row">Secret key required to produce?</th><td>Yes</td><td>No</td></tr>
              <tr><th scope="row">Deterministic output?</th><td>Yes</td><td>Yes</td></tr>
              <tr><th scope="row">Verifiable?</th><td>Yes</td><td>Yes</td></tr>
              <tr><th scope="row">When can an observer compute the output?</th><td>From a valid proof. Before disclosure, the value is pseudorandom under the VRF assumptions.</td><td>After T sequential steps under the construction’s assumptions. The toy output can be computed early.</td></tr>
              <tr><th scope="row">Sequential computation?</th><td>No</td><td>Yes — for the construction, over a modulus of unknown order. <strong>Not for this toy instance</strong>, whose N has public factors, so the chain is skippable.</td></tr>
              <tr><th scope="row">Prevents withholding?</th><td>No</td><td>No. A sufficient delay can limit early prediction.</td></tr>
              <tr><th scope="row">Post-quantum secure?</th><td>No</td><td>No</td></tr>
            </tbody>
          </table>
        </div>
        <p>Quantum computers already exist. Fault tolerance controls errors. The last row assumes Q-Day for these proofs, when a machine also has the scale and speed to compromise their public-key assumptions in practice.</p>
        <p class="tiny-note">
          For this Wesolowski construction, early-prediction resistance depends on a suitable group,
          the sequentiality assumption, and a delay longer than the reveal window. The toy’s
          group order is public. Its proof still checks the computed result.
        </p>
        <article class="post-quantum-note fidelity-note">
          <h3>Cryptographic fidelity — what’s real here</h3>
          <p>
            <strong>The VRF is the real standard.</strong> It implements ECVRF-P256-SHA256-TAI
            byte-for-byte per RFC 9381 — try-and-increment hash-to-curve, an RFC 6979 deterministic
            nonce, the s = k + c·x response, and SEC1 compressed points. CI checks the computed β
            and encoded π against <a href="https://www.rfc-editor.org/rfc/rfc9381.html#appendix-B.1">Appendix B.1,
            Example 10</a>, and checks the example with this lab’s verifier. The proof JSON is a
            teaching display of Γ, c and s. RFC 9381 §5.1 encodes π as those three fields concatenated
            as bytes.
          </p>
          <p>
            <strong>The VDF is an honest toy, and the delay is the part that is fake.</strong> The
            Wesolowski construction itself is genuine — the squarings, the Fiat–Shamir prime, and the
            proof check are all real. But a VDF's whole guarantee is that producing the output takes
            <em>T sequential steps that cannot be parallelised or short-cut</em>, under its sequentiality assumption with a suitable group of unknown order. Here <code>N = p · n</code>, where
            <code>p</code> is the NIST P-256 field prime and <code>n</code> is the P-256 curve order —
            two of the most widely published constants in cryptography, printed in FIPS 186-4 and
            reused from this very page's VRF exhibit.
          </p>
          <p>
            The factors are therefore not merely findable, they are already known to everyone. Anyone
            can compute <code>λ(N) = lcm(p − 1, n − 1)</code>, reduce the exponent to
            <code>2<sup>T</sup> mod λ(N)</code>, and get the identical output from
            <em>two</em> short modular exponentiations — for any T, however far you push the slider. So
            the sequential delay here is not weak, it is <strong>zero</strong>. The progress bar
            measures how long your browser chose to take the long way round, not work an adversary
            would be forced to do. Do not take this on faith: the “Skip the delay (λ shortcut)”
            button in Exhibit 2 runs exactly that computation and returns the identical y in about a
            millisecond, at every setting of the delay slider.
          </p>
          <p>
            That is precisely why a real VDF needs a modulus of <em>unknown</em> order: an RSA modulus
            from a ceremony in which no participant learns the factors, or a class group of an
            imaginary quadratic field, whose order nobody knows how to compute. Production parameters
            are also far larger than these 512 bits — but size is the second problem here, not the
            first. Never reuse these parameters for anything real.
          </p>
        </article>
        <article class="post-quantum-note">
          <h3>Post-Quantum Caveat</h3>
          <p>
            Neither construction shown here is post-quantum secure. P-256 and RSA-style groups are both
            vulnerable to Shor's algorithm. Post-quantum VRFs exist only as emerging designs, and
            post-quantum VDFs remain an open research problem as of 2026.
          </p>
        </article>
      </section>
    </main>
  `;
}

function initThemeToggle(): void {
  const root = document.documentElement;
  const button = requireElement<HTMLButtonElement>('#theme-toggle');

  const applyThemeState = (theme: 'dark' | 'light'): void => {
    root.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
    button.textContent = theme === 'dark' ? '🌙' : '☀️';
    button.setAttribute('aria-label', theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
    button.setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
  };

  const currentTheme = root.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  applyThemeState(currentTheme);

  button.addEventListener('click', () => {
    const nextTheme = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyThemeState(nextTheme);
  });
}

function updateVdfProgress(progress: number, squarings: number, elapsedMs: number, etaMs: number): void {
  const progressTrack = requireElement<HTMLElement>('#vdf-progress');
  const progressFill = requireElement<HTMLElement>('#vdf-progress .progress-fill');
  const progressText = requireElement<HTMLElement>('#vdf-progress-text');
  progressTrack.setAttribute('aria-valuenow', String(progress));
  progressFill.style.width = `${progress}%`;
  progressText.textContent = `${progress}%`;
  requireElement<HTMLElement>('#vdf-squarings').textContent = squarings.toLocaleString();
  requireElement<HTMLElement>('#vdf-elapsed').textContent = `${elapsedMs.toFixed(0)} ms`;
  requireElement<HTMLElement>('#vdf-eta').textContent = etaMs > 0 ? `${etaMs.toFixed(0)} ms` : '—';
}

function updateBeaconProgress(progress: number, squarings: number): void {
  const progressTrack = requireElement<HTMLElement>('#beacon-progress');
  const progressFill = requireElement<HTMLElement>('#beacon-progress .progress-fill');
  progressTrack.setAttribute('aria-valuenow', String(progress));
  progressFill.style.width = `${progress}%`;
  requireElement<HTMLElement>('#beacon-progress-text').textContent = `${progress}% (${squarings.toLocaleString()} sq)`;
}

function writeBeaconLog(lines: string[]): void {
  const log = requireElement<HTMLElement>('#beacon-log');
  log.innerHTML = lines.map((line) => `<p>${line}</p>`).join('');
}

/**
 * The learner's α with exactly one character changed. Prefer bumping the last digit, so
 * "block-1847-leader-selection" becomes "block-1848-leader-selection" — the realistic
 * related input a validator actually faces — and fall back to the last character.
 */
function nearbyAlpha(alphaText: string): string {
  if (alphaText.length === 0) {
    return 'a';
  }

  for (let index = alphaText.length - 1; index >= 0; index -= 1) {
    const code = alphaText.charCodeAt(index);

    if (code >= 0x30 && code <= 0x39) {
      const next = code === 0x39 ? 0x30 : code + 1;
      return alphaText.slice(0, index) + String.fromCharCode(next) + alphaText.slice(index + 1);
    }
  }

  const last = alphaText.length - 1;
  const code = alphaText.charCodeAt(last);
  return alphaText.slice(0, last) + String.fromCharCode(code === 0x7a ? 0x61 : code + 1);
}

function countDifferingBytes(a: Uint8Array, b: Uint8Array): number {
  const length = Math.max(a.length, b.length);
  let differing = 0;

  for (let index = 0; index < length; index += 1) {
    if (a[index] !== b[index]) {
      differing += 1;
    }
  }

  return differing;
}

async function populateVrfForAlpha(alphaText: string): Promise<void> {
  const revision = ++vrfProducerRevision;
  const keyPair = appState.vrf.keyPair;

  if (!keyPair) {
    return;
  }

  const alpha = utf8ToBytes(alphaText);
  const output = await vrfProve(keyPair, alpha);

  if (
    revision !== vrfProducerRevision ||
    requireElement<HTMLInputElement>('#vrf-alpha').value !== alphaText
  ) {
    return;
  }

  // The comparison input belongs to the learner. It was hardcoded to one fixed string, so
  // whatever α you typed was always compared against that same string and the "related
  // inputs give unrelated outputs" claim was never about a change you made.
  const comparisonField = requireElement<HTMLInputElement>('#vrf-alpha-compare');

  if (!appState.vrf.comparisonEdited) {
    comparisonField.value = nearbyAlpha(alphaText);
  }

  const comparisonText = comparisonField.value;
  const comparisonAlpha = utf8ToBytes(comparisonText);
  const changedOutput = await vrfProve(keyPair, comparisonAlpha);

  if (
    revision !== vrfProducerRevision ||
    requireElement<HTMLInputElement>('#vrf-alpha').value !== alphaText ||
    comparisonField.value !== comparisonText
  ) {
    return;
  }

  appState.vrf.output = output;
  appState.vrf.outputAlpha = alphaText;
  appState.vrf.comparison = {
    current: shortHex(output.beta),
    changed: shortHex(changedOutput.beta),
  };

  requireElement<HTMLElement>('#vrf-public-key').textContent = bytesToHex(keyPair.publicKeyBytes);
  requireElement<HTMLElement>('#vrf-beta').textContent = bytesToHex(output.beta);
  requireElement<HTMLElement>('#vrf-proof').textContent = serializeProof(output.proof);
  requireElement<HTMLElement>('#vrf-math-h').textContent = bytesToHex(output.trace.hPoint);
  requireElement<HTMLElement>('#vrf-math-h-ctr').textContent = `valid point found at counter ${output.trace.counter}`;
  requireElement<HTMLElement>('#vrf-math-gamma').textContent = bytesToHex(output.proof.gamma);
  requireElement<HTMLElement>('#vrf-math-u').textContent = bytesToHex(output.trace.uPoint);
  requireElement<HTMLElement>('#vrf-math-v').textContent = bytesToHex(output.trace.vPoint);
  requireElement<HTMLElement>('#vrf-math-c').textContent = bytesToHex(output.proof.c);
  requireElement<HTMLElement>('#vrf-math-s').textContent = bytesToHex(output.proof.s);
  requireElement<HTMLElement>('#vrf-math-beta').textContent = bytesToHex(output.beta);
  // Replacing the verifier inputs retires any verification still running over the old
  // triple. Programmatic value assignments do not emit input events.
  vrfVerifierRevision += 1;
  requireElement<HTMLInputElement>('#vrf-verify-alpha').value = alphaText;
  requireElement<HTMLTextAreaElement>('#vrf-verify-beta').value = bytesToHex(output.beta);
  requireElement<HTMLTextAreaElement>('#vrf-verify-proof').value = serializeProof(output.proof);
  const differingBytes = countDifferingBytes(output.beta, changedOutput.beta);
  const verdict =
    comparisonText === alphaText
      ? 'α′ is identical to α, so β is identical too — that is determinism. Change an input to compare the two outputs.'
      : `${differingBytes} of ${output.beta.length} β bytes differ. This count describes this pair of outputs. Pseudorandomness is a security property that one comparison cannot establish.`;
  requireElement<HTMLElement>('#vrf-compare-result').textContent =
    `α = "${alphaText}" -> β = ${shortHex(output.beta)}; α′ = "${comparisonText}" -> β = ${shortHex(changedOutput.beta)}. ${verdict}`;
  setStatus(requireElement<HTMLElement>('#vrf-verify-status'), VRF_VERIFY_IDLE, 'neutral');
}

/**
 * Blank the producer readouts when α no longer matches the α they were computed for.
 * β, π and every "See the math" intermediate are claims about one specific input; leaving
 * them painted under an edited α asserts an output the page was never asked to produce.
 */
function retireVrfProducerReadout(): void {
  appState.vrf.output = null;
  appState.vrf.outputAlpha = null;
  appState.vrf.uniquenessRuns = [];
  appState.vrf.comparison = null;

  for (const selector of [
    '#vrf-beta',
    '#vrf-math-h',
    '#vrf-math-gamma',
    '#vrf-math-u',
    '#vrf-math-v',
    '#vrf-math-c',
    '#vrf-math-s',
    '#vrf-math-beta',
  ]) {
    requireElement<HTMLElement>(selector).textContent = '—';
  }

  requireElement<HTMLElement>('#vrf-proof').textContent = '—';
  requireElement<HTMLElement>('#vrf-math-h-ctr').textContent = '';
  requireElement<HTMLElement>('#vrf-uniqueness-result').textContent = VRF_UNIQUENESS_IDLE;
  requireElement<HTMLElement>('#vrf-compare-result').textContent =
    'α changed — press “Compute VRF Output” to compare β for this α against your α′.';
}

/**
 * Retire the verifier verdict whenever the triple under it moves. A verdict is about the
 * exact (α, β, π) that was checked; "Tamper with β" rewrote β in place and left a green
 * "✓ VALID — β is the unique VRF output" standing over the tampered bytes until the learner
 * happened to press Verify again.
 */
function retireVrfVerdict(): void {
  vrfVerifierRevision += 1;
  const status = requireElement<HTMLElement>('#vrf-verify-status');

  if (status.dataset.tone === 'neutral') {
    return;
  }

  setStatus(status, VRF_VERIFY_RETIRED, 'neutral');
}

async function runVrfUniquenessDemo(): Promise<void> {
  const revision = vrfProducerRevision;
  const keyPair = appState.vrf.keyPair;
  const alphaText = requireElement<HTMLInputElement>('#vrf-alpha').value;

  if (!keyPair) {
    return;
  }

  const alpha = utf8ToBytes(alphaText);
  const runs = await Promise.all(Array.from({ length: 5 }, async () => vrfProve(keyPair, alpha)));

  if (
    revision !== vrfProducerRevision ||
    requireElement<HTMLInputElement>('#vrf-alpha').value !== alphaText
  ) {
    return;
  }

  appState.vrf.uniquenessRuns = runs.map((entry, index) => `run ${index + 1}: ${shortHex(entry.beta)}`);

  // Compute the verdict instead of printing five hex strings under a heading and leaving
  // the reader to eyeball a 12-character prefix. All 32 bytes are compared, and every
  // proof is put through vrfVerify — the same code path the Verifier pane uses.
  const allBetasAgree = runs.every((entry) => equalBytes(entry.beta, runs[0].beta));
  const allProofsAgree = runs.every(
    (entry) =>
      equalBytes(entry.proof.gamma, runs[0].proof.gamma) &&
      equalBytes(entry.proof.c, runs[0].proof.c) &&
      equalBytes(entry.proof.s, runs[0].proof.s),
  );
  const verifications = await Promise.all(
    runs.map(async (entry) => vrfVerify(keyPair.publicKeyBytes, alpha, entry)),
  );
  const acceptedCount = verifications.filter((entry) => entry.valid).length;

  // The other half of uniqueness: no *second* beta verifies for the same (pk, alpha).
  // Flip one bit of beta and confirm the verifier rejects it, rather than asserting it.
  const rival = { beta: runs[0].beta.slice(), proof: runs[0].proof };
  rival.beta[0] ^= 0x01;
  const rivalAccepted = (await vrfVerify(keyPair.publicKeyBytes, alpha, rival)).valid;

  if (
    revision !== vrfProducerRevision ||
    requireElement<HTMLInputElement>('#vrf-alpha').value !== alphaText
  ) {
    return;
  }

  const verdict =
    allBetasAgree && allProofsAgree && acceptedCount === runs.length && !rivalAccepted
      ? `all 5 runs returned byte-identical β and π (all ${runs[0].beta.length} bytes of β compared, not just the prefix shown), all 5 verified, and a β with one bit flipped was rejected`
      : `CHECK FAILED — β agree: ${allBetasAgree}, π agree: ${allProofsAgree}, verified: ${acceptedCount}/${runs.length}, rival β accepted: ${rivalAccepted}. Treat this page as broken.`;

  requireElement<HTMLElement>('#vrf-uniqueness-result').textContent =
    `${appState.vrf.uniquenessRuns.join(' • ')} — ${verdict}.`;
}

async function verifyCurrentVrf(): Promise<void> {
  const revision = ++vrfVerifierRevision;
  const keyPair = appState.vrf.keyPair;

  if (!keyPair) {
    return;
  }

  try {
    const alpha = utf8ToBytes(requireElement<HTMLInputElement>('#vrf-verify-alpha').value);
    const beta = hexToBytes(requireElement<HTMLTextAreaElement>('#vrf-verify-beta').value);
    const proof = parseProof(requireElement<HTMLTextAreaElement>('#vrf-verify-proof').value);
    const verification = await vrfVerify(keyPair.publicKeyBytes, alpha, { beta, proof });

    if (revision !== vrfVerifierRevision) {
      return;
    }

    if (verification.valid) {
      setStatus(
        requireElement<HTMLElement>('#vrf-verify-status'),
        '✓ VALID — β is the unique VRF output for this public key and input.',
        'good',
      );
      return;
    }

    // Say what the check established, not what caused it. A failed ECVRF verification means
    // this (α, β, π) does not satisfy the equations under this public key — which a modified
    // β, a modified π, or simply the wrong α all produce. The verifier cannot tell them apart,
    // so it must not name one.
    setStatus(
      requireElement<HTMLElement>('#vrf-verify-status'),
      '✗ INVALID — this β and π do not verify under this public key for this input α.',
      'bad',
    );
  } catch (error) {
    if (revision !== vrfVerifierRevision) {
      return;
    }

    setStatus(
      requireElement<HTMLElement>('#vrf-verify-status'),
      `✗ INVALID — the proof could not even be parsed: ${(error as Error).message}`,
      'bad',
    );
  }
}

async function refreshVdfDerivedState(revision = vdfRevision): Promise<boolean> {
  const inputElement = requireElement<HTMLTextAreaElement>('#vdf-input');
  const params = currentVdfParams();
  const inputHex = inputElement.value;

  requireElement<HTMLElement>('#vdf-modulus').textContent = shortHex(params.N, 20);
  requireElement<HTMLElement>('#vdf-exp-label').textContent = `2^${params.T_exp} = ${params.T.toLocaleString()} squarings`;
  requireElement<HTMLElement>('#vdf-math-t').textContent = `2^${params.T_exp}`;
  appState.vdf.inputHex = inputHex;

  let inputBytes: Uint8Array;

  try {
    inputBytes = hexToBytes(inputHex);
  } catch {
    // g = H(x) mod N is a claim about the x in the box. When x stops being hex there is no
    // such g, and the previous one must come down rather than sit under an input it was
    // never derived from. This used to throw straight out of the change listener, which had
    // no catch: the page logged an unhandled rejection and kept the stale g on screen.
    appState.vdf.groupElement = null;
    requireElement<HTMLElement>('#vdf-group').textContent = '—';
    renderVdfScaling();
    throw new Error(
      'Input x is not valid hex, so g = H(x) mod N has no value here. Nothing was evaluated.',
    );
  }

  const groupElement = await hashToGroup(inputBytes, params.N);

  if (
    revision !== vdfRevision ||
    inputElement.value !== inputHex ||
    currentVdfParams().T_exp !== params.T_exp
  ) {
    return false;
  }

  appState.vdf.groupElement = groupElement;
  requireElement<HTMLElement>('#vdf-group').textContent = shortHex(groupElement, 20);

  renderVdfScaling();
  return true;
}

/**
 * Refresh derived state from a control listener, where there is no surrounding try/catch and
 * an unhandled rejection would otherwise be the only sign that x is unusable.
 */
async function syncVdfDerivedState(revision = vdfRevision): Promise<void> {
  try {
    await refreshVdfDerivedState(revision);
  } catch (error) {
    if (revision !== vdfRevision) {
      return;
    }

    setStatus(requireElement<HTMLElement>('#vdf-verify-status'), (error as Error).message, 'bad');
  }
}

/**
 * Scale the projection off the rate this browser actually sustained, once there is one.
 * Before that, say plainly that the 1,000,000 squarings/s figure is an assumption nothing
 * on the page has measured — it used to be printed as the only number in the panel, beside
 * a panel of genuinely measured timings, with no way to tell the two apart.
 */
function renderVdfScaling(): void {
  const params = currentVdfParams();
  const result = appState.vdf.result;
  const measuredRate =
    result && result.timeMs > 0 ? result.steps / (result.timeMs / 1000) : null;
  const rate = measuredRate ?? 1_000_000;
  const seconds = (squarings: number): number => squarings / rate;
  const duration = (squarings: number): string => {
    const value = seconds(squarings);

    if (value < 1) {
      return `${(value * 1000).toFixed(0)}ms`;
    }

    return value < 120 ? `${value.toFixed(2)}s` : `${(value / 60).toFixed(1)} minutes`;
  };
  const provenance =
    measuredRate === null
      ? 'assuming 1,000,000 squarings/s — a round number, not something this page has measured; press “Evaluate VDF” and this panel reprojects off your machine’s real rate'
      : `at the ${Math.round(measuredRate).toLocaleString()} squarings/s this browser just sustained over ${result?.steps.toLocaleString()} squarings of the 512-bit toy modulus`;

  requireElement<HTMLElement>('#vdf-estimate').textContent =
    `At ${params.T.toLocaleString()} squarings: ${duration(params.T)} ${provenance}. ` +
    `Extrapolating the same rate, 2^20 squarings is ${duration(1 << 20)} and 2^25 is ` +
    `${duration(1 << 25)}. Read those as arithmetic on one measurement, not as a delay: ` +
    `this modulus factors publicly, so nobody is forced to run the chain at all, and a production RSA-2048 ` +
    `modulus would square far slower per step than 512 bits does.`;
}

async function runVdfDemo(): Promise<void> {
  const revision = ++vdfRevision;
  const evaluateButton = requireElement<HTMLButtonElement>('#vdf-evaluate');
  evaluateButton.disabled = true;

  try {
    const refreshed = await refreshVdfDerivedState(revision);

    if (!refreshed || revision !== vdfRevision) {
      return;
    }

    if (appState.vdf.groupElement === null) {
      throw new Error('VDF group element is unavailable');
    }

    const groupElement = appState.vdf.groupElement;
    const params = currentVdfParams();
    const started = performance.now();
    updateVdfProgress(0, 0, 0, 0);
    const evaluation = await vdfEval(groupElement, params, (pct, squarings) => {
      if (revision !== vdfRevision) {
        return;
      }

      const elapsedMs = performance.now() - started;
      const etaMs = squarings > 0 ? (elapsedMs / squarings) * (params.T - squarings) : 0;
      updateVdfProgress(pct, squarings, elapsedMs, etaMs);
      appState.vdf.progress = pct;
      appState.vdf.squarings = squarings;
      appState.vdf.elapsedMs = elapsedMs;
      appState.vdf.etaMs = etaMs;
    });

    if (revision !== vdfRevision) {
      return;
    }

    const proofBundle = await vdfProve(groupElement, evaluation.y, params);

    if (revision !== vdfRevision) {
      return;
    }

    appState.vdf.result = {
      input: groupElement,
      output: evaluation.y,
      proof: proofBundle.proof,
      prime: proofBundle.prime,
      steps: evaluation.squarings,
      timeMs: evaluation.timeMs,
    };
    appState.vdf.resultParams = params;
    appState.vdf.verifyMs = null;
    updateVdfProgress(100, evaluation.squarings, evaluation.timeMs, 0);
    requireElement<HTMLElement>('#vdf-output').textContent = shortHex(evaluation.y, 24);
    requireElement<HTMLElement>('#vdf-prime').textContent = shortHex(proofBundle.prime, 24);
    requireElement<HTMLElement>('#vdf-proof').textContent = shortHex(proofBundle.proof, 24);
    setStatus(
      requireElement<HTMLElement>('#vdf-verify-status'),
      `VDF output computed in ${evaluation.timeMs.toFixed(0)}ms. Verify the proof to compare costs.`,
      'warn',
    );
    requireElement<HTMLElement>('#vdf-speedup').textContent =
      `Evaluation took ${evaluation.timeMs.toFixed(0)}ms for ${evaluation.squarings.toLocaleString()} sequential squarings.`;
    renderVdfScaling();
    // If the learner skipped the delay first, the shortcut panel can now state the equality
    // it was waiting for instead of still asking for a chain that has just been run.
    renderVdfShortcutStatus();
  } catch (error) {
    if (revision !== vdfRevision) {
      return;
    }

    setStatus(requireElement<HTMLElement>('#vdf-verify-status'), (error as Error).message, 'bad');
  } finally {
    evaluateButton.disabled = false;
  }
}

/**
 * Drop the evaluated proof bundle when T or the input changes. The y/ℓ/π on screen belong
 * to the parameters they were computed under, and leaving them visible next to controls that
 * now say something else invites the reader to believe a proof was checked for settings it
 * was never built for.
 */
function clearVdfResultReadout(): void {
  appState.vdf.result = null;
  appState.vdf.resultParams = null;
  appState.vdf.verifyMs = null;
  requireElement<HTMLElement>('#vdf-output').textContent = '—';
  requireElement<HTMLElement>('#vdf-prime').textContent = '—';
  requireElement<HTMLElement>('#vdf-proof').textContent = '—';
  requireElement<HTMLElement>('#vdf-math-r').textContent = 'Verify a proof to populate r.';
  updateVdfProgress(0, 0, 0, 0);
  setStatus(requireElement<HTMLElement>('#vdf-negate-status'), NEGATE_IDLE, 'neutral');
  setStatus(
    requireElement<HTMLElement>('#vdf-verify-status'),
    'Parameters changed — evaluate the VDF again to produce a proof for these settings.',
    'neutral',
  );
  requireElement<HTMLElement>('#vdf-speedup').textContent =
    'Verification will report its cost against recomputing the chain once a proof is checked.';
  renderVdfScaling();
}

/** Clear the shortcut readout when T or the input changes, so it never describes stale work. */
function resetVdfShortcutReadout(): void {
  appState.vdf.shortcut = null;
  requireElement<HTMLElement>('#vdf-skip-exponent').textContent = 'Skip the delay to populate the reduced exponent.';
  setStatus(
    requireElement<HTMLElement>('#vdf-skip-status'),
    'The factors of N are published, so the delay can be skipped outright. Press “Skip the delay” to get the same y from two short modular exponentiations, at any T.',
    'neutral',
  );
}

/**
 * The fidelity note, executable. Reaches the same y as the 65,536-squaring chain in about a
 * millisecond, because the toy modulus has published factors — and says so in the same
 * breath, comparing against the chain's own output when one is on screen.
 */
async function runVdfShortcut(): Promise<void> {
  const revision = ++vdfRevision;
  const skipButton = requireElement<HTMLButtonElement>('#vdf-skip');
  const status = requireElement<HTMLElement>('#vdf-skip-status');
  skipButton.disabled = true;

  try {
    const refreshed = await refreshVdfDerivedState(revision);

    if (!refreshed || revision !== vdfRevision) {
      return;
    }

    if (appState.vdf.groupElement === null) {
      throw new Error('VDF group element is unavailable');
    }

    const params = currentVdfParams();
    const shortcut = skipVdfDelay(appState.vdf.groupElement, params);

    if (shortcut === null) {
      throw new Error('The λ shortcut does not apply to these parameters — nothing was skipped.');
    }

    appState.vdf.shortcut = {
      g: appState.vdf.groupElement,
      y: shortcut.y,
      timeMs: shortcut.timeMs,
      T: params.T,
    };
    requireElement<HTMLElement>('#vdf-skip-exponent').textContent = shortHex(shortcut.exponent, 24);
    renderVdfShortcutStatus();
  } catch (error) {
    if (revision !== vdfRevision) {
      return;
    }

    setStatus(status, (error as Error).message, 'bad');
  } finally {
    skipButton.disabled = false;
  }
}

/**
 * Describe the shortcut against the squaring chain whenever both exist for the same (g, T),
 * regardless of which button was pressed first. Pressing "Skip" before "Evaluate" used to
 * leave the panel permanently telling you to press Evaluate — an instruction that outlived
 * being followed, and, worse, withheld the equality that is the whole point of the exhibit.
 */
function renderVdfShortcutStatus(): void {
  const shortcut = appState.vdf.shortcut;

  if (!shortcut) {
    return;
  }

  const status = requireElement<HTMLElement>('#vdf-skip-status');
  const chain = appState.vdf.result;
  const comparable = chain !== null && chain.input === shortcut.g && chain.steps === shortcut.T;
  const headline =
    `y = ${shortHex(shortcut.y, 24)} in ${shortcut.timeMs.toFixed(2)}ms — two short modular exponentiations ` +
    `in place of all ${shortcut.T.toLocaleString()} sequential squarings: 2^T mod λ(N), then g to that power mod N. λ(N) = lcm(p − 1, n − 1) is public, ` +
    `so the exponent reduces, and this cost is almost the same at every T the slider offers.`;

  if (!comparable || chain === null) {
    setStatus(
      status,
      `${headline} Press “Evaluate VDF” with this same input and T to watch the ${shortcut.T.toLocaleString()}-squaring chain arrive at the identical value.`,
      'warn',
    );
    return;
  }

  setStatus(
    status,
    chain.output === shortcut.y
      ? `${headline} Byte-identical to the ${chain.steps.toLocaleString()}-squaring chain, which took ${chain.timeMs.toFixed(0)}ms. That is what “the delay is zero, not merely short” means.`
      : `${headline} It does NOT match the chain's output, which should be impossible — treat this page as broken.`,
    chain.output === shortcut.y ? 'warn' : 'bad',
  );
}

async function verifyCurrentVdf(): Promise<void> {
  const result = appState.vdf.result;
  // Verify against the parameters this proof was built with, not whatever the slider
  // happens to read now. The Fiat-Shamir prime is ell = hashToPrime(g, y, T); reading a
  // moved slider changes T, so ell changes, the identity misses, and the page accused a
  // valid proof of being forged.
  const params = appState.vdf.resultParams;

  if (!result || !params) {
    setStatus(requireElement<HTMLElement>('#vdf-verify-status'), 'Evaluate the VDF before verifying it.', 'bad');
    return;
  }

  const started = performance.now();
  const valid = await vdfVerify(result.input, result.output, result.proof, params);
  const verifyMs = performance.now() - started;
  appState.vdf.verifyMs = verifyMs;
  requireElement<HTMLElement>('#vdf-math-r').textContent = shortHex(powerOfTwoMod(params.T, result.prime), 24);

  if (valid) {
    const speedup = result.timeMs / Math.max(verifyMs, 0.001);
    setStatus(
      requireElement<HTMLElement>('#vdf-verify-status'),
      `✓ VERIFIED in ${verifyMs.toFixed(2)}ms using the simplified Wesolowski check π^ℓ · g^r = y mod N, at the T = 2^${params.T_exp} this proof was built for.`,
      'good',
    );
    // Deliberately NOT called a speedup: an unqualified "N× faster" implies the long way
    // round is forced, and on this toy modulus it is not. The ratio is verification versus
    // recomputing the chain — real, and not a delay any adversary has to pay. At the small
    // end of the slider the chain can be the shorter of the two, and then the line says so.
    // "Saves nothing" is only for a check that was the slower one; a saving under 5% is "next to nothing".
    const comparison =
      speedup >= 1.05
        ? `${speedup.toFixed(1)}× cheaper than replaying the squarings`
        : speedup >= 1
          ? `the chain took ${speedup.toFixed(1)}× as long, so at this T checking saves next to nothing over replaying the squarings`
          : `the chain took ${speedup.toFixed(1)}× as long, so at this T checking saves nothing over replaying the squarings`;
    requireElement<HTMLElement>('#vdf-speedup').textContent =
      `Verification took ${verifyMs.toFixed(2)}ms versus ${result.timeMs.toFixed(1)}ms to recompute the chain — ${comparison}. That ratio is verification vs. recomputation, not a delay an adversary is forced to pay: this toy's N has published factors, so the chain is skippable.`;
    return;
  }

  setStatus(requireElement<HTMLElement>('#vdf-verify-status'), '✗ INVALID — the VDF proof did not verify.', 'bad');
}

/**
 * Make the one forgery that needs neither luck nor a factor of N, and give it to the same
 * verifier. In a beacon that publishes SHA-256(y) it would be a choice between two results.
 */
async function claimFalseVdfOutput(): Promise<void> {
  const result = appState.vdf.result;
  const params = appState.vdf.resultParams;
  const status = requireElement<HTMLElement>('#vdf-negate-status');

  if (!result || !params) {
    setStatus(status, 'Evaluate the VDF first. The false output is made from y.', 'bad');
    return;
  }

  const claim = await claimNegatedOutput(result.input, result.output, params);
  const accepted = await vdfVerify(result.input, claim.y, claim.proof, params);

  if (result !== appState.vdf.result) {
    return;
  }

  const sign = (symbol: number): string => (symbol > 0 ? '+1' : symbol < 0 ? '−1' : '0');
  setStatus(
    status,
    `N − y = ${shortHex(claim.y, 12)} with a new proof, made without a factor of N. ` +
      `The identity π^ℓ · g^r = N − y (mod N) ${claim.identityHolds ? 'holds' : 'does not hold'}. ` +
      `Jacobi symbol modulo N: ${sign(claim.honestSymbol)} for y, which is a square, and ${sign(claim.claimedSymbol)} for N − y. ` +
      (accepted
        ? '✗ The verifier ACCEPTED it — treat this page as broken.'
        : '✓ REFUSED: the verifier checks the symbol as well as the identity. The beacon below publishes SHA-256(y), so accepting both would let whoever runs the VDF choose between two results.'),
    accepted ? 'bad' : 'warn',
  );
}

async function sha256BigInt(value: bigint): Promise<Uint8Array> {
  return sha256Bytes(bigintToBytes(value));
}

function allValidatorBetas(round: BeaconRound): Uint8Array[] {
  return round.validators
    .map((validator) => validator.vrfOutput?.beta)
    .filter((beta): beta is Uint8Array => beta instanceof Uint8Array);
}

async function runBeaconDemo(): Promise<void> {
  const revision = ++beaconRevision;
  const runButton = requireElement<HTMLButtonElement>('#beacon-run');
  runButton.disabled = true;
  appState.beacon.logLines = [];
  updateBeaconProgress(0, 0);

  try {
    const validatorCount = Number(requireElement<HTMLInputElement>('#beacon-validators').value);
    const exp = Number(requireElement<HTMLInputElement>('#beacon-exp').value);
    const malicious = requireElement<HTMLInputElement>('#beacon-malicious').checked;
    const params = currentVdfParams(exp);
    const round = await initBeaconRound(validatorCount, utf8ToBytes('epoch-42'));

    if (revision !== beaconRevision) {
      return;
    }

    appState.beacon.round = round;
    appState.beacon.logLines.push('Phase 1 — VRF Computation');
    await commitPhase(round);

    if (revision !== beaconRevision) {
      return;
    }

    for (const validator of round.validators) {
      appState.beacon.logLines.push(
        `${validator.id} (${malicious && validator.id === round.validators.at(-1)?.id ? 'malicious' : 'honest'}): β = ${shortHex(validator.vrfOutput?.beta ?? null)}`,
      );
    }

    const withheldIds = malicious && round.validators.length > 0 ? [round.validators[round.validators.length - 1].id] : [];
    appState.beacon.logLines.push('Phase 2 — Reveal and RANDAO');
    await revealPhase(round, withheldIds);

    if (revision !== beaconRevision) {
      return;
    }

    const fullMix = xorBytes(allValidatorBetas(round));
    appState.beacon.logLines.push(`RANDAO = ${shortHex(round.randaoMix ?? null)}`);

    if (withheldIds.length > 0) {
      appState.beacon.logLines.push(`${withheldIds[0]} withheld its reveal and changed the RANDAO branch.`);
      appState.beacon.logLines.push(`Honest full mix would have been ${shortHex(fullMix)}.`);
    } else {
      appState.beacon.logLines.push('All validators revealed, so the RANDAO mix uses every VRF contribution.');
    }

    appState.beacon.logLines.push('Phase 3 — VDF');
    writeBeaconLog(appState.beacon.logLines);
    const vdfInput = await hashToGroup(round.randaoMix ?? fullMix, params.N);
    const started = performance.now();
    const evaluation = await vdfEval(vdfInput, params, (pct, squarings) => {
      if (revision !== beaconRevision) {
        return;
      }

      appState.beacon.progress = pct;
      appState.beacon.squarings = squarings;
      updateBeaconProgress(pct, squarings);
      writeBeaconLog([
        ...appState.beacon.logLines,
        `VDF progress: ${pct}% after ${squarings.toLocaleString()} squarings (${(performance.now() - started).toFixed(0)}ms elapsed).`,
      ]);
    });

    if (revision !== beaconRevision) {
      return;
    }

    const proofBundle = await vdfProve(vdfInput, evaluation.y, params);

    if (revision !== beaconRevision) {
      return;
    }

    round.vdfResult = {
      input: vdfInput,
      output: evaluation.y,
      proof: proofBundle.proof,
      prime: proofBundle.prime,
      steps: evaluation.squarings,
      timeMs: evaluation.timeMs,
    };
    round.finalRandomness = await sha256BigInt(evaluation.y);

    appState.beacon.logLines.push(`y = ${shortHex(evaluation.y)} (computed in ${evaluation.timeMs.toFixed(0)}ms)`);
    // Generated, not yet checked — verifyBeaconRound below is what checks it. The log used
    // to read "Proof π verified input", announcing a verification that had not happened.
    appState.beacon.logLines.push(
      `Wesolowski proof generated (not yet checked): π = ${shortHex(proofBundle.proof)}, ℓ = ${shortHex(proofBundle.prime)}`,
    );
    appState.beacon.logLines.push(`Final randomness = SHA-256(y) = ${shortHex(round.finalRandomness)}`);

    const verification = await verifyBeaconRound(round, params);

    if (revision !== beaconRevision) {
      return;
    }

    // Report the checks that actually ran. A withheld validator publishes no proof, so
    // there is nothing to verify for it — saying "all VRF proofs passed" overstated that.
    const skippedNote =
      verification.vrfProofsSkipped > 0
        ? ` ${verification.vrfProofsSkipped} withheld and published no proof to check.`
        : '';
    appState.beacon.logLines.push(
      verification.valid
        ? `Beacon verification: ✓ ${verification.vrfProofsChecked} of ${round.validators.length} VRF proofs re-verified against their public keys` +
          `${verification.randaoRecomputed ? ', RANDAO recomputed from the revealed βs' : ''}` +
          `${verification.vdfProofChecked ? ', and π^ℓ · g^r ≡ y checked' : ''}.${skippedNote}`
        : `Beacon verification failed: ${verification.failures.join('; ')}`,
    );
    // What the VDF does here is nothing: this toy modulus has published factors, so the
    // "delay" a malicious validator would have to wait out costs two short modular exponentiations.
    // The claim that the VDF blinds their choice is a claim about the construction, and
    // Exhibit 2's shortcut button falsifies it for this instance.
    appState.beacon.summary = malicious
      ? 'Residual bias remains: a malicious validator still chooses whether to reveal. In the construction — a VDF over a modulus of unknown order — that choice is blind, because they cannot evaluate the delayed output for either branch in time. Not here: this toy N factors publicly, so either branch can be evaluated instantly and the choice stays fully informed.'
      : 'Honest round complete: the final randomness is SHA-256 of the VDF output over the fully revealed RANDAO mix. Every VRF proof, the mix, and the Wesolowski identity were re-checked above — but the VDF contributed no delay, because this toy modulus factors publicly.';
    requireElement<HTMLElement>('#beacon-summary').textContent = appState.beacon.summary;
    writeBeaconLog(appState.beacon.logLines);
    updateBeaconProgress(100, evaluation.squarings);
  } catch (error) {
    if (revision !== beaconRevision) {
      return;
    }

    appState.beacon.summary = (error as Error).message;
    requireElement<HTMLElement>('#beacon-summary').textContent = appState.beacon.summary;
    appState.beacon.logLines.push(`Error: ${(error as Error).message}`);
    writeBeaconLog(appState.beacon.logLines);
  } finally {
    runButton.disabled = false;
  }
}

/**
 * Drop a finished beacon round when the controls that produced it move. The log names each
 * validator "honest" or "malicious" and the summary states whether residual bias remains —
 * both are facts about one specific validator count, delay and withholding setting. Changing
 * any of them left the previous round's narration on screen describing a configuration the
 * page was no longer set to.
 */
function retireBeaconRound(): void {
  if (appState.beacon.round === null) {
    return;
  }

  appState.beacon.round = null;
  appState.beacon.logLines = [];
  appState.beacon.summary = BEACON_IDLE_SUMMARY;
  writeBeaconLog(['Controls changed — run the round again to see a beacon for these settings.']);
  requireElement<HTMLElement>('#beacon-summary').textContent = BEACON_IDLE_SUMMARY;
  updateBeaconProgress(0, 0);
}

function bindControls(): void {
  requireElement<HTMLButtonElement>('#vrf-compute').addEventListener('click', async () => {
    await populateVrfForAlpha(requireElement<HTMLInputElement>('#vrf-alpha').value);
  });
  requireElement<HTMLInputElement>('#vrf-alpha').addEventListener('input', (event) => {
    vrfProducerRevision += 1;

    if ((event.currentTarget as HTMLInputElement).value !== appState.vrf.outputAlpha) {
      retireVrfProducerReadout();
    }
  });
  requireElement<HTMLInputElement>('#vrf-alpha-compare').addEventListener('input', () => {
    vrfProducerRevision += 1;
    appState.vrf.comparisonEdited = true;

    if (appState.vrf.output !== null) {
      requireElement<HTMLElement>('#vrf-compare-result').textContent =
        'α′ changed — press “Compute VRF Output” to compare β for α against this α′.';
    }
  });
  requireElement<HTMLInputElement>('#vrf-alpha-compare').addEventListener('change', async () => {
    await populateVrfForAlpha(requireElement<HTMLInputElement>('#vrf-alpha').value);
  });
  requireElement<HTMLButtonElement>('#vrf-uniqueness').addEventListener('click', async () => {
    await runVrfUniquenessDemo();
  });
  requireElement<HTMLButtonElement>('#vrf-verify').addEventListener('click', async () => {
    await verifyCurrentVrf();
  });
  requireElement<HTMLButtonElement>('#vrf-tamper').addEventListener('click', () => {
    const betaField = requireElement<HTMLTextAreaElement>('#vrf-verify-beta');

    try {
      const beta = hexToBytes(betaField.value);
      beta[0] ^= 0x01;
      betaField.value = bytesToHex(beta);
    } catch {
      betaField.value = '00';
    }

    // Setting .value from script fires no input event, so this has to be explicit.
    retireVrfVerdict();
  });

  for (const selector of ['#vrf-verify-alpha', '#vrf-verify-beta', '#vrf-verify-proof']) {
    requireElement<HTMLElement>(selector).addEventListener('input', retireVrfVerdict);
  }
  // Bound to `input` as well as `change`: g, y, ℓ and π are all claims about the x in the
  // box, and waiting for blur left them describing an x that had already been typed over.
  const onVdfInput = async (): Promise<void> => {
    const revision = ++vdfRevision;
    resetVdfShortcutReadout();
    clearVdfResultReadout();
    await syncVdfDerivedState(revision);
  };
  requireElement<HTMLTextAreaElement>('#vdf-input').addEventListener('input', onVdfInput);
  requireElement<HTMLTextAreaElement>('#vdf-input').addEventListener('change', onVdfInput);
  requireElement<HTMLInputElement>('#vdf-exp').addEventListener('input', async (event) => {
    const revision = ++vdfRevision;
    const value = Number((event.currentTarget as HTMLInputElement).value);
    requireElement<HTMLElement>('#vdf-exp-label').textContent = `2^${value} = ${(1 << value).toLocaleString()} squarings`;
    resetVdfShortcutReadout();
    clearVdfResultReadout();
    await syncVdfDerivedState(revision);
  });
  requireElement<HTMLButtonElement>('#vdf-evaluate').addEventListener('click', async () => {
    await runVdfDemo();
  });
  requireElement<HTMLButtonElement>('#vdf-skip').addEventListener('click', async () => {
    await runVdfShortcut();
  });
  requireElement<HTMLButtonElement>('#vdf-verify').addEventListener('click', async () => {
    await verifyCurrentVdf();
  });
  requireElement<HTMLButtonElement>('#vdf-negate').addEventListener('click', async () => {
    await claimFalseVdfOutput();
  });
  requireElement<HTMLInputElement>('#beacon-validators').addEventListener('input', (event) => {
    beaconRevision += 1;
    const count = Number((event.currentTarget as HTMLInputElement).value);
    requireElement<HTMLElement>('#beacon-validators-label').textContent = `${count} validators`;
    retireBeaconRound();
  });
  requireElement<HTMLInputElement>('#beacon-exp').addEventListener('input', (event) => {
    beaconRevision += 1;
    const value = Number((event.currentTarget as HTMLInputElement).value);
    requireElement<HTMLElement>('#beacon-exp-label').textContent = `2^${value} squarings`;
    retireBeaconRound();
  });
  requireElement<HTMLInputElement>('#beacon-malicious').addEventListener('change', () => {
    beaconRevision += 1;
    retireBeaconRound();
  });
  requireElement<HTMLButtonElement>('#beacon-run').addEventListener('click', async () => {
    await runBeaconDemo();
  });
}

async function boot(): Promise<void> {
  renderApp();
  mountExhibitStrip(app);
  initThemeToggle();
  bindControls();
  appState.vrf.keyPair = await vrfKeyGen();
  await populateVrfForAlpha(requireElement<HTMLInputElement>('#vrf-alpha').value);
  await runVrfUniquenessDemo();

  const defaultVdfInput = await sha256Bytes(utf8ToBytes('beacon-seed'));
  requireElement<HTMLTextAreaElement>('#vdf-input').value = bytesToHex(defaultVdfInput);
  await refreshVdfDerivedState();
  requireElement<HTMLElement>('#beacon-validators-label').textContent = '4 validators';
  requireElement<HTMLElement>('#beacon-exp-label').textContent = '2^14 squarings';
  updateBeaconProgress(0, 0);

  const initialProof = appState.vrf.output?.proof;

  if (initialProof && appState.vrf.output) {
    const betaCheck = await proofToHash(initialProof.gamma);

    if (!equalBytes(betaCheck, appState.vrf.output.beta)) {
      setStatus(requireElement<HTMLElement>('#vrf-verify-status'), 'VRF proof-to-hash self-check failed during boot.', 'bad');
    }
  }
}

const challengeSection = document.querySelector<HTMLElement>('#challenge');

void boot()
  .catch((error: unknown) => {
    app.innerHTML = `<main class="page-shell"><section class="section-card"><h1>Initialization failed</h1><p>${(error as Error).message}</p></section></main>`;
  })
  // The Challenge mounts after the exhibits have their final height, so that a link to it
  // (#challenge, #share=, and the two older names) scrolls to the right place.
  .finally(() => {
    if (challengeSection) openChallenge(challengeSection);
  });
