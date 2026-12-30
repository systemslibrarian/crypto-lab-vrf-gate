# crypto-lab-vrf-gate

## What It Is

This demo combines ECVRF-P256-SHA256 and a Wesolowski VDF over an RSA-style group to show how public randomness can be both verifiable and delayed. The VRF side solves the problem of proving that a deterministic pseudorandom output came from one specific public key and input without exposing the secret key. The VDF side illustrates sequential evaluation and cheaper verification. The toy’s public group order means it enforces no delay. The security model is asymmetric and publicly verifiable, uses WebCrypto plus exact BigInt arithmetic, and is not post-quantum secure.

The VRF is **byte-exact RFC 9381** (ciphersuite ECVRF-P256-SHA256-TAI): try-and-increment hash-to-curve, an RFC 6979 deterministic nonce, the `s = k + c·x` response, and SEC1 compressed points. A known-answer test (`npm run check:rfc9381`) checks H, k, U, V, encoded π and β for [RFC 9381 Appendix B.1, Example 10](https://www.rfc-editor.org/rfc/rfc9381.html#appendix-B.1), then verifies the case with the lab verifier. RFC 9381 §5.3 takes the public key, input and proof and returns β on success. The proof JSON shows the component fields for teaching. The RFC proof is their concatenated byte encoding (§5.1). The VDF is an intentionally broken "toy" Wesolowski construction, and the page says so where you run it. The construction is genuine, but its modulus is `N = p · n` — the NIST P-256 field prime times the P-256 curve order, both public constants. Wesolowski’s construction requires a suitable group of unknown order and a sequentiality assumption; here everybody does, so anyone can reduce the exponent mod `λ(N) = lcm(p − 1, n − 1)` and reproduce the output with **two** short modular exponentiations, for any T. The delay is not short, it is zero. This VDF construction needs a suitable group of unknown order — an RSA modulus from a ceremony where no participant learns the factors, or a class group. Each exhibit has a layered **"See the math"** panel that exposes these intermediate values live.

At the end of the page a **Python Challenge** puts you in the last validator's seat: your program decides whether to reveal or withhold its VRF value, and the page measures how often it gets the beacon it wants, first with the toy VDF and then with a VDF modulus whose factors nobody knows.

## When to Use It

- Use it to teach validator selection or randomness beacons in proof-of-stake systems. The VRF produces a verifiable contribution. The toy VDF illustrates sequential evaluation, but its public factors let participants compute the outcome early.
- Use it to compare deterministic public-key randomness against plain hashing. The VRF exhibit shows that the same key and input always yield the same verifiable output, which a plain hash cannot restrict to one producer.
- Use it to explain last-reveal bias in commit-reveal protocols. Compare the mixes with and without the final contribution. The toy VDF leaves both outcomes predictable to the final participant.
- Use it to inspect VDF proof-verification structure and the shape of the evaluate/verify asymmetry. The exhibit exposes the delay slider, progress bar, and verification path directly in the browser — but read the timings as illustration only, since this modulus provides no real sequential work.
- Do NOT use it as a production cryptography library. The implementation is educational, the VDF modulus has publicly known factors and therefore enforces no delay at all, and nothing here is post-quantum-secure or hardened for deployment.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-vrf-gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/)**

The VRF comparison accepts any text, including the empty string. Its byte count describes the two outputs you computed. One comparison cannot establish pseudorandomness. In the browser you can generate and verify VRF outputs, run the VDF with a live delay progress bar, and simulate a RANDAO-style beacon round with optional malicious withholding. The demo exposes the VRF input field, the VDF delay slider, the validator-count slider, and the malicious-validator toggle so the user can change parameters and observe the proof flow directly. There is no encrypt/decrypt path in this demo because the code is about verifiable randomness and delay, not confidentiality.

## Challenge: Bias the Beacon as the Last Revealer

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-vrf-gate/#challenge) lets
students write and run Python in the page. It has two exercises at advanced level, with the same
rules and different VDF moduli.

Every game runs one round of the beacon from Exhibit 4 with the lab's own code: four new VRF key
pairs, VRF outputs on the epoch seed `"epoch-42"`, commitments `SHA-256(β)`, the RANDAO mix (the XOR
of every revealed β), `g = SHA-256(mix) mod (N − 3) + 2`, the VDF output `y = g^(2^T) mod N` with
`T = 2^40`, and the beacon `SHA-256(y)` (Exhibit 4's final randomness). V1, V2 and V3 have revealed. The student's program is V4.

| Exercise | VDF modulus N | What the program receives | What it must return |
| --- | --- | --- | --- |
| Bias the toy beacon as the last revealer | the page's toy modulus `p · n` (public factors) | `oracle.info()`: the three revealed β, its own β and 81-byte proof, N (64 bytes) and T | `def build_input(oracle) -> bytes`: its proof to reveal, or `b""` to withhold |
| Try again with a VDF of unknown order | a new 512-bit product of two secret 256-bit primes in every game | the same | the same |

A game is won only when both of these are true:

1. The beacon accepts what was published: nothing, or the student's own proof, which must pass the
   lab's `vrfVerify` and match the commitment.
2. The beacon is the lower of the two values that the two choices give (32 bytes compared as one
   big-endian number).

An honest validator always reveals and wins half of the games, so 50% is the baseline. The page
counts wins over 10 to 20 fresh games and shows the success rate with a 95% Wilson interval. With
the toy modulus the worked solution computes both beacons with the λ shortcut and wins every game;
the starter (always reveal) and a program that compares the two RANDAO mixes instead of the two
beacons win about half. With the secret modulus every program, the worked solution of the first
exercise included, wins about half: without the factors there is no λ(N), and 2^40 squarings do not
fit in the 4-second window. The game itself never does the squarings: it computes y with λ(N), using
the lab's `skipVdfDelay` for the toy modulus and the secret primes for the other one. An exception,
a wrong return type, a wrong length or a timeout stops the run as an error and is never counted as a
win. The result is about this lab's toy beacon and nothing else.

The rules of the game are in `src/challenge/beacon-bias.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `vrf-gate-python-kit.zip`, which plays the same games on your own
computer. It needs Python 3.10 or newer and nothing else; its VRF code is checked against the three
RFC 9381 Appendix B.1 vectors. Its source is in [`python/`](python/), with its own
[README](python/README.md).

## What Can Go Wrong

- A VRF needs a unique, secret-derived nonce; a biased or reused nonce in the `s = k + c·x` response can leak the secret key, the same class of failure that breaks ECDSA.
- Hash-to-curve must be implemented carefully (try-and-increment, correct ciphersuite tag); a flawed mapping can bias outputs or break verifier interoperability.
- The toy Wesolowski VDF offers no delay guarantee whatsoever, and the reason is the factorisation rather than the size: `N` is the product of two famous published primes, so `λ(N)` is public and the whole sequential computation collapses to two short modular exponentiations. A production VDF needs a modulus whose order nobody knows — a 2048-bit RSA modulus from a trusted ceremony, or a class group.
- The Wesolowski identity alone accepts a false output in an RSA group. Everybody knows −1, and `(−1)^ℓ = −1` for an odd ℓ, so whoever has `y` can also make a proof for `N − y`. Until 30 December 2026 this lab's verifier accepted it. It now also checks that the Jacobi symbol of `y` modulo `N` is +1, which holds for every square; `N ≡ 3 (mod 4)` here, so `N − y` has symbol −1. Exhibit 2 has a button that makes the claim. In a beacon that publishes `SHA-256(y)`, accepting both outputs would give whoever runs the VDF a choice between two results.
- VDF security assumes inherently sequential computation; specialized or parallel hardware can shrink the intended delay below the protocol's assumptions.
- In commit-reveal beacons the last participant to reveal can choose to withhold and bias the result — the "last-revealer" problem. A sufficient delay can limit early prediction within the reveal window. The ability to withhold remains.

## Real-World Usage

- Proof-of-stake leader selection: [Cardano’s Praos implementation](https://ouroboros-consensus.cardano.intersectmbo.org/haddocks/ouroboros-consensus-protocol/Ouroboros-Consensus-Protocol-Praos.html) uses its own VRF on slot and epoch nonce for stake-dependent leader selection. This lesson uses the RFC’s P-256 ciphersuite.
- On-chain randomness services: Chainlink VRF supplies smart contracts with publicly verifiable random values for games, NFTs, and sampling.
- [Ethereum’s beacon chain](https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/beacon-chain.md#randao) uses the hash of the proposer’s BLS signature over the epoch as a RANDAO contribution. This lesson’s toy beacon uses VRF contributions. Ethereum’s RANDAO has no deployed VDF layer.
- Verifiable delay functions are also explored for timestamping, proof-of-replication, and other applications needing publicly checkable elapsed time.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-vrf-gate
cd crypto-lab-vrf-gate
npm install
npm run dev
```

## Build & Verify

```bash
npm run check        # phase logic checks + RFC 9381 known-answer test
npm run e2e          # headless Chromium: drives the real UI + axe accessibility scan
npm run build        # reading-list check, publish-request test, type check, production build
npm run test:browser # Playwright: 43 claims tests, 2 axe scans and 14 Challenge tests
npm test             # the kit's 21 Python tests, then npm run check, the publish-request test
                     # and the 26 Vitest tests of the Challenge game
npm run test:challenge-mutations  # 44 deliberate mistakes in the game, each caught by a named test
```

Vitest was added for the Challenge only: `npm run test:unit` runs the lab's existing checks first and
then `vitest run src/challenge`. The kit's tests also run alone with
`python3 -m unittest discover -s python/tests`.

`npm run check` proves the VRF reproduces the RFC 9381 Appendix B.1 vector, and covers the two rejections the UI has no button for — a proof checked against a different public key, and a modified VDF output. It also makes the false output `N − y` for several inputs at each T and checks that the identity passes and the verifier refuses it. `npm run e2e` builds the app, boots it in headless Chromium, exercises VRF compute/verify/tamper and VDF evaluate/verify, asserts no console errors and no horizontal overflow at a 360px viewport, and runs an [axe-core](https://github.com/dequelabs/axe-core) accessibility scan (WCAG 2.0/2.1 A + AA) — currently zero violations.

`npm run test:browser` runs the claims suite in `e2e/claims.spec.ts` alongside those axe scans. It asserts no fixed cryptographic values: every expectation is one page-computed value checked against another — the "See the math" panel against the proof JSON, the five uniqueness runs against β, the reported β-byte distance against two β the page printed, the λ shortcut's y against the squaring chain's y, the verification cost ratio against the two timings it quotes, and the beacon's verified-proof count against its validator count. It also drives each failure path (tampered β, wrong α, tampered π, unparseable proof, verifying before evaluating, non-hex x) and asserts that no verdict survives an edit to the input that produced it. The same command runs `e2e/challenge.spec.ts`, which plays the Challenge in the page. `check`, `e2e`, `build` and `test:browser` run in CI before every deploy.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original VRF paper.** Silvio Micali, Michael Rabin, Salil Vadhan. Verifiable Random Functions. 40th Annual Symposium on Foundations of Computer Science (FOCS), IEEE, 1999, pp. 120-130. [doi:10.1109/sffcs.1999.814584](https://doi.org/10.1109/sffcs.1999.814584). Defines the VRF: a pseudorandom function whose keyholder can also prove that one value is correct without making the values at other inputs predictable, the properties behind Exhibit 1's verifier and its pseudorandomness card.
- **VRF specification.** S. Goldberg, L. Reyzin, D. Papadopoulos, J. Včelák. Verifiable Random Functions (VRFs). RFC 9381, 2023. [doi:10.17487/RFC9381](https://doi.org/10.17487/RFC9381). The defining ECVRF function and encoding reference for the VRF component.
- **Deterministic nonce generation.** T. Pornin. Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA). RFC 6979, RFC Editor, 2013. [doi:10.17487/RFC6979](https://doi.org/10.17487/RFC6979). The nonce-generation specification used by the ECVRF implementation.
- **P-256 domain parameters.** Lily Chen, Dustin Moody, Andrew Regenscheid, Angela Robinson, Karen Randall. Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters. NIST SP 800-186, 2023. [doi:10.6028/NIST.SP.800-186](https://doi.org/10.6028/NIST.SP.800-186). Defines the P-256 curve parameters used by the ECVRF-P256-SHA256-TAI implementation. RFC 9381 separately defines the VRF and its encoding; this curve reference is not a specification of the page’s separate toy VDF.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-256, used by the RFC 9381 ciphersuite and its deterministic-nonce machinery. Read the VRF-specific hashing domains and try-and-increment procedure in RFC 9381.
- **Wesolowski VDF construction.** Benjamin Wesolowski. Efficient Verifiable Delay Functions. Journal of Cryptology 33(4), 2020, pp. 2113-2147. [doi:10.1007/s00145-020-09364-x](https://doi.org/10.1007/s00145-020-09364-x). The construction behind Exhibit 2 and the beacon: y = g^(2^T) with a proof of one group element, a delay only in a group whose order nobody knows; this lab's toy modulus has a public order, which the Challenge exploits.
- **Survey of randomness beacons.** Kevin Choi, Aathira Manoj, Joseph Bonneau. SoK: Distributed Randomness Beacons. IEEE Symposium on Security and Privacy (SP), 2023, pp. 75-92. [doi:10.1109/SP46215.2023.10179419](https://doi.org/10.1109/SP46215.2023.10179419). Compares beacon protocols by unbiasability and unpredictability and lists the common ways to predict or bias a beacon's output with their countermeasures, which places the commit-reveal and VDF beacon of Exhibits 3 and 4 among the alternatives.
- **RANDAO manipulation attacks.** Ábel Nagy, János Tapolcai, István András Seres, Bence Ladóczki. Forking the RANDAO: Manipulating Ethereum's Distributed Randomness Beacon. ACM CCS 2025, pp. 873-887. [doi:10.1145/3719027.3744852](https://doi.org/10.1145/3719027.3744852). Analyses how Ethereum validators can bias RANDAO by withholding their own block (selfish mixing) or by forking out an honest proposer's block, the deployed form of the last-revealer withholding in Exhibits 3 and 4 and the Challenge.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [VDF](https://systemslibrarian.github.io/crypto-lab-vdf/)
- [Icy DVRF](https://systemslibrarian.github.io/crypto-lab-icy-dvrf/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)
- [Pulse Chain](https://systemslibrarian.github.io/crypto-lab-pulse-chain/)
- [Corrupted Oracle](https://systemslibrarian.github.io/crypto-lab-corrupted-oracle/)
- [DRBG Arena](https://systemslibrarian.github.io/crypto-lab-drbg-arena/)

<!-- END GENERATED RELATED DEMOS -->
