import { utf8ToBytes } from '../src/utils/bytes.js';
import { jacobi, powerOfTwoDivmod, powerOfTwoMod } from '../src/utils/vdfMath.js';
import { TOY_PARAMS, claimNegatedOutput, hashToGroup, hashToPrime, isProbablePrime, skipVdfDelay, vdfEval, vdfProve, vdfVerify } from '../src/vdf.js';

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

async function main(): Promise<void> {
  const x = utf8ToBytes('beacon-seed');
  const g = await hashToGroup(x, TOY_PARAMS.N);
  let progressEvents = 0;

  const evaluation = await vdfEval(g, { ...TOY_PARAMS, T: 1 << 12, T_exp: 12 }, () => {
    progressEvents += 1;
  });
  const proofBundle = await vdfProve(g, evaluation.y, { ...TOY_PARAMS, T: 1 << 12, T_exp: 12 });
  const verified = await vdfVerify(g, evaluation.y, proofBundle.proof, { ...TOY_PARAMS, T: 1 << 12, T_exp: 12 });
  assert(verified, 'Expected VDF proof verification to pass');

  const nonCanonicalProof = await vdfVerify(
    g,
    evaluation.y,
    proofBundle.proof + TOY_PARAMS.N,
    { ...TOY_PARAMS, T: 1 << 12, T_exp: 12 },
  );
  assert(!nonCanonicalProof, 'Expected a non-canonical proof + N encoding to fail verification');

  const tampered = await vdfVerify(g, evaluation.y ^ 1n, proofBundle.proof, { ...TOY_PARAMS, T: 1 << 12, T_exp: 12 });
  assert(!tampered, 'Expected modified VDF output to fail verification');

  // Euler's criterion on every small odd modulus, multiplied out over the factors of n.
  for (let n = 3; n < 60; n += 2) {
    for (let a = 0; a < n; a += 1) {
      let expected = 1;
      for (let p = 3, rest = n; rest > 1; p += 2) {
        while (rest % p === 0) {
          rest /= p;
          const euler = Number(BigInt(a) ** BigInt((p - 1) / 2) % BigInt(p));
          expected *= euler === p - 1 ? -1 : euler;
        }
      }
      assert(jacobi(BigInt(a), BigInt(n)) === expected, `Wrong Jacobi symbol for ${a} mod ${n}`);
    }
  }

  // -1 has order 2 in every RSA group, so N - y has a proof that satisfies the plain identity.
  // The verifier must refuse it, at every T that the slider offers and for several inputs.
  for (const T_exp of [12, 14, 16, 18]) {
    const params = { ...TOY_PARAMS, T: 1 << T_exp, T_exp };
    for (const seed of ['beacon-seed', 'a', 'b', 'c']) {
      const input = await hashToGroup(utf8ToBytes(seed), params.N);
      const y = skipVdfDelay(input, params)?.y ?? 0n;
      const honest = await vdfProve(input, y, params);
      assert(await vdfVerify(input, y, honest.proof, params), 'Expected the honest output to verify');
      const claim = await claimNegatedOutput(input, y, params);
      assert(claim.y === params.N - y && claim.identityHolds, 'Expected the plain identity to pass for N - y');
      assert(!(await vdfVerify(input, claim.y, claim.proof, params)), 'Expected N - y to be refused');
    }
  }

  const prime = await hashToPrime(g, evaluation.y, 1 << 12);
  assert(isProbablePrime(prime), 'hashToPrime did not return a prime');

  const secondEvaluation = await vdfEval(g, { ...TOY_PARAMS, T: 1 << 12, T_exp: 12 });
  assert(secondEvaluation.y === evaluation.y, 'Same VDF input did not produce the same output');
  assert(progressEvents > 0, 'Expected VDF evaluation progress callback to fire');

  // The page states the toy delay is ZERO and offers a button that skips it. That is only
  // honest if the shortcut lands on exactly the same y as the full chain, at every T the
  // slider offers — so check it here instead of asserting it in prose.
  for (const T_exp of [12, 14, 16, 18]) {
    const params = { ...TOY_PARAMS, T: 1 << T_exp, T_exp };
    const chain = await vdfEval(g, params);
    const shortcut = skipVdfDelay(g, params);
    // The verifier's quick r = 2^T mod ell must be the remainder the prover's long division gives.
    const ell = await hashToPrime(g, chain.y, params.T);
    assert(
      powerOfTwoMod(params.T, ell) === powerOfTwoDivmod(params.T, ell).remainder,
      `The verifier's remainder differed from the prover's at T = 2^${T_exp}`,
    );
    assert(shortcut !== null, `Expected the lambda shortcut to apply at T = 2^${T_exp}`);
    assert(
      shortcut?.y === chain.y,
      `Shortcut output differed from the sequential chain at T = 2^${T_exp}`,
    );
  }

  // And it must decline rather than mislead when it does not apply.
  assert(
    skipVdfDelay(g, { ...TOY_PARAMS, N: TOY_PARAMS.N + 2n }) === null,
    'Expected the lambda shortcut to decline a modulus whose factors it does not know',
  );

  console.log('phase-2 checks passed');
}

void main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
