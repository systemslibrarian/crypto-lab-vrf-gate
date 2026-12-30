export interface QuotientRemainder {
  quotient: bigint;
  remainder: bigint;
}

export function mod(value: bigint, modulus: bigint): bigint {
  const result = value % modulus;
  return result >= 0n ? result : result + modulus;
}

export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 1n) {
    throw new Error('Modulus must be greater than 1');
  }

  let result = 1n;
  let factor = mod(base, modulus);
  let power = exponent;

  while (power > 0n) {
    if ((power & 1n) === 1n) {
      result = mod(result * factor, modulus);
    }

    factor = mod(factor * factor, modulus);
    power >>= 1n;
  }

  return result;
}

export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;

  while (y !== 0n) {
    const remainder = x % y;
    x = y;
    y = remainder;
  }

  return x;
}

/** The Jacobi symbol (a/n) for odd n > 0, computed without the factors of n. */
export function jacobi(a: bigint, n: bigint): -1 | 0 | 1 {
  if (n <= 0n || (n & 1n) === 0n) {
    throw new Error('The Jacobi symbol needs a positive odd modulus');
  }

  let x = mod(a, n);
  let m = n;
  let sign: -1 | 1 = 1;

  while (x !== 0n) {
    while ((x & 1n) === 0n) {
      x >>= 1n;
      const residue = m % 8n;
      if (residue === 3n || residue === 5n) sign = sign === 1 ? -1 : 1;
    }

    [x, m] = [m, x];
    if (x % 4n === 3n && m % 4n === 3n) sign = sign === 1 ? -1 : 1;
    x %= m;
  }

  return m === 1n ? sign : 0;
}

export function lcm(a: bigint, b: bigint): bigint {
  if (a === 0n || b === 0n) {
    return 0n;
  }

  const x = a < 0n ? -a : a;
  const y = b < 0n ? -b : b;
  return (x / gcd(x, y)) * y;
}

export function repeatedSquaring(
  g: bigint,
  N: bigint,
  squarings: number,
  onProgress?: (pct: number, completed: number) => void,
): bigint {
  if (!Number.isInteger(squarings) || squarings < 0) {
    throw new Error('Squaring count must be a non-negative integer');
  }

  let value = mod(g, N);
  const progressInterval = Math.max(1, Math.floor(squarings / 100));

  for (let step = 0; step < squarings; step += 1) {
    value = mod(value * value, N);

    if (onProgress && (step + 1 === squarings || (step + 1) % progressInterval === 0)) {
      onProgress(Math.round(((step + 1) / squarings) * 100), step + 1);
    }
  }

  return value;
}

export function powerOfTwoDivmod(exponent: number, modulus: bigint): QuotientRemainder {
  if (!Number.isInteger(exponent) || exponent < 0) {
    throw new Error('Exponent must be a non-negative integer');
  }

  if (modulus <= 0n) {
    throw new Error('Modulus must be positive');
  }

  let quotient = 0n;
  let remainder = 1n;

  for (let step = 0; step < exponent; step += 1) {
    const doubled = remainder << 1n;
    const carry = doubled / modulus;
    remainder = doubled % modulus;
    quotient = (quotient << 1n) + carry;
  }

  return {
    quotient,
    remainder,
  };
}

/**
 * 2^exponent mod modulus by square-and-multiply: about log2(exponent) steps.
 *
 * The verifier calls this for r = 2^T mod ell. It used to take the remainder from
 * `powerOfTwoDivmod`, which makes T doublings and builds the T-bit quotient only the prover
 * needs, so checking a proof cost more than the squarings it is meant to replace.
 */
export function powerOfTwoMod(exponent: number, modulus: bigint): bigint {
  if (!Number.isInteger(exponent) || exponent < 0) {
    throw new Error('Exponent must be a non-negative integer');
  }

  return modPow(2n, BigInt(exponent), modulus);
}
