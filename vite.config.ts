import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    // The Challenge runs student Python in the page. Both files it needs are served
    // from this site: the Python runtime and the take-home kit built from python/.
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'vrf-gate-python-kit.zip', prefix: 'vrf-gate-python-kit' }),
  ],
  build: { target: 'es2022' },
  base: '/crypto-lab-vrf-gate/',
  test: {
    environment: 'node',
    include: ['src/challenge/**/*.test.ts'],
  },
});
