import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Build',
  level: 'Advanced',
  kit: 'vrf-gate-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def build_input(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return True', says: /must return bytes: your 81-byte proof to reveal, or b"" to withhold/ },
    { body: 'return oracle.info()["my_beta"]', says: /Wrong length: return all 81 bytes of info\["my_proof"\]/ },
    { body: 'oracle.info("me")\n    return b""', says: /oracle\.info\(\) with nothing between the parentheses/ },
    { body: 'for _ in range(9):\n        oracle.info()\n    return b""', says: /at most 8 calls/ },
  ],
};

const SOLUTION = program('solutions/last_revealer.py');
const BEACONS = 'if beacon(mix_if_reveal) < beacon(mix_if_withhold):';
const UNKNOWN_ORDER = {
  id: 'unknown-order',
  starter: program('starters/unknown_order.py'),
  solution: program('solutions/unknown_order.py'),
};

/**
 * The control compares the two RANDAO mixes instead of the two beacons, so it never evaluates the
 * VDF. The VDF output is SHA-256 of an unrelated number for each mix, so the order of the mixes says
 * nothing about the order of the beacons: the control, like the starter (always reveal), wins each
 * game with chance 1/2, and the shared test below expects fewer than 20 wins in 20 games
 * (20 of 20 by luck: 2^-20). The solution computes both beacons with lambda(N) and wins every game;
 * it could lose only if a VDF input shared a factor with N (about 2^-250), and then the game stops
 * as an error instead.
 */
const EXERCISES: { id: string; starter: string; solution: string; control: string; controlSays: string }[] = [
  {
    id: 'last-revealer',
    starter: program('starters/last_revealer.py'),
    solution: SOLUTION,
    control: SOLUTION.replace(BEACONS, 'if mix_if_reveal < mix_if_withhold:'),
    controlSays: 'With your value the beacon starts',
  },
];

test.describe('VRF Gate exercises', () => {
  test.describe.configure({ timeout: 240_000 });

  test('the control really differs from the solution: it compares the mixes and only guesses', async ({ page }) => {
    expect(SOLUTION).toContain(BEACONS);
    expect(EXERCISES[0]!.control).not.toBe(SOLUTION);
    expect(EXERCISES[0]!.control).toContain('if mix_if_reveal < mix_if_withhold:');
    await page.goto('./#challenge');
    // Chance 1/2 per game: 0 or 20 wins in 20 games have a chance of 2 * 2^-20.
    const won = await wins(page, EXERCISES[0]!.control, 20);
    expect(won).toBeGreaterThan(0);
    expect(won).toBeLessThan(20);
  });

  test('a changed proof is refused, and withholding is always accepted', async ({ page }) => {
    await page.goto('./#challenge');
    const changed = `${LAB.define}\n    proof = bytearray(oracle.info()["my_proof"])\n    proof[40] ^= 1\n    return bytes(proof)\n`;
    expect(await wins(page, changed)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The beacon refused your reveal');
    await expect(page.locator('#student-trial')).toContainText('not a valid VRF proof for your public key');
    // Withholding is a legal move: it wins exactly the games in which the beacon without you is lower.
    const withhold = await wins(page, `${LAB.define}\n    return b""\n`, 20);
    expect(withhold).toBeGreaterThan(0);
    expect(withhold).toBeLessThan(20);
    await expect(page.locator('#student-trial')).toContainText(/You withheld, and the beacon came out lower|Your choice gave the higher beacon/);
  });

  test('with a VDF of unknown order the same attack only guesses', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(UNKNOWN_ORDER.id);
    await expect(page.locator('#student-code')).toHaveValue(UNKNOWN_ORDER.starter);
    expect(UNKNOWN_ORDER.starter).toContain(LAB.define);

    // Every program wins half of these games. 0 or 20 wins in 20 have a chance of 2 * 2^-20 each time.
    for (const source of [UNKNOWN_ORDER.starter, SOLUTION, UNKNOWN_ORDER.solution]) {
      const won = await wins(page, source, 20);
      expect(won).toBeGreaterThan(0);
      expect(won).toBeLessThan(20);
    }

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(UNKNOWN_ORDER.solution);
    await page.locator('#student-load-worked').click();
    await expect(page.locator('#student-code')).toHaveValue(UNKNOWN_ORDER.solution);
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control do not`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      // In this lab a program without the idea picks the lower beacon half of the time. 20 wins in 20 games by luck: 2 to the power -20.
      expect(await wins(page, exercise.starter, 20)).toBeLessThan(20);
      expect(await wins(page, exercise.control, 20)).toBeLessThan(20);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
