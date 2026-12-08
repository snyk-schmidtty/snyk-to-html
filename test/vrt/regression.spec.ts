import { expect, test } from '@playwright/test';

import * as os from 'node:os';
import * as childProcess from 'child_process';
import * as path from 'node:path';
import * as util from 'node:util';
import * as fs from 'node:fs';

const exec = util.promisify(childProcess.exec);

const main = '.'.replace(/\//g, path.sep);

const replacements = [
  {
    regex: /<p class="timestamp">.*<\/p>/g,
    replace: '<p class="timestamp">TIMESTAMP</p>',
  },
  {
    regex: /<div class="filepath[\s\S]*?<\/div>/g,
    replace: '<div class="filepath">FILEPATH</div>',
  },
];

// Our CI/CD pipelines runs on Linux. If you are running this on another operating system, these tests will create
// new snapshots on the first run, as Playwright postfixes the names with the platform they're executed on.
// With right, as the visual representation of a website in a browser on Linux might look different from on a Mac.
// We've supplied a convenience script to test and update these screenshots locally, that runs Playwright through
// an interactive Docker container.
// Run the tests by executing the command (from the root of this project):
// * ./test/vrt/run-test-on-linux.sh npm run test:vrt
// And to update snapshots:
// * ./test/vrt/run-test-on-linux.sh npm run test:vrt:update
test.describe('Visual Regression Tests (VRTs)', () => {
  [
    {
      description: 'no extra arguments',
      command: '-i ./test/fixtures/test-report.json',
    },
    {
      description: 'with actionable remediation',
      command: '-i ./test/fixtures/test-report.json -a',
    },
    {
      description: 'with summary',
      command: '-i ./test/fixtures/test-report.json -s',
    },
    {
      description: 'with risk scores',
      command: '-i ./test/fixtures/test-report-with-risk-scores.json',
    },
    {
      description: 'with reachability signals',
      command: '-i ./test/fixtures/test-report-with-reachability.json',
    },
  ].forEach(({ description, command }) => {
    test(`A sample test report generated with ${description}`, async ({
      page,
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
    }, testInfo) => {
      const tempFilePath = path.join(os.tmpdir(), `temp-${Date.now()}.html`);

      const { stdout, stderr } = await exec(`node ${main} ${command}`, {
        maxBuffer: 1024 * 1024,
      });
      expect(stderr).toBe('');

      let reportWithoutDynamicContent = stdout;
      replacements.forEach(({ regex, replace }) => {
        reportWithoutDynamicContent = reportWithoutDynamicContent.replace(
          regex,
          replace,
        );
      });

      fs.writeFileSync(tempFilePath, reportWithoutDynamicContent, 'utf8');

      await page.goto(`file://${tempFilePath}`);
      await expect(page).toHaveScreenshot();
    });
  });

  [
    {
      description: 'no extra arguments',
      command: '-i ./test/fixtures/test-code-openrefine.json',
      viewPortSize: { width: 1920, height: 1024 },
    },
    {
      description: 'suppressed issues',
      command: '-i ./test/fixtures/test-code-consistent-ignores.json',
      // Ignored issues are sorted at the bottom
      viewPortSize: { width: 1920, height: 1024 * 3 },
    },
  ].forEach(({ description, command, viewPortSize }) => {
    test(`A sample snyk code test with: ${description}`, async ({ page }) => {
      // Ignored issues are sorted at the bottom
      await page.setViewportSize(viewPortSize);

      const tempFilePath = path.join(os.tmpdir(), `temp-${Date.now()}.html`);

      const { stdout, stderr } = await exec(`node ${main} ${command}`, {
        maxBuffer: 1024 * 1024,
      });
      expect(stderr).toBe('');

      let reportWithoutDynamicContent = stdout;
      replacements.forEach(({ regex, replace }) => {
        reportWithoutDynamicContent = reportWithoutDynamicContent.replace(
          regex,
          replace,
        );
      });

      fs.writeFileSync(tempFilePath, reportWithoutDynamicContent, 'utf8');

      await page.goto(`file://${tempFilePath}`);
      await page.getByText('Data Flow').first().check();
      await expect(page).toHaveScreenshot();

      await page.getByText('Fix Analysis').first().check();
      await expect(page).toHaveScreenshot();
    });
  });

  // A layout assertion rather than a screenshot: the combined report draws Rift
  // cards with the Snyk Code stylesheet, where `.card` has no padding because
  // Snyk Code cards are spaced by the elements inside them. A Rift card has no
  // such wrapper around its title, so without its own padding the absolutely
  // positioned severity label lands on top of the title. Pixel baselines are
  // per-platform; measuring the boxes is not.
  test('Rift cards in a combined report keep the severity label clear of the title', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1920, height: 1024 });

    const tempFilePath = path.join(os.tmpdir(), `temp-${Date.now()}.html`);
    const { stderr } = await exec(
      `node ${main} -i ./test/fixtures/test-code-altoroj.json ` +
        `-i ./test/fixtures/rift-test-report.json -o ${tempFilePath}`,
      { maxBuffer: 1024 * 1024 },
    );
    expect(stderr).toBe('');

    await page.goto(`file://${tempFilePath}`);

    const cards = page.locator('.card--finding');
    const total = await cards.count();
    expect(total).toBeGreaterThan(0);

    for (let i = 0; i < total; i++) {
      const card = cards.nth(i);
      const label = await card.locator('.label').boundingBox();
      const title = await card.locator('.card__title').boundingBox();
      expect(label).not.toBeNull();
      expect(title).not.toBeNull();

      // The label sits above the title, not across it.
      expect(label!.y + label!.height).toBeLessThanOrEqual(title!.y);
    }

    // Snyk Code cards must keep their own spacing, which comes from the
    // elements inside them rather than from the card.
    const codePadding = await page
      .locator('.card--vuln:not(.card--finding)')
      .first()
      .evaluate((el) => getComputedStyle(el).paddingTop);
    expect(codePadding).toBe('0px');

    fs.unlinkSync(tempFilePath);
  });

  // Behavioural, not pixel: drive the filter bar and count what stays visible.
  test('The combined report filter bar narrows by product, severity and text', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1920, height: 1024 });

    const tempFilePath = path.join(os.tmpdir(), `temp-${Date.now()}.html`);
    const { stderr } = await exec(
      `node ${main} -i ./test/fixtures/test-code-altoroj.json ` +
        `-i ./test/fixtures/rift-test-report.json -o ${tempFilePath}`,
      { maxBuffer: 1024 * 1024 },
    );
    expect(stderr).toBe('');
    await page.goto(`file://${tempFilePath}`);

    const shown = () =>
      page.locator('[data-product][data-severity]:visible').count();
    const total = await shown();
    expect(total).toBeGreaterThan(0);
    await expect(page.locator('#filter-count')).toHaveText(
      `${total} of ${total}`,
    );

    // Product: Evo Code only. The Snyk Code section hides with its cards.
    await page.locator('[data-product-filter="rift"]').click();
    const riftOnly = await shown();
    expect(riftOnly).toBeGreaterThan(0);
    expect(riftOnly).toBeLessThan(total);
    expect(await page.locator('[data-product="code"]:visible').count()).toBe(0);
    await expect(page.locator('#snyk-code')).toBeHidden();

    // Severity narrows further, and never widens the set.
    await page.locator('[data-filter="high"]').click();
    const riftHigh = await shown();
    expect(riftHigh).toBeLessThanOrEqual(riftOnly);
    expect(await page.locator('[data-severity="low"]:visible').count()).toBe(0);

    // Clearing restores everything and hides itself.
    await page.locator('#filter-reset').click();
    expect(await shown()).toBe(total);
    await expect(page.locator('#filter-reset')).toBeHidden();

    // A term that matches nothing shows the empty state rather than a blank page.
    await page.locator('#report-filter').fill('zzz-no-such-finding-zzz');
    expect(await shown()).toBe(0);
    await expect(page.locator('#report-no-match')).toBeVisible();

    fs.unlinkSync(tempFilePath);
  });

  // Behavioural, not pixel: "Ignored only" is what shows where triage landed,
  // so what stays on screen has to be exactly the suppressed cards.
  test('The combined report can show only the ignored issues', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1920, height: 1024 });

    const tempFilePath = path.join(os.tmpdir(), `temp-${Date.now()}.html`);
    // This fixture carries an ignored Snyk Code issue; test-code-altoroj.json
    // has none, so the triage chips would not render at all.
    const { stderr } = await exec(
      `node ${main} -i ./test/fixtures/test-code-consistent-ignores.json ` +
        `-i ./test/fixtures/rift-test-report.json -o ${tempFilePath}`,
      { maxBuffer: 1024 * 1024 },
    );
    expect(stderr).toBe('');
    await page.goto(`file://${tempFilePath}`);

    const shown = () =>
      page.locator('[data-product][data-severity]:visible').count();
    const total = await shown();
    const ignoredCount = await page.locator('[data-suppressed="true"]').count();
    expect(ignoredCount).toBeGreaterThan(0);
    expect(ignoredCount).toBeLessThan(total);

    await page.locator('[data-triage-filter="ignored"]').click();
    expect(await shown()).toBe(ignoredCount);
    // Nothing untriaged survives the filter, Evo Code findings included.
    expect(
      await page.locator('[data-suppressed="false"]:visible').count(),
    ).toBe(0);
    expect(await page.locator('[data-product="rift"]:visible').count()).toBe(0);
    await expect(page.locator('#filter-count')).toHaveText(
      `${ignoredCount} of ${total}`,
    );

    // A chip that does nothing visible is a filter the reader cannot read back.
    // The dark `.chip` rule matches the pressed rule's specificity and comes
    // later, so this is the assertion that keeps the override in the sheet.
    const chipBackground = (selector: string) =>
      page
        .locator(selector)
        .evaluate((el) => getComputedStyle(el).backgroundColor);
    expect(await chipBackground('[data-triage-filter="ignored"]')).not.toBe(
      await chipBackground('[data-triage-filter="all"]'),
    );

    // The inverse chip is the complement, so the two partition the report.
    await page.locator('[data-triage-filter="open"]').click();
    expect(await shown()).toBe(total - ignoredCount);
    expect(await page.locator('[data-suppressed="true"]:visible').count()).toBe(
      0,
    );

    await page.locator('#filter-reset').click();
    expect(await shown()).toBe(total);

    fs.unlinkSync(tempFilePath);
  });

  // Behavioural, not pixel: the theme switch has to actually repaint the page.
  test('The combined report ships dark and the toggle flips it', async ({
    page,
  }) => {
    const tempFilePath = path.join(os.tmpdir(), `temp-${Date.now()}.html`);
    const { stderr } = await exec(
      `node ${main} -i ./test/fixtures/test-code-altoroj.json ` +
        `-i ./test/fixtures/rift-test-report.json -o ${tempFilePath}`,
      { maxBuffer: 1024 * 1024 },
    );
    expect(stderr).toBe('');
    await page.goto(`file://${tempFilePath}`);

    const theme = () => page.locator('html').getAttribute('data-theme');
    const bodyBackground = () =>
      page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    // A Snyk Code card's detail panel, which has its own background and was
    // the one surface the first pass left light.
    const sectionBackground = () =>
      page
        .locator('.card__section')
        .first()
        .evaluate((el) => getComputedStyle(el).backgroundColor);

    expect(await theme()).toBe('dark');
    const darkBody = await bodyBackground();
    const darkSection = await sectionBackground();

    await page.locator('#theme-toggle').click();
    expect(await theme()).toBe('light');
    const lightBody = await bodyBackground();
    expect(lightBody).not.toBe(darkBody);
    expect(await sectionBackground()).not.toBe(darkSection);

    // Dark surfaces have to be darker than light ones, not merely different.
    const luminance = (colour: string) => {
      const [r, g, b] = colour.match(/\d+/g)!.map(Number);
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    expect(luminance(darkBody)).toBeLessThan(luminance(lightBody));
    expect(luminance(darkSection)).toBeLessThan(128);

    await page.locator('#theme-toggle').click();
    expect(await theme()).toBe('dark');

    fs.unlinkSync(tempFilePath);
  });
});
