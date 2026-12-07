import { afterEach, describe, expect, it, jest } from '@jest/globals';
import * as os from 'node:os';
import * as path from 'node:path';

import {
  buildCombinedSeverityCounts,
  classifyCombinedInputs,
  SnykToHtml,
} from '../src/lib/snyk-to-html';

const FIXTURES = path.join(__dirname, 'fixtures');
const CODE_FIXTURE = path.join(FIXTURES, 'test-code-altoroj.json');
const RIFT_FIXTURE = path.join(FIXTURES, 'rift-test-report.json');
const IAC_FIXTURE = path.join(FIXTURES, 'iac-test-report.json');
const COMBINED_TEMPLATE = path.join(
  __dirname,
  '..',
  'template',
  'combined',
  'test-report.hbs',
);
const REPO_ROOT = path.join(__dirname, '..');

describe('classifyCombinedInputs', () => {
  it('sorts a Snyk Code and a Rift report into their products', () => {
    const code = { runs: [{ tool: { driver: { name: 'SnykCode' } } }] };
    const rift = { findings: [] };

    const inputs = classifyCombinedInputs([rift, code], ['r.json', 'c.json']);

    expect(inputs.code).toBe(code);
    expect(inputs.rift).toBe(rift);
  });

  it('rejects an input that belongs to neither product, naming the file', () => {
    const iac = { infrastructureAsCodeIssues: [] };

    expect(() => classifyCombinedInputs([iac], ['iac.json'])).toThrow(
      /iac\.json/,
    );
  });

  it('rejects two reports from the same product', () => {
    const rift = { findings: [] };

    expect(() =>
      classifyCombinedInputs([rift, { findings: [] }], ['a.json', 'b.json']),
    ).toThrow(/at most one report per product/);
  });
});

describe('combined report rendering', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('renders both products in one document', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('id="snyk-code"');
    expect(report).toContain('id="snyk-rift"');
    expect(report).toContain('Snyk Combined Report');
    // A Snyk Code card and a Rift card, each from its own product's partial.
    expect(report).toContain('class="card__meta__item">SNYK-CODE');
    expect(report).toContain('class="card card--vuln card--finding');
    // Rift's experimental status is stated wherever its numbers appear.
    expect(report).toContain('experimental');
  });

  it('states that the two tallies are not comparable', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('not added together');
    expect(report).toContain('not comparable across the two products');
  });

  it('renders a Rift-only report without an empty Snyk Code section', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('id="snyk-rift"');
    expect(report).not.toContain('id="snyk-code"');
    // With one product only, the report says so rather than implying a clean scan.
    expect(report).toContain('Only one product is represented here');
  });

  it('renders a Snyk Code-only report', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('id="snyk-code"');
    expect(report).not.toContain('id="snyk-rift"');
  });

  it('carries the snippet warning into the combined report', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      os.tmpdir(),
    );

    expect(report).toContain('class="snippet-warning"');
    expect(report).toContain('Data Flow steps are blank');
  });

  it('omits finding detail in summary mode but keeps both tallies', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      true,
      REPO_ROOT,
    );

    expect(report).toContain('product-summary__total');
    // `card--finding` also occurs in the stylesheet and the filter script, so
    // match the rendered card element rather than the bare class name.
    expect(report).not.toContain('class="card card--vuln card--finding');
    expect(report).not.toContain('class="card__meta__item">SNYK-CODE');
  });

  it('rejects an IaC report with a message that names the file', async () => {
    await expect(
      SnykToHtml.runCombinedAsync(
        [CODE_FIXTURE, IAC_FIXTURE],
        COMBINED_TEMPLATE,
        false,
        REPO_ROOT,
      ),
    ).rejects.toThrow(/iac-test-report\.json/);
  });
});

describe('buildCombinedSeverityCounts', () => {
  const code = {
    projects: [
      {
        vulnsummarycounter: [
          { severity: 'high', counter: 2, ignored: 1 },
          { severity: 'medium', counter: 3, ignored: 0 },
          { severity: 'low', counter: 0, ignored: 0 },
        ],
      },
    ],
  };
  const rift = {
    severityCounts: [
      { severity: 'critical', findingCount: 1 },
      { severity: 'high', findingCount: 4 },
      { severity: 'medium', findingCount: 0 },
      { severity: 'low', findingCount: 2 },
    ],
  };

  it('pools each severity across both products', () => {
    const counts = buildCombinedSeverityCounts(code, rift);
    const high = counts.find((entry) => entry.severity === 'high');

    // Ignored Snyk Code issues are still rendered as cards, so they count.
    expect(high).toEqual({ severity: 'high', code: 3, rift: 4, total: 7 });
  });

  it('drops a severity neither product reported', () => {
    const counts = buildCombinedSeverityCounts(code, rift);

    // Snyk Code reported no low issues and Rift reported none medium, so both
    // survive via the other product; nothing here is zero on both sides.
    expect(counts.map((entry) => entry.severity)).toEqual([
      'critical',
      'high',
      'medium',
      'low',
    ]);

    const riftOnly = buildCombinedSeverityCounts(undefined, {
      severityCounts: [{ severity: 'low', findingCount: 2 }],
    });
    expect(riftOnly.map((entry) => entry.severity)).toEqual(['low']);
  });

  it('returns nothing when neither product is present', () => {
    expect(buildCombinedSeverityCounts(undefined, undefined)).toEqual([]);
  });
});

describe('combined report filter bar', () => {
  it('gives every card the attributes the filter matches on', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('data-product="code"');
    expect(report).toContain('data-product="rift"');
    expect(report).toContain('data-suppressed=');
    expect(report).toContain('data-fix-plan=');
    // Search text is lowercased in the data layer so the filter can compare
    // without per-keystroke work in the page.
    expect(report).toMatch(/data-search="[^"]*[a-z][^"]*"/);
  });

  it('offers product chips only when both products are present', async () => {
    const both = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );
    expect(both).toContain('data-product-filter="rift"');

    const riftOnly = await SnykToHtml.runCombinedAsync(
      [RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );
    // The inline filter script references `[data-product-filter]` whatever
    // renders, so match the chip markup rather than the bare attribute name.
    expect(riftOnly).not.toContain('data-product-filter="rift"');
    expect(riftOnly).not.toContain('data-product-filter="code"');
    // The severity chips and search box stay, so a single-product report is
    // still filterable.
    expect(riftOnly).toContain('id="report-filter"');
  });

  it('leaves the filter bar out of a summary-only report', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      true,
      REPO_ROOT,
    );

    expect(report).not.toContain('id="filterbar"');
  });

  it('names the product Evo Code in what the reader sees', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('>Evo Code <');
    expect(report).toContain('data-product-filter="rift"');
  });
});
