import { afterEach, describe, expect, it, jest } from '@jest/globals';
import * as os from 'node:os';
import * as path from 'node:path';

import { classifyCombinedInputs, SnykToHtml } from '../src/lib/snyk-to-html';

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
