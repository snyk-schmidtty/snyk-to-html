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
const IGNORES_FIXTURE = path.join(
  FIXTURES,
  'test-code-consistent-ignores.json',
);
const IAC_FIXTURE = path.join(FIXTURES, 'iac-test-report.json');
const COMBINED_TEMPLATE = path.join(
  __dirname,
  '..',
  'template',
  'combined',
  'test-report.hbs',
);
const REPO_ROOT = path.join(__dirname, '..');

/** Rift cards carry no triage state, so they are open by definition. */
function riftCardCount(report: string): number {
  return (report.match(/data-product="rift"/g) || []).length;
}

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

  it('offers triage chips, counted from the cards, when issues are ignored', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [IGNORES_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    // Counted from the rendered cards rather than restated, so the chips are
    // checked against what the filter will actually match on.
    const ignored = (report.match(/data-suppressed="true"/g) || []).length;
    const open = (report.match(/data-suppressed="false"/g) || []).length;
    expect(ignored).toBeGreaterThan(0);

    const chip = (value: string): number => {
      const markup = report
        .split(`data-triage-filter="${value}"`)[1]
        .split('</button>')[0];
      return Number(
        (markup.match(/class="chip__count">(\d+)</) as RegExpMatchArray)[1],
      );
    };

    expect(chip('ignored')).toBe(ignored);
    // Every Rift card is open, so the open chip counts both products.
    expect(chip('open')).toBe(open + riftCardCount(report));
  });

  it('leaves the triage chips out when nothing is ignored', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).toContain('data-suppressed="false"');
    expect(report).not.toContain('data-suppressed="true"');
    expect(report).not.toContain('data-triage-filter="ignored"');
    expect(report).not.toContain('data-triage-filter="open"');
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

describe('combined report scan header', () => {
  it('renders what git and the inputs know about the scan', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    // Assertions are on rendered markup, not on the inline script or
    // stylesheet, which carry these class names whatever the data says.
    expect(report).toContain('<dt class="scanmeta__key">repo</dt>');
    expect(report).toContain('<dt class="scanmeta__key">branch</dt>');
    expect(report).toContain('<dt class="scanmeta__key">commit</dt>');
    expect(report).toContain('<dt class="scanmeta__key">scanned</dt>');
    // The CLI version is the one piece of scan context an input actually
    // carries: `tool.driver.version` in the SARIF.
    expect(report).toContain('<dt class="scanmeta__key">cli</dt>');
    expect(report).toMatch(
      /<dt class="scanmeta__key">cli<\/dt>\s*<dd[^>]*>\d+\.\d+/,
    );
  });

  it('omits the scan id when Rift did not emit one', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    // The fixture has no `scan_id`; an absent row beats an empty one.
    expect(report).not.toContain('<dt class="scanmeta__key">scan id</dt>');
  });

  it('lets flags stand in for a checkout git cannot read', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
      { repo: 'acme/api', branch: 'release-7', commit: 'abc1234' },
    );

    expect(report).toContain('>acme/api</dd>');
    expect(report).toContain('>release-7</dd>');
    expect(report).toContain('>abc1234</dd>');
  });
});

describe('combined report theme', () => {
  it('ships dark with a toggle the reader can flip', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    // The attribute is on <html> rather than <body> so the head script can
    // apply a stored preference before anything paints.
    expect(report).toMatch(/<html[^>]*data-theme="dark"/);
    expect(report).toContain('id="theme-toggle"');
    expect(report).toContain("localStorage.getItem('snyk-report-theme')");
  });
});

describe('combined report product tallies', () => {
  function cardBreakdownSum(report: string, cardHref: string): number {
    const card = report.split(`href="${cardHref}"`)[1].split('</a>')[0];
    const counts = [
      ...card.matchAll(
        /class="severity-icon severity-icon--\w+"><\/span>(\d+) /g,
      ),
    ].map((match) => Number(match[1]));
    expect(counts.length).toBeGreaterThan(0);
    return counts.reduce((sum, count) => sum + count, 0);
  }

  function cardTotal(report: string, cardHref: string): number {
    const card = report.split(`href="${cardHref}"`)[1].split('</a>')[0];
    const total = card.match(/class="product-summary__total">(\d+)</);
    return Number((total as RegExpMatchArray)[1]);
  }

  it('breaks each product total down into severities that add up to it', async () => {
    // This fixture has an ignored Snyk Code issue. Without one, `counter` and
    // `counter + ignored` agree and the regression goes unnoticed.
    const report = await SnykToHtml.runCombinedAsync(
      [IGNORES_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    // `vulnsummarycounter.counter` excludes ignored Snyk Code issues even
    // though they are rendered as cards, so a breakdown taken from it does
    // not match the total beside it.
    expect(cardBreakdownSum(report, '#snyk-code')).toBe(
      cardTotal(report, '#snyk-code'),
    );
    expect(cardBreakdownSum(report, '#snyk-rift')).toBe(
      cardTotal(report, '#snyk-rift'),
    );
  });

  it('leaves a severity out of a product card when that product has none', async () => {
    const report = await SnykToHtml.runCombinedAsync(
      [CODE_FIXTURE, RIFT_FIXTURE],
      COMBINED_TEMPLATE,
      false,
      REPO_ROOT,
    );

    const codeCard = report.split('href="#snyk-code"')[1].split('</a>')[0];
    expect(codeCard).not.toMatch(
      /class="severity-icon severity-icon--\w+"><\/span>0 /,
    );
  });
});
