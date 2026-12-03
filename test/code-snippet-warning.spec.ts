import { afterEach, describe, expect, it, jest } from '@jest/globals';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildSnippetWarning, SnykToHtml } from '../src/lib/snyk-to-html';
import { processSourceCode, SnippetProblem } from '../src/lib/codeutil';

const CODE_TEMPLATE = path.join(
  __dirname,
  '..',
  'template',
  'code',
  'test-report.hbs',
);
const SARIF_FIXTURE = path.join(
  __dirname,
  'fixtures',
  'test-code-altoroj.json',
);
const REPO_ROOT = path.join(__dirname, '..');

function readFixture(): any {
  return JSON.parse(fs.readFileSync(SARIF_FIXTURE, { encoding: 'utf8' }));
}

describe('buildSnippetWarning', () => {
  it('returns null when every snippet was read', () => {
    expect(buildSnippetWarning([], '/scan/root')).toBeNull();
  });

  it('explains unreadable files and how to point at the scan root', () => {
    const problems: SnippetProblem[] = [
      { uri: 'src/main.cpp', reason: 'unreadable' },
    ];

    const warning = buildSnippetWarning(problems, '/wrong/dir')!;

    expect(warning.unreadableCount).toBe(1);
    expect(warning.staleCount).toBe(0);
    expect(warning.sourceRoot).toBe('/wrong/dir');
    expect(warning.paths).toEqual(['src/main.cpp']);
    // Singular, since exactly one file is affected.
    expect(warning.headline).toContain('1 source file,');
    expect(warning.guidance).toContain('--source-root');
    expect(warning.consoleMessage).toContain('/wrong/dir');
    expect(warning.consoleMessage).toContain('src/main.cpp');
  });

  it('separates files that are readable but have drifted from the scan', () => {
    const problems: SnippetProblem[] = [
      { uri: 'a.js', reason: 'unreadable' },
      { uri: 'b.js', reason: 'lineOutOfRange' },
      { uri: 'c.js', reason: 'lineOutOfRange' },
    ];

    const warning = buildSnippetWarning(problems, '/scan/root')!;

    expect(warning.unreadableCount).toBe(1);
    expect(warning.staleCount).toBe(2);
    expect(warning.headline).toContain('3 source files');
    expect(warning.guidance).toContain('--source-root');
    expect(warning.guidance).toContain('changed since the scan');
  });

  it('caps the listed paths and counts the remainder', () => {
    const problems: SnippetProblem[] = Array.from({ length: 8 }, (_, i) => ({
      uri: `src/file-${i}.js`,
      reason: 'unreadable' as const,
    }));

    const warning = buildSnippetWarning(problems, '/scan/root')!;

    expect(warning.paths).toHaveLength(5);
    expect(warning.remainingCount).toBe(3);
    expect(warning.consoleMessage).toContain('...and 3 more');
  });
});

describe('processSourceCode source root resolution', () => {
  it('reads snippets when the source root contains the scanned paths', async () => {
    const { projects, snippetProblems, sourceRoot } = await processSourceCode(
      [readFixture()],
      REPO_ROOT,
    );

    expect(snippetProblems).toEqual([]);
    expect(sourceRoot).toBe(path.resolve(REPO_ROOT));

    const firstLocation =
      projects[0].vulnerabilities[0].locations[0].physicalLocation;
    expect(firstLocation.codeString.length).toBeGreaterThan(0);
    expect(firstLocation.codeString[0].codelineno).toBeGreaterThan(0);
  });

  it('reports every unreadable file when the source root is wrong', async () => {
    const { snippetProblems } = await processSourceCode(
      [readFixture()],
      os.tmpdir(),
    );

    expect(snippetProblems.length).toBeGreaterThan(0);
    expect(snippetProblems.every((p) => p.reason === 'unreadable')).toBe(true);
    // Deduplicated per path and sorted, so the list reads cleanly. The sort is
    // locale-aware, which puts `disclaimer.htm` next to the other lowercase
    // names rather than after every capitalised one.
    const uris = snippetProblems.map((p) => p.uri);
    expect(new Set(uris).size).toBe(uris.length);
    expect([...uris].sort((a, b) => a.localeCompare(b))).toEqual(uris);
  });

  it('flags files that exist but no longer contain the scanned lines', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'snyk-to-html-'));
    const data = readFixture();
    const uri =
      data.runs[0].results[0].locations[0].physicalLocation.artifactLocation
        .uri;

    // Same path as the scan, but truncated so the scanned line is gone.
    const target = path.join(tmpRoot, uri);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, 'only one line\n');

    const { snippetProblems } = await processSourceCode([data], tmpRoot);

    expect(snippetProblems).toContainEqual({
      uri,
      reason: 'lineOutOfRange',
    });

    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('defaults the source root to the current directory', async () => {
    const { sourceRoot } = await processSourceCode([readFixture()]);
    expect(sourceRoot).toBe(path.resolve(process.cwd()));
  });
});

describe('Snyk Code report rendering', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('renders the warning banner when snippets could not be read', async () => {
    jest.spyOn(console, 'error').mockImplementation(() => undefined);

    const report = await SnykToHtml.runAsync(
      SARIF_FIXTURE,
      false,
      CODE_TEMPLATE,
      false,
      os.tmpdir(),
    );

    expect(report).toContain('class="snippet-warning"');
    expect(report).toContain('Data Flow steps are blank');
    // The flag name must survive HTML escaping as readable text.
    expect(report).toContain('--source-root &lt;path&gt;');
    expect(console.error).toHaveBeenCalled();
  });

  it('renders no banner when every snippet was read', async () => {
    const errorSpy = jest
      .spyOn(console, 'error')
      .mockImplementation(() => undefined);

    const report = await SnykToHtml.runAsync(
      SARIF_FIXTURE,
      false,
      CODE_TEMPLATE,
      false,
      REPO_ROOT,
    );

    expect(report).not.toContain('class="snippet-warning"');
    expect(errorSpy).not.toHaveBeenCalled();
  });
});
