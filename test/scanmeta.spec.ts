import { describe, expect, it } from '@jest/globals';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { collectGitMeta, collectScanMeta } from '../src/lib/scanmeta';

function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initRepo(dir: string): void {
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { stdio: 'ignore' });
  git('init', '--initial-branch', 'scan-branch');
  git('config', 'user.email', 'test@example.com');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  fs.writeFileSync(path.join(dir, 'tracked.txt'), 'one\n');
  git('add', 'tracked.txt');
  git('commit', '-m', 'first');
}

function labels(fields: Array<{ label: string }>): string[] {
  return fields.map((field) => field.label);
}

function valueOf(
  fields: Array<{ label: string; value: string }>,
  label: string,
): string | undefined {
  return fields.find((field) => field.label === label)?.value;
}

describe('collectGitMeta', () => {
  it('reads repo, branch and commit from the scanned checkout', async () => {
    const dir = tempDir('scanmeta-repo-');
    initRepo(dir);

    const meta = await collectGitMeta(dir);

    expect(meta.repo).toBe(path.basename(fs.realpathSync(dir)));
    expect(meta.branch).toBe('scan-branch');
    expect(meta.commit).toMatch(/^[0-9a-f]{7,}$/);
    expect(meta.dirty).toBe(false);
  });

  it('reports a checkout with uncommitted changes as dirty', async () => {
    const dir = tempDir('scanmeta-dirty-');
    initRepo(dir);
    fs.writeFileSync(path.join(dir, 'tracked.txt'), 'two\n');

    expect((await collectGitMeta(dir)).dirty).toBe(true);
  });

  it('returns nothing for a directory that is not a checkout', async () => {
    const dir = tempDir('scanmeta-plain-');

    expect(await collectGitMeta(dir)).toEqual({});
  });
});

describe('collectScanMeta', () => {
  it('builds header rows from git, the SARIF and the Rift scan id', async () => {
    const dir = tempDir('scanmeta-fields-');
    initRepo(dir);
    const input = path.join(dir, 'code.json');
    fs.writeFileSync(input, '{}');

    const meta = await collectScanMeta({
      sourceRoot: dir,
      inputPaths: [input],
      codeData: { runs: [{ tool: { driver: { version: '1.1309.0' } } }] },
      riftData: { scan_id: 'f0a94244-2272-4017-966f-366bd2f1b426' },
    });

    expect(labels(meta.fields)).toEqual([
      'repo',
      'branch',
      'commit',
      'scanned',
      'cli',
      'scan id',
    ]);
    expect(valueOf(meta.fields, 'cli')).toBe('1.1309.0');
    expect(valueOf(meta.fields, 'scan id')).toBe(
      'f0a94244-2272-4017-966f-366bd2f1b426',
    );
    expect(valueOf(meta.fields, 'branch')).toBe('scan-branch');
  });

  it('marks a dirty checkout on the commit row', async () => {
    const dir = tempDir('scanmeta-dirtyrow-');
    initRepo(dir);
    fs.writeFileSync(path.join(dir, 'tracked.txt'), 'two\n');

    const meta = await collectScanMeta({ sourceRoot: dir, inputPaths: [] });

    expect(valueOf(meta.fields, 'commit')).toMatch(/-dirty$/);
  });

  it('lets flags override git, and then says nothing about dirtiness', async () => {
    const dir = tempDir('scanmeta-override-');
    initRepo(dir);
    fs.writeFileSync(path.join(dir, 'tracked.txt'), 'two\n');

    const meta = await collectScanMeta({
      sourceRoot: dir,
      inputPaths: [],
      overrides: { repo: 'acme/api', branch: 'release', commit: 'deadbee' },
    });

    expect(valueOf(meta.fields, 'repo')).toBe('acme/api');
    expect(valueOf(meta.fields, 'branch')).toBe('release');
    // The override describes a commit elsewhere, so the local tree's dirty
    // state must not be attached to it.
    expect(valueOf(meta.fields, 'commit')).toBe('deadbee');
    expect(meta.dirty).toBeUndefined();
  });

  it('omits every row it cannot establish rather than guessing', async () => {
    const dir = tempDir('scanmeta-empty-');

    const meta = await collectScanMeta({ sourceRoot: dir, inputPaths: [] });

    expect(meta.fields).toEqual([]);
  });

  it('dates the scan from the newest input file', async () => {
    const dir = tempDir('scanmeta-dates-');
    const older = path.join(dir, 'older.json');
    const newer = path.join(dir, 'newer.json');
    fs.writeFileSync(older, '{}');
    fs.writeFileSync(newer, '{}');
    const past = new Date('2020-01-02T03:04:05Z');
    fs.utimesSync(older, past, past);

    const meta = await collectScanMeta({
      sourceRoot: dir,
      inputPaths: [older, newer],
    });

    expect(new Date(meta.scannedAt as string).getTime()).toBeGreaterThan(
      past.getTime(),
    );
  });
});
