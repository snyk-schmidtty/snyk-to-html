import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { promisify } from 'node:util';
import * as debugModule from 'debug';

const debug = debugModule('snyk-to-html');
const run = promisify(execFile);

/** What the report header can show about the scan it was built from. */
export interface ScanMeta {
  repo?: string;
  branch?: string;
  commit?: string;
  /** True when the checkout had uncommitted changes when we looked. */
  dirty?: boolean;
  /** Last-modified time of the newest input file, as an ISO string. */
  scannedAt?: string;
  /** `tool.driver.version` from the Snyk Code SARIF. */
  cliVersion?: string;
  /** Rift's only identifier for a run. */
  scanId?: string;
  /** Rows the header renders, already ordered and labelled. */
  fields: Array<{ label: string; value: string; mono?: boolean }>;
}

export interface ScanMetaOverrides {
  repo?: string;
  branch?: string;
  commit?: string;
}

/**
 * Runs git in the scanned tree. `undefined` means the question could not be
 * answered at all, which is why empty output is kept distinct from failure:
 * `git status --porcelain` says "clean" with an empty string.
 */
async function git(cwd: string, args: string[]): Promise<string | undefined> {
  try {
    const { stdout } = await run('git', ['-C', cwd, ...args], {
      timeout: 5000,
      windowsHide: true,
    });
    return stdout.trim();
  } catch (error) {
    // Not a checkout, no git on PATH, a detached or empty repository: the
    // header simply omits what we could not read.
    debug('git %s failed in %s: %s', args.join(' '), cwd, error);
    return undefined;
  }
}

/** Empty output is not an answer for the rows that name something. */
function nonEmpty(value: string | undefined): string | undefined {
  return value && value.length > 0 ? value : undefined;
}

/**
 * Reads what git knows about the scanned tree. Every field is optional; a
 * missing one is left out of the header rather than guessed at.
 */
export async function collectGitMeta(
  sourceRoot: string,
): Promise<Partial<ScanMeta>> {
  const inside = await git(sourceRoot, ['rev-parse', '--is-inside-work-tree']);
  if (inside !== 'true') {
    return {};
  }

  const [toplevel, branch, commit, status] = await Promise.all([
    git(sourceRoot, ['rev-parse', '--show-toplevel']),
    git(sourceRoot, ['rev-parse', '--abbrev-ref', 'HEAD']),
    git(sourceRoot, ['rev-parse', '--short', 'HEAD']),
    git(sourceRoot, ['status', '--porcelain']),
  ]);

  return {
    repo: nonEmpty(toplevel) ? path.basename(toplevel as string) : undefined,
    // A detached HEAD reports `HEAD`, which is not a branch name.
    branch: branch && branch !== 'HEAD' ? nonEmpty(branch) : undefined,
    commit: nonEmpty(commit),
    dirty: status === undefined ? undefined : status.length > 0,
  };
}

function newestInputTime(inputPaths: string[]): string | undefined {
  let newest: number | undefined;
  for (const inputPath of inputPaths) {
    try {
      const { mtimeMs } = fs.statSync(inputPath);
      if (newest === undefined || mtimeMs > newest) {
        newest = mtimeMs;
      }
    } catch (error) {
      debug('could not stat %s: %s', inputPath, error);
    }
  }
  return newest === undefined ? undefined : new Date(newest).toISOString();
}

/**
 * Assembles the scan header.
 *
 * Neither input carries repository context: Rift emits only `scan_id` and a
 * findings array, and SARIF carries the CLI version but nothing about the
 * checkout. So repo, branch and commit come from git in the source root, or
 * from explicit overrides for a run with no checkout to read. Rift reports no
 * engine version at all, which is why the header has no engine row.
 */
export async function collectScanMeta(options: {
  sourceRoot: string;
  inputPaths: string[];
  codeData?: any;
  riftData?: any;
  overrides?: ScanMetaOverrides;
}): Promise<ScanMeta> {
  const {
    sourceRoot,
    inputPaths,
    codeData,
    riftData,
    overrides = {},
  } = options;

  const gitMeta = await collectGitMeta(sourceRoot);
  const repo = overrides.repo || gitMeta.repo;
  const branch = overrides.branch || gitMeta.branch;
  const commit = overrides.commit || gitMeta.commit;
  // An override means we are not describing the local checkout, so its dirty
  // state would be misleading.
  const dirty = overrides.commit ? undefined : gitMeta.dirty;

  const cliVersion =
    codeData?.runs?.[0]?.tool?.driver?.version ||
    codeData?.runs?.[0]?.tool?.driver?.semanticVersion;
  const scanId = riftData?.scan_id;
  const scannedAt = newestInputTime(inputPaths);

  const fields: ScanMeta['fields'] = [];
  const add = (label: string, value?: string, mono = false) => {
    if (value) {
      fields.push({ label, value, mono });
    }
  };

  add('repo', repo, true);
  add('branch', branch, true);
  add('commit', commit ? `${commit}${dirty ? '-dirty' : ''}` : undefined, true);
  add(
    'scanned',
    scannedAt
      ? new Date(scannedAt).toLocaleDateString('en-GB', {
          day: 'numeric',
          month: 'short',
          year: 'numeric',
        })
      : undefined,
  );
  add('cli', cliVersion, true);
  add('scan id', scanId, true);

  return {
    repo,
    branch,
    commit,
    dirty,
    scannedAt,
    cliVersion,
    scanId,
    fields,
  };
}
