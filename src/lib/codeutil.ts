import * as orderBy from 'lodash.orderby';
import * as path from 'node:path';
import * as events from 'node:events';
import * as fs from 'node:fs';
import * as readline from 'node:readline';
import * as debugModule from 'debug';
import { Suppression } from './types';

const debug = debugModule('snyk-to-html');

const codeSeverityMap = {
  error: 'high',
  warning: 'medium',
  info: 'low',
  note: 'low',
};
type codeSource = {
  codelineno: number;
  block: boolean;
  codesource: string;
  codepremarker: string;
  codemarker: string;
  codepostmarker: string;
};

/** Why a code snippet could not be rendered for a SARIF location. */
export type SnippetProblemReason = 'unreadable' | 'lineOutOfRange';

export interface SnippetProblem {
  /** The SARIF artifactLocation.uri, as written in the report. */
  uri: string;
  reason: SnippetProblemReason;
}

interface SnippetContext {
  sourceRoot: string;
  problems: Map<string, SnippetProblemReason>;
}

function recordProblem(
  ctx: SnippetContext,
  uri: string,
  reason: SnippetProblemReason,
): void {
  // An unreadable file is the more fundamental failure, so it wins over a
  // line-range mismatch if both are somehow seen for the same path.
  if (ctx.problems.get(uri) === 'unreadable') {
    return;
  }
  ctx.problems.set(uri, reason);
}

async function processCodeLine(filePath, region) {
  try {
    const endLine = region.endLine;
    const startLine = region.startLine;
    const multiLine = region.startLine == endLine ? false : true;
    const codeString: Array<codeSource> = [];
    let lineNumber = 1;
    let parseline = '';
    let columnEndOfLine;
    const codeMarker: codeSource = {
      codelineno: 0,
      block: multiLine,
      codesource: '',
      codepremarker: '',
      codemarker: '',
      codepostmarker: '',
    };
    const sourceFs = fs.createReadStream(filePath);
    const rl = readline.createInterface({
      input: sourceFs,
    });
    rl.on('line', (line) => {
      parseline = line.toString();
      if (lineNumber == startLine) {
        if (multiLine) {
          columnEndOfLine = parseline.length;
        } else {
          columnEndOfLine = region.endColumn;
        }
        codeMarker.codelineno = lineNumber;
        codeMarker.codepremarker = parseline.substring(
          0,
          region.startColumn - 1,
        );
        codeMarker.codemarker = parseline.substring(
          region.startColumn - 1,
          columnEndOfLine,
        );
      }
      if (lineNumber == endLine) {
        if (multiLine) {
          codeMarker.codemarker =
            codeMarker.codemarker +
            '\n' +
            parseline.substring(0, region.endColumn);
        }
        codeMarker.codepostmarker = parseline.substring(
          region.endColumn,
          parseline.length,
        );
        codeString.push(codeMarker);
        rl.close();
      }
      if (lineNumber > startLine && lineNumber < endLine) {
        codeMarker.codemarker = codeMarker.codemarker + '\n' + parseline;
      }
      lineNumber++;
    });

    await events.once(rl, 'close');
    sourceFs.close();
    return codeString;
  } catch (error) {
    debug('failed reading code snippet from %s: %s', filePath, error);
    return [];
  }
}

async function readCodeSnippet(codeInfomation, ctx: SnippetContext) {
  const decodedpath = decodeURI(
    codeInfomation.physicalLocation.artifactLocation.uri,
  );
  // SARIF paths are relative to the scan root (uriBaseId `%SRCROOT%`), which is
  // not necessarily the directory snyk-to-html runs in.
  const filePath = path.resolve(ctx.sourceRoot, decodedpath);
  const codeRegion = codeInfomation.physicalLocation.region;

  try {
    await fs.promises.access(filePath, fs.constants.R_OK);
  } catch {
    recordProblem(ctx, decodedpath, 'unreadable');
    return [];
  }

  const result = await processCodeLine(filePath, codeRegion);
  if (!result || result.length === 0) {
    // The file is readable but the scanned line is not in it, so the working
    // copy has drifted from the revision that was scanned.
    recordProblem(ctx, decodedpath, 'lineOutOfRange');
    return [];
  }
  return result;
}

export interface ProcessedSourceCode {
  projects: any[];
  snippetProblems: SnippetProblem[];
  sourceRoot: string;
}

export async function processSourceCode(
  dataArray,
  sourceRoot: string = process.cwd(),
): Promise<ProcessedSourceCode> {
  const ctx: SnippetContext = {
    sourceRoot: path.resolve(sourceRoot),
    problems: new Map(),
  };
  let test = [];
  let oldLocation = '';
  let newLocation = '';
  let findSeverityIndex;
  const codeSeverityCounter = [
    { severity: 'high', counter: 0, ignored: 0 },
    { severity: 'medium', counter: 0, ignored: 0 },
    { severity: 'low', counter: 0, ignored: 0 },
  ];
  const rulesArray = dataArray[0].runs[0].tool.driver.rules;
  for (const issue of dataArray[0].runs[0].results) {
    issue.severitytext = codeSeverityMap[issue.level];
    findSeverityIndex = codeSeverityCounter.findIndex(
      (f) => f.severity === issue.severitytext,
    );
    if (isIssueIgnored(issue.suppressions)) {
      codeSeverityCounter[findSeverityIndex].ignored++;
    } else {
      codeSeverityCounter[findSeverityIndex].counter++;
    }
    //add the code snippet here...
    issue.locations[0].physicalLocation.codeString = await readCodeSnippet(
      issue.locations[0],
      ctx,
    );
    //code stack
    for (const codeFlowLocations of issue.codeFlows[0].threadFlows[0]
      .locations) {
      codeFlowLocations.location.physicalLocation.codeString =
        await readCodeSnippet(codeFlowLocations.location, ctx);
      newLocation =
        codeFlowLocations.location.physicalLocation.artifactLocation.uri;
      if (newLocation === oldLocation) {
        codeFlowLocations.location.physicalLocation.isshowfilename = false;
      } else {
        codeFlowLocations.location.physicalLocation.isshowfilename = true;
      }
      oldLocation = newLocation;
    }
    //find ruleId -> tool.driver.rules
    test = rulesArray.find((e) => e.id === issue.ruleId);
    issue.ruleiddesc = test;

    // Flattened text and flags the report's filter bar matches against, built
    // here rather than in the template so the same fields are available to the
    // standalone and combined reports.
    issue.isSuppressed = Array.isArray(issue.suppressions)
      ? issue.suppressions.length > 0
      : false;
    issue.searchText = [
      issue.ruleiddesc?.shortDescription?.text,
      issue.ruleiddesc?.name,
      issue.ruleiddesc?.properties?.cwe,
      issue.message?.text,
      ...(issue.locations || []).map(
        (location) => location?.physicalLocation?.artifactLocation?.uri,
      ),
    ]
      .filter((value) => typeof value === 'string' && value.length > 0)
      .join(' ')
      .toLowerCase();
  }
  const OrderedIssuesArray = dataArray.map((project) => {
    return {
      details: project.runs[0].properties,
      sourceFilePath: ctx.sourceRoot,
      vulnsummarycounter: codeSeverityCounter,
      vulnerabilities: orderBy(
        project.runs[0].results,
        ['properties.priorityScore'],
        ['desc'],
      ),
    };
  });

  return {
    projects: OrderedIssuesArray,
    snippetProblems: [...ctx.problems.entries()]
      .map(([uri, reason]) => ({ uri, reason }))
      .sort((a, b) => a.uri.localeCompare(b.uri)),
    sourceRoot: ctx.sourceRoot,
  };
}

export function countIgnoredIssues(orderedIssuesArray: any[]) {
  return orderedIssuesArray.reduce(
    (acc: number, project: any) =>
      acc +
      project.vulnsummarycounter.reduce(
        (acc2: number, s: any) => acc2 + s.ignored,
        0,
      ),
    0,
  );
}

/**
 * Get the highest suppression status from the suppressions list.
 * If the status is not provided, it is considered accepted.
 * The order of precedence is accepted, underReview, rejected.
 * @param suppressions list of suppressions
 * @returns the highest suppression status
 */
export function getHighestSuppression(
  suppressions: Suppression[],
): Suppression | null {
  const acceptedSuppression = suppressions.find(
    (s) => s.status === 'accepted' || !s.status,
  );
  if (acceptedSuppression) {
    return acceptedSuppression;
  }

  const underReviewSuppression = suppressions.find(
    (s) => s.status === 'underReview',
  );
  if (underReviewSuppression) {
    return underReviewSuppression;
  }

  const rejectedSuppression = suppressions.find((s) => s.status === 'rejected');
  if (rejectedSuppression) {
    return rejectedSuppression;
  }

  return null;
}

/**
 * Check if the issue is ignored from the suppressions list.
 * If the issue is ignored, the highest suppression status is accepted or not provided.
 * @param suppressions list of suppressions
 * @returns true if the issue is ignored, false otherwise
 */
export function isIssueIgnored(suppressions: Suppression[]): boolean {
  if (!suppressions || suppressions.length === 0) {
    return false;
  }

  const suppression = getHighestSuppression(suppressions);
  return suppression?.status === 'accepted' || !suppression?.status;
}

export function processSuppression(suppression: any) {
  if (!suppression) {
    return null;
  }

  return {
    justification: suppression.justification || 'No justification provided',
    category: suppression.properties?.category || 'unknown',
    expiration: suppression.properties?.expiration,
    status: suppression.status,
    ignoredOn: suppression.properties?.ignoredOn || {
      date: 'unknown',
      reason: 'unknown',
    },
    ignoredBy: suppression.properties?.ignoredBy || {
      name: 'unknown',
      email: '?',
    },
  };
}

export function firstInitial(name: string | null | undefined): string {
  if (!name) {
    return '?';
  }
  return name.charAt(0).toUpperCase();
}

export function formatDate(date: string | null | undefined): string {
  let formattedDate = 'Unknown date';
  if (!date) {
    return formattedDate;
  }

  try {
    formattedDate =
      new Date(date).toISOString().slice(0, 19).replace('T', ' ') + ' GMT';
  } catch (error) {
    console.debug(`Warning: Failed to parse date string: ${error}`);
  }
  return formattedDate;
}

export function generateCodeReportDescription(
  issueCount: number,
  ignoredCount: number,
): string {
  if (issueCount === 0) {
    return 'No issues found';
  }

  if (ignoredCount > 0) {
    const openCount = issueCount - ignoredCount;
    return `Found ${openCount} open issues (${ignoredCount} ignored)`;
  }

  return `Found ${issueCount} issues`;
}
