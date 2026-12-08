#!/usr/bin/env node

import * as isEmpty from 'lodash.isempty';
import * as orderBy from 'lodash.orderby';
import * as chalk from 'chalk';
import * as debugModule from 'debug';
import * as fs from 'node:fs';
import * as Handlebars from 'handlebars';
import * as marked from 'marked';
import * as path from 'node:path';
import {
  addIssueDataToPatch,
  getUpgrades,
  IacProjectType,
  normalizeRemediationChanges,
  severityMap,
} from './vuln';
import {
  countIgnoredIssues,
  generateCodeReportDescription,
  processSourceCode,
  processSuppression,
  SnippetProblem,
} from './codeutil';
import { isRiftData, processRiftFindings } from './riftutil';
import { collectScanMeta, ScanMetaOverrides } from './scanmeta';
import { formatDateTime } from './dateutil';
import { registerHandlebarsHelpers } from './handlebarsutil';

registerHandlebarsHelpers();

const debug = debugModule('snyk-to-html');

const defaultTemplateNames = ['test-report.hbs', 'remediation-report.hbs'];

function isDefaultTemplate(template: string): boolean {
  const templateDir = path.join(__dirname, '../../template');
  return defaultTemplateNames.some(
    (name) => path.resolve(template) === path.resolve(templateDir, name),
  );
}

const defaultRemediationText =
  '## Remediation\nThere is no remediation at the moment';

function readFile(filePath: fs.PathOrFileDescriptor): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    fs.readFile(filePath, { encoding: 'utf-8' }, (err, data) => {
      if (err) {
        reject(err);
      }
      resolve(data);
    });
  });
}

function handleInvalidJson(reason: any) {
  if (reason.isInvalidJson) {
    reason.message =
      reason.message +
      'Error running `snyk-to-html`. Please check you are providing the correct parameters. ' +
      'Is the issue persists contact support@snyk.io';
  }
  console.log(reason.message);
}

function promisedParseJSON(json: string): Promise<any> {
  return new Promise((resolve, reject) => {
    try {
      resolve(JSON.parse(json));
    } catch (error) {
      if (error instanceof Error) {
        error.message = chalk.red.bold(
          'The source provided is not a valid json! Please validate that the input provided to the CLI is an actual JSON\n\n' +
            'Tip: To find more information, try running `snyk-to-html` in debug mode by appending to the CLI the `-d` parameter\n\n',
        );
        debug(`Input provided to the CLI: \n${json}\n\n`);
        (error as any).isInvalidJson = true;
        reject(error);
      } else {
        reject(new Error('An unknown error occurred'));
      }
    }
  });
}

class SnykToHtml {
  public static run(
    dataSource: string,
    remediation: boolean,
    hbsTemplate: string,
    summary: boolean,
    reportCallback: (value: string) => void,
    sourceRoot?: string,
  ): void {
    SnykToHtml.runAsync(
      dataSource,
      remediation,
      hbsTemplate,
      summary,
      sourceRoot,
    )
      .then(reportCallback)
      .catch(handleInvalidJson);
  }

  /**
   * Renders one HTML file from a Snyk Code report and a Snyk Rift report.
   * Either may be omitted, in which case that section is left out.
   */
  public static runCombined(
    dataSources: string[],
    hbsTemplate: string,
    summary: boolean,
    reportCallback: (value: string) => void,
    sourceRoot?: string,
    scanMeta?: ScanMetaOverrides,
  ): void {
    SnykToHtml.runCombinedAsync(
      dataSources,
      hbsTemplate,
      summary,
      sourceRoot,
      scanMeta,
    )
      .then(reportCallback)
      .catch(handleInvalidJson);
  }

  public static async runCombinedAsync(
    dataSources: string[],
    template: string,
    summary: boolean,
    sourceRoot?: string,
    scanMeta?: ScanMetaOverrides,
  ): Promise<string> {
    const parsed = await Promise.all(
      dataSources.map((source) => readFile(source).then(promisedParseJSON)),
    );
    const inputs = classifyCombinedInputs(parsed, dataSources);

    template = isDefaultTemplate(template)
      ? path.join(__dirname, '../../template/combined/test-report.hbs')
      : template;

    return processCombinedData(
      inputs,
      template,
      summary,
      sourceRoot,
      dataSources,
      scanMeta,
    );
  }

  public static async runAsync(
    source: string,
    remediation: boolean,
    template: string,
    summary: boolean,
    sourceRoot?: string,
  ): Promise<string> {
    const promisedString = source ? readFile(source) : readInputFromStdin();
    return promisedString.then(promisedParseJSON).then((data: any) => {
      if (
        data?.infrastructureAsCodeIssues ||
        data[0]?.infrastructureAsCodeIssues
      ) {
        // for IaC input we need to change the default template to an IaC specific template
        // at the same time we also want to support the -t / --template flag
        template = isDefaultTemplate(template)
          ? path.join(__dirname, '../../template/iac/test-report.hbs')
          : template;
        return processIacData(data, template, summary);
      } else if (isRiftData(data)) {
        // `snyk rift test --experimental --json` emits a flat findings array
        // with no project metadata, so it gets its own template.
        template = isDefaultTemplate(template)
          ? path.join(__dirname, '../../template/rift/test-report.hbs')
          : template;
        return processRiftData(data, template, summary);
      } else if (data?.runs && data?.runs[0].tool.driver.name === 'SnykCode') {
        template = isDefaultTemplate(template)
          ? path.join(__dirname, '../../template/code/test-report.hbs')
          : template;
        return processCodeData(data, template, summary, sourceRoot);
      } else if (data.docker) {
        return processContainerData(data, remediation, template, summary);
      } else {
        return processData(data, remediation, template, summary);
      }
    });
  }
}

function processReachability(reachability: any) {
  switch (reachability) {
    case 'reachable':
      return 'Reachable';
    case 'no-path-found':
      return 'No Reachable Path Found';
    default:
      return null;
  }
}

function concatenateCVEs(vuln: any) {
  let cveSpaced = '';
  let cveLineBreaks = '';

  if (vuln.identifiers) {
    vuln.identifiers.CVE.forEach(function (c) {
      const cveLink = `<a href="https://cve.mitre.org/cgi-bin/cvename.cgi?name=${c}">${c}</a>`;
      cveSpaced += `${cveLink}&nbsp;`;
      cveLineBreaks += `${cveLink}</br>`;
    });
  }

  return { cveSpaced, cveLineBreaks };
}

function dateFromDateTimeString(dateTimeString: string) {
  return dateTimeString.substr(0, 10);
}

function getExploitMaturity(vuln: any): string | undefined {
  if (vuln.exploitDetails && vuln.exploitDetails.maturityLevels) {
    // Find the primary maturity level first, fallback to secondary if not found
    const primaryLevel = vuln.exploitDetails.maturityLevels.find(
      (level) => level.type === 'primary',
    );

    if (primaryLevel && primaryLevel.level) {
      return primaryLevel.level;
    }

    const secondaryLevel = vuln.exploitDetails.maturityLevels.find(
      (level) => level.type === 'secondary',
    );

    if (secondaryLevel && secondaryLevel.level) {
      return secondaryLevel.level;
    }
  } else if (vuln.exploit && vuln.exploit !== 'Not Defined') {
    // Fallback to the old exploit field if present and not "Not Defined"
    return vuln.exploit;
  }

  return undefined;
}

function metadataForVuln(vuln: any) {
  const { cveSpaced, cveLineBreaks } = concatenateCVEs(vuln);

  return {
    id: vuln.id,
    title: vuln.title,
    name: vuln.name,
    info: vuln.info || 'No information available.',
    severity: vuln.severity,
    severityValue: severityMap[vuln.severity],
    riskScore: typeof vuln.riskScore === 'number' ? vuln.riskScore : undefined,
    reachability: processReachability(vuln.reachability),
    description: vuln.description || 'No description available.',
    fixedIn: vuln.fixedIn,
    packageManager: vuln.packageManager,
    version: vuln.version,
    cvssScore: vuln.cvssScore,
    cveSpaced: cveSpaced || 'No CVE found.',
    cveLineBreaks: cveLineBreaks || 'No CVE found.',
    disclosureTime: dateFromDateTimeString(vuln.disclosureTime || ''),
    publicationTime: dateFromDateTimeString(vuln.publicationTime || ''),
    license: vuln.license || undefined,
    exploitMaturity: getExploitMaturity(vuln),
    epssDetails: vuln.epssDetails ?? undefined,
    identifiers: vuln.identifiers ?? undefined,
  };
}

function groupVulns(vulns) {
  const result = {};
  let uniqueCount = 0;
  let pathsCount = 0;

  if (vulns && Array.isArray(vulns)) {
    vulns.map((vuln) => {
      if (!result[vuln.id]) {
        result[vuln.id] = { list: [vuln], metadata: metadataForVuln(vuln) };
        pathsCount++;
        uniqueCount++;
      } else {
        result[vuln.id].list.push(vuln);
        pathsCount++;
      }
    });
  }

  return {
    vulnerabilities: result,
    vulnerabilitiesUniqueCount: uniqueCount,
    vulnerabilitiesPathsCount: pathsCount,
  };
}

async function compileTemplate(
  fileName: fs.PathLike,
): Promise<HandlebarsTemplateDelegate> {
  const fileContent = fs.readFileSync(fileName, { encoding: 'utf8' });
  return Handlebars.compile(fileContent);
}

async function registerPartialFromDir(
  dir: string,
  name: string,
): Promise<void> {
  const file = path.join(dir, `test-report.${name}.hbs`);
  const template = await compileTemplate(file);
  Handlebars.registerPartial(name, template);
}

async function registerPeerPartial(
  templatePath: string,
  name: string,
): Promise<void> {
  return registerPartialFromDir(path.dirname(templatePath), name);
}

async function generateTemplate(
  data: any,
  template: string,
  showRemediation: boolean,
  summary: boolean,
): Promise<string> {
  if (showRemediation && data.remediation) {
    data.showRemediations = showRemediation;
    const remediation = normalizeRemediationChanges(data.remediation)!;
    const { upgrade, pin, unresolved, patch } = remediation;
    data.anyRemediations =
      !isEmpty(upgrade) || !isEmpty(patch) || !isEmpty(pin);
    data.anyUnresolved = Array.isArray(unresolved) && unresolved.length > 0;
    data.unresolved = groupVulns(unresolved);
    data.upgrades = getUpgrades(upgrade, data.vulnerabilities);
    data.pins = getUpgrades(pin, data.vulnerabilities);
    data.patches = addIssueDataToPatch(patch, data.vulnerabilities);
  }
  const vulnMetadata = groupVulns(data.vulnerabilities);
  const sortedVulns = orderBy(
    vulnMetadata.vulnerabilities,
    ['metadata.severityValue', 'metadata.name'],
    ['desc', 'desc'],
  );
  data.hasMetatableData =
    !!data.projectName || !!data.path || !!data.displayTargetFile;
  data.vulnerabilities = sortedVulns;
  data.uniqueCount = vulnMetadata.vulnerabilitiesUniqueCount;
  data.summary =
    vulnMetadata.vulnerabilitiesPathsCount + ' vulnerable dependency paths';
  data.showSummaryOnly = summary;
  if (data.paths?.length === 1) {
    data.packageManager = data.paths[0].packageManager;
  }

  await registerPeerPartial(template, 'inline-css');
  await registerPeerPartial(template, 'header');
  await registerPeerPartial(template, 'metatable-css');
  await registerPeerPartial(template, 'metatable');
  await registerPeerPartial(template, 'inline-js');
  await registerPeerPartial(template, 'vuln-card');
  await registerPeerPartial(template, 'remediation-css');
  await registerPeerPartial(template, 'actionable-remediations');

  const htmlTemplate = await compileTemplate(template);
  return htmlTemplate(data);
}

async function generateIacTemplate(
  data: any,
  template: string,
): Promise<string> {
  await registerPeerPartial(template, 'inline-css');
  await registerPeerPartial(template, 'header');
  await registerPeerPartial(template, 'metatable-css');
  await registerPeerPartial(template, 'metatable');
  await registerPeerPartial(template, 'inline-js');
  await registerPeerPartial(template, 'vuln-card');

  const htmlTemplate = await compileTemplate(template);

  return htmlTemplate(data);
}

async function generateCodeTemplate(
  data: any,
  template: string,
): Promise<string> {
  await registerPeerPartial(template, 'inline-css');
  await registerPeerPartial(template, 'inline-js');
  await registerPeerPartial(template, 'header');
  await registerPeerPartial(template, 'metatable-css');
  await registerPeerPartial(template, 'metatable');
  await registerPeerPartial(template, 'code-snip');

  const htmlTemplate = await compileTemplate(template);

  return htmlTemplate(data);
}

function mergeData(dataArray: any[]): any {
  const vulnsArrays = dataArray.map((project) => {
    if (!project.vulnerabilities) {
      return [];
    }

    // Add project data to each of the vulnerabilities to display more
    // details on each vulnerability card, in order to properly distinguish
    // from which project a vuln is connected, in case of displaying multiple
    // projects.
    const vulns = project.vulnerabilities.map((vuln) => ({
      ...vuln,
      displayTargetFile: project.displayTargetFile,
      path: project.path,
    }));
    return vulns;
  });
  const aggregateVulnerabilities = [].concat(...vulnsArrays);

  const totalUniqueCount = dataArray.reduce(
    (acc, item) => acc + item.vulnerabilities.length || 0,
    0,
  );
  const totalDepCount = dataArray.reduce(
    (acc, item) => acc + item.dependencyCount || 0,
    0,
  );

  const paths = dataArray.map((project) => ({
    path: project.path,
    packageManager: project.packageManager,
    displayTargetFile: project.displayTargetFile,
  }));

  return {
    vulnerabilities: aggregateVulnerabilities,
    uniqueCount: totalUniqueCount,
    summary: aggregateVulnerabilities.length + ' vulnerable dependency paths',
    dependencyCount: totalDepCount,
    paths,
  };
}

async function processData(
  data: any,
  remediation: boolean,
  template: string,
  summary: boolean,
): Promise<string> {
  const mergedData = Array.isArray(data) ? mergeData(data) : data;
  return generateTemplate(mergedData, template, remediation, summary);
}

async function processIacData(
  data: any,
  template: string,
  summary: boolean,
): Promise<string> {
  if (data.error) {
    return generateIacTemplate(data, template);
  }

  const dataArray = Array.isArray(data) ? data : [data];
  dataArray.forEach((project) => {
    project.infrastructureAsCodeIssues.forEach((issue) => {
      issue.severityValue = severityMap[issue.severity];
    });
  });
  const projectsArrays = dataArray.map((project) => {
    return {
      targetFile: project.targetFile,
      targetFilePath: project.targetFilePath,
      projectType: IacProjectType[project.projectType],
      infrastructureAsCodeIssues: orderBy(
        project.infrastructureAsCodeIssues,
        ['severityValue', 'title'],
        ['desc', 'asc'],
      ),
    };
  });
  const totalIssues = projectsArrays.reduce(
    (acc, item) => acc + item.infrastructureAsCodeIssues.length || 0,
    0,
  );

  const processedData = {
    projects: projectsArrays,
    showSummaryOnly: summary,
    totalIssues,
  };

  return generateIacTemplate(processedData, template);
}

export interface SnippetWarning {
  unreadableCount: number;
  staleCount: number;
  sourceRoot: string;
  /** Up to MAX_LISTED_PATHS paths, for display. */
  paths: string[];
  /** How many paths were omitted from `paths`. */
  remainingCount: number;
  headline: string;
  guidance: string;
  consoleMessage: string;
}

const MAX_LISTED_PATHS = 5;

/**
 * Builds the warning shown when source files behind a SARIF report could not be
 * read. Without it the Data Flow sections render blank, which reads like Snyk
 * found nothing rather than like a path problem.
 */
export function buildSnippetWarning(
  problems: SnippetProblem[],
  sourceRoot: string,
): SnippetWarning | null {
  if (problems.length === 0) {
    return null;
  }

  const unreadable = problems.filter((p) => p.reason === 'unreadable');
  const stale = problems.filter((p) => p.reason === 'lineOutOfRange');
  const listed = problems.slice(0, MAX_LISTED_PATHS).map((p) => p.uri);
  const remainingCount = problems.length - listed.length;

  const fileWord = problems.length === 1 ? 'file' : 'files';
  const headline =
    `Code snippets are missing for ${problems.length} source ${fileWord}, ` +
    'so their Data Flow steps are blank.';

  const reasons: string[] = [];
  if (unreadable.length > 0) {
    reasons.push(
      `${unreadable.length} could not be read from this machine. Report paths ` +
        'are relative to the scanned project, so run snyk-to-html from that ' +
        'directory or pass --source-root <path>.',
    );
  }
  if (stale.length > 0) {
    reasons.push(
      `${stale.length} were read but do not contain the scanned line numbers, ` +
        'so the working copy has changed since the scan. Re-scan, or check out ' +
        'the revision that was scanned.',
    );
  }
  const guidance = reasons.join(' ');

  const pathList = listed
    .map((uri) => `  - ${uri}`)
    .concat(remainingCount > 0 ? [`  - ...and ${remainingCount} more`] : [])
    .join('\n');

  const consoleMessage = [
    `snyk-to-html: ${headline}`,
    `  ${guidance}`,
    `  Resolved against: ${sourceRoot}`,
    pathList,
  ].join('\n');

  return {
    unreadableCount: unreadable.length,
    staleCount: stale.length,
    sourceRoot,
    paths: listed,
    remainingCount,
    headline,
    guidance,
    consoleMessage,
  };
}

async function processCodeData(
  data: any,
  template: string,
  summary: boolean,
  sourceRoot?: string,
): Promise<string> {
  if (data.error) {
    return generateCodeTemplate(data, template);
  }
  const processedData = await buildCodeReportData(data, summary, sourceRoot);
  return generateCodeTemplate(processedData, template);
}

/**
 * Builds the Snyk Code view model. Shared by the standalone Snyk Code report
 * and the combined report, so the two cannot drift.
 */
async function buildCodeReportData(
  data: any,
  summary: boolean,
  sourceRoot?: string,
): Promise<any> {
  const dataArray = Array.isArray(data) ? data : [data];

  const {
    projects: OrderedIssuesArray,
    snippetProblems,
    sourceRoot: resolvedSourceRoot,
  } = await processSourceCode(dataArray, sourceRoot);

  // Sort issues by suppressed and non-suppressed vulnerabilities
  OrderedIssuesArray.forEach((project) => {
    let hasSuppressedVulns = false;
    const projectVulns = project.vulnerabilities.map((vuln) => {
      if (vuln.suppressions && vuln.suppressions.length > 0) {
        hasSuppressedVulns = true;
        vuln.suppression = processSuppression(vuln.suppressions[0]);
      }
      return vuln;
    });

    // Early return if no suppressions
    if (!hasSuppressedVulns) {
      project.vulnerabilities = projectVulns;
      return;
    }

    // If not, sort the suppressed vulnerabilities to the end
    projectVulns.sort((a, b) => {
      if (a.suppression && !b.suppression) return 1;
      if (!a.suppression && b.suppression) return -1;
      return 0;
    });

    project.vulnerabilities = projectVulns;
  });

  const totalIssues = dataArray[0].runs[0].results.length;
  const totalIgnoredIssues = countIgnoredIssues(OrderedIssuesArray);
  const snippetWarning = buildSnippetWarning(
    snippetProblems,
    resolvedSourceRoot,
  );
  if (snippetWarning) {
    console.error(chalk.yellow(snippetWarning.consoleMessage));
  }
  const processedData = {
    projects: OrderedIssuesArray,
    showSummaryOnly: summary,
    totalIssues,
    snippetWarning,
    reportDescription: generateCodeReportDescription(
      totalIssues,
      totalIgnoredIssues,
    ),
    sourceRoot: resolvedSourceRoot,
  };
  return processedData;
}

async function generateRiftTemplate(
  data: any,
  template: string,
): Promise<string> {
  await registerPeerPartial(template, 'inline-css');
  await registerPeerPartial(template, 'header');
  await registerPeerPartial(template, 'inline-js');
  await registerPeerPartial(template, 'finding-card');

  const htmlTemplate = await compileTemplate(template);

  return htmlTemplate(data);
}

export interface CombinedInputs {
  code?: any;
  rift?: any;
}

function describeInput(data: any): 'code' | 'rift' | 'unknown' {
  if (isRiftData(data)) {
    return 'rift';
  }
  if (data?.runs && data?.runs[0]?.tool?.driver?.name === 'SnykCode') {
    return 'code';
  }
  return 'unknown';
}

/**
 * Sorts the inputs of a combined run into their products. Anything that is not
 * a Snyk Code or Rift report is rejected by name rather than rendered into the
 * wrong section.
 */
export function classifyCombinedInputs(
  parsed: any[],
  sources: string[],
): CombinedInputs {
  const inputs: CombinedInputs = {};

  parsed.forEach((data, index) => {
    const source = sources[index] ?? `input ${index + 1}`;
    const kind = describeInput(data);

    if (kind === 'unknown') {
      throw new Error(
        chalk.red.bold(
          `${source} is neither a Snyk Code (SARIF) report nor a Snyk Rift ` +
            'report, so it cannot go in a combined report. Combining is ' +
            'supported for `snyk code test --sarif` and `snyk rift test ' +
            '--experimental --json` output.\n\n',
        ),
      );
    }
    if (inputs[kind]) {
      throw new Error(
        chalk.red.bold(
          `Two ${kind === 'code' ? 'Snyk Code' : 'Snyk Rift'} reports were ` +
            `given (${source} is the second). A combined report holds at most ` +
            'one report per product.\n\n',
        ),
      );
    }
    inputs[kind] = data;
  });

  return inputs;
}

const COMBINED_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

export interface CombinedSeverityCount {
  severity: string;
  total: number;
  code: number;
  rift: number;
}

/**
 * Per-severity totals across both products, for the combined report's filter
 * chips. Snyk Code never reports `critical` and Rift reports all four, so a
 * severity with no cards in either product is dropped rather than shown as a
 * chip that can only ever match nothing.
 */
export function buildCombinedSeverityCounts(
  code: any,
  rift: any,
): CombinedSeverityCount[] {
  const codeBySeverity = new Map<string, number>();
  for (const project of code?.projects || []) {
    for (const tally of project.vulnsummarycounter || []) {
      // `counter` excludes ignored issues, but both are rendered as cards.
      codeBySeverity.set(
        tally.severity,
        (codeBySeverity.get(tally.severity) || 0) +
          (tally.counter || 0) +
          (tally.ignored || 0),
      );
    }
  }

  const riftBySeverity = new Map<string, number>();
  for (const tally of rift?.severityCounts || []) {
    riftBySeverity.set(tally.severity, tally.findingCount || 0);
  }

  return COMBINED_SEVERITIES.map((severity) => {
    const codeCount = codeBySeverity.get(severity) || 0;
    const riftCount = riftBySeverity.get(severity) || 0;
    return {
      severity,
      code: codeCount,
      rift: riftCount,
      total: codeCount + riftCount,
    };
  }).filter((entry) => entry.total > 0);
}

async function generateCombinedTemplate(
  data: any,
  template: string,
): Promise<string> {
  const combinedDir = path.dirname(template);
  const codeDir = path.join(__dirname, '../../template/code');
  const riftDir = path.join(__dirname, '../../template/rift');

  await registerPartialFromDir(combinedDir, 'inline-css');
  await registerPartialFromDir(combinedDir, 'inline-js');
  await registerPartialFromDir(combinedDir, 'header');
  // The per-product cards are reused as-is so the combined report cannot drift
  // from the standalone ones.
  await registerPartialFromDir(codeDir, 'metatable-css');
  await registerPartialFromDir(codeDir, 'metatable');
  await registerPartialFromDir(codeDir, 'code-snip');
  await registerPartialFromDir(riftDir, 'finding-card');

  const htmlTemplate = await compileTemplate(template);
  return htmlTemplate(data);
}

async function processCombinedData(
  inputs: CombinedInputs,
  template: string,
  summary: boolean,
  sourceRoot?: string,
  inputPaths: string[] = [],
  scanMetaOverrides?: ScanMetaOverrides,
): Promise<string> {
  const code = inputs.code
    ? await buildCodeReportData(inputs.code, summary, sourceRoot)
    : undefined;
  const rift = inputs.rift ? processRiftFindings(inputs.rift) : undefined;

  const descriptionParts: string[] = [];
  if (code) {
    descriptionParts.push(`${code.totalIssues} Snyk Code issues`);
  }
  if (rift) {
    descriptionParts.push(`${rift.totalIssues} Snyk Rift findings`);
  }

  const scanMeta = await collectScanMeta({
    sourceRoot: sourceRoot || process.cwd(),
    inputPaths,
    codeData: inputs.code,
    riftData: inputs.rift,
    overrides: scanMetaOverrides,
  });

  const severityCounts = buildCombinedSeverityCounts(code, rift);
  // Cards the filter can act on. Suppressed Snyk Code issues are rendered too,
  // so they count towards the total and are split out for the triage filter.
  const filterableTotal = severityCounts.reduce((sum, s) => sum + s.total, 0);
  const ignoredCount = (code?.projects || []).reduce(
    (sum: number, project: any) =>
      sum +
      (project.vulnerabilities || []).filter((vuln: any) => vuln.isSuppressed)
        .length,
    0,
  );
  const processedData = {
    code,
    rift,
    bothProducts: !!code && !!rift,
    scanMeta,
    severityCounts,
    filterableTotal,
    // Snyk Code is the only product that carries triage state, so the triage
    // filter renders only when this report holds ignored issues.
    ignoredCount,
    openCount: filterableTotal - ignoredCount,
    showSummaryOnly: summary,
    // The Snyk Code pipeline is the only one that resolves source files, so it
    // is the only one that can report the root it used.
    sourceRoot: code?.sourceRoot,
    reportDescription: descriptionParts.join(' and ') + '.',
  };

  return generateCombinedTemplate(processedData, template);
}

async function processRiftData(
  data: any,
  template: string,
  summary: boolean,
): Promise<string> {
  if (data.error) {
    return generateRiftTemplate(data, template);
  }

  const processedData = {
    ...processRiftFindings(data),
    showSummaryOnly: summary,
  };

  return generateRiftTemplate(processedData, template);
}

async function processContainerData(
  data: any,
  remediation: boolean,
  template: string,
  summary: boolean,
): Promise<string> {
  if (
    !Array.isArray(data) &&
    data.applications &&
    Array.isArray(data.applications)
  ) {
    const AppData = data.applications;
    delete data.applications;
    data = [data, ...AppData];
  }
  return processData(data, remediation, template, summary);
}

async function readInputFromStdin(): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let jsonString = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('readable', () => {
      const chunk = process.stdin.read();
      if (chunk !== null) {
        jsonString += chunk;
      }
    });
    process.stdin.on('error', reject);
    process.stdin.on('end', () => resolve(jsonString));
  });
}

// handlebar helpers
const hh = {
  markdown: marked.parse,
  moment: (date, format) => formatDateTime(date, format),
  count: (data) => data && data.length,
  dump: (data, spacer) => JSON.stringify(data, null, spacer || null),
  // block helpers
  isDoubleArray: function (data, options) {
    return Array.isArray(data[0]) ? options.fn(data) : options.inverse(data);
  },
  if_eq: function (this: void, a, b, opts) {
    return a === b ? opts.fn(this) : opts.inverse(this);
  },
  if_gt: function (this: void, a, b, opts) {
    return a > b ? opts.fn(this) : opts.inverse(this);
  },
  if_not_eq: function (this: void, a, b, opts) {
    return a !== b ? opts.fn(this) : opts.inverse(this);
  },
  if_any: function (this: void, opts, ...args) {
    return args.some((v) => !!v) ? opts.fn(this) : opts.inverse(this);
  },
  ifCond: function (this: void, v1, operator, v2, options) {
    const choose = (pred: boolean) =>
      pred ? options.fn(this) : options.inverse(this);
    switch (operator) {
      // tslint:disable-next-line:triple-equals
      case '==':
        return choose(v1 == v2);
      case '===':
        return choose(v1 === v2);
      case '<':
        return choose(v1 < v2);
      case '<=':
        return choose(v1 <= v2);
      case '>':
        return choose(v1 > v2);
      case '>=':
        return choose(v1 >= v2);
      case '&&':
        return choose(v1 && v2);
      case '||':
        return choose(v1 || v2);
      default:
        return choose(false);
    }
  },
  getRemediation: (description, fixedIn) => {
    // check remediation in the description
    const index = description.indexOf('## Remediation');
    if (index > -1) {
      return marked.parse(description.substring(index));
    }
    // if no remediation in description, try to check in `fixedIn` attribute
    if (Array.isArray(fixedIn) && fixedIn.length) {
      const fixedInJoined = fixedIn.join(', ');
      return marked.parse(`## Remediation\n Fixed in: ${fixedInJoined}`);
    }

    // otherwise, fallback to default message, i.e. No remediation at the moment
    return marked.parse(defaultRemediationText);
  },
  severityLabel: (severity: string) => {
    return severity[0].toUpperCase();
  },
  startsWith: function (str, start, options) {
    return str.startsWith(start) ? options.fn(this) : options.inverse(this);
  },
};

Object.keys(hh).forEach((k) => Handlebars.registerHelper(k, hh[k]));

export { SnykToHtml };
