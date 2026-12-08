#!/usr/bin/env node

import { Command } from 'commander';
import * as debugModule from 'debug';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isRiftData } from './lib/riftutil';
import { SnykToHtml } from './lib/snyk-to-html';

const program = new Command();

function collectInput(value: string, previous: string[]): string[] {
  return previous.concat([value]);
}

program
  .option(
    '-t, --template <path>',
    'Template location for generating the html. Defaults to template/test-report.hbs',
  )
  .option(
    '-i, --input <path>',
    'Input path from where to read the json. Defaults to stdin. Repeat to ' +
      'combine a Snyk Code report and a Snyk Rift report into one report',
    collectInput,
    [],
  )
  .option(
    '-o, --output <path>',
    'Output of the resulting HTML. Example: -o snyk.html. Defaults to stdout',
  )
  .option(
    '-s, --summary',
    'Generates an HTML with only the summary, instead of the details report',
  )
  .option('-d, --debug', 'Runs the CLI in debug mode')
  .option(
    '--repo <name>',
    'Repository name for the combined report header. Defaults to the git ' +
      'repository found at the source root',
  )
  .option(
    '--branch <name>',
    'Branch name for the combined report header. Defaults to the git branch ' +
      'at the source root',
  )
  .option(
    '--commit <sha>',
    'Commit for the combined report header. Defaults to the short SHA at the ' +
      'source root',
  )
  .option(
    '--source-root <path>',
    'Directory the scanned paths are relative to, used to read code snippets ' +
      'for Snyk Code reports. Defaults to the current directory',
  )
  .option(
    '-a, --actionable-remediation',
    'Display actionable remediation info if available',
  );

program.parse(process.argv);

const options = program.opts();

let template;
let source;
let output;
let sourceRoot;

if (options.template) {
  template = options.template;
  if (typeof template === 'boolean') {
    if (options.actionableRemediation) {
      template = path.join(__dirname, '../template/remediation-report.hbs');
    } else {
      template = path.join(__dirname, '../template/test-report.hbs');
    }
  }
} else {
  if (options.actionableRemediation) {
    template = path.join(__dirname, '../template/remediation-report.hbs');
  } else {
    template = path.join(__dirname, '../template/test-report.hbs');
  }
}
const inputs: string[] = Array.isArray(options.input)
  ? options.input.filter((value) => typeof value === 'string')
  : [];
if (inputs.length === 1) {
  source = inputs[0];
}
if (options.output) {
  output = options.output;
  if (typeof output === 'boolean') {
    output = undefined;
  }
}

if (options.sourceRoot && typeof options.sourceRoot === 'string') {
  sourceRoot = options.sourceRoot;
}

if (options.debug) {
  const nameSpace = 'snyk-to-html';
  process.env.DEBUG = nameSpace;

  debugModule.enable(nameSpace);
}

// A lone Rift report gets the combined report too, so it has the scan header,
// filter bar and theme. An explicit -t keeps the standalone Rift template.
function isSingleRiftInput(): boolean {
  if (
    inputs.length !== 1 ||
    options.template ||
    options.actionableRemediation
  ) {
    return false;
  }
  try {
    return isRiftData(JSON.parse(fs.readFileSync(inputs[0], 'utf8')));
  } catch {
    // Unreadable or invalid JSON: let the single-input path report it.
    return false;
  }
}

if (inputs.length > 1 || isSingleRiftInput()) {
  SnykToHtml.runCombined(
    inputs,
    template,
    !!options.summary,
    onReportOutput,
    sourceRoot,
    {
      repo: options.repo,
      branch: options.branch,
      commit: options.commit,
    },
  );
} else {
  SnykToHtml.run(
    source,
    !!options.actionableRemediation,
    template,
    !!options.summary,
    onReportOutput,
    sourceRoot,
  );
}

function onReportOutput(report: string): void {
  if (output) {
    try {
      fs.writeFileSync(output, report);
      console.log('Vulnerability snapshot saved at ' + output);
    } catch (error) {
      return console.log(error);
    }
  } else {
    console.log(report);
  }
}
