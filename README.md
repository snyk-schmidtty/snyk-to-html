[![Snyk logo](https://snyk.io/style/asset/logo/snyk-print.svg)](https://snyk.io)

---

# Snyk JSON to HTML Mapper

The Snyk JSON to HTML Mapper takes the json outputted from `snyk test --json` and creates a local HTML file displaying the vulnerabilities discovered.

# How do I use it?

## Install or clone

First, Install the Snyk JSON to HTML Mapper using npm:

`npm install snyk-to-html -g`

Alternatively, you can clone the repo and run the script locally using:

```javascript
npm install
npm run build
node ./dist/index.js
```

## Options

| Short | Long                       | Description                                                                                                      |
| ----- | -------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `-t`  | `--template`               | Template location for generating the html. Defaults to template/test-report.hbs                                  |
| `-i`  | `--input`                  | Input path from where to read the json. Defaults to stdin. Repeat to combine a Snyk Code report and a Snyk Rift report into one report |
| `-o`  | `--output`                 | Output of the resulting HTML. Example: `-o snyk.html`. Defaults to stdout                                        |
| `-s`  | `--summary`                | Generates an HTML with only the summary, instead of the details report. Defaults to details vulnerability report |
| `-d`  | `--debug`                  | Runs the CLI in debug mode                                                                                       |
| `-a`  | `--actionable-remediation` | Display actionable remediation info if available                                                                 |
|       | `--source-root`            | Directory the scanned paths are relative to, used to read code snippets for Snyk Code reports. Defaults to the current directory |
|       | `--repo`                   | Repository name for the combined report header. Defaults to the checkout found in the source root |
|       | `--branch`                 | Branch name for the combined report header. Defaults to the checkout found in the source root |
|       | `--commit`                 | Commit for the combined report header. Defaults to the checkout found in the source root |

When in doubt, use `snyk-to-html --help` or `snyk-to-html -h`.

### Custom templates

Use the `-t` or `--template` option to supply your own Handlebars template for dependency and container reports. Each vulnerability card receives a `metadata` object (and a `list` of vuln instances). The following fields are available on `metadata` for use in custom templates:

| Category              | Fields |
| --------------------- | ------ |
| Core                  | `id`, `title`, `name`, `info`, `severity`, `severityValue`, `description`, `fixedIn`, `packageManager`, `version`, `cvssScore`, `license` |
| CVE/identifiers       | `cveSpaced`, `cveLineBreaks`, `identifiers` (object with `CVE`, `CWE`, `GHSA` arrays) |
| Dates                 | `disclosureTime`, `publicationTime` |
| Risk and reachability | `riskScore`, `reachability`, `exploitMaturity` |
| EPSS                  | `epssDetails` (when present: `modelVersion`, `percentile`, `probability`) |

Use `{{#if metadata.epssDetails}}` or `{{#if metadata.identifiers}}` before accessing these, as they may be absent or null for some vulnerabilities.

## Generate the HTML report

Snyk JSON to HTML Mapper mapper works with the different Snyk Products.  Change the directory to your package's root folder, then use  one of the  ways below to generate the HTML report, using the appropriate product's command

1. Directly streaming the results to snyk-to-html:

   **For Snyk Open Source**

      Run the following line to create a file called `results-opensource.html`:

      `snyk test --json | snyk-to-html -o results-opensource.html`

   **For Snyk Code**

      Run the following line to create a file called `results-code.html`:

      `snyk code test --json | snyk-to-html -o results-code.html`


   **For Snyk Infrastructure as Code (IaC)**
      Navigate to the subfolder with the related files.

      Run the following line to create a file called `results-iac.html`:

      `snyk iac test --json | snyk-to-html -o results-iac.html`


   **For Snyk Container**

    Run the following line to create a file called `results-container.html`:

      `snyk container test [image] --json | snyk-to-html -o results-container.html`

   **For Snyk Rift (early access)**

      Run the following line to create a file called `results-rift.html`:

      `snyk rift test --experimental --json | snyk-to-html -o results-rift.html`

      See [Snyk Rift reports](#snyk-rift-reports) for what the report shows and how it differs from the other products.

      The following methods/examples will utilize snyk test, however they will also work with the other product commands , as above.

2. Using a temporary file:

   Generate JSON data by running `snyk test` and save the output to a file

   `snyk test --json > results.json`

   Pass the resulting JSON file to Snyk's JSON to HTML Mapper

   `snyk-to-html -i results.json -o results.html`

   Note input files should be valid JSON and use UTF-8 encoding.

3. If you want a simpler version of the report to be shown, you can pass `-s` or `--summary` to only
   display the summary of the report.

   `snyk-to-html -i results.json -o results.html -s`

4. Show actionable remediation:

   To display the actions you can take to remedy vulnerabilities, pass `-a` or `--actionable-remediation`.

   `snyk-to-html -i results.json -o results.html -a`

   The report orders remediations (upgrades and patches) by the number and severity of vulnerabilities it fixes.
   Use this to guide when selecting the order to upgrade and patch packages.

   Note we currently support remediation advice with the following package managers:

   * npm
   * yarn
   * rubygems
   * maven
   * gradle
   * sbt
   * pip

### Snyk Code reports and code snippets

A Snyk Code (SARIF) report carries line and column numbers but not the source itself, so
`snyk-to-html` reads each referenced file from disk to render the Data Flow snippets. SARIF
paths are relative to the **scanned project** (`uriBaseId: "%SRCROOT%"`), so run
`snyk-to-html` from that directory:

```shell
cd my-project
snyk code test --sarif > code.json
snyk-to-html -i code.json -o code.html
```

If you need to generate the report from somewhere else, point it at the scan root:

```shell
snyk-to-html -i code.json -o code.html --source-root /path/to/my-project
```

When a file cannot be read, the Data Flow steps for it render blank. `snyk-to-html` reports
this on stderr and in a banner at the top of the report rather than leaving an empty section
that looks like a clean result. Two cases are distinguished:

* **Unreadable** — the path does not resolve under the source root. Usually the wrong
  working directory; fix it with `--source-root`.
* **Line out of range** — the file was read, but it no longer contains the scanned lines, so
  the working copy has changed since the scan. Re-scan, or check out the revision scanned.

### Snyk Rift reports

`snyk rift test --experimental --json` emits a flat `findings` array rather than the
per-project results the other products return, so `snyk-to-html` detects it and renders a
dedicated report (`template/rift/test-report.hbs`). The report shows a severity tally,
client-side severity and text filters, each finding's locations and line ranges, Rift's own
fix plan where it supplied one, and a per-file attack-surface table.

Three things about Rift output are worth knowing before you act on a report:

* **Findings carry no stable identifiers.** Rift emits no issue ID or fingerprint, so
  findings cannot be deduped against an issue history or diffed run to run. An accepted
  risk reappears as new on the next scan.
* **Severity is relative to the run.** Do not compare severity counts across two Rift runs,
  or against `snyk test` and `snyk code test` severities.
* **The scan reflects the working tree, not a commit.** Uncommitted changes are included.

The report repeats these caveats, along with which findings came back without a fix plan.

`snyk rift test` is early access and requires `--experimental`; its output format may change
before general availability.

### Combined Snyk Code and Rift reports

Passing `-i` twice puts a Snyk Code report and a Snyk Rift report in one HTML file:

```shell
snyk code test --sarif > code.json
snyk rift test --experimental --json > rift.json
snyk-to-html -i code.json -i rift.json -o combined.html
```

Order does not matter; each input is detected by shape. The report opens with a tally per
product, linking down to a Snyk Code section and an Evo Code (Rift) section, each rendered with
that product's own cards. Either input may be given alone, and the report then says that only
one product is represented rather than showing an empty section that reads as a clean result.

A filter bar sits above both sections and narrows them together:

* **Product** — all, Snyk Code, or Evo Code. Shown only when both are present. Hiding a product
  hides its heading, tally and attack-surface table with its cards, so no empty section is left
  behind.
* **Severity** — pooled across both products, with a count on each chip. A severity neither
  product reported gets no chip.
* **Triage** — all, open only, or **ignored only**, with a count on each chip. "Ignored only" is
  the view of where triage has already been applied: it leaves exactly the suppressed Snyk Code
  issues on screen and hides the Evo Code section, which carries no triage state. Shown only
  when the report holds ignored issues.
* **Text** — matches the title, rule name, CWE, message and every file path on a card.

The bar reports how many cards are showing out of the total, and `-s`/`--summary` omits it
along with the finding detail.

#### Scan header

Under the title the report shows what it can establish about the scan: repository, branch,
commit, the date it was scanned, the Snyk CLI version and Rift's scan id. Any row it cannot
establish is left out rather than guessed at.

Neither input carries repository context, so repo, branch and commit are read from git in
`--source-root`, with `-dirty` appended when that checkout had uncommitted changes. For a run
with no checkout to read — a CI job working from an archive, say — `--repo`, `--branch` and
`--commit` supply them instead:

```shell
snyk-to-html -i code.json -i rift.json -o combined.html \
  --repo "$GITHUB_REPOSITORY" --branch "$GITHUB_REF_NAME" --commit "$GITHUB_SHA"
```

The CLI version comes from the SARIF (`tool.driver.version`) and the scan id from Rift's JSON.
**There is no engine-version row:** Rift's output carries only a scan id and the findings, so
the build that produced a Rift report cannot be recovered from it.

#### Dark mode

The combined report opens dark. A toggle beside the title switches to light and the choice is
remembered per browser, so re-opening a report — or opening the next one — keeps it. Printing
always uses the light theme.

**The two tallies are deliberately not summed, and severities are not pooled or ranked
against each other.** The products can report the same weakness, and neither emits an
identifier the other shares, so a duplicate cannot be told from two distinct issues. Snyk
Code severity comes from the rule that fired; Rift severity is relative to its own run. The
report states both limits in its caveats section.

Combining is supported for Snyk Code (SARIF) and Rift input only. Any other report — Open
Source, IaC, container — is rejected by filename rather than rendered into the wrong section.
Only one report per product is accepted.

## View the HTML report

Simply open your new file (`results-[type].html` as above) in a browser, and rejoice.


## Contributing

To ensure the long-term stability and quality of this project, we are moving to a closed-contribution model effective August 2025. This change allows our core team to focus on a centralized development roadmap and rigorous quality assurance, which is essential for a component with such extensive usage.

All of our development will remain public for transparency. We thank the community for its support and valuable contributions.

## Getting Support

GitHub issues have been disabled on this repository as part of our move to a closed-contribution model. The Snyk support team does not actively monitor GitHub issues on any Snyk development project.

For help with the Snyk CLI or Snyk in general, please use the [Snyk support page](https://support.snyk.io/), which is the fastest way to get assistance.


### License

[License: Apache License, Version 2.0](LICENSE)

## Making a new release

Releases are done automatically upon merges to the main branch.
