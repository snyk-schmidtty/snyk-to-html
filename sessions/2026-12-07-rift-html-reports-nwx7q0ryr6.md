---
date: "2026-12-07"
machine: "nwx7q0ryr6"
project: "snyk-to-html"
area: "snyk-to-html"
areas: ["project"]
scope_reason: "snyk-to-html fork: Rift report support, Snyk Code snippet source-root fix, combined Code+Rift report, label overlap fix"
session_id: "b860e504-c374-41dd-87bf-9defae402e39"
topic: rift-html-reports
coverage: reconstructed
related:
  - pr-target-fork-only.md
  - fork-ci-needs-manual-dispatch.md
  - snyk-registry-token-is-not-oauth.md
---

## Outcome

Added Snyk Rift support to the `snyk-to-html` fork and shipped two follow-on fixes. Three PRs
merged to `snyk-schmidtty/snyk-to-html` `main`, now at `46c3601`:

| PR | Commit | What |
| --- | --- | --- |
| #1 | `aeef28c` | Render `snyk rift test --experimental --json` as HTML |
| #2 | `afe9d98` | Combined Snyk Code + Rift report; warn on unreadable Snyk Code sources |
| #3 | `46c3601` | Stop the Rift severity label covering the finding title |

Also resolved the npm Dependency Firewall 401 that was blocking `npm install` in this
checkout, and set up the fork tool to coexist with the official package.

## Decisions

**Rift gets its own template, not the existing ones (2026-11-10).** Rift emits a flat
`findings` array with no project metadata, issue IDs or fingerprints, so it cannot reuse the
Open Source or Snyk Code view models. Detection sits ahead of the SnykCode branch in
`runAsync` and respects `isDefaultTemplate`, so `-t` still overrides.

**Combined reports keep the two products separate (2026-12-03).** The tallies are deliberately
not summed and severities are not pooled into one ranked list. Both products can report the
same weakness and neither emits an identifier the other shares, so a duplicate cannot be told
from two distinct issues; Snyk Code severity comes from the rule that fired while Rift severity
is relative to its own run. Pooling would have contradicted the caveats already documented for
the Rift report. Both limits are stated in the report's own caveats section, and the report
says when only one product is represented so an absent section does not read as a clean scan.

**Squash title changed at merge time (2026-12-03).** PR #2 was titled `fix:` but added a
feature. This repo runs semantic-release with the angular preset, so the squash subject is the
release trigger — merging under the original title would have shipped a feature as a patch.
Merged as `feat:` instead.

**Fork tool coexists by symlink, not `npm link` (2026-12-03).** `npm link` derives the command
name from `package.json`'s `bin` (`snyk-to-html`) and would clobber the official 3.7.12
install. `snyk-to-html-rift` is a hand-made symlink to this checkout's `dist/index.js`.

## Meaningful changes

New in this fork:

- `src/lib/riftutil.ts` — Rift detection and normalisation.
- `template/rift/` — five partials. All finding text uses double-stash so scan JSON cannot
  inject markup.
- `template/combined/` — four files; the stylesheet is the Snyk Code one plus only those Rift
  rules whose selectors it does not already define.
- `--source-root` flag; SARIF paths now resolve against it rather than `process.cwd()`.
- Repeated `-i` combines one Snyk Code and one Rift report; anything else is rejected by
  filename.
- `test/rift.spec.ts`, `test/code-snippet-warning.spec.ts`, `test/combined.spec.ts`, plus a
  layout assertion in `test/vrt/regression.spec.ts`.

Machine state: `snyk-to-html` is the official 3.7.12; `snyk-to-html-rift` symlinks to
`/Users/swschmidt/snyk_workspace/snyk-to-html/dist/index.js`. `~/.npmrc` holds the Snyk API
token inline at mode 600, with the dead `always-auth=true` line removed.

## Verification

- Jest: 9 suites, 120 passed, 13 skipped, 6 snapshots unchanged. Lint clean (0 errors).
- CI on PR #3: `lint`, `test (20)`, `test (22)` and `test-visual-regression` all passed on
  Linux, which is where the new layout assertion actually ran.
- Live Rift scan of this repo rendered 4 findings with matching severity tiles.
- Combined report built from the `damn-vulnerable-web-server` scans: 7 Snyk Code issues, 19
  Rift findings, zero blank snippets.
- The label-overlap fix was measured, not eyeballed: before it, the label box overlapped the
  title by 36px vertically and 195px horizontally; after, all 19 Rift cards show zero overlap
  with title text and locations both at x=48, and Snyk Code cards still report
  `padding-top: 0px`. The new test was confirmed to fail without the style fix.
- Dependency Firewall: `npm view lodash version` → `4.18.1`, and a clean install pulled and
  unpacked the tarball, so metadata and tarball auth both pass.

Two bugs in this session were caught by rendering the page, not by tests, and both had
assertions that passed for the wrong reason — a registered `count` Handlebars helper shadowing
the context value so every severity tile rendered blank, and the label overlap. In both cases
the assertion checked that markup existed rather than what it rendered. Assertions were
tightened to match rendered values and element shape.

## Remaining work

- **Enable workflows once in the fork's Actions tab.** Until then CI must be dispatched by
  hand after every push; PR #1 merged with no test signal because of this. See
  [[fork-ci-needs-manual-dispatch]].
- **Eight CSS rules still conflict in the combined stylesheet**, with the Snyk Code version
  winning: `pre`, `pre code` (Rift fix-plan blocks lose their dark background), `.meta-count`,
  `.project__header`, `.source-panel`, `.paths`, `.project__header__title` and
  `[class*=layout-container]`. None obscures content the way the label overlap did, and the
  combined report takes its chrome from the Snyk Code side deliberately, so these were left.
  Same class of bug, so it is where to look first if a combined report looks subtly off.
- Playwright browsers are not installed on this machine. The VRT suite was run against system
  Chrome through a throwaway config; `npx playwright install` is needed to run it as CI does.
- Whether the combined report should instead merge both products into one ranked list is open
  by design, not undecided — see the decision above.

## Coverage limits

This conversation was compacted, so the record of the earlier portion is a summary rather than
the full transcript. This project has no `TODO.md` tracker and none was created; the two items
above live here instead.
