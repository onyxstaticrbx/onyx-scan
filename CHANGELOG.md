# Changelog

Notable changes to `onyx-scan`. The version in each release heading matches the `version`
field in `pyproject.toml` and the footer printed by the scanner. The precision labels are a
separate thing: they stay at `MEASURED_AS_OF = "onyx-scan 0.2.2"` because no new measurement
was made for these releases.

## 0.3.2 (released 2026-12-05)

Patch release. No detection change: rule ids, findings, and the 0.2.2 precision labels are
unchanged. The 506-place differential against 0.3.1 reports zero finding differences
(3,028 findings across 129,524 scripts). What changes is the input surface, the report
wording, and the CI that tests the release.

- Plain script-directory input: `onyx scan path/to/src` and `onyx init TARGET --place src`
  work for a repository with `.lua`/`.luau` files but no `default.project.json`. The
  directory becomes a folder tree under the game; `.server.lua(u)` is a server Script,
  `.client.lua(u)` is a client LocalScript, every other file is a module of unknown
  reachability, and `init.lua(u)` promotes its folder to a module (the Rojo convention).
  Only provable `script.Parent...` paths are resolved; service membership is not guessed.
  Symlinks and junctions are skipped, never followed; files and directories are capped by
  count, bytes and depth, and every skipped file is named in coverage. Exit codes,
  baselines, annotations and SARIF keep the same semantics; `onyx verify` remains for
  place and Rojo input.
- Honest wording: the headline says `1 script`, not `1 scripts`; units are singular at
  one; a partial read stays labelled partial even when a critical finding is also present.
  The human output, GitHub annotation and SARIF now take the check sentence from the same
  `finding_help.CHECK` text, and `ONYX-S001` has a real check sentence instead of an empty
  `(check: )`.
- Privacy: JSON, SARIF, annotations, `init` output, `report-wrong`, baseline errors and
  scan errors no longer print the user's absolute input path, temporary directory,
  username or home path. Nested Rojo and plain-directory annotations are now
  repository-relative (for example `examples/rojo_demo/src/server/main.server.lua`).
- CI: `actions/checkout`, `actions/setup-python`, `actions/upload-artifact` and
  `actions/download-artifact` are on Node 24 releases pinned by full commit SHA (the Docker
  action `pypa/gh-action-pypi-publish` is not a Node action and stays on `release/v1`).
  One shared stdlib `tools/readme_commands.py` now runs the README commands on Linux,
  Windows and macOS instead of two drifting shell copies; `tools/check_version.py` fails
  when the version, README pin or action pins disagree; Linux runs Python 3.10-3.13; and
  `test-macos.yml` is informational only, explicitly never a release gate.

## 0.3.1 (released 2026-12-05)

Distribution and adoption release. No detection change: the rule ids, findings and the
0.2.2 precision labels are unchanged (`MEASURED_AS_OF` stays `onyx-scan 0.2.2`), and the
506-place differential against 0.3.0 reports zero differences. What changes is how the tool
fits into a repository and a CI job.

- Single-script mode: `onyx scan path/to/file.lua` (or `.luau`) works without a place file.
  The report says `input_kind: script`, that there is no place tree and that remote
  reachability is therefore not determined (or inferred from a `.server.lua`/`.client.lua`
  filename); unresolved requires still count as unresolved, and `onyx verify` refuses a lone
  script instead of pretending it can execute it.
- Inline suppressions: `-- onyx:suppress ONYX-L001 reason: <why>` is a comment-aware pass
  over the source, not a regex. It silences only the rule named, only on the finding's line
  or the line above. Suppressed findings stay counted and JSON marks `suppressed: true`;
  invalid directives (missing reason, unknown rule) suppress nothing and are reported as
  findings; `--no-suppressions` audits the code as written and `--audit-suppressions` lists
  every suppression in effect.
- GitHub annotations: `--format github` emits `::error` for claims and `::warning` for leads,
  with GitHub's documented escaping and a 10-per-step cap (the rest are summarized in one
  notice). Lines that are not annotations are neutralized when the scanner runs under a
  runner, so a hostile place file cannot forge a workflow command.
- SARIF: `--format sarif` emits SARIF 2.1.0 with stable fingerprints (rule + path + snippet,
  not line). Generating it is local and free; uploading it to GitHub code scanning is free
  on public repositories only, and private repositories need GitHub Code Security. `onyx init`
  does not add an upload step by default, and the README says exactly that.
- Grouped unresolved summary: the human report prints "could not trace N require(s)" with the
  top shapes and a one-line reason each; the full table stays in `--json coverage`. The
  output contains no price, upsell or "upgrade" wording.
- `onyx init`: writes `.github/workflows/onyx.yml` and `.onyx-baseline.json`, dry-run by
  default, never overwrites without `--force`, pins `onyx-scan==<version>`, keeps
  `contents: read` only, and pins both actions to commit SHAs resolved from their GitHub tags
  at build time. It makes no network calls. The baseline is printed as "N findings recorded
  as known, not fixed."
- `onyx report-wrong`: writes a local markdown file shaped for the public "wrong finding"
  issue template (rule id, path:line, engine version, one sentence), prints the exact
  preview, includes no code snippet unless `--include-snippet` is passed, and makes no
  network call.
- `tools/check_artifacts.py` now fails when `dist/` holds more than one wheel or more than
  one sdist instead of silently checking the first match, so a stale artifact cannot hide a
  broken one.
- CI: the Linux and Windows gates now run the new commands and check the README's documented
  examples, including single-script mode, annotations, SARIF, suppressions, `init` and
  `report-wrong`.

## 0.3.0

Rojo project input, a pure-Python Luau AST parser, and resolved cross-file require
support. Existing rule ids stay the same; the new cross-file shape is L001 when a
handler delegates to a resolved ModuleScript function that writes state.

- `onyx scan <dir>` accepts a Rojo project directory (or `*.project.json`) and maps it to
the same `Place` model as XML. `verify` consumes the same model.
- Hostile directory input is bounded: no symlinks, no `$path` escape, caps on files,
source bytes, nesting and total source. Skipped files and unresolved requires are
reported, not silently dropped.
- A real AST parser (`onyx/luau_ast.py`) supports statements, expressions, types,
string interpolation, generics and Luau syntax used by place scripts. On a parse
failure the scan falls back to the token path and counts the fallback in coverage.
- `onyx/require_graph.py` resolves `script.Parent.X`, `game.ReplicatedStorage...`,
`GetService`, `WaitForChild`/`FindFirstChild` and simple local aliases. Numeric,
asset and dynamic requires are counted as unresolved.
- The 0.2.2 precision labels are unchanged and still describe the token engine; the
cross-file L001 extension has no measured rate yet and is printed as a low-severity
lead (medium confidence), so `--fail-on-critical` cannot fail on it.
- `scan` has a wall-clock budget (default 120 s, `--time-budget`); expiry returns a partial
report with a coverage note instead of hanging. The parser bounds source bytes, tokens,
nodes, expression depth and per-script time, and any exceeded limit becomes a counted
fallback, not a crash.
- The cross-module README claim now says one hop through simple `require` forms is
resolved and the rest is counted as unresolved; the precision footer says the labels were
measured on the 0.2.2 engine.
- Coverage reports `require_by_pattern`: resolved and unresolved one-hop `require` calls
by syntactic shape (`script.Parent.child`, `game:GetService.child`, `local alias.child`,
`numeric asset id`, ...). An unresolved total now names the forms, so a partial read can
say which shapes the scanner understands.
- The publish allowlist moved to `tools/check_artifacts.py` and runs in `test-linux` and
`test-windows` as well as at publish, so a public module missing from it fails on the pull
request instead of after the release button is pressed. `tools/leak_check.py` ships the
public-safe copy; private identifier lists are supplied from local files.
- CI scans `examples/rojo_demo` on Linux and Windows and asserts the unmeasured lead
prints at low severity and cannot fail `--fail-on-critical`.

## 0.2.2 (released)

First public release.

- Message and release-metadata follow-up to 0.2.1. `onyx verify` is now described consistently as tested on
  **Linux and WSL 2 (Ubuntu)**; macOS is untested, and native Windows remains unsupported for
  `verify`. The missing-Luau hint shows the Ubuntu install commands only on Linux/WSL, points macOS at
  the releases page without a command, and keeps the Windows zip hint separate. The Linux/WSL
  hint now downloads the CI-pinned Luau 0.748 Ubuntu zip and checks the same SHA-256 before
  unzipping, instead of following `releases/latest`.
- WSL 2 (Ubuntu) was tested manually with the TestPyPI 0.2.1 wheel and Luau 0.748: the vulnerable
  example confirmed L001 (`2001 -> 1000002001`), `--fail-on-confirmed` returned exit 2, and the
  fixed example printed `No exploit confirmed`. This is one distro on one machine, not a claim
  about WSL 1, other distros, or macOS.
- `MEASURED_AS_OF`, the scanner footer, `pyproject.toml`, `engine_version` and this changelog now
  agree on 0.2.2.
- Release plumbing: `pyproject.toml` links Source and Issues back to the repository; the publish
  workflow is manual-only (no release trigger) and checks the sdist contents; `SECURITY.md`
  points reporters at GitHub private vulnerability reporting.

## 0.2.1 (TestPyPI dry run only)

TestPyPI-only build; superseded by 0.2.2 before the first real release.

- Windows: `onyx scan` works on native Windows (maintainer-tested; CI will re-check Python 3.12).
  `onyx verify` now fails closed with a clear "not supported on Windows, use WSL" message instead
  of crashing inside `preexec_fn`. The POSIX CPU, memory and file-size limits are not silently
  dropped.
- A Windows CI job scans both shipped examples and asserts that `verify` refuses safely with
  Luau present; an Ubuntu CI job installs Luau and proves `verify` confirms the vulnerable example
  (exit 0, and exit 2 with `--fail-on-confirmed`) while the fixed example is not confirmed. The
  missing-Luau hint now shows only the current platform's install line.
- `MEASURED_AS_OF`, the scanner footer, `pyproject.toml` and this changelog now agree on 0.2.1.

## 0.2.0 (TestPyPI dry run only)

TestPyPI-only build; superseded by 0.2.1 before the first real release.

- Static scan for client-controlled writes in Roblox XML place and model files, with a rule id on
  every finding.
- `onyx verify` executes a handler under a mock of the documented Roblox API and records what it
  can and cannot confirm, including the moves that made the finding reproducible.
- `onyx baseline` records accepted findings so a later scan can fail only on new ones.
- Measured precision labels with the checked count and a 95% interval; a rule with too few
  checked findings prints `underpowered — N checked`, and a rule with none prints
  `no measured rate`.
- `--prompt` turns a finding into a paste-ready fix prompt, and `onyx rules` lists rule ids and
  what each one catches.
- Two example places ship with the repository: one vulnerable, one fixed.
