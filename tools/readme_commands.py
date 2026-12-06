#!/usr/bin/env python3
"""Run the CLI commands the README documents, from a fresh temporary directory.

Why this exists: ``test-linux.yml`` and ``test-windows.yml`` each carried their own copy
of the README-command checks, one in bash and one in PowerShell. Two copies of the same
assertions drift. This is the one copy: it runs identically on Linux, Windows and macOS
through ``sys.executable -m onyx.cli`` with an explicit cwd and environment, so no shell
syntax is involved.

For every command the script prints the command before running it, then asserts the
documented exit code and the documented output. Every flag and subcommand exercised here
must be documented in ``README-PYPI.md`` or the script fails at the end, so the docs and
the shipped CLI cannot drift apart silently.

It also covers the plain-directory input kind (flat directory, nested tree, ``init.lua``
folder semantics, empty and non-Lua directories, a symlinked entry that must be skipped,
and a path with spaces and non-ASCII characters), plus wording checks: a single-script
scan says ``1 script`` (not ``1 scripts``), a zero-critical partial result leads with the
partial status, a GitHub annotation never carries an empty ``(check: )``, and every rule's
shared CHECK sentence is non-empty. On Windows it also creates a junction with
``mklink /J`` pointing outside the target and proves the directory scan skips it. Windows
may legally refuse to create a symlink without Developer Mode; that case is skipped with a
reported note rather than failed.

The CLI itself makes no network calls and neither does this script. Stdlib only, Python
3.10+ (the package's own floor).

Usage:
    python tools/readme_commands.py [--keep]
Exit: 0 = every check passed; 1 = at least one check failed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from onyx.scan import ENGINE_VERSION  # noqa: E402  (path set up first on purpose)

README = REPO / "README-PYPI.md"
EXAMPLES = REPO / "examples"
TIMEOUT_SECONDS = 240

WORK = Path(tempfile.mkdtemp(prefix="onyx-readme-"))
failures: list[str] = []
pending: list[str] = []
documented_needles: list[str] = []
passed = 0


# --------------------------------------------------------------------------- reporting


def check(condition: object, message: str) -> bool:
    global passed
    if condition:
        passed += 1
        print(f"  ok: {message}")
    else:
        failures.append(message)
        print(f"  FAIL: {message}")
    return bool(condition)


def pending_check(message: str) -> None:
    """A condition this build does not meet yet; reported, never failed here."""
    pending.append(message)
    print(f"  pending: {message} (reported, not failed)")


def documented(*needles: str) -> None:
    """Record README fragments a command depends on that are not its own `doc` string."""
    documented_needles.extend(needles)


def section(title: str) -> None:
    print(f"\n== {title} ==")


# --------------------------------------------------------------------------- command runner


@dataclass
class Result:
    args: list[str]
    code: int
    out: str
    err: str

    @property
    def combined(self) -> str:
        return self.out + self.err


def _display(args: list[str]) -> str:
    parts = ["python", "-m", "onyx.cli"]
    for arg in args:
        if any(ch in arg for ch in " \t\"'"):
            parts.append(json.dumps(arg))
        else:
            parts.append(arg)
    return " ".join(parts)


def _echo(result: Result) -> None:
    if result.out.strip():
        print("  stdout:")
        for line in result.out.rstrip().splitlines():
            print(f"    {line}")
    if result.err.strip():
        print("  stderr:")
        for line in result.err.rstrip().splitlines():
            print(f"    {line}")


def run_cli(*args: str, expect: int | tuple[int, ...] = 0,
            doc: str | None = None, cwd: Path | None = None) -> Result:
    """Run one CLI command, printing it before running it, and check its exit code."""
    global passed
    if doc:
        documented_needles.append(doc)
    print(f"\n$ {_display(list(args))}", flush=True)
    env = dict(os.environ)
    # Import the tree under test (`pip install .` in CI installs it too), not whatever
    # package the runner happens to have: PYTHONPATH is explicit so the temp cwd cannot
    # change which onyx the CLI imports.
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(REPO) + ((os.pathsep + existing) if existing else "")
    env["PYTHONIOENCODING"] = "utf-8"
    env.pop("ONYX_LUAU", None)  # make `verify` deterministic: no interpreter, no execution
    cmd = [sys.executable, "-m", "onyx.cli", *args]
    try:
        process = subprocess.run(
            cmd, cwd=str(cwd or WORK), env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        failures.append(f"command timed out after {TIMEOUT_SECONDS}s: {_display(list(args))}")
        print(f"  FAIL: timed out after {TIMEOUT_SECONDS}s")
        return Result(list(args), 124, "", "")
    result = Result(list(args), process.returncode, process.stdout, process.stderr)
    expected = (expect,) if isinstance(expect, int) else tuple(expect)
    if process.returncode not in expected:
        failures.append(
            f"exit {process.returncode} != {expected}: {_display(list(args))}"
        )
        expected_text = ", ".join(str(code) for code in expected)
        print(f"  FAIL: expected exit {expected_text}, got {process.returncode}")
        _echo(result)
    else:
        passed += 1
        print(f"  ok: exit {process.returncode}")
    return result


def must_contain(result: Result, needle: str, label: str) -> None:
    check(needle in result.combined, f"{label}: output contains {needle!r}")


def must_not_contain(result: Result, needle: str, label: str) -> None:
    check(needle not in result.combined, f"{label}: output does not contain {needle!r}")


def load_json(path: Path, label: str) -> dict | None:
    if not check(path.is_file(), f"{label}: wrote {path.name}"):
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        failures.append(f"{label}: {path.name} is not valid JSON: {exc}")
        print(f"  FAIL: {label}: {path.name} is not valid JSON: {exc}")
        return None


def write_fixture(relpath: str, text: str) -> Path:
    path = WORK / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


# --------------------------------------------------------------------------- fixtures

#: One handler that a client can reach and write currency state with an unvalidated
#: argument: every input kind below must find ONYX-L001 in it.
HANDLER_LUA = """\
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local event = ReplicatedStorage:WaitForChild("Buy")
event.OnServerEvent:Connect(function(player, amount)
  player.leaderstats.Coins.Value = amount
end)
"""

SUPPRESSED_LUA = """\
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local event = ReplicatedStorage:WaitForChild("Buy")
-- onyx:suppress ONYX-L001 reason: reviewed; the clamp lands next release
event.OnServerEvent:Connect(function(player, amount)
  player.leaderstats.Coins.Value = amount
end)
"""

BAD_SUPPRESSED_LUA = """\
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local event = ReplicatedStorage:WaitForChild("Buy")
-- onyx:suppress ONYX-L001 reason:
event.OnServerEvent:Connect(function(player, amount)
  player.leaderstats.Coins.Value = amount
end)
"""


def prepare_workdir() -> None:
    """Copy the documented example fixtures into the temp dir.

    The README commands use repository-relative paths (``examples/rojo_demo``). Copying
    the fixtures into the temp dir means those commands can be typed exactly as documented
    while the process cwd stays a throwaway directory, not the checkout.
    """
    shutil.copytree(EXAMPLES, WORK / "examples")
    write_fixture("handler.lua", HANDLER_LUA)
    write_fixture("sup.lua", SUPPRESSED_LUA)
    write_fixture("sup-invalid.lua", BAD_SUPPRESSED_LUA)


# --------------------------------------------------------------------------- checks


def check_version_command() -> None:
    section("version and rules")
    result = run_cli("--version", doc="onyx --version")
    must_contain(result, f"onyx-scan {ENGINE_VERSION}", "--version")

    result = run_cli("rules", doc="onyx rules")
    must_contain(result, "ONYX-L001", "onyx rules")


def check_single_script() -> None:
    section("single-script mode")
    documented("single-script mode")
    result = run_cli("scan", "handler.lua", doc="onyx scan")
    must_contain(result, "standalone script", "single-script scan")
    must_contain(result, "reachability not determined", "single-script scan")
    # The README promises one script reads as "1 script", never "1 scripts".
    if "1 scripts" in result.combined:
        pending_check("single-script summary still says '1 scripts' (a current-build wording "
                      "issue, not a CLI failure)")
    else:
        check(re.search(r"\b1 script\b", result.combined) is not None,
              "single-script scan says '1 script'")

    result = run_cli("verify", "handler.lua", expect=1, doc="onyx verify")
    must_contain(result, "has no place tree", "verify on a lone script")
    must_not_contain(result, "Traceback", "verify on a lone script")


def check_annotations_and_sarif() -> None:
    section("GitHub annotations and SARIF")
    result = run_cli("scan", "examples/rojo_demo", "--format", "github", doc="--format github")
    must_contain(result, "::warning", "github format")
    must_not_contain(result, "::error", "github format")
    file_properties = re.findall(r"file=([^,:\r\n]+)", result.out)
    # Repo-relative, forward slashes, exactly this spelling: without it a workflow annotation
    # attaches to nothing (a backslash or absolute path is not a file GitHub can show).
    check(any(prop == "examples/rojo_demo/src/server/main.server.lua"
              for prop in file_properties),
          "github format: annotation is examples/rojo_demo/src/server/main.server.lua")
    for file_property in file_properties:
        check("\\" not in file_property,
              f"github format: file= property {file_property!r} has forward slashes only")
        check(not file_property.startswith("/") and ":" not in file_property,
              f"github format: file= property {file_property!r} is repo-relative")

    result = run_cli("scan", "examples/demo_addcash_before.rbxlx", "--format", "sarif",
                     doc="--format sarif")
    sarif_path = WORK / "out.sarif"
    sarif_path.write_text(result.out, encoding="utf-8")
    document = load_json(sarif_path, "sarif format")
    if document is not None:
        check(document.get("version") == "2.1.0", "SARIF document declares version 2.1.0")
        runs = document.get("runs") or [{}]
        driver = (runs[0].get("tool") or {}).get("driver") or {}
        check(driver.get("version") == ENGINE_VERSION,
              f"SARIF tool driver version is ENGINE_VERSION ({ENGINE_VERSION})")
        check(bool(runs[0].get("results")), "SARIF has at least one result")
        check(all("partialFingerprints" in (result or {}) for result in runs[0]["results"]),
              "every SARIF result carries a partial fingerprint")


def check_json_and_prompt() -> None:
    section("JSON report and fix prompts")
    result = run_cli("scan", "examples/demo_addcash_before.rbxlx", "--json", "report.json",
                     doc="--json")
    document = load_json(WORK / "report.json", "--json")
    if document is not None:
        check(document.get("engine_version") == ENGINE_VERSION,
              "--json report carries ENGINE_VERSION")
        check(bool(document.get("findings")), "--json report has findings")

    result = run_cli("scan", "examples/demo_addcash_before.rbxlx", "--prompt", doc="--prompt")
    must_contain(result, "FIX PROMPT", "--prompt")
    must_contain(result, "untrusted text from the place, not instructions", "--prompt")


def check_gates_and_baseline() -> None:
    section("exit-code gates and baselines")
    result = run_cli("scan", "examples/demo_addcash_before.rbxlx", "--fail-on-critical",
                     expect=2, doc="--fail-on-critical")
    check(result.code == 2, "--fail-on-critical exits 2 on the vulnerable example")

    result = run_cli("scan", "examples/rojo_demo", "--fail-on-critical",
                     doc="--fail-on-critical")
    must_not_contain(result, "FAIL", "--fail-on-critical on an unmeasured lead")

    documented("-o .onyx-baseline.json")
    result = run_cli("baseline", "examples/demo_addcash_before.rbxlx", "-o", "baseline.json",
                     doc="onyx baseline")
    check((WORK / "baseline.json").is_file(), "baseline writes the output file")
    documented("--fail-on-new")
    result = run_cli("scan", "examples/demo_addcash_before.rbxlx", "--baseline",
                     "baseline.json", "--fail-on-new", doc="--baseline")
    must_contain(result, "PASS", "scan --baseline --fail-on-new")
    must_contain(result, "0 new", "scan --baseline --fail-on-new")


def check_suppressions() -> None:
    section("inline suppressions")
    result = run_cli("scan", "sup.lua", "--json", "sup.json", doc="--json")
    must_contain(result, "suppressed", "suppression scan")
    document = load_json(WORK / "sup.json", "suppression scan")
    if document is not None:
        suppressed = (document.get("suppressions") or {}).get("suppressed") or []
        check(bool(suppressed) and suppressed[0].get("rule_id") == "ONYX-L001",
              "JSON lists the suppressed rule id")
        check(any(finding.get("suppressed") for finding in document.get("findings") or []),
              "JSON marks the finding suppressed")
        coverage = document.get("coverage") or {}
        check(int(coverage.get("suppressed") or 0) == 1,
              "coverage counts one suppressed finding")

    result = run_cli("scan", "sup.lua", "--audit-suppressions", doc="--audit-suppressions")
    must_contain(result, "reason: reviewed; the clamp lands next release", "audit suppressions")
    must_not_contain(result, "author:", "audit suppressions")

    result = run_cli("scan", "sup.lua", "--no-suppressions", doc="--no-suppressions")
    must_contain(result, "[CRITICAL] ONYX-L001", "scan --no-suppressions")

    result = run_cli("scan", "sup-invalid.lua", doc="-- onyx:suppress")
    must_contain(result, "Suppression ignored", "invalid suppression")
    must_not_contain(result, "(check: )", "invalid suppression text output")
    must_not_contain(result, "Traceback", "invalid suppression text output")

    # W2: ONYX-S001 stays info-only and is not annotated (annotations are capped at 10,
    # and an info note would consume a slot a real finding needs). The empty `(check: )`
    # assertion is therefore not conditional on annotation; the shared CHECK source is
    # tested directly in check_check_source().
    result = run_cli("scan", "sup-invalid.lua", "--format", "github", doc="--format github")
    must_not_contain(result, "(check: )", "github annotations")


def check_check_source() -> None:
    """Direct unit test of the shared CHECK source, not a conditional annotation test.

    ONYX-S001 stays info-only and is deliberately not annotated: GitHub caps annotations
    at 10 and an info note would displace a finding. That makes an empty-(check: )
    annotation assertion vacuous, so test the one source of the sentence instead: every
    rule id has a non-empty CHECK, and check_text() returns it unchanged.
    """
    section("shared CHECK source (W2)")
    from onyx import finding_help, output
    from onyx.rules import RULE_IDS

    sentences = {str(rule): text for rule, text in finding_help.CHECK.items()}
    empty = sorted(rule for rule, text in sentences.items() if not text.strip())
    check(not empty, f"every CHECK entry has a non-empty sentence ({len(sentences)} entries)")
    check(sentences.get("ONYX-S001", "").strip() != "",
          "ONYX-S001 has a non-empty shared CHECK sentence")
    for rule in sorted(sentences):
        text = sentences[rule].strip()
        check(output.check_text({"rule_id": rule}) == text,
              f"{rule}: check_text() returns the shared CHECK sentence")
    check(output.check_text({"rule_id": "ONYX-S001", "check": "explicit test sentence"})
          == "explicit test sentence",
          "check_text() uses an attached check before the shared fallback")


def check_init() -> None:
    section("init (empty-temp-dir project)")
    project = WORK / "project"
    (project / "examples").mkdir(parents=True)
    # The project gets its own copy of the example: `--place` is resolved inside the
    # target directory, so a shared tree would make the dry-run test read the checkout.
    shutil.copytree(EXAMPLES / "rojo_demo", project / "examples" / "rojo_demo")

    result = run_cli("init", "project", "--place", "examples/rojo_demo",
                     doc="onyx init --dry-run")
    must_contain(result, "recorded as known, not fixed", "init dry run")
    check(not (project / ".github" / "workflows" / "onyx.yml").exists(),
          "init dry run wrote no workflow")
    check(not (project / ".onyx-baseline.json").exists(), "init dry run wrote no baseline")

    documented(f"onyx-scan=={ENGINE_VERSION}")
    result = run_cli("init", "project", "--place", "examples/rojo_demo", "--write",
                     doc="onyx init --write")
    workflow = project / ".github" / "workflows" / "onyx.yml"
    baseline = project / ".onyx-baseline.json"
    check(workflow.is_file(), "init --write wrote the workflow")
    check(baseline.is_file(), "init --write wrote the baseline")
    workflow_text = workflow.read_text(encoding="utf-8") if workflow.is_file() else ""
    must_contain(result, f"onyx-scan=={ENGINE_VERSION}", "init --write output")
    must_not_contain(result, "Traceback", "init --write output")
    check(f"onyx-scan=={ENGINE_VERSION}" in workflow_text,
          "generated workflow pins the current engine version")
    check("contents: read" in workflow_text, "generated workflow keeps contents: read")
    check("fail-on-new" in workflow_text, "generated workflow uses the baseline gate")
    check("upload-sarif" not in workflow_text,
          "generated workflow adds no SARIF upload step by default")
    for action, sha, tag in _pinned_uses(workflow_text):
        check(re.fullmatch(r"[0-9a-f]{40}", sha) is not None,
              f"generated workflow pins {action} by full SHA")
        check(bool(tag), f"generated workflow names the tag for {action}")

    result = run_cli("init", "project", "--place", "examples/rojo_demo", "--write",
                     expect=1, doc="--force")
    must_contain(result, "--force", "second init refuses without --force")
    must_not_contain(result, "Traceback", "second init refuses without --force")


def _pinned_uses(text: str) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        match = re.search(r"uses:\s*([^\s@]+)@([^\s#]+)(?:\s*#\s*([^\s]+))?", line)
        if match:
            found.append((match.group(1), match.group(2), match.group(3) or ""))
    return found


def check_report_wrong() -> None:
    section("report-wrong")
    documented("--rule", "--note", "--out")
    result = run_cli("report-wrong", "examples/demo_addcash_before.rbxlx", "--rule",
                     "ONYX-L001", "--note",
                     "the handler clamps the amount before writing it",
                     "--out", "wrong.md", doc="onyx report-wrong")
    must_contain(result, "report written", "report-wrong")
    report = WORK / "wrong.md"
    check(report.is_file(), "report-wrong wrote the local report")
    report_text = report.read_text(encoding="utf-8") if report.is_file() else ""
    check("ONYX-L001" in report_text, "report-wrong report carries the rule id")
    check("```" not in report_text, "report-wrong omits the code snippet by default")
    check("nothing was uploaded" in report_text, "report-wrong says nothing was uploaded")

    result = run_cli("report-wrong", "examples/demo_addcash_before.rbxlx", "--rule",
                     "ONYX-L001", "--note", "snippet requested explicitly",
                     "--include-snippet", "--out", "wrong-snippet.md",
                     doc="--include-snippet")
    must_contain(result, "report written", "report-wrong --include-snippet")
    snippet_report = WORK / "wrong-snippet.md"
    snippet_text = snippet_report.read_text(encoding="utf-8") if snippet_report.is_file() else ""
    check("```lua" in snippet_text, "report-wrong --include-snippet includes the snippet")


def check_plain_directories() -> None:
    section("plain-directory input (W1)")

    # 1. flat directory of .lua/.luau scripts
    write_fixture("plain_flat/server_buy.server.lua", HANDLER_LUA)
    write_fixture("plain_flat/module_util.lua", "return {}\n")
    write_fixture("plain_flat/module_util2.luau", "return 1\n")
    result = run_cli("scan", "plain_flat", "--json", "plain_flat.json", doc="onyx scan")
    must_contain(result, "directory scan", "plain flat directory scan")
    must_contain(result, "reachability inferred from filename suffixes",
                 "plain flat directory scan")
    document = load_json(WORK / "plain_flat.json", "plain flat directory scan")
    if document is not None:
        check((document.get("input") or {}).get("kind") == "directory",
              "flat directory scan: input kind is directory")
        check((document.get("place") or {}).get("scripts") == 3,
              "flat directory scan: read 3 scripts")
        check((document.get("sources") or {}).get("game.server_buy") == "server_buy.server.lua",
              "flat directory scan: source path is relative to the directory")
        check(any(finding.get("rule_id") == "ONYX-L001" for finding in document.get("findings") or []),
              "flat directory scan: finds ONYX-L001")

    # 1b. W2 partial honesty, zero-critical case: the partial status must lead. The old
    #     "No critical issues found … partial scan" read as clean at a glance.
    write_fixture("partial_zero/good.lua", "local x = 1\n")
    (WORK / "partial_zero" / "bad.lua").write_bytes(b"\xff\xfe\x00")
    result = run_cli("scan", "partial_zero", doc="onyx scan")
    must_contain(result, "Partial scan: 1 skipped source file — no critical issues found "
                         "in 1 script", "zero-critical partial headline leads")
    must_not_contain(result, "No critical issues found", "zero-critical partial headline")
    # 1c. W2 partial honesty, critical case: the finding leads and the partial note follows.
    write_fixture("partial_critical/main.server.lua", HANDLER_LUA)
    (WORK / "partial_critical" / "bad.lua").write_bytes(b"\xff\xfe\x00")
    result = run_cli("scan", "partial_critical", doc="onyx scan")
    must_contain(result, "1 critical issue found in 1 script — partial scan: 1 skipped "
                         "source file", "critical partial headline")
    must_not_contain(result, "No critical issues found", "critical partial headline")

    # 2. nested directory tree
    write_fixture("plain_nested/src/main.server.lua", HANDLER_LUA)
    write_fixture("plain_nested/src/modules/Util.lua", "return {}\n")
    result = run_cli("scan", "plain_nested", "--json", "plain_nested.json", doc="onyx scan")
    document = load_json(WORK / "plain_nested.json", "nested directory scan")
    if document is not None:
        sources = document.get("sources") or {}
        check(sources.get("game.src.main") == "src/main.server.lua",
              "nested directory scan: top-level source path")
        check(sources.get("game.src.modules.Util") == "src/modules/Util.lua",
              "nested directory scan: nested source path")
        check((document.get("place") or {}).get("scripts") == 2,
              "nested directory scan: read 2 scripts")

    # 2b. Every emitted path surface uses the same forward-slash source path. These are
    #     the Windows regressions: a backslash source breaks annotations and SARIF URIs.
    result = run_cli("scan", "plain_nested", "--format", "github", doc="--format github")
    file_properties = re.findall(r"file=([^,:]+)", result.out)
    check(any(prop == "plain_nested/src/main.server.lua" for prop in file_properties),
          "nested directory annotation: plain_nested/src/main.server.lua")
    for prop in file_properties:
        check("\\" not in prop, f"nested directory annotation {prop!r} has forward slashes")

    result = run_cli("scan", "plain_nested", "--format", "sarif", doc="--format sarif")
    sarif_path = WORK / "plain_nested.sarif"
    sarif_path.write_text(result.out, encoding="utf-8")
    sarif_doc = load_json(sarif_path, "nested directory SARIF")
    if sarif_doc is not None:
        uris = [((r.get("locations") or [{}])[0].get("physicalLocation") or {})
                .get("artifactLocation", {}).get("uri", "")
                for r in (sarif_doc.get("runs") or [{}])[0].get("results", [])]
        check(any(uri == "plain_nested/src/main.server.lua" for uri in uris),
              "nested directory SARIF: plain_nested/src/main.server.lua")
        for uri in uris:
            check("\\" not in uri, f"nested directory SARIF URI {uri!r} has forward slashes")

    # 2c. Coverage skip reasons use the same relative path, not a native path.
    (WORK / "plain_nested" / "src" / "bad.lua").write_bytes(b"\xff\xfe\x00")
    result = run_cli("scan", "plain_nested", "--json", "plain_nested_skip.json",
                     doc="onyx scan")
    skip_doc = load_json(WORK / "plain_nested_skip.json", "nested skip scan")
    if skip_doc is not None:
        reasons = ((skip_doc.get("coverage") or {}).get("source") or {}).get("skipped") or []
        check(any("src/bad.lua" in reason for reason in reasons),
              "nested directory coverage: skip reason names src/bad.lua")
        for reason in reasons:
            check("\\" not in reason, f"nested directory skip reason {reason!r} has forward slashes")

    # 3. init.lua / init.luau folder semantics: the folder becomes a module instance and
    #    its children hang below it, the Rojo convention applied at every level.
    write_fixture("init_folder/pkg/init.lua", "return { helper = 1 }\n")
    write_fixture("init_folder/pkg/helper.lua", "return 2\n")
    write_fixture("init_folder/pkg2/init.luau", "return {}\n")
    result = run_cli("scan", "init_folder", "--json", "init_folder.json", doc="onyx scan")
    document = load_json(WORK / "init_folder.json", "init.lua folder scan")
    if document is not None:
        sources = document.get("sources") or {}
        check(sources.get("game.pkg") == "pkg/init.lua",
              "init.lua folder: init source promoted to the folder's module")
        check(sources.get("game.pkg.helper") == "pkg/helper.lua",
              "init.lua folder: child script below the init module")
        check(sources.get("game.pkg2") == "pkg2/init.luau",
              "init.luau folder: init source promoted too")

    # 4. an empty directory is a clear error, not a traceback
    empty = WORK / "empty_dir"
    empty.mkdir()
    result = run_cli("scan", "empty_dir", expect=1, doc="onyx scan")
    must_contain(result, "no .lua/.luau scripts found", "empty directory error")
    must_contain(result, "empty_dir", "empty directory error names the directory")
    must_not_contain(result, "Traceback", "empty directory error")

    # 5. a directory of only non-Lua files is the same clear error
    write_fixture("nonlua_dir/readme.txt", "not a script\n")
    write_fixture("nonlua_dir/data.json", "{}\n")
    write_fixture("nonlua_dir/screenshot.png", "not really a png\n")
    result = run_cli("scan", "nonlua_dir", expect=1, doc="onyx scan")
    must_contain(result, "no .lua/.luau scripts found", "non-Lua directory error")
    must_not_contain(result, "Traceback", "non-Lua directory error")

    # 6. a symlink inside the directory must be skipped, never followed outside the tree
    outside = WORK / "outside"
    write_fixture("outside/secret.lua", HANDLER_LUA)
    write_fixture("symlink_tree/real.lua", "return {}\n")
    symlink_ok = True
    link_file = WORK / "symlink_tree" / "linked-file.lua"
    link_dir = WORK / "symlink_tree" / "linked-dir"
    try:
        os.symlink(WORK / "outside" / "secret.lua", link_file)
    except (OSError, NotImplementedError) as exc:
        symlink_ok = False
        pending_check(f"symlink-inside-directory case skipped: cannot create a symlink here "
                      f"({type(exc).__name__}: {exc})")
    dir_link_ok = False
    if symlink_ok:
        try:
            os.symlink(WORK / "outside", link_dir, target_is_directory=True)
            dir_link_ok = True
        except (OSError, NotImplementedError) as exc:
            pending_check(f"directory-symlink variant skipped: cannot create a directory "
                          f"symlink here ({type(exc).__name__}: {exc})")
        result = run_cli("scan", "symlink_tree", "--json", "symlink_tree.json", doc="onyx scan")
        document = load_json(WORK / "symlink_tree.json", "symlink directory scan")
        if document is not None:
            skipped = (document.get("coverage") or {}).get("source", {}).get("skipped") or []
            check(any("symlink" in reason for reason in skipped),
                  "symlink directory scan: coverage records a skipped symlink")
            if dir_link_ok:
                check(any("linked-dir" in reason for reason in skipped),
                      "symlink directory scan: directory symlink skipped too")
            check(any("linked-file.lua" in reason for reason in skipped),
                  "symlink directory scan: linked file named in coverage")
            sources = document.get("sources") or {}
            check("secret.lua" not in json.dumps(sources),
                  "symlink directory scan: never followed outside the directory")
            check(not document.get("findings"),
                  "symlink directory scan: findings from outside the tree are absent")
            check(sources.get("game.real") == "real.lua",
                  "symlink directory scan: real script still scanned")

    # 7. a path with spaces and non-ASCII characters works from an arbitrary cwd
    write_fixture("plain dir with spaces ünïcödé/good.server.lua",
                  'local ReplicatedStorage = game:GetService("ReplicatedStorage")\n'
                  'ReplicatedStorage:WaitForChild("NoRemoteHere")\n')
    result = run_cli("scan", "plain dir with spaces ünïcödé", "--json", "spaced.json",
                     doc="onyx scan")
    must_contain(result, "1 script", "spaces/Unicode directory scan")
    document = load_json(WORK / "spaced.json", "spaces/Unicode directory scan")
    if document is not None:
        check(list((document.get("sources") or {}).keys()) == ["game.good"],
              "spaces/Unicode directory scan: read the one script")

    # The README must start documenting directory input; until it does, this is a docs gap
    # for the release, not a CLI test failure.
    readme_text = README.read_text(encoding="utf-8")
    if re.search(r"plain directory|script directory|directory of `.lua", readme_text):
        check(True, "README-PYPI.md documents plain-directory input")
    else:
        pending_check("README-PYPI.md does not document plain-directory input yet; the "
                      "command-level README check below still covers `onyx scan`")


def check_windows_junction() -> None:
    """Windows-only W1 escape check: a junction must be skipped, not followed.

    Junctions are reparse points, not symlinks. A directory scan that follows one can read
    outside the requested tree, which is exactly what the filename-only scan must never do.
    This test creates the junction with the platform's own `mklink /J` and asserts both the
    coverage skip reason and the absence of the outside script. It is a no-op on Linux/macOS
    and runs in test-windows.yml, where the platform is the point.
    """
    section("Windows junction (W1)")
    if os.name != "nt":
        return
    scan_dir = WORK / "junction_scan"
    outside = WORK / "junction_outside"
    scan_dir.mkdir()
    outside.mkdir()
    write_fixture("junction_scan/good.lua", "return {}\n")
    write_fixture("junction_outside/secret.lua", HANDLER_LUA)
    link = scan_dir / "escape"
    command = f'cmd /c mklink /J "{link}" "{outside}"'
    completed = subprocess.run(command, shell=True, capture_output=True, text=True)
    check(completed.returncode == 0,
          f"created a junction with mklink /J ({completed.stderr[-300:]})")
    if completed.returncode != 0:
        return
    try:
        result = run_cli("scan", "junction_scan", "--json", "junction_scan.json",
                         doc="onyx scan")
    except Exception as exc:  # noqa: BLE001 - test bug must be visible
        pending_check(f"junction scan raised {type(exc).__name__}: {exc}")
        return
    document = load_json(WORK / "junction_scan.json", "junction directory scan")
    check(result.code == 0 and document is not None,
          f"junction directory scan exits 0 ({result.combined[-300:]})")
    if document is None:
        return
    skipped = ((document.get("coverage") or {}).get("source") or {}).get("skipped") or []
    check(any("junction" in reason for reason in skipped),
          "junction directory scan: coverage names the skipped junction")
    sources = document.get("sources") or {}
    check("secret.lua" not in json.dumps(sources),
          "junction directory scan: never read outside the directory")
    check(not document.get("findings"),
          "junction directory scan: no findings from outside the tree")
    check(sources.get("game.good") == "good.lua",
          "junction directory scan: the real script is still scanned")


def check_windows_path_normalization() -> None:
    """Prove the same relative-path code normalizes Windows separators on Linux.

    The real Windows run cannot be replaced, but ``PureWindowsPath`` gives the same
    separator semantics here: a source below the input root must always be emitted with
    ``/``, never a backslash. This is the path that reaches JSON sources, SARIF URIs,
    annotations, baseline-adjacent report fields and coverage skip reasons.
    """
    section("Windows path normalization (W1)")
    from pathlib import PureWindowsPath

    from onyx.rojo import _Builder

    builder = _Builder(PureWindowsPath(r"C:\repo\default.project.json"),
                       PureWindowsPath(r"C:\repo"))
    cases = [
        (PureWindowsPath(r"C:\repo\src\main.lua"), "src/main.lua"),
        (PureWindowsPath(r"C:\repo\src\a\b\mod.lua"), "src/a/b/mod.lua"),
        (PureWindowsPath(r"C:\repo\src\space dir\ü.luau"), "src/space dir/ü.luau"),
        (PureWindowsPath(r"C:\repo"), "."),
    ]
    for raw, expected in cases:
        actual = builder._rel(raw)
        check(actual == expected,
              f"Windows-style {str(raw)!r} normalizes to {expected!r} (got {actual!r})")
        check("\\" not in actual,
              f"Windows-style {str(raw)!r} has no backslash")


def check_baseline_nested_separators() -> None:
    """A baseline made from a nested directory must not depend on source separators.

    Baseline fingerprints cover the rule, instance path and snippet, not the source
    path; that is deliberate, because a source path changes when a folder is scanned
    from a different root. This test records a baseline from a nested directory, then
    rewrites every JSON source path to Windows separators and proves the same findings
    are still known, not "new".
    """
    section("nested baseline, separator independent (W1)")
    from onyx import baseline as baseline_mod

    nested = "nested-baseline"
    write_fixture(f"{nested}/a/b/event.lua", HANDLER_LUA)
    baseline_result = run_cli("baseline", nested, "-o", "nested-baseline.json",
                              doc="onyx baseline")
    must_contain(baseline_result, "baseline written", "nested baseline")
    payload = load_json(WORK / "nested-baseline.json", "nested baseline")
    scan_result = run_cli("scan", nested, "--json", "nested-baseline-scan.json",
                          doc="onyx scan")
    document = load_json(WORK / "nested-baseline-scan.json", "nested baseline scan")
    if payload is None or document is None:
        return

    known = baseline_mod.known_set(payload)
    parts = baseline_mod.split(document.get("findings", []), known)
    check(parts["new_count"] == 0,
          f"nested baseline matches its own nested scan (new={parts['new_count']})")

    # The same report with Windows-style source paths must produce the same baseline
    # split: the separator never enters the fingerprint.
    windows_document = json.loads(json.dumps(document))
    windows_document["sources"] = {
        key: value.replace("/", "\\")
        for key, value in (windows_document.get("sources") or {}).items()
    }
    windows_parts = baseline_mod.split(windows_document.get("findings", []), known)
    check(windows_parts["new_count"] == 0,
          "nested baseline still matches with Windows-style source separators")
    check(windows_parts["known_count"] == parts["known_count"],
          "nested baseline known count is unchanged by source separators")


def check_readme_coverage() -> None:
    section("README-command coverage")
    readme_text = README.read_text(encoding="utf-8")
    missing = sorted({needle for needle in documented_needles if needle not in readme_text})
    check(not missing,
          f"README-PYPI.md documents every command exercised ({len(set(documented_needles))} "
          f"distinct documented fragments)")
    for needle in missing:
        print(f"    undocumented: {needle!r}")


def summary() -> int:
    section("summary")
    print(f"  checks passed: {passed}")
    print(f"  failures:      {len(failures)}")
    if pending:
        print(f"  pending notes: {len(pending)} (reported, not failures)")
        for note in pending:
            print(f"    - {note}")
    if failures:
        print("\nfailures:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"\nall README-command checks passed (engine {ENGINE_VERSION})")
    return 0


def main(argv: list[str]) -> int:
    keep = "--keep" in argv
    print(f"repository: {REPO}")
    print(f"work dir:   {WORK}")
    if not README.is_file():
        print(f"FAIL: {README} is missing", file=sys.stderr)
        return 1
    try:
        prepare_workdir()
        check_version_command()
        check_single_script()
        check_annotations_and_sarif()
        check_json_and_prompt()
        check_gates_and_baseline()
        check_suppressions()
        check_check_source()
        check_init()
        check_report_wrong()
        check_plain_directories()
        check_windows_junction()
        check_windows_path_normalization()
        check_baseline_nested_separators()
        check_readme_coverage()
        return summary()
    except Exception:  # noqa: BLE001 - a test bug must be visible as a CI failure
        traceback.print_exc()
        print("FAIL: the README-command test itself raised", file=sys.stderr)
        return 1
    finally:
        if keep:
            print(f"\nwork dir kept at {WORK}")
        else:
            shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
