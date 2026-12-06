"""Machine-facing renderers: GitHub workflow annotations, SARIF 2.1.0, unresolved summary.

All three render text that comes from the scanned place file, which is untrusted input.
A finding title or snippet is attacker-controlled in a file received from someone else, so
every line emitted here is escaped to the letter of GitHub's workflow-command rules before
it can become a command. Annotation counts are capped because GitHub limits how many one
step may emit (about 10); the rest are summarized in one notice instead of being dropped
silently. The SARIF document is plain JSON; escaping there is JSON's own.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from .baseline import fingerprint as _baseline_fingerprint
from .finding_help import check_for as _check_for

#: GitHub's documented practical limit per step (error + warning). Above it, the run keeps
#: only the first N annotations and adds one notice that says how many were not emitted.
MAX_ANNOTATIONS = 10


def public_path(path: str | Path, *, base: str | Path | None = None) -> str:
    """A path safe to print in JSON, annotations, reports, or terminal output.

    The scanner is often run from a directory the user does not want named in a bug
    report or a committed baseline. Absolute paths inside the working tree become
    repository-relative POSIX paths; anything outside the tree keeps only its basename.
    Relative input is preserved (normalized to forward slashes).
    """
    raw = str(path)
    p = Path(raw)
    if not p.is_absolute():
        return raw.replace("\\", "/") or raw
    root = Path(base) if base is not None else Path.cwd()
    try:
        rel = p.resolve().relative_to(root.resolve())
        return rel.as_posix()
    except (OSError, ValueError):
        return p.name


def check_text(finding: dict) -> str:
    """The one human-facing check sentence for a finding.

    `check` is attached by the CLI's _enrich step; raw report callers and library users
    get the same text from finding_help. Keeping this in one function is why the human
    output, annotations and SARIF cannot drift apart.
    """
    value = finding.get("check")
    if value is None:
        value = _check_for(str(finding.get("rule_id") or ""))
    return str(value or "").strip()


def count(n: int, singular: str, plural: str | None = None) -> str:
    """`1 script`, `2 scripts`, `0 scripts` — one spelling rule for every CLI line."""
    word = singular if n == 1 else (plural if plural is not None else singular + "s")
    return f"{n} {word}"


def escape_workflow_data(value: str) -> str:
    """Escape a workflow-command *message/title* value (GitHub's data escaping)."""
    return (str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))


def escape_workflow_property(value: str) -> str:
    """Escape a workflow-command *property* value: data escapes plus `:` and `,`."""
    return (escape_workflow_data(value).replace(":", "%3A").replace(",", "%2C"))


def _repo_relative(path: str) -> str:
    """Normalize a source path to the form GitHub annotations require.

    A `file=` property must be relative to the repository root and use forward slashes on
    every host: a Windows backslash or an absolute path produces an annotation attached
    to nothing. Paths that cannot be expressed relative to the working directory (for
    example a file in /tmp) return "" — omitting the property is better than emitting a
    pointer no runner can resolve.
    """
    if not path:
        return ""
    posix = str(path).replace("\\", "/")
    if posix.startswith("./"):
        posix = posix[2:]
    if posix.startswith("/") or posix.startswith("../") or posix == "..":
        try:
            relative = os.path.relpath(os.path.abspath(path), os.getcwd())
        except ValueError:
            return ""
        posix = relative.replace("\\", "/")
        if posix.startswith("../") or posix == ".." or posix.startswith("/"):
            return ""
    return posix


def _annotation_file(finding: dict, report: dict, input_path: str) -> str:
    """The repo-relative file to point at, or "" when the input has no per-file source.

    Rojo inputs carry a per-instance source path; a lone script is its own file; an XML
    place is one file for every instance, and its own line numbers do not correspond to
    the source lines, so no file property is emitted there rather than a wrong pointer.
    """
    sources = report.get("sources") or {}
    path = sources.get(finding.get("path", ""), "")
    if path:
        # Directory and Rojo source paths are relative to the input root, not to the
        # repository root. Prefix the input's own directory so a scan of a nested tree
        # (`repo/src` or `examples/rojo_demo`) points at the real repository file.
        kind = (report.get("input") or {}).get("kind")
        if kind in ("directory", "rojo") and input_path:
            from pathlib import Path as _Path
            base = _Path(input_path)
            if not base.is_dir():
                base = base.parent
            return _repo_relative(str(base / path))
        return _repo_relative(path)
    if (report.get("input") or {}).get("kind") == "script":
        return _repo_relative(input_path)
    return ""


def _annotation_level(finding: dict) -> str | None:
    if finding.get("severity") in ("critical", "high"):
        return "error"
    if finding.get("severity") in ("medium", "low"):
        return "warning"
    return None  # info notes are not annotated


def github_annotations(report: dict, *, input_path: str = "",
                       max_annotations: int = MAX_ANNOTATIONS) -> list[str]:
    """GitHub workflow commands: `::error`/`::warning` for findings, then one summary.

    Ordering is the report's own (severity, path, line), so two runs emit the same lines.
    """
    lines: list[str] = []
    emitted = 0
    skipped = 0
    for finding in report.get("findings", []):
        if finding.get("suppressed"):
            continue
        level = _annotation_level(finding)
        if level is None:
            continue
        if emitted >= max_annotations:
            skipped += 1
            continue
        title = escape_workflow_property(f"{finding['rule_id']} {finding['severity']}")
        file_path = _annotation_file(finding, report, input_path)
        # `check` is the human-facing text attached by _enrich; `fix` is the rule's
        # internal suggestion. One source of truth for the check sentence, and no
        # empty `(check: )` when a rule (e.g. ONYX-S001) has nothing to verify.
        check = check_text(finding)
        body = (f"{finding.get('title', 'finding')} — "
                f"{finding.get('consequence', '')}").strip(" —")
        if check:
            body += f" (check: {check})"
        message = escape_workflow_data(body)
        props = [f"title={title}"]
        if file_path:
            props.append(f"file={escape_workflow_property(file_path)}")
            props.append(f"line={int(finding.get('line', 1))}")
        lines.append(f"::{level} " + ",".join(props) + f"::{message}")
        emitted += 1
    if skipped:
        lines.append(f"::notice::" + escape_workflow_data(
            f"{skipped} finding(s) not annotated: GitHub caps annotations at "
            f"{max_annotations} per step. The full set is in the scan report; no finding "
            f"was dropped from it."
        ))
    return lines


_SEVERITY_TO_SARIF = {"critical": "error", "high": "error", "medium": "warning",
                      "low": "warning", "info": "note"}


def _fingerprint(finding: dict) -> str:
    """The same identity the baseline uses: rule + instance path + normalized snippet.

    It survives line shifts and edits above the finding — the code-scanning "new alert"
    trigger this exists to avoid — and stays put as long as the offending code shape and
    the instance path do. It does **not** survive a rename or a move: the path changes,
    and by the baseline's own definition that is a new identity. Claiming otherwise would
    make repeated scans of a renaming project look quieter than they are.
    """
    return _baseline_fingerprint(finding)


def sarif_document(report: dict, *, input_path: str = "") -> dict:
    """SARIF 2.1.0 with one rule descriptor per rule id and one result per finding.

    Nothing here claims free hosting: generating this file is local and free, and the
    README says exactly where uploading it starts to cost money.
    """
    findings = report.get("findings", [])
    by_rule: dict[str, dict] = {}
    for finding in findings:
        rule_id = finding["rule_id"]
        by_rule.setdefault(rule_id, {
            "id": rule_id,
            "name": finding.get("title", rule_id),
            "shortDescription": {"text": finding.get("title", rule_id)},
            "helpUri": ("https://github.com/onyxstaticrbx/onyx-scan#"
                        + rule_id.lower().replace("onyx-", "rule-")),
            "defaultConfiguration": {"level": _SEVERITY_TO_SARIF.get(
                finding.get("severity"), "note")},
        })

    results: list[dict] = []
    for finding in findings:
        file_path = _annotation_file(finding, report, input_path)
        location_uri = file_path or finding.get("path", "game")
        results.append({
            "ruleId": finding["rule_id"],
            "ruleIndex": 0,  # corrected below by rule order
            "level": _SEVERITY_TO_SARIF.get(finding.get("severity"), "note"),
            "message": {"text": f"{finding.get('title', '')} — "
                                f"{finding.get('consequence', '')}".strip(" —")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": location_uri},
                "region": {"startLine": max(1, int(finding.get("line", 1)))},
            }}],
            "partialFingerprints": {"onyxScan/v1": _fingerprint(finding)},
            "properties": {
                "severity": finding.get("severity"),
                **({"check": check_text(finding)} if check_text(finding) else {}),
                "confidence": finding.get("confidence", ""),
                "measured": bool(finding.get("measured", True)),
                "suppressed": bool(finding.get("suppressed")),
            },
        })
    rules = [by_rule[key] for key in sorted(by_rule)]
    order = {rule["id"]: i for i, rule in enumerate(rules)}
    for result in results:
        result["ruleIndex"] = order.get(result["ruleId"], 0)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "onyx-scan",
                "version": (report.get("engine_version") or ""),
                "informationUri": "https://github.com/onyxstaticrbx/onyx-scan",
                "rules": rules,
            }},
            "results": results,
            # No invocations/taxa: nothing here was executed, and saying otherwise would
            # turn a static finding into a false positive-proof claim.
        }],
    }


def sarif_text(report: dict, *, input_path: str = "") -> str:
    return json.dumps(sarif_document(report, input_path=input_path), indent=2,
                      sort_keys=True) + "\n"


# --- workflow-command neutralisation -------------------------------------------
# GitHub Actions reads *any* stdout/stderr line that starts with `::` as a command,
# after trimming leading whitespace. Finding text is untrusted, so a place file can
# otherwise forge e.g. `::set-output` or `::error::` from inside a string literal. The
# escaped annotation format is deliberate output; everything else that reaches a runner's
# stream is neutralised here when GITHUB_ACTIONS is set.

_NOTE = "[file text] "
_ORIGINAL_STREAMS: dict[str, object] = {}


def _neutralize_line(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("::"):
        return line[: len(line) - len(stripped)] + _NOTE + stripped
    return line


class WorkflowSafeStream:
    """A text stream that stops `::` at the start of any line from being a command."""

    def __init__(self, stream) -> None:
        self._stream = stream
        self._pending = ""

    def write(self, text: str) -> None:
        self._pending += str(text)
        while "\n" in self._pending:
            line, _, self._pending = self._pending.partition("\n")
            self._stream.write(_neutralize_line(line) + "\n")

    def flush(self) -> None:
        if self._pending:
            line, self._pending = self._pending, ""
            self._stream.write(_neutralize_line(line))
        self._stream.flush()

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def install_workflow_safe_streams() -> bool:
    """Wrap stdout/stderr once, only inside a runner. Returns whether it wrapped."""
    if not os.environ.get("GITHUB_ACTIONS"):
        return False
    if _ORIGINAL_STREAMS.get("stdout") is not None:
        return False
    _ORIGINAL_STREAMS["stdout"] = sys.stdout
    _ORIGINAL_STREAMS["stderr"] = sys.stderr
    sys.stdout = WorkflowSafeStream(sys.stdout)
    sys.stderr = WorkflowSafeStream(sys.stderr)
    return True


def emit_workflow_commands(lines: list[str]) -> None:
    """Write real annotations past the neutraliser: they are the scanner's own commands."""
    stream = _ORIGINAL_STREAMS.get("stdout") or sys.stdout
    for line in lines:
        stream.write(line + "\n")


#: One-line reason per unresolved require shape. Not guessed: these shapes were the top
#: unresolved counts on the 0.3.0 sweep of 506 real places.
_PATTERN_REASON = {
    "local alias": "alias bound earlier in the same script is needed; one-hop only today",
    "local alias:WaitForChild": "one-hop only today; the waited location is another script",
    "game": "long game.* chain crosses scripts; one-hop only today",
    "numeric id": "asset id points outside the place",
    "string id": "asset id points outside the place",
}


def _pattern_reason(pattern: str) -> str:
    for key, reason in _PATTERN_REASON.items():
        if pattern.startswith(key):
            return reason
    return "no specific shape rule yet; it is counted, not guessed"


def unresolved_summary(report: dict, *, limit: int = 5) -> list[str]:
    """The "could not trace" section, only when something was unresolved. No prices."""
    coverage = report.get("coverage") or {}
    total = int(coverage.get("require_unresolved") or 0)
    if not total:
        return []
    patterns = coverage.get("require_by_pattern") or {}
    rows = sorted(((name, int(data.get("unresolved") or 0))
                   for name, data in patterns.items()),
                  key=lambda row: (-row[1], row[0]))
    rows = [row for row in rows if row[1] > 0]
    lines = [f"  could not trace {total} require(s):"]
    for name, count in rows[:limit]:
        lines.append(f"    {name} ({count}) — {_pattern_reason(name)}")
    remaining = len(rows) - limit
    if remaining > 0:
        lines.append(f"    …and {remaining} other shape(s); the full table is in --json coverage")
    if not rows:
        lines.append("    (the pattern table is empty; the count is still reported)")
    return lines
