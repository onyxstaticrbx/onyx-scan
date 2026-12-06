"""Scan orchestration: place file -> report dict. No model calls, no network."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

from .place import Instance, Place, PlaceParseError, load_place
from .rules import SEVERITY_ORDER, ScanResult, scan_place
from .output import count, public_path

ENGINE = "onyx-static"
ENGINE_VERSION = "0.3.2"

#: A loose script can be scanned without a place file. Its suffix is the only place we can
#: learn a role from, and only when it says so: `handler.server.lua` / `handler.client.lua`.
SCRIPT_SUFFIXES = (".lua", ".luau")
SCRIPT_ROLE_NOTE = (
    "A standalone script has no place tree: whether it runs on the server or client, and "
    "which remotes are client-reachable, is not assessed. Unresolved `require` calls still "
    "count as unresolved."
)
DIRECTORY_NOTE = (
    "A directory scan has no place tree: classes and reachability are inferred from the "
    "filename suffixes (.server. is a server script, .client. is a client script, other "
    "files are modules of unknown reachability), and service membership is not guessed. "
    "Unresolved `require` calls still count as unresolved."
)


def is_script_path(path: str | Path) -> bool:
    """True for a lone Luau source file (the single-script input kind)."""
    return Path(str(path)).suffix.lower() in SCRIPT_SUFFIXES


def _script_class_and_role(path: Path) -> tuple[str, str]:
    """(class_name, script_role). Only the filename suffix can assign a role."""
    name = path.name.lower()
    if name.endswith(".server.lua") or name.endswith(".server.luau"):
        return "Script", "server"
    if name.endswith(".client.lua") or name.endswith(".client.luau"):
        return "LocalScript", "client"
    # Unknown role. `Script` is the least surprising class for rules that act on a server
    # handler, but the report says reachability was not determined; it never claims one.
    return "Script", ""



class ScanError(Exception):
    pass


def _replay_id(place: Place, findings: list[dict]) -> str:
    """Identity of a scan: derived from content, never from the local file path.

    The path is deliberately excluded: the same bytes read from a different directory
    must produce the same id, or provenance and evidence links break the moment the file
    moves.
    """
    h = hashlib.sha256()
    for inst in sorted(place.instances, key=lambda i: i.path):
        if inst.is_script:
            source = inst.source or ""
            h.update(f"{inst.path}\x00{inst.class_name}\x00{source}\x00".encode())
    for f in findings:
        h.update(f"{f['rule_id']}:{f['path']}:{f['line']}".encode())
    return h.hexdigest()[:16]


NUMERIC_PLACE = ("instances", "scripts", "client_scripts", "server_scripts", "modules",
                 "remotes", "client_reachable_remotes")
NUMERIC_COVERAGE = ("client_reachable_remotes", "remotes_referenced",
                    "handlers_without_validation", "scripts_scanned", "lines_scanned",
                    "scripts_not_analyzed")
SEVERITIES = ("critical", "high", "medium", "low", "info")
#: A single place scan is bounded so a hostile or enormous project returns a partial,
#: counted report instead of hanging a CI job. CLI may override with --time-budget.
DEFAULT_TIME_BUDGET = 120.0


def combine(reports: list[dict], names: list[str]) -> dict:
    """Merge several place scans into one report for a multi-place engagement.

    Each finding's `path` is prefixed with the file it came from. That is not
    cosmetic: identity (and therefore retest and baseline matching) is derived from
    rule + path + snippet, so two places containing the same line must not collapse
    into one finding.
    """
    if not reports:
        raise ScanError("no reports to combine")
    if len(reports) == 1:
        return reports[0]

    findings: list[dict] = []
    counts = {sev: 0 for sev in SEVERITIES}
    coverage = {key: 0 for key in NUMERIC_COVERAGE}
    place: dict = {"path": count(len(reports), "place"),
                   **{key: 0 for key in NUMERIC_PLACE}}
    for report, name in zip(reports, names, strict=False):
        for finding in report.get("findings", []):
            merged = dict(finding)
            merged["path"] = f"{name}::{finding.get('path', '')}"
            merged["place"] = name
            findings.append(merged)
            counts[merged.get("severity", "info")] = counts.get(merged.get("severity", "info"), 0) + 1
        for key in NUMERIC_COVERAGE:
            coverage[key] += int(report.get("coverage", {}).get(key) or 0)
        for key in NUMERIC_PLACE:
            place[key] += int(report.get("place", {}).get(key) or 0)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 9), f["path"], f["line"]))
    joined = "|".join(str(r.get("replay_id", "")) for r in reports)
    first = reports[0]
    return {
        "replay_id": hashlib.sha256(joined.encode()).hexdigest()[:16],
        "kind": first.get("kind", "scan"),
        "engine": first.get("engine", ""),
        "engine_version": first.get("engine_version", ""),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "language": first.get("language", "luau"),
        "place": place,
        "headline": (f"{count(len(findings), 'finding')} across "
                     f"{count(len(reports), 'place')}: "
                     + ", ".join(f"{n} ({len(r.get('findings', []))})"
                                 for n, r in zip(names, reports, strict=False))),
        "counts": counts,
        "coverage": coverage,
        "findings": findings,
        "provenance": {
            "method": "static analysis",
            "executed": False,
            "note": (
                "Findings describe code patterns. Paths are prefixed with the file they "
                "came from so that identical lines in different places stay distinct. No "
                "finding is marked confirmed until it has been executed."
            ),
            "places": list(names),
        },
    }


def scan_source(source: str, *, class_name: str = "Script",
                path: str = "public/script.luau",
                budget_seconds: float | None = DEFAULT_TIME_BUDGET):
    """Scan one script's text. Used for public-code measurement and for tests.

    A loose file has no place around it, so place-level rules (orphan remotes,
    bindables in ReplicatedStorage) cannot fire and are not reported here.
    """
    from .place import Instance, Place
    from .rules import scan_place

    root = Instance(class_name="DataModel", name="game", path="game")
    inst = Instance(
        class_name=class_name, name=Path(path).stem,
        path=f"game.{class_name}.{Path(path).stem}", source=source,
    )
    inst.parent = root
    root.children.append(inst)
    return scan_place(Place(path=path, root=root, instances=[inst]),
                      budget_seconds=budget_seconds)


def load_input(path: str | Path) -> Place:
    """Load a place file, a Rojo project directory, or a lone .lua/.luau script into one
    Place model.

    The caller should not care which input produced the Place; rules and the emulator
    both see the same instance tree. A loose script gets a one-script tree and no place
    around it, which is exactly what the report then admits: no reachability assessment.
    """
    p = Path(path)
    if p.is_dir():
        from .rojo import is_rojo_project, load_rojo_project, load_script_directory
        try:
            if is_rojo_project(p):
                place = load_rojo_project(p)
                place.input_kind = "rojo"
                return place
            # A project file *above* this directory would require mapping the requested
            # subtree through that project; that is not cheap or testable yet, so a plain
            # directory is loaded as a directory, not guessed into Rojo.
            return load_script_directory(p)
        except PlaceParseError as exc:
            raise ScanError(str(exc)) from exc
    if p.name.endswith(".project.json"):
        from .rojo import load_rojo_project
        try:
            place = load_rojo_project(p)
        except PlaceParseError as exc:
            raise ScanError(str(exc)) from exc
        place.input_kind = "rojo"
        return place
    if is_script_path(p):
        if not p.is_file():
            raise ScanError(f"{public_path(p)} is not a file")
        try:
            source = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScanError(f"cannot read {p}: {exc}") from exc
        class_name, role = _script_class_and_role(p)
        root = Instance(class_name="DataModel", name="game", path="game")
        inst = Instance(class_name=class_name, name=p.name,
                        path=f"game.{class_name}.{p.name}", source=source,
                        source_path=public_path(p))
        inst.parent = root
        root.children.append(inst)
        return Place(path=str(p), root=root, instances=[inst],
                     input_kind="script", script_role=role)
    try:
        place = load_place(p)
    except PlaceParseError as exc:
        raise ScanError(str(exc)) from exc
    place.input_kind = "place"
    return place



def scan_file(path: str | Path, *, budget_seconds: float | None = DEFAULT_TIME_BUDGET,
              use_suppressions: bool = True) -> dict:
    try:
        place = load_input(path)
    except PlaceParseError as exc:
        raise ScanError(str(exc)) from exc

    result: ScanResult = scan_place(place, budget_seconds=budget_seconds,
                                    use_suppressions=use_suppressions)
    findings = [f.to_dict() for f in result.findings]

    counts = result.counts()
    critical = [f for f in findings if f["severity"] == "critical"]

    # The one line a human reads first. Severity framing, not counts. A partial read
    # (skipped source, unresolved require, parser fallback) must not read as "clean".
    partial = []
    cov = result.coverage
    if int(cov.get("require_unresolved") or 0):
        partial.append(count(int(cov["require_unresolved"]), "unresolved require"))
    if int(cov.get("scripts_skipped") or 0):
        partial.append(count(int(cov["scripts_skipped"]), "skipped source file"))
    if int(cov.get("module_parse_failures") or 0):
        partial.append(count(int(cov["module_parse_failures"]), "parser fallback"))
    if cov.get("module_analysis_error"):
        partial.append("module analysis failed")
    if cov.get("time_budget_exceeded"):
        shown_budget = budget_seconds if budget_seconds is not None else DEFAULT_TIME_BUDGET
        partial.append(
            f"time budget {shown_budget:g}s exceeded; "
            f"{count(int(cov.get('scripts_not_analyzed') or 0), 'script')} not analyzed"
        )
    script_count = count(int(cov["scripts_scanned"]), "script")
    if critical:
        headline = f"{count(len(critical), 'critical issue')} found in {script_count}"
        # A partial read is still partial when it happened to produce a critical finding.
        # Saying so in the same sentence keeps a truncated scan from reading as complete.
        if partial:
            headline += " — partial scan: " + ", ".join(partial)
    elif partial:
        # A non-critical partial read must lead with the partial status. "No critical
        # issues found … partial scan" reads as clean at a glance; the skipped files are
        # the point of the line. Critical results still lead with the finding (above).
        headline = (
            "Partial scan: " + ", ".join(partial)
            + f" — no critical issues found in {script_count}"
        )
    else:
        headline = f"No critical issues found in {script_count}"

    sources = {inst.path: inst.source_path for inst in place.instances if inst.source_path}
    input_meta = {"kind": place.input_kind}
    if place.input_kind == "directory":
        input_meta["reachability"] = "inferred from filename suffixes"
        input_meta["note"] = DIRECTORY_NOTE
    if place.input_kind == "script":
        input_meta["reachability"] = (
            f"{place.script_role} (inferred from filename)"
            if place.script_role else "not determined"
        )
        input_meta["note"] = SCRIPT_ROLE_NOTE

    return {
        "replay_id": _replay_id(place, findings),
        "kind": "scan",
        "input": input_meta,
        "sources": sources,
        "engine": ENGINE,
        "engine_version": ENGINE_VERSION,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "language": "luau",
        "place": result.place_summary,
        "headline": headline,
        "counts": counts,
        "coverage": {**result.coverage,
                     "time_budget_seconds": budget_seconds},
        "findings": findings,
        "suppressions": {
            "suppressed": result.suppressed,
            "invalid": result.invalid_suppressions,
        },
        # Honesty flag. Static analysis reports code patterns, not demonstrated
        # exploits. Nothing here is "confirmed" until it is executed and recorded.
        "provenance": {
            "method": "static analysis",
            "executed": False,
            "note": (
                "Findings describe code patterns. No finding is marked confirmed "
                "until it has been executed and recorded in a replay."
            ),
        },
    }


def show_name(report: dict) -> str:
    critical = report["counts"].get("critical", 0)
    high = report["counts"].get("high", 0)
    if critical:
        return f"{critical} critical"
    if high:
        return f"{high} high"
    return "clean"


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["path"], f["line"]))
