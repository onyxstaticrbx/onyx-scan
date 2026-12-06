#!/usr/bin/env python3
"""Fail CI when the release version is spelled two ways, or an action pin drifts.

The version of this release is written in three places that must agree:

  * ``pyproject.toml``  ``[project] version``       -- what PyPI packages;
  * ``onyx/scan.py``    ``ENGINE_VERSION``          -- what every report carries;
  * ``README-PYPI.md``  ``onyx-scan==X``            -- the pin ``onyx init`` writes into the
    workflow it generates, so the documented generated workflow is a version claim too.

It also checks this repository's own action pins against the ones ``onyx init`` generates:
``onyx/initcmd.py`` ``ACTION_PINS`` is the set of commit SHAs the generated workflow uses,
and ``.github/workflows`` must use those same SHAs (full 40-character SHA with a trailing
``# <tag>`` comment), so the CI we run and the CI we hand to users cannot drift apart.

Only the four Node actions whose Node-24 releases this release depends on are required to
be SHA-pinned here (``actions/checkout``, ``actions/setup-python``,
``actions/upload-artifact``, ``actions/download-artifact``). ``pypa/gh-action-pypi-publish``
is a Docker action: it has no Node runtime, so Node-24 pinning does not apply to it and the
publish workflows deliberately leave it on ``release/v1``.

Stdlib only, no network calls, Python 3.10+.

Usage:
    python tools/check_version.py
Exit: 0 = every spelling and pin agrees; 1 = at least one mismatch (all are printed).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "pyproject.toml"
SCAN_MODULE = ROOT / "onyx" / "scan.py"
README = ROOT / "README-PYPI.md"
WORKFLOW_DIR = ROOT / ".github" / "workflows"
INITCMD = ROOT / "onyx" / "initcmd.py"

#: Actions with a Node runtime: these must be pinned by full commit SHA so a tag cannot be
#: moved under us, and must carry the tag they were resolved from in a trailing comment.
NODE_ACTIONS = (
    "actions/checkout",
    "actions/setup-python",
    "actions/upload-artifact",
    "actions/download-artifact",
)
#: Docker actions have no Node runtime; Node-24 pinning does not apply to them.
DOCKER_ACTIONS = ("pypa/gh-action-pypi-publish",)

_SHA_RE = re.compile(r"[0-9a-f]{40}")
_USES_RE = re.compile(r"uses:\s*([^\s@]+)@([^\s#]+)(?:\s*#\s*(.*))?")
_VERSION_RE = re.compile(r"^version[ \t]*=[ \t]*\"([^\"]+)\"", re.MULTILINE)
_ENGINE_RE = re.compile(r"ENGINE_VERSION[ \t]*=[ \t]*\"([^\"]+)\"")
_README_PIN_RE = re.compile(r"onyx-scan==([0-9][0-9A-Za-z.\-]*)")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _section(text: str, name: str) -> str:
    """The body of a top-level TOML table, or "" when the table is absent."""
    match = re.search(rf"^\[{re.escape(name)}\][ \t]*\n(.*?)(?=^\[|\Z)",
                      text, re.MULTILINE | re.DOTALL)
    return match.group(1) if match else ""


def _project_version(text: str) -> str | None:
    match = _VERSION_RE.search(_section(text, "project"))
    return match.group(1) if match else None


def _engine_version(text: str) -> str | None:
    match = _ENGINE_RE.search(text)
    return match.group(1) if match else None


def _readme_pins(text: str) -> list[str]:
    return _README_PIN_RE.findall(text)


def _workflow_uses() -> list[tuple[Path, str, str]]:
    """(workflow file, action name, ref/comment tail) for every `uses:` line."""
    found: list[tuple[Path, str, str]] = []
    for path in sorted(WORKFLOW_DIR.glob("*.yml")):
        for line in _read(path).splitlines():
            match = _USES_RE.search(line)
            if match:
                found.append((path, match.group(1), match.group(2) + " " + (match.group(3) or "")))
    return found


def _initcmd_pins() -> dict[str, tuple[str, str]]:
    """action -> (tag, sha) from onyx/initcmd.py, imported so the table is the real one.

    The import is guarded: a broken onyx package is a legitimate CI failure, but it must
    not hide the version mismatches this script exists to report.
    """
    sys.path.insert(0, str(ROOT))
    try:
        from onyx.initcmd import ACTION_PINS  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001 - report, do not crash the whole check
        raise RuntimeError(f"cannot import onyx.initcmd ACTION_PINS: {exc}") from exc
    return {pin["action"]: (pin["tag"], pin["sha"]) for pin in ACTION_PINS.values()}


def main() -> int:
    problems: list[str] = []
    notes: list[str] = []

    py_version = _project_version(_read(PYPROJECT)) if PYPROJECT.is_file() else None
    engine_version = _engine_version(_read(SCAN_MODULE)) if SCAN_MODULE.is_file() else None
    readme_pins = _readme_pins(_read(README)) if README.is_file() else []

    print("version spellings")
    print(f"  pyproject.toml [project] version   {py_version}")
    print(f"  onyx/scan.py ENGINE_VERSION        {engine_version}")
    print(f"  README-PYPI.md generated pin       {', '.join(readme_pins) or '(none found)'}")

    if not py_version:
        problems.append("pyproject.toml has no [project] version")
    if not engine_version:
        problems.append("onyx/scan.py has no ENGINE_VERSION")
    if py_version and engine_version and py_version != engine_version:
        problems.append(
            f"pyproject.toml version {py_version!r} != onyx/scan.py ENGINE_VERSION "
            f"{engine_version!r}"
        )
    if py_version and readme_pins and any(pin != py_version for pin in readme_pins):
        bad = [pin for pin in readme_pins if pin != py_version]
        problems.append(
            f"README-PYPI.md documents onyx-scan=={', '.join(bad)} but pyproject.toml says "
            f"{py_version!r} (the generated workflow would pin a different release)"
        )
    if py_version and not readme_pins:
        # "where relevant": the README may phrase the generated install differently. Report
        # it rather than fail on wording, but do not let a stale documented pin pass unseen.
        notes.append("README-PYPI.md has no literal onyx-scan==<version> pin to compare")
    version = py_version or engine_version

    print("generated-workflow action pins (onyx/initcmd.py ACTION_PINS)")
    try:
        initcmd_pins = _initcmd_pins()
    except RuntimeError as exc:
        problems.append(str(exc))
        initcmd_pins = {}
    for action, (tag, sha) in sorted(initcmd_pins.items()):
        print(f"  {action}  {sha}  # {tag}")

    print("workflow action pins (.github/workflows)")
    pinned: dict[str, tuple[str, str, Path]] = {}
    for path, action, tail in _workflow_uses():
        tail = tail.strip()
        ref, _, comment = tail.partition(" ")
        tag = comment.lstrip("#").strip().split()[0] if comment.strip() else ""
        if action in DOCKER_ACTIONS:
            notes.append(
                f"{action} in {path.name} is a Docker action (no Node runtime); "
                "left on release/v1, Node-24 pinning does not apply"
            )
            continue
        if action in NODE_ACTIONS:
            if not _SHA_RE.fullmatch(ref):
                problems.append(
                    f"{path.name}: {action}@{ref} is not a full 40-character commit SHA"
                )
            if not tag:
                problems.append(
                    f"{path.name}: {action}@{ref} has no trailing `# <tag>` comment"
                )
            pinned[action] = (tag, ref, path)
    for action in NODE_ACTIONS:
        if action not in pinned:
            problems.append(f"no .github/workflows file pins {action}")
    for action, (tag, sha, _path) in pinned.items():
        print(f"  {action}  {sha}  # {tag}")
        expected = initcmd_pins.get(action)
        if expected is None:
            continue
        want_tag, want_sha = expected
        if sha != want_sha:
            problems.append(
                f"{action}: workflow uses {sha} but onyx/initcmd.py generates {want_sha} "
                f"(the workflow users get would differ from the one we test)"
            )
        if tag != want_tag:
            problems.append(
                f"{action}: workflow comment says #{tag} but onyx/initcmd.py says {want_tag}"
            )

    for note in notes:
        print(f"  note: {note}")
    if problems:
        print("\nversion/pin check FAILED", file=sys.stderr)
        for problem in problems:
            print(f"  error: {problem}", file=sys.stderr)
        return 1
    label = f"onyx-scan {version}" if version else "onyx-scan (version unknown)"
    print(f"\nversion and pins consistent: {label}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
