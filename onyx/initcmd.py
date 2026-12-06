"""`onyx init` — write the two files a GitHub check needs: the workflow and the baseline.

What it writes:

  * `.github/workflows/onyx.yml` — a pull-request workflow that installs
    `onyx-scan==<this version>`, scans `--place`, and fails only on findings the committed
    baseline does not already know about.
  * `.onyx-baseline.json` — the findings present when `init` ran, recorded as **known,
    not fixed**. Without it "fail on new" would fail on every existing finding in the repo.

Two rules shape this command:

* **It makes no network calls.** The action SHAs are constants baked in when this version
  of onyx-scan is built, so `init` never has to ask GitHub anything. The pins were resolved
  from GitHub's own tags at build time (see ACTION_PINS: the tag ref was read from the
  repository's `git/ref/tags/<tag>`, and when that ref points at an annotated tag object it
  is dereferenced through `git/tags/<sha>` to the commit; the commit is then confirmed with
  `git/commits/<sha>` and cross-checked with `git ls-remote`, which reports the tag and its
  peeled commit independently). The scan `init` performs is local file reading only.
* **Dry run by default.** `init` prints exactly what it would write, including the number
  of findings it would record as known; `--write` creates the files; existing files are
  never overwritten without `--force`.

The generated workflow has no SARIF upload step and no `security-events: write` permission:
uploading SARIF to code scanning is free on public repositories but costs money on private
ones, and `init` should not opt a user into that silently.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path

from .output import count as plural_count, public_path

#: Action SHAs pinned by this release, resolved from the tags named beside them.
#:
#: Verification transcript for this pin set (2026-11-29):
#:   actions/checkout  refs/tags/v7.0.1 -> type "commit" -> 3d3c42e5…  (lightweight tag;
#:     there is no tag object to dereference, so the ref already points at the commit).
#:   actions/setup-python refs/tags/v7.1.0 -> type "commit" -> 6d4fd22b… (lightweight too).
#:   Both SHAs were confirmed through `git/commits/<sha>` in the same repository and agreed
#:   with `git ls-remote` for `refs/tags/<tag>`. An annotated tag is handled by dereferencing
#:   `git/tags/<tag sha>` to its `object.sha`; e.g. actions/checkout v6.0.3 (annotated) ->
#:   tag object 9f698171… -> commit df4cb1c0…, which that same procedure confirms.
ACTION_PINS = {
    "checkout": {
        "action": "actions/checkout",
        "tag": "v7.0.1",
        "sha": "3d3c42e5aac5ba805825da76410c181273ba90b1",
        "note": "lightweight tag (ref points straight at the commit)",
    },
    "setup_python": {
        "action": "actions/setup-python",
        "tag": "v7.1.0",
        "sha": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        "note": "lightweight tag (ref points straight at the commit)",
    },
}

WORKFLOW_NAME = "onyx.yml"
BASELINE_NAME = ".onyx-baseline.json"
MAX_PLACE_CHARS = 400


def workflow_file(target: Path) -> Path:
    return target / ".github" / "workflows" / WORKFLOW_NAME


def baseline_file(target: Path) -> Path:
    return target / BASELINE_NAME


def validate_place(place: str) -> str:
    """Reject a value that would corrupt the generated YAML or the shell command."""
    place = str(place).strip()
    if not place:
        raise ValueError("place path is empty")
    if len(place) > MAX_PLACE_CHARS:
        raise ValueError(f"place path is longer than {MAX_PLACE_CHARS} characters")
    for char in ("\n", "\r", "\x00"):
        if char in place:
            raise ValueError("place path contains a newline or NUL; refusing to embed it")
    return place


def _forward(path: str) -> str:
    """One separator form for comparison and output. Windows paths arrive with `\\`."""
    return str(path).replace("\\", "/")


def _normalise_path(path: str) -> str:
    """Normalise separators and `.`/`..` without losing a drive or UNC root.

    `posixpath.normpath("C:/")` becomes `"C:"`, which is not an absolute path, so this
    splits the root off first and only collapses the segments below it. A `..` that
    walks above the root is dropped; the containment check still rejects it because the
    result is no longer under the target.
    """
    text = _forward(path)
    drive = ""
    if re.match(r"^[A-Za-z]:", text):
        drive = text[:1] + ":/"
        text = text[2:].lstrip("/")
        root = drive
    elif text.startswith("//"):
        root = "//"
        text = text[2:]
    elif text.startswith("/"):
        root = "/"
        text = text[1:]
    else:
        root = ""
    segments: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if segments and segments[-1] != "..":
                segments.pop()
            elif root:
                continue
            else:
                segments.append("..")
            continue
        segments.append(part)
    body = "/".join(segments)
    if root == "C:/":
        return root + body
    if root:
        return root + body
    return body


def relative_place(place: str, target: str | Path) -> str:
    r"""Resolve `--place` against `target` and return a safe forward-slash relative path.

    `place` is interpreted **relative to the target directory**, not the current working
    directory. An absolute path is accepted only when it is lexically inside the target:
    it is converted to a relative path so the generated workflow runs on the runner, and
    no drive letter, backslash, home directory or username can reach the committed file.
    A place outside the target, a UNC path (including `\\server\share`), a different
    drive, and a drive-relative value (`C:foo`) are refused before anything is written.
    """
    raw = validate_place(place)
    text = _forward(raw)
    if text.startswith("//"):
        raise ValueError("--place is a UNC path; the generated workflow must use a "
                         "path inside the target directory")
    target_text = _forward(str(target)).rstrip("/") or "/"
    target_norm = _normalise_path(target_text)
    if not (re.match(r"^[A-Za-z]:/", target_norm) or target_norm.startswith("/")):
        raise ValueError("the target directory is not an absolute path")
    place_drive = re.match(r"^([A-Za-z]):", text)
    target_drive = re.match(r"^([A-Za-z]):", target_norm)
    if place_drive and not re.match(r"^[A-Za-z]:/", text):
        raise ValueError("--place is drive-relative; use a path inside the target directory")
    if place_drive:
        if not target_drive or place_drive.group(1).lower() != target_drive.group(1).lower():
            raise ValueError("--place is on a different drive than the target directory")
        candidate = text
    elif text.startswith("/"):
        if target_drive:
            # On Windows a root-relative path belongs to the current drive.
            candidate = target_drive.group(1) + ":" + text
        else:
            candidate = text
    else:
        base = target_norm
        candidate = base + ("" if base.endswith("/") else "/") + text
    resolved = _normalise_path(candidate)
    windows = bool(target_drive)
    target_cmp = target_norm.casefold() if windows else target_norm
    resolved_cmp = resolved.casefold() if windows else resolved
    if resolved_cmp == target_cmp:
        return "."
    if target_cmp in ("/", "//"):
        prefix = target_cmp
    elif target_cmp.endswith("/"):
        prefix = target_cmp
    else:
        prefix = target_cmp + "/"
    if not resolved_cmp.startswith(prefix):
        raise ValueError(f"--place {raw!r} is outside the target directory "
                         f"({public_path(target_norm)}); the workflow must use a path inside it")
    relative = resolved[len(target_norm) + (0 if target_norm.endswith("/") else 1):]
    if not relative or relative.startswith("../") or relative == ".." or "\\" in relative:
        raise ValueError(f"--place {raw!r} is outside the target directory "
                         f"({public_path(target_norm)}); the workflow must use a path inside it")
    return relative


def resolve_place(target: str | Path, place: str) -> tuple[Path, str]:
    """Return `(absolute path to scan, relative place for the workflow)`.

    The lexical check above refuses an obvious escape. This step resolves symlinks and
    re-checks the real path, so a link inside the target that points outside it is
    refused as well.
    """
    target_path = Path(target)
    try:
        target_abs = target_path.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"could not resolve the target directory: {exc.strerror or type(exc).__name__}") from exc
    relative = relative_place(place, str(target_abs))
    candidate = target_abs if relative == "." else target_abs / relative
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"could not resolve --place {relative!r}: {exc.strerror or type(exc).__name__}") from exc
    try:
        common = os.path.commonpath([str(resolved), str(target_abs)])
    except ValueError as exc:
        raise ValueError("--place resolves to a different drive than the target "
                         "directory") from exc
    if os.path.normcase(common) != os.path.normcase(str(target_abs)):
        raise ValueError(f"--place {relative!r} resolves outside the target directory "
                         f"({public_path(target_abs)}); the workflow must use a path inside it")
    # Scan the candidate (link name included), not the resolved target: the workflow and
    # the baseline must describe the same path the CI command will see. Symlink escape
    # was already rejected above; a link that stays inside is safe and useful.
    return candidate, relative


def build_workflow(place: str, version: str) -> str:
    """Return the workflow text. `place` must already be validated and target-relative."""
    if ("\\" in place or place.startswith("/") or re.match(r"^[A-Za-z]:", place)
            or any(part == ".." for part in place.split("/"))):
        raise ValueError("the workflow place must be a relative forward-slash path "
                         "inside the target directory")
    scan_command = (f"onyx scan {shlex.quote(place)} --format github "
                    f"--baseline {BASELINE_NAME} --fail-on-new")
    checkout = ACTION_PINS["checkout"]
    setup = ACTION_PINS["setup_python"]
    return f"""\
# Generated by `onyx init` from onyx-scan {version}. The action SHAs below were resolved
# from GitHub's own tags when this onyx-scan version was built; `init` itself makes no
# network calls. No SARIF upload step is included: uploading to code scanning is free on
# public repositories but paid on private ones. Add it deliberately, never by default.
# `--fail-on-new` means the check fails on findings this baseline does not already know,
# not on every finding present when the repository was set up.
name: onyx-scan
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the repository
        uses: {checkout['action']}@{checkout['sha']}  # {checkout['tag']}
        with:
          persist-credentials: false
      - name: Set up Python
        uses: {setup['action']}@{setup['sha']}  # {setup['tag']}
        with:
          python-version: "3.12"
      - name: Install onyx-scan
        run: python -m pip install "onyx-scan=={version}"
      - name: Scan
        run: |
          {scan_command}
"""


def _refuse_symlink(path: Path, label: str) -> str | None:
    """Never write through a symlink: a stranger's repo could redirect the write."""
    if path.is_symlink():
        return (f"error: {label} is a symlink ({public_path(path)}); refusing to write through it. "
                f"Remove the link and re-run `onyx init --write` yourself.")
    return None


def _display(path: Path, target: Path) -> str:
    """Print generated-file paths relative to the target, never the user's absolute path."""
    try:
        return path.resolve().relative_to(target.resolve()).as_posix()
    except (OSError, ValueError):
        return public_path(path)


def _scan(place: str) -> list[dict]:
    """Scan the place locally (no network) and return its findings."""
    from .scan import scan_file

    report = scan_file(place)
    return list(report.get("findings", []))


def _print_plan(target: Path, workflow: Path, baseline: Path, place: str, version: str,
                findings: list[dict], out=sys.stdout) -> None:
    print("\n  Onyx init — dry run (nothing written yet)", file=out)
    print(f"  target   {_display(workflow, target)}", file=out)
    print(f"           {_display(baseline, target)}", file=out)
    print(f"  place    {place}", file=out)
    print(f"  version  onyx-scan=={version}", file=out)
    print("  pins     " + ", ".join(
        f"{pin['action']}@{pin['sha']}  # {pin['tag']}" for pin in ACTION_PINS.values()),
        file=out)
    print(f"  baseline {plural_count(len(findings), 'finding')} recorded as known, not fixed", file=out)
    print("  network  this command makes no network calls; `onyx scan` itself never calls out",
          file=out)
    print("  sarif    no upload step by default (code-scanning upload is paid on private repos)",
          file=out)
    print("\n--- {0} ---".format(WORKFLOW_NAME), file=out)
    print(build_workflow(place, version), file=out, end="")
    print("--- end ---\n", file=out)
    print("  next: review the two files, then re-run with --write to create them", file=out)
    print("  the baseline is a starting point, not a clean bill of health:", file=out)
    print("  it makes existing findings known so the check can fail on new ones", file=out)


def _print_written(workflow: Path, baseline: Path, version: str, count: int,
                   target: Path, out=sys.stdout) -> None:
    print(f"\n  wrote {_display(workflow, target)}", file=out)
    print(f"  wrote {_display(baseline, target)}", file=out)
    print(f"  {plural_count(count, 'finding')} recorded as known, not fixed", file=out)
    print(f"  pinned onyx-scan=={version}; actions pinned by SHA from verified GitHub tags",
          file=out)
    print("  no network calls were made by `onyx init`", file=out)


def init(target: str | Path = ".", *, place: str = ".", write: bool = False,
         force: bool = False, dry_run: bool = False, version: str = "",
         out=sys.stdout, err=sys.stderr) -> int:
    """Run the command. Returns a process exit code (0 = dry run or written, 1 = refused)."""
    target_path = Path(target)
    if target_path.is_file():
        print(f"error: {public_path(target_path)} is a file, not a project directory", file=err)
        return 1
    if target_path.is_symlink():
        print(f"error: {public_path(target_path)} is a symlink; refusing to write into it", file=err)
        return 1
    try:
        safe_place = validate_place(place)
        scan_path, workflow_place = resolve_place(target_path, safe_place)
    except ValueError as exc:
        print(f"error: {exc}", file=err)
        return 1
    workflow = workflow_file(target_path)
    baseline = baseline_file(target_path)
    for path, label in ((workflow, "the workflow path"), (baseline, "the baseline path")):
        symlink_error = _refuse_symlink(path, label)
        if symlink_error:
            print(symlink_error, file=err)
            return 1
    # A symlinked .github or workflows directory would redirect the create just as well.
    for label, path in ((".github", target_path / ".github"),
                        ("workflows directory", target_path / ".github" / "workflows")):
        if path.is_symlink():
            print(f"error: {label} ({_display(path, target_path)}) is a symlink; refusing to write through it",
                  file=err)
            return 1

    try:
        findings = _scan(str(scan_path))
    except Exception as exc:  # ScanError and read errors both land here with a message
        print(f"error: could not scan {workflow_place}: {exc}", file=err)
        print("       pick the file the workflow should scan with `--place "
              "path/to/place.rbxlx` (or a Rojo project directory)", file=err)
        return 1

    if not write or dry_run:
        _print_plan(target_path, workflow, baseline, workflow_place, version, findings, out=out)
        if dry_run and write:
            print("  (--dry-run was given; nothing was written)", file=out)
        return 0

    existing = [path for path in (workflow, baseline) if path.exists()]
    if existing and not force:
        print("error: refusing to overwrite without --force: "
              + ", ".join(_display(path, target_path) for path in existing), file=err)
        return 1
    if existing:
        print("  overwriting: " + ", ".join(_display(path, target_path) for path in existing),
              file=out)
    # The baseline writer lives in baseline.py and must be used for its exact format.
    from . import baseline as baseline_mod

    try:
        workflow.parent.mkdir(parents=True, exist_ok=True)
        baseline_mod.write(baseline, findings)
        workflow.write_text(build_workflow(workflow_place, version), encoding="utf-8")
    except OSError as exc:
        print(f"error: could not write the generated files: {exc}", file=err)
        print("       fix the path/permission and re-run; a partial file may exist",
              file=err)
        return 1
    _print_written(workflow, baseline, version, len(findings), target_path, out=out)
    return 0
