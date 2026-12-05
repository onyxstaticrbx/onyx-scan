"""`onyx report-wrong` — a local markdown file for the public "wrong finding" issue template.

Nothing here leaves the machine: the command writes one file and prints the exact preview;
the user opens the issue themselves. No network import appears on this module path, and the
file carries no code snippet unless the caller asks for one explicitly.

Everything that came from the scanned place (path, title) or from the shell (the note) is
treated as untrusted data: control characters are removed, text is reduced to one line,
code spans choose a fence longer than any backtick the value contains, and a snippet is
fenced with a run longer than anything inside it. A report is a bug report, not an
execution surface.
"""

from __future__ import annotations

#: Positional cap for the user's sentence and for any snippet that is explicitly included.
MAX_NOTE_CHARS = 500
MAX_SNIPPET_CHARS = 400
MAX_PATH_CHARS = 240
_ISSUE_URL = "https://github.com/onyxstaticrbx/onyx-scan/issues/new?template=wrong-finding.yml"


def _one_line(text: str, cap: int) -> str:
    """Reduce untrusted text to inert single-line data."""
    cleaned = "".join(" " if ord(char) < 32 or ord(char) == 127 else char
                      for char in str(text or ""))
    cleaned = " ".join(cleaned.split())
    return cleaned[:cap]


def _code_span(text: str) -> str:
    """Inline code span with a delimiter longer than any backtick run inside the text."""
    run = longest = 0
    for char in text:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    padding = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{padding}{text}{padding}{fence}"


def _fenced(text: str) -> str:
    """Fenced block with a fence longer than any backtick run inside the snippet."""
    run = longest = 0
    for char in text:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    fence = "`" * max(3, longest + 1)
    return f"{fence}lua\n{text}\n{fence}"


def _snippet_text(snippet: str) -> str:
    cleaned = str(snippet or "").replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(char for char in cleaned
                      if char == "\n" or char == "\t" or ord(char) >= 32)
    return cleaned[:MAX_SNIPPET_CHARS].rstrip()


def build_report(finding: dict, *, note: str, version: str, source_file: str = "",
                 snippet: str | None = None) -> tuple[str, str]:
    """Return (markdown_text, the path:line the user reports).

    `snippet` is None unless the caller explicitly opted in; an empty string means the
    finding had no snippet and the section is omitted.
    """
    path = _one_line(finding.get("path", "game"), MAX_PATH_CHARS) or "game"
    line = max(1, int(finding.get("line", 1) or 1))
    where = f"{path}:{line}"
    sentence = _one_line(note, MAX_NOTE_CHARS)
    engine = _one_line(version, 40) or "unknown"
    source = _one_line(source_file, MAX_PATH_CHARS)
    lines = [
        "# A finding was wrong",
        "",
        f"**Rule id:** {_one_line(finding.get('rule_id', ''), 40)}",
        "",
        f"**Path and line:** {_code_span(where)}"
        + (f"  (source file {_code_span(f'{source}:{line}')})" if source else ""),
        "",
        f"**Engine:** onyx-scan {engine}",
        "",
        "**Why the claim does not hold:**",
        "",
        sentence,
        "",
    ]
    snippet_text = _snippet_text(snippet) if snippet is not None else ""
    if snippet_text:
        lines += ["**Code the scanner read (included by request):**", "",
                  _fenced(snippet_text), ""]
    lines += [
        f"<!-- Generated locally by `onyx report-wrong`; nothing was uploaded. Paste this "
        f"into {_ISSUE_URL} -->",
        "",
    ]
    return "\n".join(lines), where


def default_out_name(rule_id: str) -> str:
    safe_rule = "".join(char for char in _one_line(rule_id, 40).lower()
                        if char.isalnum() or char in "-_")
    return f"onyx-wrong-{(safe_rule or 'finding')}.md"
