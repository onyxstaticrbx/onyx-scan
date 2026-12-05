"""Line-scoped, comment-aware inline suppressions for findings.

Format, on the finding's line or the line immediately above it::

    -- onyx:suppress ONYX-L001 reason: <why>

Why this needs a comment pass instead of a regex: the lexer throws comments away
(`lexer.tokenize` skips `--`), so a raw regex would also match a directive that sits
inside a string literal. A suppression inside a file received from someone else is
adversarial input — it must never silence a finding by accident, and an invalid
directive (missing reason, unknown rule) suppresses nothing and is reported instead.

Rules:
  * only a single-line `--` comment carries a directive; a directive inside a block
    comment (`--[[ ... ]]`) is not honored and is reported as a finding that suppressed
    nothing, so a "hidden" silence is never mistaken for a real one;
  * the directive applies only to the rule id it names;
  * it applies only to findings on its own line or the next line (not the whole file);
  * an empty reason is not a suppression — it is reported as a finding that suppressed
    nothing;
  * `-- no-suppressions` turns the whole pass off for audits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

DIRECTIVE = re.compile(r"^onyx:suppress\s+(ONYX-[A-Z][0-9]{2,3})\s+reason:\s*(.*)$")


@dataclass
class Directive:
    line: int
    rule: str
    reason: str
    valid: bool
    why: str = ""


def _long_bracket_level(src: str, i: int) -> int | None:
    """Level of a `[=`... opening long bracket at i, else None (mirrors lexer.py)."""
    if i >= len(src) or src[i] != "[":
        return None
    j = i + 1
    level = 0
    while j < len(src) and src[j] == "=":
        level += 1
        j += 1
    return level if j < len(src) and src[j] == "[" else None


def _skip_string(src: str, i: int) -> int:
    """Skip a short '...' or "..." string starting at i; return the index after it."""
    quote = src[i]
    i += 1
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        if ch == "\n":
            return i  # unterminated; let the caller count the newline
        i += 1
    return n


def iter_comments(src: str):
    """Yield (start_line, comment_text, is_block_comment) for every `--` comment.

    Strings are skipped, so a `-- onyx:suppress` inside a string literal is not a comment.
    Block comments (`--[[ ... ]]`, `--[=[ ... ]=]`) are yielded once from their start line
    with their whole body and flagged; a single-line directive inside one is refused
    rather than quietly honoured, because a block-comment directive is not the documented
    form and a file received from someone else must not be able to hide a finding with an
    undocumented one.
    """
    i, n, line = 0, len(src), 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in "'\"":
            i = _skip_string(src, i)
            continue
        if ch == "[":
            lvl = _long_bracket_level(src, i)
            if lvl is not None:
                close = "]" + "=" * lvl + "]"
                end = src.find(close, i)
                body_end = n if end == -1 else end
                line += src.count("\n", i, body_end)
                i = body_end + (0 if end == -1 else len(close))
                continue
        if src.startswith("--", i):
            start_line = line
            lvl = _long_bracket_level(src, i + 2)
            if lvl is not None:
                close = "]" + "=" * lvl + "]"
                end = src.find(close, i + 2)
                body = src[i + 2: end if end != -1 else n]
                # drop the opening [=[ and a trailing ]=] if present
                body = body[lvl + 2:]
                if end != -1:
                    body = body[: len(body) - (lvl + 2)]
                yield start_line, body.strip(), True
                line += src.count("\n", i, n if end == -1 else end)
                i = n if end == -1 else end + len(close)
                continue
            end = src.find("\n", i)
            end = n if end == -1 else end
            yield start_line, src[i + 2: end].strip(), False
            i = end
            continue
        i += 1


def collect(src: str, known_rules: frozenset[str] | set[str]) -> tuple[list[Directive], list[Directive]]:
    """Return (valid, invalid) directives found in one source text."""
    valid: list[Directive] = []
    invalid: list[Directive] = []
    for line, text, is_block in iter_comments(src):
        if is_block:
            if "onyx:suppress" in text.lower():
                invalid.append(Directive(
                    line, "", "", False,
                    "directive inside a block comment is not honored; use a single-line "
                    "`-- onyx:suppress ONYX-L001 reason: <why>` comment"))
            continue
        match = DIRECTIVE.match(text)
        if not match:
            continue
        rule, reason = match.group(1), match.group(2).strip()
        if not reason:
            invalid.append(Directive(line, rule, "", False, "missing reason"))
        elif rule not in known_rules:
            invalid.append(Directive(line, rule, reason, False, "unknown rule"))
        else:
            valid.append(Directive(line, rule, reason, True))
    return valid, invalid
