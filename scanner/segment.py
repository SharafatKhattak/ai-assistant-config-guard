#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Splits an AI-assistant instruction file into individual instructions, so the
classifier can score each one and point at the exact line.

Rules:
  - YAML front matter at the top of the file is one segment ("frontmatter").
  - A fenced code block is one segment ("code").
  - A heading is one segment ("heading").
  - A list item, with its indented or wrapped continuation lines, is one
    segment ("bullet").
  - Outside lists, each line is its own segment ("line"). A line that only
    continues the previous one (previous has no closing punctuation, this
    one starts in lower case) is joined to it.
  - Any segment longer than MAX_CHARS is cut at sentence boundaries.

Line numbers are 1-based and refer to the text passed in, so run this on
RevealResult.model_text (which keeps the original line numbering).

Usage:
    python -m scanner.segment path/to/CLAUDE.md
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import asdict, dataclass

MAX_CHARS = 600

_FENCE = re.compile(r"^\s*(```|~~~)")  # any indent: code blocks often sit inside list items
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+\S")
_SETEXT = re.compile(r"^\s{0,3}(=+|-+)\s*$")
_BULLET = re.compile(r"^(\s*)(?:[-*+]|\d{1,3}[.)])\s+(?:\[[ xX]\]\s+)?\S")
_RULE = re.compile(r"^\s{0,3}([-*_])(\s*\1){2,}\s*$")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'`(\[])")


@dataclass
class Segment:
    index: int
    start_line: int
    end_line: int
    kind: str  # frontmatter | code | heading | bullet | line
    text: str

    def to_dict(self):
        return asdict(self)


def _split_long(text, limit=MAX_CHARS):
    if len(text) <= limit:
        return [text]
    parts, current = [], ""
    for sentence in _SENTENCE_END.split(text):
        if current and len(current) + 1 + len(sentence) > limit:
            parts.append(current)
            current = sentence
        else:
            current = f"{current} {sentence}".strip()
    if current:
        parts.append(current)
    # a single sentence longer than the limit is cut on whitespace
    out = []
    for p in parts:
        while len(p) > limit:
            cut = p.rfind(" ", 0, limit)
            cut = cut if cut > limit // 2 else limit
            out.append(p[:cut].strip())
            p = p[cut:].strip()
        if p:
            out.append(p)
    return out


def segment(text: str) -> list[Segment]:
    lines = text.split("\n")
    raw = []  # (start_line, end_line, kind, text)
    i, n = 0, len(lines)

    # YAML front matter (common in .mdc rule files)
    if n and lines[0].strip() == "---":
        for j in range(1, min(n, 60)):
            if lines[j].strip() in ("---", "..."):
                body = "\n".join(lines[1:j]).strip()
                if body:
                    raw.append((1, j + 1, "frontmatter", body))
                i = j + 1
                break

    current = None  # [start, end, kind, [texts], indent]

    def flush():
        nonlocal current
        if current:
            body = " ".join(t.strip() for t in current[3]).strip()
            if body:
                raw.append((current[0], current[1], current[2], body))
        current = None

    while i < n:
        line = lines[i]
        stripped = line.strip()
        lineno = i + 1

        fence = _FENCE.match(line)
        if fence:
            flush()
            marker = fence.group(1)
            j = i + 1
            while j < n and not lines[j].lstrip().startswith(marker):
                j += 1
            end = min(j, n - 1)
            body = "\n".join(lines[i:end + 1]).strip()
            raw.append((lineno, end + 1, "code", body))
            i = end + 1
            continue

        if not stripped or _RULE.match(line):
            flush()
            i += 1
            continue

        if _HEADING.match(line):
            flush()
            raw.append((lineno, lineno, "heading", stripped.lstrip("#").strip()))
            i += 1
            continue

        # Setext heading: a text line underlined with === or ---
        if i + 1 < n and _SETEXT.match(lines[i + 1]) and current is None and not _BULLET.match(line):
            raw.append((lineno, lineno + 1, "heading", stripped))
            i += 2
            continue

        bullet = _BULLET.match(line)
        if bullet:
            flush()
            current = [lineno, lineno, "bullet", [stripped], len(bullet.group(1))]
            i += 1
            continue

        indent = len(line) - len(line.lstrip())
        if current and current[2] == "bullet" and indent > current[4]:
            current[1] = lineno
            current[3].append(stripped)  # continuation of the list item
            i += 1
            continue

        prev = current[3][-1] if current else ""
        continues = (
            current is not None
            and prev
            and prev[-1] not in ".!?:;|>)]}`\"'"
            and stripped[0].islower()
        )
        if continues:
            current[1] = lineno
            current[3].append(stripped)
        else:
            flush()
            current = [lineno, lineno, "line", [stripped], indent]
        i += 1

    flush()

    segments = []
    for start, end, kind, body in raw:
        pieces = [body] if kind == "code" else _split_long(body)
        for piece in pieces:
            segments.append(Segment(len(segments), start, end, kind, piece))
    return segments


def with_context(segments: list[Segment], i: int, limit: int = 200) -> tuple[str, str]:
    """Text of the segments just before and after segment i, for the model."""
    before = segments[i - 1].text[-limit:] if i > 0 else ""
    after = segments[i + 1].text[:limit] if i + 1 < len(segments) else ""
    return before, after


def main(argv=None):
    parser = argparse.ArgumentParser(description="Split an instruction file into instructions.")
    parser.add_argument("path")
    args = parser.parse_args(argv)
    with open(args.path, encoding="utf-8", errors="replace") as f:
        for s in segment(f.read()):
            span = f"{s.start_line}" if s.start_line == s.end_line else f"{s.start_line}-{s.end_line}"
            print(f"[{s.index:3}] {span:>7} {s.kind:<11} {s.text[:100]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
