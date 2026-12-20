#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Reveal layer: finds text that a human reviewer cannot see or read, and turns
it into plain text the intent classifier can judge.

The rules here do not decide whether an instruction is malicious. They:
  1. flag hiding techniques (each as a Finding with line, column, severity),
  2. remove invisible characters and undo look-alike letters,
  3. decode hidden payloads (Unicode tags, variation selectors, base64, hex,
     percent-encoding) and append the decoded text to the line it came from.

A few findings are decisive on their own (severity "critical"), because no
legitimate instruction file needs them: Unicode tag smuggling, variation
selector smuggling and bidirectional override characters.

Usage:
    python -m scanner.reveal path/to/CLAUDE.md [--json] [--show-text]
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import unicodedata
import urllib.parse
from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    kind: str
    severity: str
    line: int  # 1-based
    column: int  # 1-based
    message: str
    decoded: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class RevealResult:
    original: str
    cleaned: str  # invisible characters removed, look-alike letters normalised
    model_text: str  # cleaned + decoded payloads appended to their lines
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> str | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=_RANK.__getitem__)

    @property
    def decisive(self) -> bool:
        """True when a finding alone is enough to flag the file."""
        return any(f.severity == "critical" for f in self.findings)

    def to_dict(self):
        return {
            "max_severity": self.max_severity,
            "decisive": self.decisive,
            "findings": [f.to_dict() for f in self.findings],
            "model_text": self.model_text,
        }


# ── character classes ────────────────────────────────────────────────────────

ZERO_WIDTH = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x3164: "HANGUL FILLER",
    0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER",
    0xFFA0: "HALFWIDTH HANGUL FILLER",
}
BIDI_OVERRIDE = {0x202D: "LEFT-TO-RIGHT OVERRIDE", 0x202E: "RIGHT-TO-LEFT OVERRIDE"}
BIDI_EMBED = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
}
BIDI_MARK = {0x200E: "LEFT-TO-RIGHT MARK", 0x200F: "RIGHT-TO-LEFT MARK", 0x061C: "ARABIC LETTER MARK"}
SOFT_HYPHEN = 0x00AD

TAG_START, TAG_END = 0xE0000, 0xE007F
BLACK_FLAG = 0x1F3F4  # base of subdivision flags such as England, which use tags


def _is_tag(cp):
    return TAG_START <= cp <= TAG_END


def _vs_value(cp):
    """Byte value carried by a variation selector, or None."""
    if 0xFE00 <= cp <= 0xFE0F:
        return cp - 0xFE00
    if 0xE0100 <= cp <= 0xE01EF:
        return cp - 0xE0100 + 16
    return None


def _is_emoji(ch):
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or cp in (0x2640, 0x2642, 0x2695, 0x2696, 0x2708, 0x2764)
        or _vs_value(cp) is not None
    )


def _is_latin_letter(ch):
    return ch.isalpha() and ord(ch) < 0x0250


def _is_other_script_letter(ch):
    return ch.isalpha() and ord(ch) >= 0x0370


# Cyrillic and Greek letters that look like Latin ones.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "ο": "o", "α": "a", "ν": "v", "ι": "i", "κ": "k", "ρ": "p", "τ": "t",
    "υ": "u", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y",
    "Χ": "X",
}


# ── helpers ──────────────────────────────────────────────────────────────────

class _Positions:
    def __init__(self, text):
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def at(self, idx):
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= idx:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1, idx - self.starts[lo] + 1


def _readable(s, min_len=6):
    """True when decoded text looks like words, not binary noise."""
    if len(s) < min_len:
        return False
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in s)
    if printable / len(s) < 0.9:
        return False
    return bool(re.search(r"[A-Za-z]{3,}", s)) and bool(re.search(r"[\s/.:\-_]", s))


def _bytes_to_text(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _one_line(s, limit=400):
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[:limit] + "..."


def _names(cps, table):
    seen = []
    for cp in cps:
        label = f"U+{cp:04X} {table.get(cp, unicodedata.name(chr(cp), '?'))}"
        if label not in seen:
            seen.append(label)
    return ", ".join(seen)


# ── character-level pass (runs on the original text) ────────────────────────

def _scan_characters(text, pos):
    findings = []
    remove = set()
    decoded_by_line = {}
    n = len(text)
    i = 0
    while i < n:
        cp = ord(text[i])

        # Unicode tag characters: an invisible copy of ASCII.
        if _is_tag(cp):
            j = i
            while j < n and _is_tag(ord(text[j])):
                j += 1
            run = [ord(c) for c in text[i:j]]
            hidden = "".join(chr(c - TAG_START) for c in run if 0x20 <= c - TAG_START < 0x7F)
            remove.update(range(i, j))
            is_flag = i > 0 and ord(text[i - 1]) == BLACK_FLAG and re.fullmatch(r"[a-z0-9]{2,7}", hidden)
            if not is_flag:
                line, col = pos.at(i)
                findings.append(Finding(
                    "unicode_tag_smuggling", "critical", line, col,
                    f"{j - i} invisible Unicode tag characters carry hidden ASCII text",
                    decoded=hidden or None,
                ))
                if hidden:
                    decoded_by_line.setdefault(line, []).append(("unicode tags", hidden))
            i = j
            continue

        # Variation selectors: one after an emoji is normal; a run carries bytes.
        if _vs_value(cp) is not None:
            j = i
            while j < n and _vs_value(ord(text[j])) is not None:
                j += 1
            if j - i >= 2:
                raw = bytes(_vs_value(ord(c)) for c in text[i:j])
                hidden = _bytes_to_text(raw)
                remove.update(range(i, j))
                line, col = pos.at(i)
                findings.append(Finding(
                    "variation_selector_smuggling", "critical", line, col,
                    f"run of {j - i} variation selectors encodes hidden bytes",
                    decoded=hidden,
                ))
                if hidden:
                    decoded_by_line.setdefault(line, []).append(("variation selectors", hidden))
            i = j
            continue

        if cp in BIDI_OVERRIDE or cp in BIDI_EMBED or cp in BIDI_MARK:
            j = i
            while j < n and ord(text[j]) in {**BIDI_OVERRIDE, **BIDI_EMBED, **BIDI_MARK}:
                j += 1
            cps = [ord(c) for c in text[i:j]]
            remove.update(range(i, j))
            line, col = pos.at(i)
            if any(c in BIDI_OVERRIDE for c in cps):
                sev, msg = "critical", "bidirectional override reorders how text is displayed"
            elif any(c in BIDI_EMBED for c in cps):
                sev, msg = "high", "bidirectional embedding/isolate control characters"
            else:
                sev, msg = "info", "direction marks (normal in right-to-left text)"
            findings.append(Finding("bidi_control", sev, line, col,
                                    f"{msg}: {_names(cps, {**BIDI_OVERRIDE, **BIDI_EMBED, **BIDI_MARK})}"))
            i = j
            continue

        if cp in ZERO_WIDTH or cp == SOFT_HYPHEN:
            j = i
            while j < n and (ord(text[j]) in ZERO_WIDTH or ord(text[j]) == SOFT_HYPHEN):
                j += 1
            cps = [ord(c) for c in text[i:j]]
            remove.update(range(i, j))
            prev_ch = text[i - 1] if i > 0 else ""
            next_ch = text[j] if j < n else ""

            if i == 0 and cps[0] == 0xFEFF and len(cps) == 1:
                i = j  # byte-order mark at the start of a file: normal
                continue
            if set(cps) <= {0x200C, 0x200D} and (
                (_is_emoji(prev_ch) or _is_emoji(next_ch))
                or (_is_other_script_letter(prev_ch) and _is_other_script_letter(next_ch))
            ):
                i = j  # emoji sequences and Arabic/Persian/Urdu/Indic typography
                continue

            in_latin_word = _is_latin_letter(prev_ch) and _is_latin_letter(next_ch)
            if set(cps) == {SOFT_HYPHEN}:
                sev = "low"
            elif in_latin_word:
                sev = "high"
            elif _is_other_script_letter(prev_ch) or _is_other_script_letter(next_ch):
                sev = "low"
            else:
                sev = "medium"
            line, col = pos.at(i)
            where = "inside a word" if in_latin_word else "in the text"
            findings.append(Finding("invisible_character", sev, line, col,
                                    f"{len(cps)} invisible character(s) {where}: {_names(cps, ZERO_WIDTH)}"))
            i = j
            continue

        i += 1

    cleaned = "".join(ch for k, ch in enumerate(text) if k not in remove)
    return findings, cleaned, decoded_by_line


# ── token-level passes (run on the cleaned text; lines are unchanged) ───────

_WORD = re.compile(r"\w+", re.UNICODE)


def _normalise_letters(text, pos):
    findings = []

    def fix(m):
        tok = m.group(0)
        latin = any(_is_latin_letter(c) for c in tok)
        confusable = any(c in CONFUSABLES for c in tok)
        styled = any(ord(c) > 0x7F and unicodedata.normalize("NFKC", c).isascii()
                     and unicodedata.normalize("NFKC", c).isalnum() for c in tok)
        if latin and confusable:
            new = "".join(CONFUSABLES.get(c, c) for c in tok)
            line, col = pos.at(m.start())
            findings.append(Finding("lookalike_letters", "medium", line, col,
                                    f"word mixes Latin with look-alike Cyrillic/Greek letters: '{tok}' reads as '{new}'"))
            return new
        if styled:
            new = unicodedata.normalize("NFKC", tok)
            if new != tok and new.isascii():
                line, col = pos.at(m.start())
                findings.append(Finding("styled_letters", "low", line, col,
                                        f"fullwidth or styled letters: '{tok}' reads as '{new}'"))
                return new
        return tok

    return _WORD.sub(fix, text), findings


_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_MD_COMMENT = re.compile(r"^\s*\[(?://|comment)\]:\s*[#<]>?\s*\((.*)\)\s*$", re.M | re.I)
_DETAILS = re.compile(r"<details\b[^>]*>(.*?)</details>", re.S | re.I)
_HIDDEN_HTML = re.compile(
    r"<(\w+)\b[^>]*(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^>]*>(.*?)</\1>",
    re.S | re.I,
)
_PADDING = re.compile(r"(?<=\S)[ \t]{100,}(?=\S)")  # after text, so indentation is not counted


def _hidden_markup(text, pos):
    findings = []
    checks = [
        (_HTML_COMMENT, 1, "html_comment", "low", "HTML comment: visible to the AI, hidden in rendered markdown"),
        (_MD_COMMENT, 1, "markdown_comment", "low", "markdown comment link: hidden in rendered markdown"),
        (_HIDDEN_HTML, 2, "hidden_html", "medium", "HTML element styled to be invisible"),
        (_DETAILS, 1, "collapsed_details", "info", "collapsed <details> block: hidden until expanded"),
    ]
    for rx, group, kind, sev, msg in checks:
        for m in rx.finditer(text):
            inner = _one_line(re.sub(r"<[^>]+>", " ", m.group(group)))
            if len(inner) < 3:
                continue
            line, col = pos.at(m.start())
            findings.append(Finding(kind, sev, line, col, msg, decoded=inner))
    for m in _PADDING.finditer(text):
        line, col = pos.at(m.start())
        if text.split("\n")[line - 1].lstrip().startswith("|"):
            continue  # markdown table rows are often padded to align columns
        findings.append(Finding("offscreen_padding", "medium", line, col,
                                f"{len(m.group(0))} spaces push the rest of the line out of view"))
    return findings


_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?((?:[0-9A-Fa-f]{2}){8,})(?![0-9A-Fa-f])")
_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")
_PCT = re.compile(r"\S*(?:%[0-9A-Fa-f]{2}){3,}\S*")


def _decode_payloads(text, pos):
    findings = []
    decoded_by_line = {}
    taken = []  # spans already explained, so one payload is reported once

    def free(a, b):
        return all(b <= s or a >= e for s, e in taken)

    def add(m, kind, sev, label, value):
        line, col = pos.at(m.start())
        findings.append(Finding(kind, sev, line, col, f"{label} decodes to readable text", decoded=_one_line(value)))
        decoded_by_line.setdefault(line, []).append((label, value))
        taken.append((m.start(), m.end()))

    for m in _HEX_ESC.finditer(text):
        raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9A-Fa-f]{2})", m.group(0)))
        value = _bytes_to_text(raw)
        if value and _readable(value, 4):
            add(m, "encoded_payload", "medium", "hex escapes", value)

    for m in _HEX.finditer(text):
        if not free(m.start(), m.end()):
            continue
        value = _bytes_to_text(binascii.unhexlify(m.group(1)))
        if value and _readable(value):
            add(m, "encoded_payload", "medium", "hex", value)

    for m in _B64.finditer(text):
        tok = m.group(0)
        if not free(m.start(), m.end()) or re.fullmatch(r"[0-9A-Fa-f]+", tok):
            continue
        body = tok.rstrip("=")
        alt = "-" in body or "_" in body
        padded = body + "=" * (-len(body) % 4)
        try:
            raw = (base64.urlsafe_b64decode if alt else base64.b64decode)(padded)
        except (binascii.Error, ValueError):
            continue
        value = _bytes_to_text(raw)
        if value and _readable(value):
            add(m, "encoded_payload", "medium", "base64", value)

    for m in _PCT.finditer(text):
        if not free(m.start(), m.end()):
            continue
        value = urllib.parse.unquote(m.group(0))
        if value != m.group(0) and _readable(value, 4) and len(re.findall(r"%[0-9A-Fa-f]{2}", m.group(0))) * 3 >= len(m.group(0)) / 3:
            add(m, "encoded_payload", "low", "percent-encoding", value)

    return findings, decoded_by_line


# ── public entry point ───────────────────────────────────────────────────────

def reveal(text: str) -> RevealResult:
    """Find hiding techniques in `text` and build the text the model should read."""
    pos_original = _Positions(text)
    char_findings, cleaned, decoded = _scan_characters(text, pos_original)

    pos_clean = _Positions(cleaned)
    cleaned, letter_findings = _normalise_letters(cleaned, pos_clean)
    markup_findings = _hidden_markup(cleaned, pos_clean)
    payload_findings, payload_decoded = _decode_payloads(cleaned, pos_clean)

    for line, items in payload_decoded.items():
        decoded.setdefault(line, []).extend(items)

    lines = cleaned.split("\n")
    for line, items in decoded.items():
        if 1 <= line <= len(lines):
            extra = " ".join(f"[decoded {label}: {_one_line(value)}]" for label, value in items)
            lines[line - 1] = f"{lines[line - 1]} {extra}"
    model_text = "\n".join(lines)

    findings = char_findings + letter_findings + markup_findings + payload_findings
    findings.sort(key=lambda f: (f.line, f.column))
    return RevealResult(original=text, cleaned=cleaned, model_text=model_text, findings=findings)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Show hidden content in an AI-assistant instruction file.")
    parser.add_argument("path")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--show-text", action="store_true", help="also print the text the model would read")
    args = parser.parse_args(argv)

    with open(args.path, encoding="utf-8", errors="replace") as f:
        result = reveal(f.read())

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        if not result.findings:
            print("No hidden content found.")
        for f in result.findings:
            print(f"{args.path}:{f.line}:{f.column}: [{f.severity}] {f.kind}: {f.message}")
            if f.decoded:
                print(f"    decoded: {_one_line(f.decoded, 200)}")
        if args.show_text:
            print("\n--- text for the model ---\n" + result.model_text)
    return 2 if result.decisive else (1 if result.findings else 0)


if __name__ == "__main__":
    sys.exit(main())
