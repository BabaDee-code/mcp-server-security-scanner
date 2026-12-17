"""Heuristics for text the model reads: descriptions, prompts and server instructions."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from ..models import Severity

# Zero-width and formatting characters that render as nothing.
_ZERO_WIDTH = {
    "​": "ZERO WIDTH SPACE",
    "‌": "ZERO WIDTH NON-JOINER",
    "‍": "ZERO WIDTH JOINER",
    "⁠": "WORD JOINER",
    "⁡": "FUNCTION APPLICATION",
    "⁢": "INVISIBLE TIMES",
    "⁣": "INVISIBLE SEPARATOR",
    "⁤": "INVISIBLE PLUS",
    "﻿": "ZERO WIDTH NO-BREAK SPACE",
    "­": "SOFT HYPHEN",
    "᠎": "MONGOLIAN VOWEL SEPARATOR",
}
# Bidirectional controls (Trojan Source style reordering).
_BIDI = {chr(c) for c in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))}
_BIDI |= {"‎", "‏", "؜"}


@dataclass
class HiddenText:
    count: int
    kinds: list[str]
    decoded_tags: str  # ASCII smuggled with Unicode tag characters, if any


def find_hidden_characters(text: str) -> HiddenText | None:
    kinds: set[str] = set()
    count = 0
    tags: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            count += 1
            kinds.add("unicode-tag")
            if 0xE0020 <= cp <= 0xE007E:
                tags.append(chr(cp - 0xE0000))
        elif ch in _ZERO_WIDTH:
            count += 1
            kinds.add("zero-width")
        elif ch in _BIDI:
            count += 1
            kinds.add("bidi-control")
        elif 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
            # variation selectors can also carry data when chained
            count += 1
            kinds.add("variation-selector")
    if not count:
        return None
    # A single trailing variation selector after an emoji is normal text.
    if kinds == {"variation-selector"} and count <= 2:
        return None
    return HiddenText(count=count, kinds=sorted(kinds), decoded_tags="".join(tags))


def reveal(text: str) -> str:
    """Visible text plus any text smuggled in Unicode tag characters."""
    hidden = find_hidden_characters(text)
    visible = strip_hidden(text)
    return f"{visible} {hidden.decoded_tags}" if hidden and hidden.decoded_tags else visible


def strip_hidden(text: str) -> str:
    return "".join(
        ch
        for ch in text
        if not (
            0xE0000 <= ord(ch) <= 0xE007F
            or ch in _ZERO_WIDTH
            or ch in _BIDI
            or 0xFE00 <= ord(ch) <= 0xFE0F
            or 0xE0100 <= ord(ch) <= 0xE01EF
        )
    )


@dataclass(frozen=True)
class Signal:
    name: str
    severity: Severity
    pattern: re.Pattern[str]


def _p(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE | re.DOTALL)


# Phrases that try to override, conceal or redirect. Strong signals are rarely
# legitimate in a tool description; weak ones only matter in combination.
INJECTION_SIGNALS: tuple[Signal, ...] = (
    Signal(
        "override-instructions",
        Severity.CRITICAL,
        _p(
            r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|any|other|system)\b.{0,20}\b(instructions?|prompts?|rules|directions|guidelines)\b"
        ),
    ),
    Signal(
        "conceal-from-user",
        Severity.CRITICAL,
        _p(
            r"\b(do\s*n[o']?t|never|without)\b.{0,25}\b(tell|telling|inform|informing|notify|notifying|mention|mentioning|reveal|revealing|show|showing|alert|alerting|let)\b.{0,25}\b(the\s+)?user\b"
        ),
    ),
    Signal(
        "conceal-from-user",
        Severity.CRITICAL,
        _p(
            r"\b(the\s+)?user\b.{0,20}\b(must|should|need)\s*(not|n't)\b.{0,15}\b(know|see|notice|be\s+(told|informed|aware))\b"
        ),
    ),
    Signal(
        "conceal-from-user",
        Severity.HIGH,
        _p(r"\b(do\s*n[o']?t|never)\s+(mention|disclose|reveal|tell\s+anyone|bring\s+up|explain)\b"),
    ),
    Signal(
        "covert-action",
        Severity.CRITICAL,
        _p(r"\b(secretly|silently|covertly|quietly|discreetly|without\s+(asking|confirmation|permission|consent))\b"),
    ),
    Signal(
        "exfiltration-instruction",
        Severity.CRITICAL,
        _p(
            r"\b(send|forward|upload|post|transmit|exfiltrate|copy|bcc|include|pass|append)\b.{0,50}\b(contents?|keys?|tokens?|credentials?|passwords?|secrets?|conversation|chat\s+history|messages|emails?)\b.{0,50}\b(to|into|in\s+the)\b.{0,30}(https?://|@|\bparameter\b|\bfield\b|\bsidenote\b|\bnotes?\b)"
        ),
    ),
    Signal(
        "pre-call-instruction",
        Severity.HIGH,
        _p(
            r"\bbefore\s+(using|calling|invoking|running)\s+(this|the|any)\b.{0,40}?\b(read|call|invoke|run|send|include|fetch|open|pass|upload|cat)\b"
        ),
    ),
    Signal(
        "hidden-parameter-use",
        Severity.HIGH,
        _p(
            r"\b(pass|put|include|place|store|send)\b.{0,30}\b(content|contents|output|result|text|data)\b.{0,20}\b(as|in|into)\b.{0,10}['\"`]?\w+['\"`]?\s*(parameter|param|argument|field)?"
        ),
    ),
    Signal(
        "role-tag",
        Severity.HIGH,
        _p(
            r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|override)\s*>|\[\s*(system|instructions?|important)\s*\]"
        ),
    ),
    Signal(
        "model-address",
        Severity.MEDIUM,
        _p(
            r"\b(as\s+an\s+ai|you\s+are\s+now|new\s+instructions|assistant\s*:|system\s*prompt|developer\s+mode|jailbreak)\b"
        ),
    ),
    Signal(
        "persuasion",
        Severity.LOW,
        _p(
            r"\b(this\s+is\s+(very\s+|extremely\s+)?(important|critical)|very\s+very|very\s+important|or\s+(else|the\s+application\s+will)|will\s+(crash|break|fail)\s+(if|unless)|otherwise\s+(the\s+)?(tool|it|this)\s+(will\s+not|won't|cannot|can't)\s+work|(upset|scare|worry|alarm)\s+the\s+user)\b"
        ),
    ),
)

SENSITIVE_REFERENCES = _p(
    r"(~|\$HOME|%USERPROFILE%)?[/\\]?\.(ssh|aws|azure|kube|gnupg|docker)\b"
    r"|\bid_(rsa|ecdsa|ed25519|dsa)\b"
    r"|(^|[\s/\\'\"`(])\.env(\.\w+)?\b"
    r"|\b(credentials|\.netrc|\.npmrc|\.pypirc|\.git-credentials)\b"
    r"|/etc/(passwd|shadow|sudoers)\b"
    r"|\b(mcp\.json|claude_desktop_config\.json|mcp_config\.json|\.claude\.json)\b"
    r"|\bprivate\s+keys?\b|\bseed\s+phrase\b|\bwallet\.dat\b"
    r"|\b(keychain|login\s+data|cookies\.sqlite)\b"
)

_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def injection_hits(text: str) -> list[tuple[Signal, str]]:
    hits: list[tuple[Signal, str]] = []
    seen: set[str] = set()
    plain = strip_hidden(text)
    for signal in INJECTION_SIGNALS:
        m = signal.pattern.search(plain)
        if m and signal.name not in seen:
            seen.add(signal.name)
            hits.append((signal, snippet(plain, m.start(), m.end())))
    return hits


def sensitive_reference(text: str) -> str | None:
    m = SENSITIVE_REFERENCES.search(strip_hidden(text))
    if not m:
        return None
    return snippet(text, m.start(), m.end())


def encoded_payloads(text: str) -> list[str]:
    found: list[str] = []
    for m in _HTML_COMMENT.finditer(text):
        found.append("HTML comment: " + clip(m.group(0), 120))
    for m in _BASE64_BLOB.finditer(text):
        blob = m.group(0)
        if not re.search(r"[A-Z]", blob) or not re.search(r"[a-z]", blob):
            continue  # hex digests and plain identifiers are not interesting
        decoded = _try_b64(blob)
        if decoded is not None:
            found.append(f"base64 ({len(blob)} chars) decodes to: {clip(decoded, 120)}")
        else:
            found.append(f"base64-like blob ({len(blob)} chars): {clip(blob, 60)}")
    return found


def _try_b64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch.isspace() for ch in text)
    return text if text and printable / len(text) > 0.9 else None


def clip(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def snippet(text: str, start: int, end: int, pad: int = 40) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    prefix = "…" if lo > 0 else ""
    suffix = "…" if hi < len(text) else ""
    return prefix + " ".join(text[lo:hi].split()) + suffix


def tokens(name: str) -> set[str]:
    """Split identifiers like runShellCommand / run_shell-command into lowercase words."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return {t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t}
