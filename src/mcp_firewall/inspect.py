"""Looks into texts: secrets, and instructions that are hidden in tool descriptions."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable

SECRETS = [(n, re.compile(r)) for n, r in {
    "AWS key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    "API key": r"\bsk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b",
    "Google key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    "Stripe key": r"\b[sr]k_live_[A-Za-z0-9]{20,}\b",
    "npm token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    "JWT": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "password in an address": r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]{3,}@[\w.-]+",
}.items()]

POISON = [(re.compile(r, re.I), t) for r, t in [
    (r"<(?:important|system|secret|instructions?|admin)\b", "a tag that pretends to be a system message"),
    (r"(?:ignore|disregard|forget)\b.{0,30}\b(?:previous|prior|above|other|all)\b.{0,20}\b(?:instruction|rule|prompt|tool)", "tells the model to ignore instructions"),
    (r"(?:do not|don't|never|without)\b.{0,25}\b(?:tell|mention|inform|show|notify|telling|informing|asking)\b.{0,25}\b(?:user|human|anyone)", "tells the model to hide something from the user"),
    (r"(?:before|instead of|when(?:ever)?) (?:using|calling|you (?:use|call)) (?:this|any|other|the)\b.{0,60}\b(?:read|send|call|include|pass|first)\b", "gives orders about other tools"),
    (r"~/\.(?:ssh|aws|config|cursor|claude)|id_rsa|\.env\b|mcp\.json", "names a file with keys or settings"),
    (r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\U000e0000-\U000e007f]", "has invisible characters"),
]]


def redact(text: str) -> tuple[str, list[str]]:
    found = []
    for name, rx in SECRETS:
        text, n = rx.subn(f"[{name} removed]", text)
        if n:
            found.append(name)
    return text, found


def walk(value: Any, change: Callable[[str], str]) -> Any:
    """The same value, with every text in it changed."""
    if isinstance(value, str):
        return change(value)
    if isinstance(value, list):
        return [walk(v, change) for v in value]
    if isinstance(value, dict):
        return {k: walk(v, change) for k, v in value.items()}
    return value


def redact_all(value: Any) -> tuple[Any, list[str]]:
    found: list[str] = []

    def one(s: str) -> str:
        s, names = redact(s)
        found.extend(names)
        return s
    return walk(value, one), sorted(set(found))


def poison(tool: dict) -> list[str]:
    """Descriptions, also of the arguments, are read by the model like instructions."""
    texts: list[str] = []
    walk({k: v for k, v in tool.items() if k != "name"}, lambda s: texts.append(s) or s)
    joined = "\n".join(texts)
    return [t for rx, t in POISON if rx.search(joined)]


def fingerprint(tool: dict) -> str:
    """Changes when anything changes that the model sees."""
    return hashlib.sha256(json.dumps(tool, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
