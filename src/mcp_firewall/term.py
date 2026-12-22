"""Colors for the terminal. Off in files, pipes and with NO_COLOR."""

from __future__ import annotations

import os
import re
import sys

RED, ORANGE, YELLOW, GREEN, GRAY = "1;31", "38;5;208", "33", "32", "90"
WORDS = {"MALICIOUS": RED, "CRITICAL": RED, "STOP": RED, "NOW": RED, "DENY": RED, "HIGH": ORANGE, "THIS WEEK": ORANGE, "SUSPICIOUS": YELLOW, "REVIEW": YELLOW, "MEDIUM": YELLOW,
         "THIS MONTH": YELLOW, "CLEAN": GREEN, "OK": GREEN, "allow": GREEN, "LOW": GRAY, "NORMAL UPDATES": GRAY}
START = re.compile(r"^(\s*)(" + "|".join(sorted(WORDS, key=len, reverse=True)) + r")(?=\s|$)", re.M)


def paint(text: str, stream=None) -> str:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") or not stream.isatty():
        return text
    if os.name == "nt":
        os.system("")      # switches the colors on in old Windows terminals
    text = START.sub(lambda m: f"{m[1]}\033[{WORDS[m[2]]}m{m[2]}\033[0m", text)
    return re.sub(r"\[(T\d{4}(?:\.\d+)?)\]", rf"\033[{GRAY}m[\1]\033[0m", text)
