"""Log of all decisions. Every line has the hash of the line before, so a changed or deleted line is noticed."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path


def _hash(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()


class Audit:
    def __init__(self, path: str | Path, server: str):
        self.path, self.server, self.lock = Path(path), server, threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        self.last = _hash(lines[-1]) if lines else ""

    def __call__(self, event: dict) -> None:
        with self.lock:
            line = json.dumps({"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "server": self.server, **event, "previous": self.last}, ensure_ascii=False)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            self.last = _hash(line)


def verify(path: str | Path) -> int | None:
    """Number of the first line that does not fit, None if all is fine. Cut off lines at the end are not noticed."""
    last = ""
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        try:
            if json.loads(line).get("previous") != last:
                return n
        except (ValueError, AttributeError):
            return n
        last = _hash(line)
    return None
