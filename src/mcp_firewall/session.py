"""What the agent has seen in this session. Several servers share it through one small database file."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path


class Session:
    def __init__(self, path: str | Path = ":memory:", name: str = "default"):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.name = name
        self.db = sqlite3.connect(str(path), check_same_thread=False, timeout=10, isolation_level=None)
        self.db.execute("CREATE TABLE IF NOT EXISTS seen (session TEXT, label TEXT, source TEXT, at REAL, PRIMARY KEY (session, label))")
        self.db.execute("CREATE TABLE IF NOT EXISTS calls (session TEXT, tool TEXT, at REAL)")

    def see(self, label: str, source: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO seen VALUES (?,?,?,?)", (self.name, label, source, time.time()))

    def seen(self) -> dict[str, str]:
        return dict(self.db.execute("SELECT label, source FROM seen WHERE session=?", (self.name,)))

    def count(self, tool: str) -> None:
        self.db.execute("INSERT INTO calls VALUES (?,?,?)", (self.name, tool, time.time()))

    def calls(self, seconds: float | None = None, tool: str | None = None) -> int:
        q, a = "SELECT COUNT(*) FROM calls WHERE session=?", [self.name]
        if seconds:
            q, a = q + " AND at>?", a + [time.time() - seconds]
        if tool:
            q, a = q + " AND tool=?", a + [tool]
        return self.db.execute(q, a).fetchone()[0]

    def reset(self) -> None:
        for t in ("seen", "calls"):
            self.db.execute(f"DELETE FROM {t} WHERE session=?", (self.name,))
