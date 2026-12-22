"""Starts the real server and passes messages through the firewall. MCP over stdio is one JSON text per line."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
from typing import Any, BinaryIO

from .engine import Firewall

MAX_LINE = 50_000_000


def start(command: list[str]) -> subprocess.Popen:
    exe = shutil.which(command[0]) or command[0]     # finds npx.cmd on Windows
    return subprocess.Popen([exe, *command[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def run(fw: Firewall, command: list[str], stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    stdin, stdout = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    server = start(command)
    decide = threading.Lock()                        # one decision at a time, or two calls could both be the last one
    out_lock, in_lock = threading.Lock(), threading.Lock()

    def write(stream: BinaryIO, lock: threading.Lock, msg: Any) -> None:
        with lock:
            stream.write(json.dumps(msg, ensure_ascii=False).encode() + b"\n")
            stream.flush()

    def pump(source: BinaryIO, handler, forward, back) -> None:
        while line := source.readline(MAX_LINE):
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                fw.log({"event": "not JSON", "allowed": False})
                continue                             # servers that print other text would break the client
            with decide:
                on, answer = handler(msg)
            if on is not None:
                write(*forward, on)
            if answer is not None:
                write(*back, answer)

    to_client, to_server = (stdout, out_lock), (server.stdin, in_lock)

    def client() -> None:
        try:
            pump(stdin, fw.from_client, to_server, to_client)
        except (BrokenPipeError, ValueError, OSError):
            pass
        try:
            server.stdin.close()
        except OSError:
            pass

    threading.Thread(target=client, daemon=True).start()
    try:
        pump(server.stdout, fw.from_server, to_client, to_server)
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    try:
        return server.wait(5)
    except subprocess.TimeoutExpired:
        server.kill()
        return 1


def list_tools(command: list[str], timeout: float = 60) -> list[dict]:
    """Asks a server for its tools, for a first policy."""
    server = start(command)
    timer = threading.Timer(timeout, server.kill)
    timer.start()

    def ask(id: int | None, method: str, params: dict) -> Any:
        server.stdin.write(json.dumps({"jsonrpc": "2.0", **({"id": id} if id else {}), "method": method, "params": params}).encode() + b"\n")
        server.stdin.flush()
        while id and (line := server.stdout.readline(MAX_LINE)):
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict) and msg.get("id") == id and "method" not in msg:
                if "error" in msg:
                    raise RuntimeError(msg["error"].get("message", "error"))
                return msg.get("result", {})
        if id:
            raise RuntimeError("the server stopped or did not answer")

    try:
        ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcp-firewall", "version": "1.0.0"}})
        ask(None, "notifications/initialized", {})
        tools, cursor, id = [], None, 2
        while True:
            r = ask(id, "tools/list", {"cursor": cursor} if cursor else {})
            tools += r.get("tools", [])
            cursor, id = r.get("nextCursor"), id + 1
            if not cursor or id > 50:
                return tools
    finally:
        timer.cancel()
        server.kill()
        server.wait()
