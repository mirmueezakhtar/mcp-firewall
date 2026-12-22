"""The dashboard: a small web server that only this computer can reach."""

from __future__ import annotations

import base64
import hmac
import json
import pkgutil
import secrets
import tempfile
import webbrowser
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

MAX_BODY = 90_000_000


class UserError(Exception):
    """A problem that the person can fix. The text is shown in the page."""


@contextmanager
def uploads(files: Any) -> Iterator[list[Path]]:
    """Puts the files of the page into a temporary folder, which is deleted afterwards."""
    with tempfile.TemporaryDirectory() as d:
        out = []
        for i, f in enumerate(files or []):
            name = "".join(c for c in Path(str(f["name"]).replace("\\", "/")).name if c.isprintable() and c not in '<>:"|?*') or "file"
            folder = Path(d) / str(i)
            folder.mkdir()
            p = folder / name
            p.write_bytes(base64.b64decode(f["data"]))
            out.append(p)
        yield out


def build(app: dict[str, Any], actions: dict[str, Callable[[dict], dict]], port: int = 0) -> ThreadingHTTPServer:
    token = secrets.token_urlsafe(24)
    config = json.dumps({**app, "token": token}).replace("<", "\\u003c")
    page = (pkgutil.get_data(__package__, "dashboard.html") or b"").decode().replace("__APP__", config).replace("__NAME__", app["name"]).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def answer(self, code: int, body: bytes, kind: str) -> None:
            self.send_response(code)
            for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                         "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def local(self) -> bool:
            # a web page on the internet can point its own name at 127.0.0.1, but then the name is in "Host"
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            if host in ("127.0.0.1", "localhost"):
                return True
            self.answer(403, b"only for this computer", "text/plain")
            return False

        def do_GET(self) -> None:
            if self.local():
                if self.path == "/":
                    self.answer(200, page, "text/html; charset=utf-8")
                elif self.path == "/font.woff2":
                    self.answer(200, pkgutil.get_data(__package__, "archivo.woff2") or b"", "font/woff2")
                else:
                    self.answer(404, b"not found", "text/plain")

        def do_POST(self) -> None:
            if not self.local():
                return
            action = actions.get(self.path.removeprefix("/api/"))
            size = int(self.headers.get("Content-Length") or 0)
            if not action or size > MAX_BODY or not hmac.compare_digest(self.headers.get("X-Token", ""), token):
                self.close_connection = True
                return self.answer(403 if action else 404, b'{"error":"This page is out of date. Load it again."}', "application/json")
            try:
                result = action(json.loads(self.rfile.read(size) or b"{}"))
            except UserError as e:
                result = {"error": str(e)}
            except Exception as e:      # the page must always get an answer
                result = {"error": f"This input could not be read ({type(e).__name__}: {e})."}
            self.answer(200, json.dumps(result, ensure_ascii=False).encode(), "application/json")

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(app: dict[str, Any], actions: dict[str, Callable[[dict], dict]], port: int = 0, browser: bool = True) -> int:
    try:
        server = build(app, actions, port)
    except OSError as e:
        print(f"error: port {port} cannot be used: {e.strerror}")
        return 2
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"{app['name']} is open at {url}\nOnly this computer can reach it. Stop with Ctrl+C.", flush=True)
    if browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
