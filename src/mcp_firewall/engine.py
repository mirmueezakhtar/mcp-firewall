"""Decides about every message. Knows nothing about processes and pipes, so it can be tested alone."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

from .inspect import fingerprint, poison, redact_all
from .policy import Policy
from .session import Session


@dataclass
class Decision:
    allowed: bool
    reason: str = ""
    owasp: str = ""     # number in the OWASP Top 10 for Agentic Applications


class Firewall:
    def __init__(self, policy: Policy, session: Session | None = None, lock: str | Path | None = None, log: Callable[[dict], None] = lambda e: None):
        self.policy, self.session, self.log = policy, session or Session(), log
        self.lock_path = Path(lock) if lock else None
        self.lock: dict[str, str] = {}
        if self.lock_path and self.lock_path.exists():
            self.lock = json.loads(self.lock_path.read_text(encoding="utf-8")).get("tools", {})
        self.hidden: dict[str, str] = {}      # tools that the agent may not see, with the reason
        self.waiting: dict[Any, tuple[str, str]] = {}   # id of a request -> (method, tool)

    # ---- one call ----

    def check(self, tool: str, args: Any) -> Decision:
        rule = self.policy.rule(tool)
        if rule.action == "deny":
            return Decision(False, "the policy does not allow this tool", "ASI02")
        if tool in self.hidden:
            return Decision(False, self.hidden[tool], "ASI04")
        if not isinstance(args, dict):
            return Decision(False, "the arguments are not an object", "ASI02")
        if rule.max_calls is not None and self.session.calls(tool=f"{self.policy.server}/{tool}") >= rule.max_calls:
            return Decision(False, f"this tool may only be used {rule.max_calls} times in a session", "ASI08")
        if self.session.calls(60) >= self.policy.calls_per_minute:
            return Decision(False, "too many calls in one minute, the agent may be in a loop", "ASI08")
        if self.session.calls() >= self.policy.calls_per_session:
            return Decision(False, "the limit of calls for this session is reached", "ASI08")
        for name, r in rule.args.items():
            value = args.get(name)
            if value is None:
                if "allow" in r:
                    return Decision(False, f"the argument '{name}' is needed", "ASI02")
                continue
            for text in ([str(v) for v in value] if isinstance(value, list) else [value if isinstance(value, str) else json.dumps(value)]):
                if "allow" in r and not re.fullmatch(r["allow"], text):
                    return Decision(False, f"the value of '{name}' is not allowed", "ASI02")
                if "deny" in r and re.search(r["deny"], text):
                    return Decision(False, f"the value of '{name}' is forbidden", "ASI02")
        for name in rule.paths:
            value = args.get(name)
            for v in value if isinstance(value, list) else [value] if value is not None else []:
                if not self.inside(v):
                    return Decision(False, f"'{name}' is outside of the allowed folders", "ASI03")
        if self.policy.trifecta and "sends" in rule.labels:
            seen = self.session.seen()
            # a tool that brings all three by itself does not need an earlier one
            if "untrusted" in seen and "private" in seen:
                return Decision(False, f"this session has read untrusted content ({seen['untrusted']}) and private data ({seen['private']}). "
                                       "Now nothing may be sent out, because hidden instructions could steal the data. Start a new session for this step", "ASI01")
            found = redact_all(args)[1]
            if found:
                return Decision(False, f"the arguments contain a secret ({', '.join(found)})", "ASI03")
        return Decision(True)

    def inside(self, value: Any) -> bool:
        if not isinstance(value, str) or "\0" in value:
            return False
        if value.lower().startswith("file:"):
            value = unquote(urlparse(value).path)
        # realpath follows links and "..", so a link inside of the folder can not lead out
        real = os.path.realpath(os.path.join(self.policy.roots[0], os.path.expanduser(value)))
        return any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in self.policy.roots)

    # ---- messages ----

    def from_client(self, msg: Any) -> tuple[Any, Any]:
        """(message for the server, answer for the client). One of them is None."""
        if not isinstance(msg, dict):
            return None, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "mcp-firewall: only single messages are allowed"}}
        method, id = msg.get("method"), msg.get("id")
        if method is None:
            return msg, None       # answer to a question of the server
        tool = ""
        if method == "tools/call":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            tool, args = str(params.get("name", "")), params.get("arguments", {})
            d = self.check(tool, {} if args is None else args)
            self.log({"event": "call", "tool": tool, "allowed": d.allowed, **({"reason": d.reason, "owasp": d.owasp} if not d.allowed else {}), "arguments": redact_all(args)[0]})
            if not d.allowed:
                if id is None:
                    return None, None
                # an error inside of the result, so that the model can read the reason
                return None, {"jsonrpc": "2.0", "id": id, "result": {"isError": True, "content": [{"type": "text", "text": f"Blocked by mcp-firewall: {d.reason}."}]}}
            self.session.count(f"{self.policy.server}/{tool}")
        elif method == "resources/read":
            for label in ("untrusted", "private"):
                self.session.see(label, f"{self.policy.server}: a resource")
        if id is not None:
            self.waiting[id if isinstance(id, (str, int)) else str(id)] = (method, tool)
        return msg, None

    def from_server(self, msg: Any) -> tuple[Any, Any]:
        """(message for the client, answer for the server)."""
        if not isinstance(msg, dict):
            return None, None
        if msg.get("method") == "sampling/createMessage" and self.policy.sampling == "deny":
            self.log({"event": "sampling", "allowed": False, "owasp": "ASI01"})
            return None, {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -1, "message": "mcp-firewall: sampling is not allowed"}}
        if "method" in msg:
            return msg, None
        method, tool = self.waiting.pop(msg.get("id"), ("", "")) if isinstance(msg.get("id"), (str, int)) else ("", "")
        if not method:
            self.log({"event": "unexpected answer", "allowed": False})
            return None, None      # nobody asked for this
        result = msg.get("result")
        if method == "tools/list" and isinstance(result, dict):
            msg = {**msg, "result": {**result, "tools": self.filter_tools(result.get("tools"))}}
        elif method == "tools/call":
            for label in self.policy.rule(tool).labels - {"sends"}:
                self.session.see(label, f"{self.policy.server}/{tool}")
        if method in ("tools/call", "resources/read", "prompts/get"):
            if self.policy.redact_secrets:
                body, found = redact_all({k: msg[k] for k in ("result", "error") if k in msg})
                if found:
                    self.log({"event": "secret removed", "tool": tool, "kinds": found, "owasp": "ASI03"})
                    msg = {**msg, **body}
            size = len(json.dumps(msg.get("result")))
            if size > self.policy.max_result_chars:
                self.log({"event": "result too long", "tool": tool, "chars": size})
                msg = {"jsonrpc": "2.0", "id": msg["id"], "result": {"isError": True, "content": [{"type": "text", "text": f"mcp-firewall: the result has {size:,} characters, {self.policy.max_result_chars:,} are allowed. Ask for less."}]}}
        return msg, None

    def filter_tools(self, tools: Any) -> list[dict]:
        out, first = [], not self.lock
        for t in tools if isinstance(tools, list) else []:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                continue
            name, mark, why = t["name"], fingerprint(t), ""
            if self.policy.rule(name).action == "deny":
                continue
            bad = poison(t)
            if self.lock.get(name) == mark:
                pass                                       # a person has accepted exactly this text
            elif bad:
                why = f"suspicious description: {bad[0]}"
            elif name in self.lock:
                why = "the description of the tool has changed since it was accepted"
            elif not first:
                why = "the tool is new and nobody has accepted it"
            if why:
                self.hidden[name] = why
                self.log({"event": "tool hidden", "tool": name, "reason": why, "owasp": "ASI04"})
            else:
                self.hidden.pop(name, None)
                out.append(t)
        if first and self.lock_path and out:
            self.accept(out)
        return out

    def accept(self, tools: list[dict]) -> None:
        self.lock = {**self.lock, **{t["name"]: fingerprint(t) for t in tools}}
        if self.lock_path:
            self.lock_path.write_text(json.dumps({"tools": dict(sorted(self.lock.items()))}, indent=2) + "\n", encoding="utf-8")
