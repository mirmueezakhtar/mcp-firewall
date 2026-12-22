from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .audit import Audit, verify
from .engine import Firewall
from .inspect import poison
from .policy import Policy, PolicyError, guess_labels
from .proxy import list_tools, run
from .session import Session
from .term import paint

HOME = Path(os.environ.get("MCP_FIREWALL_HOME", Path.home() / ".mcp-firewall"))


def _files(policy: str) -> Path:
    return Path(policy).with_suffix(".lock.json")


def _ui(argv: list[str]) -> int:
    from .dashboard import APP, actions
    from .webapp import serve
    p = argparse.ArgumentParser(prog="mcp-firewall ui", description="Opens the dashboard in the browser.")
    p.add_argument("--port", type=int, default=0, help="default: a free one")
    p.add_argument("--no-browser", action="store_true", help="only print the address")
    a = p.parse_args(argv)
    return serve(APP, actions(HOME), a.port, not a.no_browser)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["ui"]:
        return _ui(argv[1:])
    command = []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    p = argparse.ArgumentParser(prog="mcp-firewall", description="Firewall between an AI agent and an MCP server.",
                                epilog="Write the command of the real server after --, for example: mcp-firewall run -p files.json -- npx -y some-mcp-server. 'mcp-firewall ui' opens the dashboard in the browser.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="what", required=True)
    session = os.environ.get("MCP_FIREWALL_SESSION", "default")
    for name, text in (("init", "ask the server for its tools and write a first policy"), ("run", "start the server behind the firewall"), ("accept", "accept the tools as they are now")):
        c = sub.add_parser(name, help=text)
        c.add_argument("-p", "--policy", required=True)
        if name == "run":
            c.add_argument("--session", default=session, help="servers with the same name share what the agent has seen")
            c.add_argument("--log", default=str(HOME / "audit.jsonl"))
    c = sub.add_parser("reset", help="forget what the agent has seen, for a new conversation")
    c.add_argument("--session", default=session)
    c = sub.add_parser("verify", help="check if somebody changed the log")
    c.add_argument("log", nargs="?", default=str(HOME / "audit.jsonl"))
    a = p.parse_args(argv)
    if a.what in ("init", "run", "accept") and not command:
        p.error("the command of the server is missing, write it after --")

    try:
        if a.what == "reset":
            Session(HOME / "session.db", a.session).reset()
            print(f"session '{a.session}' starts again", file=sys.stderr)
        elif a.what == "verify":
            bad = verify(a.log)
            print(f"line {bad} does not fit, the log was changed" if bad else "the log is complete and unchanged")
            return 1 if bad else 0
        elif a.what == "init":
            if Path(a.policy).exists():
                print(f"error: {a.policy} exists already", file=sys.stderr)
                return 2
            tools = list_tools(command)
            doc = {"server": Path(a.policy).stem, "default": "deny", "roots": [], "limits": {"calls_per_minute": 60, "calls_per_session": 1000}, "tools": {}}
            for t in tools:
                bad = poison(t)
                doc["tools"][t["name"]] = {"action": "deny" if bad else "allow", "labels": sorted(guess_labels(t))}
                print(paint(f"  {'DENY ' if bad else 'allow'} {t['name']:30} {', '.join(sorted(guess_labels(t))) or '-'}" + (f"   ({bad[0]})" if bad else ""), sys.stderr), file=sys.stderr)
            Path(a.policy).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            print(f"\nwrote {a.policy}. The labels are guessed from names, so read them before you use the policy.", file=sys.stderr)
        elif a.what == "accept":
            policy = Policy.load(a.policy)
            tools = [t for t in list_tools(command) if policy.rule(t["name"]).action == "allow"]
            for t in tools:
                print(f"\n{t['name']}\n  {t.get('description', '')}" + "".join(f"\n  WARNING: {b}" for b in poison(t)))
            if input(f"\nAccept these {len(tools)} tools? [y/N] ").strip().lower() != "y":
                return 1
            fw = Firewall(policy, lock=_files(a.policy))
            fw.lock = {}
            fw.accept(tools)
        else:
            policy = Policy.load(a.policy)
            fw = Firewall(policy, Session(HOME / "session.db", a.session), _files(a.policy), Audit(a.log, policy.server))
            return run(fw, command)
    except (PolicyError, OSError, RuntimeError, ValueError) as e:
        print(f"mcp-firewall: {e}", file=sys.stderr)
        return 2
    return 0
