"""The policy file: what every tool may do."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LABELS = ("untrusted", "private", "sends")
ACTIONS = ("allow", "deny")
TOP = {"server", "default", "tools", "roots", "limits", "sampling", "redact_secrets", "trifecta"}
RULE = {"action", "labels", "args", "paths", "max_calls"}


class PolicyError(Exception):
    pass


@dataclass
class ToolRule:
    action: str = "allow"
    labels: set[str] = field(default_factory=set)
    args: dict[str, dict[str, Any]] = field(default_factory=dict)   # {"url": {"allow": "...", "deny": "..."}}
    paths: list[str] = field(default_factory=list)                  # arguments that are files and must stay inside of the roots
    max_calls: int | None = None


@dataclass
class Policy:
    server: str = "server"
    default: str = "deny"
    tools: dict[str, ToolRule] = field(default_factory=dict)
    roots: list[str] = field(default_factory=list)
    calls_per_minute: int = 60
    calls_per_session: int = 1000
    max_result_chars: int = 200_000
    sampling: str = "deny"
    redact_secrets: bool = True
    trifecta: bool = True

    @classmethod
    def from_dict(cls, d: Any) -> "Policy":
        if not isinstance(d, dict):
            raise PolicyError("the policy must be a JSON object")
        _known(d, TOP, "the policy")   # a typing mistake must not switch a rule off
        p = cls(server=str(d.get("server", "server")), default=_action(d.get("default", "deny"), "default"),
                sampling=_action(d.get("sampling", "deny"), "sampling"), redact_secrets=bool(d.get("redact_secrets", True)), trifecta=bool(d.get("trifecta", True)))
        p.roots = [os.path.realpath(os.path.expanduser(str(r))) for r in d.get("roots", [])]
        limits = d.get("limits", {})
        _known(limits, {"calls_per_minute", "calls_per_session", "max_result_chars"}, "limits")
        for k, v in limits.items():
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                raise PolicyError(f"limits.{k} must be a number above 0")
            setattr(p, k, v)
        for name, r in d.get("tools", {}).items():
            r = {"action": r} if isinstance(r, str) else r
            _known(r, RULE, f"tool {name}")
            labels = set(r.get("labels", []))
            if labels - set(LABELS):
                raise PolicyError(f"tool {name}: unknown label {', '.join(sorted(labels - set(LABELS)))}, use {', '.join(LABELS)}")
            for arg, rule in r.get("args", {}).items():
                _known(rule, {"allow", "deny"}, f"tool {name}, argument {arg}")
                for rx in rule.values():
                    try:
                        re.compile(rx)
                    except (re.error, TypeError) as e:
                        raise PolicyError(f"tool {name}, argument {arg}: {e}")
            if r.get("paths") and not p.roots:
                raise PolicyError(f"tool {name} has paths, but the policy has no roots")
            p.tools[name] = ToolRule(_action(r.get("action", "allow"), name), labels, r.get("args", {}), list(r.get("paths", [])), r.get("max_calls"))
        return p

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        try:
            return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        except OSError as e:
            raise PolicyError(f"cannot read {path}: {e.strerror}")
        except (ValueError, AttributeError, TypeError) as e:
            raise PolicyError(f"{path}: {e}")

    def rule(self, tool: str) -> ToolRule:
        if tool in self.tools:
            return self.tools[tool]
        best = [k for k in self.tools if any(c in k for c in "*?[") and fnmatch.fnmatchcase(tool, k)]
        if best:
            return self.tools[max(best, key=len)]
        # nobody has looked at this tool, so expect everything of it
        return ToolRule(self.default, set(LABELS))


def _known(d: Any, keys: set[str], where: str) -> None:
    if not isinstance(d, dict):
        raise PolicyError(f"{where} must be an object")
    if set(d) - keys:
        raise PolicyError(f"unknown setting in {where}: {', '.join(sorted(set(d) - keys))}")


def _action(v: Any, where: str) -> str:
    if v not in ACTIONS:
        raise PolicyError(f"{where}: use allow or deny, not {v!r}")
    return v


GUESS = {
    "untrusted": r"fetch|browse|web|url|http|search|scrape|crawl|email|mail|inbox|message|issue|comment|pull_?request|ticket|slack|download|rss|review",
    "private": r"file|read|query|sql|database|\bdb|email|mail|inbox|message|calendar|contact|secret|env|repo|document|drive|note|memory|customer|list_",
    "sends": r"send|post|write|create|update|publish|upload|push|fetch|http|url|request|email|mail|comment|webhook|slack|execute|run|shell|command|share|delete|navigate",
}


def guess_labels(tool: dict) -> set[str]:
    """A first suggestion from name and description. A person has to check it."""
    text = f"{tool.get('name', '')} {tool.get('description', '')[:300]} {' '.join((tool.get('inputSchema') or {}).get('properties', {}))}".lower()
    return {label for label, rx in GUESS.items() if re.search(rx, text)}
