"""Policy file loading and validation.

A policy is a JSON document:

{
  "version": 1,
  "default": "deny",                      # unknown tools are denied
  "redact_keys": ["password", "token"],   # argument keys masked in the audit log
  "tools": {
    "read_file": {
      "schema": {...JSON Schema for the arguments...},
      "paths": {"args": ["path"], "roots": ["/srv/app/data"], "deny_globs": ["**/.env"]},
      "urls": {"args": ["url"], "allow_hosts": ["api.example.com"], "schemes": ["https"]},
      "deny_patterns": {"query": ["(?i)drop\\s+table"]},
      "rate_limit": {"max_calls": 5, "per_seconds": 60},
      "max_calls_per_session": 20,
      "require_approval": false,
      "approval_if": [{"arg": "amount", "gt": 100}]
    }
  }
}
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError


class PolicyError(ValueError):
    """Raised when a policy file is malformed."""


_TOOL_KEYS = {
    "schema",
    "paths",
    "urls",
    "deny_patterns",
    "rate_limit",
    "max_calls_per_session",
    "require_approval",
    "approval_if",
    "description",
}
_CMP_OPS = {"gt", "gte", "lt", "lte", "eq", "in"}


@dataclass
class ToolRule:
    name: str
    schema: dict[str, Any] | None = None
    path_args: list[str] = field(default_factory=list)
    path_roots: list[str] = field(default_factory=list)
    path_deny_globs: list[str] = field(default_factory=list)
    url_args: list[str] = field(default_factory=list)
    url_allow_hosts: list[str] = field(default_factory=list)
    url_schemes: list[str] = field(default_factory=lambda: ["https"])
    deny_patterns: dict[str, list[re.Pattern[str]]] = field(default_factory=dict)
    rate_max: int | None = None
    rate_window: float | None = None
    max_per_session: int | None = None
    require_approval: bool = False
    approval_if: list[dict[str, Any]] = field(default_factory=list)
    validator: Draft202012Validator | None = None


@dataclass
class Policy:
    tools: dict[str, ToolRule]
    default: str = "deny"
    redact_keys: list[str] = field(default_factory=list)

    def rule(self, name: str) -> ToolRule | None:
        return self.tools.get(name)


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise PolicyError(msg)


def _str_list(value: Any, where: str) -> list[str]:
    _need(isinstance(value, list) and all(isinstance(v, str) for v in value), f"{where} must be a list of strings")
    return list(value)


def _parse_tool(name: str, raw: Any) -> ToolRule:
    _need(isinstance(raw, dict), f"tools.{name} must be an object")
    unknown = set(raw) - _TOOL_KEYS
    _need(not unknown, f"tools.{name}: unknown keys {sorted(unknown)}")
    rule = ToolRule(name=name)

    if "schema" in raw:
        _need(isinstance(raw["schema"], dict), f"tools.{name}.schema must be an object")
        try:
            Draft202012Validator.check_schema(raw["schema"])
        except SchemaError as exc:
            raise PolicyError(f"tools.{name}.schema is not a valid JSON Schema: {exc.message}") from exc
        rule.schema = raw["schema"]
        rule.validator = Draft202012Validator(raw["schema"], format_checker=Draft202012Validator.FORMAT_CHECKER)

    if "paths" in raw:
        p = raw["paths"]
        _need(isinstance(p, dict), f"tools.{name}.paths must be an object")
        rule.path_args = _str_list(p.get("args", []), f"tools.{name}.paths.args")
        rule.path_roots = _str_list(p.get("roots", []), f"tools.{name}.paths.roots")
        _need(bool(rule.path_args), f"tools.{name}.paths.args is empty")
        _need(bool(rule.path_roots), f"tools.{name}.paths.roots is empty")
        for root in rule.path_roots:
            _need(root.startswith("/"), f"tools.{name}.paths.roots: {root!r} must be absolute")
        rule.path_deny_globs = _str_list(p.get("deny_globs", []), f"tools.{name}.paths.deny_globs")

    if "urls" in raw:
        u = raw["urls"]
        _need(isinstance(u, dict), f"tools.{name}.urls must be an object")
        rule.url_args = _str_list(u.get("args", []), f"tools.{name}.urls.args")
        rule.url_allow_hosts = [h.lower() for h in _str_list(u.get("allow_hosts", []), f"tools.{name}.urls.allow_hosts")]
        rule.url_schemes = _str_list(u.get("schemes", ["https"]), f"tools.{name}.urls.schemes")
        _need(bool(rule.url_args), f"tools.{name}.urls.args is empty")

    if "deny_patterns" in raw:
        dp = raw["deny_patterns"]
        _need(isinstance(dp, dict), f"tools.{name}.deny_patterns must be an object")
        for arg, pats in dp.items():
            compiled = []
            for pat in _str_list(pats, f"tools.{name}.deny_patterns.{arg}"):
                try:
                    compiled.append(re.compile(pat))
                except re.error as exc:
                    raise PolicyError(f"tools.{name}.deny_patterns.{arg}: bad regex {pat!r}: {exc}") from exc
            rule.deny_patterns[arg] = compiled

    if "rate_limit" in raw:
        rl = raw["rate_limit"]
        _need(isinstance(rl, dict), f"tools.{name}.rate_limit must be an object")
        mc, ps = rl.get("max_calls"), rl.get("per_seconds")
        _need(isinstance(mc, int) and mc > 0, f"tools.{name}.rate_limit.max_calls must be a positive integer")
        _need(isinstance(ps, (int, float)) and ps > 0, f"tools.{name}.rate_limit.per_seconds must be positive")
        rule.rate_max, rule.rate_window = mc, float(ps)

    if "max_calls_per_session" in raw:
        m = raw["max_calls_per_session"]
        _need(isinstance(m, int) and m > 0, f"tools.{name}.max_calls_per_session must be a positive integer")
        rule.max_per_session = m

    rule.require_approval = bool(raw.get("require_approval", False))

    for i, cond in enumerate(raw.get("approval_if", [])):
        _need(isinstance(cond, dict) and isinstance(cond.get("arg"), str), f"tools.{name}.approval_if[{i}] needs an 'arg'")
        ops = set(cond) - {"arg"}
        _need(len(ops) == 1 and ops <= _CMP_OPS, f"tools.{name}.approval_if[{i}] needs exactly one of {sorted(_CMP_OPS)}")
        rule.approval_if.append(cond)

    return rule


def parse_policy(raw: Any) -> Policy:
    _need(isinstance(raw, dict), "policy must be a JSON object")
    _need(raw.get("version") == 1, "policy.version must be 1")
    default = raw.get("default", "deny")
    _need(default in ("deny", "allow"), "policy.default must be 'deny' or 'allow'")
    tools_raw = raw.get("tools")
    _need(isinstance(tools_raw, dict) and tools_raw, "policy.tools must be a non-empty object")
    tools = {name: _parse_tool(name, spec) for name, spec in tools_raw.items()}
    redact = [k.lower() for k in _str_list(raw.get("redact_keys", []), "policy.redact_keys")]
    return Policy(tools=tools, default=default, redact_keys=redact)


def load_policy(path: str | Path) -> Policy:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{path}: not valid JSON ({exc})") from exc
    return parse_policy(raw)
