"""The gate: decide allow / deny / needs_approval for one tool call."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import posixpath
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlsplit

from .policy import Policy, ToolRule

ALLOW, DENY, APPROVAL = "allow", "deny", "needs_approval"

_BLOCKED_NAMES = ("localhost", "metadata.google.internal")
_BLOCKED_SUFFIXES = (".localhost", ".internal", ".local")
_DEFAULT_PORTS = {"https": 443, "http": 80}


@dataclass
class ToolCall:
    """One tool call proposed by the model."""

    name: str
    args: Any
    session: str = "default"
    call_id: str = ""
    ts: float = 0.0
    parse_error: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ToolCall":
        """Accept the common shapes.

        - {"name": ..., "arguments": "<json string>"}   (OpenAI-style function call)
        - {"name": ..., "input": {...}}                  (Anthropic-style tool_use)
        - {"name": ..., "args": {...}}
        Optional: "session", "id" / "call_id", "ts" (seconds).
        """
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            name = "<missing>"
        parse_error = None
        if "arguments" in raw and isinstance(raw["arguments"], str):
            try:
                args = json.loads(raw["arguments"]) if raw["arguments"].strip() else {}
            except json.JSONDecodeError as exc:
                args, parse_error = None, f"arguments are not valid JSON: {exc.msg}"
        else:
            args = raw.get("input", raw.get("args", raw.get("arguments", {})))
        return cls(
            name=name,
            args=args,
            session=str(raw.get("session", "default")),
            call_id=str(raw.get("id", raw.get("call_id", ""))),
            ts=float(raw.get("ts", 0.0)),
            parse_error=parse_error,
        )


@dataclass
class Decision:
    action: str
    tool: str
    reasons: list[tuple[str, str]] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action == ALLOW

    @property
    def codes(self) -> list[str]:
        return [c for c, _ in self.reasons]

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "tool": self.tool,
            "reasons": [{"code": c, "message": m} for c, m in self.reasons],
        }

    def error_for_model(self) -> str:
        """A short message to hand back to the model as the tool result."""
        if self.action == ALLOW:
            return ""
        lines = [f"Tool call '{self.tool}' was {'blocked' if self.action == DENY else 'held for human approval'}:"]
        lines += [f"- [{c}] {m}" for c, m in self.reasons]
        return "\n".join(lines)


def _get(args: Any, dotted: str) -> tuple[bool, Any]:
    cur = args
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def check_path(value: Any, rule: ToolRule) -> list[tuple[str, str]]:
    if not isinstance(value, str) or not value:
        return [("PATH_INVALID", "path must be a non-empty string")]
    if "\x00" in value or "\\" in value or value.startswith("~"):
        return [("PATH_INVALID", f"path {value!r} contains a NUL byte, backslash or '~'")]
    if not value.startswith("/"):
        return [("PATH_NOT_ABSOLUTE", f"path {value!r} must be absolute")]
    norm = posixpath.normpath(value)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    inside = any(norm == r.rstrip("/") or norm.startswith(r.rstrip("/") + "/") for r in rule.path_roots)
    out: list[tuple[str, str]] = []
    if not inside:
        out.append(("PATH_OUTSIDE_ROOT", f"{norm} is outside the allowed roots {rule.path_roots}"))
    for glob in rule.path_deny_globs:
        if fnmatch.fnmatchcase(norm, glob) or fnmatch.fnmatchcase(norm, "/" + glob.lstrip("/")):
            out.append(("PATH_DENIED", f"{norm} matches denied pattern {glob!r}"))
            break
    return out


def _host_allowed(host: str, port: int | None, scheme: str, allow: list[str]) -> tuple[bool, bool]:
    """Return (host_ok, port_ok)."""
    for entry in allow:
        e_host, _, e_port = entry.partition(":")
        if e_host.startswith("*."):
            match = host.endswith(e_host[1:]) and host != e_host[2:]
        else:
            match = host == e_host
        if not match:
            continue
        want = int(e_port) if e_port else _DEFAULT_PORTS.get(scheme)
        return True, port is None or port == want
    return False, True


def check_url(value: Any, rule: ToolRule) -> list[tuple[str, str]]:
    if not isinstance(value, str) or not value:
        return [("URL_INVALID", "url must be a non-empty string")]
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError as exc:
        return [("URL_INVALID", f"url {value!r} could not be parsed: {exc}")]
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    out: list[tuple[str, str]] = []
    if scheme not in rule.url_schemes:
        out.append(("URL_SCHEME", f"scheme {scheme or '(none)'!r} is not in {rule.url_schemes}"))
    if not host:
        return out + [("URL_INVALID", f"url {value!r} has no host")]
    if parts.username is not None or parts.password is not None:
        out.append(("URL_USERINFO", "credentials or a user@ prefix in the URL are not allowed"))
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            out.append(("URL_PRIVATE", f"{host} is a private, loopback or link-local address"))
    elif host in _BLOCKED_NAMES or host.endswith(_BLOCKED_SUFFIXES):
        out.append(("URL_PRIVATE", f"{host} is an internal host name"))
    host_ok, port_ok = _host_allowed(host, port, scheme, rule.url_allow_hosts)
    if not host_ok:
        out.append(("URL_HOST", f"{host} is not in the allowed hosts"))
    elif not port_ok:
        out.append(("URL_PORT", f"port {port} is not allowed for {host}"))
    return out


def _cmp(value: Any, op: str, target: Any) -> bool:
    try:
        if op == "in":
            return value in target
        if op == "eq":
            return value == target
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return {"gt": value > target, "gte": value >= target, "lt": value < target, "lte": value <= target}[op]
    except TypeError:
        return False


class Gate:
    """Stateful checker. Keep one Gate per agent process so rate limits work."""

    def __init__(self, policy: Policy):
        self.policy = policy
        self._window: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._session_count: dict[tuple[str, str], int] = defaultdict(int)

    def check(self, call: ToolCall) -> Decision:
        rule = self.policy.rule(call.name)
        if rule is None:
            if self.policy.default == "deny":
                return Decision(DENY, call.name, [("UNKNOWN_TOOL", f"'{call.name}' is not in the policy")])
            return Decision(ALLOW, call.name, [("DEFAULT_ALLOW", "tool not in policy, default is allow")])

        if call.parse_error:
            return Decision(DENY, call.name, [("BAD_CALL", call.parse_error)])
        if not isinstance(call.args, dict):
            return Decision(DENY, call.name, [("BAD_CALL", "arguments must be a JSON object")])

        reasons: list[tuple[str, str]] = []

        if rule.validator is not None:
            errors = sorted(rule.validator.iter_errors(call.args), key=lambda e: list(e.absolute_path))
            for err in errors[:5]:
                where = "/".join(str(p) for p in err.absolute_path) or "(root)"
                reasons.append(("SCHEMA", f"{where}: {err.message}"))

        for arg in rule.path_args:
            found, value = _get(call.args, arg)
            if found:
                values = value if isinstance(value, list) else [value]
                for v in values:
                    reasons += [(c, f"{arg}: {m}") for c, m in check_path(v, rule)]

        for arg in rule.url_args:
            found, value = _get(call.args, arg)
            if found:
                values = value if isinstance(value, list) else [value]
                for v in values:
                    reasons += [(c, f"{arg}: {m}") for c, m in check_url(v, rule)]

        for arg, patterns in rule.deny_patterns.items():
            if arg == "*":
                texts = list(_strings(call.args))
            else:
                found, value = _get(call.args, arg)
                texts = list(_strings(value)) if found else []
            for pat in patterns:
                if any(pat.search(t) for t in texts):
                    reasons.append(("PATTERN", f"{arg}: matches denied pattern {pat.pattern!r}"))

        key = (call.session, call.name)
        if not reasons and rule.max_per_session is not None and self._session_count[key] >= rule.max_per_session:
            reasons.append(("SESSION_LIMIT", f"already {self._session_count[key]} calls this session (max {rule.max_per_session})"))
        if not reasons and rule.rate_max is not None:
            window = self._window[key]
            while window and call.ts - window[0] >= rule.rate_window:
                window.popleft()
            if len(window) >= rule.rate_max:
                reasons.append(("RATE_LIMIT", f"{len(window)} calls in the last {rule.rate_window:g}s (max {rule.rate_max})"))

        if reasons:
            return Decision(DENY, call.name, reasons)

        # Passed every hard check: count it, then see if a human must approve.
        if rule.rate_max is not None:
            self._window[key].append(call.ts)
        self._session_count[key] += 1

        approvals: list[tuple[str, str]] = []
        if rule.require_approval:
            approvals.append(("APPROVAL", "this tool always needs human approval"))
        for cond in rule.approval_if:
            op = next(k for k in cond if k != "arg")
            found, value = _get(call.args, cond["arg"])
            if found and _cmp(value, op, cond[op]):
                approvals.append(("APPROVAL", f"{cond['arg']} {op} {cond[op]!r} needs human approval"))
        if approvals:
            return Decision(APPROVAL, call.name, approvals)
        return Decision(ALLOW, call.name)
