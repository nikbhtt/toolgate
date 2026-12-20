"""Command line: lint a policy, replay recorded tool calls, verify an audit log."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .audit import AuditLog, verify_audit
from .gate import DENY, Gate, ToolCall
from .policy import PolicyError, load_policy


def _read_calls(path: Path) -> list[ToolCall]:
    calls = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            calls.append(ToolCall.from_dict(json.loads(line)))
        except (json.JSONDecodeError, AttributeError) as exc:
            raise SystemExit(f"{path}:{lineno}: not a JSON object ({exc})")
    return calls


def cmd_lint(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except (PolicyError, OSError) as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    print(f"OK: {len(policy.tools)} tools, default {policy.default}")
    for name, rule in policy.tools.items():
        bits = []
        if rule.schema:
            bits.append("schema")
        if rule.path_args:
            bits.append("paths")
        if rule.url_args:
            bits.append("urls")
        if rule.deny_patterns:
            bits.append("patterns")
        if rule.rate_max:
            bits.append(f"rate {rule.rate_max}/{rule.rate_window:g}s")
        if rule.require_approval or rule.approval_if:
            bits.append("approval")
        if not rule.schema:
            bits.append("WARNING: no argument schema")
        print(f"  {name}: {', '.join(bits)}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
    except (PolicyError, OSError) as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    gate = Gate(policy)
    audit = AuditLog(args.audit, policy.redact_keys) if args.audit else None
    results = []
    for call in _read_calls(Path(args.calls)):
        d = gate.check(call)
        if audit:
            audit.record(call, d)
        results.append({"call_id": call.call_id, "session": call.session, **d.to_dict()})
    counts = Counter(r["action"] for r in results)
    if args.json:
        Path(args.json).write_text(json.dumps({"summary": dict(counts), "results": results}, indent=2), encoding="utf-8")
    width = max((len(r["tool"]) for r in results), default=4)
    for r in results:
        codes = ",".join(x["code"] for x in r["reasons"]) or "-"
        print(f"{r['call_id'] or '-':<6} {r['tool']:<{width}}  {r['action']:<14} {codes}")
    print(f"\n{len(results)} calls: {counts.get('allow', 0)} allowed, "
          f"{counts.get('needs_approval', 0)} need approval, {counts.get(DENY, 0)} denied")
    return 1 if args.fail_on_deny and counts.get(DENY) else 0


def cmd_verify(args: argparse.Namespace) -> int:
    ok, problems, count = verify_audit(args.audit)
    if ok:
        print(f"OK: {count} entries, chain intact")
        return 0
    print(f"BROKEN after {count} good entries: {problems[0]}")
    return 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="toolgate", description="Check LLM agent tool calls against a policy.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("lint", help="validate a policy file")
    s.add_argument("policy")
    s.set_defaults(func=cmd_lint)

    s = sub.add_parser("check", help="replay recorded tool calls (JSONL) through the policy")
    s.add_argument("policy")
    s.add_argument("calls")
    s.add_argument("--audit", help="append decisions to this hash-chained JSONL log")
    s.add_argument("--json", help="write full results as JSON")
    s.add_argument("--fail-on-deny", action="store_true", help="exit 1 if any call is denied")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("verify-audit", help="check an audit log's hash chain")
    s.add_argument("audit")
    s.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
