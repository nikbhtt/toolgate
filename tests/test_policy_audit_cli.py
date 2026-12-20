import json

import pytest

from toolgate import AuditLog, Gate, PolicyError, ToolCall, verify_audit
from toolgate.cli import main
from toolgate.policy import parse_policy
from toolgate.runner import run_tool_call

from .conftest import EXAMPLES


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda p: p.update(version=2), "version"),
        (lambda p: p["tools"]["read_file"].update(typo=1), "unknown keys"),
        (lambda p: p["tools"]["read_file"]["paths"].update(roots=["srv"]), "absolute"),
        (lambda p: p["tools"]["run_sql"]["deny_patterns"].update(query=["("]), "bad regex"),
        (lambda p: p["tools"]["refund_order"].update(rate_limit={"max_calls": 0, "per_seconds": 1}), "positive"),
        (lambda p: p["tools"]["read_file"].update(schema={"type": "nope"}), "JSON Schema"),
        (lambda p: p["tools"]["refund_order"].update(approval_if=[{"arg": "amount", "gt": 1, "lt": 9}]), "exactly one"),
    ],
)
def test_bad_policies_are_rejected(raw_policy, mutate, message):
    mutate(raw_policy)
    with pytest.raises(PolicyError, match=message):
        parse_policy(raw_policy)


def test_audit_chain_redacts_and_detects_tampering(tmp_path, policy):
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(log_path, ["token"])
    gate = Gate(policy)
    for i, path in enumerate(["/srv/support/kb/a.md", "/etc/passwd", "/srv/support/kb/b.md"]):
        c = ToolCall(name="read_file", args={"path": path, "auth": {"token": "secret-value"}}, ts=i)
        log.record(c, gate.check(c))
    text = log_path.read_text()
    assert "secret-value" not in text and '"***"' in text
    assert verify_audit(log_path) == (True, [], 3)

    # Re-opening continues the chain.
    AuditLog(log_path).record(ToolCall(name="x", args={}, ts=9), Gate(policy).check(ToolCall(name="x", args={})))
    assert verify_audit(log_path)[0]

    lines = log_path.read_text().splitlines()
    tampered = json.loads(lines[1])
    tampered["decision"] = "allow"
    lines[1] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n")
    ok, problems, good = verify_audit(log_path)
    assert not ok and good == 1 and "changed" in problems[0]

    del lines[1]
    log_path.write_text("\n".join(lines) + "\n")
    ok, problems, _ = verify_audit(log_path)
    assert not ok and "chain broken" in problems[0]
    with pytest.raises(ValueError):
        AuditLog(log_path)


def test_runner_only_runs_allowed_or_approved_calls(policy):
    ran = []
    tools = {"refund_order": lambda **kw: ran.append(kw) or "refunded"}
    gate = Gate(policy)
    big = ToolCall(name="refund_order", args={"order_id": "ORD-000001", "amount": 900, "reason": "late"}, ts=0)
    done, msg = run_tool_call(gate, big, tools)
    assert not done and "held for human approval" in msg and ran == []
    done, result = run_tool_call(gate, ToolCall(name="refund_order", args=big.args, ts=1), tools,
                                 approver=lambda c, d: True)
    assert done and result == "refunded" and len(ran) == 1


def test_cli_replays_example_session(tmp_path, capsys):
    out = tmp_path / "r.json"
    audit = tmp_path / "a.jsonl"
    code = main(["check", str(EXAMPLES / "support_agent_policy.json"), str(EXAMPLES / "recorded_calls.jsonl"),
                 "--json", str(out), "--audit", str(audit), "--fail-on-deny"])
    assert code == 1
    data = json.loads(out.read_text())
    assert data["summary"] == {"allow": 5, "deny": 10, "needs_approval": 2}
    actions = {r["call_id"]: r["action"] for r in data["results"]}
    assert actions["c05"] == actions["c07"] == actions["c14"] == "deny"
    assert actions["c10"] == "needs_approval"
    assert main(["verify-audit", str(audit)]) == 0
    assert main(["lint", str(EXAMPLES / "support_agent_policy.json")]) == 0
    assert "17 calls" in capsys.readouterr().out
