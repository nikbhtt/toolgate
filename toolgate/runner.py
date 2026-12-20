"""Glue for an agent loop: check, ask for approval if needed, run, audit."""

from __future__ import annotations

from typing import Any, Callable

from .audit import AuditLog
from .gate import ALLOW, APPROVAL, Decision, Gate, ToolCall

Approver = Callable[[ToolCall, Decision], bool]


def deny_all(call: ToolCall, decision: Decision) -> bool:  # default approver
    return False


def run_tool_call(
    gate: Gate,
    call: ToolCall,
    tools: dict[str, Callable[..., Any]],
    audit: AuditLog | None = None,
    approver: Approver = deny_all,
) -> tuple[bool, Any]:
    """Return (ran, result). When the call is blocked, result is a message for the model.

    The tool function only runs when the gate allows the call, or a human
    approver says yes to a needs_approval call.
    """
    decision = gate.check(call)
    if decision.action == APPROVAL and approver(call, decision):
        decision = Decision(ALLOW, call.name, decision.reasons + [("APPROVED", "approved by a human")])
    if audit is not None:
        audit.record(call, decision)
    if decision.action != ALLOW:
        return False, decision.error_for_model()
    fn = tools.get(call.name)
    if fn is None:
        return False, f"Tool '{call.name}' is allowed by policy but not implemented."
    return True, fn(**call.args)
