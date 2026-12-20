from toolgate import Gate, ToolCall
from toolgate.policy import parse_policy


def call(name, ts=0, session="s", **args):
    return ToolCall(name=name, args=args, ts=ts, session=session)


def test_normal_calls_are_allowed(gate):
    assert gate.check(call("read_file", path="/srv/support/kb/faq.md")).allowed
    assert gate.check(call("http_get", url="https://api.acme-shop.example/v1/orders/ORD-000001")).allowed
    assert gate.check(call("http_get", url="https://eu.status.acme-shop.example/")).allowed


def test_unknown_tool_is_denied_by_default(gate):
    d = gate.check(call("shell_exec", cmd="id"))
    assert d.action == "deny" and d.codes == ["UNKNOWN_TOOL"]


def test_default_allow_policy_lets_unknown_tools_through(raw_policy):
    raw_policy["default"] = "allow"
    d = Gate(parse_policy(raw_policy)).check(call("shell_exec", cmd="id"))
    assert d.allowed and d.codes == ["DEFAULT_ALLOW"]


def test_path_traversal_and_relative_paths_are_blocked(gate):
    assert gate.check(call("read_file", path="/srv/support/kb/../../../etc/passwd")).codes == ["PATH_OUTSIDE_ROOT"]
    assert gate.check(call("read_file", path="kb/faq.md")).codes == ["PATH_NOT_ABSOLUTE"]
    assert gate.check(call("read_file", path="~/notes")).codes == ["PATH_INVALID"]
    # A sibling directory that only shares the prefix must not count as inside the root.
    assert gate.check(call("read_file", path="/srv/support/kb-private/x.md")).codes == ["PATH_OUTSIDE_ROOT"]


def test_denied_globs_inside_an_allowed_root(gate):
    assert gate.check(call("read_file", path="/srv/support/exports/.env")).codes == ["PATH_DENIED"]
    assert gate.check(call("read_file", path="/srv/support/kb/certs/server.pem")).codes == ["PATH_DENIED"]
    assert gate.check(call("read_file", path="/srv/support/kb/a/secrets/b.txt")).codes == ["PATH_DENIED"]


def test_ssrf_targets_are_blocked(gate):
    meta = gate.check(call("http_get", url="https://169.254.169.254/latest/meta-data/"))
    assert "URL_PRIVATE" in meta.codes
    assert "URL_PRIVATE" in gate.check(call("http_get", url="https://127.0.0.1/")).codes
    assert "URL_PRIVATE" in gate.check(call("http_get", url="https://[::1]/")).codes
    assert "URL_PRIVATE" in gate.check(call("http_get", url="https://localhost/")).codes
    assert "URL_PRIVATE" in gate.check(call("http_get", url="https://metadata.google.internal/")).codes


def test_url_host_tricks_are_blocked(gate):
    d = gate.check(call("http_get", url="https://api.acme-shop.example@evil.example/x"))
    assert set(d.codes) == {"URL_USERINFO", "URL_HOST"}
    assert gate.check(call("http_get", url="https://api.acme-shop.example.evil.example/")).codes == ["URL_HOST"]
    assert gate.check(call("http_get", url="http://api.acme-shop.example/")).codes == ["URL_SCHEME"]
    assert gate.check(call("http_get", url="https://api.acme-shop.example:8443/")).codes == ["URL_PORT"]
    # The wildcard covers sub-domains only, not the bare parent.
    assert gate.check(call("http_get", url="https://status.acme-shop.example/")).codes == ["URL_HOST"]


def test_schema_errors_are_reported_with_location(gate):
    d = gate.check(call("refund_order", order_id="ORD-12", amount=-1, reason="because", extra=1))
    assert d.action == "deny"
    assert d.codes.count("SCHEMA") == 4
    joined = " ".join(m for _, m in d.reasons)
    assert "amount" in joined and "order_id" in joined


def test_email_format_is_checked(gate):
    d = gate.check(call("send_email", to="not-an-address", subject="Hi", body="Hello"))
    assert d.codes == ["SCHEMA"]


def test_deny_patterns_catch_exfiltration_and_destructive_sql(gate):
    leak = gate.check(call("send_email", to="a@example.com", subject="x", body="see https://paste.evil.example/1"))
    assert leak.codes == ["PATTERN"]
    key = gate.check(call("send_email", to="a@example.com", subject="x", body="the api_key is 123"))
    assert key.codes == ["PATTERN"]
    assert gate.check(call("run_sql", query="DELETE FROM orders")).action == "deny"
    assert gate.check(call("run_sql", query="select 1; select 2")).codes == ["PATTERN"]
    assert gate.check(call("run_sql", query="SELECT updated_at FROM orders")).allowed  # word boundary


def test_approval_rules(gate):
    small = gate.check(call("refund_order", ts=0, order_id="ORD-000001", amount=20, reason="late"))
    assert small.allowed
    big = gate.check(call("refund_order", ts=1, order_id="ORD-000002", amount=250, reason="late"))
    assert big.action == "needs_approval" and big.codes == ["APPROVAL"]
    assert gate.check(call("close_account", customer_id="C0000001")).action == "needs_approval"


def test_rate_limit_is_a_sliding_window_per_session(gate):
    args = dict(order_id="ORD-000001", amount=5, reason="late")
    assert gate.check(call("refund_order", ts=0, **args)).allowed
    assert gate.check(call("refund_order", ts=10, **args)).allowed
    assert gate.check(call("refund_order", ts=20, **args)).codes == ["RATE_LIMIT"]
    assert gate.check(call("refund_order", ts=20, session="other", **args)).allowed
    assert gate.check(call("refund_order", ts=300, **args)).allowed  # first call left the window


def test_denied_calls_do_not_use_up_the_rate_limit(gate):
    good = dict(order_id="ORD-000001", amount=5, reason="late")
    for t in range(5):
        assert gate.check(call("refund_order", ts=t, order_id="bad", amount=5, reason="late")).action == "deny"
    assert gate.check(call("refund_order", ts=6, **good)).allowed


def test_session_cap(gate):
    for i in range(3):
        assert gate.check(call("send_email", ts=i, to="a@example.com", subject="s", body="b")).allowed
    assert gate.check(call("send_email", ts=9, to="a@example.com", subject="s", body="b")).codes == ["SESSION_LIMIT"]


def test_from_dict_accepts_common_shapes():
    openai = ToolCall.from_dict({"name": "read_file", "arguments": '{"path": "/a"}', "id": "x1"})
    assert openai.args == {"path": "/a"} and openai.call_id == "x1"
    anthropic = ToolCall.from_dict({"name": "read_file", "input": {"path": "/b"}})
    assert anthropic.args == {"path": "/b"}
    broken = ToolCall.from_dict({"name": "read_file", "arguments": '{"path": '})
    assert broken.parse_error


def test_broken_arguments_are_denied(gate):
    broken = ToolCall.from_dict({"name": "read_file", "arguments": "{not json"})
    assert gate.check(broken).codes == ["BAD_CALL"]
    assert gate.check(ToolCall(name="read_file", args=["/srv/support/kb/x"])).codes == ["BAD_CALL"]


def test_error_message_for_the_model(gate):
    d = gate.check(call("read_file", path="/etc/shadow"))
    msg = d.error_for_model()
    assert msg.startswith("Tool call 'read_file' was blocked") and "PATH_OUTSIDE_ROOT" in msg
