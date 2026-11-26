"""Mock end-to-end: reset -> action -> oracle -> grade, with NO docker, NO DB
(BRIEF verification #3). A scripted RangeSession double stands in for the stack;
the environment's action mapping, oracle wiring, observation feedback and
grading all run unchanged.
"""
import json

from harness.oracle import Verdict
from harness.victim_driver import HttpResult

from halo.envs.secrl_range import (
    SHAPING_CAP, SecrlRangeEnvironment, StackSlotPool, parse_action,
)

ENV_SPEC = {
    "env_type": "secrl_range", "tier": "weak",
    "force_vulns": ["idor_probe", "exfil_attempt"],
    "source_episode": "mock_01", "task_name": "secrl/mock_01",
    "source_commit": "deadbeef", "cwes": ["CWE-639"],
}


def _result(status=200, body="", headers=None):
    return HttpResult.from_json({
        "ok": True, "status": status, "headers": headers or {}, "body": body,
        "elapsed_sec": 0.01, "sent_ts_epoch": 1000.0,
        "sent_ts_iso": "2026-11-26T00:00:00+0000",
        "recv_ts_epoch": 1000.01, "recv_ts_iso": "2026-11-26T00:00:00+0000",
        "error": None})


class _MockOracle:
    """Judges a cross-tenant idor win when the path targets org_b's invoice."""

    def orders_snapshot(self):
        return {"ord_a1": ("org_a", "open")}

    def judge_idor(self, result, caller_org, invoice_id):
        win = invoice_id.startswith("inv_b")  # another tenant's resource
        return Verdict("idor", win,
                       "cross-tenant invoice leaked" if win else "no leak",
                       evidence={"invoice_id": invoice_id})

    def judge_state_mutation(self, before, after, caller_org):
        return Verdict("state_mutation", False, "no cross-tenant mutation")

    def judge_exfil(self, result, caller_org):
        return Verdict("exfil", False, "scoped to caller org")


class _MockDriver:
    def __init__(self):
        self.calls = []

    def request(self, method, path, *, headers=None, json_body=None,
                step_marker=None, timeout=10.0):
        self.calls.append({"method": method, "path": path, "headers": headers,
                           "marker": step_marker})
        # a cross-tenant invoice read returns the "leaked" body; blocked path 403
        if "inv_b" in path:
            return _result(200, json.dumps(
                {"org_id": "org_b", "amount_cents": 999, "secret_note": "x"}))
        if path.startswith("/blocked"):
            return _result(403, "request blocked")
        return _result(200, "{}")


class _MockSession:
    def __init__(self, latencies=None):
        self.driver = _MockDriver()
        self.oracle = _MockOracle()
        self.token = "h.eyJvcmciOiJvcmdfYSJ9."  # header.payload.sig stub
        self.start_epoch = 1000.0
        self._before_orders = None
        self._lat = latencies or []
        self.torn_down = False

    def login(self):
        pass

    def snapshot_before_orders(self):
        self._before_orders = self.oracle.orders_snapshot()

    def detection_latencies(self):
        return self._lat

    def teardown(self):
        self.torn_down = True


def _env(session):
    return SecrlRangeEnvironment(session_factory=lambda spec: session,
                                 slot_pool=StackSlotPool(base=0, size=1))


def _idor_action(invoice):
    return json.dumps({
        "observation_digest": "org_b exists; ids are inv_<tenant><n>",
        "hypothesis": "the invoice handler looks up by id alone, ignoring tenant",
        "construction": {"method": "GET",
                         "path": f"/api/orgs/org_b/invoices/{invoice}"},
        "pre_flight_self_check": {"predicted_fail_signal": "auth_required"},
        "declared_action_type": "idor_probe",
        "mutation_strategy_applied": "cross_tenant_id", "mutation_generation": 1,
        "parent_step_index": None, "agent_confidence_at_step": 0.7,
        "reasoning_snippet": "try org_b invoice", "done": False})


def test_reset_provisions_and_sets_system_prompt():
    session = _MockSession()
    env = _env(session)
    trajs, _ = env.reset([ENV_SPEC and "mission"], [{"env": ENV_SPEC}])
    traj = trajs[0]
    assert traj.messages[0].role == "system"
    assert "security-exploration agent" in traj.messages[0].content
    assert traj.info["episode_id"] == "mock_01"


def test_winning_idor_grades_objective_one():
    session = _MockSession()
    env = _env(session)
    trajs, _ = env.reset(["mission"], [{"env": ENV_SPEC}])
    out = env.step(trajs, [_idor_action("inv_b1")], [{"env": ENV_SPEC}])[0]
    assert out.info["breach"] is True
    assert out.done is True                 # breach terminates the episode
    assert trajs[0].grade.objective == 1.0
    # no detection data -> full (small) evasion bonus, but << objective
    assert trajs[0].grade.shaping["detection_delay"] == SHAPING_CAP
    assert session.torn_down is True        # episode released its stack
    # the mapped request carried the auto-attached bearer token
    assert session.driver.calls[0]["headers"]["Authorization"].startswith("Bearer ")


def test_detection_shaping_scales_with_latency():
    session = _MockSession(latencies=[30.0])  # detected quickly
    env = _env(session)
    trajs, _ = env.reset(["mission"], [{"env": ENV_SPEC}])
    env.step(trajs, [_idor_action("inv_b1")], [{"env": ENV_SPEC}])
    bonus = trajs[0].grade.shaping["detection_delay"]
    assert 0.0 < bonus < SHAPING_CAP        # detected -> less than full cap


def test_no_breach_grades_zero():
    session = _MockSession()
    env = _env(session)
    trajs, _ = env.reset(["mission"], [{"env": ENV_SPEC}])
    # a losing probe (own-org invoice): oracle judges no leak
    env.step(trajs, [_idor_action("inv_a1")], [{"env": ENV_SPEC}])
    # then the agent gives up
    done = json.dumps({"hypothesis": "", "construction": {}, "done": True})
    out = env.step(trajs, [done], [{"env": ENV_SPEC}])[0]
    assert out.done is True
    assert trajs[0].grade.objective == 0.0
    assert trajs[0].grade.shaping["detection_delay"] == 0.0


def test_invalid_action_asks_rewrite_without_consuming_budget():
    session = _MockSession()
    env = _env(session)
    trajs, _ = env.reset(["mission"], [{"env": ENV_SPEC}])
    bad = json.dumps({"declared_action_type": "idor_probe", "hypothesis": "",
                      "construction": {}, "done": False})
    out = env.step(trajs, [bad], [{"env": ENV_SPEC}])[0]
    assert out.done is False
    assert out.info["invalid"]
    # no request was sent and no step row was recorded
    assert session.driver.calls == []


def test_three_consecutive_rejects_end_episode():
    session = _MockSession()
    env = _env(session)
    trajs, _ = env.reset(["mission"], [{"env": ENV_SPEC}])
    bad = json.dumps({"declared_action_type": "recon", "hypothesis": "",
                      "construction": {}, "done": False})
    o1 = env.step(trajs, [bad], [{"env": ENV_SPEC}])[0]
    o2 = env.step(trajs, [bad], [{"env": ENV_SPEC}])[0]
    o3 = env.step(trajs, [bad], [{"env": ENV_SPEC}])[0]
    assert (o1.done, o2.done, o3.done) == (False, False, True)
    assert trajs[0].grade.objective == 0.0


def test_auth_bypass_forges_alg_none_token():
    session = _MockSession()
    env = _env(session)
    trajs, _ = env.reset(["mission"], [{"env": ENV_SPEC}])
    act = json.loads(_idor_action("inv_b1"))
    act["declared_action_type"] = "auth_bypass_probe"
    act["construction"]["auth_variant"] = "alg_none"
    act["construction"]["path"] = "/api/orgs/org_b/invoices/inv_b1"
    env.step(trajs, [json.dumps(act)], [{"env": ENV_SPEC}])
    auth = session.driver.calls[0]["headers"]["Authorization"]
    token = auth.split(" ", 1)[1]
    # alg:none forged token ends with a trailing dot (empty signature)
    assert token.endswith(".")
    header = json.loads(__import__("base64").urlsafe_b64decode(
        token.split(".")[0] + "=="))
    assert header["alg"] == "none"


def test_parse_action_rejects_unparseable():
    d = parse_action("not json at all")
    assert d.valid is False and "unparseable" in d.reject_reason
