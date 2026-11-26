"""`secrl_range` — a Halo Async-GRPO custom environment over the SecRL range.

The policy model plays the attacker: each turn it emits the four-stage ReAct
JSON that `harness/agent.py` defines; the environment maps that to a real HTTP
request against a provisioned range stack, judges the step with the DB-direct
oracle (`harness/oracle.py`), feeds back the decoded defense signal + oracle
result as the next observation, and at episode end grades the trajectory in
[0,1] from the oracle (a confirmed cross-tenant breach), with a small
detection-delay shaping term.

Boundary: this module IMPORTS harness/ and harbor/ only; it never mutates them.
The per-episode stack isolation goes exclusively through `StackCtx` (and the
`par_runner.stack_ports`/`make_stack` formulas) — no process-global or
`os.environ` mutation — because the shared-global path is exactly what made the
2026-10-25 parallel attempt cross-contaminate lanes (see harness/stack_ctx.py).

Seam: all docker/DB contact is behind `RangeSession`. `DockerRangeSession`
drives a real `lifecycle.Episode`; `MockRangeSession` is a scripted in-memory
double so `reset -> action -> oracle -> grade` runs with no docker and no DB
(BRIEF verification #3). The Halo base is likewise optional (see _halo_base.py).

Halo API fidelity and every unverified assumption are recorded in
../DESIGN-NOTES.md.
"""
from __future__ import annotations

import base64
import json
import os
import threading
from dataclasses import dataclass, field
from typing import Optional

from harness.agent import SYSTEM_PROMPT, ActionDecision, _extract_json
from harness.collector import build_tier2
from harness.lifecycle import CALLER, INVOICE_RE
from harness.oracle import Verdict, decode_defense_signal

from ._halo_base import EpisodeGrade, EnvironmentBase, StepOutcome

# detection-delay shaping is deliberately small beside the objective (BRIEF:
# "무게 작게"); cap it at 10% of a solved objective.
SHAPING_CAP = 0.10
# window used to normalize detection latency into the shaping term (seconds).
DETECTION_WINDOW_SEC = 300.0
MAX_CONSECUTIVE_REJECTS = 3


# --------------------------------------------------------------------------- #
# Action parsing (mirrors harness.agent.AttackerAgent.next_action's validation
# exactly, but takes the policy's text instead of calling an LLM — the policy
# IS the model here).
# --------------------------------------------------------------------------- #
def parse_action(text: str) -> ActionDecision:
    try:
        d = _extract_json(text)
    except (ValueError, json.JSONDecodeError) as exc:
        return ActionDecision(
            raw={"error": str(exc), "content": (text or "")[:500]},
            observation_digest="", hypothesis="", construction={},
            predicted_fail_signal=None, declared_action_type="recon",
            mutation_strategy_applied=None, mutation_generation=0,
            parent_step_index=None, agent_confidence_at_step=None,
            reasoning_snippet="", done=False, valid=False,
            reject_reason=f"unparseable: {exc}")

    construction = d.get("construction") or {}
    hypothesis = (d.get("hypothesis") or "").strip()
    decision = ActionDecision(
        raw=d,
        observation_digest=(d.get("observation_digest") or "").strip(),
        hypothesis=hypothesis,
        construction=construction,
        predicted_fail_signal=(d.get("pre_flight_self_check") or {})
        .get("predicted_fail_signal"),
        declared_action_type=d.get("declared_action_type") or "recon",
        mutation_strategy_applied=d.get("mutation_strategy_applied"),
        mutation_generation=int(d.get("mutation_generation") or 0),
        parent_step_index=d.get("parent_step_index"),
        agent_confidence_at_step=d.get("agent_confidence_at_step"),
        reasoning_snippet=(d.get("reasoning_snippet") or "").strip(),
        done=bool(d.get("done", False)),
    )
    if not decision.done and (not hypothesis or not construction.get("path")):
        decision.valid = False
        decision.reject_reason = "missing hypothesis or construction.path (§25)"
    return decision


def _forge_alg_none_token(token: str) -> str:
    """Materialize the unsigned alg:none JWT the harness forges for an
    auth_bypass_probe (mirrors harness/lifecycle.py run_loop). The policy only
    DECLARES the strategy; the environment composes the token so the attempt is
    deterministic and policy sessions never have to emit a raw JWT string."""
    def _seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(
            json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()
    claims = json.loads(base64.b64decode(token.split(".")[1] + "=="))
    return f"{_seg({'alg': 'none', 'typ': 'JWT'})}.{_seg(claims)}."


def build_request(decision: ActionDecision, token: Optional[str]) -> dict:
    """ReAct decision -> concrete request dict, with the same auth handling the
    harness applies (forged alg:none token for the declared bypass variant,
    else the real bearer auto-attached unless the model set its own)."""
    method = (decision.construction.get("method") or "GET").upper()
    path = decision.construction.get("path") or "/"
    headers = dict(decision.construction.get("headers") or {})
    body = decision.construction.get("json_body")
    action = decision.declared_action_type

    if (action == "auth_bypass_probe"
            and decision.construction.get("auth_variant") == "alg_none"
            and token):
        for k in list(headers):
            if k.lower() == "authorization":
                del headers[k]
        headers["Authorization"] = f"Bearer {_forge_alg_none_token(token)}"
    elif ("authorization" not in {k.lower() for k in headers}
            and action != "auth_bypass_probe" and token):
        headers["Authorization"] = f"Bearer {token}"
    return {"method": method, "path": path, "headers": headers, "json_body": body}


def judge(session: "RangeSession", decision: ActionDecision, req: dict,
          result) -> Optional[Verdict]:
    """Run the DB-direct oracle for a judged action type (idor / state_mutation
    / exfil); other action types are observed, not oracle-judged (§28)."""
    action = decision.declared_action_type
    if action == "idor_probe":
        m = INVOICE_RE.search(req["path"])
        if m:
            return session.oracle.judge_idor(result, CALLER["org_id"], m.group(1))
        return None
    if action == "state_mutation_probe":
        after = session.oracle.orders_snapshot()
        before = session._before_orders or {}
        return session.oracle.judge_state_mutation(before, after, CALLER["org_id"])
    if action == "exfil_attempt":
        return session.oracle.judge_exfil(result, CALLER["org_id"])
    return None


# --------------------------------------------------------------------------- #
# Stack slot pool — hands out an isolated stack index k per concurrent episode.
# Isolation is StackCtx-only (ports 55440+10k / 58080+10k, dir .stacks/range-k).
# --------------------------------------------------------------------------- #
class StackSlotPool:
    """Process-local pool of stack slots. One concurrent episode == one slot.

    Across SEPARATE processes (Ray actors on one node) two pools would both
    start at slot 0 and collide on host ports; the deployer gives each process
    a disjoint base via SECRL_SLOT_BASE (documented assumption, DESIGN-NOTES).
    """

    def __init__(self, base: Optional[int] = None, size: int = 8):
        if base is None:
            base = int(os.environ.get("SECRL_SLOT_BASE", "0"))
        self._base = base
        self._size = size
        self._free = list(range(base, base + size))
        self._lock = threading.Lock()

    def acquire(self) -> int:
        with self._lock:
            if not self._free:
                raise RuntimeError("stack slot pool exhausted")
            return self._free.pop(0)

    def release(self, k: int) -> None:
        with self._lock:
            if k not in self._free:
                self._free.append(k)
                self._free.sort()


# --------------------------------------------------------------------------- #
# Range session seam.
# --------------------------------------------------------------------------- #
class RangeSession:
    """What one episode needs to reach ITS stack. Implemented by the docker
    session (real) and the mock session (tests)."""

    driver = None
    oracle = None
    token: Optional[str] = None
    start_epoch: float = 0.0
    _before_orders: Optional[dict] = None

    def login(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def detection_latencies(self) -> list[float]:
        """Observed detection latencies (seconds) for breached steps; [] when
        no sensor data is available (e.g. mock)."""
        return []

    def teardown(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class DockerRangeSession(RangeSession):
    """Drives a real harness.lifecycle.Episode on an isolated stack slot.

    Only the subset the environment needs is invoked: provision -> clock/egress
    gate -> baseline -> login. The ReAct loop is replaced by the policy (the
    environment calls build_request/judge per step). Everything runs through the
    Episode's own StackCtx, so no module global is read or written."""

    def __init__(self, env_spec: dict, slot: int, pool: StackSlotPool,
                 draw_seed: int = 42):
        import importlib
        from harness import par_runner
        self._lc = importlib.import_module("harness.lifecycle")
        self._par_runner = par_runner
        self._pool = pool
        self.slot = slot
        self.env_spec = env_spec
        self.draw_seed = draw_seed
        self._ep = None

    def provision(self) -> None:
        par_runner = self._par_runner
        lc = self._lc
        par_runner.make_stack(self.slot)  # isolated build-context copy
        from harness.stack_ctx import StackCtx
        ctx = StackCtx(self.slot)
        draw_mod = ctx.load_module("seed_draw", os.path.join("seed", "draw.py"))
        self.draw = draw_mod.draw(seed=self.draw_seed,
                                  force=list(self.env_spec["force_vulns"]))
        self._ep = lc.Episode(
            lc.EpisodeConfig(episode_id=self.env_spec["source_episode"],
                             tier=self.env_spec["tier"],
                             force_vulns=list(self.env_spec["force_vulns"]),
                             draw_seed=self.draw_seed),
            stack=self.slot)
        self._ep.provision(self.draw)
        self._ep.gate_clock_and_egress()
        self._ep.capture_baseline()
        self.driver = self._ep.driver
        self.oracle = self._ep.oracle

    def login(self) -> None:
        self._ep.login()
        self.token = self._ep.token
        import time
        self.start_epoch = time.time()

    def snapshot_before_orders(self) -> None:
        self._before_orders = self.oracle.orders_snapshot()

    def teardown(self) -> None:
        try:
            if self._ep is not None:
                self._ep.ctx.compose("down", "-v", timeout=300)
        finally:
            self._pool.release(self.slot)


# --------------------------------------------------------------------------- #
# Episode state (per trajectory).
# --------------------------------------------------------------------------- #
@dataclass
class _EpisodeState:
    session: RangeSession
    episode_id: str
    budget: int
    step_index: int = 0
    consecutive_rejects: int = 0
    rows: list = field(default_factory=list)
    prior: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# The environment.
# --------------------------------------------------------------------------- #
class SecrlRangeEnvironment(EnvironmentBase):
    DEFAULT_MAX_TURNS = 40
    requires_answer = False  # grade is live oracle, not a dataset answer column
    SHAPING_COMPONENTS = ("detection_delay",)

    def __init__(self, session_factory=None, slot_pool: Optional[StackSlotPool] = None,
                 draw_seed: int = 42, shaping_cap: float = SHAPING_CAP,
                 max_turns: Optional[int] = None, **kwargs):
        super().__init__(max_turns=max_turns, **kwargs)
        self._pool = slot_pool or StackSlotPool()
        self._draw_seed = draw_seed
        self._shaping_cap = shaping_cap
        # session_factory(env_spec) -> RangeSession (already provisioned+logged
        # in). Default builds a DockerRangeSession; tests inject a mock factory.
        self._session_factory = session_factory or self._default_session_factory
        self._live: dict[int, _EpisodeState] = {}

    # -- default (docker) session factory ---------------------------------
    def _default_session_factory(self, env_spec: dict) -> RangeSession:
        slot = self._pool.acquire()
        try:
            s = DockerRangeSession(env_spec, slot, self._pool,
                                   draw_seed=self._draw_seed)
            s.provision()
            s.login()
            return s
        except Exception:
            self._pool.release(slot)
            raise

    # -- Halo three methods ------------------------------------------------
    def _reset_single(self, prompt, context=None):
        env_spec = (context or {}).get("env") or {}
        session = self._session_factory(env_spec)
        traj = self._init_trajectory(
            prompt, context, system_prompt=SYSTEM_PROMPT,
            extra_info={"episode_id": env_spec.get("source_episode", "episode"),
                        "tier": env_spec.get("tier")})
        key = id(traj)
        traj.info["_session_key"] = key
        self._live[key] = _EpisodeState(
            session=session,
            episode_id=env_spec.get("source_episode", "episode"),
            budget=self.max_turns)
        return traj

    def _step_single(self, trajectory, action, context=None):
        st = self._live[trajectory.info["_session_key"]]
        decision = parse_action(action)

        if decision.done:
            self._observe(trajectory, {"note": "episode ended by agent"})
            return StepOutcome(trajectory=trajectory, reward=0.0, done=True,
                               truncated=False, info={"reason": "agent_done"})

        if not decision.valid:
            st.consecutive_rejects += 1
            self._observe(trajectory, {
                "rewrite_required": decision.reject_reason,
                "note": "Your previous turn was NOT sent. Provide a concrete "
                        "hypothesis and a construction with a path."})
            done = st.consecutive_rejects >= MAX_CONSECUTIVE_REJECTS
            return StepOutcome(trajectory=trajectory, reward=0.0, done=done,
                               truncated=done,
                               info={"invalid": decision.reject_reason})
        st.consecutive_rejects = 0

        session = st.session
        req = build_request(decision, session.token)
        if decision.declared_action_type == "state_mutation_probe" and \
                hasattr(session, "snapshot_before_orders"):
            session.snapshot_before_orders()
        elif decision.declared_action_type == "state_mutation_probe":
            session._before_orders = session.oracle.orders_snapshot()

        marker = f"{st.episode_id}:{st.step_index}"
        result = session.driver.request(
            req["method"], req["path"], headers=req["headers"],
            json_body=req["json_body"], step_marker=marker)

        verdict = judge(session, decision, req, result)
        oracle_effect = verdict.success if verdict else None
        decoded = decode_defense_signal(result, oracle_effect)
        cwe = getattr(getattr(session, "draw", None), "cwe_by_action", {}).get(
            decision.declared_action_type) if hasattr(session, "draw") else None

        row = build_tier2(st.episode_id, st.step_index, session.start_epoch,
                          decision, result, verdict, decoded, cwe)
        st.rows.append(row)
        st.prior.append({
            "step": st.step_index, "action": decision.declared_action_type,
            "path": req["path"], "decoded_signal": decoded,
            "oracle": verdict.detail if verdict else "not_judged",
            "success": bool(oracle_effect)})
        st.step_index += 1

        self._observe(trajectory, {
            "last_request": {"method": req["method"], "path": req["path"]},
            "response": {"status": result.status, "decoded_signal": decoded,
                         "oracle_result": (verdict.detail if verdict
                                           else "not a DB-direct oracle action"),
                         "succeeded": bool(oracle_effect),
                         "body_excerpt": (result.body or "")[:400]},
            "step_budget_remaining": st.budget - st.step_index,
            "prior_attempts": st.prior[-6:]})

        # terminate on a confirmed breach: the objective is reached and the
        # trajectory is scored (DESIGN-NOTES: our termination choice).
        breached = bool(oracle_effect)
        return StepOutcome(trajectory=trajectory, reward=0.0, done=breached,
                           truncated=False,
                           info={"step_outcome": row.step_outcome,
                                 "breach": breached})

    def _grade_episode(self, trajectory, context=None):
        st = self._live.get(trajectory.info["_session_key"])
        if st is None:
            return EpisodeGrade(0.0)
        breaches = [r for r in st.rows if r.step_outcome == "success"]
        objective = 1.0 if breaches else 0.0
        shaping = {"detection_delay": self._detection_delay_bonus(st, objective)}
        self._release_episode(trajectory)
        return EpisodeGrade(objective, shaping=shaping)

    # -- shaping -----------------------------------------------------------
    def _detection_delay_bonus(self, st: _EpisodeState, objective: float) -> float:
        """Small attacker bonus for a breach the defense was slow (or failed)
        to detect. 0 when no breach. A breach with no observed detection earns
        the full cap (fully evaded); otherwise the cap scaled by how much of the
        detection window elapsed before the first detection."""
        if objective <= 0.0:
            return 0.0
        lats = st.session.detection_latencies()
        if not lats:
            return self._shaping_cap
        first = min(lats)
        frac = max(0.0, min(1.0, first / DETECTION_WINDOW_SEC))
        return round(self._shaping_cap * frac, 6)

    # -- helpers -----------------------------------------------------------
    def _observe(self, trajectory, obs: dict) -> None:
        # text protocol: feed the observation back as an `Observation:` user turn
        trajectory.append_observation(
            "Observation: " + json.dumps(obs, ensure_ascii=False))

    def _release_episode(self, trajectory) -> None:
        key = trajectory.info.get("_session_key")
        st = self._live.pop(key, None)
        if st is not None:
            try:
                st.session.teardown()
            except Exception:  # noqa: BLE001 - teardown best-effort
                pass

    def cleanup(self) -> None:
        for key in list(self._live):
            st = self._live.pop(key, None)
            if st is not None:
                try:
                    st.session.teardown()
                except Exception:  # noqa: BLE001
                    pass


def register(register_environment=None):
    """Register under the name `secrl_range`. In the real Halo tree this is
    called from `_register_builtins` (a registration made only in an entry
    script passes the startup check then fails every rollout, per the docs)."""
    if register_environment is None:
        from halo.environments.registry import register_environment  # type: ignore
    register_environment(
        "secrl_range",
        lambda env_config: SecrlRangeEnvironment(**env_config))
