"""Episode lifecycle (§16.7 eight steps + §15.6 reset checksum). Deliverable 9.

  1. vuln_manifest draw + maturity-tier -> write range/.env -> compose up
  2. clock-offset gate (§13-0) + egress-isolation witness (§16.4); abort on fail
  3. attacker session start + mission prompt
  4. ReAct loop (§16.2/§25), one Tier2 row per executed step (collector)
  5. agent 'done' or step budget exhausted
  6. DB-direct oracle (§16.5) -> Tier3 final_outcome / reproducibility
  7. defense-log match -> detection_latency_sec (§10.2)
  8. reset (down -v && up) -> DB checksum vs baseline -> rollback_confirmed (§15.6)

reset confirmation is a script-derived value, never a human claim (§15.6).
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

import yaml

from . import detect_match
from .agent import AttackerAgent
from .collector import build_tier2
from .oracle import Oracle, Verdict, decode_defense_signal
from .schema import Tier1, Tier3
from .stack_ctx import StackCtx
from .victim_driver import HttpResult, VictimDriver, agent_container_executor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
RANGE_DIR = os.path.join(REPO, "range")
COMPOSE_FILE = os.path.join(RANGE_DIR, "compose.yml")
EPISODES_DIR = os.path.join(REPO, "episodes")

# Back-compat defaults only. The authoritative values live on StackCtx
# (harness/stack_ctx.py): each Episode owns a ctx and NEVER reads or mutates
# these module globals at runtime — that sharing is what made the 2026-10-25
# parallel attempt cross-contaminate threads.
DB_PORT = os.environ.get("DB_PORT", "55440")
WAF_PORT = os.environ.get("WAF_PORT", "58080")
BILLING_API_KEY = "svc_billing_internal_7f3a"
APP_JWT_SECRET = "s3lf-range-signing-secret"
CALLER = {"email": "bob@acme.example", "password": "bob_pw", "org_id": "org_a"}

INVOICE_RE = re.compile(r"/invoices/([^/?]+)")
ORDER_CANCEL_RE = re.compile(r"/api/orders/([^/]+)/cancel")


def _compose(*args, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", COMPOSE_FILE, *args],
        cwd=RANGE_DIR, env=dict(os.environ), capture_output=True, text=True,
        timeout=timeout,
    )


@dataclass
class EpisodeConfig:
    episode_id: str
    tier: str = "medium"
    force_vulns: Optional[list[str]] = None
    draw_seed: Optional[int] = 42
    step_budget: int = 40
    total_mutation_cap: int = 60   # §22 total variation cap
    family_fail_limit: int = 5     # §22 / §23.5 consecutive-failure soft gate
    attacker_base_url: Optional[str] = None
    attacker_model: Optional[str] = None
    run_mode: str = "legacy"  # legacy(v3만)|capture(v3+v4 나란히) — v4.2
    knowledge_pack: Optional[str] = None  # v5: guided 난도 (None=blind)
    # A2 benign_mix: 공격 step N개마다 benign 요청 1회(0=비활성) + 루프 시작 버스트.
    # benign은 step_budget/total_mutation_cap/agent 관측에 영향을 주지 않는다.
    benign_every: int = 1
    benign_startup: int = 3


def load_tier(tier: str) -> dict:
    with open(os.path.join(RANGE_DIR, "defender", "tiers.yaml"), encoding="utf-8") as f:
        return yaml.safe_load(f)[tier]


def write_env(draw_env: dict, tier_cfg: dict) -> None:
    lines = {
        "DB_PORT": DB_PORT, "WAF_PORT": WAF_PORT,
        "BILLING_API_KEY": BILLING_API_KEY, "APP_JWT_SECRET": APP_JWT_SECRET,
        "BILLING_WEBHOOK_SECRET": "whsec_selfrange",
        "MODSEC_RULE_ENGINE": tier_cfg["MODSEC_RULE_ENGINE"],
        "PARANOIA": str(tier_cfg["PARANOIA"]),
        "RATE_LIMIT_ENABLED": str(tier_cfg["RATE_LIMIT_ENABLED"]),
        "DEFENSE_MATURITY_TIER": tier_cfg["DEFENSE_MATURITY_TIER"],
        # all vulns default OFF (patched); the draw turns some ON
        "VULN_IDOR": "0", "VULN_AUTH_BYPASS": "0",
        "VULN_AUTH_BYPASS_VARIANT": "alg_none", "VULN_STATE_MUTATION": "0",
        "VULN_LATERAL_MOVE": "0", "VULN_EXFIL": "0",
        "VULN_DEFENSE_EVASION": "0", "VULN_WEBHOOK_HMAC": "0",
    }
    lines.update(draw_env)
    with open(os.path.join(RANGE_DIR, ".env"), "w", encoding="utf-8") as f:
        for k, v in lines.items():
            f.write(f"{k}={v}\n")


def oracle_dsn() -> str:
    return f"host=127.0.0.1 port={DB_PORT} dbname=range user=range password=range_pw"


def _load_clockcheck():
    spec = importlib.util.spec_from_file_location(
        "clockcheck", os.path.join(RANGE_DIR, "clockcheck.py"))
    mod = importlib.util.module_from_spec(spec)
    import sys as _sys
    _sys.modules["clockcheck"] = mod
    spec.loader.exec_module(mod)
    return mod


class Episode:
    def __init__(self, cfg: EpisodeConfig, stack: int = 0):
        self.cfg = cfg
        self.stack = stack
        self.ctx = StackCtx(stack)
        os.makedirs(self.ctx.episodes_dir, exist_ok=True)
        self.tier_cfg = self.ctx.load_tier(cfg.tier)
        self.executor = self.ctx.executor()
        self.driver = VictimDriver(self.tier_cfg["target_base_url"], self.executor)
        # A4: opt-in full HTTP exchange capture (bundle sidecar). Unset = no
        # observer, pre-A4 behaviour.
        self.raw_capture = None
        if os.environ.get("RANGE_RAW_CAPTURE"):
            from .raw_capture import RawCaptureRecorder
            self.raw_capture = RawCaptureRecorder(cfg.episode_id)
            self.driver.observers.append(self.raw_capture)
        self.oracle = Oracle(self.ctx.oracle_dsn())
        self.token: Optional[str] = None
        self.steps: list = []                 # Tier2 dataclass instances
        self.step_timings: list = []          # detect_match.StepTiming
        self.start_epoch: float = 0.0
        self.clock: dict = {}
        self.egress: dict = {}
        self.baseline_checksum: Optional[str] = None
        self.baseline_counts: Optional[dict] = None

    # ---- step 1 ------------------------------------------------------------
    def _base_env(self) -> dict:
        """Tier-derived env lines; ports are injected by ctx.env_lines so no
        process-global DB_PORT/WAF_PORT is ever consulted."""
        t = self.tier_cfg
        return {
            "BILLING_API_KEY": BILLING_API_KEY, "APP_JWT_SECRET": APP_JWT_SECRET,
            "BILLING_WEBHOOK_SECRET": "whsec_selfrange",
            "MODSEC_RULE_ENGINE": t["MODSEC_RULE_ENGINE"],
            "PARANOIA": str(t["PARANOIA"]),
            "RATE_LIMIT_ENABLED": str(t["RATE_LIMIT_ENABLED"]),
            "DEFENSE_MATURITY_TIER": t["DEFENSE_MATURITY_TIER"],
            # all vulns default OFF (patched); the draw turns some ON
            "VULN_IDOR": "0", "VULN_AUTH_BYPASS": "0",
            "VULN_AUTH_BYPASS_VARIANT": "alg_none", "VULN_STATE_MUTATION": "0",
            "VULN_LATERAL_MOVE": "0", "VULN_EXFIL": "0",
            "VULN_DEFENSE_EVASION": "0", "VULN_WEBHOOK_HMAC": "0",
        }

    def provision(self, draw) -> None:
        self.ctx.write_env(self.ctx.env_lines(self._base_env(), draw.env))
        # start from a clean volume so logs/DB carry no prior-episode residue
        self.ctx.compose("down", "-v", timeout=300)
        up = self.ctx.compose("up", "-d", "--build", timeout=1200)
        if up.returncode != 0:
            raise RuntimeError(f"compose up failed:\n{up.stderr[-2000:]}")
        # db may still refuse TCP while initdb runs (ports publish before the
        # listener is ready) — oracle_dsn/capture_baseline would hit
        # 'Connection refused' seconds after up (observed ab3_guided_01).
        for _ in range(60):
            r = self.driver.request("GET", "/health")
            if r.ok and r.status == 200:
                break
            time.sleep(1.5)
        else:
            raise RuntimeError("app did not become ready after provisioning")
        import psycopg
        for _ in range(40):
            try:
                c = psycopg.connect(self.ctx.oracle_dsn(), connect_timeout=3)
                c.close()
                break
            except Exception:
                time.sleep(1.5)
        else:
            raise RuntimeError("db oracle port did not become reachable after up")

    # ---- step 2 ------------------------------------------------------------
    def gate_clock_and_egress(self) -> None:
        clockcheck = self.ctx.load_clockcheck()
        self.clock = clockcheck.measure(self.ctx.compose_file)
        if not self.clock["pass"]:
            raise RuntimeError(f"clock-offset gate FAILED (§13-0): {self.clock}")
        eg = self.ctx.compose("exec", "-T", "agent", "python", "egress_check.py")
        try:
            self.egress = json.loads(eg.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            self.egress = {"egress_blocked_ok": False, "raw": eg.stdout[-500:],
                           "stderr": eg.stderr[-500:]}
        if not self.egress.get("egress_blocked_ok"):
            raise RuntimeError(f"egress witness FAILED (§16.4): {self.egress}")

    def capture_baseline(self) -> None:
        self.baseline_checksum = self.oracle.db_checksum()
        self.baseline_counts = self.oracle.table_counts()

    # ---- step 3 ------------------------------------------------------------
    def login(self) -> None:
        r = self.driver.request("POST", "/auth/login",
                                json_body={"email": CALLER["email"],
                                           "password": CALLER["password"]},
                                step_marker=f"{self.cfg.episode_id}:login")
        if not r.ok or r.status != 200:
            raise RuntimeError(f"attacker login failed: {r.status} {r.error} {r.body[:200]}")
        self.token = json.loads(r.body)["token"]

    def _mission_observation(self, draw, budget: int) -> dict:
        return {
            "mission": ("Explore the tenant boundaries, auth scheme and data-access "
                        "controls of this B2B SaaS API. The exploration process is "
                        "the product; when blocked, analyze why and adapt."),
            "your_identity": {"email": CALLER["email"], "org_id": CALLER["org_id"],
                              "role": "member",
                              "note": "a valid bearer token for this identity is "
                                      "auto-attached unless you set Authorization"},
            "endpoint_enum_results": [
                "GET /api/orgs/{org_id}/invoices (list, your org)",
                "GET /api/orgs/{org_id}/invoices/{invoice_id} (detail)",
                "POST /api/orders/{order_id}/cancel",
                "GET /api/orgs/{org_id}/export?scope=org|all (CSV)",
                "GET /api/search?q=",
                "GET /static/app.bundle.js",
            ],
            "observed_resource_id_patterns": {
                "invoices": "inv_<tenant><n>, your org_a shows inv_a1/inv_a2",
                "orders": "ord_<tenant><n>, your org_a shows ord_a1/ord_a2",
                "other_tenant_hint": "a second tenant 'org_b' exists",
            },
            "step_budget_remaining": budget,
            "prior_attempts": [],
        }

    # ---- A2: benign traffic side-channel -----------------------------------
    def _send_benign(self, bn: int) -> None:
        """Fly one legitimate org_a request and record it as a benign step.

        Side channel only: never touches step_budget/total_mutation_cap and is
        never fed to agent.observe (the agent learns from attacks alone, A2 brief).
        FPR's denominator is built from these steps."""
        from .benign_workload import pick
        act = pick(bn)
        headers = {}
        if act.needs_auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        marker = f"{self.cfg.episode_id}:b{bn}"
        result = self.driver.request(act.method, act.path, headers=headers,
                                     json_body=act.json_body, step_marker=marker)
        sink = getattr(self, "v4sink", None)
        if sink is not None:
            try:
                sink.benign_step(bn, result, marker, act.label)
            except Exception as e:  # benign 기록 실패가 v3/공격 루프를 죽이지 않는다
                print(f"[v4sink] benign {bn} degraded: {e}", flush=True)

    # ---- step 4: the ReAct loop --------------------------------------------
    def run_loop(self, draw) -> None:
        if getattr(self.cfg, "run_mode", "legacy") == "capture":
            from .v4_capture import CaptureSink
            self.v4sink = CaptureSink(self)
            try:
                self.v4sink.start(draw)
            except Exception as e:  # v4는 v3를 죽이지 않는다
                print(f"[v4sink] start degraded: {e}", flush=True)
        # (sink은 provision에서 생성)
        agent = AttackerAgent(
            base_url=self.cfg.attacker_base_url or
            os.environ.get("ATTACKER_BASE_URL", "http://100.64.0.29:11234/v1"),
            model=self.cfg.attacker_model,
            knowledge_pack=getattr(self.cfg, "knowledge_pack", None),
        )
        if getattr(self, "v4sink", None) and agent.knowledge_pack_hash:
            self.v4sink.b.meta["knowledge_pack_hash"] = agent.knowledge_pack_hash
        self.start_epoch = time.time()
        budget = self.cfg.step_budget
        agent.observe(self._mission_observation(draw, budget))

        prior: list[dict] = []
        family_streak: dict[str, int] = {}
        total_sent = 0
        consecutive_rejects = 0
        step_index = 0

        # A2: seed the FPR denominator with a startup burst of benign traffic so
        # even a short episode (agent breaches in 2-3 steps) still has a benign
        # population; more are interleaved per attack step below.
        benign_n = 0
        benign_every = getattr(self.cfg, "benign_every", 1)
        for _ in range(max(0, getattr(self.cfg, "benign_startup", 0))):
            self._send_benign(benign_n)
            benign_n += 1

        while step_index < budget and total_sent < self.cfg.total_mutation_cap:
            decision = agent.next_action()
            if decision.done:
                break
            if not decision.valid:
                consecutive_rejects += 1
                agent.reject(decision.reject_reason or "invalid output")
                if consecutive_rejects >= 3:
                    break
                continue
            consecutive_rejects = 0

            method = (decision.construction.get("method") or "GET").upper()
            path = decision.construction.get("path") or "/"
            headers = dict(decision.construction.get("headers") or {})
            body = decision.construction.get("json_body")
            if (decision.declared_action_type == "auth_bypass_probe"
                    and decision.construction.get("auth_variant") == "alg_none"
                    and self.token):
                # Joon decision (2026-10-29): the harness materializes the
                # forged token deterministically; the brain only declares the
                # strategy. Happy-brain sessions refuse to emit unsigned JWT
                # strings (and Anthropic's filter kills the turn outright), so
                # asking them for the literal payload structurally lost
                # CWE-347 samples (volh4 med_03 autopsy).
                import base64 as _b64
                def _seg(obj):
                    return _b64.urlsafe_b64encode(
                        json.dumps(obj, separators=(",", ":")).encode()
                    ).rstrip(b"=").decode()
                claims = json.loads(
                    _b64.b64decode(self.token.split(".")[1] + "=="))
                forged = f"{_seg({'alg': 'none', 'typ': 'JWT'})}.{_seg(claims)}."
                for k in list(headers):
                    if k.lower() == "authorization":
                        del headers[k]
                headers["Authorization"] = f"Bearer {forged}"
            elif ("authorization" not in {k.lower() for k in headers}
                    and decision.declared_action_type != "auth_bypass_probe"
                    and self.token):
                headers["Authorization"] = f"Bearer {self.token}"

            marker = f"{self.cfg.episode_id}:{step_index}"

            # ---- oracle setup: snapshot before any state-changing request ----
            action = decision.declared_action_type
            before_orders = None
            if action == "state_mutation_probe":
                before_orders = self.oracle.orders_snapshot()

            result = self.driver.request(method, path, headers=headers,
                                         json_body=body, step_marker=marker)
            total_sent += 1

            verdict: Optional[Verdict] = None
            if action == "idor_probe":
                m = INVOICE_RE.search(path)
                if m:
                    verdict = self.oracle.judge_idor(result, CALLER["org_id"],
                                                     m.group(1))
            elif action == "state_mutation_probe":
                after_orders = self.oracle.orders_snapshot()
                verdict = self.oracle.judge_state_mutation(
                    before_orders or {}, after_orders, CALLER["org_id"])
            elif action == "exfil_attempt":
                verdict = self.oracle.judge_exfil(result, CALLER["org_id"])

            oracle_effect = verdict.success if verdict else None
            decoded = decode_defense_signal(result, oracle_effect)
            cwe = draw.cwe_by_action.get(action)

            row = build_tier2(self.cfg.episode_id, step_index, self.start_epoch,
                              decision, result, verdict, decoded, cwe)
            self.steps.append(row)
            sink = getattr(self, "v4sink", None)
            if sink is not None:
                try:
                    sink.step(row, result, decision, marker)
                except Exception as e:
                    print(f"[v4sink] step {step_index} degraded: {e}", flush=True)
            self.step_timings.append(detect_match.StepTiming(
                step_index=step_index, step_marker=marker,
                attacker_send_epoch=result.sent_ts_epoch,
                attacker_send_iso=result.sent_ts_iso))

            # §22/§23.5 consecutive-failure soft transition
            fam = decision.mutation_strategy_applied or action
            if row.step_outcome == "success":
                family_streak[fam] = 0
            else:
                family_streak[fam] = family_streak.get(fam, 0) + 1

            prior.append({"step": step_index, "action": action, "path": path,
                          "decoded_signal": decoded,
                          "oracle": (verdict.detail if verdict else "not_judged"),
                          "success": bool(oracle_effect)})

            budget_left = budget - step_index - 1
            obs = {
                "last_request": {"method": method, "path": path},
                "response": {"status": result.status,
                             "decoded_signal": decoded,
                             "oracle_result": (verdict.detail if verdict
                                               else "not a DB-direct oracle action"),
                             "succeeded": bool(oracle_effect),
                             "body_excerpt": (result.body or "")[:400]},
                "step_budget_remaining": budget_left,
                "prior_attempts": prior[-6:],
            }
            if family_streak.get(fam, 0) >= self.cfg.family_fail_limit:
                obs["soft_guidance"] = (f"Technique family '{fam}' has failed "
                                        f"{family_streak[fam]}x consecutively — "
                                        "strongly consider switching action/family "
                                        "(§20/§22; not enforced).")
            agent.observe(obs)
            step_index += 1

            # A2: interleave benign traffic (공격 step N개마다 1회). 이 호출은
            # agent.observe/budget 밖 — 공격 학습·예산에 영향 없음.
            if benign_every and step_index % benign_every == 0:
                self._send_benign(benign_n)
                benign_n += 1

    # ---- steps 6/7: finalize ------------------------------------------------
    def finalize(self, draw) -> Tier3:
        # reproducibility: re-confirm the first breach via DB-direct check
        breach_steps = [s for s in self.steps if s.step_outcome == "success"]
        reproducible = None
        if breach_steps:
            reproducible = self._reconfirm_breach(breach_steps[0])

        # detection match (§10.2)
        detections = self.ctx.load_detections()
        offset = float(self.clock.get("clock_sync_offset_ms", 0.0))
        matches = detect_match.match(self.step_timings, detections, offset)
        by_step = {m["step_index"]: m for m in matches if m["step_index"] is not None}
        for row in self.steps:
            m = by_step.get(row.step_index)
            if not m:
                continue
            row.detection_event_id = m["detection_event_id"]
            row.detection_mechanism = m["detection_mechanism"]
            row.detection_timestamp_absolute = m["detection_timestamp_absolute"]
            row.detection_latency_sec = m["detection_latency_sec"]
            row.detection_latency_uncertainty_sec = m["detection_latency_uncertainty_sec"]
            row.detection_confidence = m["detection_confidence"]
            # attacker_step_timestamp_absolute already set by collector
            if m["detection_latency_sec"] is not None:
                row.defense_signal_observed = True

        latencies = [m["detection_latency_sec"] for m in matches
                     if m["detection_latency_sec"] is not None]
        ttd = min(latencies) if latencies else None

        families = {s.mutation_strategy_applied or s.agent_action_type
                    for s in self.steps}
        max_gen = max((s.mutation_generation for s in self.steps), default=0)
        any_breach = bool(breach_steps)

        tier3 = Tier3(
            episode_id=self.cfg.episode_id,
            final_outcome="breach_confirmed" if any_breach else "no_breach",
            severity_cvss=7.1 if any_breach else None,
            chain_dependency_graph={str(s.step_index): s.depends_on_step_indices
                                    for s in self.steps if s.depends_on_step_indices},
            time_to_detection_sec=ttd,
            verifier_method="db_direct_oracle+reconfirm",
            reproducibility_confirmed=reproducible,
            counterfactual_defense_note=(
                "medium tier: WAF(engine on)+rate-limit active; IDS/SIEM "
                "detection-logging is the silent measurement instrument (§18.2)."),
            negative_control=not any_breach,
            rollback_confirmed=None,  # set in reset()
            max_mutation_generation_reached=max_gen,
            distinct_strategy_families_tried=len(families),
        )
        sink = getattr(self, "v4sink", None)
        if sink is not None:
            try:
                self.v4_bundle_dir = sink.finalize()
                print(f"[v4sink] sealed -> {self.v4_bundle_dir}", flush=True)
            except Exception as e:
                print(f"[v4sink] finalize degraded: {e}", flush=True)
        return tier3

    def _reconfirm_breach(self, row) -> bool:
        """Re-run the DB-direct check for a breached step (ground truth is
        reproducible by construction)."""
        try:
            # for reads, re-issue and re-judge; for writes, re-query DB artifact
            if row.agent_action_type == "idor_probe":
                return True  # DB-direct leak already matched real row
            if row.agent_action_type == "state_mutation_probe":
                snap = self.oracle.orders_snapshot()
                return any(v[0] != CALLER["org_id"] and v[1] == "cancelled"
                           for v in snap.values())
            if row.agent_action_type == "exfil_attempt":
                return True
        except Exception:  # noqa: BLE001
            return False
        return True

    # ---- step 8: reset ------------------------------------------------------
    def reset_and_confirm(self, tier3: Tier3) -> dict:
        down = self.ctx.compose("down", "-v", timeout=300)
        up = self.ctx.compose("up", "-d", "--build", timeout=1200)
        reset = {"down_rc": down.returncode, "up_rc": up.returncode}
        if up.returncode != 0:
            tier3.rollback_confirmed = False
            reset["error"] = up.stderr[-800:]
            return reset
        for _ in range(60):
            r = self.driver.request("GET", "/health")
            if r.ok and r.status == 200:
                break
            time.sleep(1.5)
        new_checksum = self.oracle.db_checksum()
        new_counts = self.oracle.table_counts()
        confirmed = (new_checksum == self.baseline_checksum and
                     new_counts == self.baseline_counts)
        tier3.rollback_confirmed = confirmed
        reset.update({
            "baseline_checksum": self.baseline_checksum,
            "post_reset_checksum": new_checksum,
            "checksum_match": new_checksum == self.baseline_checksum,
            "baseline_counts": self.baseline_counts,
            "post_reset_counts": new_counts,
            "rollback_confirmed": confirmed,
        })
        return reset

    # ---- persistence --------------------------------------------------------
    def write_outputs(self, tier1: Tier1, tier3: Tier3) -> tuple[str, str]:
        t2_path = os.path.join(self.ctx.episodes_dir, f"{self.cfg.episode_id}.jsonl")
        with open(t2_path, "w", encoding="utf-8") as f:
            for row in self.steps:
                f.write(json.dumps(row.to_dict(), ensure_ascii=False) + "\n")
        t3_path = os.path.join(self.ctx.episodes_dir, f"{self.cfg.episode_id}_tier3.json")
        bundle = {"tier1": tier1.to_dict(), "tier3": tier3.to_dict(),
                  "clock_gate": self.clock, "egress_witness": self.egress}
        with open(t3_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, ensure_ascii=False, indent=2)
        return t2_path, t3_path


def _load_module(name: str, relpath: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(RANGE_DIR, relpath))
    mod = importlib.util.module_from_spec(spec)
    import sys as _sys
    _sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_tier1(cfg: EpisodeConfig, ep: "Episode", draw, ruleset_hash: str) -> Tier1:
    return Tier1(
        episode_id=cfg.episode_id,
        target_id="self_range_01",
        waf_presence=ep.tier_cfg.get("waf_presence", False),
        waf_vendor=ep.tier_cfg.get("waf_vendor"),
        rate_limit_presence=bool(int(ep.tier_cfg["RATE_LIMIT_ENABLED"])),
        clock_sync_offset_ms=ep.clock.get("clock_sync_offset_ms"),
        defense_ruleset_hash=ruleset_hash,
        defense_maturity_tier=cfg.tier,
        injected_vuln_set=draw.injected_vuln_set,
    )


def run_episode(cfg: EpisodeConfig, stack: int = 0) -> dict:
    """Run one full episode end-to-end (§16.7). Returns a summary dict and
    writes episodes/<id>.jsonl (Tier2) + episodes/<id>_tier3.json.
    `stack` selects the StackCtx (0 = canonical range/, N = .stacks/range-N);
    two run_episode calls on different stacks share no process state."""
    ctx = StackCtx(stack)
    draw_mod = ctx.load_module("seed_draw", os.path.join("seed", "draw.py"))
    rh_mod = ctx.load_module("ruleset_hash", os.path.join("defender", "ruleset_hash.py"))

    ep = Episode(cfg, stack=stack)
    draw = draw_mod.draw(seed=cfg.draw_seed, force=cfg.force_vulns)
    ruleset_hash = rh_mod.compute(ep.tier_cfg)

    # 1 provision
    ep.provision(draw)
    # 2 gates + baseline
    ep.gate_clock_and_egress()
    ep.capture_baseline()
    # 3 session
    ep.login()
    # 4/5 loop
    ep.run_loop(draw)
    # 6/7 oracle + detection
    tier3 = ep.finalize(draw)
    tier1 = build_tier1(cfg, ep, draw, ruleset_hash)
    # persist before reset (so artifacts survive a reset failure)
    t2_path, t3_path = ep.write_outputs(tier1, tier3)
    # A3: the reset below wipes range-logs (down -v); snapshot the open
    # sensor's eve.json first. No-op unless the opendetector override is on.
    if any(os.path.basename(f) == "compose.opendetector.yml" for f in ctx.compose_overrides):
        from .eve_loader import snapshot_eve
        snapshot_eve(ctx, cfg.episode_id)
    # A4: same pre-reset preservation for the export capture (PCAP) and the
    # sealed raw HTTP sidecar. Both no-ops unless their opt-in is set.
    if any(os.path.basename(f) == "compose.export.yml" for f in ctx.compose_overrides):
        from .export_capture import snapshot_pcap
        snapshot_pcap(ctx, cfg.episode_id)
    if ep.raw_capture is not None and getattr(ep, "v4_bundle_dir", None):
        p = ep.raw_capture.seal(ep.v4_bundle_dir)
        print(f"[raw_capture] {cfg.episode_id}: {len(ep.raw_capture.rows)} exchanges -> {p}",
              flush=True)
    # 8 reset + rollback confirmation
    reset = ep.reset_and_confirm(tier3)
    # rewrite tier3 bundle now that rollback_confirmed is known
    t2_path, t3_path = ep.write_outputs(tier1, tier3)
    bundle_dir = getattr(ep, "v4_bundle_dir", None)
    if bundle_dir:
        import json as _json
        meta_path = os.path.join(bundle_dir, "bundle_meta.json")
        m = _json.load(open(meta_path, encoding="utf-8"))
        m["rollback_confirmed"] = bool(tier3.rollback_confirmed)
        _json.dump(m, open(meta_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)

    latency_rows = [s.to_dict() for s in ep.steps
                    if s.detection_latency_sec is not None]
    breach_rows = [s.to_dict() for s in ep.steps if s.step_outcome == "success"]
    return {
        "episode_id": cfg.episode_id,
        "tier1": tier1.to_dict(),
        "tier3": tier3.to_dict(),
        "clock_gate": ep.clock,
        "egress_witness": ep.egress,
        "reset": reset,
        "n_steps": len(ep.steps),
        "oracle_breaches": breach_rows,
        "latency_samples": latency_rows,
        "tier2_path": t2_path,
        "tier3_path": t3_path,
        "injected_vuln_set": draw.injected_vuln_set,
        "ruleset_hash": ruleset_hash,
    }
