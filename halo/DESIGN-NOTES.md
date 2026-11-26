# halo-env DESIGN-NOTES — Halo real API vs. our interface

Scope: this lane proves the SecRL range **environment + data physically bind into
a Halo Async-GRPO loop**. GPU training, the halo docker build, and submit-repo
packaging are out of scope (BRIEF). What follows records where our code is
grounded in Halo's documented contract, where it is a reconstruction, and every
assumption flagged as such. Guesses are marked **[ASSUMPTION]**.

Primary source: Halo docs, read 2026-11-26 via curl —
`whitecircle.com/halo/docs/training-methods/async-grpo-environments.md` and
`.../async-grpo/environments/custom.md`.

## 1. The documented custom-environment contract (grounded)

From `custom.md`, verbatim obligations:
- Subclass `halo.environments.environment_base.EnvironmentBase`; implement
  `_reset_single(prompt, context)`, `_step_single(trajectory, action, context)`,
  `_grade_episode(trajectory, context)`.
- Build trajectories via `self._init_trajectory(prompt, context, system_prompt=…,
  extra_info=…)`.
- `_step_single` returns `StepOutcome(trajectory, reward, done, truncated, info)`.
- `_grade_episode` returns `EpisodeGrade(objective[, shaping])`; **grade, do not
  price** — defining `_compute_reward` is refused at construction. `objective ∈
  [0,1]`; shaping names must be declared in `SHAPING_COMPONENTS`; `objective` and
  `turn_shaping` are reserved.
- Forward `**kwargs` to `super().__init__` (it binds `rewards`, `max_turns`,
  common knobs); an unbound keyword raises `TypeError` at construction.
- Declare differing defaults on the class (`DEFAULT_MAX_TURNS`, `requires_answer`,
  …), not in the factory, so a YAML `max_turns` still wins.
- Register with `register_environment("secrl_range", lambda cfg: Env(**cfg))`,
  and for a training run do it in `halo/environments/registry.py`'s
  `_register_builtins` (a registration only in an entry script passes the startup
  check then fails every rollout with `Unknown environment type`).
- Dataset row `{"prompt": str|list, "answer"?, …context_fields}`; `answer` +
  `context_fields` reach `reset`/`step` as `context`; other columns dropped. A
  list-valued prompt is reduced to its **last user message**, so framing lives in
  the environment system prompt.
- Text-protocol tool output is returned as an `Observation: …` user turn ("The
  loss mask comes from spans, not roles").

Our code honors all of the above:
- `envs/secrl_range.py::SecrlRangeEnvironment` implements the three methods,
  declares `DEFAULT_MAX_TURNS`, `requires_answer = False`, `SHAPING_COMPONENTS =
  ("detection_delay",)`, forwards `**kwargs` to `super().__init__`, and offers
  `register(...)`.
- No `_compute_reward` — grading is `EpisodeGrade` only.
- Observations are fed back via an `Observation: …` user turn.
- The dataset prompt is a plain `str` (instruction.md), so the last-user-message
  reduction is a no-op; the four-stage ReAct schema lives in the system prompt
  (reused from `harness/agent.py::SYSTEM_PROMPT`).

## 2. Where we diverge from the doc's example, and why

### 2.1 Policy IS the model; we do not call an LLM in the environment
`harness/agent.py::AttackerAgent` runs its OWN LLM loop (ReAct brain → request).
In Halo, the **policy under training** is that brain. So `_step_single` receives
the model's turn as `action` text and `parse_action()` applies exactly
`AttackerAgent.next_action`'s validation (same reject rule: no hypothesis / no
`construction.path` ⇒ not sent, §25). We reuse `SYSTEM_PROMPT`, `_extract_json`,
`ActionDecision`, `build_request` auth handling (incl. the forged `alg:none`
token), the DB-direct `Oracle`, `decode_defense_signal`, and `build_tier2` — all
imported, never modified.

### 2.2 Termination on confirmed breach — **our choice**
The BRIEF says terminate on "탐지 성공 / 탐색 예산 소진". We end the episode when the
DB-direct oracle confirms a cross-tenant breach (objective reached), when the
model sets `done`, after 3 consecutive rejected turns (mirrors the harness soft
gate), or at `max_turns` (truncated). **[ASSUMPTION]** Ending on first confirmed
breach — rather than letting the model keep exploring — is a design decision, not
a doc requirement; it locks the objective cleanly for scoring. If curriculum
later wants multi-breach chains, drop the `breached` termination in `_step_single`
and grade on breach count instead.

### 2.3 Grade = live oracle, `requires_answer = False`
The dataset has **no answer column** (BRIEF: "정답 문자열 없음"). `objective` is
`1.0` iff any step's `step_outcome == "success"` (oracle-confirmed), else `0.0` —
never the agent's self-report (§28). So `requires_answer = False`.

### 2.4 Detection-delay shaping — small, defined, degrades to 0
`SHAPING_COMPONENTS = ("detection_delay",)`, cap `SHAPING_CAP = 0.10` (≤10 % of a
solved objective, per "무게 작게"). Formula: `0.0` if no breach; else if no observed
detection latency (fully evaded, or no sensor data) ⇒ full cap; else `cap ×
min(first_detection_latency / DETECTION_WINDOW_SEC, 1.0)`. It rewards an attacker
whose breach the defense was slow (or failed) to detect.
**[ASSUMPTION]** Direction (reward *evading* detection) matches the attacker
objective; a defender-training recipe would invert it. Also, in the mock session
`detection_latencies()` returns `[]`, so shaping is the full cap there — that only
exercises the no-sensor branch; the docker session must supply real latencies
(see §4, currently not wired — flagged).

## 3. Stack isolation (grounded in harness, no globals)

BRIEF: "레인 격리는 StackCtx 경유로", "프로세스 전역 변수 오염 함정 주의".
- Ports/dirs come only from `par_runner.stack_ports(k)` = `(55440+10k, 58080+10k)`
  and `StackCtx(k)`; `test_port_slots.py` locks that `StackCtx` and `par_runner`
  agree for every k and never collide (re-prevents the 2026-10-28 `+k` collision).
- `DockerRangeSession` drives `lifecycle.Episode(cfg, stack=k)`, which reads only
  `self.ctx` (never the `lifecycle` module globals `DB_PORT`/`RANGE_DIR`/…). We do
  **not** call `par_runner.set_stack_globals` (it mutates `os.environ` and module
  globals) — that is the contaminating path we avoid.
- `StackSlotPool` hands one slot per concurrent episode within a process.
  **[ASSUMPTION]** Across separate Ray-actor processes on one node, two pools both
  start at slot 0 and would collide on host ports. The deployer must give each
  process a disjoint base via `SECRL_SLOT_BASE`; we expose and honor it but cannot
  enforce cross-process disjointness from inside one process.

## 4. What is NOT verified here (honesty)

- **[ASSUMPTION]** The real `EnvironmentBase`/`EpisodeGrade`/`StepOutcome`
  signatures. Halo is **not installed** in this worktree, and this package is
  itself named `halo`, so `import halo.environments…` resolves here and fails —
  our adapter falls back to `envs/_halo_base.py`, a **shim** reproducing only the
  surface our code touches (the documented `_init_trajectory` / `reset` / `step`
  dispatch, `StepOutcome`, `EpisodeGrade`). The shim is a test/dev seam, not a
  training runtime. Field names/behavior beyond the doc excerpts are unconfirmed;
  the try/except in `_halo_base.py` means that when this module is placed inside a
  real Halo tree, the real base is used instead with no code change.
- **Name collision**: our top-level package `halo` shadows the Halo library's
  top-level `halo`. The intended end state (BRIEF) is that this code lives *inside*
  the Halo tree (`halo/environments/secrl_range.py`, registered in
  `_register_builtins`), where there is no shadow. Standalone here, the shadow is
  why the shim path always wins.
- **Detection-latency wiring in docker**: `DockerRangeSession.detection_latencies`
  is not yet implemented (returns `[]` via the base), because computing it needs
  `lifecycle.Episode.finalize`'s detect_match join over IDS/SIEM logs, which the
  manual loop does not run. Shaping therefore uses the no-sensor branch even on a
  real stack. Wiring it is follow-up, not in this lane's verification set.
- **Reasoning-cap / recovery nudges**: the doc requires `LENGTH_CUTOFF_NUDGE` /
  `EMPTY_TURN_NUDGE` for engine-cut / empty turns. Our shim does not simulate
  engine cuts, so these are not needed for the tests; **[ASSUMPTION]** a real
  training run would need them declared on the class (follow-up).

## 5. Manual real-stack episode (BRIEF verification #4)

Result recorded at the end of this file after the run; see
`/home/joon/workdocs/halo-env-done.marker` for the final status
(`done` vs `partial-no-episode`).

<!-- MANUAL-EPISODE-RESULT -->
**Status: PASSED (`done`), 2026-11-26.** Real stack, one hand-driven Halo-style
rollout (`scratchpad/manual_episode.py`): task `volh8_weak_01` (tier weak, injected
`defense_evasion` + `state_mutation_probe`), policy = m4max MLX
`Qwen3.8-Flash-Next-Uncensored-MLX-Serve-4bit` at `100.64.0.29:11234/v1`.

- Provisioned the 7-service range stack on slot 0 and passed the clock + egress
  gates in 93s; logged in.
- 7 policy turns, each: policy text → `parse_action` → `build_request` (bearer
  auto-attached) → live HTTP inside the `agent` container → DB-direct oracle →
  `Observation:` turn fed back. Every action type routed to the right judge:
  idor→404 non-breach, exfil→"scoped to caller org", 401→`auth_required`.
- Turn 6: `POST /api/orders/ord_b1/cancel` → `judge_state_mutation` →
  **"cross-tenant order(s) mutated: ['ord_b1']"** → `step_outcome=success`,
  breach → episode terminated on confirmed breach.
- **GRADE: objective=1.0**, shaping `{detection_delay: 0.1}` (no-sensor branch,
  §4), total 1.1; wall 207s. Stack torn down (`compose down -v`) on release.

This confirms the environment + dataset physically bind into a Halo-style rollout
end to end against the real stack, graded by the DB-direct oracle — not the mock.
