"""Halo base-class binding, with a documented local shim fallback.

The real Halo custom-environment contract (confirmed against the docs on
2026-11-26, see ../DESIGN-NOTES.md) is: subclass
`halo.environments.environment_base.EnvironmentBase`, implement
`_reset_single` / `_step_single` / `_grade_episode`, build trajectories via
`self._init_trajectory(...)`, and return `StepOutcome` / `EpisodeGrade`.

That package is NOT installed in this worktree (no-GPU lane), and this package
is itself named `halo`, so `import halo.environments...` resolves to THIS
package and fails cleanly here. When our adapter module is placed inside the
real Halo tree for training, the same import resolves to the real base. So the
try/except below is correct in both worlds; here it always takes the shim.

The shim reproduces ONLY the surface our environment code touches, faithfully
enough that `_reset_single`/`_step_single`/`_grade_episode` run identically
under it and under the real base. It is our reconstruction of the documented
API, unverified against the real package — every assumption is listed in
DESIGN-NOTES.md. It is a TEST/DEV seam, never a training runtime.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

try:  # real Halo (only when this module lives inside the installed halo tree)
    from halo.environments.environment_base import EnvironmentBase  # type: ignore
    from halo.environments.episodes.episode_scoring import EpisodeGrade  # type: ignore
    from halo.environments.episodes.messages import StepOutcome  # type: ignore

    HALO_AVAILABLE = True
except Exception:  # noqa: BLE001 - any failure means "real Halo absent here"
    HALO_AVAILABLE = False

    @dataclass
    class EpisodeGrade:  # type: ignore[no-redef]
        """Shim mirror of Halo's EpisodeGrade: objective in [0,1] + named
        shaping terms. Real Halo prices `objective` by the reward's
        `environment` term and logs each shaping key as `reward/<name>`."""
        objective: float
        shaping: dict[str, float] = field(default_factory=dict)

    @dataclass
    class StepOutcome:  # type: ignore[no-redef]
        """Shim mirror of Halo's StepOutcome."""
        trajectory: Any
        reward: float
        done: bool
        truncated: bool
        info: dict = field(default_factory=dict)

    @dataclass
    class _Message:
        role: str
        content: str

    class _Trajectory:
        """Minimal stand-in for Halo's trajectory object. Real Halo carries
        sampled ids / logprobs on assistant turns; the shim only needs the
        message list + an info bag so our three methods behave the same."""

        def __init__(self, prompt: str, context: Optional[dict],
                     system_prompt: Optional[str], extra_info: Optional[dict]):
            self.messages: list[_Message] = []
            if system_prompt:
                self.messages.append(_Message("system", system_prompt))
            self.messages.append(_Message("user", prompt))
            self.context = context or {}
            self.info: dict = dict(extra_info or {})
            self.total_reward: Optional[float] = None
            self.grade: Optional[EpisodeGrade] = None

        # the harness-facing text protocol (doc: "an Observation: … user turn")
        def append_assistant(self, content: str) -> None:
            self.messages.append(_Message("assistant", content))

        def append_observation(self, content: str) -> None:
            self.messages.append(_Message("user", content))

    class EnvironmentBase:  # type: ignore[no-redef]
        """Shim base. Provides `_init_trajectory` + the batch `reset`/`step`
        dispatch the docs show, delegating to the subclass's `_reset_single`
        / `_step_single` / `_grade_episode`. Not a scheduler, not a trainer."""

        DEFAULT_MAX_TURNS = 40
        requires_answer = False

        def __init__(self, max_turns: Optional[int] = None, **kwargs: Any):
            # Real Halo binds rewards/common-knobs from kwargs; the shim ignores
            # the rest (it never trains) but keeps max_turns so budget logic is
            # exercised in tests exactly as it would be in training.
            self.max_turns = max_turns or self.DEFAULT_MAX_TURNS
            self._extra_kwargs = kwargs

        # -- the piece subclasses build trajectories through --------------
        def _init_trajectory(self, prompt: str, context: Optional[dict] = None,
                             system_prompt: Optional[str] = None,
                             extra_info: Optional[dict] = None) -> "_Trajectory":
            return _Trajectory(prompt, context, system_prompt, extra_info)

        # -- documented batch surface: reset(prompts, contexts) -----------
        def reset(self, prompts: list[str],
                  contexts: Optional[list[dict]] = None):
            contexts = contexts or [{}] * len(prompts)
            trajs = [self._reset_single(p, c)
                     for p, c in zip(prompts, contexts)]
            return trajs, None

        def step(self, trajectories: list, actions: list[str],
                 contexts: Optional[list[dict]] = None) -> list:
            contexts = contexts or [{}] * len(trajectories)
            outs = []
            for traj, action, ctx in zip(trajectories, actions, contexts):
                # real Halo's step appends the assistant turn carrying ids; the
                # shim appends the raw text so the message log is complete.
                traj.append_assistant(action)
                turns = sum(1 for m in traj.messages if m.role == "assistant")
                out: StepOutcome = self._step_single(traj, action, ctx)
                if not out.done and turns >= self.max_turns:
                    out.done = True
                    out.truncated = True
                if out.done:
                    grade: EpisodeGrade = self._grade_episode(traj, ctx)
                    traj.grade = grade
                    traj.total_reward = grade.objective + sum(grade.shaping.values())
                outs.append(out)
            return outs

        # subclasses implement these
        def _reset_single(self, prompt, context=None):  # pragma: no cover
            raise NotImplementedError

        def _step_single(self, trajectory, action, context=None):  # pragma: no cover
            raise NotImplementedError

        def _grade_episode(self, trajectory, context=None):  # pragma: no cover
            raise NotImplementedError
