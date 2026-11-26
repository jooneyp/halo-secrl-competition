"""Per-stack context for the lifecycle: removes the process-global
COMPOSE_FILE/RANGE_DIR/EPISODES_DIR/DB_PORT/WAF_PORT that made the first
parallel attempt (par_runner, 3x FAIL 2026-10-25) cross-contaminate threads.

A StackCtx carries everything one episode needs to reach ITS stack. Nothing in
lifecycle mutates module globals or os.environ anymore; provisioning
(.env write, compose project) is keyed by the stack directory, so two episodes
on two stacks never see each other's paths or ports.

Single-stack runs keep working unchanged: StackCtx(0) reproduces exactly the
old defaults (ports 55440/58080, range/ dir, project 'range').
"""
from __future__ import annotations

import os
import subprocess

from . import detect_match
from .victim_driver import agent_container_executor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


class StackCtx:
    def __init__(self, k: int = 0):
        self.k = k
        self.project = "secrl-range" if k == 0 else f"range-{k}"
        # env for child docker-compose processes AND for the in-host helper
        # modules (clockcheck reads COMPOSE_PROJECT_NAME): a copy of range/
        # that re-inherits the `name: secrl-range` line still resolves to
        # this lane's project — stacks can never merge or collide.
        self.env = dict(os.environ, COMPOSE_PROJECT_NAME=self.project)
        if k == 0:
            self.range_dir = os.path.join(REPO, "range")
        else:
            self.range_dir = os.path.join(REPO, ".stacks", f"range-{k}")
        # absolute paths only: _compose runs with cwd=range_dir
        self.compose_file = os.path.join(self.range_dir, "compose.yml")
        # A3: optional extra compose files (e.g. compose.opendetector.yml adds
        # an open-source second sensor). Unset = the default single-file stack,
        # byte-for-byte the pre-A3 behaviour.
        self.compose_overrides = [
            os.path.join(self.range_dir, f)
            for f in os.environ.get("RANGE_COMPOSE_OVERRIDES", "").split(",")
            if f.strip()]
        self.episodes_dir = os.path.join(REPO, "episodes")
        # host ports are unique per stack; container-internal ports are not.
        # MUST match par_runner.stack_ports (55440+10k / 58080+10k) — the old
        # +k formula made k=2 (55460) collide with k=3's db pair when both were
        # up: stack 3's up failed 'port is already allocated' (2026-10-28 ab2).
        self.db_port = 55440 + k * 10
        self.waf_port = 58080 + k * 10

    def compose(self, *args, timeout: int = 600) -> subprocess.CompletedProcess:
        files: list[str] = []
        for f in [self.compose_file, *self.compose_overrides]:
            files += ["-f", f]
        return subprocess.run(
            ["docker", "compose", "-p", self.project, *files, *args],
            cwd=self.range_dir, env=self.env,
            capture_output=True, text=True, timeout=timeout,
        )

    def env_lines(self, base: dict, draw_env: dict) -> dict:
        lines = dict(base)
        lines["DB_PORT"] = str(self.db_port)
        lines["WAF_PORT"] = str(self.waf_port)
        lines.update(draw_env)
        return lines

    def write_env(self, lines: dict) -> None:
        with open(os.path.join(self.range_dir, ".env"), "w", encoding="utf-8") as f:
            for k2, v in lines.items():
                f.write(f"{k2}={v}\n")

    def oracle_dsn(self) -> str:
        return (f"host=127.0.0.1 port={self.db_port} dbname=range "
                f"user=range password=range_pw")

    def load_tier(self, tier: str) -> dict:
        import yaml
        with open(os.path.join(self.range_dir, "defender", "tiers.yaml"),
                  encoding="utf-8") as f:
            return yaml.safe_load(f)[tier]

    def load_module(self, name: str, relpath: str):
        import importlib.util
        import sys as _sys
        name = f"s{self.k}_{name}"   # per-stack isolation: parallel callers
        spec = importlib.util.spec_from_file_location(
            name, os.path.join(self.range_dir, relpath))
        mod = importlib.util.module_from_spec(spec)
        _sys.modules[name] = mod
        spec.loader.exec_module(mod)
        return mod

    def load_clockcheck(self):
        import importlib.util
        import sys as _sys
        name = f"clockcheck_s{self.k}"
        spec = importlib.util.spec_from_file_location(
            name, os.path.join(self.range_dir, "clockcheck.py"))
        mod = importlib.util.module_from_spec(spec)
        _sys.modules[name] = mod
        spec.loader.exec_module(mod)
        # The module reads COMPOSE_PROJECT_NAME from os.environ at call time,
        # but lanes run in threads inside ONE process — a shared os.environ
        # can only carry one project at a time. Bind this lane's env explicitly
        # so parallel lanes never exec into each other's stack.
        mod.CTX_ENV = self.env
        if hasattr(mod, "set_env"):
            mod.set_env(self.env)
        return mod

    def executor(self, service: str = "agent"):
        return agent_container_executor(self.compose_file, service, self.env)

    def load_detections(self) -> list[dict]:
        return detect_match.load_detections(self.compose_file, self.env)
