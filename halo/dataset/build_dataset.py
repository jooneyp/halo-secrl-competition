"""Build the Halo Async-GRPO dataset from the pinned Harbor task pack.

`harbor/tasks/<id>/{task.toml,report.json,instruction.md}` -> one JSONL row per
task in `halo/dataset/prompts.jsonl`.

Each row is a Halo dataset row (see custom-environments doc):
    {"prompt": <mission text>, "task_id": <id>, "env": {<env spec>}}

`prompt` is the committed `instruction.md` verbatim — it is already blind (it
names no vulnerability location and carries no answer string). The ground-truth
grade is produced live by the DB-direct oracle inside the environment, never
read from a dataset answer column, so there is no `answer` field
(`requires_answer = False` on the environment).

The `env` spec carries only what is needed to provision the SAME stack the
sealed episode used — tier + the drawn vuln set (force_vulns) — plus provenance
(task name, source commit, CWE set) copied straight from the pinned task files.

Determinism: tasks are emitted sorted by task_id, keys are sorted, JSON is dumped
with compact separators and a trailing newline. Given the committed task files,
`build()` is byte-identical across runs (BRIEF verification #2).
"""
from __future__ import annotations

import json
import os
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TASKS_DIR = os.path.join(REPO, "harbor", "tasks")
OUT_PATH = os.path.join(HERE, "prompts.jsonl")


def _cwes_from_keywords(keywords: list[str]) -> list[str]:
    """Pull the CWE-* entries out of a task's keyword list, in file order."""
    return [k for k in keywords if k.startswith("CWE-")]


def build_row(task_dir: str) -> dict:
    """Assemble one dataset row from a single pinned task directory."""
    with open(os.path.join(task_dir, "task.toml"), "rb") as fh:
        toml = tomllib.load(fh)
    with open(os.path.join(task_dir, "report.json"), encoding="utf-8") as fh:
        report = json.load(fh)
    with open(os.path.join(task_dir, "instruction.md"), encoding="utf-8") as fh:
        instruction = fh.read()

    meta = toml["metadata"]
    task = toml["task"]
    task_id = meta["source_episode"]

    env = {
        "env_type": "secrl_range",
        "tier": meta["defense_maturity_tier"],
        # the drawn vuln set == seed/draw.py catalog keys; passed to
        # EpisodeConfig.force_vulns so provisioning reproduces this stack.
        "force_vulns": list(report["injected_vuln_set"]),
        "source_episode": task_id,
        "task_name": task["name"],
        "source_commit": meta["source_commit"],
        "cwes": _cwes_from_keywords(task.get("keywords", [])),
    }
    return {"prompt": instruction, "task_id": task_id, "env": env}


def build(tasks_dir: str = TASKS_DIR) -> list[dict]:
    """Build every task row, sorted by task_id (deterministic order)."""
    names = sorted(
        d for d in os.listdir(tasks_dir)
        if os.path.isfile(os.path.join(tasks_dir, d, "task.toml"))
    )
    rows = [build_row(os.path.join(tasks_dir, n)) for n in names]
    rows.sort(key=lambda r: r["task_id"])
    return rows


def serialize(rows: list[dict]) -> str:
    """Deterministic JSONL text: sorted keys, compact separators, trailing \\n."""
    return "".join(
        json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        for r in rows
    )


def write(out_path: str = OUT_PATH, tasks_dir: str = TASKS_DIR) -> tuple[str, int]:
    rows = build(tasks_dir)
    text = serialize(rows)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return out_path, len(rows)


if __name__ == "__main__":
    path, n = write()
    print(f"wrote {n} rows -> {path}")
