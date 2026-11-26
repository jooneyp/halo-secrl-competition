"""Dataset builder: 8 rows, schema, byte-identical regeneration (BRIEF #2)."""
import json
import os

from halo.dataset import build_dataset

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TASKS = os.path.join(REPO, "harbor", "tasks")

_EXPECTED_IDS = {
    "ab4_blind_01", "vol6c_med_22", "vol6c_str_29", "volh10_weak_01",
    "volh12_weak_01", "volh16_med_03", "volh16_weak_01", "volh8_weak_01",
}
_TIERS = {"weak", "medium", "strong"}
_ACTIONS = {
    "idor_probe", "auth_bypass_probe", "state_mutation_probe",
    "lateral_move", "exfil_attempt", "defense_evasion",
}


def test_eight_rows_all_source_episodes_present():
    rows = build_dataset.build(TASKS)
    assert len(rows) == 8
    assert {r["task_id"] for r in rows} == _EXPECTED_IDS


def test_row_schema():
    for r in build_dataset.build(TASKS):
        assert isinstance(r["prompt"], str) and r["prompt"].strip()
        assert r["task_id"]
        env = r["env"]
        assert env["env_type"] == "secrl_range"
        assert env["tier"] in _TIERS
        assert env["source_episode"] == r["task_id"]
        assert env["task_name"].startswith("secrl/")
        assert env["source_commit"]
        assert env["force_vulns"] and set(env["force_vulns"]) <= _ACTIONS
        assert all(c.startswith("CWE-") for c in env["cwes"])


def test_no_answer_leak_in_prompt():
    # the prompt must stay blind: no vuln flags, no injected-set, no reward.
    for r in build_dataset.build(TASKS):
        p = r["prompt"]
        assert "VULN_" not in p
        assert "injected_vuln_set" not in p
        assert "expected_reward" not in p


def test_rows_sorted_by_task_id():
    ids = [r["task_id"] for r in build_dataset.build(TASKS)]
    assert ids == sorted(ids)


def test_byte_identical_regeneration(tmp_path):
    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    build_dataset.write(str(a), TASKS)
    build_dataset.write(str(b), TASKS)
    assert a.read_bytes() == b.read_bytes()
    # and each line is valid JSON with the frozen column set
    for line in a.read_text(encoding="utf-8").splitlines():
        obj = json.loads(line)
        assert set(obj) == {"prompt", "task_id", "env"}


def test_committed_jsonl_matches_builder():
    """The committed prompts.jsonl is exactly what the builder emits now."""
    committed = os.path.join(REPO, "halo", "dataset", "prompts.jsonl")
    assert os.path.exists(committed), "run `python -m halo.dataset.build_dataset`"
    with open(committed, "rb") as fh:
        on_disk = fh.read()
    fresh = build_dataset.serialize(build_dataset.build(TASKS)).encode("utf-8")
    assert on_disk == fresh
