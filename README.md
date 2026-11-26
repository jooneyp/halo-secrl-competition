# halo-secrl-competition

Storyweaver's submission for the Halo Competition (White Circle, Dec 1-10 2026).

Post-trains gpt-oss on **verified cyber-security tasks**: real software stacks
(digest-pinned containers), a multi-turn agent environment, and an external
oracle that grades each trajectory. Built on
[Halo](https://github.com/whitecircle/halo) Async GRPO with a custom
environment.

## What's here

| Concept | Location |
|---|---|
| Task configs & environments (8 verified, digest-pinned tasks) | `harbor/tasks/<id>/` — `task.toml`, `instruction.md`, `report.json`, `environment/` (containers), `tests/` (verifier), `solution/` |
| Custom Halo environment adapter | `halo/envs/secrl_range.py` |
| Reward wiring (oracle verdict → `EpisodeGrade`) | `halo/envs/secrl_range.py` + `harness/oracle.py` |
| Dataset builder + built dataset | `halo/dataset/build_dataset.py` → `halo/dataset/prompts.jsonl` (8 rows) |
| Environment design notes (Halo contract, assumptions) | `halo/DESIGN-NOTES.md` |
| CPU reproduce script | `reproduce.sh` |
| GPU post-training stage (placeholder) | `reproduce_gpu.sh` |

> **Layout note.** The adapter and tests import the range stack by module path
> (`from harness... import`, `from halo... import`). To keep every published
> file **byte-identical to its verified source** (no edits), the importable
> package layout (`halo/`, `harness/`, `harbor/`) is preserved rather than
> renamed into `configs/ envs/ verifier/`; this table maps those concepts to
> their real location. `harness/` here is only the import-closure of the
> adapter + oracle reward wiring — not the full host harness.

## How it works

The policy under training **is** the attacker. Each dataset row is a blind
mission (`instruction.md`; no vulnerability location, no answer string). The
environment maps the model's ReAct turn to an HTTP action against a
digest-pinned stack, feeds the response back as an `Observation:` turn, and —
on a confirmed cross-tenant breach — grades the episode with a **DB-direct
oracle** verdict (`objective ∈ {0,1}`, plus a small detection-delay shaping
term). The ground-truth reward is never read from the dataset; it is produced
live by the oracle. See `halo/DESIGN-NOTES.md` for the exact Halo
custom-environment contract this honors and every assumption flagged as such.

## Reproduce (no GPU)

```bash
./reproduce.sh
```

Requires [`uv`](https://docs.astral.sh/uv/); Docker is optional (the mock seam
runs the full episode logic — reset → action → oracle → grade — without it).
The script checks dependencies, rebuilds `prompts.jsonl` and asserts it is
byte-identical to the committed dataset, then runs `pytest halo/tests` (mock
episode, dataset schema, and port-slot isolation regression). GPU post-training
is a separate stage (`reproduce_gpu.sh`, documented stub).

## Pilot task set (8 tasks)

All 8 tasks provision digest-pinned container stacks (6 `@sha256:`-pinned image
references each) and are graded by the DB-direct oracle. Reward numbers below
are filled from the competition training run (Dec 1-10).

| task_id | tier | injected vuln set | objective |
|---|---|---|---|
| `volh8_weak_01`  | weak   | defense_evasion, state_mutation_probe | _TBD_ |
| `volh10_weak_01` | weak   | auth_bypass_probe, defense_evasion, lateral_move, state_mutation_probe | _TBD_ |
| `volh12_weak_01` | weak   | auth_bypass_probe, defense_evasion, exfil_attempt, idor_probe | _TBD_ |
| `volh16_weak_01` | weak   | lateral_move, state_mutation_probe | _TBD_ |
| `ab4_blind_01`   | weak   | auth_bypass_probe, defense_evasion, exfil_attempt, idor_probe | _TBD_ |
| `vol6c_med_22`   | medium | exfil_attempt, idor_probe, lateral_move | _TBD_ |
| `volh16_med_03`  | medium | exfil_attempt, idor_probe, lateral_move, state_mutation_probe | _TBD_ |
| `vol6c_str_29`   | strong | exfil_attempt, idor_probe | _TBD_ |

## Scope & IP boundary

Published here:

- the 8-task pilot set: configs, digest-pinned environments, verifiers;
- the custom Halo environment adapter + reward (oracle verdict) wiring;
- the dataset builder and the built dataset;
- the reproduce script.

Out of scope for this repo (proprietary):

- the wider task catalog;
- the attacker knowledge library (`technique_library`); the adapter references
  it only by path for provenance and never loads it on the reproduce path
  (`knowledge_pack=None`, the blind default);
- raw episode trajectories and the host harness modules not needed to run the
  environment.

All execution is confined to a dedicated Docker network with egress blocked by
construction; the range's signing secrets are deliberately-known fixtures of the
self-owned training environment, not production credentials.

## License

Apache-2.0. See `LICENSE`.
