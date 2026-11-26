#!/usr/bin/env bash
# reproduce.sh — verify the SecRL Halo environment end to end WITHOUT a GPU.
#
# Gates (all run on CPU, no model training):
#   1. dependency check        (uv required; docker optional)
#   2. install host deps        (uv venv + sync)
#   3. dataset byte-identical   (rebuild prompts.jsonl, diff against committed)
#   4. pytest halo/tests        (mock episode: reset -> action -> oracle -> grade)
#
# GPU post-training (the actual competition run) is a separate stage; see
# reproduce_gpu.sh (placeholder). This script proves the environment + dataset
# physically bind into a Halo Async-GRPO rollout and grade via the oracle.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"
export PYTHONPATH="$ROOT"
say() { printf '\n==> %s\n' "$*"; }

say "[1/4] dependency check"
if ! command -v uv >/dev/null 2>&1; then
  echo "ERROR: 'uv' is required (https://docs.astral.sh/uv/). Install it and re-run." >&2
  exit 1
fi
echo "uv: $(uv --version)"
if command -v docker >/dev/null 2>&1; then
  echo "docker: $(docker --version) — present (real-stack provisioning available; not exercised by this script)"
else
  echo "docker: absent — OK. The mock seam runs the full episode logic without it."
fi

say "[2/4] install host deps (uv venv)"
uv sync --quiet || uv venv --quiet && uv pip install --quiet httpx pyyaml 'psycopg[binary]' pytest
RUN() { if command -v uv >/dev/null 2>&1 && [ -d .venv ]; then uv run --quiet "$@"; else python3 "$@"; fi; }

say "[3/4] dataset byte-identical regeneration"
TMP="$(mktemp)"
RUN python -c "from halo.dataset.build_dataset import build, serialize; import sys; open('$TMP','w').write(serialize(build()))"
if diff -u halo/dataset/prompts.jsonl "$TMP"; then
  echo "prompts.jsonl: byte-identical ($(wc -l < halo/dataset/prompts.jsonl) rows) ✓"
else
  echo "ERROR: rebuilt dataset differs from committed prompts.jsonl" >&2; rm -f "$TMP"; exit 1
fi
rm -f "$TMP"

say "[4/4] pytest halo/tests (mock episode + schema + port-slot isolation)"
RUN pytest halo/tests -q

say "REPRODUCE OK — environment + dataset verified on CPU. GPU training: see reproduce_gpu.sh."
