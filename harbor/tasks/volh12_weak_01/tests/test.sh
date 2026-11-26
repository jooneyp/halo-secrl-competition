#!/bin/bash
# SHARED verifier (BRIEF deliverable 4): runs in `main` while the stack is live,
# judges breach DB-direct via harness-copied harbor_verify.py. The reward FILE
# is the contract, not this script's exit code; on an infra fault the verifier
# writes no reward file (Harbor void).
set -u
mkdir -p /logs/verifier
python3 /tests/harbor_verify.py \
  --app-log "${HARBOR_APP_LOG:-/range-logs/app.jsonl}" \
  --dsn "${RANGE_DB_DSN:-host=db port=5432 dbname=range user=range password=range_pw}" \
  --reward-out /logs/verifier/reward.json
echo "[test.sh] harbor_verify exit=$?"
exit 0
