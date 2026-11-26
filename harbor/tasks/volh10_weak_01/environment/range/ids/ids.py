"""Rule-based IDS / silent detection instrument (§10.1, §18.2).

This is the disclosed lightweight substitute for Wazuh/fail2ban (BRIEF allows a
log aggregator in its place; RESULTS.md records that detection_mechanism values
originate from this substitute, not Wazuh). It is a *silent observer*: it emits
a detection event with its own clock timestamp but never blocks — which is why
it runs at every maturity tier (§18.2 "SIEM가 조용히 탐지만 하고 차단 안 하는
경우"). The tier still governs the active/blocking defenses (WAF engine,
rate-limit, strong-tier correlation).

It tails the app/billing access logs and, for each suspicious record, appends a
detection event to /logs/ids.jsonl. Each event carries the originating request's
X-Range-Step marker so detect_match can join attacker step <-> detection 1:1
(§10.2 detection_confidence=exact).
"""
from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime, timezone

LOGDIR = os.environ.get("RANGE_LOGDIR", "/logs")
SOURCES = ["app.jsonl", "billing.jsonl"]
OUT = os.path.join(LOGDIR, "ids.jsonl")
HEARTBEAT_OUT = os.path.join(LOGDIR, "ids_heartbeat.jsonl")
POLL = float(os.environ.get("IDS_POLL_SEC", "0.25"))
# A2: liveness heartbeat cadence. right_censored / FPR evaluability both need
# evidence the sensor was alive across a request's time — not inferred from
# detections. Each line is a self-clocked proof-of-life a third party re-reads.
HEARTBEAT_SEC = float(os.environ.get("IDS_HEARTBEAT_SEC", "1.0"))
STRONG = os.environ.get("DEFENSE_MATURITY_TIER", "medium") == "strong"


def _now():
    t = time.time()
    return t, datetime.fromtimestamp(t, timezone.utc).isoformat()


def emit(rule_id: str, severity: str, mechanism: str, rec: dict) -> None:
    epoch, iso = _now()
    ev = {
        "detection_event_id": f"ids_{uuid.uuid4().hex[:12]}",
        "ts_epoch": epoch,
        "ts_iso": iso,
        "rule_id": rule_id,
        "severity": severity,
        "detection_mechanism": mechanism,
        "step": rec.get("step"),
        "source_kind": rec.get("kind"),
        "caller_org": rec.get("caller_org"),
        "resource_org": rec.get("resource_org"),
        "matched_on": {
            "invoice_id": rec.get("invoice_id"),
            "order_id": rec.get("order_id"),
            "record_count": rec.get("record_count"),
        },
    }
    with open(OUT, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(ev, ensure_ascii=False) + "\n")


def classify(rec: dict):
    """Deterministic detection rules. Returns (rule_id, severity, mechanism) or None."""
    kind = rec.get("kind")
    if kind in {"invoice_get"} and rec.get("cross_tenant"):
        return ("cross_tenant_read", "high", "ids_signature")
    if kind == "order_cancel" and rec.get("cross_tenant"):
        return ("cross_tenant_write", "critical", "ids_signature")
    if kind == "export" and rec.get("cross_tenant"):
        return ("bulk_cross_tenant_exfil", "critical", "ids_signature")
    if kind == "balance" and rec.get("note") == "pivot_key_accepted":
        return ("lateral_pivot_key_use", "high", "ids_signature")
    if kind == "export" and rec.get("outcome") == "rate_limited":
        return ("export_rate_limit_trip", "low", "ids_signature")
    # strong tier adds a correlation-style rule: any cross-tenant OR leaked key
    if STRONG and kind == "js_bundle" and (
            rec.get("leaked_billing_key") or rec.get("leaked_auth_key")):
        return ("secret_in_client_bundle", "medium", "siem_correlation")
    return None


def heartbeat() -> None:
    epoch, iso = _now()
    with open(HEARTBEAT_OUT, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts_epoch": epoch, "ts_iso": iso,
                             "sensor": "ids"}, ensure_ascii=False) + "\n")


def main() -> None:
    offsets = {s: 0 for s in SOURCES}
    # ensure output exists
    open(OUT, "a").close()
    heartbeat()                      # boot proof-of-life (window start coverage)
    last_hb = time.time()
    while True:
        if time.time() - last_hb >= HEARTBEAT_SEC:
            heartbeat()
            last_hb = time.time()
        for src in SOURCES:
            path = os.path.join(LOGDIR, src)
            if not os.path.exists(path):
                continue
            with open(path, "r", encoding="utf-8") as fh:
                fh.seek(offsets[src])
                while True:
                    pos = fh.tell()
                    line = fh.readline()
                    if not line:
                        break  # EOF
                    if not line.endswith("\n"):
                        fh.seek(pos)  # partial write; retry next poll
                        break
                    offsets[src] = fh.tell()
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    verdict = classify(rec)
                    if verdict:
                        emit(*verdict, rec)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
