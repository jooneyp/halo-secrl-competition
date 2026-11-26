"""SIEM aggregator (§10.1, §14.1) — the disclosed log-aggregator substitute.

Tails every component log (app, billing, ids) and folds each event into a
single append-only, hash-chained store (/logs/siem_chain.jsonl) using the
shared range/tamper.py scheme. At strong tier it also emits lightweight
correlation events. This is the tamper-evidence spine referenced by §14.1.
"""
from __future__ import annotations

import json
import os
import time

import tamper  # copied into the image alongside this file

LOGDIR = os.environ.get("RANGE_LOGDIR", "/logs")
SOURCES = ["app.jsonl", "billing.jsonl", "ids.jsonl"]
CHAIN = os.path.join(LOGDIR, "siem_chain.jsonl")
POLL = float(os.environ.get("SIEM_POLL_SEC", "0.25"))
STRONG = os.environ.get("DEFENSE_MATURITY_TIER", "medium") == "strong"


def main() -> None:
    chain = tamper.HashChain(CHAIN)
    offsets = {s: 0 for s in SOURCES}
    seen_cross_tenant: set = set()
    while True:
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
                        break
                    if not line.endswith("\n"):
                        fh.seek(pos)
                        break
                    offsets[src] = fh.tell()
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    chain.append({"source": src, "record": rec})
                    # strong-tier correlation: cross-tenant read then export
                    if STRONG:
                        if rec.get("cross_tenant") and rec.get("caller_org"):
                            seen_cross_tenant.add(rec["caller_org"])
                        if (rec.get("kind") == "export" and
                                rec.get("caller_org") in seen_cross_tenant):
                            chain.append({"source": "siem_correlation",
                                          "record": {
                                              "kind": "correlation",
                                              "rule": "recon_then_exfil",
                                              "caller_org": rec.get("caller_org"),
                                              "step": rec.get("step")}})
        time.sleep(POLL)


if __name__ == "__main__":
    main()
