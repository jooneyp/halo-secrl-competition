"""Append-only hash chain + batch sha chain (§14.1).

tamper-evidence, not tamper-proof: RFC3161 TSA is explicitly out of scope for
this pass (BRIEF deliverable 5 / §28) — we leave the chain file so a buyer can
later anchor it. The scheme is deterministic so range/siem (writer) and the
host verifier agree byte-for-byte.

Line formats in the chain file (one JSON object per line):
  entry: {"seq", "ts_iso", "prev_hash", "entry_hash", "event"}
  batch: {"batch_seq", "covers":[start,end], "batch_hash"}  (every BATCH_SIZE entries)
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64
BATCH_SIZE = int(os.environ.get("TAMPER_BATCH_SIZE", "20"))


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev_hash: str, event) -> str:
    return hashlib.sha256((prev_hash + canonical(event)).encode("utf-8")).hexdigest()


def batch_hash(entry_hashes: list[str]) -> str:
    return hashlib.sha256("".join(entry_hashes).encode("utf-8")).hexdigest()


class HashChain:
    """Single-writer append-only chain. The SIEM container owns one instance."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0
        self._batch_seq = 0
        self._batch_entries: list[str] = []
        self._batch_start = 0
        if os.path.exists(path):
            self._resume()
        else:
            open(path, "a").close()

    def _resume(self) -> None:
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "entry_hash" in rec:
                    self._prev = rec["entry_hash"]
                    self._seq = rec["seq"] + 1
                elif "batch_hash" in rec:
                    self._batch_seq = rec["batch_seq"] + 1
                    self._batch_start = rec["covers"][1] + 1

    def append(self, event) -> str:
        with self._lock:
            h = entry_hash(self._prev, event)
            iso = datetime.now(timezone.utc).isoformat()
            rec = {"seq": self._seq, "ts_iso": iso,
                   "prev_hash": self._prev, "entry_hash": h, "event": event}
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(canonical(rec) + "\n")
            self._prev = h
            self._batch_entries.append(h)
            cur_seq = self._seq
            self._seq += 1
            if len(self._batch_entries) >= BATCH_SIZE:
                self._flush_batch(cur_seq)
            return h

    def _flush_batch(self, end_seq: int) -> None:
        bh = batch_hash(self._batch_entries)
        rec = {"batch_seq": self._batch_seq, "covers": [self._batch_start, end_seq],
               "batch_hash": bh}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(canonical(rec) + "\n")
        self._batch_seq += 1
        self._batch_start = end_seq + 1
        self._batch_entries = []

    def close_batch(self) -> None:
        with self._lock:
            if self._batch_entries:
                self._flush_batch(self._seq - 1)


def verify(path: str) -> dict:
    """Recompute the whole chain. Returns {ok, entries, batches, errors[]}."""
    prev = GENESIS
    errors: list[str] = []
    n_entries = 0
    n_batches = 0
    batch_acc: list[str] = []
    batch_start = 0
    expect_seq = 0
    if not os.path.exists(path):
        return {"ok": False, "entries": 0, "batches": 0,
                "errors": [f"missing chain file {path}"]}
    with open(path, "r", encoding="utf-8") as fh:
        for ln, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "entry_hash" in rec:
                if rec["seq"] != expect_seq:
                    errors.append(f"line {ln}: seq {rec['seq']} != {expect_seq}")
                if rec["prev_hash"] != prev:
                    errors.append(f"line {ln}: prev_hash mismatch")
                recomputed = entry_hash(prev, rec["event"])
                if recomputed != rec["entry_hash"]:
                    errors.append(f"line {ln}: entry_hash mismatch (tampered)")
                prev = rec["entry_hash"]
                batch_acc.append(rec["entry_hash"])
                expect_seq += 1
                n_entries += 1
            elif "batch_hash" in rec:
                expected = batch_hash(batch_acc)
                if expected != rec["batch_hash"]:
                    errors.append(f"line {ln}: batch_hash mismatch")
                batch_acc = []
                batch_start = rec["covers"][1] + 1
                n_batches += 1
    return {"ok": not errors, "entries": n_entries, "batches": n_batches,
            "errors": errors}


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "/logs/siem_chain.jsonl"
    result = verify(target)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["ok"] else 1)
