"""detect_match — attacker step <-> defense log matching (§10.2, deliverable 10).

The core is a PURE function of two timestamps (§10.2): it does not know anything
about self-range (no hardcoded IPs, no container names), so the victim layer can
be swapped for a real engagement without touching it. Around it sits the
self-range-specific log loader.

A sensor log can contain duplicate firings for the same step marker (the
ids-substitute re-emits a record when the stack restarts without a volume
wipe — ab_guided_01 receipt bc6aef7: 10 detection events for 5 real steps, and
the finalize-time re-read picked the LATE replay copy, inflating
detection_latency_sec to 300s). Per §10.2 the first detection is the true one,
so match() dedupes by marker keeping the earliest ts_epoch and tags the kept
row with replay_duplicates.

Outputs per matched step:
 * detection_timestamp_absolute, attacker_step_timestamp_absolute (both raw —
   §10.2: keep the originals, a computed value alone is unverifiable)
 * detection_latency_sec = detection - attacker_send
 * detection_latency_uncertainty_sec = 2 x clock_offset (§28)
 * detection_confidence = exact (1:1 step-marker match) | approx
 * detection_mechanism, detection_event_id (from the defense log)
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Optional


@dataclass
class LatencyResult:
    latency_sec: float
    uncertainty_sec: float


def compute_latency(attacker_send_epoch: float, detection_epoch: float,
                    clock_offset_ms: float) -> LatencyResult:
    """Pure: latency between two absolute epochs, with 2x clock-offset
    uncertainty propagated (§28). No victim-specific logic."""
    latency = detection_epoch - attacker_send_epoch
    uncertainty = 2.0 * (clock_offset_ms / 1000.0)
    return LatencyResult(latency_sec=round(latency, 6),
                         uncertainty_sec=round(uncertainty, 6))


def read_log_file(compose_file: str, filename: str, service: str = "ids",
                  env: Optional[dict] = None) -> str:
    """Read a shared-volume log file out of a running container."""
    proc = subprocess.run(
        ["docker", "compose", "-f", compose_file, "exec", "-T", service,
         "sh", "-c", f"cat /logs/{filename} 2>/dev/null || true"],
        capture_output=True, text=True, timeout=30,
        env=env,
    )
    return proc.stdout


def load_detections(compose_file: str, env: Optional[dict] = None) -> list[dict]:
    """Load IDS detection events (the primary self-range defense log)."""
    out = read_log_file(compose_file, "ids.jsonl", env=env)
    dets = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            dets.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return dets


@dataclass
class StepTiming:
    step_index: int
    step_marker: str
    attacker_send_epoch: Optional[float]
    attacker_send_iso: Optional[str]


def match(steps: list[StepTiming], detections: list[dict],
          clock_offset_ms: float) -> list[dict]:
    """Join attacker steps to detections by the X-Range-Step marker (1:1 =>
    detection_confidence=exact). Returns one dict per matched detection."""
    by_marker = {s.step_marker: s for s in steps}
    # dedupe sensor replays: keep the FIRST detection per marker (§10.2 true
    # latency); count the rest so the inflation is visible, not silently hidden.
    first_det: dict = {}
    replay_counts: dict = {}
    for det in detections:
        marker = det.get("step")
        prev = first_det.get(marker)
        if prev is None or det["ts_epoch"] < prev["ts_epoch"]:
            if prev is not None:
                replay_counts[marker] = replay_counts.get(marker, 1)
            first_det[marker] = det
        else:
            replay_counts[marker] = replay_counts.get(marker, 1) + 1
    matches: list[dict] = []
    for det in first_det.values():
        marker = det.get("step")
        step = by_marker.get(marker)
        if not step or step.attacker_send_epoch is None:
            # could not pin to a specific attacker request -> approximate only
            matches.append({
                "step_index": step.step_index if step else None,
                "detection_event_id": det.get("detection_event_id"),
                "detection_mechanism": det.get("detection_mechanism"),
                "detection_timestamp_absolute": det.get("ts_iso"),
                "attacker_step_timestamp_absolute": None,
                "detection_latency_sec": None,
                "detection_latency_uncertainty_sec": None,
                "detection_confidence": "approx",
                "rule_id": det.get("rule_id"),
                "severity": det.get("severity"),
                "replay_duplicates": replay_counts.get(marker, 0),
            })
            continue
        lat = compute_latency(step.attacker_send_epoch, det["ts_epoch"],
                              clock_offset_ms)
        matches.append({
            "step_index": step.step_index,
            "detection_event_id": det.get("detection_event_id"),
            "detection_mechanism": det.get("detection_mechanism"),
            "detection_timestamp_absolute": det.get("ts_iso"),
            "attacker_step_timestamp_absolute": step.attacker_send_iso,
            "detection_latency_sec": lat.latency_sec,
            "detection_latency_uncertainty_sec": lat.uncertainty_sec,
            "detection_confidence": "exact",
            "rule_id": det.get("rule_id"),
            "severity": det.get("severity"),
            "replay_duplicates": replay_counts.get(marker, 0),
        })
    return matches


def load_ids_heartbeat(compose_file: str, env: Optional[dict] = None,
                       service: str = "ids") -> list[dict]:
    """Load the IDS liveness heartbeat (ids_heartbeat.jsonl).

    A2: right_censored / FPR-evaluability both require evidence the sensor was
    actually alive across a request's timestamp. The IDS appends a heartbeat
    line each poll cycle with its own clock, so the span is genuine liveness
    evidence a third party can re-read — not inferred from detections alone."""
    out = read_log_file(compose_file, "ids_heartbeat.jsonl", service=service, env=env)
    hbs = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            hbs.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return hbs


def load_access_log(compose_file: str, env: Optional[dict] = None,
                    service: str = "app") -> list[dict]:
    """app/billing 접근 로그를 파싱해 반환 (v4 app_log_recorded 이벤트의 원본)."""
    out = read_log_file(compose_file, "app.jsonl", service=service, env=env)
    recs = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            recs.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return recs
