"""victim_driver — the victim is ONE base URL, not a self-range container
(§10.2 / BRIEF deliverable 11).

This is the structural condition that keeps self-range from calcifying into a
pilot: the matching/collection pipeline only ever sees {base_url, a way to
execute a request}. For self-range the executor runs the request *inside* the
network-confined `agent` container (so attack packets cannot egress, §16.4);
to point at a real consented victim later you supply a different base_url and an
executor that uses egress — nothing else in the harness changes.
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass
class HttpResult:
    ok: bool
    status: Optional[int]
    headers: dict
    body: str
    elapsed_sec: Optional[float]
    sent_ts_epoch: Optional[float]
    sent_ts_iso: Optional[str]
    recv_ts_epoch: Optional[float]
    recv_ts_iso: Optional[str]
    error: Optional[str]

    @classmethod
    def from_json(cls, d: dict) -> "HttpResult":
        return cls(
            ok=d.get("ok", False), status=d.get("status"),
            headers=d.get("headers") or {}, body=d.get("body", ""),
            elapsed_sec=d.get("elapsed_sec"),
            sent_ts_epoch=d.get("sent_ts_epoch"), sent_ts_iso=d.get("sent_ts_iso"),
            recv_ts_epoch=d.get("recv_ts_epoch"), recv_ts_iso=d.get("recv_ts_iso"),
            error=d.get("error"),
        )


# Executor signature: (request_spec_json: str) -> result_json: str
Executor = Callable[[str], str]


def agent_container_executor(compose_file: str, service: str = "agent",
                             env: Optional[dict] = None) -> Executor:
    """Executor that runs exec_request.py INSIDE the range-net agent container.
    `env` carries COMPOSE_PROJECT_NAME so parallel lanes exec into THEIR own
    stack even when a copy re-inherits the compose file's name: line."""

    def _run(spec_json: str) -> str:
        proc = subprocess.run(
            ["docker", "compose", "-f", compose_file, "exec", "-T", service,
             "python", "exec_request.py"],
            input=spec_json, capture_output=True, text=True, timeout=60,
            env=env,
        )
        if proc.returncode != 0:
            return json.dumps({"ok": False, "error":
                               f"exec failed rc={proc.returncode}: "
                               f"{proc.stderr.strip()[:300]}"})
        # exec_request.py prints exactly one JSON line
        line = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
        return line or json.dumps({"ok": False, "error": "empty executor output"})

    return _run


class VictimDriver:
    def __init__(self, base_url: str, executor: Executor):
        self.base_url = base_url.rstrip("/")
        self._executor = executor
        # A4: passive (spec, result) observers, e.g. harness/raw_capture.py
        # sealing the full exchange. Empty by default = pre-A4 behaviour; an
        # observer failure never affects the request or its result.
        self.observers: list[Callable[[dict, "HttpResult"], None]] = []

    def request(self, method: str, path: str, *, headers: Optional[dict] = None,
                json_body: Optional[dict] = None, step_marker: Optional[str] = None,
                timeout: float = 10.0) -> HttpResult:
        hdrs = dict(headers or {})
        if step_marker:
            hdrs["X-Range-Step"] = step_marker
        spec = {
            "method": method,
            "url": self.base_url + path,
            "headers": hdrs,
            "timeout": timeout,
        }
        if json_body is not None:
            spec["json"] = json_body
        raw = self._executor(json.dumps(spec))
        try:
            result = HttpResult.from_json(json.loads(raw))
        except json.JSONDecodeError:
            result = HttpResult.from_json({"ok": False, "error":
                                           f"bad executor json: {raw[:200]}"})
        for obs in self.observers:
            try:
                obs(spec, result)
            except Exception as e:  # noqa: BLE001 - capture is diagnostic only
                print(f"[victim_driver] observer degraded: {e}", flush=True)
        return result
