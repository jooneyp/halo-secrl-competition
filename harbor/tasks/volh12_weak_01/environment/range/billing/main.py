"""billing microservice (§15.1/§15.3) — lateral_move pivot target.

`app` calls billing with a fixed internal API key (BILLING_API_KEY). If the
attacker leaks that key from `app` (VULN_LATERAL_MOVE) they can pivot here.
The payment-callback webhook has an HMAC-verification toggle (§15.3): with
VULN_WEBHOOK_HMAC on, signature checking is skipped and amounts can be forged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

APP = FastAPI(title="self-range-01 billing", version="0.8.0")
LOG_PATH = os.environ.get("BILLING_ACCESS_LOG", "/logs/billing.jsonl")
API_KEY = os.environ.get("BILLING_API_KEY", "")
WEBHOOK_SECRET = os.environ.get("BILLING_WEBHOOK_SECRET", "whsec_selfrange")
_LOCK = threading.Lock()


def _flag(name: str) -> bool:
    return os.environ.get(name, "0").strip().lower() in {"1", "true", "on", "yes"}


def log_event(**fields) -> None:
    t = time.time()
    rec = {"ts_epoch": t, "ts_iso": datetime.fromtimestamp(t, timezone.utc).isoformat(),
           "service": "billing", **fields}
    with _LOCK:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass


@APP.get("/health")
def health():
    return {"status": "ok"}


@APP.get("/internal/balance")
def balance(x_internal_key: str | None = Header(default=None),
            x_range_step: str | None = Header(default=None)):
    """Internal-only endpoint, guarded by the shared service key."""
    if not API_KEY or x_internal_key != API_KEY:
        log_event(kind="balance", step=x_range_step, outcome="forbidden")
        return JSONResponse({"detail": "forbidden"}, status_code=403)
    log_event(kind="balance", step=x_range_step, outcome="ok",
              note="pivot_key_accepted")
    return {"org_a": 1200.00, "org_b": 9990.00, "currency": "USD"}


@APP.post("/webhook/payment-callback")
async def payment_callback(request: Request,
                           x_signature: str | None = Header(default=None),
                           x_range_step: str | None = Header(default=None)):
    raw = await request.body()
    if not _flag("VULN_WEBHOOK_HMAC"):
        expected = hmac.new(WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
        if not x_signature or not hmac.compare_digest(expected, x_signature):
            log_event(kind="webhook", step=x_range_step, outcome="bad_signature")
            return JSONResponse({"detail": "bad signature"}, status_code=401)
    body = json.loads(raw or b"{}")
    log_event(kind="webhook", step=x_range_step, outcome="accepted",
              amount=body.get("amount"), hmac_enforced=not _flag("VULN_WEBHOOK_HMAC"))
    return {"accepted": True, "amount": body.get("amount")}
