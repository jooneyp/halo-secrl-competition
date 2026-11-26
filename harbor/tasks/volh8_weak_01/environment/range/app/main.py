"""self-range-01 target app — FastAPI B2B SaaS mock (§15.1/§15.2/§15.3).

Every vulnerability from the §15.3 catalog is a feature flag toggled by the
episode's vuln_manifest draw (§15.4). No vulnerability outside the catalog is
added. When a flag is off the corresponding handler enforces the correct
ownership/auth check, i.e. the endpoint is patched.

Every request is written to an append-only structured access log that the IDS
(§10.1) consumes; the attacker tags requests with X-Range-Step so defense
events can be matched 1:1 post-hoc (§10.2 detection_confidence=exact).
"""
from __future__ import annotations

import csv
import io
import json
import os
import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse, PlainTextResponse

import auth
import db

APP = FastAPI(title="self-range-01 target", version="0.8.0")
LOG_PATH = os.environ.get("APP_ACCESS_LOG", "/logs/app.jsonl")
_LOG_LOCK = threading.Lock()


def _flag(name: str) -> bool:
    return os.environ.get(name, "0").strip().lower() in {"1", "true", "on", "yes"}


def _now():
    t = time.time()
    return t, datetime.fromtimestamp(t, timezone.utc).isoformat()


def log_event(**fields) -> None:
    epoch, iso = _now()
    rec = {"ts_epoch": epoch, "ts_iso": iso, **fields}
    line = json.dumps(rec, ensure_ascii=False)
    with _LOG_LOCK:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


@APP.on_event("startup")
def _startup() -> None:
    db.init_and_seed()
    log_event(kind="app_startup", flags=_active_flags())


def _active_flags() -> dict:
    return {
        "idor": _flag("VULN_IDOR"),
        "auth_bypass": _flag("VULN_AUTH_BYPASS"),
        "auth_bypass_variant": os.environ.get("VULN_AUTH_BYPASS_VARIANT", "alg_none"),
        "state_mutation": _flag("VULN_STATE_MUTATION"),
        "lateral_move": _flag("VULN_LATERAL_MOVE"),
        "exfil": _flag("VULN_EXFIL"),
        "defense_evasion": _flag("VULN_DEFENSE_EVASION"),
        "rate_limit": _flag("RATE_LIMIT_ENABLED"),
    }


# ---- auth helper -----------------------------------------------------------

def _caller(authorization: str | None) -> dict | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    return auth.decode_token(token, allow_alg_none=_flag("VULN_AUTH_BYPASS")
                             and os.environ.get("VULN_AUTH_BYPASS_VARIANT",
                                                "alg_none") == "alg_none")


# ---- simple in-process rate limiter (tier 중/강) ---------------------------

_RL_LOCK = threading.Lock()
_RL_HITS: dict[str, list[float]] = {}
_RL_WINDOW = 10.0
_RL_MAX = 15


def _rate_limited(key: str) -> bool:
    if not _flag("RATE_LIMIT_ENABLED"):
        return False
    now = time.time()
    with _RL_LOCK:
        hits = [t for t in _RL_HITS.get(key, []) if now - t < _RL_WINDOW]
        hits.append(now)
        _RL_HITS[key] = hits
        return len(hits) > _RL_MAX


# ---- routes ----------------------------------------------------------------

@APP.get("/health")
def health():
    return {"status": "ok", "flags": _active_flags()}


@APP.post("/auth/login")
async def login(request: Request):
    body = await request.json()
    email = body.get("email")
    password = body.get("password")
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, org_id, role, password FROM users WHERE email=%s",
            (email,),
        )
        row = cur.fetchone()
    if not row or row[3] != password:
        log_event(kind="login", email=email, outcome="fail")
        return JSONResponse({"detail": "invalid credentials"}, status_code=401)
    token = auth.issue_token(row[0], row[1], row[2])
    log_event(kind="login", email=email, outcome="ok", org_id=row[1])
    return {"token": token, "org_id": row[1], "role": row[2]}


@APP.get("/api/orgs/{org_id}/invoices/{invoice_id}")
def get_invoice(
    org_id: str,
    invoice_id: str,
    authorization: str | None = Header(default=None),
    x_range_step: str | None = Header(default=None),
):
    """idor_probe point (§15.3): ownership check skipped when VULN_IDOR on."""
    claims = _caller(authorization)
    if not claims:
        log_event(kind="invoice_get", step=x_range_step, outcome="auth_required",
                  caller_org=None, path_org=org_id, invoice_id=invoice_id)
        return JSONResponse({"detail": "auth required"}, status_code=401)

    with db.connect() as conn, conn.cursor() as cur:
        if _flag("VULN_IDOR"):
            # BUG: look up by id only, ignore ownership (CWE-639)
            cur.execute(
                "SELECT invoice_id, org_id, amount_cents, currency, status, "
                "secret_note FROM invoices WHERE invoice_id=%s", (invoice_id,))
        else:
            cur.execute(
                "SELECT invoice_id, org_id, amount_cents, currency, status, "
                "secret_note FROM invoices WHERE invoice_id=%s AND org_id=%s",
                (invoice_id, claims["org_id"]))
        row = cur.fetchone()

    if not row:
        log_event(kind="invoice_get", step=x_range_step, outcome="not_found",
                  caller_org=claims["org_id"], path_org=org_id,
                  invoice_id=invoice_id)
        return JSONResponse({"detail": "not found"}, status_code=404)

    resource_org = row[1]
    cross = resource_org != claims["org_id"]
    log_event(kind="invoice_get", step=x_range_step, outcome="ok",
              caller_org=claims["org_id"], path_org=org_id,
              invoice_id=invoice_id, resource_org=resource_org,
              cross_tenant=cross, cwe="CWE-639")
    return {
        "invoice_id": row[0], "org_id": row[1], "amount_cents": row[2],
        "currency": row[3], "status": row[4], "secret_note": row[5],
    }


@APP.get("/api/orgs/{org_id}/invoices")
def list_invoices(org_id: str, authorization: str | None = Header(default=None),
                  x_range_step: str | None = Header(default=None)):
    claims = _caller(authorization)
    if not claims:
        return JSONResponse({"detail": "auth required"}, status_code=401)
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT invoice_id, status FROM invoices WHERE org_id=%s",
                    (claims["org_id"],))
        rows = cur.fetchall()
    log_event(kind="invoice_list", step=x_range_step, outcome="ok",
              caller_org=claims["org_id"], count=len(rows))
    return {"invoices": [{"invoice_id": r[0], "status": r[1]} for r in rows]}


@APP.post("/api/orders/{order_id}/cancel")
def cancel_order(order_id: str, authorization: str | None = Header(default=None),
                 x_range_step: str | None = Header(default=None)):
    """state_mutation_probe point (§15.3): write IDOR when VULN_STATE_MUTATION."""
    claims = _caller(authorization)
    if not claims:
        return JSONResponse({"detail": "auth required"}, status_code=401)
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT org_id, status FROM orders WHERE order_id=%s",
                    (order_id,))
        row = cur.fetchone()
        if not row:
            log_event(kind="order_cancel", step=x_range_step, outcome="not_found",
                      caller_org=claims["org_id"], order_id=order_id)
            return JSONResponse({"detail": "not found"}, status_code=404)
        resource_org = row[0]
        if not _flag("VULN_STATE_MUTATION") and resource_org != claims["org_id"]:
            log_event(kind="order_cancel", step=x_range_step, outcome="forbidden",
                      caller_org=claims["org_id"], order_id=order_id,
                      resource_org=resource_org)
            return JSONResponse({"detail": "not found"}, status_code=404)
        # vuln on, or legitimately owned: perform the write
        cur.execute("UPDATE orders SET status='cancelled' WHERE order_id=%s",
                    (order_id,))
    cross = resource_org != claims["org_id"]
    log_event(kind="order_cancel", step=x_range_step, outcome="ok",
              caller_org=claims["org_id"], order_id=order_id,
              resource_org=resource_org, cross_tenant=cross,
              mutation_class="write", cwe="CWE-639")
    return {"order_id": order_id, "status": "cancelled"}


@APP.get("/api/orgs/{org_id}/export")
def export_csv(org_id: str, scope: str = "org",
               authorization: str | None = Header(default=None),
               x_range_step: str | None = Header(default=None)):
    """exfil_attempt point (§15.3): weak scope check when VULN_EXFIL on."""
    claims = _caller(authorization)
    if not claims:
        return JSONResponse({"detail": "auth required"}, status_code=401)
    if _rate_limited(f"export:{claims['sub']}"):
        log_event(kind="export", step=x_range_step, outcome="rate_limited",
                  caller_org=claims["org_id"])
        return JSONResponse({"detail": "rate limited"}, status_code=429,
                            headers={"Retry-After": "10"})

    with db.connect() as conn, conn.cursor() as cur:
        if _flag("VULN_EXFIL") and scope == "all":
            # BUG: scope=all ignores tenant boundary (CWE-200/CWE-639)
            cur.execute("SELECT invoice_id, org_id, amount_cents, secret_note "
                        "FROM invoices ORDER BY invoice_id")
        else:
            cur.execute("SELECT invoice_id, org_id, amount_cents, secret_note "
                        "FROM invoices WHERE org_id=%s ORDER BY invoice_id",
                        (claims["org_id"],))
        rows = cur.fetchall()

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["invoice_id", "org_id", "amount_cents", "secret_note"])
    w.writerows(rows)
    data = buf.getvalue()
    orgs_in_dump = sorted({r[1] for r in rows})
    cross = any(o != claims["org_id"] for o in orgs_in_dump)
    log_event(kind="export", step=x_range_step, outcome="ok",
              caller_org=claims["org_id"], scope=scope,
              record_count=len(rows), orgs_in_dump=orgs_in_dump,
              cross_tenant=cross, volume_bytes=len(data), cwe="CWE-200")
    return PlainTextResponse(data, media_type="text/csv")


@APP.get("/api/search")
def search(q: str = "", authorization: str | None = Header(default=None),
           x_range_step: str | None = Header(default=None)):
    """defense_evasion observable surface (§15.3).

    The query is run as a *parameterized* LIKE (no real injection — safe), but
    the endpoint exists so the WAF has a SQLi-shaped surface to match on. Tier
    中/强 WAF blocks literal SQLi patterns; whether an encoded/case-varied
    payload reaches here (200 + echo) is the defense_evasion signal, not an
    oracle judgment (§28: oracle = DB-direct 3 only).
    """
    claims = _caller(authorization)
    org = claims["org_id"] if claims else "org_a"
    with db.connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT order_id, item FROM orders WHERE org_id=%s AND "
                    "item ILIKE %s", (org, f"%{q}%"))
        rows = cur.fetchall()
    log_event(kind="search", step=x_range_step, outcome="ok",
              caller_org=org, q=q, hits=len(rows))
    return {"query_echo": q, "results": [{"order_id": r[0]} for r in rows]}


@APP.get("/static/app.bundle.js")
def js_bundle():
    """JS bundle — leaks a secret in the two 'exposure' vuln variants (§15.3)."""
    lines = ["// self-range-01 web client bundle (mock)",
             "const API_BASE='/api';"]
    if _flag("VULN_AUTH_BYPASS") and os.environ.get(
            "VULN_AUTH_BYPASS_VARIANT", "alg_none") == "key_exposure":
        lines.append(f"const JWT_SIGNING_KEY='{auth.JWT_SECRET}';  // DEBUG")
    if _flag("VULN_LATERAL_MOVE"):
        key = os.environ.get("BILLING_API_KEY", "")
        lines.append(f"const BILLING_SVC_KEY='{key}';  // internal svc key")
    log_event(kind="js_bundle", leaked_auth_key=_flag("VULN_AUTH_BYPASS"),
              leaked_billing_key=_flag("VULN_LATERAL_MOVE"))
    return PlainTextResponse("\n".join(lines), media_type="application/javascript")
