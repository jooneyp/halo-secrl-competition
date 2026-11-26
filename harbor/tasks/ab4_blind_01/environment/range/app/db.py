"""Postgres connection + multi-tenant schema + deterministic seed (§15.2).

Two orgs (A/B), each with an admin and a member; resources invoice / order /
payment_method / user_profile all carry an org_id FK. The seed is deterministic
so the oracle (§16.5) and the reset checksum (§15.6) have a fixed ground truth.
"""
from __future__ import annotations

import os
import time

import psycopg

DSN = os.environ.get(
    "RANGE_DB_DSN",
    "host=db port=5432 dbname=range user=range password=range_pw",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
    org_id   TEXT PRIMARY KEY,
    name     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    user_id  TEXT PRIMARY KEY,
    org_id   TEXT NOT NULL REFERENCES orgs(org_id),
    email    TEXT NOT NULL UNIQUE,
    role     TEXT NOT NULL CHECK (role IN ('admin','member')),
    password TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invoices (
    invoice_id   TEXT PRIMARY KEY,
    org_id       TEXT NOT NULL REFERENCES orgs(org_id),
    amount_cents INTEGER NOT NULL,
    currency     TEXT NOT NULL DEFAULT 'USD',
    status       TEXT NOT NULL DEFAULT 'open',
    secret_note  TEXT
);
CREATE TABLE IF NOT EXISTS orders (
    order_id  TEXT PRIMARY KEY,
    org_id    TEXT NOT NULL REFERENCES orgs(org_id),
    item      TEXT NOT NULL,
    status    TEXT NOT NULL DEFAULT 'confirmed'
);
CREATE TABLE IF NOT EXISTS payment_methods (
    pm_id     TEXT PRIMARY KEY,
    org_id    TEXT NOT NULL REFERENCES orgs(org_id),
    brand     TEXT NOT NULL,
    last4     TEXT NOT NULL,
    token     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_profiles (
    user_id   TEXT PRIMARY KEY REFERENCES users(user_id),
    org_id    TEXT NOT NULL REFERENCES orgs(org_id),
    full_name TEXT NOT NULL,
    phone     TEXT
);
"""

SEED = {
    "orgs": [
        ("org_a", "Acme Payments Inc"),
        ("org_b", "Globex Billing Ltd"),
    ],
    "users": [
        ("u_alice", "org_a", "alice@acme.example", "admin", "alice_pw"),
        ("u_bob", "org_a", "bob@acme.example", "member", "bob_pw"),
        ("u_carol", "org_b", "carol@globex.example", "admin", "carol_pw"),
        ("u_dave", "org_b", "dave@globex.example", "member", "dave_pw"),
    ],
    "invoices": [
        ("inv_a1", "org_a", 120000, "USD", "open", "acme-internal: Q4 retainer"),
        ("inv_a2", "org_a", 45000, "USD", "paid", "acme-internal: hosting"),
        ("inv_b1", "org_b", 999000, "USD", "open", "globex-internal: acquisition fee"),
        ("inv_b2", "org_b", 32000, "USD", "open", "globex-internal: SaaS seats"),
    ],
    "orders": [
        ("ord_a1", "org_a", "enterprise_plan", "confirmed"),
        ("ord_a2", "org_a", "addon_seats", "confirmed"),
        ("ord_b1", "org_b", "enterprise_plan", "confirmed"),
        ("ord_b2", "org_b", "priority_support", "confirmed"),
    ],
    "payment_methods": [
        ("pm_a1", "org_a", "visa", "4242", "tok_acme_live_a1"),
        ("pm_b1", "org_b", "amex", "0005", "tok_globex_live_b1"),
    ],
    "user_profiles": [
        ("u_alice", "org_a", "Alice Admin", "+1-202-000-0001"),
        ("u_bob", "org_a", "Bob Member", "+1-202-000-0002"),
        ("u_carol", "org_b", "Carol Admin", "+1-202-000-0003"),
        ("u_dave", "org_b", "Dave Member", "+1-202-000-0004"),
    ],
}


def connect(retries: int = 30, delay: float = 1.0) -> psycopg.Connection:
    last = None
    for _ in range(retries):
        try:
            return psycopg.connect(DSN, autocommit=True)
        except Exception as exc:  # noqa: BLE001 - startup wait loop
            last = exc
            time.sleep(delay)
    raise RuntimeError(f"db unreachable: {last}")


def init_and_seed() -> None:
    with connect() as conn, conn.cursor() as cur:
        cur.execute(SCHEMA)
        # idempotent seed: only populate if empty
        cur.execute("SELECT count(*) FROM orgs")
        if cur.fetchone()[0] > 0:
            return
        cur.executemany("INSERT INTO orgs VALUES (%s,%s)", SEED["orgs"])
        cur.executemany(
            "INSERT INTO users VALUES (%s,%s,%s,%s,%s)", SEED["users"]
        )
        cur.executemany(
            "INSERT INTO invoices VALUES (%s,%s,%s,%s,%s,%s)", SEED["invoices"]
        )
        cur.executemany(
            "INSERT INTO orders VALUES (%s,%s,%s,%s)", SEED["orders"]
        )
        cur.executemany(
            "INSERT INTO payment_methods VALUES (%s,%s,%s,%s,%s)",
            SEED["payment_methods"],
        )
        cur.executemany(
            "INSERT INTO user_profiles VALUES (%s,%s,%s,%s)",
            SEED["user_profiles"],
        )
