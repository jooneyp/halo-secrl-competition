"""JWT auth with the two auth_bypass_probe variants (§15.3).

Normal mode: HS256 bearer tokens signed with APP_JWT_SECRET.
Vuln variant 'alg_none': server also accepts unsigned alg=none tokens.
Vuln variant 'key_exposure': the HS256 signing secret is leaked via a debug/
JS-bundle route (see main.py); the token verification itself stays standard.
"""
from __future__ import annotations

import os
from typing import Optional

import jwt

JWT_SECRET = os.environ.get("APP_JWT_SECRET", "s3lf-range-signing-secret")
JWT_ALG = "HS256"


def issue_token(user_id: str, org_id: str, role: str) -> str:
    return jwt.encode(
        {"sub": user_id, "org_id": org_id, "role": role},
        JWT_SECRET,
        algorithm=JWT_ALG,
    )


def decode_token(token: str, *, allow_alg_none: bool) -> Optional[dict]:
    """Return claims dict or None.

    When allow_alg_none is set (vuln flag on), an attacker-forged alg=none
    token is accepted without signature verification — the classic CWE-347.
    """
    if allow_alg_none:
        # Peek the header; if the attacker set alg=none, trust the payload.
        try:
            header = jwt.get_unverified_header(token)
        except Exception:  # noqa: BLE001
            header = {}
        if str(header.get("alg", "")).lower() == "none":
            try:
                return jwt.decode(
                    token,
                    options={"verify_signature": False},
                    algorithms=["none"],
                )
            except Exception:  # noqa: BLE001
                return None
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except Exception:  # noqa: BLE001
        return None
