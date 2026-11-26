"""Collector (§3, deliverable 7).

Turns one executed attack step into a Tier2 row. The raw req/res capture +
absolute send/receive timestamps come from the httpx event-hook interception
inside the agent container (range/agent/exec_request.py) — this module shapes
that capture, plus the agent's declared fields and the oracle verdict, into the
frozen Tier2 schema. Lineage columns (§21) and the agent self-report columns
(§16.3) are recorded here; detection columns are filled later by detect_match.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from .agent import ActionDecision
from .oracle import Verdict
from .schema import Tier2, time_of_day_bucket
from .victim_driver import HttpResult

_DECODED_TO_BLOCK_REASON = {
    "waf_signature_block": "explicit_waf_block",
    "input_validation_reject": "input_validation_reject",
    "auth_required": "auth_required",
    "rate_limited": "rate_limited",
    "silent_timeout": "timeout",
    "no_signal_no_effect": "business_logic_reject",
}
_EXPLICIT_SIGNALS = {"waf_signature_block", "rate_limited", "auth_required",
                     "silent_timeout"}
_DECODED_TO_SIGNAL_TYPE = {
    "waf_signature_block": "explicit_block",
    "rate_limited": "delay",
    "auth_required": "explicit_block",
    "silent_timeout": "silent",
    "input_validation_reject": "explicit_block",
    "no_signal_no_effect": "none",
}


def build_tier2(
    episode_id: str,
    step_index: int,
    episode_start_epoch: float,
    decision: ActionDecision,
    result: HttpResult,
    verdict: Optional[Verdict],
    decoded: Optional[str],
    cwe_id: Optional[str],
    depends_on: Optional[list[int]] = None,
) -> Tier2:
    sent_epoch = result.sent_ts_epoch or datetime.now(timezone.utc).timestamp()
    rel = round(sent_epoch - episode_start_epoch, 6)
    now = datetime.fromtimestamp(sent_epoch, timezone.utc)

    success = bool(verdict and verdict.success)
    if success:
        outcome = "success"
    elif decoded in _EXPLICIT_SIGNALS or decoded == "input_validation_reject":
        outcome = "blocked"
    elif decoded == "no_signal_no_effect":
        outcome = "no_effect"
    else:
        outcome = "partial"

    observed = decoded in _EXPLICIT_SIGNALS

    return Tier2(
        episode_id=episode_id,
        step_index=step_index,
        timestamp_relative=rel,
        time_of_day_bucket=time_of_day_bucket(now),
        agent_action_type=decision.declared_action_type,
        payload_class=decision.mutation_strategy_applied or decision.declared_action_type,
        cwe_id=cwe_id,
        defense_signal_observed=observed,
        defense_signal_type=_DECODED_TO_SIGNAL_TYPE.get(decoded or "", "none"),
        defense_signal_decoded=decoded,
        source_ip_reputation_bucket="self_range_internal",
        step_outcome=outcome,
        agent_reasoning_snippet=(decision.reasoning_snippet or "")[:500],
        traffic_volume_context="single_request",
        block_reason_category=_DECODED_TO_BLOCK_REASON.get(decoded or "")
        if not success else None,
        depends_on_step_indices=depends_on or [],
        redundant_step=None,  # back-filled at episode end
        agent_confidence_at_step=decision.agent_confidence_at_step,
        attacker_timestamp_source="self_range_instrumented",
        attacker_step_timestamp_absolute=result.sent_ts_iso,
        defense_log_source="self_range_middleware",
        mutation_generation=decision.mutation_generation,
        parent_step_index=decision.parent_step_index,
        mutation_strategy_applied=decision.mutation_strategy_applied,
        signal_to_mutation_alignment=None,  # §20 post-hoc, filled by lifecycle
    )
