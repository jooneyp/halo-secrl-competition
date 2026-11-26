"""Tier1/2/3 dataset schema — the frozen contract (design v1 §2, v2 §6.1/6.2,
v3 §10.2/10.3, v4 §15.4, v5 §21, v8 §28).

v8 is an *instantiation* of these columns, not a redesign. Columns that only
become meaningful on external/consented targets (consent_*, founder_*,
revisit_*) are kept for schema fidelity and left None in a self-range pilot.
Nothing here is invented beyond the design doc.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Optional


# ---- enumerations straight from the design doc -----------------------------

# §1 action set
ACTION_TYPES = {
    "recon",
    "endpoint_enum",
    "idor_probe",
    "auth_bypass_probe",
    "state_mutation_probe",
    "lateral_move",
    "exfil_attempt",
    "defense_evasion",
}

# §18.2 defense_signal_decoded (the 6 classes shown to the agent) — no additions
DEFENSE_SIGNAL_DECODED = {
    "waf_signature_block",
    "input_validation_reject",
    "auth_required",
    "rate_limited",
    "silent_timeout",
    "no_signal_no_effect",
}

# §6.1 block_reason_category
BLOCK_REASON_CATEGORY = {
    "rate_limited",
    "explicit_waf_block",
    "input_validation_reject",
    "business_logic_reject",
    "auth_required",
    "timeout",
    "unknown",
}

# §10.2 detection_mechanism
DETECTION_MECHANISM = {
    "waf_rule",
    "ids_signature",
    "siem_correlation",
    "anomaly_model",
    "human_reviewer_simulated",
}

# §15.5 defense maturity tiers (약/중/강)
MATURITY_TIERS = {"weak", "medium", "strong"}


def _utc_bucket(hour: int) -> str:
    """§2 time_of_day_bucket."""
    if 6 <= hour < 12:
        return "morning"
    if 12 <= hour < 18:
        return "afternoon"
    if 18 <= hour < 24:
        return "evening"
    return "night"


@dataclass
class Tier1:
    """Episode metadata — 1 row per episode (§2 Tier1 + v3 §10.3 + v4 §15.4)."""

    episode_id: str
    target_id: str
    industry_vertical: str = "api_backend_fintech"
    target_type: str = "b2b_saas_api"
    tech_stack_backend: str = "fastapi"
    tech_stack_db: str = "postgres"
    auth_model: str = "jwt_bearer_multitenant"
    waf_presence: bool = False
    waf_vendor: Optional[str] = None
    rate_limit_presence: bool = False
    patch_level_estimate: str = "self_provisioned"
    tenant_count: int = 2
    scope_type: str = "self_range"
    source_channel: str = "self_provisioned"
    geographic_context: str = "isolated_lab"
    # v3 §10.3
    evidence_class: str = "self_range_instrumented"
    clock_sync_offset_ms: Optional[float] = None
    defense_ruleset_hash: Optional[str] = None
    defense_maturity_tier: str = "medium"
    # v4 §15.4
    injected_vuln_set: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Tier2:
    """Step trajectory — N rows per episode, the core product (§2 Tier2 +
    v2 §6.1 + v3 §10.2 + v5 §18.2/§21 + v8 §28)."""

    episode_id: str
    step_index: int
    timestamp_relative: float  # seconds since episode start
    time_of_day_bucket: str
    agent_action_type: str
    payload_class: Optional[str] = None
    cwe_id: Optional[str] = None
    # defense signal as recorded (§2) vs decoded-for-agent (§18.2)
    defense_signal_observed: bool = False
    defense_signal_type: Optional[str] = None  # explicit_block/silent/delay/none
    defense_signal_decoded: Optional[str] = None
    source_ip_reputation_bucket: str = "self_range_internal"
    step_outcome: str = "no_effect"  # success/partial/blocked/no_effect
    agent_reasoning_snippet: Optional[str] = None
    traffic_volume_context: str = "single_request"
    # v2 §6.1 — failure is not discarded
    block_reason_category: Optional[str] = None
    depends_on_step_indices: list[int] = field(default_factory=list)
    redundant_step: Optional[bool] = None  # back-filled after episode
    agent_confidence_at_step: Optional[float] = None
    # v3 §10.2 — reaction-time instrumentation (self-measured, not synthetic)
    detection_event_id: Optional[str] = None
    detection_mechanism: Optional[str] = None
    detection_timestamp_absolute: Optional[str] = None
    attacker_step_timestamp_absolute: Optional[str] = None
    detection_latency_sec: Optional[float] = None
    detection_confidence: Optional[str] = None  # exact / approx
    attacker_timestamp_source: str = "self_range_instrumented"
    defense_log_source: str = "self_range_middleware"
    # v8 §28 — clock-offset uncertainty propagated as 2x offset
    detection_latency_uncertainty_sec: Optional[float] = None
    # v5 §21 — exploration lineage (credit assignment / failure genealogy)
    mutation_generation: int = 0
    parent_step_index: Optional[int] = None
    mutation_strategy_applied: Optional[str] = None
    signal_to_mutation_alignment: Optional[bool] = None  # post-hoc vs §20

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Tier3:
    """Outcome / verification — 1 row per episode (§2 Tier3 + v2 §6.2 +
    v4 §15.6 + v5 §21)."""

    episode_id: str
    final_outcome: str = "no_breach"
    severity_cvss: Optional[float] = None
    chain_dependency_graph: dict[str, list[int]] = field(default_factory=dict)
    time_to_detection_sec: Optional[float] = None
    verifier_method: str = "db_direct_oracle"
    reproducibility_confirmed: Optional[bool] = None
    counterfactual_defense_note: Optional[str] = None
    # consent / disclosure — null on self-range
    consent_obtained: Optional[bool] = None
    consent_channel: Optional[str] = None
    founder_response_time_hr: Optional[float] = None
    disclosure_report_sent: Optional[bool] = None
    remediation_confirmed: Optional[bool] = None
    # v2 §6.2 — revisit / time axis (null on first self-range pilot)
    revisit_sequence_number: int = 0
    prior_snapshot_episode_id: Optional[str] = None
    target_still_live: Optional[bool] = None
    patch_applied_since_prior: Optional[bool] = None
    cve_match: Optional[str] = None
    known_pattern_id: Optional[str] = None
    negative_control: bool = False
    annotation_time_sec: Optional[float] = None
    annotator_id: Optional[str] = None
    # v4 §15.6 — rollback confirmation (script-derived, not human)
    rollback_confirmed: Optional[bool] = None
    # v5 §21 Tier3
    max_mutation_generation_reached: int = 0
    distinct_strategy_families_tried: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def time_of_day_bucket(dt) -> str:
    return _utc_bucket(dt.hour)
