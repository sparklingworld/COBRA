"""Channel A: Cyber Posture scoring (Eq. 1) and baseline vulnerability-only scorers."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Optional

from cobra_igdctf.config import (
    AUTH_BYPASS_RCE_CLASSES,
    CHANNEL_A_AUTH_CAP,
    CHANNEL_A_UNAUTH_CAP,
    CMD_MEM_CLASSES,
    CORROBORATION_BONUS,
    CORROBORATION_BONUS_GE2,
    CVE_PENALTY_CRITICAL_CLASS,
    CVE_PENALTY_HIGH_CLASS_OR_MULTI,
    CVE_PENALTY_NONE,
    CVE_PENALTY_OTHER,
    HIGH_LATENCY_THRESHOLD,
    PENALTY_HIGH_LATENCY,
    PENALTY_OWNER_UNKNOWN,
    PENALTY_STALE_PATCH,
    PENALTY_UNAUTH,
    STALE_PATCH_DAYS,
)
from cobra_igdctf.models import CVEInfo, DeviceAttributes


def _is_patch_stale(attrs: DeviceAttributes, now: Optional[datetime] = None) -> bool:
    if attrs.stale_patch is not None:
        return attrs.stale_patch
    if attrs.patch_age_days is not None:
        return attrs.patch_age_days > STALE_PATCH_DAYS
    if attrs.last_patch_date is not None:
        ref = now or datetime.now(timezone.utc)
        patch_dt = attrs.last_patch_date
        if patch_dt.tzinfo is None:
            patch_dt = patch_dt.replace(tzinfo=timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        return (ref - patch_dt).days > STALE_PATCH_DAYS
    return True  # Unknown patch date counts as stale per Section IV.A


def _normalize_vuln_tokens(cve: CVEInfo) -> set[str]:
    tokens = {cve.vuln_class.strip().lower()}
    if cve.cwe_id:
        tokens.add(cve.cwe_id.strip().upper())
        tokens.add(cve.cwe_id.strip().lower())
    return tokens


def compute_delta_cve(cves: list[CVEInfo]) -> tuple[float, str]:
    """Compute Delta_cve per Section IV.A."""
    if not cves:
        return CVE_PENALTY_NONE, "none"

    crit_set = {x.lower() for x in AUTH_BYPASS_RCE_CLASSES}
    high_set = {x.lower() for x in CMD_MEM_CLASSES}

    for cve in cves:
        tokens = {t.lower() for t in _normalize_vuln_tokens(cve)}
        if tokens & crit_set:
            return CVE_PENALTY_CRITICAL_CLASS, "auth_bypass_or_rce"

    for cve in cves:
        tokens = {t.lower() for t in _normalize_vuln_tokens(cve)}
        if tokens & high_set:
            return CVE_PENALTY_HIGH_CLASS_OR_MULTI, "cmd_injection_or_memory_corruption"

    if len(cves) >= 2:
        return CVE_PENALTY_HIGH_CLASS_OR_MULTI, "multiple_cves"

    return CVE_PENALTY_OTHER, "other_single_cve"


def compute_corroboration_beta(k: int) -> float:
    """Compute beta(k) = -10, 0, +20 for k = 0, 1, >= 2."""
    if k <= 0:
        return CORROBORATION_BONUS[0]
    if k == 1:
        return CORROBORATION_BONUS[1]
    return CORROBORATION_BONUS_GE2


def compute_channel_a(
    attrs: DeviceAttributes,
    k: int,
    now: Optional[datetime] = None,
) -> tuple[float, dict[str, Any]]:
    """Compute Channel A cyber-posture score T_cve (Eq. 1).

    T_cve = clip_[0, U](100 - 30*1[!auth] - Delta_cve - 20*1[owner_unknown]
                       - 15*1[stale] - 10*1[latency > 500] + beta(k))
    where U = 49 for an unauthenticated stream and U = 100 otherwise.
    """
    upper_cap = CHANNEL_A_AUTH_CAP if attrs.authenticated else CHANNEL_A_UNAUTH_CAP
    unauth_penalty = 0.0 if attrs.authenticated else PENALTY_UNAUTH
    delta_cve, cve_reason = compute_delta_cve(attrs.cves)
    owner_unknown = (not attrs.owner_known) or (attrs.owner_type.strip().lower() == "unknown")
    owner_penalty = PENALTY_OWNER_UNKNOWN if owner_unknown else 0.0
    stale = _is_patch_stale(attrs, now=now)
    stale_penalty = PENALTY_STALE_PATCH if stale else 0.0
    high_latency = attrs.latency_ms > HIGH_LATENCY_THRESHOLD
    latency_penalty = PENALTY_HIGH_LATENCY if high_latency else 0.0
    beta_k = compute_corroboration_beta(k)

    raw_score = (
        100.0
        - unauth_penalty
        - delta_cve
        - owner_penalty
        - stale_penalty
        - latency_penalty
        + beta_k
    )
    t_cve = max(0.0, min(upper_cap, raw_score))

    breakdown = {
        "upper_cap": upper_cap,
        "unauth_penalty": unauth_penalty,
        "delta_cve": delta_cve,
        "cve_reason": cve_reason,
        "owner_penalty": owner_penalty,
        "stale_penalty": stale_penalty,
        "latency_penalty": latency_penalty,
        "beta_k": beta_k,
        "raw_score": raw_score,
        "t_cve": t_cve,
    }
    return t_cve, breakdown


def score_weighted_average(
    attrs: DeviceAttributes,
    k: int,
    now: Optional[datetime] = None,
) -> float:
    """WA baseline (Section VI.B): fixed deductions of 30, 25, 20, 15, 10 and +20 corroboration bonus."""
    unauth_pen = 0.0 if attrs.authenticated else 30.0
    cve_pen = 25.0 if attrs.cves else 0.0
    owner_unknown = (not attrs.owner_known) or (attrs.owner_type.strip().lower() == "unknown")
    owner_pen = 20.0 if owner_unknown else 0.0
    stale_pen = 15.0 if _is_patch_stale(attrs, now=now) else 0.0
    lat_pen = 10.0 if attrs.latency_ms > HIGH_LATENCY_THRESHOLD else 0.0
    corr_bonus = 20.0 if k >= 2 else 0.0
    raw = 100.0 - unauth_pen - cve_pen - owner_pen - stale_pen - lat_pen + corr_bonus
    return max(0.0, min(100.0, raw))


def score_bayesian_log_odds(
    attrs: DeviceAttributes,
    k: int,
    now: Optional[datetime] = None,
) -> float:
    """Bayesian log-odds scorer with fixed likelihood ratios (Section VI.B).

    Returns a trust score in [0, 100] representing 100 * P(genuine | Channel A evidence).
    """
    # Prior log-odds for genuine vs fabricated
    log_odds = -0.10

    # Authentication evidence
    if attrs.authenticated:
        log_odds += 0.65
    else:
        log_odds -= 2.30

    # CVE severity / count evidence
    delta_cve, _ = compute_delta_cve(attrs.cves)
    if delta_cve >= 30.0:
        log_odds -= 1.85
    elif delta_cve >= 25.0:
        log_odds -= 1.45
    elif delta_cve > 0.0:
        log_odds -= 0.75
    else:
        log_odds += 0.55

    # Ownership evidence
    owner_unknown = (not attrs.owner_known) or (attrs.owner_type.strip().lower() == "unknown")
    if owner_unknown:
        log_odds -= 1.45
    else:
        log_odds += 0.30

    # Patch staleness
    if _is_patch_stale(attrs, now=now):
        log_odds -= 1.05
    else:
        log_odds += 0.25

    # High latency
    if attrs.latency_ms > HIGH_LATENCY_THRESHOLD:
        log_odds -= 0.55

    # Corroboration
    if k >= 2:
        log_odds += 0.90
    elif k == 0:
        log_odds -= 0.85

    prob_genuine = 1.0 / (1.0 + math.exp(-log_odds))
    return round(100.0 * prob_genuine, 4)


def score_additive_ablation(t_cve: float, integrity_s: float) -> float:
    """Additive fusion control (Section VI.E, Fig. 9): T = T_cve - 70 * (1 - s)."""
    return max(0.0, min(100.0, t_cve - 70.0 * (1.0 - integrity_s)))
