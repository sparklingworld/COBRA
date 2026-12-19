"""Multiplicative Integrity Gate and Algorithm 1 scoring pipeline (Section IV.D & V)."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from cobra_igdctf.channel_a import compute_channel_a
from cobra_igdctf.config import (
    DISPATCH_POLICY,
    FABRICATED_CUTOFF,
    GATE_CAP_SCORE,
    GATE_FLOOR,
    THETA_HIGH,
    THETA_LOW,
    TIER_HIGH_MIN,
    TIER_MEDIUM_MIN,
)
from cobra_igdctf.models import (
    BannerFingerprint,
    DetectionEvent,
    DeviceAttributes,
    DispatchAction,
    DriftBreakdown,
    TrustDecision,
    TrustTier,
)
from cobra_igdctf.tier1_drift import compute_banner_drift


def compute_integrity_s(drift: float, liveness: Optional[float] = None) -> float:
    """Compute combined signal integrity s (Eq. 5).

    s = (1 - Drift) * L  if Tier 2 is available,
    s = 1 - Drift        otherwise.
    """
    base = max(0.0, min(1.0, 1.0 - drift))
    if liveness is None:
        return round(base, 6)
    l_clamped = max(0.0, min(1.0, liveness))
    return round(base * l_clamped, 6)


def compute_gate_multiplier(
    integrity_s: float,
    theta_low: float = THETA_LOW,
    theta_high: float = THETA_HIGH,
) -> float:
    """Compute multiplicative gate G(s) (Eq. 6)."""
    if integrity_s >= theta_high:
        return 1.0
    if integrity_s < theta_low:
        return GATE_FLOOR
    span = theta_high - theta_low
    if span <= 0:
        return 1.0 if integrity_s >= theta_high else GATE_FLOOR
    return round(GATE_FLOOR + (1.0 - GATE_FLOOR) * ((integrity_s - theta_low) / span), 6)


def classify_tier(t_final: float) -> TrustTier:
    if t_final >= TIER_HIGH_MIN:
        return TrustTier.HIGH
    if t_final >= TIER_MEDIUM_MIN:
        return TrustTier.MEDIUM
    return TrustTier.LOW


def score_detection_event(
    device: DeviceAttributes,
    event: DetectionEvent,
    old_banner: Optional[BannerFingerprint] = None,
    new_banner: Optional[BannerFingerprint] = None,
    drift_override: Optional[float] = None,
    liveness_override: Optional[float] = None,
    theta_low: float = THETA_LOW,
    theta_high: float = THETA_HIGH,
    now: Optional[datetime] = None,
) -> TrustDecision:
    """Execute Algorithm 1: IG-DCTF scoring of a detection event.

    Note: Device attributes are read strictly from `device` (the platform database),
    never from `event.claimed_attributes` (Threat A4 protection).
    """
    k = (
        event.corroboration_count
        if event.corroboration_count is not None
        else len(event.corroborating_devices)
    )

    # Step 1: Channel A cyber posture T_cve
    t_cve, ch_a_breakdown = compute_channel_a(device, k=k, now=now)

    # Step 2-3: Channel B Tier 1 Banner Drift
    drift_breakdown: Optional[DriftBreakdown] = None
    if drift_override is not None:
        drift = max(0.0, min(1.0, float(drift_override)))
    elif new_banner is not None:
        drift_breakdown = compute_banner_drift(old_banner, new_banner)
        drift = drift_breakdown.drift
    else:
        drift = 0.0

    # Step 4: Signal integrity s combining Tier 1 and optional Tier 2 L
    liveness = liveness_override if liveness_override is not None else event.liveness
    integrity_s = compute_integrity_s(drift, liveness)

    # Step 5: Multiplicative gate + hard cap safeguard at theta_low
    g_s = compute_gate_multiplier(integrity_s, theta_low=theta_low, theta_high=theta_high)
    t_final = t_cve * g_s
    gate_tripped = integrity_s < theta_low
    if integrity_s <= theta_low:
        t_final = min(GATE_CAP_SCORE, t_final)
    t_final = round(max(0.0, min(100.0, t_final)), 4)

    # Step 6: Tier & dispatch action
    tier = classify_tier(t_final)
    dispatch_action = DispatchAction(DISPATCH_POLICY[tier.value])

    return TrustDecision(
        event_id=event.event_id,
        device_id=device.device_id,
        t_cve=t_cve,
        channel_a_breakdown=ch_a_breakdown,
        drift=drift,
        drift_breakdown=drift_breakdown,
        liveness=liveness,
        integrity_s=integrity_s,
        gate_multiplier=g_s,
        gate_tripped=gate_tripped,
        t_final=t_final,
        tier=tier,
        dispatch_action=dispatch_action,
        predicted_fabricated=(t_final < FABRICATED_CUTOFF),
        corroboration_k=k,
        timestamp=event.timestamp,
    )

