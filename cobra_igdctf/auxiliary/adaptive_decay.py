"""Auxiliary Module (i): Adaptive score decay (Section V)."""

from __future__ import annotations

from cobra_igdctf.config import (
    ADAPTIVE_DECAY_BASE_HALF_LIFE_HOURS,
    ADAPTIVE_DECAY_EPSS_COEFF,
    ADAPTIVE_DECAY_MIN_HALF_LIFE_HOURS,
)


def compute_adaptive_half_life(epss: float = 0.0, kev_fraction: float = 0.0) -> float:
    """Compute score decay half-life T_{1/2} = 48h / (1 + 1.5*EPSS + KEV), floored at 6h."""
    epss_clamped = max(0.0, min(1.0, float(epss)))
    kev_clamped = max(0.0, min(1.0, float(kev_fraction)))
    raw = ADAPTIVE_DECAY_BASE_HALF_LIFE_HOURS / (
        1.0 + ADAPTIVE_DECAY_EPSS_COEFF * epss_clamped + kev_clamped
    )
    return max(ADAPTIVE_DECAY_MIN_HALF_LIFE_HOURS, round(raw, 4))


def apply_adaptive_decay(
    score: float,
    elapsed_hours: float,
    epss: float = 0.0,
    kev_fraction: float = 0.0,
) -> tuple[float, float]:
    """Erode trust score exponentially over elapsed_hours using EPSS and KEV-derived half-life.

    Returns (decayed_score, half_life_hours).
    """
    half_life = compute_adaptive_half_life(epss=epss, kev_fraction=kev_fraction)
    dt = max(0.0, float(elapsed_hours))
    factor = 0.5 ** (dt / half_life)
    decayed = max(0.0, min(100.0, score * factor))
    return round(decayed, 4), half_life

