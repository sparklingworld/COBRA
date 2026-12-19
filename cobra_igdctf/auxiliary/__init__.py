"""Auxiliary trust-enhancement modules (Section V): adaptive decay, cold start, and collusion analysis."""

from cobra_igdctf.auxiliary.adaptive_decay import compute_adaptive_half_life, apply_adaptive_decay
from cobra_igdctf.auxiliary.cold_start import estimate_cold_start_prior
from cobra_igdctf.auxiliary.collusion import (
    CollusionAnalyzer,
    TwoLayerGCN,
    detect_collusive_components,
    detect_velocity_violations,
)

__all__ = [
    "compute_adaptive_half_life",
    "apply_adaptive_decay",
    "estimate_cold_start_prior",
    "CollusionAnalyzer",
    "TwoLayerGCN",
    "detect_collusive_components",
    "detect_velocity_violations",
]

