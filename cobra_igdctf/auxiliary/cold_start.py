"""Auxiliary Module (ii): Cold-start Bayesian prior from manufacturer & port-similar clusters (Section V)."""

from __future__ import annotations

from typing import Iterable, Optional

from cobra_igdctf.config import COLD_START_MAX_PRIOR, COLD_START_MIN_PRIOR
from cobra_igdctf.models import BannerFingerprint, DeviceAttributes


def _port_similarity(ports_a: list[int], ports_b: list[int]) -> float:
    sa, sb = set(ports_a), set(ports_b)
    if not sa and not sb:
        return 1.0
    union = sa | sb
    if not union:
        return 0.0
    return len(sa & sb) / len(union)


def estimate_cold_start_prior(
    target_device: DeviceAttributes,
    target_banner: Optional[BannerFingerprint],
    peer_records: Iterable[tuple[DeviceAttributes, Optional[BannerFingerprint], float]],
    min_port_sim: float = 0.3,
) -> dict[str, float | int | str]:
    """Estimate Bayesian trust prior for a new device with no history.

    Selects a cluster of same-manufacturer, port-similar devices, computes their
    similarity-weighted empirical trust probability in [0, 1], and clamps to [0.2, 0.8].
    """
    target_mfr = (target_device.manufacturer or "").strip().lower()
    target_ports = target_banner.ports if target_banner else []

    weighted_sum = 0.0
    total_weight = 0.0
    cluster_size = 0

    for peer_attrs, peer_banner, peer_trust in peer_records:
        if peer_attrs.device_id == target_device.device_id:
            continue
        peer_mfr = (peer_attrs.manufacturer or "").strip().lower()
        same_mfr = bool(target_mfr and peer_mfr and target_mfr == peer_mfr)
        peer_ports = peer_banner.ports if peer_banner else []
        port_sim = _port_similarity(target_ports, peer_ports)

        if same_mfr and port_sim >= min_port_sim:
            weight = 0.5 + 0.5 * port_sim
        elif same_mfr:
            weight = 0.4
        elif port_sim >= 0.6:
            weight = 0.3 * port_sim
        else:
            continue

        prob = max(0.0, min(1.0, peer_trust / 100.0 if peer_trust > 1.0 else peer_trust))
        weighted_sum += weight * prob
        total_weight += weight
        cluster_size += 1

    if total_weight == 0.0:
        raw_prior = 0.5
        source = "neutral_fallback"
    else:
        raw_prior = weighted_sum / total_weight
        source = "manufacturer_port_cluster"

    clamped = max(COLD_START_MIN_PRIOR, min(COLD_START_MAX_PRIOR, raw_prior))
    return {
        "prior": round(clamped, 4),
        "raw_prior": round(raw_prior, 4),
        "cluster_size": cluster_size,
        "source": source,
    }

