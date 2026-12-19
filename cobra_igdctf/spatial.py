"""Spatial distance and physical-plausibility corroboration analysis for surveillance cameras."""

from __future__ import annotations

import math
from typing import Any, Optional

from cobra_igdctf.models import DeviceAttributes

DEFAULT_CORROBORATION_RADIUS_METERS = 250.0


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in meters between two WGS84 coordinates."""
    r = 6_371_000.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    )
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def compute_camera_distance_meters(a: DeviceAttributes, b: DeviceAttributes) -> Optional[float]:
    """Compute distance in meters between two cameras using GPS (lat, lon) or local (x, y) meters.

    Prefers WGS84 Haversine distance on (latitude, longitude) when both cameras provide GPS
    coordinates; falls back to Euclidean distance on local (x_meters, y_meters).
    """
    if (
        a.latitude is not None
        and a.longitude is not None
        and b.latitude is not None
        and b.longitude is not None
    ):
        return round(haversine_meters(a.latitude, a.longitude, b.latitude, b.longitude), 2)

    if (
        a.x_meters is not None
        and a.y_meters is not None
        and b.x_meters is not None
        and b.y_meters is not None
    ):
        return round(math.hypot(a.x_meters - b.x_meters, a.y_meters - b.y_meters), 2)

    return None


def format_distance(meters: Optional[float]) -> str:
    if meters is None:
        return "Unknown"
    if meters >= 1000.0:
        return f"{meters / 1000.0:.2f} km"
    return f"{meters:.1f} m"


def compute_neighbor_distances(
    target: DeviceAttributes,
    all_devices: list[DeviceAttributes],
    max_radius_m: float = DEFAULT_CORROBORATION_RADIUS_METERS,
) -> dict[str, Any]:
    """Compute pairwise distances from `target` to every other camera and classify corroboration plausibility."""
    neighbors: list[dict[str, Any]] = []
    within_range = 0

    for other in all_devices:
        if other.device_id == target.device_id:
            continue
        dist_m = compute_camera_distance_meters(target, other)
        plausible = dist_m is not None and dist_m <= max_radius_m
        if plausible:
            within_range += 1
        neighbors.append(
            {
                "device_id": other.device_id,
                "city": other.city,
                "manufacturer": other.manufacturer,
                "distance_meters": dist_m,
                "distance_display": format_distance(dist_m),
                "within_corroboration_range": plausible,
                "latitude": other.latitude,
                "longitude": other.longitude,
                "x_meters": other.x_meters,
                "y_meters": other.y_meters,
            }
        )

    neighbors.sort(
        key=lambda n: n["distance_meters"] if n["distance_meters"] is not None else float("inf")
    )
    return {
        "device_id": target.device_id,
        "corroboration_radius_m": max_radius_m,
        "plausible_neighbor_count": within_range,
        "neighbors": neighbors,
    }


def evaluate_corroboration_plausibility(
    source: DeviceAttributes,
    corroborators: list[DeviceAttributes],
    max_radius_m: float = DEFAULT_CORROBORATION_RADIUS_METERS,
) -> dict[str, Any]:
    """Validate whether claimed corroborating cameras are physically close enough to corroborate."""
    valid_ids: list[str] = []
    implausible: list[dict[str, Any]] = []

    for nb in corroborators:
        if nb.device_id == source.device_id:
            continue
        dist_m = compute_camera_distance_meters(source, nb)
        if dist_m is None or dist_m <= max_radius_m:
            valid_ids.append(nb.device_id)
        else:
            implausible.append(
                {
                    "device_id": nb.device_id,
                    "distance_meters": dist_m,
                    "distance_display": format_distance(dist_m),
                    "reason": f"Distance {format_distance(dist_m)} exceeds {max_radius_m:.0f} m corroboration radius",
                }
            )

    return {
        "valid_corroborators": valid_ids,
        "valid_k": len(valid_ids),
        "implausible_corroborators": implausible,
        "distance_anomaly_flagged": len(implausible) > 0,
    }
