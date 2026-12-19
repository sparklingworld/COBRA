"""Data models for devices, OSINT banners, video frames, detection events, and scoring."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class TrustTier(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DispatchAction(str, Enum):
    EMERGENCY = "emergency"
    TRIAGE = "triage"
    SILENT = "silent"


class BannerFingerprint(BaseModel):
    """OSINT banner fingerprint tuple B_d(t) = (product, server, firmware, P, resolution, codec)."""

    product: Optional[str] = None
    server: Optional[str] = None
    firmware: Optional[str] = None
    ports: list[int] = Field(default_factory=list)
    resolution: Optional[str] = None
    codec: Optional[str] = None
    raw_banner: Optional[str] = None
    collected_at: Optional[datetime] = None


class CVEInfo(BaseModel):
    cve_id: str
    cwe_id: Optional[str] = None
    vuln_class: str = "other"  # auth_bypass, rce, cmd_injection, memory_corruption, xss, other
    cvss: float = 5.0
    epss: float = 0.0
    in_kev: bool = False


class DeviceAttributes(BaseModel):
    """Authoritative device attributes a_d stored in platform database (never read from event payload)."""

    device_id: str
    ip: Optional[str] = None
    city: Optional[str] = None
    manufacturer: Optional[str] = None
    authenticated: bool = True
    cves: list[CVEInfo] = Field(default_factory=list)
    owner_known: bool = True
    owner_org: Optional[str] = None
    owner_type: str = "corporate"  # corporate, municipal, unknown, residential
    last_patch_date: Optional[datetime] = None
    patch_age_days: Optional[int] = None
    stale_patch: Optional[bool] = None
    latency_ms: float = 40.0
    authorized_stream: bool = False
    rtsp_url: Optional[str] = None
    declared_resolution: Optional[str] = None
    epss_max: float = 0.0
    kev_fraction: float = 0.0
    last_verified_at: Optional[datetime] = None
    # Spatial placement for security camera distance & physical corroboration checks
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    x_meters: Optional[float] = None
    y_meters: Optional[float] = None
    corroboration_radius_m: float = 250.0


class FrameStats(BaseModel):
    """Frame-level measurements produced by Tier 2 liveness tracker."""

    frame_index: int
    phash_hex: str
    hamming_distance: int
    consecutive_freeze_count: int
    freeze_flag: int  # F_t in {0, 1}
    laplacian_variance: float  # v_t
    ewma_baseline: float  # mu_t
    blur_score: float  # q_t in [0, 1]
    width: int
    height: int
    mismatch_flag: int  # m_t in {0, 1}
    liveness: float  # L(t) in [0, 1]


class DetectionEvent(BaseModel):
    """Incoming detection event raised by the video pipeline (e.g., YOLOv8 + ByteTrack)."""

    event_id: str
    device_id: str
    event_type: str = "loitering"  # loitering, perimeter_breach, etc.
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    idempotency_key: Optional[str] = None
    corroborating_devices: list[str] = Field(default_factory=list)
    corroboration_count: Optional[int] = None
    liveness: Optional[float] = None
    tier2_details: Optional[dict[str, Any]] = None
    # Note: Even if an adversary sends spoofed attributes in payload, Scoring ignores them (Threat A4).
    claimed_attributes: Optional[dict[str, Any]] = None
    confidence: float = 0.90
    metadata: dict[str, Any] = Field(default_factory=dict)


class DriftBreakdown(BaseModel):
    drift: float
    field_deltas: dict[str, float]
    weights: dict[str, float]
    changed_fields: list[str]


class TrustDecision(BaseModel):
    """Full IG-DCTF scoring result returned by Algorithm 1."""

    event_id: str
    device_id: str
    t_cve: float
    channel_a_breakdown: dict[str, Any]
    drift: float
    drift_breakdown: Optional[DriftBreakdown] = None
    liveness: Optional[float] = None
    integrity_s: float
    gate_multiplier: float
    gate_tripped: bool
    t_final: float
    tier: TrustTier
    dispatch_action: DispatchAction
    predicted_fabricated: bool
    corroboration_k: int
    collusion_flagged: bool = False
    collusion_details: Optional[dict[str, Any]] = None
    distance_analysis: Optional[dict[str, Any]] = None
    adaptive_decayed_score: Optional[float] = None
    ledger_index: Optional[int] = None
    ledger_hash: Optional[str] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

