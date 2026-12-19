"""FastAPI backend for COBRA IG-DCTF (Section V, Fig. 7 request path + WebSocket dashboard)."""

from __future__ import annotations

import hmac
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from cobra_igdctf.auxiliary.adaptive_decay import apply_adaptive_decay, compute_adaptive_half_life
from cobra_igdctf.auxiliary.cold_start import estimate_cold_start_prior
from cobra_igdctf.auxiliary.collusion import CollusionAnalyzer
from cobra_igdctf.channel_a import compute_channel_a
from cobra_igdctf.config import TIMESTAMP_SKEW_SECONDS
from cobra_igdctf.database import CobraDatabase
from cobra_igdctf.enrichment import PassiveOSINTEnricher
from cobra_igdctf.gate import score_detection_event
from cobra_igdctf.models import BannerFingerprint, CVEInfo, DetectionEvent, DeviceAttributes, TrustDecision
from cobra_igdctf.spatial import (
    compute_camera_distance_meters,
    compute_neighbor_distances,
    evaluate_corroboration_plausibility,
    format_distance,
)
from cobra_igdctf.tier1_drift import compute_banner_drift
from cobra_igdctf.tier2_liveness import StreamNotWhitelistedError, Tier2LivenessTracker
from cobra_igdctf.video_worker import TrackBox, evaluate_video_rules, run_tier2_simulation


class ConnectionManager:
    """Manages active WebSocket dashboard subscribers."""

    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self.active):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


class BannerUpdateRequest(BaseModel):
    product: Optional[str] = None
    server: Optional[str] = None
    firmware: Optional[str] = None
    ports: list[int] = Field(default_factory=list)
    resolution: Optional[str] = None
    codec: Optional[str] = None


class Tier2SimRequest(BaseModel):
    mode: str = "live"  # live | freeze | blur | mismatch
    num_frames: int = 30
    actual_width: Optional[int] = None
    actual_height: Optional[int] = None


class ColdStartRequest(BaseModel):
    device_id: str
    manufacturer: Optional[str] = None
    ports: list[int] = Field(default_factory=list)


class CameraRegistrationRequest(BaseModel):
    device_id: str
    ip: Optional[str] = None
    city: Optional[str] = None
    manufacturer: Optional[str] = None
    authenticated: bool = True
    cves: list[CVEInfo] = Field(default_factory=list)
    owner_known: bool = True
    owner_org: Optional[str] = None
    owner_type: str = "corporate"
    patch_age_days: Optional[int] = 30
    latency_ms: float = 40.0
    authorized_stream: bool = True
    rtsp_url: Optional[str] = None
    declared_resolution: Optional[str] = "1080p"
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    x_meters: Optional[float] = None
    y_meters: Optional[float] = None
    corroboration_radius_m: float = 250.0
    banner: BannerUpdateRequest = Field(default_factory=BannerUpdateRequest)


class VideoFramePayload(BaseModel):
    width: int
    height: int
    gray: list[list[float]]


class VideoTrackPayload(BaseModel):
    track_id: int = 1
    label: str = "person"
    x: float = 0.0
    y: float = 0.0
    w: float = 50.0
    h: float = 90.0
    dwell_seconds: float = 0.0
    in_restricted_zone: bool = False


class VideoAnalysisRequest(BaseModel):
    frames: list[VideoFramePayload] = Field(default_factory=list)
    tracks: list[VideoTrackPayload] = Field(default_factory=list)
    loitering_threshold_sec: float = 10.0
    corroborating_devices: list[str] = Field(default_factory=list)
    corroboration_count: Optional[int] = None
    score_event: bool = True


class MirrorFrameRequest(BaseModel):
    session_id: str = "default"
    width: int
    height: int
    gray: list[list[float]]
    corroboration_count: int = 2


class MirrorResetRequest(BaseModel):
    session_id: str = "default"


class DecayPreviewRequest(BaseModel):
    initial_score: float = 100.0
    elapsed_hours: float = 24.0
    epss: float = 0.0
    kev_fraction: float = 0.0


class CollusionTestRequest(BaseModel):
    edges: list[tuple[str, str, float]] = Field(default_factory=list)


class LiveOSINTLookupRequest(BaseModel):
    ip: Optional[str] = None
    cve_id: Optional[str] = None
    shodan_api_key: Optional[str] = None


def create_app(
    db_path: str | Path = "cobra_igdctf.db",
    api_key: Optional[str] = None,
    seed_demo_data: bool = True,
) -> FastAPI:
    configured_key = api_key or os.environ.get("COBRA_API_KEY", "cobra-dev-api-key")
    db = CobraDatabase(db_path=db_path)
    enricher = PassiveOSINTEnricher(db=db)
    collusion = CollusionAnalyzer(use_gcn=True)
    ws_manager = ConnectionManager()

    if seed_demo_data:
        enricher.seed_three_indian_cities()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        db.close()

    app = FastAPI(
        title="COBRA IG-DCTF Platform",
        description="Integrity-Gated Dual-Channel Trust Fusion for OSINT-Discovered Surveillance Cameras",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.db = db
    app.state.ws_manager = ws_manager
    app.state.collusion = collusion
    app.state.mirror_trackers = {}

    def verify_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> str:
        # Stage (a) Step 1: constant-time API-key comparison -> HTTP 403 if invalid
        if not x_api_key or not hmac.compare_digest(x_api_key, configured_key):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing API key",
            )
        return x_api_key

    def process_event_submission(
        event: DetectionEvent,
        x_api_key: Optional[str],
    ) -> tuple[TrustDecision, list[Any]]:
        """Synchronous Fig. 7 Request Admission (Stage a) and Scoring & Decision (Stage b)."""
        verify_api_key(x_api_key)
        now_ts = time.time()

        # Stage (a) Step 2: 5-minute idempotency cache -> HTTP 409 if replayed
        idem_key = event.idempotency_key or event.event_id
        if not db.check_and_record_idempotency(idem_key, event.device_id, now_ts=now_ts):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Replayed event idempotency key within 5-minute window",
            )

        # Stage (a) Step 3: Per-camera rate limit (10 events/minute) -> HTTP 429
        if not db.check_and_record_rate_limit(event.device_id, now_ts=now_ts):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Per-camera rate limit exceeded (10 events/min)",
            )

        # Stage (a) Step 4: 60s timestamp skew window -> HTTP 400
        ev_ts = event.timestamp
        if ev_ts.tzinfo is None:
            ev_ts = ev_ts.replace(tzinfo=timezone.utc)
        if abs(now_ts - ev_ts.timestamp()) > TIMESTAMP_SKEW_SECONDS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Event timestamp outside 60s skew window",
            )

        # Stage (a) Step 5: Device lookup -> HTTP 404 if unknown
        device = db.get_device(event.device_id)
        if device is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown device: {event.device_id}",
            )

        # Stage (b): Tier 1 latest drift, Tier 2 liveness, Re-ID corroboration, Channel A, Gate
        banner_hist = db.get_banner_history(device.device_id, limit=1)
        latest_drift = float(banner_hist[0]["drift"]) if banner_hist else 0.0

        decision = score_detection_event(
            device=device,
            event=event,
            drift_override=latest_drift,
            liveness_override=event.liveness,
            now=datetime.now(timezone.utc),
        )

        # Auxiliary (iii): Collusion velocity & graph check
        if event.corroborating_devices:
            db.record_corroboration_edges(device.device_id, event.corroborating_devices, now_ts=now_ts)
        recent_edges = db.get_recent_corroboration_edges(window_seconds=3600.0, now_ts=now_ts)
        coll_report = collusion.analyze(recent_edges, now_ts=now_ts)
        decision.collusion_flagged = bool(coll_report["collusion_flagged"])
        decision.collusion_details = coll_report

        # Auxiliary (i): Adaptive decay preview over elapsed time since last verification
        if device.last_verified_at:
            lv = device.last_verified_at
            if lv.tzinfo is None:
                lv = lv.replace(tzinfo=timezone.utc)
            elapsed_h = max(0.0, (datetime.now(timezone.utc) - lv).total_seconds() / 3600.0)
            decayed, _ = apply_adaptive_decay(
                decision.t_final,
                elapsed_hours=elapsed_h,
                epss=device.epss_max,
                kev_fraction=device.kev_fraction,
            )
            decision.adaptive_decayed_score = decayed

        # Spatial distance plausibility check on corroborating cameras
        if event.corroborating_devices:
            corr_devs = [
                d_obj
                for cid in event.corroborating_devices
                if (d_obj := db.get_device(cid)) is not None
            ]
            decision.distance_analysis = evaluate_corroboration_plausibility(
                device,
                corr_devs,
                max_radius_m=device.corroboration_radius_m,
            )

        # Merkle audit ledger (+ dedicated gate_trip entry if tripped)
        return db.record_decision_and_ledger(decision)

    app.state.process_event_submission = process_event_submission

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "devices": len(db.list_devices()),
            "ledger": db.verify_ledger(),
        }

    @app.get("/api/devices")
    async def list_devices() -> list[dict[str, Any]]:
        devices = db.list_devices()
        out = []
        for d in devices:
            banner = db.get_latest_banner(d.device_id)
            out.append(
                {
                    "attributes": d.model_dump(mode="json"),
                    "latest_banner": banner.model_dump(mode="json") if banner else None,
                    "banner_history": db.get_banner_history(d.device_id, limit=10),
                }
            )
        return out

    @app.post("/api/devices", status_code=status.HTTP_201_CREATED)
    async def upsert_device(
        attrs: DeviceAttributes,
        banner: Optional[BannerFingerprint] = None,
        _: str = Depends(verify_api_key),
    ) -> dict[str, Any]:
        db.upsert_device(attrs)
        if banner is not None:
            old_b = db.get_latest_banner(attrs.device_id)
            drift_res = compute_banner_drift(old_b, banner)
            db.append_banner(attrs.device_id, banner, drift=drift_res.drift)
        return {"status": "saved", "device_id": attrs.device_id}

    @app.post("/api/devices/register", status_code=status.HTTP_201_CREATED)
    async def register_camera(
        req: CameraRegistrationRequest,
        _: str = Depends(verify_api_key),
    ) -> dict[str, Any]:
        """Register a camera with Channel A attributes, Tier 1 baseline banner, and spatial coordinates."""
        epss_max = max((c.epss for c in req.cves), default=0.0)
        kev_frac = (sum(1 for c in req.cves if c.in_kev) / len(req.cves)) if req.cves else 0.0
        attrs = DeviceAttributes(
            device_id=req.device_id,
            ip=req.ip,
            city=req.city,
            manufacturer=req.manufacturer,
            authenticated=req.authenticated,
            cves=req.cves,
            owner_known=req.owner_known,
            owner_org=req.owner_org,
            owner_type=req.owner_type,
            patch_age_days=req.patch_age_days,
            stale_patch=(req.patch_age_days > 730) if req.patch_age_days is not None else True,
            latency_ms=req.latency_ms,
            authorized_stream=req.authorized_stream,
            rtsp_url=req.rtsp_url,
            declared_resolution=req.declared_resolution or req.banner.resolution,
            epss_max=epss_max,
            kev_fraction=kev_frac,
            last_verified_at=datetime.now(timezone.utc),
            latitude=req.latitude,
            longitude=req.longitude,
            x_meters=req.x_meters,
            y_meters=req.y_meters,
            corroboration_radius_m=req.corroboration_radius_m,
        )
        db.upsert_device(attrs)

        banner = BannerFingerprint(
            product=req.banner.product,
            server=req.banner.server,
            firmware=req.banner.firmware,
            ports=sorted(set(req.banner.ports)),
            resolution=req.banner.resolution or attrs.declared_resolution,
            codec=req.banner.codec,
            collected_at=datetime.now(timezone.utc),
        )
        old_b = db.get_latest_banner(attrs.device_id)
        drift_res = compute_banner_drift(old_b, banner)
        db.append_banner(attrs.device_id, banner, drift=drift_res.drift)

        all_devs = db.list_devices()
        dist_info = compute_neighbor_distances(
            attrs, all_devs, max_radius_m=attrs.corroboration_radius_m
        )
        t_cve, ch_a_bd = compute_channel_a(attrs, k=dist_info["plausible_neighbor_count"])
        return {
            "status": "registered",
            "device": attrs.model_dump(mode="json"),
            "banner": banner.model_dump(mode="json"),
            "initial_t_cve": t_cve,
            "channel_a_breakdown": ch_a_bd,
            "distances": dist_info,
        }

    @app.get("/api/devices/{device_id}/distances")
    async def get_device_distances(
        device_id: str,
        radius_m: Optional[float] = None,
    ) -> dict[str, Any]:
        device = db.get_device(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")
        r_m = radius_m if radius_m is not None else device.corroboration_radius_m
        return compute_neighbor_distances(device, db.list_devices(), max_radius_m=r_m)

    @app.get("/api/distances/matrix")
    async def get_distance_matrix(radius_m: float = 250.0) -> dict[str, Any]:
        devices = db.list_devices()
        pairs: list[dict[str, Any]] = []
        for i in range(len(devices)):
            for j in range(i + 1, len(devices)):
                a, b = devices[i], devices[j]
                dm = compute_camera_distance_meters(a, b)
                pairs.append(
                    {
                        "camera_a": a.device_id,
                        "camera_b": b.device_id,
                        "city_a": a.city,
                        "city_b": b.city,
                        "distance_meters": dm,
                        "distance_display": format_distance(dm),
                        "within_range": dm is not None and dm <= radius_m,
                    }
                )
        return {"radius_m": radius_m, "devices": [d.model_dump(mode="json") for d in devices], "pairs": pairs}

    @app.post("/api/devices/{device_id}/analyze-video")
    async def analyze_real_video(
        device_id: str,
        req: VideoAnalysisRequest,
        api_key_hdr: str = Depends(verify_api_key),
    ) -> dict[str, Any]:
        """Run real Tier 2 liveness (pHash, Laplacian EWMA, resolution mismatch) & rule checks on uploaded frames."""
        device = db.get_device(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")
        if not req.frames:
            raise HTTPException(status_code=400, detail="At least one video frame is required")

        try:
            tracker = Tier2LivenessTracker(device=device)
        except StreamNotWhitelistedError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

        frame_stats = [
            tracker.process_frame(
                f.gray,
                declared_width=f.width,
                declared_height=f.height,
            )
            for f in req.frames
        ]
        min_liveness = min(s.liveness for s in frame_stats)
        final_stats = frame_stats[-1]

        track_objs = [
            TrackBox(
                track_id=tr.track_id,
                label=tr.label,
                x=tr.x,
                y=tr.y,
                w=tr.w,
                h=tr.h,
                dwell_seconds=tr.dwell_seconds,
                in_restricted_zone=tr.in_restricted_zone,
            )
            for tr in req.tracks
        ]
        rule_alerts = evaluate_video_rules(
            track_objs, loitering_threshold_sec=req.loitering_threshold_sec
        )
        detected_event_type = rule_alerts[0]["event_type"] if rule_alerts else "motion_activity"

        decision_out: Optional[dict[str, Any]] = None
        if req.score_event:
            ev = DetectionEvent(
                event_id=f"vid-{device_id}-{int(time.time() * 1000)}",
                device_id=device_id,
                event_type=str(detected_event_type),
                timestamp=datetime.now(timezone.utc),
                corroborating_devices=req.corroborating_devices,
                corroboration_count=req.corroboration_count,
                liveness=min_liveness,
            )
            decision, ledger_entries = process_event_submission(ev, api_key_hdr)
            decision_out = decision.model_dump(mode="json")
            await ws_manager.broadcast({"type": "decision", "decision": decision_out})
            if decision.gate_tripped:
                await ws_manager.broadcast(
                    {
                        "type": "gate_trip",
                        "event_id": decision.event_id,
                        "device_id": decision.device_id,
                        "integrity_s": decision.integrity_s,
                        "t_cve": decision.t_cve,
                        "t_final": decision.t_final,
                        "ledger_index": ledger_entries[-1].seq_idx,
                        "ledger_hash": ledger_entries[-1].entry_hash,
                    }
                )

        return {
            "device_id": device_id,
            "frame_count": len(frame_stats),
            "min_liveness": min_liveness,
            "final_liveness": final_stats.liveness,
            "freeze_detected": any(s.freeze_flag == 1 for s in frame_stats),
            "blur_detected": any(s.blur_score >= 0.5 for s in frame_stats),
            "resolution_mismatch_detected": any(s.mismatch_flag == 1 for s in frame_stats),
            "rule_alerts": rule_alerts,
            "frames": [s.model_dump(mode="json") for s in frame_stats],
            "decision": decision_out,
        }

    def process_mirror_frame_sync(
        device_id: str,
        req: MirrorFrameRequest,
        x_api_key: Optional[str],
    ) -> dict[str, Any]:
        verify_api_key(x_api_key)
        device = db.get_device(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")

        key = (req.session_id, device_id)
        tracker = app.state.mirror_trackers.get(key)
        if tracker is None:
            try:
                tracker = Tier2LivenessTracker(device=device)
            except StreamNotWhitelistedError as exc:
                raise HTTPException(status_code=403, detail=str(exc))
            app.state.mirror_trackers[key] = tracker

        frame_stat = tracker.process_frame(
            req.gray,
            declared_width=req.width,
            declared_height=req.height,
        )
        banner_hist = db.get_banner_history(device.device_id, limit=1)
        latest_drift = float(banner_hist[0]["drift"]) if banner_hist else 0.0
        preview = score_detection_event(
            device=device,
            event=DetectionEvent(
                event_id=f"mirror-{device_id}-{frame_stat.frame_index}",
                device_id=device_id,
                corroboration_count=req.corroboration_count,
                liveness=frame_stat.liveness,
            ),
            drift_override=latest_drift,
            liveness_override=frame_stat.liveness,
            now=datetime.now(timezone.utc),
        )
        return {
            "device_id": device_id,
            "session_id": req.session_id,
            "frame_stats": frame_stat.model_dump(mode="json"),
            "preview_decision": {
                "t_cve": preview.t_cve,
                "drift": preview.drift,
                "liveness": preview.liveness,
                "integrity_s": preview.integrity_s,
                "gate_multiplier": preview.gate_multiplier,
                "gate_tripped": preview.gate_tripped,
                "t_final": preview.t_final,
                "tier": preview.tier.value,
                "dispatch_action": preview.dispatch_action.value,
            },
        }

    app.state.process_mirror_frame_sync = process_mirror_frame_sync

    @app.post("/api/devices/{device_id}/mirror-frame")
    async def mirror_frame_step(
        device_id: str,
        req: MirrorFrameRequest,
        api_key_hdr: str = Depends(verify_api_key),
    ) -> dict[str, Any]:
        """Real-time single-frame Tier 2 + Gate inspection for the See-Through Mirror overlay."""
        return process_mirror_frame_sync(device_id, req, api_key_hdr)

    @app.post("/api/devices/{device_id}/mirror-reset")
    async def mirror_reset(
        device_id: str,
        req: MirrorResetRequest,
        _: str = Depends(verify_api_key),
    ) -> dict[str, str]:
        app.state.mirror_trackers.pop((req.session_id, device_id), None)
        return {"status": "reset", "device_id": device_id, "session_id": req.session_id}

    @app.post("/api/devices/{device_id}/banner")
    async def update_device_banner(
        device_id: str,
        req: BannerUpdateRequest,
        _: str = Depends(verify_api_key),
    ) -> dict[str, Any]:
        device = db.get_device(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")
        old_banner = db.get_latest_banner(device_id)
        new_banner = BannerFingerprint(
            product=req.product,
            server=req.server,
            firmware=req.firmware,
            ports=sorted(set(req.ports)),
            resolution=req.resolution,
            codec=req.codec,
            collected_at=datetime.now(timezone.utc),
        )
        breakdown = compute_banner_drift(old_banner, new_banner)
        db.append_banner(device_id, new_banner, drift=breakdown.drift)
        return {
            "device_id": device_id,
            "drift": breakdown.drift,
            "breakdown": breakdown.model_dump(mode="json"),
            "new_banner": new_banner.model_dump(mode="json"),
        }

    @app.post("/api/devices/{device_id}/tier2-simulate")
    async def simulate_tier2(
        device_id: str,
        req: Tier2SimRequest,
        _: str = Depends(verify_api_key),
    ) -> dict[str, Any]:
        device = db.get_device(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail=f"Unknown device: {device_id}")
        try:
            frames = run_tier2_simulation(
                device=device,
                mode=req.mode,
                num_frames=req.num_frames,
                actual_width=req.actual_width,
                actual_height=req.actual_height,
            )
        except StreamNotWhitelistedError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        last = frames[-1]
        return {
            "device_id": device_id,
            "mode": req.mode,
            "frame_count": len(frames),
            "final_liveness": last.liveness,
            "final_stats": last.model_dump(mode="json"),
            "frames": [f.model_dump(mode="json") for f in frames],
        }

    @app.post("/api/events/score", response_model=TrustDecision)
    async def submit_detection_event(
        event: DetectionEvent,
        api_key_hdr: str = Depends(verify_api_key),
    ) -> TrustDecision:
        """Execute Fig. 7 Request Admission (Stage a) and Scoring & Decision (Stage b)."""
        decision, ledger_entries = process_event_submission(event, api_key_hdr)

        # WebSocket broadcast: decision + dedicated gate_trip event if tripped
        await ws_manager.broadcast(
            {
                "type": "decision",
                "decision": decision.model_dump(mode="json"),
            }
        )
        if decision.gate_tripped:
            await ws_manager.broadcast(
                {
                    "type": "gate_trip",
                    "event_id": decision.event_id,
                    "device_id": decision.device_id,
                    "integrity_s": decision.integrity_s,
                    "t_cve": decision.t_cve,
                    "t_final": decision.t_final,
                    "ledger_index": ledger_entries[-1].seq_idx,
                    "ledger_hash": ledger_entries[-1].entry_hash,
                }
            )

        return decision

    @app.get("/api/decisions")
    async def list_decisions(limit: int = 50) -> list[dict[str, Any]]:
        return db.get_decisions(limit=limit)

    @app.get("/api/ledger")
    async def get_ledger(limit: int = 200) -> dict[str, Any]:
        entries = db.get_ledger_entries(limit=limit)
        verification = db.verify_ledger()
        return {
            "verification": verification,
            "entries": [
                {
                    "seq_idx": e.seq_idx,
                    "entry_type": e.entry_type,
                    "event_id": e.event_id,
                    "device_id": e.device_id,
                    "prev_hash": e.prev_hash,
                    "entry_hash": e.entry_hash,
                    "payload": e.payload,
                    "created_at": e.created_at,
                }
                for e in entries
            ],
        }

    @app.post("/api/auxiliary/cold-start")
    async def cold_start_prior(req: ColdStartRequest) -> dict[str, Any]:
        peers = []
        recent = {d["device_id"]: d["t_final"] for d in db.get_decisions(limit=200)}
        for dev in db.list_devices():
            banner = db.get_latest_banner(dev.device_id)
            score = recent.get(dev.device_id, 85.0 if dev.authenticated and not dev.cves else 40.0)
            peers.append((dev, banner, score))

        target = DeviceAttributes(device_id=req.device_id, manufacturer=req.manufacturer)
        target_banner = BannerFingerprint(ports=req.ports)
        return estimate_cold_start_prior(target, target_banner, peers)

    @app.get("/api/auxiliary/collusion")
    async def get_collusion_status() -> dict[str, Any]:
        edges = db.get_recent_corroboration_edges(window_seconds=3600.0)
        return collusion.analyze(edges)

    @app.post("/api/auxiliary/decay-preview")
    async def preview_adaptive_decay(req: DecayPreviewRequest) -> dict[str, Any]:
        half_life = compute_adaptive_half_life(epss=req.epss, kev_fraction=req.kev_fraction)
        decayed, _ = apply_adaptive_decay(
            req.initial_score,
            elapsed_hours=req.elapsed_hours,
            epss=req.epss,
            kev_fraction=req.kev_fraction,
        )
        curve = [
            {
                "hours": h,
                "score": apply_adaptive_decay(
                    req.initial_score, elapsed_hours=h, epss=req.epss, kev_fraction=req.kev_fraction
                )[0],
            }
            for h in range(0, 73, 6)
        ]
        return {"half_life_hours": half_life, "decayed_score": decayed, "curve": curve}

    @app.post("/api/auxiliary/collusion-test")
    async def test_collusion_graph(req: CollusionTestRequest) -> dict[str, Any]:
        return collusion.analyze(req.edges)

    @app.get("/api/paper/results")
    async def get_paper_results() -> dict[str, Any]:
        from paper.scripts.compute_results import run_all_evaluations

        return run_all_evaluations(write_markdown=False)

    @app.post("/api/osint/enrich")
    async def enrich_live_osint(req: LiveOSINTLookupRequest) -> dict[str, Any]:
        """Run passive WHOIS/RDAP, NVD/EPSS/CISA KEV, and optional Shodan enrichment (24h cached)."""
        out: dict[str, Any] = {}
        if req.ip:
            out["whois"] = enricher.lookup_ip_whois(req.ip.strip())
            out["shodan"] = enricher.lookup_shodan_host(req.ip.strip(), api_key=req.shodan_api_key)
        if req.cve_id:
            out["cve"] = enricher.lookup_cve_nvd_epss_kev(req.cve_id.strip())
        return out

    @app.websocket("/ws/events")
    async def websocket_events(ws: WebSocket) -> None:
        await ws_manager.connect(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            ws_manager.disconnect(ws)

    frontend_dir = Path(__file__).resolve().parent.parent / "frontend"
    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/", response_class=HTMLResponse)
        async def serve_dashboard() -> FileResponse:
            return FileResponse(str(frontend_dir / "index.html"))

    return app

