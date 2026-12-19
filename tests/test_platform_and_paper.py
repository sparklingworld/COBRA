"""Tests for Merkle ledger, auxiliary modules, FastAPI admission controls, and paper reproducibility."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException

from cobra_igdctf.api import MirrorFrameRequest, create_app
from cobra_igdctf.auxiliary.adaptive_decay import apply_adaptive_decay, compute_adaptive_half_life
from cobra_igdctf.auxiliary.cold_start import estimate_cold_start_prior
from cobra_igdctf.auxiliary.collusion import CollusionAnalyzer
from cobra_igdctf.ledger import InMemoryMerkleLedger
from cobra_igdctf.models import BannerFingerprint, DetectionEvent, DeviceAttributes
from cobra_igdctf.spatial import (
    compute_camera_distance_meters,
    compute_neighbor_distances,
    evaluate_corroboration_plausibility,
)
from cobra_igdctf.tier2_liveness import StreamNotWhitelistedError, Tier2LivenessTracker
from cobra_igdctf.video_worker import TrackBox, evaluate_video_rules, generate_textured_frame
from paper.scripts.compute_results import run_all_evaluations


def test_merkle_ledger_and_tamper_detection():
    ledger = InMemoryMerkleLedger()
    ledger.append("decision", "e1", "cam-1", {"t_final": 95.0})
    ledger.append("gate_trip", "e2", "cam-1", {"t_final": 30.0, "integrity_s": 0.15})
    ok, _ = ledger.verify()
    assert ok is True

    # Tamper payload -> verification fails
    ledger.entries[0].payload["t_final"] = 100.0
    ok_after, _ = ledger.verify()
    assert ok_after is False


def test_auxiliary_modules():
    # (i) Adaptive decay floored at 6h
    assert compute_adaptive_half_life(0.0, 0.0) == 48.0
    assert compute_adaptive_half_life(1.0, 1.0) == 13.7143
    assert compute_adaptive_half_life(10.0, 10.0) >= 6.0  # EPSS/KEV clamped to [0, 1], floored at 6h
    decayed, hl = apply_adaptive_decay(100.0, elapsed_hours=48.0, epss=0.0, kev_fraction=0.0)
    assert hl == 48.0
    assert decayed == 50.0

    # (ii) Cold start clamped to [0.2, 0.8]
    peers = [
        (DeviceAttributes(device_id="p1", manufacturer="Hikvision"), BannerFingerprint(ports=[80, 554]), 95.0),
        (DeviceAttributes(device_id="p2", manufacturer="Hikvision"), BannerFingerprint(ports=[80, 554, 8000]), 98.0),
    ]
    cs = estimate_cold_start_prior(
        DeviceAttributes(device_id="new-1", manufacturer="Hikvision"),
        BannerFingerprint(ports=[80, 554]),
        peers,
    )
    assert cs["prior"] == 0.8  # clamped at upper bound 0.8

    # (iii) Collusion velocity > 5/hr and cycle component >= 4 nodes
    analyzer = CollusionAnalyzer(use_gcn=True)
    edges = [
        ("c1", "c2", 1000.0),
        ("c2", "c3", 1001.0),
        ("c3", "c4", 1002.0),
        ("c4", "c1", 1003.0),
    ] + [("c1", "c2", 1010.0 + i) for i in range(6)]
    res = analyzer.analyze(edges, now_ts=1200.0)
    assert res["collusion_flagged"] is True
    assert len(res["velocity_violations"]) >= 1
    assert len(res["collusive_components"]) == 1
    assert res["gcn_node_scores"]["c1"] > 0.5


def test_api_stage_a_admission_and_threat_a4(tmp_path: Path):
    """Covers the API-layer attack scenarios (403, 409, 429, 400, 404) & Threat A4 attribute spoofing."""
    db_file = tmp_path / "test_cobra.db"
    app = create_app(db_path=db_file, api_key="secret-key", seed_demo_data=True)
    submit = app.state.process_event_submission
    try:
        now_dt = datetime.now(timezone.utc)

        # 1. Invalid API key -> 403
        with pytest.raises(HTTPException) as exc403:
            submit(DetectionEvent(event_id="e403", device_id="cam-blr-001", timestamp=now_dt), "wrong")
        assert exc403.value.status_code == 403

        # 2. Stale timestamp (> 60s skew) -> 400
        stale_dt = now_dt - timedelta(seconds=120)
        with pytest.raises(HTTPException) as exc400:
            submit(DetectionEvent(event_id="e400", device_id="cam-blr-001", timestamp=stale_dt), "secret-key")
        assert exc400.value.status_code == 400

        # 3. Unknown device -> 404
        with pytest.raises(HTTPException) as exc404:
            submit(DetectionEvent(event_id="e404", device_id="non-existent", timestamp=now_dt), "secret-key")
        assert exc404.value.status_code == 404

        # 4. Valid event + Threat A4 spoofing test on cam-mum-001 (unauthenticated + CVE in DB)
        dec_a4, _ = submit(
            DetectionEvent(
                event_id="evt-a4",
                device_id="cam-mum-001",
                timestamp=now_dt,
                corroboration_count=2,
                claimed_attributes={"authenticated": True, "cves": [], "owner_known": True},
            ),
            "secret-key",
        )
        assert dec_a4.t_cve <= 49.0  # DB attributes enforced, claimed_attributes ignored!
        assert dec_a4.tier.value == "low"

        # 5. Replay same idempotency_key / event_id -> 409
        with pytest.raises(HTTPException) as exc409:
            submit(DetectionEvent(event_id="evt-a4", device_id="cam-mum-001", timestamp=now_dt), "secret-key")
        assert exc409.value.status_code == 409

        # 6. Rate flood (> 10 events/minute for same camera) -> 429
        for i in range(10):
            dec_ok, _ = submit(
                DetectionEvent(event_id=f"flood-{i}", device_id="cam-blr-002", timestamp=now_dt),
                "secret-key",
            )
            assert dec_ok.t_final >= 50.0
        with pytest.raises(HTTPException) as exc429:
            submit(DetectionEvent(event_id="flood-over", device_id="cam-blr-002", timestamp=now_dt), "secret-key")
        assert exc429.value.status_code == 429

        # 7. Ledger integrity check
        ver = app.state.db.verify_ledger()
        assert ver["valid"] is True
        assert ver["count"] >= 11
    finally:
        app.state.db.close()


def test_paper_reproducibility_metrics():
    res = run_all_evaluations(write_markdown=False)
    by_model = {m["model"]: m for m in res["main_comparison"]}

    ig = by_model["IG-DCTF"]
    assert ig["tp"] == 60
    assert ig["fp"] == 0
    assert ig["tn"] == 57
    assert ig["fn"] == 3
    assert ig["f1"] == 0.976
    assert ig["recall"] == 0.952
    assert ig["accuracy"] == 0.975

    adv = by_model["Advanced (Channel A)"]
    assert adv["tp"] == 43
    assert adv["fn"] == 20
    assert adv["f1"] == 0.811

    assert res["mcnemar"]["ig_only_correct"] == 17
    assert res["mcnemar"]["adv_only_correct"] == 0
    assert res["mcnemar"]["p_value"] < 1e-4

    assert res["threshold_sweep"]["min_f1"] == 0.976
    assert res["threshold_sweep"]["max_f1"] == 0.976


def test_spatial_camera_distance_and_corroboration_check(tmp_path: Path):
    cam_a = DeviceAttributes(device_id="blr-1", latitude=12.9716, longitude=77.5946, corroboration_radius_m=250.0)
    cam_b = DeviceAttributes(device_id="blr-2", latitude=12.9724, longitude=77.5952, corroboration_radius_m=250.0)
    cam_far = DeviceAttributes(device_id="mum-1", latitude=19.0760, longitude=72.8777, corroboration_radius_m=250.0)

    d_near = compute_camera_distance_meters(cam_a, cam_b)
    d_far = compute_camera_distance_meters(cam_a, cam_far)
    assert d_near is not None and 50.0 < d_near < 200.0
    assert d_far is not None and d_far > 800_000.0

    # Local (x, y) fallback
    loc_1 = DeviceAttributes(device_id="l1", x_meters=0.0, y_meters=0.0)
    loc_2 = DeviceAttributes(device_id="l2", x_meters=30.0, y_meters=40.0)
    assert compute_camera_distance_meters(loc_1, loc_2) == 50.0

    neigh = compute_neighbor_distances(cam_a, [cam_a, cam_b, cam_far], max_radius_m=250.0)
    assert neigh["plausible_neighbor_count"] == 1

    plaus = evaluate_corroboration_plausibility(cam_a, [cam_b, cam_far], max_radius_m=250.0)
    assert plaus["valid_k"] == 1
    assert plaus["distance_anomaly_flagged"] is True
    assert plaus["implausible_corroborators"][0]["device_id"] == "mum-1"

    # Integration with process_event_submission
    db_file = tmp_path / "spatial.db"
    app = create_app(db_path=db_file, api_key="k", seed_demo_data=True)
    try:
        dec, _ = app.state.process_event_submission(
            DetectionEvent(
                event_id="evt-dist",
                device_id="cam-blr-001",
                timestamp=datetime.now(timezone.utc),
                corroborating_devices=["cam-blr-002", "cam-mum-002"],
            ),
            "k",
        )
        assert dec.distance_analysis is not None
        assert dec.distance_analysis["distance_anomaly_flagged"] is True
        assert dec.distance_analysis["valid_k"] == 1
    finally:
        app.state.db.close()


def test_real_video_frame_pipeline_and_whitelist():
    unauth = DeviceAttributes(device_id="no-wl", authorized_stream=False)
    try:
        Tier2LivenessTracker(device=unauth)
        assert False, "Expected StreamNotWhitelistedError"
    except StreamNotWhitelistedError:
        pass

    auth_cam = DeviceAttributes(device_id="wl-cam", authorized_stream=True, declared_resolution="1080p")
    tracker = Tier2LivenessTracker(device=auth_cam)
    stats = [
        tracker.process_frame(generate_textured_frame(48, 48, t, mode="live"), 1920, 1080)
        for t in range(15)
    ]
    assert min(s.liveness for s in stats) == 1.0
    alerts = evaluate_video_rules(
        [TrackBox(track_id=1, label="person", x=10, y=10, w=30, h=60, dwell_seconds=18.0, in_restricted_zone=True)]
    )
    assert alerts[0]["event_type"] == "perimeter_breach"


def test_mirror_frame_streaming_detection(tmp_path: Path):
    db_file = tmp_path / "mirror.db"
    app = create_app(db_path=db_file, api_key="k", seed_demo_data=True)
    mirror_step = app.state.process_mirror_frame_sync
    try:
        live_f = generate_textured_frame(48, 48, 0, mode="live")

        # 1. Non-whitelisted camera blocked with HTTP 403
        with pytest.raises(HTTPException) as exc403:
            mirror_step("cam-mum-001", MirrorFrameRequest(session_id="s1", width=1920, height=1080, gray=live_f), "k")
        assert exc403.value.status_code == 403

        # 2. Normal moving frames -> L = 1.0, T_final >= 80
        res_ok = mirror_step("cam-blr-001", MirrorFrameRequest(session_id="s1", width=1920, height=1080, gray=live_f), "k")
        assert res_ok["frame_stats"]["liveness"] == 1.0
        assert res_ok["preview_decision"]["t_final"] >= 80.0

        # 3. Downscale mismatch (640x480 on 1080p declared) -> m_t = 1, L = 0.5, gate tripped <= 30
        res_mm = mirror_step("cam-blr-001", MirrorFrameRequest(session_id="s1", width=640, height=480, gray=live_f), "k")
        assert res_mm["frame_stats"]["mismatch_flag"] == 1
        assert res_mm["frame_stats"]["liveness"] == 0.5
        assert res_mm["preview_decision"]["gate_tripped"] is False or res_mm["preview_decision"]["t_final"] <= 30.0
        assert res_mm["preview_decision"]["t_final"] <= 30.0

        # 4. Freeze attack (26 identical frames) -> F_t = 1, L = 0.0, T_final = 30.0
        frozen = generate_textured_frame(48, 48, 0, mode="freeze")
        res_fr = None
        for _ in range(26):
            res_fr = mirror_step("cam-blr-001", MirrorFrameRequest(session_id="s2", width=1920, height=1080, gray=frozen), "k")
        assert res_fr["frame_stats"]["freeze_flag"] == 1
        assert res_fr["frame_stats"]["liveness"] == 0.0
        assert res_fr["preview_decision"]["gate_tripped"] is True
        assert res_fr["preview_decision"]["t_final"] == 30.0
    finally:
        app.state.db.close()


