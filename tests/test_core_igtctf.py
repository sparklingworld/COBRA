"""Tests for Channel A (Eq. 1), Tier 1 Drift (Eq. 2 / Fig. 4), Tier 2 Liveness (Eq. 3-4), and Gate Properties (Prop. 1-5)."""

from __future__ import annotations

import pytest

from cobra_igdctf.channel_a import compute_channel_a
from cobra_igdctf.gate import compute_gate_multiplier, compute_integrity_s, score_detection_event
from cobra_igdctf.models import BannerFingerprint, CVEInfo, DetectionEvent, DeviceAttributes, TrustTier
from cobra_igdctf.tier1_drift import compute_banner_drift, parse_banner
from cobra_igdctf.tier2_liveness import StreamNotWhitelistedError, Tier2LivenessTracker
from cobra_igdctf.video_worker import evaluate_video_rules, generate_textured_frame, TrackBox


def test_fig1_and_fig4_worked_decoy_example():
    """Fig. 1 & Fig. 4: Clean Channel A (T_cve=100) + 4-field decoy swap -> Drift=0.85, s=0.15, T_final=30."""
    dev = DeviceAttributes(
        device_id="eval-123",
        authenticated=True,
        cves=[],
        owner_known=True,
        stale_patch=False,
    )
    old_b = BannerFingerprint(
        product="ds-2cd2042wd-i",
        server="hikvision-webs",
        firmware="v5.5.80",
        ports=[80, 554, 8000],
        resolution="1080p",
        codec="H.264",
    )
    new_b = BannerFingerprint(
        product="ds-2cd2042wd-i",
        server="micro_httpd",
        firmware="v1.0",
        ports=[8080],
        resolution="480p",
        codec="H.264",
    )
    drift_res = compute_banner_drift(old_b, new_b)
    assert drift_res.drift == pytest.approx(0.85, abs=1e-6)

    ev = DetectionEvent(event_id="evt-decoy", device_id="eval-123", corroboration_count=2)
    dec = score_detection_event(dev, ev, old_banner=old_b, new_banner=new_b)
    assert dec.t_cve == 100.0
    assert dec.integrity_s == pytest.approx(0.15, abs=1e-6)
    assert dec.gate_multiplier == pytest.approx(0.30, abs=1e-6)
    assert dec.t_final == 30.0
    assert dec.tier == TrustTier.LOW
    assert dec.gate_tripped is True


def test_channel_a_unauthenticated_cap_and_cve_classes():
    unauth = DeviceAttributes(device_id="u1", authenticated=False, cves=[], owner_known=True, stale_patch=False)
    score, _ = compute_channel_a(unauth, k=2)
    assert score == 49.0  # U = 49 critical gate

    rce_dev = DeviceAttributes(
        device_id="rce1",
        authenticated=True,
        cves=[CVEInfo(cve_id="CVE-1", vuln_class="rce")],
        owner_known=True,
        stale_patch=False,
    )
    score_rce, bd = compute_channel_a(rce_dev, k=1)
    assert bd["delta_cve"] == 30.0
    assert score_rce == 70.0


def test_prop1_non_compensation_and_prop3_single_field_tolerance():
    """Prop. 1: s <= theta_low => T_final <= 30. Prop. 3: single field drift <= 0.25 => s >= 0.75, G >= 0.80."""
    dev = DeviceAttributes(device_id="d1", authenticated=True, cves=[], owner_known=True, stale_patch=False)
    ev = DetectionEvent(event_id="e1", device_id="d1", corroboration_count=2)

    # Non-compensation at s = 0.45
    dec_low = score_detection_event(dev, ev, drift_override=0.55)
    assert dec_low.integrity_s == pytest.approx(0.45)
    assert dec_low.t_final <= 30.0

    # Single-field firmware bump (w=0.25) with clean Tier 2
    old_b = BannerFingerprint(product="p", server="s", firmware="v1", ports=[80], resolution="1080p", codec="H.264")
    new_b = BannerFingerprint(product="p", server="s", firmware="v2", ports=[80], resolution="1080p", codec="H.264")
    dec_single = score_detection_event(dev, ev, old_banner=old_b, new_banner=new_b)
    assert dec_single.drift == pytest.approx(0.25)
    assert dec_single.integrity_s == pytest.approx(0.75)
    assert dec_single.gate_multiplier >= 0.80
    assert dec_single.t_final >= 80.0
    assert dec_single.tier == TrustTier.HIGH


def test_prop4_bounded_sensitivity_lipschitz():
    """Prop. 4: |Delta T_final| <= 2 * T_cve * |Delta s|."""
    t_cve = 90.0
    for s1 in [0.1, 0.45, 0.55, 0.72, 0.83]:
        for s2 in [0.2, 0.50, 0.65, 0.85, 0.95]:
            dt = abs(t_cve * compute_gate_multiplier(s1) - t_cve * compute_gate_multiplier(s2))
            assert dt <= 2.0 * t_cve * abs(s1 - s2) + 1e-6


def test_tier2_whitelist_and_detectors():
    non_auth = DeviceAttributes(device_id="unauth-stream", authorized_stream=False)
    with pytest.raises(StreamNotWhitelistedError):
        Tier2LivenessTracker(device=non_auth)

    auth_dev = DeviceAttributes(device_id="auth-stream", authorized_stream=True, declared_resolution="1080p")

    # Freeze detection after 25 consecutive identical frames
    freeze_tracker = Tier2LivenessTracker(device=auth_dev)
    for t in range(27):
        st = freeze_tracker.process_frame(generate_textured_frame(40, 40, t, mode="freeze"), 1920, 1080)
    assert st.freeze_flag == 1
    assert st.liveness == 0.0

    # Blur detection
    blur_tracker = Tier2LivenessTracker(device=auth_dev)
    for t in range(20):
        st_blur = blur_tracker.process_frame(generate_textured_frame(40, 40, t, mode="blur"), 1920, 1080)
    assert st_blur.blur_score > 0.8
    assert st_blur.liveness <= 0.5

    # Resolution mismatch (640x480 for declared 1080p)
    mm_tracker = Tier2LivenessTracker(device=auth_dev)
    st_mm = mm_tracker.process_frame(generate_textured_frame(40, 40, 0, mode="live"), 640, 480)
    assert st_mm.mismatch_flag == 1
    assert st_mm.liveness == 0.5


def test_banner_parser_and_video_rules():
    parsed = parse_banner("Product: ds-2cd2042wd-i; Server: hikvision-webs; Firmware: v5.5.80; Ports: 80, 554, 8000; 1080p H.264")
    assert parsed.product == "ds-2cd2042wd-i"
    assert parsed.server == "hikvision-webs"
    assert parsed.firmware == "v5.5.80"
    assert parsed.ports == [80, 554, 8000]
    assert parsed.resolution == "1080p"
    assert parsed.codec == "H.264"

    alerts = evaluate_video_rules([
        TrackBox(track_id=1, label="person", x=10, y=10, w=30, h=60, dwell_seconds=20.0, in_restricted_zone=False),
        TrackBox(track_id=2, label="person", x=50, y=50, w=25, h=55, dwell_seconds=2.0, in_restricted_zone=True),
    ])
    assert [a["event_type"] for a in alerts] == ["loitering", "perimeter_breach"]

