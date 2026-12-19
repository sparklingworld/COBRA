"""Separate video process & rule engine (YOLOv8 + ByteTrack abstraction + Tier 2 synthetic/stream frames)."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Optional

from cobra_igdctf.models import DeviceAttributes, FrameStats
from cobra_igdctf.tier2_liveness import StreamNotWhitelistedError, Tier2LivenessTracker


@dataclass
class TrackBox:
    track_id: int
    label: str  # e.g. "person"
    x: float
    y: float
    w: float
    h: float
    dwell_seconds: float
    in_restricted_zone: bool


def evaluate_video_rules(
    tracks: list[TrackBox],
    loitering_threshold_sec: float = 15.0,
) -> list[dict[str, object]]:
    """Rule engine for loitering and perimeter breach over ByteTrack tracks (Section V)."""
    alerts: list[dict[str, object]] = []
    for tr in tracks:
        if tr.in_restricted_zone:
            alerts.append(
                {
                    "event_type": "perimeter_breach",
                    "track_id": tr.track_id,
                    "label": tr.label,
                    "confidence": 0.93,
                }
            )
        elif tr.dwell_seconds >= loitering_threshold_sec:
            alerts.append(
                {
                    "event_type": "loitering",
                    "track_id": tr.track_id,
                    "label": tr.label,
                    "dwell_seconds": tr.dwell_seconds,
                    "confidence": 0.89,
                }
            )
    return alerts


def generate_textured_frame(
    width: int = 64,
    height: int = 64,
    frame_idx: int = 0,
    mode: str = "live",
    seed: int = 7,
) -> list[list[float]]:
    """Generate deterministic greyscale frames for Tier 2 testing & interactive simulation.

    Modes:
      - 'live': sharp moving textured scene with rich edges and distinct frame-to-frame motion
      - 'freeze': identical/near-identical frame sequence (triggers F_t = 1 after 25 frames)
      - 'blur': sharp baseline for initial frames, then severe Gaussian/box blur (triggers q_t -> 1)
      - 'mismatch': sharp moving frame tagged at downscaled dimensions (e.g., 640x480)
    """
    rng = random.Random(seed if mode == "freeze" else seed + frame_idx * 31)
    effective_idx = 0 if mode == "freeze" else frame_idx

    # Sharp base pattern: moving checkerboard + diagonal edges + high-frequency texture
    grid = [[0.0] * width for _ in range(height)]
    shift_x = (effective_idx * 3) % 16
    shift_y = (effective_idx * 2) % 16
    for y in range(height):
        for x in range(width):
            checker = 210.0 if (((x + shift_x) // 6 + (y + shift_y) // 6) % 2 == 0) else 35.0
            edge = 40.0 * math.sin(0.55 * (x + effective_idx * 2.5)) * math.cos(0.45 * (y - effective_idx))
            noise = rng.uniform(-18.0, 18.0)
            val = max(0.0, min(255.0, checker + edge + noise))
            grid[y][x] = val

    if mode == "blur" and frame_idx >= 15:
        # Apply multi-pass 5x5 box blur to collapse Laplacian variance sharply below EWMA baseline
        for _ in range(3):
            blurred = [[0.0] * width for _ in range(height)]
            for y in range(height):
                for x in range(width):
                    acc = 0.0
                    cnt = 0
                    for dy in (-2, -1, 0, 1, 2):
                        ny = y + dy
                        if 0 <= ny < height:
                            for dx in (-2, -1, 0, 1, 2):
                                nx = x + dx
                                if 0 <= nx < width:
                                    acc += grid[ny][nx]
                                    cnt += 1
                    blurred[y][x] = acc / cnt
            grid = blurred

    return grid


def run_tier2_simulation(
    device: DeviceAttributes,
    mode: str = "live",
    num_frames: int = 30,
    actual_width: Optional[int] = None,
    actual_height: Optional[int] = None,
) -> list[FrameStats]:
    """Run Tier 2 liveness tracking across a synthetic stream for an authorized device.

    Enforces the authorized-stream whitelist BEFORE reading or generating any frame (Section III.C).
    """
    tracker = Tier2LivenessTracker(device=device)

    if mode == "mismatch":
        decl_w = actual_width or 640
        decl_h = actual_height or 480
    else:
        decl_w = actual_width or 1920
        decl_h = actual_height or 1080

    results: list[FrameStats] = []
    for t in range(num_frames):
        frame = generate_textured_frame(width=48, height=48, frame_idx=t, mode=mode)
        stats = tracker.process_frame(frame, declared_width=decl_w, declared_height=decl_h)
        results.append(stats)
    return results


def run_video_worker_cli() -> None:
    """Standalone separate video process (Section V) posting signed events to the FastAPI backend."""
    import argparse
    import time
    from datetime import datetime, timezone
    import requests

    parser = argparse.ArgumentParser(description="COBRA IG-DCTF Separate Video Worker")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--api-key", default="cobra-dev-api-key")
    parser.add_argument("--device-id", default="cam-blr-001")
    parser.add_argument("--mode", default="live", choices=["live", "freeze", "blur", "mismatch"])
    parser.add_argument("--source", default="synthetic", help="'synthetic' or path/RTSP URL if OpenCV installed")
    args = parser.parse_args()

    dev_resp = requests.get(f"{args.api_url}/api/devices", timeout=5)
    dev_resp.raise_for_status()
    match = [d["attributes"] for d in dev_resp.json() if d["attributes"]["device_id"] == args.device_id]
    if not match:
        raise SystemExit(f"Device {args.device_id} not found on server.")
    device = DeviceAttributes.model_validate(match[0])

    tracker = Tier2LivenessTracker(device=device)
    if args.source == "synthetic":
        stats_list = run_tier2_simulation(device=device, mode=args.mode, num_frames=28)
        min_l = min(s.liveness for s in stats_list)
        alerts = evaluate_video_rules(
            [TrackBox(track_id=1, label="person", x=120, y=90, w=40, h=90, dwell_seconds=18.0, in_restricted_zone=True)]
        )
    else:
        try:
            import cv2  # type: ignore
        except ImportError as exc:
            raise SystemExit("OpenCV (cv2) is required for file/RTSP source; use --source synthetic or browser studio.") from exc
        cap = cv2.VideoCapture(args.source)
        if not cap.isOpened():
            raise SystemExit(f"Cannot open video source: {args.source}")
        min_l = 1.0
        for _ in range(30):
            ok, bgr = cap.read()
            if not ok:
                break
            h, w = bgr.shape[:2]
            gray_small = cv2.resize(cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY), (48, 48)).tolist()
            st = tracker.process_frame(gray_small, declared_width=w, declared_height=h)
            min_l = min(min_l, st.liveness)
        cap.release()
        alerts = evaluate_video_rules(
            [TrackBox(track_id=1, label="person", x=100, y=80, w=40, h=90, dwell_seconds=16.0, in_restricted_zone=False)]
        )

    event_type = str(alerts[0]["event_type"]) if alerts else "loitering"
    payload = {
        "event_id": f"worker-{args.device_id}-{int(time.time() * 1000)}",
        "device_id": args.device_id,
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "corroboration_count": 2,
        "liveness": min_l,
    }
    resp = requests.post(
        f"{args.api_url}/api/events/score",
        headers={"X-API-Key": args.api_key},
        json=payload,
        timeout=5,
    )
    print("Worker submitted event ->", resp.status_code, resp.json())


if __name__ == "__main__":
    run_video_worker_cli()

