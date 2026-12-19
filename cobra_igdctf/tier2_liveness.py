"""Channel B, Tier 2: Frame Liveness tracker (Section IV.C, Eq. 3 & 4)."""

from __future__ import annotations

import math
from typing import Optional, Sequence

from cobra_igdctf.config import (
    FREEZE_CONSECUTIVE_FRAMES,
    PHASH_DCT_LOW_FREQ,
    PHASH_HAMMING_FREEZE_MAX,
    PHASH_IMAGE_SIZE,
    SHARPNESS_EWMA_ALPHA,
    SHARPNESS_MIN_BASELINE,
    TIER2_WEIGHTS,
)
from cobra_igdctf.models import DeviceAttributes, FrameStats
from cobra_igdctf.tier1_drift import parse_resolution


class StreamNotWhitelistedError(PermissionError):
    """Raised before reading any frame when the RTSP/video source is not authorized (Section III.C)."""


# Precompute 8x32 Type-II DCT basis matrix for fast 64-bit pHash computation
_DCT_BASIS: list[list[float]] = [
    [
        math.cos(math.pi * (2 * x + 1) * u / (2.0 * PHASH_IMAGE_SIZE))
        for x in range(PHASH_IMAGE_SIZE)
    ]
    for u in range(PHASH_DCT_LOW_FREQ)
]


def _downsample_gray(gray: Sequence[Sequence[float]], target_w: int, target_h: int) -> list[list[float]]:
    src_h = len(gray)
    src_w = len(gray[0]) if src_h > 0 else 0
    if src_h == 0 or src_w == 0:
        return [[0.0] * target_w for _ in range(target_h)]
    if src_h == target_h and src_w == target_w:
        return [[float(v) for v in row] for row in gray]

    out: list[list[float]] = []
    for ty in range(target_h):
        y0 = int(ty * src_h / target_h)
        y1 = max(y0 + 1, int((ty + 1) * src_h / target_h))
        row_out: list[float] = []
        for tx in range(target_w):
            x0 = int(tx * src_w / target_w)
            x1 = max(x0 + 1, int((tx + 1) * src_w / target_w))
            total = 0.0
            count = 0
            for y in range(y0, min(y1, src_h)):
                src_row = gray[y]
                for x in range(x0, min(x1, src_w)):
                    total += src_row[x]
                    count += 1
            row_out.append(total / count if count else 0.0)
        out.append(row_out)
    return out


def compute_phash64(gray: Sequence[Sequence[float]]) -> int:
    """Compute 64-bit perceptual hash from the 8x8 low-frequency DCT block of a 32x32 grey image."""
    img32 = _downsample_gray(gray, PHASH_IMAGE_SIZE, PHASH_IMAGE_SIZE)

    # Separable 2D DCT: first transform rows into 32 x 8 intermediate, then columns into 8 x 8
    temp = [[0.0] * PHASH_DCT_LOW_FREQ for _ in range(PHASH_IMAGE_SIZE)]
    for y in range(PHASH_IMAGE_SIZE):
        row = img32[y]
        for v in range(PHASH_DCT_LOW_FREQ):
            bv = _DCT_BASIS[v]
            temp[y][v] = sum(row[x] * bv[x] for x in range(PHASH_IMAGE_SIZE))

    coeffs: list[float] = []
    for u in range(PHASH_DCT_LOW_FREQ):
        bu = _DCT_BASIS[u]
        for v in range(PHASH_DCT_LOW_FREQ):
            coeffs.append(sum(temp[y][v] * bu[y] for y in range(PHASH_IMAGE_SIZE)))

    sorted_coeffs = sorted(coeffs)
    mid = len(sorted_coeffs) // 2
    median = 0.5 * (sorted_coeffs[mid - 1] + sorted_coeffs[mid])

    bits = 0
    for i, c in enumerate(coeffs):
        if c > median:
            bits |= 1 << (63 - i)
    return bits


def hamming_distance64(h1: int, h2: int) -> int:
    return (h1 ^ h2).bit_count()


def compute_laplacian_variance(gray: Sequence[Sequence[float]], max_dim: int = 256) -> float:
    """Compute variance of the 3x3 discrete Laplacian [0,1,0; 1,-4,1; 0,1,0]."""
    h = len(gray)
    w = len(gray[0]) if h > 0 else 0
    if h < 3 or w < 3:
        return 0.0

    work = gray
    if h > max_dim or w > max_dim:
        scale = min(max_dim / h, max_dim / w)
        work = _downsample_gray(gray, max(3, int(w * scale)), max(3, int(h * scale)))
        h = len(work)
        w = len(work[0])

    n = (h - 2) * (w - 2)
    if n <= 0:
        return 0.0

    sum_x = 0.0
    sum_x2 = 0.0
    for y in range(1, h - 1):
        row_prev = work[y - 1]
        row_curr = work[y]
        row_next = work[y + 1]
        for x in range(1, w - 1):
            lap = (
                row_prev[x]
                + row_next[x]
                + row_curr[x - 1]
                + row_curr[x + 1]
                - 4.0 * row_curr[x]
            )
            sum_x += lap
            sum_x2 += lap * lap

    mean = sum_x / n
    var = max(0.0, (sum_x2 / n) - (mean * mean))
    return var


def minimum_expected_dimensions(declared_resolution: Optional[str]) -> Optional[tuple[int, int]]:
    """Minimum width/height before triggering resolution mismatch m_t (Section IV.C)."""
    dims = parse_resolution(declared_resolution)
    if dims is None:
        return None
    dw, dh = dims
    if (dw, dh) == (1920, 1080):
        return (1280, 720)
    return (int(math.ceil(dw * 0.67)), int(math.ceil(dh * 0.67)))


def check_resolution_mismatch(
    width: int,
    height: int,
    declared_resolution: Optional[str],
) -> int:
    min_dims = minimum_expected_dimensions(declared_resolution)
    if min_dims is None:
        return 0
    min_w, min_h = min_dims
    return 1 if (width < min_w or height < min_h) else 0


class Tier2LivenessTracker:
    """Stateful per-stream Tier 2 liveness tracker implementing Eq. (3) and Eq. (4)."""

    def __init__(
        self,
        device: Optional[DeviceAttributes] = None,
        declared_resolution: Optional[str] = None,
        authorized_stream: Optional[bool] = None,
        alpha: float = SHARPNESS_EWMA_ALPHA,
    ) -> None:
        if device is not None:
            is_auth = device.authorized_stream if authorized_stream is None else authorized_stream
            decl_res = declared_resolution or device.declared_resolution
        else:
            is_auth = True if authorized_stream is None else authorized_stream
            decl_res = declared_resolution

        if not is_auth:
            raise StreamNotWhitelistedError(
                "RTSP/video source is not on the authorized stream whitelist (Section III.C)."
            )

        self.declared_resolution = decl_res
        self.alpha = alpha
        self.frame_index = 0
        self.prev_hash: Optional[int] = None
        self.consecutive_freeze = 0
        self.mu: Optional[float] = None
        self.history: list[FrameStats] = []

    def process_frame(
        self,
        gray: Sequence[Sequence[float]],
        declared_width: Optional[int] = None,
        declared_height: Optional[int] = None,
    ) -> FrameStats:
        """Process one greyscale frame f_t and return FrameStats including L(t)."""
        actual_h = declared_height if declared_height is not None else len(gray)
        actual_w = declared_width if declared_width is not None else (len(gray[0]) if len(gray) > 0 else 0)

        phash = compute_phash64(gray)
        if self.prev_hash is None:
            hamming = 0
            self.consecutive_freeze = 0
        else:
            hamming = hamming_distance64(phash, self.prev_hash)
            if hamming <= PHASH_HAMMING_FREEZE_MAX:
                self.consecutive_freeze += 1
            else:
                self.consecutive_freeze = 0
        self.prev_hash = phash

        freeze_flag = 1 if self.consecutive_freeze >= FREEZE_CONSECUTIVE_FRAMES else 0

        v_t = compute_laplacian_variance(gray)
        if self.mu is None:
            self.mu = v_t
        else:
            self.mu = self.alpha * v_t + (1.0 - self.alpha) * self.mu

        if self.mu <= SHARPNESS_MIN_BASELINE:
            q_t = 0.0
        else:
            q_t = max(0.0, min(1.0, 1.0 - (v_t / self.mu)))

        m_t = check_resolution_mismatch(actual_w, actual_h, self.declared_resolution)

        penalty = max(
            TIER2_WEIGHTS["freeze"] * freeze_flag,
            TIER2_WEIGHTS["blur"] * q_t,
            TIER2_WEIGHTS["mismatch"] * m_t,
        )
        liveness = max(0.0, min(1.0, 1.0 - penalty))

        stats = FrameStats(
            frame_index=self.frame_index,
            phash_hex=f"{phash:016x}",
            hamming_distance=hamming,
            consecutive_freeze_count=self.consecutive_freeze,
            freeze_flag=freeze_flag,
            laplacian_variance=round(v_t, 4),
            ewma_baseline=round(self.mu, 4),
            blur_score=round(q_t, 6),
            width=actual_w,
            height=actual_h,
            mismatch_flag=m_t,
            liveness=round(liveness, 6),
        )
        self.frame_index += 1
        self.history.append(stats)
        return stats

    def process_precomputed_metrics(
        self,
        freeze_flag: int = 0,
        blur_score: float = 0.0,
        mismatch_flag: int = 0,
        width: int = 1920,
        height: int = 1080,
    ) -> FrameStats:
        """Compute L(t) directly from pre-measured (F_t, q_t, m_t) signals."""
        q_t = max(0.0, min(1.0, blur_score))
        penalty = max(
            TIER2_WEIGHTS["freeze"] * (1 if freeze_flag else 0),
            TIER2_WEIGHTS["blur"] * q_t,
            TIER2_WEIGHTS["mismatch"] * (1 if mismatch_flag else 0),
        )
        liveness = max(0.0, min(1.0, 1.0 - penalty))
        stats = FrameStats(
            frame_index=self.frame_index,
            phash_hex="0000000000000000",
            hamming_distance=0,
            consecutive_freeze_count=FREEZE_CONSECUTIVE_FRAMES if freeze_flag else 0,
            freeze_flag=1 if freeze_flag else 0,
            laplacian_variance=0.0,
            ewma_baseline=0.0,
            blur_score=round(q_t, 6),
            width=width,
            height=height,
            mismatch_flag=1 if mismatch_flag else 0,
            liveness=round(liveness, 6),
        )
        self.frame_index += 1
        self.history.append(stats)
        return stats

