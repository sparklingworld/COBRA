"""Channel B, Tier 1: Passive OSINT Banner Drift (Section IV.B, Eq. 2)."""

from __future__ import annotations

import re
from typing import Any, Optional

from cobra_igdctf.config import (
    TIER1_RESOLUTION_DOWNGRADE_DELTA,
    TIER1_RESOLUTION_OTHER_CHANGE_DELTA,
    TIER1_WEIGHTS,
)
from cobra_igdctf.models import BannerFingerprint, DriftBreakdown

_NAMED_RESOLUTIONS: dict[str, tuple[int, int]] = {
    "240p": (426, 240),
    "360p": (640, 360),
    "480p": (854, 480),
    "540p": (960, 540),
    "720p": (1280, 720),
    "hd": (1280, 720),
    "960p": (1280, 960),
    "1080p": (1920, 1080),
    "fhd": (1920, 1080),
    "1440p": (2560, 1440),
    "2k": (2560, 1440),
    "4k": (3840, 2160),
    "2160p": (3840, 2160),
    "uhd": (3840, 2160),
    "vga": (640, 480),
    "qvga": (320, 240),
    "cif": (352, 288),
    "d1": (720, 480),
}

_WH_REGEX = re.compile(r"(\d{3,4})\s*[xX×]\s*(\d{3,4})")
_P_REGEX = re.compile(r"(\d{3,4})p\b", re.IGNORECASE)


def parse_resolution(res: Optional[str]) -> Optional[tuple[int, int]]:
    """Parse resolution strings like '1080p', '1920x1080', '4K' into (width, height)."""
    if not res:
        return None
    norm = res.strip().lower()
    if norm in _NAMED_RESOLUTIONS:
        return _NAMED_RESOLUTIONS[norm]
    m_wh = _WH_REGEX.search(norm)
    if m_wh:
        return int(m_wh.group(1)), int(m_wh.group(2))
    m_p = _P_REGEX.search(norm)
    if m_p:
        h = int(m_p.group(1))
        w = round(h * 16 / 9)
        return w, h
    return None


def _norm_str(val: Optional[str]) -> Optional[str]:
    if val is None:
        return None
    s = val.strip().lower()
    return s if s else None


def _categorical_delta(a: Optional[str], b: Optional[str]) -> float:
    na, nb = _norm_str(a), _norm_str(b)
    if na is None and nb is None:
        return 0.0
    if na is None or nb is None:
        return 0.5
    return 0.0 if na == nb else 1.0


def _ports_delta(old_ports: list[int], new_ports: list[int]) -> float:
    s_old = set(old_ports)
    s_new = set(new_ports)
    if not s_old and not s_new:
        return 0.0
    union = s_old | s_new
    inter = s_old & s_new
    return 1.0 - (len(inter) / len(union))


def _resolution_delta(old_res: Optional[str], new_res: Optional[str]) -> float:
    na, nb = _norm_str(old_res), _norm_str(new_res)
    if na is None and nb is None:
        return 0.0
    if na is None or nb is None:
        return 0.5
    if na == nb:
        return 0.0

    dim_old = parse_resolution(na)
    dim_new = parse_resolution(nb)
    if dim_old is not None and dim_new is not None:
        px_old = dim_old[0] * dim_old[1]
        px_new = dim_new[0] * dim_new[1]
        if px_new == px_old:
            return 0.0
        if px_new < px_old:
            return TIER1_RESOLUTION_DOWNGRADE_DELTA
        return TIER1_RESOLUTION_OTHER_CHANGE_DELTA

    return TIER1_RESOLUTION_OTHER_CHANGE_DELTA


def parse_banner(banner: str | dict[str, Any]) -> BannerFingerprint:
    """Extract B_d(t) = (product, server, firmware, P, resolution, codec) from a raw OSINT banner."""
    if isinstance(banner, dict):
        ports = banner.get("ports", [])
        if isinstance(ports, int):
            ports = [ports]
        return BannerFingerprint(
            product=banner.get("product"),
            server=banner.get("server") or banner.get("http_server"),
            firmware=banner.get("firmware") or banner.get("version"),
            ports=sorted({int(p) for p in ports}),
            resolution=banner.get("resolution"),
            codec=banner.get("codec"),
            raw_banner=banner.get("raw_banner"),
        )

    text = banner
    lower = text.lower()
    product = None
    server = None
    firmware = None
    codec = None
    resolution = None
    ports: set[int] = set()

    for m in re.finditer(r"(?:server|http)\s*:\s*([^\r\n;]+)", text, re.IGNORECASE):
        server = m.group(1).strip()
        break
    if server is None:
        for candidate in ("hikvision-webs", "micro_httpd", "lighttpd", "nginx", "goahead", "boa"):
            if candidate in lower:
                server = candidate
                break

    for m in re.finditer(r"(?:firmware|fw|version)\s*[:=]\s*([^\r\n;,\s]+)", text, re.IGNORECASE):
        firmware = m.group(1).strip()
        break

    for m in re.finditer(r"(?:product|model)\s*[:=]\s*([^\r\n;]+)", text, re.IGNORECASE):
        product = m.group(1).strip()
        break

    for m in re.finditer(r"\b(h\.?264|h\.?265|hevc|mjpeg|mpeg4|vp8|vp9)\b", text, re.IGNORECASE):
        raw_c = m.group(1).upper()
        if raw_c in ("H264", "H.264"):
            codec = "H.264"
        elif raw_c in ("H265", "H.265", "HEVC"):
            codec = "H.265"
        else:
            codec = raw_c
        break

    m_res = re.search(r"\b(2160p|1440p|1080p|720p|480p|360p|4k|\d{3,4}x\d{3,4})\b", text, re.IGNORECASE)
    if m_res:
        resolution = m_res.group(1)

    for m_port in re.finditer(r"(?:ports?\s*[:=]\s*([0-9,\s]+))", text, re.IGNORECASE):
        for p in re.findall(r"\d+", m_port.group(1)):
            ports.add(int(p))

    return BannerFingerprint(
        product=product,
        server=server,
        firmware=firmware,
        ports=sorted(ports),
        resolution=resolution,
        codec=codec,
        raw_banner=text,
    )


def compute_banner_drift(
    old: Optional[BannerFingerprint],
    new: BannerFingerprint,
    weights: Optional[dict[str, float]] = None,
) -> DriftBreakdown:
    """Compute Drift(d, t) between consecutive OSINT banners (Eq. 2)."""
    w = weights or TIER1_WEIGHTS
    if old is None:
        return DriftBreakdown(
            drift=0.0,
            field_deltas={k: 0.0 for k in w},
            weights=dict(w),
            changed_fields=[],
        )

    deltas = {
        "product": _categorical_delta(old.product, new.product),
        "server": _categorical_delta(old.server, new.server),
        "firmware": _categorical_delta(old.firmware, new.firmware),
        "ports": _ports_delta(old.ports, new.ports),
        "resolution": _resolution_delta(old.resolution, new.resolution),
        "codec": _categorical_delta(old.codec, new.codec),
    }

    total_weight = sum(w.values())
    weighted_sum = sum(w[k] * deltas[k] for k in w)
    drift = weighted_sum / total_weight if total_weight > 0 else 0.0
    drift = max(0.0, min(1.0, round(drift, 6)))
    changed = [k for k, v in deltas.items() if v > 0.0]

    return DriftBreakdown(
        drift=drift,
        field_deltas=deltas,
        weights=dict(w),
        changed_fields=changed,
    )

