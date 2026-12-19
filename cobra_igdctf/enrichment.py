"""Passive OSINT discovery & enrichment (Shodan, NVD, CWE, CISA KEV, WHOIS) with 24h cache (Section V)."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cobra_igdctf.config import (
    AUTH_BYPASS_RCE_CLASSES,
    CMD_MEM_CLASSES,
    ENRICHMENT_CACHE_TTL_SECONDS,
)
from cobra_igdctf.database import CobraDatabase
from cobra_igdctf.models import BannerFingerprint, CVEInfo, DeviceAttributes
from cobra_igdctf.tier1_drift import parse_banner

# Representative passive OSINT device catalog across three Indian cities (Bengaluru, Mumbai, Delhi)
# Note: strictly passive metadata; platform never sends packets to discovered cameras.
PASSIVE_OSINT_SEED_CATALOG: list[dict[str, Any]] = [
    {
        "device_id": "cam-blr-001",
        "ip": "103.21.58.14",
        "city": "Bengaluru",
        "manufacturer": "Hikvision",
        "authenticated": True,
        "owner_known": True,
        "owner_org": "Bengaluru SafeCity Corp",
        "owner_type": "corporate",
        "patch_age_days": 120,
        "latency_ms": 38.0,
        "authorized_stream": True,
        "rtsp_url": "rtsp://authorized-gateway.local/cam-blr-001",
        "declared_resolution": "1080p",
        "latitude": 12.9716,
        "longitude": 77.5946,
        "x_meters": 100.0,
        "y_meters": 120.0,
        "cves": [],
        "banner": {
            "product": "ds-2cd2042wd-i",
            "server": "hikvision-webs",
            "firmware": "v5.5.80",
            "ports": [80, 554, 8000],
            "resolution": "1080p",
            "codec": "H.264",
        },
    },
    {
        "device_id": "cam-blr-002",
        "ip": "103.21.58.29",
        "city": "Bengaluru",
        "manufacturer": "Hikvision",
        "authenticated": True,
        "owner_known": True,
        "owner_org": "Bengaluru Metro Security",
        "owner_type": "municipal",
        "patch_age_days": 210,
        "latency_ms": 45.0,
        "authorized_stream": True,
        "rtsp_url": "rtsp://authorized-gateway.local/cam-blr-002",
        "declared_resolution": "1080p",
        "latitude": 12.9724,
        "longitude": 77.5952,
        "x_meters": 190.0,
        "y_meters": 190.0,
        "cves": [
            {
                "cve_id": "CVE-2023-28808",
                "cwe_id": "CWE-79",
                "vuln_class": "xss",
                "cvss": 6.1,
                "epss": 0.14,
                "in_kev": False,
            }
        ],
        "banner": {
            "product": "ds-2cd2143g2-i",
            "server": "hikvision-webs",
            "firmware": "v5.7.12",
            "ports": [80, 443, 554],
            "resolution": "1080p",
            "codec": "H.264",
        },
    },
    {
        "device_id": "cam-mum-001",
        "ip": "49.36.112.44",
        "city": "Mumbai",
        "manufacturer": "Dahua",
        "authenticated": False,
        "owner_known": False,
        "owner_org": None,
        "owner_type": "unknown",
        "patch_age_days": 940,
        "latency_ms": 620.0,
        "authorized_stream": False,
        "rtsp_url": None,
        "declared_resolution": "720p",
        "latitude": 19.0760,
        "longitude": 72.8777,
        "x_meters": 420.0,
        "y_meters": 110.0,
        "cves": [
            {
                "cve_id": "CVE-2021-33044",
                "cwe_id": "CWE-287",
                "vuln_class": "auth_bypass",
                "cvss": 9.8,
                "epss": 0.92,
                "in_kev": True,
            }
        ],
        "banner": {
            "product": "ipc-hdw4431c-a",
            "server": "lighttpd",
            "firmware": "v2.622",
            "ports": [80, 554, 37777],
            "resolution": "720p",
            "codec": "H.264",
        },
    },
    {
        "device_id": "cam-mum-002",
        "ip": "49.36.112.88",
        "city": "Mumbai",
        "manufacturer": "Axis",
        "authenticated": True,
        "owner_known": True,
        "owner_org": "Mumbai Port Logistics",
        "owner_type": "corporate",
        "patch_age_days": 95,
        "latency_ms": 52.0,
        "authorized_stream": True,
        "rtsp_url": "rtsp://authorized-gateway.local/cam-mum-002",
        "declared_resolution": "1080p",
        "latitude": 19.0772,
        "longitude": 72.8789,
        "x_meters": 560.0,
        "y_meters": 220.0,
        "cves": [],
        "banner": {
            "product": "axis-p1448-le",
            "server": "lighttpd",
            "firmware": "v10.12.1",
            "ports": [80, 443, 554],
            "resolution": "1080p",
            "codec": "H.265",
        },
    },
    {
        "device_id": "cam-del-001",
        "ip": "117.198.44.19",
        "city": "Delhi",
        "manufacturer": "CP Plus",
        "authenticated": True,
        "owner_known": True,
        "owner_org": "Delhi Civic Grid",
        "owner_type": "municipal",
        "patch_age_days": 820,
        "latency_ms": 115.0,
        "authorized_stream": False,
        "rtsp_url": None,
        "declared_resolution": "1080p",
        "latitude": 28.6139,
        "longitude": 77.2090,
        "x_meters": 760.0,
        "y_meters": 150.0,
        "cves": [
            {
                "cve_id": "CVE-2022-30563",
                "cwe_id": "CWE-78",
                "vuln_class": "cmd_injection",
                "cvss": 8.8,
                "epss": 0.65,
                "in_kev": False,
            },
            {
                "cve_id": "CVE-2022-30564",
                "cwe_id": "CWE-119",
                "vuln_class": "memory_corruption",
                "cvss": 7.5,
                "epss": 0.40,
                "in_kev": False,
            },
        ],
        "banner": {
            "product": "cp-unc-ta21l3",
            "server": "goahead",
            "firmware": "v2.4.1",
            "ports": [80, 554, 8000],
            "resolution": "1080p",
            "codec": "H.264",
        },
    },
    {
        "device_id": "cam-del-002",
        "ip": "117.198.44.71",
        "city": "Delhi",
        "manufacturer": "Hikvision",
        "authenticated": True,
        "owner_known": True,
        "owner_org": "Delhi Transit Authority",
        "owner_type": "municipal",
        "patch_age_days": 60,
        "latency_ms": 34.0,
        "authorized_stream": True,
        "rtsp_url": "rtsp://authorized-gateway.local/cam-del-002",
        "declared_resolution": "1080p",
        "latitude": 28.6148,
        "longitude": 77.2100,
        "x_meters": 870.0,
        "y_meters": 240.0,
        "cves": [],
        "banner": {
            "product": "ds-2cd2042wd-i",
            "server": "hikvision-webs",
            "firmware": "v5.5.82",
            "ports": [80, 554, 8000],
            "resolution": "1080p",
            "codec": "H.264",
        },
    },
]


class PassiveOSINTEnricher:
    """Passive Shodan + NVD + CWE + CISA KEV + WHOIS enricher with 24h DB cache."""

    def __init__(self, db: CobraDatabase, shodan_api_key: Optional[str] = None) -> None:
        self.db = db
        self.shodan_api_key = shodan_api_key or os.environ.get("SHODAN_API_KEY")

    def enrich_device_record(self, raw: dict[str, Any]) -> tuple[DeviceAttributes, BannerFingerprint]:
        cache_key = f"enrich:{raw['device_id']}"
        cached = self.db.get_enrichment_cache(cache_key)
        if cached is not None:
            attrs = DeviceAttributes.model_validate(cached["attributes"])
            banner = BannerFingerprint.model_validate(cached["banner"])
            return attrs, banner

        cves = [CVEInfo.model_validate(c) for c in raw.get("cves", [])]
        epss_max = max((c.epss for c in cves), default=0.0)
        kev_frac = (sum(1 for c in cves if c.in_kev) / len(cves)) if cves else 0.0
        patch_age = raw.get("patch_age_days")
        last_patch = (
            datetime.now(timezone.utc) - timedelta(days=patch_age)
            if patch_age is not None
            else None
        )

        attrs = DeviceAttributes(
            device_id=raw["device_id"],
            ip=raw.get("ip"),
            city=raw.get("city"),
            manufacturer=raw.get("manufacturer"),
            authenticated=raw.get("authenticated", True),
            cves=cves,
            owner_known=raw.get("owner_known", True),
            owner_org=raw.get("owner_org"),
            owner_type=raw.get("owner_type", "corporate"),
            last_patch_date=last_patch,
            patch_age_days=patch_age,
            latency_ms=raw.get("latency_ms", 40.0),
            authorized_stream=raw.get("authorized_stream", False),
            rtsp_url=raw.get("rtsp_url"),
            declared_resolution=raw.get("declared_resolution"),
            epss_max=epss_max,
            kev_fraction=kev_frac,
            last_verified_at=datetime.now(timezone.utc),
            latitude=raw.get("latitude"),
            longitude=raw.get("longitude"),
            x_meters=raw.get("x_meters"),
            y_meters=raw.get("y_meters"),
            corroboration_radius_m=raw.get("corroboration_radius_m", 250.0),
        )
        banner_dict = raw.get("banner", {})
        banner = BannerFingerprint(
            product=banner_dict.get("product"),
            server=banner_dict.get("server"),
            firmware=banner_dict.get("firmware"),
            ports=banner_dict.get("ports", []),
            resolution=banner_dict.get("resolution") or attrs.declared_resolution,
            codec=banner_dict.get("codec"),
            collected_at=datetime.now(timezone.utc),
        )

        self.db.set_enrichment_cache(
            cache_key,
            {"attributes": attrs.model_dump(mode="json"), "banner": banner.model_dump(mode="json")},
            ttl_seconds=ENRICHMENT_CACHE_TTL_SECONDS,
        )
        return attrs, banner

    def seed_three_indian_cities(self) -> list[DeviceAttributes]:
        """Populate DB with passive OSINT records for Bengaluru, Mumbai, and Delhi if empty."""
        existing = {d.device_id: d for d in self.db.list_devices()}
        seeded: list[DeviceAttributes] = []
        for raw in PASSIVE_OSINT_SEED_CATALOG:
            attrs, banner = self.enrich_device_record(raw)
            if attrs.device_id not in existing:
                self.db.upsert_device(attrs)
                self.db.append_banner(attrs.device_id, banner, drift=0.0)
            else:
                prev = existing[attrs.device_id]
                if prev.latitude is None and attrs.latitude is not None:
                    prev.latitude = attrs.latitude
                    prev.longitude = attrs.longitude
                    prev.x_meters = attrs.x_meters
                    prev.y_meters = attrs.y_meters
                    self.db.upsert_device(prev)
            seeded.append(attrs)
        return seeded

    @staticmethod
    def map_cwe_to_vuln_class(cwe_id: Optional[str], description: str = "") -> str:
        cwe_norm = (cwe_id or "").strip().upper()
        desc_l = description.lower()
        if cwe_norm in {x.upper() for x in AUTH_BYPASS_RCE_CLASSES} or "authentication bypass" in desc_l or "remote code execution" in desc_l:
            return "auth_bypass" if "auth" in desc_l or cwe_norm in ("CWE-287", "CWE-306") else "rce"
        if cwe_norm in {x.upper() for x in CMD_MEM_CLASSES} or "command injection" in desc_l or "buffer overflow" in desc_l:
            return "cmd_injection" if "command" in desc_l or cwe_norm in ("CWE-78", "CWE-77") else "memory_corruption"
        if cwe_norm == "CWE-79" or "xss" in desc_l or "cross-site scripting" in desc_l:
            return "xss"
        return "other"

    def lookup_ip_whois(self, ip: str) -> dict[str, Any]:
        """Passive RDAP/WHOIS lookup via ipwhois (never contacts camera IP directly). Cached 24h."""
        cache_key = f"whois:{ip}"
        cached = self.db.get_enrichment_cache(cache_key)
        if cached is not None:
            return cached

        result: dict[str, Any] = {
            "ip": ip,
            "owner_known": False,
            "owner_org": None,
            "owner_type": "unknown",
            "country": None,
            "source": "offline_or_error",
        }
        try:
            from ipwhois import IPWhois  # type: ignore

            obj = IPWhois(ip)
            rdap = obj.lookup_rdap(depth=1)
            net = rdap.get("network") or {}
            org_name = net.get("name") or rdap.get("asn_description")
            if org_name:
                result["owner_known"] = True
                result["owner_org"] = str(org_name)
                low = str(org_name).lower()
                if any(k in low for k in ("gov", "police", "municipal", "transit", "city", "authority")):
                    result["owner_type"] = "municipal"
                else:
                    result["owner_type"] = "corporate"
            result["country"] = rdap.get("asn_country_code")
            result["source"] = "ipwhois_rdap_live"
            self.db.set_enrichment_cache(cache_key, result, ttl_seconds=ENRICHMENT_CACHE_TTL_SECONDS)
        except Exception as exc:
            result["error"] = str(exc)
        return result

    def lookup_cve_nvd_epss_kev(self, cve_id: str) -> dict[str, Any]:
        """Passive lookup against NVD API v2, FIRST EPSS, and CISA KEV catalog. Cached 24h."""
        cve_clean = cve_id.strip().upper()
        cache_key = f"cve:{cve_clean}"
        cached = self.db.get_enrichment_cache(cache_key)
        if cached is not None:
            return cached

        import requests

        info: dict[str, Any] = {
            "cve_id": cve_clean,
            "cwe_id": None,
            "vuln_class": "other",
            "cvss": 5.0,
            "epss": 0.0,
            "in_kev": False,
            "description": "",
            "source": "partial_or_offline",
        }
        try:
            r_nvd = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve_clean},
                timeout=6,
            )
            if r_nvd.ok:
                vulns = r_nvd.json().get("vulnerabilities", [])
                if vulns:
                    cve_obj = vulns[0].get("cve", {})
                    descs = cve_obj.get("descriptions", [])
                    if descs:
                        info["description"] = descs[0].get("value", "")[:240]
                    weaknesses = cve_obj.get("weaknesses", [])
                    if weaknesses:
                        w_desc = weaknesses[0].get("description", [])
                        if w_desc:
                            info["cwe_id"] = w_desc[0].get("value")
                    metrics = cve_obj.get("metrics", {})
                    for m_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if m_key in metrics and metrics[m_key]:
                            info["cvss"] = float(metrics[m_key][0]["cvssData"]["baseScore"])
                            break
                    info["vuln_class"] = self.map_cwe_to_vuln_class(info["cwe_id"], info["description"])
                    info["source"] = "nvd_live"
        except Exception as exc:
            info["nvd_error"] = str(exc)

        try:
            r_epss = requests.get(
                "https://api.first.org/data/v1/epss",
                params={"cve": cve_clean},
                timeout=5,
            )
            if r_epss.ok:
                rows = r_epss.json().get("data", [])
                if rows:
                    info["epss"] = round(float(rows[0].get("epss", 0.0)), 4)
        except Exception:
            pass

        try:
            kev_cache = self.db.get_enrichment_cache("cisa:kev_set")
            if kev_cache is None:
                r_kev = requests.get(
                    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                    timeout=6,
                )
                if r_kev.ok:
                    kev_ids = [v.get("cveID") for v in r_kev.json().get("vulnerabilities", [])]
                    kev_cache = {"cves": kev_ids}
                    self.db.set_enrichment_cache("cisa:kev_set", kev_cache, ttl_seconds=ENRICHMENT_CACHE_TTL_SECONDS)
            if kev_cache and cve_clean in set(kev_cache.get("cves", [])):
                info["in_kev"] = True
        except Exception:
            pass

        if info["source"] == "nvd_live":
            self.db.set_enrichment_cache(cache_key, info, ttl_seconds=ENRICHMENT_CACHE_TTL_SECONDS)
        return info

    def lookup_shodan_host(self, ip: str, api_key: Optional[str] = None) -> dict[str, Any]:
        """Passive Shodan host metadata query (never touches camera IP). Cached 24h."""
        key = api_key or self.shodan_api_key
        if not key:
            return {"ip": ip, "source": "no_api_key", "error": "Set SHODAN_API_KEY or pass shodan_api_key to query live Shodan."}

        cache_key = f"shodan:{ip}"
        cached = self.db.get_enrichment_cache(cache_key)
        if cached is not None:
            return cached

        try:
            import shodan  # type: ignore

            api = shodan.Shodan(key)
            host = api.host(ip)
            ports = sorted({int(p) for p in host.get("ports", [])})
            raw_text = " ".join(str(d.get("data", "")) for d in host.get("data", [])[:3])
            parsed = parse_banner(raw_text)
            parsed.ports = ports or parsed.ports
            if not parsed.product and host.get("data"):
                parsed.product = host["data"][0].get("product")
            out = {
                "ip": ip,
                "city": host.get("city"),
                "org": host.get("org"),
                "latitude": host.get("latitude"),
                "longitude": host.get("longitude"),
                "banner": parsed.model_dump(mode="json"),
                "vulns": list(host.get("vulns", [])),
                "source": "shodan_live",
            }
            self.db.set_enrichment_cache(cache_key, out, ttl_seconds=ENRICHMENT_CACHE_TTL_SECONDS)
            return out
        except Exception as exc:
            return {"ip": ip, "source": "shodan_error", "error": str(exc)}

