"""Configuration constants matching the IG-DCTF paper specification."""

from __future__ import annotations

# Channel A: Cyber Posture (Section IV.A, Eq. 1)
CHANNEL_A_AUTH_CAP = 100.0
CHANNEL_A_UNAUTH_CAP = 49.0
PENALTY_UNAUTH = 30.0
PENALTY_OWNER_UNKNOWN = 20.0
PENALTY_STALE_PATCH = 15.0
PENALTY_HIGH_LATENCY = 10.0
STALE_PATCH_DAYS = 730  # > 2 years
HIGH_LATENCY_THRESHOLD = 500.0

CVE_PENALTY_NONE = 0.0
CVE_PENALTY_CRITICAL_CLASS = 30.0  # auth_bypass, rce
CVE_PENALTY_HIGH_CLASS_OR_MULTI = 25.0  # cmd_injection, memory_corruption, or >= 2 CVEs
CVE_PENALTY_OTHER = 15.0

CORROBORATION_BONUS = {
    0: -10.0,
    1: 0.0,
}
CORROBORATION_BONUS_GE2 = 20.0

AUTH_BYPASS_RCE_CLASSES = frozenset(
    {
        "auth_bypass",
        "authentication_bypass",
        "authentication-bypass",
        "rce",
        "remote_code_execution",
        "remote-code-execution",
        "CWE-287",
        "CWE-306",
        "CWE-94",
    }
)

CMD_MEM_CLASSES = frozenset(
    {
        "cmd_injection",
        "command_injection",
        "command-injection",
        "memory_corruption",
        "memory-corruption",
        "buffer_overflow",
        "CWE-78",
        "CWE-77",
        "CWE-119",
        "CWE-120",
        "CWE-787",
    }
)

# Channel B Tier 1: Passive Banner Drift (Section IV.B, Eq. 2)
TIER1_WEIGHTS = {
    "product": 0.10,
    "server": 0.20,
    "firmware": 0.25,
    "ports": 0.20,
    "resolution": 0.20,
    "codec": 0.05,
}
TIER1_RESOLUTION_DOWNGRADE_DELTA = 1.0
TIER1_RESOLUTION_OTHER_CHANGE_DELTA = 0.6
TIER1_BENCHMARK_FLAG_THRESHOLD = 0.15

# Channel B Tier 2: Frame Liveness (Section IV.C, Eq. 3 & 4)
PHASH_IMAGE_SIZE = 32
PHASH_DCT_LOW_FREQ = 8
PHASH_HAMMING_FREEZE_MAX = 1
FREEZE_CONSECUTIVE_FRAMES = 25
SHARPNESS_EWMA_ALPHA = 0.05
SHARPNESS_MIN_BASELINE = 10.0

TIER2_WEIGHTS = {
    "freeze": 1.0,
    "blur": 0.6,
    "mismatch": 0.5,
}

# Multiplicative Gate (Section IV.D, Eq. 5 & 6, Algorithm 1)
THETA_LOW = 0.50
THETA_HIGH = 0.85
GATE_FLOOR = 0.30
GATE_CAP_SCORE = 30.0

# Trust Tiers & Dispatch Policy (Section III.A, Algorithm 1)
TIER_HIGH_MIN = 80.0
TIER_MEDIUM_MIN = 50.0
FABRICATED_CUTOFF = 50.0

DISPATCH_POLICY = {
    "high": "emergency",
    "medium": "triage",
    "low": "silent",
}

# Request Admission (Section V, Fig. 7)
IDEMPOTENCY_TTL_SECONDS = 300
RATE_LIMIT_MAX_EVENTS = 10
RATE_LIMIT_WINDOW_SECONDS = 60
TIMESTAMP_SKEW_SECONDS = 60
ENRICHMENT_CACHE_TTL_SECONDS = 86400  # 24 hours

# Auxiliary Modules (Section V)
ADAPTIVE_DECAY_BASE_HALF_LIFE_HOURS = 48.0
ADAPTIVE_DECAY_MIN_HALF_LIFE_HOURS = 6.0
ADAPTIVE_DECAY_EPSS_COEFF = 1.5

COLD_START_MIN_PRIOR = 0.2
COLD_START_MAX_PRIOR = 0.8

COLLUSION_VELOCITY_THRESHOLD_PER_HOUR = 5
COLLUSION_MIN_COMPONENT_SIZE = 4

