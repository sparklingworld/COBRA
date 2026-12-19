# COBRA: Integrity-Gated Dual-Channel Trust Fusion (IG-DCTF)

Implementation of the research paper **"Integrity-Gated Dual-Channel Trust Fusion for OSINT-Discovered Surveillance Cameras"**.

## Architecture
- **Channel A (`cobra_igdctf/channel_a.py`)**: Cyber-posture scoring (`T_cve`, Eq. 1) with unauthenticated critical gate (`U = 49`), CWE-mapped CVE severity classes, ownership & patch staleness penalties, latency check, and neighbor corroboration `beta(k)`. Includes `WA`, `Bayesian log-odds`, and `Additive fusion` baselines.
- **Channel B, Tier 1 (`cobra_igdctf/tier1_drift.py`)**: Passive OSINT banner drift (`Eq. 2`) across `(product, server, firmware, ports, resolution, codec)` with weights `(0.10, 0.20, 0.25, 0.20, 0.20, 0.05)`.
- **Channel B, Tier 2 (`cobra_igdctf/tier2_liveness.py`)**: Authorized-stream-only frame liveness (`Eq. 3–4`) combining 64-bit `8x8` DCT pHash freeze counter (`c_t >= 25`), Laplacian variance EWMA blur drift (`alpha = 0.05`), and declared-resolution mismatch with weights `(1.0, 0.6, 0.5)`.
- **Multiplicative Gate (`cobra_igdctf/gate.py`)**: Signal integrity `s` (`Eq. 5`), gate `G(s)` (`Eq. 6`, `theta_low = 0.50`, `theta_high = 0.85`, floor `0.30`), hard cap `T_final <= 30` at `s <= theta_low`, and tiered dispatch (`high -> emergency`, `medium -> triage`, `low -> silent`).
- **Platform & Ledger (`cobra_igdctf/api.py`, `database.py`, `ledger.py`)**: FastAPI + SQLite (WAL) backend with Fig. 7 admission controls (`403/409/429/400/404`), SHA-256 hash-chain Merkle ledger (with dedicated `gate_trip` entries), and WebSocket live dashboard (`frontend/`).
- **Auxiliary Modules (`cobra_igdctf/auxiliary/`)**: Adaptive decay (`T_1/2 = 48h / (1 + 1.5*EPSS + KEV)`, floor `6h`), cold-start cluster prior (`[0.2, 0.8]`), and collusion analysis (velocity `>5/hr`, cycle heuristic `|V| >= 4`, 2-layer GCN).

## Quick Start
```powershell
# 1. Run all unit & integration tests
python -m pytest -v

# 2. Reproduce all paper tables & metrics (writes paper/results.md)
python paper/scripts/compute_results.py

# 3. Launch the interactive dashboard & FastAPI server
python run_server.py
# Open http://127.0.0.1:8000 in your browser
```

