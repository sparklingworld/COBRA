"""SQLite (WAL) persistence store for devices, banners, decisions, admission controls, and Merkle ledger."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cobra_igdctf.config import (
    ENRICHMENT_CACHE_TTL_SECONDS,
    IDEMPOTENCY_TTL_SECONDS,
    RATE_LIMIT_MAX_EVENTS,
    RATE_LIMIT_WINDOW_SECONDS,
)
from cobra_igdctf.ledger import (
    GENESIS_HASH,
    LedgerEntry,
    compute_entry_hash,
    compute_merkle_root,
    verify_hash_chain,
)
from cobra_igdctf.models import BannerFingerprint, DeviceAttributes, TrustDecision


class CobraDatabase:
    """Thread-safe SQLite (WAL) backend for the COBRA IG-DCTF platform."""

    def __init__(self, db_path: str | Path = "cobra_igdctf.db") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    attributes_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS banners (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    banner_json TEXT NOT NULL,
                    drift REAL NOT NULL DEFAULT 0.0,
                    collected_at TEXT NOT NULL,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_banners_device ON banners(device_id, id DESC);

                CREATE TABLE IF NOT EXISTS decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    t_cve REAL NOT NULL,
                    drift REAL NOT NULL,
                    liveness REAL,
                    integrity_s REAL NOT NULL,
                    gate_multiplier REAL NOT NULL,
                    gate_tripped INTEGER NOT NULL,
                    t_final REAL NOT NULL,
                    tier TEXT NOT NULL,
                    dispatch_action TEXT NOT NULL,
                    predicted_fabricated INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_decisions_device ON decisions(device_id, id DESC);

                CREATE TABLE IF NOT EXISTS ledger (
                    seq_idx INTEGER PRIMARY KEY,
                    entry_type TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS idempotency_cache (
                    idempotency_key TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rate_limits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rate_device_ts ON rate_limits(device_id, ts);

                CREATE TABLE IF NOT EXISTS enrichment_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS corroboration_edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    src_device TEXT NOT NULL,
                    dst_device TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_corr_pair_ts ON corroboration_edges(src_device, dst_device, ts);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Devices & Banners
    # ------------------------------------------------------------------
    def upsert_device(self, attrs: DeviceAttributes) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO devices(device_id, attributes_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    attributes_json = excluded.attributes_json,
                    updated_at = excluded.updated_at
                """,
                (attrs.device_id, attrs.model_dump_json(), now_iso),
            )
            self._conn.commit()

    def get_device(self, device_id: str) -> Optional[DeviceAttributes]:
        with self._lock:
            row = self._conn.execute(
                "SELECT attributes_json FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
        if not row:
            return None
        return DeviceAttributes.model_validate_json(row["attributes_json"])

    def list_devices(self) -> list[DeviceAttributes]:
        with self._lock:
            rows = self._conn.execute("SELECT attributes_json FROM devices ORDER BY device_id").fetchall()
        return [DeviceAttributes.model_validate_json(r["attributes_json"]) for r in rows]

    def get_latest_banner(self, device_id: str) -> Optional[BannerFingerprint]:
        with self._lock:
            row = self._conn.execute(
                "SELECT banner_json FROM banners WHERE device_id = ? ORDER BY id DESC LIMIT 1",
                (device_id,),
            ).fetchone()
        if not row:
            return None
        return BannerFingerprint.model_validate_json(row["banner_json"])

    def get_banner_history(self, device_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT banner_json, drift, collected_at FROM banners WHERE device_id = ? ORDER BY id DESC LIMIT ?",
                (device_id, limit),
            ).fetchall()
        return [
            {
                "banner": json.loads(r["banner_json"]),
                "drift": r["drift"],
                "collected_at": r["collected_at"],
            }
            for r in rows
        ]

    def append_banner(self, device_id: str, banner: BannerFingerprint, drift: float = 0.0) -> None:
        now_iso = (banner.collected_at or datetime.now(timezone.utc)).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO banners(device_id, banner_json, drift, collected_at) VALUES (?, ?, ?, ?)",
                (device_id, banner.model_dump_json(), float(drift), now_iso),
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Request Admission (Fig. 7)
    # ------------------------------------------------------------------
    def check_and_record_idempotency(
        self,
        key: Optional[str],
        device_id: str,
        now_ts: Optional[float] = None,
    ) -> bool:
        """Return True if key is fresh (and record it); False if replayed within 5-minute TTL."""
        if not key:
            return True
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            self._conn.execute("DELETE FROM idempotency_cache WHERE expires_at <= ?", (now,))
            row = self._conn.execute(
                "SELECT 1 FROM idempotency_cache WHERE idempotency_key = ? AND expires_at > ?",
                (key, now),
            ).fetchone()
            if row:
                self._conn.commit()
                return False
            self._conn.execute(
                "INSERT INTO idempotency_cache(idempotency_key, device_id, expires_at) VALUES (?, ?, ?)",
                (key, device_id, now + IDEMPOTENCY_TTL_SECONDS),
            )
            self._conn.commit()
            return True

    def check_and_record_rate_limit(
        self,
        device_id: str,
        now_ts: Optional[float] = None,
    ) -> bool:
        """Return True if within 10 events/minute limit; False if exceeded."""
        now = now_ts if now_ts is not None else time.time()
        cutoff = now - RATE_LIMIT_WINDOW_SECONDS
        with self._lock:
            self._conn.execute("DELETE FROM rate_limits WHERE ts < ?", (cutoff,))
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM rate_limits WHERE device_id = ? AND ts >= ?",
                (device_id, cutoff),
            ).fetchone()
            count = int(row["cnt"]) if row else 0
            if count >= RATE_LIMIT_MAX_EVENTS:
                self._conn.commit()
                return False
            self._conn.execute(
                "INSERT INTO rate_limits(device_id, ts) VALUES (?, ?)",
                (device_id, now),
            )
            self._conn.commit()
            return True

    # ------------------------------------------------------------------
    # Decisions & Merkle Audit Ledger
    # ------------------------------------------------------------------
    def record_decision_and_ledger(self, decision: TrustDecision) -> tuple[TrustDecision, list[LedgerEntry]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        ledger_entries: list[LedgerEntry] = []

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO decisions(
                    event_id, device_id, t_cve, drift, liveness, integrity_s,
                    gate_multiplier, gate_tripped, t_final, tier, dispatch_action,
                    predicted_fabricated, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.event_id,
                    decision.device_id,
                    decision.t_cve,
                    decision.drift,
                    decision.liveness,
                    decision.integrity_s,
                    decision.gate_multiplier,
                    1 if decision.gate_tripped else 0,
                    decision.t_final,
                    decision.tier.value,
                    decision.dispatch_action.value,
                    1 if decision.predicted_fabricated else 0,
                    decision.model_dump_json(),
                    now_iso,
                ),
            )

            decision_entry = self._append_ledger_locked(
                entry_type="decision",
                event_id=decision.event_id,
                device_id=decision.device_id,
                payload={
                    "t_cve": decision.t_cve,
                    "drift": decision.drift,
                    "liveness": decision.liveness,
                    "integrity_s": decision.integrity_s,
                    "gate_multiplier": decision.gate_multiplier,
                    "t_final": decision.t_final,
                    "tier": decision.tier.value,
                    "dispatch_action": decision.dispatch_action.value,
                },
                created_at=now_iso,
            )
            ledger_entries.append(decision_entry)

            if decision.gate_tripped:
                trip_entry = self._append_ledger_locked(
                    entry_type="gate_trip",
                    event_id=decision.event_id,
                    device_id=decision.device_id,
                    payload={
                        "integrity_s": decision.integrity_s,
                        "drift": decision.drift,
                        "liveness": decision.liveness,
                        "t_cve": decision.t_cve,
                        "t_final": decision.t_final,
                        "reason": "signal_integrity_below_theta_low",
                    },
                    created_at=now_iso,
                )
                ledger_entries.append(trip_entry)

            self._conn.commit()

        decision.ledger_index = ledger_entries[-1].seq_idx
        decision.ledger_hash = ledger_entries[-1].entry_hash
        return decision, ledger_entries

    def _append_ledger_locked(
        self,
        entry_type: str,
        event_id: str,
        device_id: str,
        payload: dict[str, Any],
        created_at: str,
    ) -> LedgerEntry:
        head = self._conn.execute(
            "SELECT seq_idx, entry_hash FROM ledger ORDER BY seq_idx DESC LIMIT 1"
        ).fetchone()
        seq_idx = int(head["seq_idx"]) + 1 if head else 0
        prev_hash = head["entry_hash"] if head else GENESIS_HASH

        full_payload = {
            "seq_idx": seq_idx,
            "entry_type": entry_type,
            "event_id": event_id,
            "device_id": device_id,
            **payload,
        }
        payload_str = json.dumps(full_payload, sort_keys=True, separators=(",", ":"), default=str)
        entry_hash = compute_entry_hash(prev_hash, full_payload)

        self._conn.execute(
            """
            INSERT INTO ledger(seq_idx, entry_type, event_id, device_id, prev_hash, payload_json, entry_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (seq_idx, entry_type, event_id, device_id, prev_hash, payload_str, entry_hash, created_at),
        )
        return LedgerEntry(
            seq_idx=seq_idx,
            entry_type=entry_type,
            event_id=event_id,
            device_id=device_id,
            prev_hash=prev_hash,
            payload=full_payload,
            entry_hash=entry_hash,
            created_at=created_at,
        )

    def get_decisions(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM decisions ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_ledger_entries(self, limit: int = 200) -> list[LedgerEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ledger ORDER BY seq_idx ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            LedgerEntry(
                seq_idx=int(r["seq_idx"]),
                entry_type=r["entry_type"],
                event_id=r["event_id"],
                device_id=r["device_id"],
                prev_hash=r["prev_hash"],
                payload=json.loads(r["payload_json"]),
                entry_hash=r["entry_hash"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def verify_ledger(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM ledger ORDER BY seq_idx ASC").fetchall()
        entries = [dict(r) for r in rows]
        ok, msg = verify_hash_chain(entries)
        hashes = [r["entry_hash"] for r in entries]
        return {
            "valid": ok,
            "message": msg,
            "count": len(entries),
            "head_hash": hashes[-1] if hashes else GENESIS_HASH,
            "merkle_root": compute_merkle_root(hashes),
        }

    # ------------------------------------------------------------------
    # Enrichment Cache (24h TTL) & Corroboration Edges
    # ------------------------------------------------------------------
    def get_enrichment_cache(self, key: str, now_ts: Optional[float] = None) -> Optional[dict[str, Any]]:
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM enrichment_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
        if not row or float(row["expires_at"]) <= now:
            return None
        return json.loads(row["payload_json"])

    def set_enrichment_cache(
        self,
        key: str,
        payload: dict[str, Any],
        ttl_seconds: int = ENRICHMENT_CACHE_TTL_SECONDS,
        now_ts: Optional[float] = None,
    ) -> None:
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO enrichment_cache(cache_key, payload_json, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    expires_at = excluded.expires_at
                """,
                (key, json.dumps(payload), now + ttl_seconds),
            )
            self._conn.commit()

    def record_corroboration_edges(
        self,
        src_device: str,
        neighbors: list[str],
        now_ts: Optional[float] = None,
    ) -> None:
        if not neighbors:
            return
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            for nb in neighbors:
                self._conn.execute(
                    "INSERT INTO corroboration_edges(src_device, dst_device, ts) VALUES (?, ?, ?)",
                    (src_device, nb, now),
                )
            self._conn.commit()

    def get_recent_corroboration_edges(
        self,
        window_seconds: float = 3600.0,
        now_ts: Optional[float] = None,
    ) -> list[tuple[str, str, float]]:
        now = now_ts if now_ts is not None else time.time()
        cutoff = now - window_seconds
        with self._lock:
            rows = self._conn.execute(
                "SELECT src_device, dst_device, ts FROM corroboration_edges WHERE ts >= ? ORDER BY ts ASC",
                (cutoff,),
            ).fetchall()
        return [(r["src_device"], r["dst_device"], float(r["ts"])) for r in rows]

