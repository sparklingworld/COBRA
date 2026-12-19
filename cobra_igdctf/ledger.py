"""SHA-256 hash-chain Merkle audit ledger (Section V)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

GENESIS_HASH = "0" * 64


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload deterministically with sorted keys."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute H_i = SHA256(H_{i-1} || JSON(p_i)) with sorted keys."""
    material = f"{prev_hash}{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def compute_merkle_root(hashes: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root over a list of hex hashes for external anchoring."""
    if not hashes:
        return GENESIS_HASH
    layer = list(hashes)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        next_layer: list[str] = []
        for i in range(0, len(layer), 2):
            combined = (layer[i] + layer[i + 1]).encode("utf-8")
            next_layer.append(hashlib.sha256(combined).hexdigest())
        layer = next_layer
    return layer[0]


@dataclass
class LedgerEntry:
    seq_idx: int
    entry_type: str  # "decision" | "gate_trip"
    event_id: str
    device_id: str
    prev_hash: str
    payload: dict[str, Any]
    entry_hash: str
    created_at: str


def verify_hash_chain(entries: Sequence[LedgerEntry | dict[str, Any]]) -> tuple[bool, str]:
    """Verify full SHA-256 hash chain integrity from genesis to head."""
    expected_prev = GENESIS_HASH
    for idx, item in enumerate(entries):
        if isinstance(item, LedgerEntry):
            seq_idx = item.seq_idx
            prev_hash = item.prev_hash
            payload = item.payload
            entry_hash = item.entry_hash
        else:
            seq_idx = item["seq_idx"]
            prev_hash = item["prev_hash"]
            payload = (
                json.loads(item["payload_json"])
                if isinstance(item.get("payload_json"), str)
                else item["payload"]
            )
            entry_hash = item["entry_hash"]

        if seq_idx != idx:
            return False, f"Sequence gap at index {idx}: got {seq_idx}"
        if prev_hash != expected_prev:
            return False, f"Previous hash mismatch at index {idx}"
        recomputed = compute_entry_hash(prev_hash, payload)
        if recomputed != entry_hash:
            return False, f"Entry hash mismatch at index {idx}"
        expected_prev = entry_hash

    return True, f"Verified {len(entries)} entries; head={expected_prev}"


class InMemoryMerkleLedger:
    """Standalone in-memory Merkle hash-chain ledger for fast unit/corpus testing."""

    def __init__(self) -> None:
        self.entries: list[LedgerEntry] = []

    @property
    def head_hash(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS_HASH

    def append(
        self,
        entry_type: str,
        event_id: str,
        device_id: str,
        payload: dict[str, Any],
    ) -> LedgerEntry:
        seq_idx = len(self.entries)
        prev_hash = self.head_hash
        full_payload = {
            "seq_idx": seq_idx,
            "entry_type": entry_type,
            "event_id": event_id,
            "device_id": device_id,
            **payload,
        }
        entry_hash = compute_entry_hash(prev_hash, full_payload)
        entry = LedgerEntry(
            seq_idx=seq_idx,
            entry_type=entry_type,
            event_id=event_id,
            device_id=device_id,
            prev_hash=prev_hash,
            payload=full_payload,
            entry_hash=entry_hash,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self.entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, str]:
        return verify_hash_chain(self.entries)

    def merkle_root(self) -> str:
        return compute_merkle_root([e.entry_hash for e in self.entries])

