from dataclasses import dataclass
import hashlib
import json
from typing import Any


@dataclass(frozen=True)
class ChainEntry:
    seq: int
    prev_hash: str
    kind: str
    fencing_token: int
    payload_json: str
    entry_hash: str


def compute_digest(seq: int, prev_hash: str, kind: str, fencing_token: int, payload_json: str) -> str:
    raw = f"{seq}|{prev_hash}|{kind}|{fencing_token}|{payload_json}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class TamperEvidentAuditChain:
    def __init__(self) -> None:
        self._records: list[ChainEntry] = []

    def append(self, kind: str, fencing_token: int, payload: dict[str, Any]) -> ChainEntry:
        seq = len(self._records) + 1
        prev_hash = self._records[-1].entry_hash if self._records else "0" * 64
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        entry_hash = compute_digest(seq, prev_hash, kind, fencing_token, payload_json)
        rec = ChainEntry(
            seq=seq,
            prev_hash=prev_hash,
            kind=kind,
            fencing_token=fencing_token,
            payload_json=payload_json,
            entry_hash=entry_hash,
        )
        self._records.append(rec)
        return rec

    def verify(self) -> tuple[bool, str]:
        prev = "0" * 64
        for idx, rec in enumerate(self._records, start=1):
            if rec.seq != idx:
                return False, f"sequence mismatch at {idx}"
            if rec.prev_hash != prev:
                return False, f"prev_hash mismatch at seq {rec.seq}"
            expected = compute_digest(rec.seq, rec.prev_hash, rec.kind, rec.fencing_token, rec.payload_json)
            if expected != rec.entry_hash:
                return False, f"hash mismatch at seq {rec.seq}"
            prev = rec.entry_hash
        return True, "ok"

    def records(self) -> list[ChainEntry]:
        return list(self._records)
