"""Tamper-evident audit log.

Stores each Nyx decision in SQLite and links rows with SHA-256 hash chaining.
Each row's ``curr_hash`` is computed over its own content plus the previous
row's hash, so editing any record breaks verification for it and every row
after it.

Genesis row uses a fixed previous hash of 64 zeros.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

GENESIS_HASH = "0" * 64
DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nyx_audit.db")


def _canonical(obj: Any) -> str:
    """Deterministic JSON serialization for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(
    event_id: str,
    timestamp: float,
    features: Dict[str, float],
    risk: float,
    mitre: Dict[str, Any],
    gemini: Optional[Dict[str, Any]],
    prev_hash: str,
) -> str:
    """Compute the SHA-256 hash for a row, chaining on prev_hash."""
    payload = _canonical({
        "event_id": event_id,
        "timestamp": timestamp,
        "features": features,
        "risk": risk,
        "mitre": mitre,
        "gemini": gemini,
        "prev_hash": prev_hash,
    })
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """SQLite-backed hash-chained audit store."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id    TEXT NOT NULL UNIQUE,
                    timestamp   REAL NOT NULL,
                    features    TEXT NOT NULL,
                    risk        REAL NOT NULL,
                    mitre       TEXT NOT NULL,
                    gemini      TEXT,
                    prev_hash   TEXT NOT NULL,
                    curr_hash   TEXT NOT NULL
                )
                """
            )

    def _last_hash(self) -> str:
        cur = self._conn.execute("SELECT curr_hash FROM audit ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        return row["curr_hash"] if row else GENESIS_HASH

    def record(
        self,
        features: Dict[str, float],
        risk: float,
        mitre: Dict[str, Any],
        gemini: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Append a new decision to the chain. Returns the stored row."""
        event_id = event_id or str(uuid.uuid4())
        timestamp = timestamp if timestamp is not None else time.time()

        with self._lock:
            prev_hash = self._last_hash()
            curr_hash = compute_hash(
                event_id, timestamp, features, risk, mitre, gemini, prev_hash
            )
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO audit
                        (event_id, timestamp, features, risk, mitre, gemini,
                         prev_hash, curr_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        timestamp,
                        _canonical(features),
                        risk,
                        _canonical(mitre),
                        _canonical(gemini) if gemini is not None else None,
                        prev_hash,
                        curr_hash,
                    ),
                )

        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "features": features,
            "risk": risk,
            "mitre": mitre,
            "gemini": gemini,
            "prev_hash": prev_hash,
            "curr_hash": curr_hash,
        }

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "features": json.loads(row["features"]),
            "risk": row["risk"],
            "mitre": json.loads(row["mitre"]),
            "gemini": json.loads(row["gemini"]) if row["gemini"] is not None else None,
            "prev_hash": row["prev_hash"],
            "curr_hash": row["curr_hash"],
        }

    def all(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Return all rows in chain order (oldest first)."""
        query = "SELECT * FROM audit ORDER BY id ASC"
        if limit is not None:
            query += f" LIMIT {int(limit)}"
        cur = self._conn.execute(query)
        return [self._row_to_dict(r) for r in cur.fetchall()]

    def get(self, event_id: str) -> Optional[Dict[str, Any]]:
        cur = self._conn.execute("SELECT * FROM audit WHERE event_id = ?", (event_id,))
        row = cur.fetchone()
        return self._row_to_dict(row) if row else None

    def verify_chain(self) -> Dict[str, Any]:
        """Recompute and verify the full hash chain.

        Returns a status dict:
            {
              "intact": bool,
              "count": int,
              "broken_at": Optional[event_id],
              "reason": Optional[str],
            }
        ``intact`` is True only if every row's stored hash matches its
        recomputed hash and links correctly to the previous row.
        """
        cur = self._conn.execute("SELECT * FROM audit ORDER BY id ASC")
        rows = cur.fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            r = self._row_to_dict(row)

            if r["prev_hash"] != expected_prev:
                return {
                    "intact": False,
                    "count": len(rows),
                    "broken_at": r["event_id"],
                    "reason": "prev_hash does not match previous row's hash",
                }

            recomputed = compute_hash(
                r["event_id"],
                r["timestamp"],
                r["features"],
                r["risk"],
                r["mitre"],
                r["gemini"],
                r["prev_hash"],
            )
            if recomputed != r["curr_hash"]:
                return {
                    "intact": False,
                    "count": len(rows),
                    "broken_at": r["event_id"],
                    "reason": "curr_hash does not match recomputed content hash",
                }

            expected_prev = r["curr_hash"]

        return {
            "intact": True,
            "count": len(rows),
            "broken_at": None,
            "reason": None,
        }

    def close(self) -> None:
        self._conn.close()


_default_log: Optional[AuditLog] = None


def get_audit_log() -> AuditLog:
    """Lazily load and cache a module-level audit log instance."""
    global _default_log
    if _default_log is None:
        _default_log = AuditLog()
    return _default_log


if __name__ == "__main__":
    import tempfile

    tmp = os.path.join(tempfile.gettempdir(), "nyx_audit_demo.db")
    if os.path.exists(tmp):
        os.remove(tmp)

    log = AuditLog(tmp)
    log.record({"port_diversity": 80.0}, 91.0,
               {"technique_id": "T1046"}, {"summary": "scan detected"})
    log.record({"connection_count": 150.0}, 88.0,
               {"technique_id": "T1110"}, None)
    print("verify (intact):", log.verify_chain())

    # Tamper with a row, then re-verify.
    log._conn.execute("UPDATE audit SET risk = 1.0 WHERE id = 1")
    log._conn.commit()
    print("verify (tampered):", log.verify_chain())
    log.close()
