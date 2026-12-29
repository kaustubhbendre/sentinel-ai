"""
security/audit_log.py
Tamper-evident SHA-256 hash-chained audit log stored in SQLite.
If any historical entry is edited or deleted, verify_integrity() catches it immediately.
"""

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from utils.incident_log import get_data_dir

GENESIS_HASH = "0" * 64


class AuditLog:
    """Append-only, hash-chained security audit trail with suspicious-activity checks."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = Path(db_path) if db_path else (get_data_dir() / "security.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    @staticmethod
    def _compute_hash(
        timestamp: str,
        actor: str,
        event_type: str,
        outcome: str,
        details_json: str,
        prev_hash: str,
    ) -> str:
        blob = f"{timestamp}|{actor}|{event_type}|{outcome}|{details_json}|{prev_hash}"
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def record(
        self,
        actor: str,
        event_type: str,
        outcome: str = "ok",
        details: Optional[dict] = None,
    ) -> dict:
        timestamp = datetime.now(timezone.utc).isoformat()
        clean_actor = str(actor or "anonymous")[:64]
        clean_event = str(event_type or "unknown")[:64]
        clean_outcome = str(outcome or "ok")[:24]
        details_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False)

        with self._connect() as conn:
            last = conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["entry_hash"] if last else GENESIS_HASH
            entry_hash = self._compute_hash(
                timestamp, clean_actor, clean_event, clean_outcome, details_json, prev_hash
            )
            cur = conn.execute(
                """
                INSERT INTO audit_events (timestamp, actor, event_type, outcome, details_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (timestamp, clean_actor, clean_event, clean_outcome, details_json, prev_hash, entry_hash),
            )
            conn.commit()
            event_id = cur.lastrowid

        return {
            "id": event_id,
            "timestamp": timestamp,
            "actor": clean_actor,
            "event_type": clean_event,
            "outcome": clean_outcome,
            "details": details or {},
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_events(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        results = []
        for r in rows:
            results.append({
                "id": r["id"],
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "event_type": r["event_type"],
                "outcome": r["outcome"],
                "details": json.loads(r["details_json"]),
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
            })
        return results

    def verify_integrity(self) -> tuple[bool, Optional[int]]:
        """Re-compute the entire SHA-256 chain. Returns (is_valid, first_bad_id)."""
        expected_prev = GENESIS_HASH
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return False, r["id"]
            recomputed = self._compute_hash(
                r["timestamp"], r["actor"], r["event_type"],
                r["outcome"], r["details_json"], r["prev_hash"],
            )
            if recomputed != r["entry_hash"]:
                return False, r["id"]
            expected_prev = r["entry_hash"]
        return True, None

    def count_recent_failures(self, actor: str, window_seconds: int = 300) -> int:
        """Detect brute-force or suspicious repeated failed actions for an actor."""
        cutoff = datetime.now(timezone.utc).timestamp() - window_seconds
        count = 0
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT timestamp FROM audit_events WHERE actor = ? AND event_type = 'login' AND outcome = 'failed' ORDER BY id DESC LIMIT 50",
                (actor,),
            ).fetchall()
        for r in rows:
            try:
                ts = datetime.fromisoformat(r["timestamp"]).timestamp()
                if ts >= cutoff:
                    count += 1
            except ValueError:
                continue
        return count
