"""
utils/incident_log.py
Tracks every incident from detection through resolution.
Persists to SENTINEL_DATA_DIR/incidents.jsonl (default: <repo>/data/incidents.jsonl).
"""

import json
import os
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    configured = os.getenv("SENTINEL_DATA_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    # When packaged as a standalone executable, store data in a writable per-user folder.
    if getattr(sys, "frozen", False):
        if os.name == "nt":
            base = os.getenv("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            return Path(base) / "SentinelAI" / "data"
        return Path.home() / ".local" / "share" / "sentinel-ai" / "data"
    return PROJECT_ROOT / "data"


def get_incident_log_path() -> str:
    return str(get_data_dir() / "incidents.jsonl")


class IncidentStatus(Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ESCALATED = "escalated"


@dataclass
class IncidentLog:
    incident_id: str
    anomaly_type: str
    description: str
    severity: str
    agent_id: str
    status: IncidentStatus = IncidentStatus.OPEN
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: Optional[datetime] = None
    actions_taken: list = field(default_factory=list)
    llm_reasoning: str = ""
    metadata: dict = field(default_factory=dict)

    @classmethod
    def create(cls, anomaly, llm_reasoning: str = "") -> "IncidentLog":
        """Factory: create an IncidentLog with a collision-free ID."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        incident_id = f"INC-{ts}-{uuid.uuid4().hex[:8]}"
        return cls(
            incident_id=incident_id,
            anomaly_type=anomaly.anomaly_type,
            description=anomaly.description,
            severity=anomaly.severity.value if hasattr(anomaly.severity, "value") else str(anomaly.severity),
            agent_id=anomaly.agent_id,
            llm_reasoning=llm_reasoning,
            metadata=anomaly.metadata,
        )

    def update_status(self, status: IncidentStatus, action_taken: str = "") -> None:
        self.status = status
        if action_taken:
            self.actions_taken.append({
                "action": action_taken,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
        if status == IncidentStatus.RESOLVED:
            self.resolved_at = datetime.now(timezone.utc)

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "anomaly_type": self.anomaly_type,
            "description": self.description,
            "severity": self.severity,
            "agent_id": self.agent_id,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "actions_taken": self.actions_taken,
            "llm_reasoning": self.llm_reasoning,
            "metadata": self.metadata,
        }

    def save(self, path: Optional[str] = None) -> str:
        """Append this incident to the JSONL log file safely."""
        target = os.path.abspath(path or get_incident_log_path())
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "a", encoding="utf-8") as f:
            f.write(json.dumps(self.to_dict(), ensure_ascii=False) + "\n")
        return target
