"""
agents/base_agent.py
Abstract base class and shared domain models for all Sentinel AI agents and scanners.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import uuid


class AgentStatus(Enum):
    IDLE = "idle"
    MONITORING = "monitoring"
    ANOMALY_DETECTED = "anomaly_detected"
    ERROR = "error"


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric rank so severities are never compared alphabetically."""
        return _SEVERITY_RANK[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


_SEVERITY_RANK = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class RepairLevel(Enum):
    """Three-tier safety model for Sentinel AI remediation."""
    LEVEL_1_AUTO = "level_1_auto"                  # Safe minor issues — eligible for auto-fix
    LEVEL_2_APPROVAL = "level_2_approval"          # Moderate — ask explicit user permission first
    LEVEL_3_PROFESSIONAL = "level_3_professional"  # Critical — explain & recommend professional repair


def default_repair_level(severity: Severity) -> RepairLevel:
    """Map severity to a safe default repair tier."""
    if severity == Severity.LOW:
        return RepairLevel.LEVEL_1_AUTO
    if severity in (Severity.MEDIUM, Severity.HIGH):
        return RepairLevel.LEVEL_2_APPROVAL
    return RepairLevel.LEVEL_3_PROFESSIONAL


@dataclass
class Anomaly:
    """Represents a detected issue from any monitoring agent or device scanner."""
    anomaly_id: str
    agent_id: str
    anomaly_type: str
    description: str
    severity: Severity
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict = field(default_factory=dict)
    resolved: bool = False
    category: str = "system"
    repair_level: Optional[RepairLevel] = None
    recommendation: str = ""

    def __post_init__(self) -> None:
        if self.repair_level is None:
            self.repair_level = default_repair_level(self.severity)

    def to_dict(self) -> dict:
        level = self.repair_level or default_repair_level(self.severity)
        return {
            "anomaly_id": self.anomaly_id,
            "agent_id": self.agent_id,
            "anomaly_type": self.anomaly_type,
            "description": self.description,
            "severity": self.severity.value,
            "severity_rank": self.severity.rank,
            "category": self.category,
            "repair_level": level.value,
            "recommendation": self.recommendation,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
            "resolved": self.resolved,
        }


class BaseAgent(ABC):
    """
    Abstract base for all Sentinel AI monitoring agents and device scanners.
    Subclasses must implement: monitor() and detect_anomaly().
    """

    def __init__(self, agent_id: str):
        self.agent_id = agent_id
        self.status = AgentStatus.IDLE
        self._anomaly_count = 0

    @abstractmethod
    def monitor(self) -> Optional[Anomaly]:
        """Poll data source and return the highest-priority Anomaly, or None."""

    @abstractmethod
    def detect_anomaly(self, data: dict) -> Optional[Anomaly]:
        """Given raw metrics dict, apply detection logic and return Anomaly or None."""

    def monitor_all(self) -> list[Anomaly]:
        """Return all anomalies detected during a scan cycle (override for multi-issue scanners)."""
        found = self.monitor()
        return [found] if found else []

    def report(self, anomaly: Anomaly) -> None:
        """Log anomaly to console."""
        print(
            f"[{self.agent_id}] ANOMALY REPORTED: {anomaly.anomaly_type} "
            f"| Severity: {anomaly.severity.value} "
            f"| Level: {(anomaly.repair_level or default_repair_level(anomaly.severity)).value} "
            f"| {anomaly.description}"
        )
        self._anomaly_count += 1

    def get_status(self) -> AgentStatus:
        return self.status

    def _make_id(self) -> str:
        """Generate a collision-resistant unique ID for an anomaly."""
        self._anomaly_count += 1
        return f"{self.agent_id}_{self._anomaly_count}_{uuid.uuid4().hex[:8]}"
