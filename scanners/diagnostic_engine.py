"""
scanners/diagnostic_engine.py
Coordinates DeviceProfiler and all diagnostic scanners into a structured ScanReport
with health/security scores, severity counts, and Level 1/2/3 repair breakdowns.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional
import uuid

from agents.base_agent import Anomaly, RepairLevel, Severity
from rag.rag_engine import RAGEngine
from .device_profiler import DeviceInfo, DeviceProfiler
from .security_event_scanner import SecurityEventScanner
from .storage_cleanup_scanner import StorageCleanupScanner
from .system_health_scanner import SystemHealthScanner

_HEALTH_PENALTY = {
    Severity.LOW: 4,
    Severity.MEDIUM: 10,
    Severity.HIGH: 20,
    Severity.CRITICAL: 32,
}


@dataclass
class ScanReport:
    scan_id: str
    scanned_at: str
    device: DeviceInfo
    health_score: int
    security_score: int
    status: str                          # "healthy", "attention_needed", "critical"
    findings: list[dict] = field(default_factory=list)
    summary_by_severity: dict = field(default_factory=dict)
    summary_by_repair_level: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "scanned_at": self.scanned_at,
            "device": self.device.to_dict(),
            "health_score": self.health_score,
            "security_score": self.security_score,
            "status": self.status,
            "total_findings": len(self.findings),
            "summary_by_severity": self.summary_by_severity,
            "summary_by_repair_level": self.summary_by_repair_level,
            "findings": self.findings,
        }


class DeviceDiagnosticEngine:
    """Runs a full read-only device scan and produces a ranked, explainable ScanReport."""

    def __init__(
        self,
        profiler: Optional[DeviceProfiler] = None,
        scanners: Optional[list] = None,
        rag_engine: Optional[RAGEngine] = None,
    ):
        self.profiler = profiler or DeviceProfiler()
        self.scanners = scanners if scanners is not None else [
            SystemHealthScanner(),
            StorageCleanupScanner(),
            SecurityEventScanner(),
        ]
        self.rag = rag_engine or RAGEngine()

    @staticmethod
    def compute_score(findings: list[Anomaly], security_only: bool = False) -> int:
        penalty = 0
        for item in findings:
            if security_only and item.category != "security":
                continue
            penalty += _HEALTH_PENALTY.get(item.severity, 5)
        return max(0, 100 - penalty)

    def run_scan(
        self,
        progress_callback: Optional[Callable[[str, int], None]] = None,
    ) -> ScanReport:
        def emit(step: str, pct: int) -> None:
            if progress_callback is not None:
                progress_callback(step, pct)

        emit("Identifying device profile", 10)
        device = self.profiler.profile()

        all_findings: list[Anomaly] = []
        total_scanners = max(1, len(self.scanners))
        for idx, scanner in enumerate(self.scanners, start=1):
            pct = 15 + int((idx / total_scanners) * 70)
            emit(f"Running {scanner.agent_id}", pct)
            try:
                all_findings.extend(scanner.monitor_all())
            except Exception as e:
                print(f"[DiagnosticEngine] Scanner '{scanner.agent_id}' failed: {e}")

        emit("Analyzing results & scoring device health", 92)
        all_findings.sort(key=lambda a: a.severity.rank, reverse=True)

        health_score = self.compute_score(all_findings, security_only=False)
        security_score = self.compute_score(all_findings, security_only=True)

        sev_counts = {s.value: 0 for s in Severity}
        lvl_counts = {r.value: 0 for r in RepairLevel}
        enriched_findings: list[dict] = []

        for finding in all_findings:
            sev_counts[finding.severity.value] += 1
            level = finding.repair_level or RepairLevel.LEVEL_2_APPROVAL
            lvl_counts[level.value] += 1
            item = finding.to_dict()
            item["guidance"] = self.rag.get_context(finding.anomaly_type)
            enriched_findings.append(item)

        if sev_counts[Severity.CRITICAL.value] > 0:
            overall_status = "critical"
        elif all_findings:
            overall_status = "attention_needed"
        else:
            overall_status = "healthy"

        emit("Scan complete", 100)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return ScanReport(
            scan_id=f"SCAN-{ts}-{uuid.uuid4().hex[:8]}",
            scanned_at=datetime.now(timezone.utc).isoformat(),
            device=device,
            health_score=health_score,
            security_score=security_score,
            status=overall_status,
            findings=enriched_findings,
            summary_by_severity=sev_counts,
            summary_by_repair_level=lvl_counts,
        )
