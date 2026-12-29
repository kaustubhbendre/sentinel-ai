"""
scanners/storage_cleanup_scanner.py
Privacy-first temporary file scanner scoped STRICTLY to OS temp directories.
Never scans Documents, Desktop, Pictures, Downloads, or personal files, and never logs filenames.
"""

import os
import tempfile
import time
from typing import Optional

from agents.base_agent import AgentStatus, Anomaly, BaseAgent, RepairLevel, Severity

TEMP_LOW_MB = 250.0
TEMP_MEDIUM_MB = 2048.0


class StorageCleanupScanner(BaseAgent):
    """Measures reclaimable junk inside allow-listed temporary directories (read-only)."""

    def __init__(
        self,
        agent_id: str = "storage_cleanup",
        temp_dirs: Optional[list[str]] = None,
        max_files: int = 15000,
        max_seconds: float = 3.0,
    ):
        super().__init__(agent_id)
        self.temp_dirs = temp_dirs if temp_dirs is not None else self._default_temp_dirs()
        self.max_files = max_files
        self.max_seconds = max_seconds

    @staticmethod
    def _default_temp_dirs() -> list[str]:
        candidates = [tempfile.gettempdir()]
        seen: set[str] = set()
        result: list[str] = []
        for path in candidates:
            if not path:
                continue
            norm = os.path.normcase(os.path.abspath(path))
            if norm not in seen and os.path.isdir(path):
                seen.add(norm)
                result.append(path)
        return result

    def measure_temp_usage(self) -> dict:
        total_bytes = 0
        file_count = 0
        truncated = False
        deadline = time.monotonic() + self.max_seconds

        for base_dir in self.temp_dirs:
            if not os.path.isdir(base_dir):
                continue
            for root, _, files in os.walk(base_dir, followlinks=False):
                for fname in files:
                    if file_count >= self.max_files or time.monotonic() > deadline:
                        truncated = True
                        break
                    fpath = os.path.join(root, fname)
                    try:
                        if not os.path.islink(fpath):
                            total_bytes += os.path.getsize(fpath)
                            file_count += 1
                    except OSError:
                        continue
                if truncated:
                    break
            if truncated:
                break

        return {
            "temp_size_mb": round(total_bytes / (1024 ** 2), 2),
            "temp_file_count": file_count,
            "directories_scanned": len(self.temp_dirs),
            "truncated": truncated,
        }

    def detect_anomaly(self, data: dict) -> Optional[Anomaly]:
        size_mb = float(data.get("temp_size_mb") or 0.0)
        file_count = int(data.get("temp_file_count") or 0)
        truncated = bool(data.get("truncated", False))
        suffix = "+" if truncated else ""

        if size_mb >= TEMP_MEDIUM_MB:
            return Anomaly(
                anomaly_id=self._make_id(),
                agent_id=self.agent_id,
                anomaly_type="temp_files_bloat",
                category="storage",
                severity=Severity.MEDIUM,
                repair_level=RepairLevel.LEVEL_1_AUTO,
                description=f"Found {size_mb:.0f}{suffix} MB of temporary files ({file_count}{suffix} files) in OS temp cache.",
                recommendation="Run Level 1 Safe Cleanup to reclaim disk space from stale temp files.",
                metadata=data,
            )
        if size_mb >= TEMP_LOW_MB:
            return Anomaly(
                anomaly_id=self._make_id(),
                agent_id=self.agent_id,
                anomaly_type="temp_files_bloat",
                category="storage",
                severity=Severity.LOW,
                repair_level=RepairLevel.LEVEL_1_AUTO,
                description=f"Found {size_mb:.0f}{suffix} MB of temporary files ({file_count}{suffix} files) in OS temp cache.",
                recommendation="Eligible for Level 1 Safe Cleanup to keep storage tidy.",
                metadata=data,
            )
        return None

    def monitor_all(self) -> list[Anomaly]:
        self.status = AgentStatus.MONITORING
        metrics = self.measure_temp_usage()
        anomaly = self.detect_anomaly(metrics)
        self.status = AgentStatus.ANOMALY_DETECTED if anomaly else AgentStatus.IDLE
        return [anomaly] if anomaly else []

    def monitor(self) -> Optional[Anomaly]:
        found = self.monitor_all()
        return found[0] if found else None
