"""
scanners/system_health_scanner.py
Real cross-platform CPU, RAM, disk, battery, uptime, and heavy-process scanner.
Strictly read-only and privacy-first (never reads command-line arguments or secrets).
"""

import os
import shutil
from datetime import datetime
from typing import Callable, Optional

from agents.base_agent import AgentStatus, Anomaly, BaseAgent, RepairLevel, Severity

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

CPU_HIGH_PCT = 80.0
CPU_CRITICAL_PCT = 95.0
RAM_HIGH_PCT = 85.0
RAM_CRITICAL_PCT = 95.0
DISK_MEDIUM_PCT = 85.0
DISK_CRITICAL_PCT = 95.0
BATTERY_LOW_PCT = 20.0
BATTERY_CRITICAL_PCT = 10.0
UPTIME_ADVISORY_HOURS = 24.0 * 14  # 14 days
PROC_MEM_HIGH_PCT = 25.0


class SystemHealthScanner(BaseAgent):
    """Collects live device health metrics and reports all threshold breaches."""

    def __init__(
        self,
        agent_id: str = "system_health",
        root_path: Optional[str] = None,
        metrics_provider: Optional[Callable[[], dict]] = None,
    ):
        super().__init__(agent_id)
        self.root_path = root_path or (os.getenv("SystemDrive", "C:") + "\\" if os.name == "nt" else "/")
        self._metrics_provider = metrics_provider

    def collect_metrics(self) -> dict:
        if self._metrics_provider is not None:
            return self._metrics_provider()

        metrics: dict = {
            "cpu_percent": None,
            "ram_percent": None,
            "ram_available_gb": None,
            "disk_percent": None,
            "disk_free_gb": None,
            "battery_percent": None,
            "battery_plugged": None,
            "uptime_hours": None,
            "top_memory_processes": [],
        }

        try:
            usage = shutil.disk_usage(self.root_path)
            if usage.total > 0:
                metrics["disk_percent"] = round((usage.used / usage.total) * 100.0, 1)
                metrics["disk_free_gb"] = round(usage.free / (1024 ** 3), 2)
        except OSError:
            pass

        if psutil is None:
            return metrics

        try:
            metrics["cpu_percent"] = round(float(psutil.cpu_percent(interval=0.25)), 1)
        except Exception:
            pass

        try:
            vm = psutil.virtual_memory()
            metrics["ram_percent"] = round(float(vm.percent), 1)
            metrics["ram_available_gb"] = round(vm.available / (1024 ** 3), 2)
        except Exception:
            pass

        try:
            batt = psutil.sensors_battery()
            if batt is not None:
                metrics["battery_percent"] = round(float(batt.percent), 1)
                metrics["battery_plugged"] = bool(batt.power_plugged)
        except Exception:
            pass

        try:
            metrics["uptime_hours"] = round(max(0.0, (datetime.now().timestamp() - psutil.boot_time()) / 3600.0), 1)
        except Exception:
            pass

        # Read-only process name + memory % only (no cmdline args!)
        try:
            procs = []
            for p in psutil.process_iter(attrs=["pid", "name", "memory_percent"]):
                info = p.info
                mem_pct = info.get("memory_percent") or 0.0
                if mem_pct >= PROC_MEM_HIGH_PCT:
                    procs.append({
                        "pid": info.get("pid"),
                        "name": str(info.get("name") or "unknown")[:64],
                        "memory_percent": round(float(mem_pct), 1),
                    })
            procs.sort(key=lambda x: x["memory_percent"], reverse=True)
            metrics["top_memory_processes"] = procs[:5]
        except Exception:
            pass

        return metrics

    def detect_anomalies(self, data: dict) -> list[Anomaly]:
        found: list[Anomaly] = []

        # 1. CPU Load
        cpu = data.get("cpu_percent")
        if cpu is not None:
            if cpu >= CPU_CRITICAL_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="high_cpu",
                        category="performance",
                        severity=Severity.CRITICAL,
                        repair_level=RepairLevel.LEVEL_3_PROFESSIONAL,
                        description=f"CPU usage is critically high at {cpu:.1f}% (threshold: {CPU_CRITICAL_PCT:.0f}%).",
                        recommendation="Close intensive workloads immediately; if CPU remains maxed when idle, inspect cooling or malware.",
                        metadata={"cpu_percent": cpu},
                    )
                )
            elif cpu >= CPU_HIGH_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="high_cpu",
                        category="performance",
                        severity=Severity.HIGH,
                        repair_level=RepairLevel.LEVEL_2_APPROVAL,
                        description=f"CPU usage is elevated at {cpu:.1f}% (threshold: {CPU_HIGH_PCT:.0f}%).",
                        recommendation="Review active background apps and close unnecessary tasks after confirming.",
                        metadata={"cpu_percent": cpu},
                    )
                )

        # 2. RAM Pressure
        ram = data.get("ram_percent")
        if ram is not None:
            if ram >= RAM_CRITICAL_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="low_memory",
                        category="memory",
                        severity=Severity.CRITICAL,
                        repair_level=RepairLevel.LEVEL_2_APPROVAL,
                        description=f"RAM usage is critically high at {ram:.1f}% (available: {data.get('ram_available_gb')} GB).",
                        recommendation="Save work and close heavy applications right away to prevent crashes or freezes.",
                        metadata={"ram_percent": ram, "ram_available_gb": data.get("ram_available_gb")},
                    )
                )
            elif ram >= RAM_HIGH_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="low_memory",
                        category="memory",
                        severity=Severity.HIGH,
                        repair_level=RepairLevel.LEVEL_2_APPROVAL,
                        description=f"RAM usage is high at {ram:.1f}% (available: {data.get('ram_available_gb')} GB).",
                        recommendation="Close unused browser tabs or background apps with user approval.",
                        metadata={"ram_percent": ram, "ram_available_gb": data.get("ram_available_gb")},
                    )
                )

        # 3. Disk Usage
        disk = data.get("disk_percent")
        if disk is not None:
            if disk >= DISK_CRITICAL_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="low_disk",
                        category="storage",
                        severity=Severity.CRITICAL,
                        repair_level=RepairLevel.LEVEL_2_APPROVAL,
                        description=f"Primary storage is {disk:.1f}% full (only {data.get('disk_free_gb')} GB free).",
                        recommendation="Run safe temp cleanup first and free up disk space immediately to avoid OS instability.",
                        metadata={"disk_percent": disk, "disk_free_gb": data.get("disk_free_gb")},
                    )
                )
            elif disk >= DISK_MEDIUM_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="low_disk",
                        category="storage",
                        severity=Severity.MEDIUM,
                        repair_level=RepairLevel.LEVEL_2_APPROVAL,
                        description=f"Primary storage is {disk:.1f}% full ({data.get('disk_free_gb')} GB free).",
                        recommendation="Clear stale temporary files and review large unused apps to keep 15% free space.",
                        metadata={"disk_percent": disk, "disk_free_gb": data.get("disk_free_gb")},
                    )
                )

        # 4. Battery
        batt_pct = data.get("battery_percent")
        batt_plugged = data.get("battery_plugged")
        if batt_pct is not None and batt_plugged is False:
            if batt_pct <= BATTERY_CRITICAL_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="battery_critical",
                        category="battery",
                        severity=Severity.HIGH,
                        repair_level=RepairLevel.LEVEL_2_APPROVAL,
                        description=f"Battery is critically low at {batt_pct:.1f}% and unplugged.",
                        recommendation="Save open work immediately and connect your charger.",
                        metadata={"battery_percent": batt_pct, "battery_plugged": False},
                    )
                )
            elif batt_pct <= BATTERY_LOW_PCT:
                found.append(
                    Anomaly(
                        anomaly_id=self._make_id(),
                        agent_id=self.agent_id,
                        anomaly_type="battery_low",
                        category="battery",
                        severity=Severity.LOW,
                        repair_level=RepairLevel.LEVEL_1_AUTO,
                        description=f"Battery is low at {batt_pct:.1f}% and unplugged.",
                        recommendation="Enable battery saver mode and connect a charger soon.",
                        metadata={"battery_percent": batt_pct, "battery_plugged": False},
                    )
                )

        # 5. Heavy single process
        for proc in data.get("top_memory_processes", []):
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="runaway_process",
                    category="memory",
                    severity=Severity.MEDIUM,
                    repair_level=RepairLevel.LEVEL_2_APPROVAL,
                    description=f"Process '{proc['name']}' is using {proc['memory_percent']:.1f}% of system RAM.",
                    recommendation="Verify this application is expected; restart or close it only with user approval.",
                    metadata={"process_name": proc["name"], "pid": proc.get("pid"), "memory_percent": proc["memory_percent"]},
                )
            )

        # 6. Long uptime advisory
        uptime = data.get("uptime_hours")
        if uptime is not None and uptime >= UPTIME_ADVISORY_HOURS:
            days = round(uptime / 24.0, 1)
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="high_uptime",
                    category="system",
                    severity=Severity.LOW,
                    repair_level=RepairLevel.LEVEL_1_AUTO,
                    description=f"Device has been running for {days} days without a restart.",
                    recommendation="Restart your device when convenient to clear memory and apply pending security updates.",
                    metadata={"uptime_hours": uptime, "uptime_days": days},
                )
            )

        return found

    def detect_anomaly(self, data: dict) -> Optional[Anomaly]:
        found = self.detect_anomalies(data)
        return max(found, key=lambda a: a.severity.rank) if found else None

    def monitor_all(self) -> list[Anomaly]:
        self.status = AgentStatus.MONITORING
        metrics = self.collect_metrics()
        found = self.detect_anomalies(metrics)
        self.status = AgentStatus.ANOMALY_DETECTED if found else AgentStatus.IDLE
        return found

    def monitor(self) -> Optional[Anomaly]:
        found = self.monitor_all()
        return max(found, key=lambda a: a.severity.rank) if found else None
