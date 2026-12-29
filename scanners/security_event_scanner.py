"""
scanners/security_event_scanner.py
Read-only security posture and recent crash/system-error scanner.
Never runs shell commands (shell=False), never alters settings, and never collects personal data.
"""

import json
import os
import subprocess
from typing import Callable, Optional

from agents.base_agent import AgentStatus, Anomaly, BaseAgent, RepairLevel, Severity

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

# High-risk ports when bound to all network interfaces (0.0.0.0 / ::)
RISKY_EXPOSED_PORTS = {
    21: "FTP",
    23: "Telnet",
    135: "Windows RPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
}


class SecurityEventScanner(BaseAgent):
    """Checks exposed risky ports, OS firewall/antivirus posture, and recent crash counts."""

    def __init__(
        self,
        agent_id: str = "security_events",
        posture_provider: Optional[Callable[[], dict]] = None,
        check_windows_cmd: bool = True,
    ):
        super().__init__(agent_id)
        self._posture_provider = posture_provider
        self.check_windows_cmd = check_windows_cmd

    def _collect_exposed_ports(self) -> list[dict]:
        if psutil is None:
            return []
        exposed: list[dict] = []
        seen: set[int] = set()
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                    continue
                ip = conn.laddr.ip
                port = int(conn.laddr.port)
                if port in RISKY_EXPOSED_PORTS and port not in seen and ip in ("0.0.0.0", "::", ""):
                    seen.add(port)
                    exposed.append({"port": port, "service": RISKY_EXPOSED_PORTS[port], "bind": ip or "any"})
        except Exception:
            # Restricted environments may deny net_connections
            return []
        exposed.sort(key=lambda x: x["port"])
        return exposed

    def _probe_windows_defender_and_firewall(self) -> dict:
        info = {"firewall_enabled": None, "defender_realtime_enabled": None}
        if os.name != "nt" or not self.check_windows_cmd:
            return info

        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$fw = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled }; "
                    "$def = (Get-MpComputerStatus -ErrorAction SilentlyContinue).RealTimeProtectionEnabled; "
                    "@{ fwDisabledCount = @($fw).Count; defender = $def } | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=4,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                info["firewall_enabled"] = (int(parsed.get("fwDisabledCount", 0)) == 0)
                if parsed.get("defender") is not None:
                    info["defender_realtime_enabled"] = bool(parsed.get("defender"))
        except Exception:
            pass
        return info

    def _probe_windows_recent_errors(self) -> dict:
        counts = {"app_crash_count_24h": None, "critical_system_errors_24h": None}
        if os.name != "nt" or not self.check_windows_cmd:
            return counts

        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$since = (Get-Date).AddHours(-24); "
                    "$app = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Level=2; StartTime=$since} -MaxEvents 50 -ErrorAction SilentlyContinue).Count; "
                    "$sys = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=1; StartTime=$since} -MaxEvents 50 -ErrorAction SilentlyContinue).Count; "
                    "@{ app = $app; sys = $sys } | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                counts["app_crash_count_24h"] = int(parsed.get("app", 0))
                counts["critical_system_errors_24h"] = int(parsed.get("sys", 0))
        except Exception:
            pass
        return counts

    def collect_posture(self) -> dict:
        if self._posture_provider is not None:
            return self._posture_provider()

        posture = {
            "exposed_risky_ports": self._collect_exposed_ports(),
            "firewall_enabled": None,
            "defender_realtime_enabled": None,
            "app_crash_count_24h": None,
            "critical_system_errors_24h": None,
        }
        posture.update(self._probe_windows_defender_and_firewall())
        posture.update(self._probe_windows_recent_errors())
        return posture

    def detect_anomalies(self, data: dict) -> list[Anomaly]:
        found: list[Anomaly] = []

        # 1. Firewall disabled
        if data.get("firewall_enabled") is False:
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="security_firewall_off",
                    category="security",
                    severity=Severity.HIGH,
                    repair_level=RepairLevel.LEVEL_2_APPROVAL,
                    description="One or more operating system firewall profiles are disabled.",
                    recommendation="Re-enable OS firewall protection immediately after user approval.",
                    metadata={"firewall_enabled": False},
                )
            )

        # 2. Real-time antivirus disabled
        if data.get("defender_realtime_enabled") is False:
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="security_defender_off",
                    category="security",
                    severity=Severity.CRITICAL,
                    repair_level=RepairLevel.LEVEL_2_APPROVAL,
                    description="Real-time antivirus protection (Windows Defender) is turned off.",
                    recommendation="Re-enable real-time protection and run a full malware scan.",
                    metadata={"defender_realtime_enabled": False},
                )
            )

        # 3. Exposed risky listening ports
        exposed = data.get("exposed_risky_ports") or []
        if exposed:
            summary = ", ".join(f"{p['port']}/{p['service']}" for p in exposed[:6])
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="security_open_ports",
                    category="security",
                    severity=Severity.MEDIUM,
                    repair_level=RepairLevel.LEVEL_2_APPROVAL,
                    description=f"High-risk port(s) listening on all network interfaces: {summary}.",
                    recommendation="Verify these services are needed; restrict them to localhost or block via firewall.",
                    metadata={"exposed_risky_ports": exposed},
                )
            )

        # 4. Recent application errors / crashes (count only — privacy-first)
        app_crashes = data.get("app_crash_count_24h")
        if app_crashes is not None and app_crashes >= 5:
            sev = Severity.HIGH if app_crashes >= 15 else Severity.MEDIUM
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="app_crash",
                    category="stability",
                    severity=sev,
                    repair_level=RepairLevel.LEVEL_2_APPROVAL,
                    description=f"Detected {app_crashes} application error event(s) in the last 24 hours.",
                    recommendation="Update crashing apps and OS patches; check compatibility or reinstall failing software.",
                    metadata={"app_crash_count_24h": app_crashes},
                )
            )

        # 5. Critical kernel/system errors
        sys_errors = data.get("critical_system_errors_24h")
        if sys_errors is not None and sys_errors >= 1:
            sev = Severity.CRITICAL if sys_errors >= 3 else Severity.HIGH
            level = RepairLevel.LEVEL_3_PROFESSIONAL if sys_errors >= 3 else RepairLevel.LEVEL_2_APPROVAL
            found.append(
                Anomaly(
                    anomaly_id=self._make_id(),
                    agent_id=self.agent_id,
                    anomaly_type="system_error",
                    category="hardware_or_os",
                    severity=sev,
                    repair_level=level,
                    description=f"Detected {sys_errors} critical system error event(s) in the last 24 hours.",
                    recommendation="Update drivers and verify power/storage health; repeated critical faults warrant professional repair.",
                    metadata={"critical_system_errors_24h": sys_errors},
                )
            )

        return found

    def detect_anomaly(self, data: dict) -> Optional[Anomaly]:
        found = self.detect_anomalies(data)
        return max(found, key=lambda a: a.severity.rank) if found else None

    def monitor_all(self) -> list[Anomaly]:
        self.status = AgentStatus.MONITORING
        posture = self.collect_posture()
        found = self.detect_anomalies(posture)
        self.status = AgentStatus.ANOMALY_DETECTED if found else AgentStatus.IDLE
        return found

    def monitor(self) -> Optional[Anomaly]:
        found = self.monitor_all()
        return max(found, key=lambda a: a.severity.rank) if found else None
