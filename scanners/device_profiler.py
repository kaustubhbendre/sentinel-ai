"""
scanners/device_profiler.py
Privacy-first device identification and hardware/OS specification summary.
Never collects usernames, hostnames, serial numbers, MAC addresses, or personal paths.
"""

import os
import platform
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

try:
    import psutil
except ImportError:  # pragma: no cover - fallback when psutil is absent
    psutil = None


@dataclass
class DeviceInfo:
    device_type: str                 # "laptop", "desktop", "tablet", "mobile", "server", "unknown"
    os_name: str
    os_version: str
    architecture: str
    cpu_cores_logical: int
    cpu_cores_physical: Optional[int]
    ram_total_gb: float
    disk_total_gb: float
    disk_free_gb: float
    has_battery: bool
    battery_percent: Optional[float]
    battery_plugged: Optional[bool]
    uptime_hours: Optional[float]
    python_version: str
    permission_scope: str = "standard_user"
    collected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return {
            "device_type": self.device_type,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "architecture": self.architecture,
            "cpu_cores_logical": self.cpu_cores_logical,
            "cpu_cores_physical": self.cpu_cores_physical,
            "ram_total_gb": self.ram_total_gb,
            "disk_total_gb": self.disk_total_gb,
            "disk_free_gb": self.disk_free_gb,
            "has_battery": self.has_battery,
            "battery_percent": self.battery_percent,
            "battery_plugged": self.battery_plugged,
            "uptime_hours": self.uptime_hours,
            "python_version": self.python_version,
            "permission_scope": self.permission_scope,
            "collected_at": self.collected_at,
        }


class DeviceProfiler:
    """Identifies device type and baseline hardware profile without collecting personal identifiers."""

    def __init__(self, root_path: Optional[str] = None):
        self.root_path = root_path or self._default_disk_root()

    @staticmethod
    def _default_disk_root() -> str:
        if os.name == "nt":
            drive = os.getenv("SystemDrive", "C:")
            return drive + "\\"
        return "/"

    @staticmethod
    def infer_device_type(os_name: str, has_battery: bool, machine: str) -> str:
        os_lower = os_name.lower()
        arch_lower = machine.lower()
        if "android" in os_lower or "ios" in os_lower:
            return "mobile"
        if has_battery:
            return "laptop"
        if "linux" in os_lower and ("aarch64" in arch_lower or "arm" in arch_lower):
            return "unknown"
        if "windows" in os_lower or "darwin" in os_lower or "linux" in os_lower:
            return "desktop"
        return "unknown"

    def profile(self) -> DeviceInfo:
        os_name = platform.system() or "Unknown"
        os_version = platform.release() or platform.version()
        architecture = platform.machine() or "unknown"
        cpu_logical = os.cpu_count() or 1
        cpu_physical = None
        ram_total_gb = 0.0
        has_battery = False
        battery_percent = None
        battery_plugged = None
        uptime_hours = None

        disk_total_gb = 0.0
        disk_free_gb = 0.0
        try:
            usage = shutil.disk_usage(self.root_path)
            disk_total_gb = round(usage.total / (1024 ** 3), 2)
            disk_free_gb = round(usage.free / (1024 ** 3), 2)
        except OSError:
            pass

        if psutil is not None:
            try:
                cpu_physical = psutil.cpu_count(logical=False)
            except Exception:
                pass
            try:
                ram_total_gb = round(psutil.virtual_memory().total / (1024 ** 3), 2)
            except Exception:
                pass
            try:
                batt = psutil.sensors_battery()
                if batt is not None:
                    has_battery = True
                    battery_percent = round(float(batt.percent), 1)
                    battery_plugged = bool(batt.power_plugged)
            except Exception:
                pass
            try:
                boot_ts = psutil.boot_time()
                uptime_hours = round(max(0.0, (datetime.now().timestamp() - boot_ts) / 3600.0), 1)
            except Exception:
                pass

        device_type = self.infer_device_type(os_name, has_battery, architecture)
        permission_scope = (
            "sandboxed_mobile" if device_type == "mobile" else "standard_user"
        )

        return DeviceInfo(
            device_type=device_type,
            os_name=os_name,
            os_version=os_version,
            architecture=architecture,
            cpu_cores_logical=cpu_logical,
            cpu_cores_physical=cpu_physical,
            ram_total_gb=ram_total_gb,
            disk_total_gb=disk_total_gb,
            disk_free_gb=disk_free_gb,
            has_battery=has_battery,
            battery_percent=battery_percent,
            battery_plugged=battery_plugged,
            uptime_hours=uptime_hours,
            python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            permission_scope=permission_scope,
        )
