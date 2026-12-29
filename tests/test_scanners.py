"""
tests/test_scanners.py
Tests for Phase 1 real device profiling, health, storage cleanup, security posture, and DiagnosticEngine.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.base_agent import RepairLevel, Severity
from scanners.device_profiler import DeviceProfiler
from scanners.diagnostic_engine import DeviceDiagnosticEngine
from scanners.security_event_scanner import SecurityEventScanner
from scanners.storage_cleanup_scanner import StorageCleanupScanner
from scanners.system_health_scanner import SystemHealthScanner


class TestDeviceProfiler:

    def test_infer_device_type(self):
        assert DeviceProfiler.infer_device_type("Windows", True, "AMD64") == "laptop"
        assert DeviceProfiler.infer_device_type("Windows", False, "AMD64") == "desktop"
        assert DeviceProfiler.infer_device_type("Android", True, "aarch64") == "mobile"
        assert DeviceProfiler.infer_device_type("iOS", True, "arm64") == "mobile"

    def test_profile_returns_privacy_safe_fields(self):
        info = DeviceProfiler().profile().to_dict()
        assert info["os_name"]
        assert info["cpu_cores_logical"] >= 1
        assert info["disk_total_gb"] >= 0
        # Ensure no personal identifiers leak into DeviceInfo
        for forbidden in ("username", "hostname", "mac_address", "serial_number"):
            assert forbidden not in info


class TestSystemHealthScanner:

    def test_healthy_metrics_return_no_anomalies(self):
        scanner = SystemHealthScanner(
            metrics_provider=lambda: {
                "cpu_percent": 22.0,
                "ram_percent": 45.0,
                "ram_available_gb": 8.0,
                "disk_percent": 40.0,
                "disk_free_gb": 200.0,
                "battery_percent": 82.0,
                "battery_plugged": True,
                "uptime_hours": 12.0,
                "top_memory_processes": [],
            }
        )
        assert scanner.monitor_all() == []

    def test_detects_all_levels_properly(self):
        scanner = SystemHealthScanner(
            metrics_provider=lambda: {
                "cpu_percent": 97.5,          # CRITICAL -> LEVEL_3_PROFESSIONAL
                "ram_percent": 89.0,          # HIGH -> LEVEL_2_APPROVAL
                "ram_available_gb": 1.2,
                "disk_percent": 96.5,         # CRITICAL -> LEVEL_2_APPROVAL
                "disk_free_gb": 5.0,
                "battery_percent": 15.0,      # LOW -> LEVEL_1_AUTO
                "battery_plugged": False,
                "uptime_hours": 400.0,        # LOW -> LEVEL_1_AUTO
                "top_memory_processes": [{"pid": 999, "name": "heavy_app", "memory_percent": 31.2}],
            }
        )
        found = scanner.monitor_all()
        by_type = {a.anomaly_type: a for a in found}
        assert by_type["high_cpu"].repair_level == RepairLevel.LEVEL_3_PROFESSIONAL
        assert by_type["low_memory"].severity == Severity.HIGH
        assert by_type["low_disk"].severity == Severity.CRITICAL
        assert by_type["battery_low"].repair_level == RepairLevel.LEVEL_1_AUTO
        assert by_type["high_uptime"].repair_level == RepairLevel.LEVEL_1_AUTO
        assert by_type["runaway_process"].metadata["process_name"] == "heavy_app"


class TestStorageCleanupScanner:

    def test_measures_temp_dir_without_exposing_filenames(self, tmp_path):
        secret_file = tmp_path / "private_temp_name_xyz.tmp"
        secret_file.write_bytes(b"x" * (1024 * 1024))  # 1 MB
        scanner = StorageCleanupScanner(temp_dirs=[str(tmp_path)])
        metrics = scanner.measure_temp_usage()
        assert metrics["temp_file_count"] == 1
        assert metrics["temp_size_mb"] == pytest.approx(1.0, abs=0.05)
        assert "private_temp_name_xyz" not in str(metrics)

    def test_flags_large_temp_bloat_as_level_1(self):
        scanner = StorageCleanupScanner(temp_dirs=[])
        low = scanner.detect_anomaly({"temp_size_mb": 400.0, "temp_file_count": 120, "truncated": False})
        med = scanner.detect_anomaly({"temp_size_mb": 2500.0, "temp_file_count": 900, "truncated": False})
        assert low is not None and low.repair_level == RepairLevel.LEVEL_1_AUTO
        assert med is not None and med.severity == Severity.MEDIUM and med.repair_level == RepairLevel.LEVEL_1_AUTO


class TestSecurityEventScanner:

    def test_detects_security_and_crash_findings(self):
        scanner = SecurityEventScanner(
            check_windows_cmd=False,
            posture_provider=lambda: {
                "exposed_risky_ports": [{"port": 445, "service": "SMB", "bind": "0.0.0.0"}],
                "firewall_enabled": False,
                "defender_realtime_enabled": False,
                "app_crash_count_24h": 7,
                "critical_system_errors_24h": 4,
            },
        )
        found = scanner.monitor_all()
        by_type = {a.anomaly_type: a for a in found}
        assert by_type["security_firewall_off"].severity == Severity.HIGH
        assert by_type["security_defender_off"].severity == Severity.CRITICAL
        assert by_type["security_open_ports"].severity == Severity.MEDIUM
        assert by_type["app_crash"].severity == Severity.MEDIUM
        assert by_type["system_error"].repair_level == RepairLevel.LEVEL_3_PROFESSIONAL


class TestDiagnosticEngine:

    def test_runs_full_scan_and_reports_progress(self):
        steps = []
        health = SystemHealthScanner(
            metrics_provider=lambda: {
                "cpu_percent": 30.0, "ram_percent": 50.0, "ram_available_gb": 6.0,
                "disk_percent": 50.0, "disk_free_gb": 100.0, "battery_percent": 90.0,
                "battery_plugged": True, "uptime_hours": 5.0, "top_memory_processes": [],
            }
        )
        sec = SecurityEventScanner(
            check_windows_cmd=False,
            posture_provider=lambda: {
                "exposed_risky_ports": [{"port": 3389, "service": "RDP", "bind": "0.0.0.0"}],
                "firewall_enabled": True,
                "defender_realtime_enabled": True,
                "app_crash_count_24h": 0,
                "critical_system_errors_24h": 0,
            },
        )
        engine = DeviceDiagnosticEngine(scanners=[health, sec])
        report = engine.run_scan(progress_callback=lambda s, p: steps.append((s, p)))

        assert report.scan_id.startswith("SCAN-")
        assert report.health_score == 90
        assert report.security_score == 90
        assert report.status == "attention_needed"
        assert len(report.findings) == 1
        assert report.findings[0]["guidance"]
        assert steps[-1][1] == 100
