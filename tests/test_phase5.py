"""
tests/test_phase5.py
Tests for Phase 5 desktop launcher, frozen asset path resolution, and mobile companion API.
"""

import os
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import launcher
from api.server import _resolve_web_dir, create_app
from utils.incident_log import get_data_dir


class TestLauncherAndPaths:

    def test_find_free_port_returns_valid_port(self):
        port = launcher.find_free_port(preferred=18120)
        assert 18120 <= port < 18140

    def test_frozen_paths_use_meipass_and_user_data_dir(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
        monkeypatch.delenv("SENTINEL_DATA_DIR", raising=False)

        assert _resolve_web_dir() == tmp_path / "web"
        data_dir = get_data_dir()
        assert "SentinelAI" in str(data_dir) or "sentinel-ai" in str(data_dir)


class TestMobileCompanionAPI:

    def test_mobile_scan_returns_triage_and_saves_encrypted_report(self, tmp_path):
        app = create_app(data_dir=tmp_path)
        client = TestClient(app)

        reg = client.post("/api/auth/register", json={"username": "phone_owner", "password": "SafePassword123"})
        headers = {"Authorization": f"Bearer {reg.json()['token']}"}

        resp = client.post(
            "/api/mobile/scan",
            headers=headers,
            json={
                "device_type": "mobile",
                "os_name": "Android",
                "os_version": "15",
                "architecture": "arm64",
                "ram_total_gb": 8.0,
                "ram_percent": 90.0,
                "disk_total_gb": 128.0,
                "disk_free_gb": 10.0,
                "battery_percent": 14.0,
                "battery_plugged": False,
                "app_crash_count_24h": 6,
                "os_security_ok": False,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["scan_id"].startswith("MOB-")
        assert data["device"]["permission_scope"] == "sandboxed_mobile"
        types = {f["anomaly_type"] for f in data["findings"]}
        assert {"low_memory", "low_disk", "battery_low", "app_crash", "security_firewall_off"} <= types

        # Confirm encrypted history includes the mobile report.
        scans = client.get("/api/scans", headers=headers).json()["scans"]
        assert any(s["scan_id"] == data["scan_id"] for s in scans)

    def test_pwa_and_live_metrics_endpoints(self, tmp_path):
        app = create_app(data_dir=tmp_path)
        client = TestClient(app)

        mf = client.get("/manifest.json")
        assert mf.status_code == 200
        assert mf.json()["display"] == "standalone"

        sw = client.get("/sw.js")
        assert sw.status_code == 200
        assert "CACHE_NAME" in sw.text

        assert client.get("/api/metrics/live").status_code == 401
        reg = client.post("/api/auth/register", json={"username": "metrics_user", "password": "SafePassword123"})
        headers = {"Authorization": f"Bearer {reg.json()['token']}"}
        live = client.get("/api/metrics/live", headers=headers)
        assert live.status_code == 200
        body = live.json()
        assert "cpu_percent" in body and "ram_percent" in body and "disk_percent" in body
