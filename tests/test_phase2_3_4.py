"""
tests/test_phase2_3_4.py
Tests for:
- Phase 2: SQLite FTS5 KnowledgeStore, AIAdvisor, and 3-level RepairEngine
- Phase 3: CryptoVault (AES-256-GCM), Ed25519 updates, AuthService (RBAC + lockout), AuditLog chain
- Phase 4: FastAPI REST & static dashboard endpoints
"""

import base64
import os
import sqlite3
import sys
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from actions.ai_advisor import AIAdvisor
from actions.repair_engine import RepairEngine
from api.server import create_app
from rag.knowledge_store import KnowledgeStore
from security.audit_log import AuditLog
from security.auth import AuthService, Role, has_permission
from security.crypto_vault import CryptoVault, verify_update_signature


class TestKnowledgeStoreAndAdvisor:

    def test_fts5_search_and_learn_pattern(self, tmp_path):
        kb = KnowledgeStore(db_path=str(tmp_path / "kb.db"))
        hits = kb.search("firewall disabled")
        assert any(h["pattern_key"] == "security_firewall_off" for h in hits)

        saved = kb.learn_pattern(
            pattern_key="wifi_drop",
            title="Frequent Wi-Fi Disconnects",
            category="network",
            root_cause="Power saving or outdated wireless drivers.",
            steps="1. Update Wi-Fi driver.\n2. Check router signal.",
            repair_level="level_2_approval",
        )
        assert saved["pattern_key"] == "wifi_drop"
        assert kb.get_by_key("wifi_drop")["source"] == "learned"

    def test_ai_advisor_offline_fallback(self, tmp_path):
        kb = KnowledgeStore(db_path=str(tmp_path / "kb.db"))
        advisor = AIAdvisor(knowledge_store=kb)
        advisor._client = None
        exp = advisor.explain_finding({
            "anomaly_type": "low_disk",
            "description": "Primary storage is 90% full.",
            "severity": "medium",
            "repair_level": "level_2_approval",
        })
        assert "Storage" in exp["title"]
        assert exp["source"] == "offline_kb"
        assert "steps" in exp and len(exp["steps"]) > 10


class TestRepairEngine:

    def test_level1_cleans_only_stale_temp_files(self, tmp_path):
        stale = tmp_path / "old.tmp"
        recent = tmp_path / "new.tmp"
        stale.write_bytes(b"a" * 2048)
        recent.write_bytes(b"b" * 1024)

        old_time = time.time() - (48 * 3600)
        os.utime(stale, (old_time, old_time))

        engine = RepairEngine(temp_dirs=[str(tmp_path)], temp_grace_hours=24.0)

        # Dry run must not delete anything.
        dry = engine.clean_stale_temp_files(dry_run=True)
        assert dry["removed_files"] == 1
        assert stale.exists()

        # Real cleanup removes only the stale file.
        real = engine.clean_stale_temp_files(dry_run=False)
        assert real["removed_files"] == 1
        assert not stale.exists()
        assert recent.exists()

    def test_level2_requires_single_use_approval_token(self):
        engine = RepairEngine(temp_dirs=[])
        finding = {
            "anomaly_id": "f-200",
            "anomaly_type": "security_open_ports",
            "repair_level": "level_2_approval",
            "recommendation": "Restrict port to localhost.",
        }

        # Without token -> blocked.
        blocked = engine.apply_repair(finding)
        assert blocked.status == "blocked"

        # With valid token -> allowed once.
        approval = engine.request_approval(finding, approved_by="admin")
        allowed = engine.apply_repair(finding, approval_token=approval["approval_token"])
        assert allowed.status == "guidance_only"

        # Replaying the same token -> blocked.
        replayed = engine.apply_repair(finding, approval_token=approval["approval_token"])
        assert replayed.status == "blocked"

    def test_level3_never_auto_modifies(self):
        engine = RepairEngine(temp_dirs=[])
        finding = {
            "anomaly_id": "f-300",
            "anomaly_type": "system_error",
            "repair_level": "level_3_professional",
        }
        res = engine.apply_repair(finding)
        assert res.status == "guidance_only"
        assert "NOT modify" in res.message


class TestSecuritySuite:

    def test_aes_gcm_roundtrip_and_tamper_detection(self, tmp_path):
        vault = CryptoVault(key_path=tmp_path / ".vault.key")
        payload = {"scan_id": "SCAN-1", "health_score": 88}
        token = vault.encrypt_json(payload)
        assert "SCAN-1" not in token
        assert vault.decrypt_json(token) == payload

        # Tampering ciphertext must fail authentication tag verification.
        bad = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
        with pytest.raises(Exception):
            vault.decrypt_json(bad)

    def test_ed25519_update_signature(self):
        priv = Ed25519PrivateKey.generate()
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pub_b64 = base64.b64encode(pub_raw).decode("ascii")
        manifest = b'{"version":"2.0.1","sha256":"abc123"}'
        sig_b64 = base64.b64encode(priv.sign(manifest)).decode("ascii")

        assert verify_update_signature(manifest, sig_b64, pub_b64) is True
        assert verify_update_signature(manifest + b"!", sig_b64, pub_b64) is False

    def test_auth_rbac_and_lockout(self, tmp_path):
        auth = AuthService(db_path=str(tmp_path / "sec.db"))
        first = auth.register("owner", "StrongPass!1", role="admin")
        assert first["role"] == "admin"

        # Later self-registration cannot escalate to admin.
        with pytest.raises(ValueError):
            auth.register("intruder", "StrongPass!2", role="admin")

        viewer = auth.register("guest", "StrongPass!3", role="viewer")
        assert viewer["role"] == "viewer"
        assert has_permission(Role.VIEWER.value, "scan:read") is True
        assert has_permission(Role.VIEWER.value, "repair:level1") is False

        ok = auth.authenticate("owner", "StrongPass!1")
        assert ok is not None and auth.verify_token(ok["token"])["username"] == "owner"

        for _ in range(8):
            assert auth.authenticate("guest", "WrongPass!", client_key="1.2.3.4") is None
        with pytest.raises(PermissionError):
            auth.authenticate("guest", "WrongPass!", client_key="1.2.3.4")

    def test_audit_log_detects_tampering(self, tmp_path):
        db = str(tmp_path / "audit.db")
        audit = AuditLog(db_path=db)
        audit.record("owner", "login", "ok")
        audit.record("owner", "device_scan", "ok", {"health_score": 92})
        valid, bad_id = audit.verify_integrity()
        assert valid is True and bad_id is None

        # Simulate attacker modifying a historical log row directly in SQLite.
        conn = sqlite3.connect(db)
        conn.execute("UPDATE audit_events SET outcome = 'tampered' WHERE id = 1")
        conn.commit()
        conn.close()

        valid2, bad_id2 = audit.verify_integrity()
        assert valid2 is False and bad_id2 == 1


class TestFastAPIApp:

    def test_end_to_end_api_flow(self, tmp_path):
        app = create_app(data_dir=tmp_path)
        client = TestClient(app)

        # Public health check & static dashboard
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["needs_setup"] is True
        assert "X-Content-Type-Options" in h.headers
        assert client.get("/").status_code == 200

        # Unauthenticated scan rejected
        assert client.post("/api/scan").status_code == 401

        # First account becomes Admin
        reg = client.post("/api/auth/register", json={"username": "admin_user", "password": "SafePassword123"})
        assert reg.status_code == 200
        token = reg.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        assert reg.json()["user"]["role"] == "admin"

        # Viewer account cannot run scans
        v_reg = client.post("/api/auth/register", json={"username": "viewer_one", "password": "SafePassword123", "role": "viewer"})
        v_headers = {"Authorization": f"Bearer {v_reg.json()['token']}"}
        assert client.post("/api/scan", headers=v_headers).status_code == 403

        # Admin runs scan, retrieves encrypted history, checks audit integrity, searches KB
        scan = client.post("/api/scan", headers=headers)
        assert scan.status_code == 200
        scan_data = scan.json()
        assert "scan_id" in scan_data and "ai_summary" in scan_data

        scans = client.get("/api/scans", headers=headers)
        assert scans.status_code == 200 and len(scans.json()["scans"]) == 1

        audit = client.get("/api/audit", headers=headers)
        assert audit.status_code == 200 and audit.json()["chain_valid"] is True

        kb = client.get("/api/kb?q=battery", headers=headers)
        assert kb.status_code == 200 and len(kb.json()["patterns"]) >= 1
