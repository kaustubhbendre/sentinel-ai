"""
tests/test_sentinel.py
Deterministic unit + integration tests for Sentinel AI core & legacy modules.
Run with: pytest tests/ -v
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.base_agent import Anomaly, Severity, AgentStatus, RepairLevel
from agents.it_monitor_agent import ITMonitorAgent
from agents.biz_monitor_agent import BizMonitorAgent
from rag.rag_engine import RAGEngine
from actions.action_engine import ActionEngine, ActionResult
from orchestrator.orchestrator import Orchestrator, sanitize_prompt_text
from utils.incident_log import IncidentLog, IncidentStatus


class TestSeverityAndModels:

    def test_severity_numeric_ordering(self):
        """Regression test: LOW < MEDIUM < HIGH < CRITICAL (never alphabetical)."""
        assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
        assert Severity.CRITICAL > Severity.MEDIUM

    def test_anomaly_assigns_default_repair_level(self):
        low = Anomaly(anomaly_id="a1", agent_id="t", anomaly_type="x", description="d", severity=Severity.LOW)
        med = Anomaly(anomaly_id="a2", agent_id="t", anomaly_type="x", description="d", severity=Severity.MEDIUM)
        crit = Anomaly(anomaly_id="a3", agent_id="t", anomaly_type="x", description="d", severity=Severity.CRITICAL)
        assert low.repair_level == RepairLevel.LEVEL_1_AUTO
        assert med.repair_level == RepairLevel.LEVEL_2_APPROVAL
        assert crit.repair_level == RepairLevel.LEVEL_3_PROFESSIONAL


class TestITMonitorAgent:

    def setup_method(self):
        self.agent = ITMonitorAgent(agent_id="test_it_agent")

    def test_agent_initialises_correctly(self):
        assert self.agent.agent_id == "test_it_agent"
        assert self.agent.status == AgentStatus.IDLE

    def test_detects_server_down(self):
        anomaly = self.agent.detect_anomaly({"name": "web-01", "cpu": 0.3, "uptime": False})
        assert anomaly is not None
        assert anomaly.anomaly_type == "server_down"
        assert anomaly.severity == Severity.CRITICAL

    def test_detects_high_cpu(self):
        anomaly = self.agent.detect_anomaly({"name": "db-01", "cpu": 0.92, "uptime": True})
        assert anomaly is not None
        assert anomaly.anomaly_type == "high_cpu"
        assert anomaly.severity in (Severity.HIGH, Severity.CRITICAL)

    def test_no_anomaly_on_healthy_server(self):
        assert self.agent.detect_anomaly({"name": "api-01", "cpu": 0.30, "uptime": True}) is None

    def test_monitor_all_returns_multiple_issues(self):
        self.agent.server_list = [
            {"name": "web-01", "cpu": 0.92, "uptime": True},
            {"name": "api-01", "cpu": 0.20, "uptime": False},
        ]
        found = self.agent.monitor_all()
        assert len(found) == 2
        assert {a.anomaly_type for a in found} == {"high_cpu", "server_down"}

    def test_server_down_takes_priority_over_high_cpu(self):
        anomaly = self.agent.detect_anomaly({"name": "web-01", "cpu": 0.99, "uptime": False})
        assert anomaly.anomaly_type == "server_down"


class TestBizMonitorAgent:

    def setup_method(self):
        self.agent = BizMonitorAgent(agent_id="test_biz_agent")

    def test_detects_sla_breach(self):
        order = {"order_id": "ORD-X", "customer": "Test User", "delay_hours": 73, "status": "critical_delay"}
        anomaly = self.agent.detect_anomaly(order)
        assert anomaly is not None
        assert anomaly.anomaly_type == "sla_breach"
        assert anomaly.severity == Severity.CRITICAL

    def test_detects_high_and_medium_delay(self):
        high = self.agent.detect_anomaly({"order_id": "ORD-Y", "customer": "A", "delay_hours": 50})
        med = self.agent.detect_anomaly({"order_id": "ORD-Z", "customer": "B", "delay_hours": 30})
        assert high.severity == Severity.HIGH
        assert med.severity == Severity.MEDIUM

    def test_monitor_picks_critical_over_medium(self, monkeypatch):
        """Regression test: critical SLA breach must beat medium delay."""
        monkeypatch.setattr(
            self.agent,
            "_fetch_orders",
            lambda: [
                {"order_id": "ORD-1", "customer": "A", "delay_hours": 30},
                {"order_id": "ORD-2", "customer": "B", "delay_hours": 80},
            ],
        )
        worst = self.agent.monitor()
        assert worst is not None
        assert worst.severity == Severity.CRITICAL
        assert worst.anomaly_type == "sla_breach"

    def test_no_anomaly_on_time_order(self):
        assert self.agent.detect_anomaly({"order_id": "ORD-OK", "customer": "Happy", "delay_hours": 1}) is None


class TestRAGEngine:

    def setup_method(self):
        self.rag = RAGEngine()

    def test_returns_context_for_device_and_legacy_types(self):
        for key in ("server_down", "low_memory", "temp_files_bloat", "security_open_ports"):
            ctx = self.rag.get_context(key)
            assert len(ctx) > 20

    def test_returns_fallback_for_unknown_type(self):
        ctx = self.rag.get_context("alien_invasion")
        assert "no specific runbook" in ctx.lower()

    def test_embed_query_raises_without_provider(self):
        with pytest.raises(NotImplementedError):
            self.rag.embed_query("test query")

    def test_embed_query_uses_custom_provider(self):
        rag = RAGEngine(embed_fn=lambda q: [float(len(q)), 1.0])
        assert rag.embed_query("hi") == [2.0, 1.0]


class TestActionEngine:

    def setup_method(self):
        self.engine = ActionEngine()

    def test_restart_server_deterministic(self):
        ok = self.engine.restart_server("test-01", force_success=True)
        fail = self.engine.restart_server("test-01", force_success=False)
        assert ok.success is True
        assert fail.success is False

    def test_send_email_rejects_invalid_recipient(self):
        res = self.engine.send_email("not-an-email", "Test", "ORD-1", 12)
        assert res.success is False

    def test_send_email_demo_mode_succeeds(self):
        self.engine._email_sender = ""
        self.engine._email_password = ""
        result = self.engine.send_email("test@example.com", "Test Customer", "ORD-TEST", 48)
        assert isinstance(result, ActionResult)
        assert result.success is True

    def test_create_ticket_ids_are_unique(self):
        ids = {self.engine.create_ticket("T", "D").details["ticket_id"] for _ in range(25)}
        assert len(ids) == 25


class TestIncidentLog:

    def _make_anomaly(self):
        return Anomaly(
            anomaly_id="test-123",
            agent_id="system_health",
            anomaly_type="low_memory",
            description="RAM at 90%.",
            severity=Severity.HIGH,
            metadata={"ram_percent": 90.0},
        )

    def test_unique_incident_ids(self):
        ids = {IncidentLog.create(self._make_anomaly()).incident_id for _ in range(25)}
        assert len(ids) == 25

    def test_save_works_for_bare_filename(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        log = IncidentLog.create(self._make_anomaly())
        saved = log.save("incidents.jsonl")
        assert os.path.exists(saved)

    def test_lifecycle_and_serialization(self):
        log = IncidentLog.create(self._make_anomaly(), llm_reasoning="Check heavy apps.")
        assert log.status == IncidentStatus.OPEN
        log.update_status(IncidentStatus.RESOLVED, "Closed unused app.")
        assert log.status == IncidentStatus.RESOLVED
        assert log.resolved_at is not None
        d = log.to_dict()
        for key in ("incident_id", "anomaly_type", "severity", "status", "created_at", "actions_taken", "llm_reasoning"):
            assert key in d


class TestOrchestrator:

    def test_sanitize_prompt_text(self):
        dirty = "hello\x00\x07world" + ("a" * 1000)
        clean = sanitize_prompt_text(dirty, max_length=50)
        assert "\x00" not in clean
        assert len(clean) == 50

    def test_monitor_does_not_short_circuit_agents(self, monkeypatch):
        a1 = ITMonitorAgent()
        a1.server_list = [{"name": "srv-1", "cpu": 0.90, "uptime": True}]
        a2 = BizMonitorAgent()
        monkeypatch.setattr(
            a1,
            "_fetch_metrics",
            lambda: [{"name": "srv-1", "cpu": 0.90, "uptime": True}],
        )
        monkeypatch.setattr(
            a2,
            "_fetch_orders",
            lambda: [
                {"order_id": "ORD-1", "customer": "A", "delay_hours": 30},
                {"order_id": "ORD-2", "customer": "B", "delay_hours": 80},
            ],
        )
        orch = Orchestrator(agents=[a1, a2])
        orch._groq_client = None
        state = {
            "anomaly": None, "anomalies": [], "context": "", "llm_decision": "",
            "action_taken": "", "action_result": None, "escalate": False, "incident_id": "",
        }
        state = orch.node_monitor(state)
        assert len(state["anomalies"]) == 3
        assert state["anomaly"]["severity"] == "critical"

    def test_dispatch_does_not_fabricate_email(self):
        orch = Orchestrator()
        res = orch.dispatch_action(
            {"anomaly_type": "sla_breach", "severity": "critical", "metadata": {"customer": "Test User", "order_id": "ORD-1"}},
            "Internal operator note",
        )
        assert res.action_type == "create_ticket"
        assert res.success is True
