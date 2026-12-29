"""
rag/rag_engine.py
Local-first diagnostic knowledge base with optional Pinecone integration.
(Phase 2 upgrades local lookup to SQLite FTS5 verified diagnostic patterns.)
"""

import os
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

# ── Verified local knowledge base (offline & privacy-first) ──────────────────
LOCAL_KNOWLEDGE_BASE = {
    "server_down": (
        "RUNBOOK: Server Down Procedure\n"
        "1. Attempt automated restart via SSH.\n"
        "2. If restart fails, notify on-call engineer.\n"
        "3. Check load balancer to redirect traffic.\n"
        "4. Log incident with timestamp and affected services."
    ),
    "high_cpu": (
        "RUNBOOK: High CPU Usage\n"
        "1. Identify top CPU-consuming processes.\n"
        "2. Confirm whether the workload is expected (updates, antivirus scan, build).\n"
        "3. Close unnecessary background apps or restart stuck services with user approval.\n"
        "4. If sustained above 95% with overheating, schedule hardware cooling inspection."
    ),
    "low_memory": (
        "RUNBOOK: High Memory (RAM) Pressure\n"
        "1. Identify memory-heavy browser tabs or background applications.\n"
        "2. Close unused apps safely after asking the user.\n"
        "3. Check startup programs and disable unnecessary auto-launch entries.\n"
        "4. Consider a RAM upgrade if usage stays above 85% during normal work."
    ),
    "low_disk": (
        "RUNBOOK: Low Storage Space\n"
        "1. Clear verified temporary/cache folders first (Level 1 safe cleanup).\n"
        "2. Empty Recycle Bin / Trash only with user confirmation.\n"
        "3. Identify large unused applications or installers.\n"
        "4. Maintain at least 10-15% free space to keep OS updates and SSD health optimal."
    ),
    "temp_files_bloat": (
        "RUNBOOK: Temporary File Cleanup\n"
        "1. Temporary cache files in OS temp directories can accumulate and slow devices.\n"
        "2. Only remove files older than a safe grace period inside allow-listed temp folders.\n"
        "3. Never touch Documents, Desktop, Pictures, Downloads, or application user data."
    ),
    "battery_low": (
        "RUNBOOK: Low Battery Advisory\n"
        "1. Connect the device to a certified charger.\n"
        "2. Enable battery saver mode and lower screen brightness.\n"
        "3. Close high-CPU background applications draining power."
    ),
    "battery_critical": (
        "RUNBOOK: Critical Battery Level\n"
        "1. Save all open work immediately and connect power.\n"
        "2. Check battery wear/cycle count; if fast drain persists, inspect battery health professionally."
    ),
    "runaway_process": (
        "RUNBOOK: High-Usage Background Process\n"
        "1. Verify whether the process is a legitimate OS or user task.\n"
        "2. Ask user permission before terminating any process.\n"
        "3. If unfamiliar and consuming excessive resources, run a full antivirus scan."
    ),
    "high_uptime": (
        "RUNBOOK: Reboot Recommended\n"
        "1. Device has been running for over 14 days without a full restart.\n"
        "2. Save work and reboot to apply pending OS/security patches and clear memory fragmentation."
    ),
    "security_open_ports": (
        "SECURITY GUIDE: Exposed Network Port\n"
        "1. High-risk services (Telnet, SMB, RDP, databases) bound to all interfaces increase attack surface.\n"
        "2. Restrict listening services to localhost (127.0.0.1) or block via firewall.\n"
        "3. Ask user confirmation before altering firewall rules or stopping services."
    ),
    "security_firewall_off": (
        "SECURITY GUIDE: Firewall Disabled\n"
        "1. Re-enable OS firewall protection immediately after user confirmation.\n"
        "2. Audit recently installed applications and network connections."
    ),
    "security_defender_off": (
        "SECURITY GUIDE: Real-Time Antivirus Disabled\n"
        "1. Re-enable Windows Defender / real-time protection.\n"
        "2. Run a quick malware scan once protection is active."
    ),
    "app_crash": (
        "RUNBOOK: Repeated Application Crashes\n"
        "1. Check recent OS application error logs for the crashing program.\n"
        "2. Update the application, graphics drivers, and OS patches.\n"
        "3. If crashes persist after repair/reinstall, check RAM or disk health."
    ),
    "system_error": (
        "RUNBOOK: Critical System Error Logs\n"
        "1. Review OS critical event counts for unexpected shutdowns or driver faults.\n"
        "2. Update chipset/GPU drivers and check storage SMART health.\n"
        "3. Repeated unexpected kernel/power errors warrant professional hardware inspection."
    ),
    "shipping_delay": (
        "POLICY: Shipping Delay Response\n"
        "1. Send personalised apology email within 2 hours of detection.\n"
        "2. Offer 10% discount voucher for delays > 24 hours.\n"
        "3. Escalate to logistics team for delays > 48 hours."
    ),
    "sla_breach": (
        "POLICY: SLA Breach Protocol\n"
        "1. Immediately notify account manager and logistics head.\n"
        "2. Auto-generate refund request for customer.\n"
        "3. Root cause analysis due within 24 hours."
    ),
}


class RAGEngine:
    """
    Retrieves diagnostic runbooks and guidance relevant to an anomaly type.
    Uses local knowledge base by default (offline, zero bloat, privacy-first).
    Pinecone is optional and only queried when a real embedding function is provided.
    """

    def __init__(self, index_name: Optional[str] = None, embed_fn=None):
        self.index_name = index_name or os.getenv("PINECONE_INDEX_NAME", "sentinel-ai-index")
        self._embed_fn = embed_fn
        self._pinecone_available = False
        self._index = None
        self._try_connect_pinecone()

    def _try_connect_pinecone(self) -> None:
        api_key = os.getenv("PINECONE_API_KEY", "").strip()
        if not api_key or api_key == "your_pinecone_api_key_here":
            return

        try:
            from pinecone import Pinecone
            pc = Pinecone(api_key=api_key)
            self._index = pc.Index(self.index_name)
            self._pinecone_available = True
            print(f"[RAGEngine] Connected to Pinecone index: {self.index_name}")
        except Exception as e:
            print(f"[RAGEngine] Pinecone connection failed: {e} — using local KB.")

    def embed_query(self, query: str) -> list[float]:
        """
        Convert a query to an embedding vector using the configured embedding function.
        Raises NotImplementedError instead of silently returning fake vectors.
        """
        if self._embed_fn is None:
            raise NotImplementedError(
                "No embedding provider configured. Supply embed_fn to RAGEngine or use local KB."
            )
        return list(self._embed_fn(query))

    def search(self, query_vector: list[float], top_k: int = 3) -> list[dict]:
        """Search Pinecone index for relevant runbooks."""
        if not self._pinecone_available:
            return []
        try:
            results = self._index.query(vector=query_vector, top_k=top_k, include_metadata=True)
            return results.get("matches", [])
        except Exception as e:
            print(f"[RAGEngine] Search error: {e}")
            return []

    def get_context(self, anomaly_type: str) -> str:
        """Return the most relevant diagnostic runbook for the given anomaly type."""
        if self._pinecone_available and self._embed_fn is not None:
            try:
                vector = self.embed_query(anomaly_type)
                matches = self.search(vector)
                if matches:
                    return "\n\n".join(m.get("metadata", {}).get("text", "") for m in matches)
            except Exception as e:
                print(f"[RAGEngine] Vector lookup skipped: {e}")

        context = LOCAL_KNOWLEDGE_BASE.get(anomaly_type)
        if context:
            return context

        return (
            f"No specific runbook found for '{anomaly_type}'. "
            "Apply general diagnostic triage: inspect recent changes and ask user permission before modifying the system."
        )
