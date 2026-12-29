"""
rag/knowledge_store.py
Offline, zero-bloat SQLite FTS5 knowledge base for verified diagnostic patterns.
Works completely without internet, PyTorch, or external vector databases.
"""

import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

from utils.incident_log import get_data_dir

# Default verified patterns seeded on first startup.
# Written in plain English so both users and AI prompts can read them easily.
SEED_PATTERNS = [
    {
        "pattern_key": "high_cpu",
        "title": "High CPU Usage",
        "category": "performance",
        "root_cause": "A background app, browser tab, update service, or runaway process is keeping the processor busy.",
        "steps": (
            "1. Open Task Manager / Activity Monitor and sort by CPU.\n"
            "2. Check if Windows Update or antivirus scanning is running — wait for it to finish.\n"
            "3. Close heavy unused apps after confirming you have saved your work.\n"
            "4. If CPU stays above 95% when idle and the fan roars, check for cooling dust or malware."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "low_memory",
        "title": "High Memory (RAM) Usage",
        "category": "memory",
        "root_cause": "Too many apps or browser tabs are open at once, or a program has a memory leak.",
        "steps": (
            "1. Close browser tabs and apps you are not actively using.\n"
            "2. Restart programs that have been open for days.\n"
            "3. Disable unnecessary startup apps in system settings.\n"
            "4. If RAM is regularly above 85% during light work, consider a RAM upgrade."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "low_disk",
        "title": "Low Storage Space",
        "category": "storage",
        "root_cause": "Temporary caches, old installers, or large unused files have filled up the main drive.",
        "steps": (
            "1. Run Sentinel AI Level 1 Safe Cleanup to remove stale OS temp files.\n"
            "2. Review your Downloads folder and empty Recycle Bin / Trash manually.\n"
            "3. Uninstall large apps or games you no longer use.\n"
            "4. Keep at least 10-15% free space so updates and SSD wear-leveling work properly."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "temp_files_bloat",
        "title": "Large Temporary File Cache",
        "category": "storage",
        "root_cause": "Apps and OS updates left behind stale temporary files inside the system temp directory.",
        "steps": (
            "1. Run Sentinel AI Level 1 Safe Cleanup (strictly limited to OS temp folders).\n"
            "2. Only files older than 24 hours are removed so running apps stay safe.\n"
            "3. Your Documents, Desktop, Pictures, and Downloads are never touched."
        ),
        "repair_level": "level_1_auto",
    },
    {
        "pattern_key": "battery_low",
        "title": "Low Battery Level",
        "category": "battery",
        "root_cause": "The device is running on battery power and charge has dropped below 20%.",
        "steps": (
            "1. Plug in a certified charger soon.\n"
            "2. Turn on Battery Saver mode and lower screen brightness.\n"
            "3. Close background apps you do not need right now."
        ),
        "repair_level": "level_1_auto",
    },
    {
        "pattern_key": "battery_critical",
        "title": "Critical Battery Level",
        "category": "battery",
        "root_cause": "Battery charge is at or below 10% without external power.",
        "steps": (
            "1. Save all open work immediately and connect your charger.\n"
            "2. If the battery drops quickly even after a full charge, it may need replacement by a technician."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "runaway_process",
        "title": "Memory-Heavy Background Process",
        "category": "memory",
        "root_cause": "A single running app is holding more than 25% of your total RAM.",
        "steps": (
            "1. Confirm whether you recognize the app name.\n"
            "2. Save your work inside that app and restart it normally.\n"
            "3. If the name looks suspicious, run a full antivirus scan before closing it."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "high_uptime",
        "title": "Restart Recommended (Long Uptime)",
        "category": "system",
        "root_cause": "The device has stayed powered on for more than 14 days without a full restart.",
        "steps": (
            "1. Save your open files and browser sessions.\n"
            "2. Restart the device to install pending security updates and refresh system memory."
        ),
        "repair_level": "level_1_auto",
    },
    {
        "pattern_key": "security_open_ports",
        "title": "Exposed Network Ports",
        "category": "security",
        "root_cause": "A sensitive service (such as SMB, RDP, or a local database like MySQL) is listening on all network interfaces instead of localhost only.",
        "steps": (
            "1. Check whether you intentionally share files or run a local database on the network.\n"
            "2. For local dev databases (like MySQL/Redis), bind them to 127.0.0.1 in their config.\n"
            "3. Keep your firewall set to Public on untrusted Wi-Fi networks.\n"
            "4. Ask an administrator before changing firewall or service rules."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "security_firewall_off",
        "title": "OS Firewall Disabled",
        "category": "security",
        "root_cause": "One or more firewall profiles are turned off, leaving incoming network connections unfiltered.",
        "steps": (
            "1. Re-enable your operating system firewall from Security Settings.\n"
            "2. Confirm whether you or another security suite disabled it intentionally.\n"
            "3. Avoid connecting to public Wi-Fi until protection is back on."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "security_defender_off",
        "title": "Real-Time Antivirus Disabled",
        "category": "security",
        "root_cause": "Real-time malware protection is off, exposing the device to malicious files and scripts.",
        "steps": (
            "1. Re-enable Windows Defender (or verify an active trusted antivirus is running).\n"
            "2. Run a quick malware scan once real-time protection is restored."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "app_crash",
        "title": "Repeated Application Crashes",
        "category": "stability",
        "root_cause": "Multiple application errors were logged in the last 24 hours — often caused by outdated software, bad plugins, or corrupted app data.",
        "steps": (
            "1. Update the affected app and your operating system.\n"
            "2. Update graphics/chipset drivers if crashes happen during video or 3D tasks.\n"
            "3. Repair or reinstall the crashing app if the errors continue."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "system_error",
        "title": "Critical System Error Events",
        "category": "hardware_or_os",
        "root_cause": "Critical OS or kernel errors indicate unexpected shutdowns, unstable drivers, overheating, or failing power/storage hardware.",
        "steps": (
            "1. Back up important personal files right away as a precaution.\n"
            "2. Update system drivers and check BIOS/OS updates.\n"
            "3. If critical errors repeat across several days, consult a qualified repair technician to test power supply, RAM, and SSD/HDD health."
        ),
        "repair_level": "level_3_professional",
    },
    {
        "pattern_key": "server_down",
        "title": "Server Unreachable",
        "category": "infrastructure",
        "root_cause": "The monitored service stopped responding to health checks.",
        "steps": (
            "1. Review recent deployments and server error logs.\n"
            "2. Restart the affected service through an approved maintenance workflow.\n"
            "3. Escalate to the on-call engineer if it fails to come back online."
        ),
        "repair_level": "level_3_professional",
    },
    {
        "pattern_key": "shipping_delay",
        "title": "Shipping Delay Response",
        "category": "business",
        "root_cause": "A customer order exceeded the expected delivery window.",
        "steps": (
            "1. Send a polite update email to the verified customer address.\n"
            "2. Check carrier status and escalate delays over 48 hours."
        ),
        "repair_level": "level_2_approval",
    },
    {
        "pattern_key": "sla_breach",
        "title": "SLA Breach Protocol",
        "category": "business",
        "root_cause": "Order delay crossed the critical service-level agreement threshold.",
        "steps": (
            "1. Notify the account manager immediately.\n"
            "2. Review refund/credit policy and document root cause."
        ),
        "repair_level": "level_3_professional",
    },
]

_WORD_RE = re.compile(r"[a-zA-Z0-9_]+")


class KnowledgeStore:
    """SQLite FTS5 store of verified diagnostic patterns (supports learning new patterns)."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path:
            self.db_path = Path(db_path)
        else:
            self.db_path = get_data_dir() / "knowledge.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS patterns (
                    pattern_key TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    steps TEXT NOT NULL,
                    repair_level TEXT NOT NULL,
                    verified_count INTEGER NOT NULL DEFAULT 1,
                    source TEXT NOT NULL DEFAULT 'built_in'
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS patterns_fts
                USING fts5(pattern_key, title, category, root_cause, steps, tokenize='porter')
                """
            )
            for item in SEED_PATTERNS:
                self._upsert_internal(conn, item, source="built_in")
            conn.commit()

    def _upsert_internal(self, conn: sqlite3.Connection, item: dict, source: str = "verified") -> None:
        existing = conn.execute(
            "SELECT pattern_key FROM patterns WHERE pattern_key = ?",
            (item["pattern_key"],),
        ).fetchone()
        if existing:
            return
        conn.execute(
            """
            INSERT INTO patterns (pattern_key, title, category, root_cause, steps, repair_level, verified_count, source)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                item["pattern_key"],
                item["title"],
                item["category"],
                item["root_cause"],
                item["steps"],
                item["repair_level"],
                source,
            ),
        )
        conn.execute(
            """
            INSERT INTO patterns_fts (pattern_key, title, category, root_cause, steps)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                item["pattern_key"],
                item["title"],
                item["category"],
                item["root_cause"],
                item["steps"],
            ),
        )

    def get_by_key(self, pattern_key: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM patterns WHERE pattern_key = ?",
                (pattern_key.strip().lower(),),
            ).fetchone()
        return dict(row) if row else None

    def search(self, query: str, limit: int = 3) -> list[dict]:
        """Full-text search verified diagnostic patterns using SQLite FTS5."""
        tokens = _WORD_RE.findall(query or "")
        if not tokens:
            return []
        # Quote tokens so special FTS operators can never break or inject queries.
        safe_query = " OR ".join(f'"{tok}"' for tok in tokens[:8])
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT p.*, bm25(patterns_fts) AS rank
                    FROM patterns_fts
                    JOIN patterns p ON p.pattern_key = patterns_fts.pattern_key
                    WHERE patterns_fts MATCH ?
                    ORDER BY rank
                    LIMIT ?
                    """,
                    (safe_query, max(1, min(limit, 10))),
                ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.OperationalError:
            return []

    def learn_pattern(
        self,
        pattern_key: str,
        title: str,
        category: str,
        root_cause: str,
        steps: str,
        repair_level: str = "level_2_approval",
    ) -> dict:
        """Save or increment a verified diagnostic pattern so Sentinel AI improves over time."""
        clean_key = re.sub(r"[^a-z0-9_]+", "_", pattern_key.strip().lower()).strip("_")[:64]
        if not clean_key:
            raise ValueError("pattern_key must contain letters or numbers.")

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT verified_count FROM patterns WHERE pattern_key = ?",
                (clean_key,),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE patterns SET title = ?, category = ?, root_cause = ?, steps = ?, "
                    "repair_level = ?, verified_count = verified_count + 1, source = 'learned' "
                    "WHERE pattern_key = ?",
                    (title[:120], category[:40], root_cause[:500], steps[:1500], repair_level, clean_key),
                )
                conn.execute("DELETE FROM patterns_fts WHERE pattern_key = ?", (clean_key,))
                conn.execute(
                    "INSERT INTO patterns_fts (pattern_key, title, category, root_cause, steps) VALUES (?, ?, ?, ?, ?)",
                    (clean_key, title[:120], category[:40], root_cause[:500], steps[:1500]),
                )
            else:
                self._upsert_internal(
                    conn,
                    {
                        "pattern_key": clean_key,
                        "title": title[:120],
                        "category": category[:40],
                        "root_cause": root_cause[:500],
                        "steps": steps[:1500],
                        "repair_level": repair_level,
                    },
                    source="learned",
                )
            conn.commit()
        return self.get_by_key(clean_key) or {}

    def list_all(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM patterns ORDER BY category, title").fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def format_pattern(pattern: dict) -> str:
        return (
            f"{pattern['title']} ({pattern['category']})\n"
            f"Likely cause: {pattern['root_cause']}\n"
            f"Recommended steps:\n{pattern['steps']}"
        )
