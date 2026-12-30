"""
api/server.py
Lightweight, security-hardened FastAPI backend for Sentinel AI.

Serves both:
- REST + SSE endpoints under /api/* (ready for future desktop/mobile clients)
- Static single-page dashboard from /web (no Node/React build step required)
"""

import json
import queue
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from actions.ai_advisor import AIAdvisor
from actions.repair_engine import RepairEngine
from agents.base_agent import RepairLevel, Severity
from rag.knowledge_store import KnowledgeStore
from scanners.device_profiler import DeviceInfo
from scanners.diagnostic_engine import DeviceDiagnosticEngine
from scanners.security_event_scanner import SecurityEventScanner
from scanners.system_health_scanner import SystemHealthScanner
from security.audit_log import AuditLog
from security.auth import AuthService, Role, has_permission
from security.crypto_vault import CryptoVault
from utils.incident_log import get_data_dir


def _resolve_web_dir() -> Path:
    """Locate bundled web/ assets both from source and inside a PyInstaller executable."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "web"
    return Path(__file__).resolve().parent.parent / "web"


PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = _resolve_web_dir()


# ── Request Models ────────────────────────────────────────────────────────────

class AuthRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default=Role.STANDARD.value)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class ApprovalRequest(BaseModel):
    scan_id: str
    finding_id: str


class RepairRequest(BaseModel):
    scan_id: str
    finding_id: str
    approval_token: Optional[str] = None
    dry_run: bool = False


class AutoFixRequest(BaseModel):
    scan_id: str
    dry_run: bool = False


class LearnPatternRequest(BaseModel):
    pattern_key: str = Field(..., min_length=2, max_length=64)
    title: str = Field(..., min_length=3, max_length=120)
    category: str = Field(default="general", max_length=40)
    root_cause: str = Field(..., min_length=5, max_length=500)
    steps: str = Field(..., min_length=5, max_length=1500)
    repair_level: str = Field(default="level_2_approval")


class MobileTelemetryRequest(BaseModel):
    """Permitted, privacy-safe snapshot submitted by Android, iOS, or tablet companion apps."""
    device_type: str = Field(default="mobile", max_length=24)
    os_name: str = Field(..., min_length=2, max_length=32)
    os_version: str = Field(default="unknown", max_length=32)
    architecture: str = Field(default="arm64", max_length=24)
    ram_total_gb: float = Field(default=0.0, ge=0.0, le=512.0)
    ram_percent: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    disk_total_gb: float = Field(default=0.0, ge=0.0, le=16384.0)
    disk_free_gb: float = Field(default=0.0, ge=0.0, le=16384.0)
    battery_percent: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    battery_plugged: Optional[bool] = None
    uptime_hours: Optional[float] = Field(default=None, ge=0.0)
    app_crash_count_24h: Optional[int] = Field(default=None, ge=0, le=10000)
    os_security_ok: Optional[bool] = None


# ── App Factory ───────────────────────────────────────────────────────────────

def create_app(data_dir: Optional[Path] = None) -> FastAPI:
    storage_dir = Path(data_dir) if data_dir else get_data_dir()
    storage_dir.mkdir(parents=True, exist_ok=True)
    scans_dir = storage_dir / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)

    kb = KnowledgeStore(db_path=str(storage_dir / "knowledge.db"))
    advisor = AIAdvisor(knowledge_store=kb)
    repair = RepairEngine()
    auth = AuthService(db_path=str(storage_dir / "security.db"))
    audit = AuditLog(db_path=str(storage_dir / "security.db"))
    vault = CryptoVault(key_path=storage_dir / ".vault.key")
    scanner_engine = DeviceDiagnosticEngine()

    # Keep recent scans in memory and persist encrypted copies to disk.
    scan_cache: dict[str, dict] = {}
    state_lock = threading.Lock()

    app = FastAPI(
        title="Sentinel AI API",
        version="2.1.0",
        description="Privacy-first AI device diagnostic, security, and 3-level repair platform.",
    )

    # Security headers on every response.
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "worker-src 'self'; "
            "manifest-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none';"
        )
        return response

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _current_user(authorization: Optional[str] = Header(default=None)) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authentication required.")
        token = authorization[7:].strip()
        user = auth.verify_token(token)
        if not user:
            raise HTTPException(status_code=401, detail="Session expired or invalid token.")
        return user

    def _require(permission: str):
        def dependency(user: dict = Depends(_current_user)) -> dict:
            if not has_permission(user["role"], permission):
                audit.record(user["username"], "rbac_denied", "blocked", {"permission": permission})
                raise HTTPException(status_code=403, detail=f"Permission denied: {permission}")
            return user
        return dependency

    def _save_encrypted_scan(report: dict) -> None:
        scan_id = report["scan_id"]
        with state_lock:
            scan_cache[scan_id] = report
        vault.save_encrypted_json(scans_dir / f"{scan_id}.enc", report)

    def _load_scan(scan_id: str) -> Optional[dict]:
        with state_lock:
            if scan_id in scan_cache:
                return scan_cache[scan_id]
        # Safe filename check prevents path traversal.
        if "/" in scan_id or "\\" in scan_id or ".." in scan_id:
            return None
        target = scans_dir / f"{scan_id}.enc"
        if target.is_file():
            try:
                loaded = vault.load_encrypted_json(target)
                with state_lock:
                    scan_cache[scan_id] = loaded
                return loaded
            except Exception:
                return None
        return None

    def _list_scan_summaries(limit: int = 20) -> list[dict]:
        files = sorted(scans_dir.glob("*.enc"), key=lambda p: p.stat().st_mtime, reverse=True)
        summaries: list[dict] = []
        for f in files[:limit]:
            scan = _load_scan(f.stem)
            if not scan:
                continue
            summaries.append({
                "scan_id": scan["scan_id"],
                "scanned_at": scan["scanned_at"],
                "health_score": scan["health_score"],
                "security_score": scan["security_score"],
                "status": scan["status"],
                "total_findings": scan["total_findings"],
                "device_type": scan["device"]["device_type"],
                "os_name": scan["device"]["os_name"],
            })
        return summaries

    def _enrich_report(report: dict) -> dict:
        enriched = dict(report)
        enriched["ai_summary"] = advisor.explain_report(report)
        new_findings = []
        for f in report.get("findings", []):
            item = dict(f)
            item["ai_explanation"] = advisor.explain_finding(f)
            new_findings.append(item)
        enriched["findings"] = new_findings
        return enriched

    # ── Public & Auth Endpoints ───────────────────────────────────────────────

    @app.get("/api/health")
    def health():
        return {
            "status": "ok",
            "version": app.version,
            "ai_mode": "groq_ai" if advisor.ai_enabled else "offline_kb",
            "needs_setup": auth.user_count() == 0,
        }

    @app.post("/api/auth/register")
    def register(body: AuthRequest):
        is_first = auth.user_count() == 0
        requested_role = Role.ADMIN.value if is_first else body.role
        try:
            user = auth.register(body.username, body.password, role=requested_role)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        token = auth.issue_token(user)
        audit.record(user["username"], "register", "ok", {"role": user["role"], "first_setup": is_first})
        return {"user": user, "token": token}

    @app.post("/api/auth/login")
    def login(body: LoginRequest, request: Request):
        client_ip = request.client.host if request.client else "local"
        try:
            result = auth.authenticate(body.username, body.password, client_key=client_ip)
        except PermissionError as e:
            audit.record(body.username, "login", "rate_limited", {"ip": client_ip})
            raise HTTPException(status_code=429, detail=str(e))
        if not result:
            audit.record(body.username, "login", "failed", {"ip": client_ip})
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        audit.record(result["user"]["username"], "login", "ok", {"ip": client_ip})
        return result

    @app.get("/api/auth/me")
    def me(user: dict = Depends(_current_user)):
        return {"user": user}

    # ── Device & Scan Endpoints ───────────────────────────────────────────────

    @app.get("/api/device")
    def get_device(user: dict = Depends(_require("scan:read"))):
        return {"device": scanner_engine.profiler.profile().to_dict()}

    @app.get("/api/metrics/live")
    def get_live_metrics(user: dict = Depends(_require("scan:read"))):
        """Lightweight read-only live CPU, RAM, disk, and battery snapshot for real-time monitoring."""
        raw = SystemHealthScanner().collect_metrics()
        return {
            "cpu_percent": raw.get("cpu_percent"),
            "ram_percent": raw.get("ram_percent"),
            "ram_available_gb": raw.get("ram_available_gb"),
            "disk_percent": raw.get("disk_percent"),
            "disk_free_gb": raw.get("disk_free_gb"),
            "battery_percent": raw.get("battery_percent"),
            "battery_plugged": raw.get("battery_plugged"),
            "uptime_hours": raw.get("uptime_hours"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    @app.post("/api/scan")
    def run_scan(user: dict = Depends(_require("scan:run"))):
        report = _enrich_report(scanner_engine.run_scan().to_dict())
        _save_encrypted_scan(report)
        audit.record(
            user["username"],
            "device_scan",
            "ok",
            {"scan_id": report["scan_id"], "health_score": report["health_score"], "findings": report["total_findings"]},
        )
        return report

    @app.get("/api/scan/stream")
    def stream_scan(token: Optional[str] = None):
        """Server-Sent Events stream with live scan progress percentages."""
        user = auth.verify_token(token or "")
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required.")
        if not has_permission(user["role"], "scan:run"):
            raise HTTPException(status_code=403, detail="Permission denied: scan:run")

        events: "queue.Queue[Optional[dict]]" = queue.Queue()

        def worker() -> None:
            try:
                def on_progress(step: str, pct: int) -> None:
                    events.put({"type": "progress", "step": step, "percent": pct})

                report = _enrich_report(scanner_engine.run_scan(progress_callback=on_progress).to_dict())
                _save_encrypted_scan(report)
                audit.record(
                    user["username"],
                    "device_scan",
                    "ok",
                    {"scan_id": report["scan_id"], "health_score": report["health_score"], "findings": report["total_findings"]},
                )
                events.put({"type": "complete", "report": report})
            except Exception as e:
                audit.record(user["username"], "device_scan", "error", {"error": str(e)[:120]})
                events.put({"type": "error", "message": str(e)})
            finally:
                events.put(None)

        threading.Thread(target=worker, daemon=True).start()

        def event_generator():
            while True:
                item = events.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item)}\n\n"

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    @app.get("/api/scans")
    def list_scans(user: dict = Depends(_require("scan:read"))):
        return {"scans": _list_scan_summaries()}

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str, user: dict = Depends(_require("report:read"))):
        scan = _load_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan report not found.")
        return scan

    # ── Mobile / Cross-Platform Companion Endpoint ────────────────────────────

    @app.post("/api/mobile/scan")
    def submit_mobile_scan(body: MobileTelemetryRequest, user: dict = Depends(_require("scan:run"))):
        """
        Analyze permitted health telemetry from Android, iOS, or tablet clients.
        Reuses the same Severity, RepairLevel, Scoring, and AIAdvisor logic.
        """
        disk_pct = None
        if body.disk_total_gb > 0:
            used = max(0.0, body.disk_total_gb - body.disk_free_gb)
            disk_pct = round((used / body.disk_total_gb) * 100.0, 1)

        health_scanner = SystemHealthScanner(
            metrics_provider=lambda: {
                "cpu_percent": None,
                "ram_percent": body.ram_percent,
                "ram_available_gb": None,
                "disk_percent": disk_pct,
                "disk_free_gb": body.disk_free_gb,
                "battery_percent": body.battery_percent,
                "battery_plugged": body.battery_plugged,
                "uptime_hours": body.uptime_hours,
                "top_memory_processes": [],
            }
        )
        sec_scanner = SecurityEventScanner(
            check_windows_cmd=False,
            posture_provider=lambda: {
                "exposed_risky_ports": [],
                "firewall_enabled": body.os_security_ok,
                "defender_realtime_enabled": None,
                "app_crash_count_24h": body.app_crash_count_24h,
                "critical_system_errors_24h": None,
            },
        )
        findings = health_scanner.monitor_all() + sec_scanner.monitor_all()
        findings.sort(key=lambda a: a.severity.rank, reverse=True)

        sev_counts = {s.value: 0 for s in Severity}
        lvl_counts = {r.value: 0 for r in RepairLevel}
        serialized = []
        for item in findings:
            sev_counts[item.severity.value] += 1
            lvl = item.repair_level or RepairLevel.LEVEL_2_APPROVAL
            lvl_counts[lvl.value] += 1
            d = item.to_dict()
            d["guidance"] = kb.format_pattern(kb.get_by_key(item.anomaly_type)) if kb.get_by_key(item.anomaly_type) else item.recommendation
            serialized.append(d)

        health_score = scanner_engine.compute_score(findings, security_only=False)
        security_score = scanner_engine.compute_score(findings, security_only=True)
        status = "critical" if sev_counts["critical"] > 0 else ("attention_needed" if findings else "healthy")
        ts = datetime.now(timezone.utc)
        device = DeviceInfo(
            device_type=body.device_type,
            os_name=body.os_name,
            os_version=body.os_version,
            architecture=body.architecture,
            cpu_cores_logical=1,
            cpu_cores_physical=None,
            ram_total_gb=body.ram_total_gb,
            disk_total_gb=body.disk_total_gb,
            disk_free_gb=body.disk_free_gb,
            has_battery=body.battery_percent is not None,
            battery_percent=body.battery_percent,
            battery_plugged=body.battery_plugged,
            uptime_hours=body.uptime_hours,
            python_version="companion",
            permission_scope="sandboxed_mobile",
        )
        report = {
            "scan_id": f"MOB-{ts.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}",
            "scanned_at": ts.isoformat(),
            "device": device.to_dict(),
            "health_score": health_score,
            "security_score": security_score,
            "status": status,
            "total_findings": len(serialized),
            "summary_by_severity": sev_counts,
            "summary_by_repair_level": lvl_counts,
            "findings": serialized,
        }
        enriched = _enrich_report(report)
        _save_encrypted_scan(enriched)
        audit.record(
            user["username"],
            "mobile_scan",
            "ok",
            {"scan_id": enriched["scan_id"], "os_name": body.os_name, "findings": enriched["total_findings"]},
        )
        return enriched

    # ── 3-Level Safe Repair Endpoints ─────────────────────────────────────────

    @app.post("/api/repair/approve")
    def approve_repair(body: ApprovalRequest, user: dict = Depends(_require("repair:approve_level2"))):
        scan = _load_scan(body.scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan report not found.")
        finding = next((f for f in scan.get("findings", []) if f["anomaly_id"] == body.finding_id), None)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found in scan.")
        approval = repair.request_approval(finding, approved_by=user["username"])
        audit.record(
            user["username"],
            "repair_approved",
            "ok",
            {"scan_id": body.scan_id, "finding_id": body.finding_id, "type": finding["anomaly_type"]},
        )
        return approval

    @app.post("/api/repair/apply")
    def apply_repair(body: RepairRequest, user: dict = Depends(_require("repair:level1"))):
        scan = _load_scan(body.scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan report not found.")
        finding = next((f for f in scan.get("findings", []) if f["anomaly_id"] == body.finding_id), None)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found in scan.")

        result = repair.apply_repair(finding, approval_token=body.approval_token, dry_run=body.dry_run)
        outcome = "blocked" if result.status == "blocked" else "ok"
        audit.record(
            user["username"],
            "repair_apply",
            outcome,
            {
                "scan_id": body.scan_id,
                "finding_id": body.finding_id,
                "type": finding["anomaly_type"],
                "level": result.repair_level,
                "status": result.status,
                "dry_run": body.dry_run,
            },
        )
        if result.status == "blocked":
            return JSONResponse(status_code=403, content=result.to_dict())
        return result.to_dict()

    @app.post("/api/repair/auto-fix")
    def auto_fix_minor(body: AutoFixRequest, user: dict = Depends(_require("repair:level1"))):
        scan = _load_scan(body.scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan report not found.")
        results = [r.to_dict() for r in repair.auto_fix_minor(scan.get("findings", []), dry_run=body.dry_run)]
        audit.record(
            user["username"],
            "repair_auto_level1",
            "ok",
            {"scan_id": body.scan_id, "count": len(results), "dry_run": body.dry_run},
        )
        return {"results": results}

    # ── Knowledge Base Endpoints ──────────────────────────────────────────────

    @app.get("/api/kb")
    def get_kb(q: Optional[str] = None, user: dict = Depends(_require("kb:read"))):
        if q and q.strip():
            return {"patterns": kb.search(q.strip(), limit=10)}
        return {"patterns": kb.list_all()}

    @app.post("/api/kb/learn")
    def learn_pattern(body: LearnPatternRequest, user: dict = Depends(_require("kb:learn"))):
        saved = kb.learn_pattern(
            pattern_key=body.pattern_key,
            title=body.title,
            category=body.category,
            root_cause=body.root_cause,
            steps=body.steps,
            repair_level=body.repair_level,
        )
        audit.record(user["username"], "kb_learn", "ok", {"pattern_key": saved.get("pattern_key")})
        return {"pattern": saved}

    # ── Security & Audit Endpoints ────────────────────────────────────────────

    @app.get("/api/audit")
    def get_audit(limit: int = 50, user: dict = Depends(_require("audit:read"))):
        ok, bad_id = audit.verify_integrity()
        return {
            "chain_valid": ok,
            "first_bad_id": bad_id,
            "events": audit.list_events(limit=limit),
        }

    @app.get("/api/users")
    def get_users(user: dict = Depends(_require("users:manage"))):
        return {"users": auth.list_users()}

    # ── Static Frontend SPA ───────────────────────────────────────────────────

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/manifest.json")
    def manifest():
        mf = WEB_DIR / "manifest.json"
        if mf.is_file():
            return FileResponse(str(mf), media_type="application/manifest+json")
        raise HTTPException(status_code=404, detail="Manifest not found.")

    @app.get("/sw.js")
    def service_worker():
        sw = WEB_DIR / "sw.js"
        if sw.is_file():
            return FileResponse(str(sw), media_type="application/javascript")
        raise HTTPException(status_code=404, detail="Service worker not found.")

    @app.get("/")
    def index():
        index_file = WEB_DIR / "index.html"
        if index_file.is_file():
            return FileResponse(str(index_file))
        return {"message": "Sentinel AI API is running. Dashboard files not found."}

    return app


app = create_app()
