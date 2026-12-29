"""
actions/repair_engine.py
Three-level safety-gated repair engine for Sentinel AI.

Safety guarantees:
- Level 1 (Minor): Allow-listed safe actions only (e.g., stale OS temp cache cleanup).
- Level 2 (Moderate): ALWAYS requires a valid, single-use user approval token bound to the finding.
- Level 3 (Critical): NEVER performs automated changes — provides clear explanation and repair guidance.
- Never touches Documents, Desktop, Pictures, Downloads, symlinks, or files modified within the grace window.
"""

import os
import secrets
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from agents.base_agent import RepairLevel

APPROVAL_TTL_SECONDS = 600  # 10 minutes
DEFAULT_TEMP_GRACE_HOURS = 24.0


@dataclass
class RepairResult:
    finding_id: str
    anomaly_type: str
    repair_level: str
    status: str              # "repaired", "guidance_only", "blocked", "skipped", "error"
    message: str
    changes_made: dict = field(default_factory=dict)
    executed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "anomaly_type": self.anomaly_type,
            "repair_level": self.repair_level,
            "status": self.status,
            "message": self.message,
            "changes_made": self.changes_made,
            "executed_at": self.executed_at,
        }


class RepairEngine:
    """Executes safe Level 1 repairs, approval-gated Level 2 actions, and Level 3 referrals."""

    def __init__(
        self,
        temp_dirs: Optional[list[str]] = None,
        temp_grace_hours: float = DEFAULT_TEMP_GRACE_HOURS,
    ):
        self.temp_dirs = temp_dirs if temp_dirs is not None else [tempfile.gettempdir()]
        self.temp_grace_hours = max(0.0, float(temp_grace_hours))
        # In-memory single-use approval tokens: token -> {finding_id, anomaly_type, user, expires_at}
        self._approvals: dict[str, dict] = {}

    def request_approval(self, finding: dict, approved_by: str) -> dict:
        """Issue a short-lived, single-use token confirming the user approved a Level 2 action."""
        self._prune_expired_tokens()
        finding_id = str(finding.get("anomaly_id", "")).strip()
        atype = str(finding.get("anomaly_type", "")).strip()
        if not finding_id or not atype:
            raise ValueError("Finding must include anomaly_id and anomaly_type.")

        token = secrets.token_urlsafe(24)
        expires_at = time.time() + APPROVAL_TTL_SECONDS
        self._approvals[token] = {
            "finding_id": finding_id,
            "anomaly_type": atype,
            "approved_by": approved_by,
            "expires_at": expires_at,
        }
        return {
            "approval_token": token,
            "finding_id": finding_id,
            "anomaly_type": atype,
            "expires_in_seconds": APPROVAL_TTL_SECONDS,
        }

    def _consume_approval(self, token: Optional[str], finding_id: str, atype: str) -> Optional[dict]:
        """Validate and consume a single-use approval token."""
        self._prune_expired_tokens()
        if not token:
            return None
        record = self._approvals.get(token)
        if not record:
            return None
        if record["finding_id"] != finding_id or record["anomaly_type"] != atype:
            return None
        return self._approvals.pop(token, None)

    def _prune_expired_tokens(self) -> None:
        now = time.time()
        expired = [tok for tok, rec in self._approvals.items() if rec["expires_at"] < now]
        for tok in expired:
            self._approvals.pop(tok, None)

    def clean_stale_temp_files(self, dry_run: bool = False) -> dict:
        """
        Safely remove stale files strictly inside allow-listed OS temp folders.
        Skips symlinks, locked files, and anything modified within temp_grace_hours.
        Never records or returns filenames to preserve privacy.
        """
        cutoff = time.time() - (self.temp_grace_hours * 3600.0)
        removed_files = 0
        freed_bytes = 0
        skipped_locked = 0
        skipped_recent = 0

        for raw_dir in self.temp_dirs:
            if not raw_dir or not os.path.isdir(raw_dir):
                continue
            real_base = os.path.realpath(raw_dir)
            for root, dirs, files in os.walk(real_base, followlinks=False):
                # Never descend into symlinked subdirectories.
                dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        if os.path.islink(fpath):
                            continue
                        real_path = os.path.realpath(fpath)
                        if os.path.commonpath([real_base, real_path]) != real_base:
                            continue
                        st = os.stat(real_path)
                        if st.st_mtime > cutoff:
                            skipped_recent += 1
                            continue
                        if dry_run:
                            removed_files += 1
                            freed_bytes += st.st_size
                        else:
                            os.remove(real_path)
                            removed_files += 1
                            freed_bytes += st.st_size
                    except OSError:
                        skipped_locked += 1

        return {
            "dry_run": dry_run,
            "removed_files": removed_files,
            "freed_mb": round(freed_bytes / (1024 ** 2), 2),
            "skipped_recent": skipped_recent,
            "skipped_locked": skipped_locked,
            "grace_hours": self.temp_grace_hours,
        }

    def apply_repair(
        self,
        finding: dict,
        approval_token: Optional[str] = None,
        dry_run: bool = False,
    ) -> RepairResult:
        """Apply a finding's repair while strictly enforcing Level 1 / 2 / 3 safety rules."""
        finding_id = str(finding.get("anomaly_id", "unknown"))
        atype = str(finding.get("anomaly_type", "unknown"))
        level = str(finding.get("repair_level", RepairLevel.LEVEL_2_APPROVAL.value))

        # Level 3 — Critical: never touch the system automatically.
        if level == RepairLevel.LEVEL_3_PROFESSIONAL.value:
            return RepairResult(
                finding_id=finding_id,
                anomaly_type=atype,
                repair_level=level,
                status="guidance_only",
                message=(
                    "Critical issue — Sentinel AI will NOT modify your system automatically. "
                    "Please back up important files and consult a qualified repair professional."
                ),
            )

        # Level 1 — Safe minor issues (allow-listed only).
        if level == RepairLevel.LEVEL_1_AUTO.value:
            if atype == "temp_files_bloat":
                stats = self.clean_stale_temp_files(dry_run=dry_run)
                verb = "Would safely clear" if dry_run else "Safely cleared"
                return RepairResult(
                    finding_id=finding_id,
                    anomaly_type=atype,
                    repair_level=level,
                    status="repaired",
                    message=(
                        f"{verb} {stats['removed_files']} stale temp file(s) "
                        f"({stats['freed_mb']} MB freed). Recent and in-use files were skipped safely."
                    ),
                    changes_made=stats,
                )
            return RepairResult(
                finding_id=finding_id,
                anomaly_type=atype,
                repair_level=level,
                status="guidance_only",
                message=finding.get("recommendation") or "Advisory noted. Follow the recommended reminder step.",
            )

        # Level 2 — Moderate: strictly require a valid single-use user approval token.
        approval = self._consume_approval(approval_token, finding_id, atype)
        if approval is None:
            return RepairResult(
                finding_id=finding_id,
                anomaly_type=atype,
                repair_level=level,
                status="blocked",
                message=(
                    "Approval required: this moderate issue needs explicit user confirmation "
                    "before Sentinel AI proceeds."
                ),
            )

        # Approved Level 2 actions stay safe and reversible.
        if atype == "low_disk":
            stats = self.clean_stale_temp_files(dry_run=dry_run)
            return RepairResult(
                finding_id=finding_id,
                anomaly_type=atype,
                repair_level=level,
                status="repaired",
                message=(
                    f"Approved cleanup complete: freed {stats['freed_mb']} MB across "
                    f"{stats['removed_files']} stale temp file(s). Review Downloads/Recycle Bin for more space."
                ),
                changes_made={**stats, "approved_by": approval["approved_by"]},
            )

        return RepairResult(
            finding_id=finding_id,
            anomaly_type=atype,
            repair_level=level,
            status="guidance_only",
            message=(
                f"Approved by {approval['approved_by']}. Follow the step-by-step fix guide in "
                "System Settings / Security Controls so changes remain safe and reversible."
            ),
            changes_made={"approved_by": approval["approved_by"], "action": "guided_remediation"},
        )

    def auto_fix_minor(self, findings: list[dict], dry_run: bool = False) -> list[RepairResult]:
        """Run automatic safe repairs ONLY for Level 1 findings; never touches Level 2 or 3."""
        results: list[RepairResult] = []
        for finding in findings:
            if finding.get("repair_level") == RepairLevel.LEVEL_1_AUTO.value:
                results.append(self.apply_repair(finding, dry_run=dry_run))
        return results
