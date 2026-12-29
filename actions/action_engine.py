"""
actions/action_engine.py
Executes remediation actions with collision-safe IDs, validation, and action logging.
(Phase 2 will enforce Level 1/2/3 approval tokens & allow-listed real device repairs.)
"""

import json
import os
import re
import smtplib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional
from dotenv import load_dotenv

from utils.incident_log import get_data_dir

load_dotenv()

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass
class ActionResult:
    """Result of an executed action."""
    action_type: str
    success: bool
    message: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "action_type": self.action_type,
            "success": self.success,
            "message": self.message,
            "timestamp": self.timestamp.isoformat(),
            "details": self.details,
        }


class ActionEngine:
    """
    Executes remediation actions and records structured ActionResult objects.
    """

    def __init__(self, action_type: str = "generic", confidence: float = 0.9, auto_log: bool = False):
        self.action_type = action_type
        self.confidence = confidence
        self.auto_log = auto_log
        self._email_sender = os.getenv("EMAIL_SENDER", "")
        self._email_password = os.getenv("EMAIL_PASSWORD", "")

    def restart_server(self, server_name: str, force_success: Optional[bool] = None) -> ActionResult:
        """
        Legacy simulated server restart.
        Real device repairs will use allow-listed handlers in Phase 2.
        """
        print(f"[ActionEngine] Attempting restart on: {server_name}")
        if force_success is None:
            import random
            success = random.random() > 0.2
        else:
            success = bool(force_success)

        if success:
            result = ActionResult(
                action_type="restart_server",
                success=True,
                message=f"Server '{server_name}' restarted successfully (simulated).",
                details={"server": server_name, "method": "simulated_restart"},
            )
        else:
            result = ActionResult(
                action_type="restart_server",
                success=False,
                message=f"Restart failed for '{server_name}'. Escalating to on-call engineer.",
                details={"server": server_name, "error": "SSH timeout (simulated)"},
            )
        if self.auto_log:
            self.log_result(result)
        return result

    def send_email(
        self,
        recipient: str,
        customer_name: str,
        order_id: str,
        delay_hours: float,
        llm_message: str = "",
    ) -> ActionResult:
        """Send a validated apology email via SMTP, or draft safely in demo mode."""
        if not recipient or not _EMAIL_RE.match(recipient.strip()):
            result = ActionResult(
                action_type="send_email",
                success=False,
                message="Invalid or missing recipient email address.",
                details={"order_id": order_id},
            )
            if self.auto_log:
                self.log_result(result)
            return result

        recipient = recipient.strip()
        subject = f"Important Update About Your Order {order_id}"
        body = llm_message.strip() or self._default_apology_template(customer_name, order_id, delay_hours)

        if (
            not self._email_sender
            or self._email_sender == "youremail@gmail.com"
            or not self._email_password
            or self._email_password == "your_app_password_here"
        ):
            print(f"[ActionEngine] EMAIL drafted in demo mode for order {order_id}")
            result = ActionResult(
                action_type="send_email",
                success=True,
                message=f"Apology email drafted for {customer_name} (demo mode).",
                details={"recipient": recipient, "order_id": order_id},
            )
            if self.auto_log:
                self.log_result(result)
            return result

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = self._email_sender
            msg["To"] = recipient
            msg.attach(MIMEText(body, "plain", "utf-8"))

            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as server:
                server.login(self._email_sender, self._email_password)
                server.sendmail(self._email_sender, recipient, msg.as_string())

            result = ActionResult(
                action_type="send_email",
                success=True,
                message=f"Apology email sent to {recipient}.",
                details={"recipient": recipient, "order_id": order_id},
            )
        except Exception as e:
            result = ActionResult(
                action_type="send_email",
                success=False,
                message=f"Email failed: {e}",
                details={"error": str(e)},
            )
        if self.auto_log:
            self.log_result(result)
        return result

    def create_ticket(self, title: str, description: str, priority: str = "high") -> ActionResult:
        """Create a local incident ticket with a collision-free ID."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        ticket_id = f"TKT-{ts}-{uuid.uuid4().hex[:8]}"
        print(f"[ActionEngine] Ticket created: {ticket_id} | {title}")
        result = ActionResult(
            action_type="create_ticket",
            success=True,
            message=f"Ticket {ticket_id} created successfully.",
            details={"ticket_id": ticket_id, "title": title, "priority": priority},
        )
        if self.auto_log:
            self.log_result(result)
        return result

    def log_result(self, result: ActionResult, log_path: Optional[str] = None) -> str:
        """Write action result to action_log.jsonl safely."""
        target = os.path.abspath(log_path or str(get_data_dir() / "action_log.jsonl"))
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "a", encoding="utf-8") as f:
            f.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
        return target

    def _default_apology_template(self, name: str, order_id: str, delay_hours: float) -> str:
        delay_days = int(delay_hours // 24)
        delay_str = f"{delay_days} day(s)" if delay_days >= 1 else f"{int(delay_hours)} hour(s)"
        return (
            f"Dear {name},\n\n"
            f"We sincerely apologise for the delay in delivering your order {order_id}. "
            f"Your order is currently {delay_str} behind schedule due to unexpected "
            f"logistics disruptions.\n\n"
            f"We are working urgently to resolve this and will provide an updated "
            f"delivery estimate within 24 hours. As a token of our apology, a 10% "
            f"discount has been applied to your next order.\n\n"
            f"Thank you for your patience.\n\nWarm regards,\nSentinel AI Support Team"
        )
