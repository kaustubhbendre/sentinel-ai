"""
security/__init__.py
Authentication, RBAC, AES-256-GCM encryption, signed updates, and tamper-evident audit logging.
"""

from .audit_log import AuditLog
from .auth import AuthService, Role, ROLE_PERMISSIONS, has_permission
from .crypto_vault import CryptoVault, verify_update_signature

__all__ = [
    "AuditLog",
    "AuthService",
    "Role",
    "ROLE_PERMISSIONS",
    "has_permission",
    "CryptoVault",
    "verify_update_signature",
]
