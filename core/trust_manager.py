"""
Trust Manager — manages the device trust database and decisions.
"""

import logging
from datetime import datetime, timezone
from typing import Optional

from core.database import (
    get_connection, upsert_device, get_device_trust_status,
    set_device_trust, get_all_trusted_devices, log_security_event
)

logger = logging.getLogger("trust_manager")


class TrustManager:
    """Manages device trust lifecycle: pending → trusted/blocked → revoked."""

    def __init__(self, db_conn=None):
        self.db = db_conn or get_connection()

    def is_trusted(self, instance_id: str) -> bool:
        status = get_device_trust_status(self.db, instance_id)
        return status == "trusted"

    def is_blocked(self, instance_id: str) -> bool:
        status = get_device_trust_status(self.db, instance_id)
        return status == "blocked"

    def get_status(self, instance_id: str) -> str:
        return get_device_trust_status(self.db, instance_id) or "unknown"

    def register_device(self, device_info: dict) -> int:
        return upsert_device(self.db, device_info)

    def approve_device(self, device_id: int, decided_by: str = "user",
                       auth_code_hash: str = "") -> int:
        tid = set_device_trust(self.db, device_id, "trusted", decided_by, auth_code_hash)
        self._log("device_approved", "info", device_id)
        return tid

    def block_device(self, device_id: int, decided_by: str = "user") -> int:
        tid = set_device_trust(self.db, device_id, "blocked", decided_by)
        self._log("device_blocked", "alert", device_id)
        return tid

    def revoke_trust(self, device_id: int, reason: str = "") -> int:
        now = datetime.now(timezone.utc).isoformat()
        self.db.execute(
            """UPDATE trust_decisions SET status='revoked', revoked_at=?, revoke_reason=?
               WHERE device_id=? AND status='trusted'""",
            (now, reason, device_id)
        )
        self.db.commit()
        self._log("trust_revoked", "warning", device_id)
        return device_id

    def get_trusted_devices(self) -> list:
        return get_all_trusted_devices(self.db)

    def get_blocked_devices(self) -> list:
        rows = self.db.execute(
            """SELECT d.*, td.status as trust_status, td.decided_at
               FROM devices d
               JOIN trust_decisions td ON td.device_id = d.id
               WHERE td.status = 'blocked'
               ORDER BY td.decided_at DESC"""
        ).fetchall()
        return [dict(r) for r in rows]

    def get_all_devices(self) -> list:
        rows = self.db.execute(
            """SELECT d.*,
                      COALESCE(
                          (SELECT td.status FROM trust_decisions td
                           WHERE td.device_id = d.id
                           ORDER BY td.decided_at DESC LIMIT 1),
                          'unknown'
                      ) as trust_status
               FROM devices d ORDER BY d.last_seen DESC"""
        ).fetchall()
        return [dict(r) for r in rows]

    def get_device_history(self, device_id: int) -> list:
        rows = self.db.execute(
            """SELECT * FROM trust_decisions
               WHERE device_id = ? ORDER BY decided_at DESC""",
            (device_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def _log(self, event_type: str, severity: str, device_id: int):
        row = self.db.execute(
            "SELECT instance_id, device_name FROM devices WHERE id=?",
            (device_id,)
        ).fetchone()
        if row:
            log_security_event(
                self.db, event_type, severity,
                device_instance_id=row["instance_id"],
                device_name=row["device_name"]
            )
