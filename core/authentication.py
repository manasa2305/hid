"""
Authentication module for USB device approval.

Generates 6-digit codes, manages authentication sessions,
enforces attempt limits and timeouts.
"""

import secrets
import hashlib
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass

logger = logging.getLogger("authentication")

MAX_ATTEMPTS = 5
SESSION_TIMEOUT_SECONDS = 60
LOCKOUT_DURATION_SECONDS = 900


@dataclass
class AuthSession:
    device_instance_id: str
    device_name: str
    code: str
    code_hash: str
    created_at: float
    expires_at: float
    attempts: int = 0
    max_attempts: int = MAX_ATTEMPTS
    status: str = "pending"  # pending, approved, denied, expired, locked

    @property
    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    @property
    def is_locked(self) -> bool:
        return self.attempts >= self.max_attempts

    @property
    def remaining_attempts(self) -> int:
        return max(0, self.max_attempts - self.attempts)

    @property
    def time_remaining_seconds(self) -> float:
        return max(0, self.expires_at - time.time())


class AuthenticationManager:
    """Manages device authentication sessions."""

    def __init__(self):
        self._sessions: dict[str, AuthSession] = {}
        self._lockouts: dict[str, float] = {}

    def create_session(self, device_instance_id: str, device_name: str = "") -> AuthSession:
        lockout_until = self._lockouts.get(device_instance_id, 0)
        if time.time() < lockout_until:
            remaining = lockout_until - time.time()
            raise PermissionError(
                f"Device locked out. Try again in {int(remaining)} seconds."
            )

        code = f"{secrets.randbelow(1000000):06d}"
        code_hash = hashlib.sha256(code.encode()).hexdigest()
        now = time.time()

        session = AuthSession(
            device_instance_id=device_instance_id,
            device_name=device_name,
            code=code,
            code_hash=code_hash,
            created_at=now,
            expires_at=now + SESSION_TIMEOUT_SECONDS,
        )
        self._sessions[device_instance_id] = session
        logger.info(f"Auth session created for {device_instance_id}")
        return session

    def verify_code(self, device_instance_id: str, submitted_code: str) -> dict:
        session = self._sessions.get(device_instance_id)
        if not session:
            return {"success": False, "error": "No active session", "action": "deny"}

        if session.is_expired:
            session.status = "expired"
            return {"success": False, "error": "Session expired", "action": "deny"}

        if session.is_locked:
            session.status = "locked"
            self._lockouts[device_instance_id] = time.time() + LOCKOUT_DURATION_SECONDS
            return {
                "success": False,
                "error": "Too many attempts. Device locked.",
                "action": "lockout",
                "lockout_seconds": LOCKOUT_DURATION_SECONDS,
            }

        session.attempts += 1
        submitted_hash = hashlib.sha256(submitted_code.encode()).hexdigest()

        if submitted_hash == session.code_hash:
            session.status = "approved"
            logger.info(f"Device approved: {device_instance_id}")
            return {"success": True, "action": "approve"}
        else:
            remaining = session.remaining_attempts
            if remaining == 0:
                session.status = "locked"
                self._lockouts[device_instance_id] = time.time() + LOCKOUT_DURATION_SECONDS
                return {
                    "success": False,
                    "error": "Too many attempts. Device locked.",
                    "action": "lockout",
                    "remaining_attempts": 0,
                }

            # Regenerate code after every wrong attempt
            new_code = f"{secrets.randbelow(1000000):06d}"
            session.code = new_code
            session.code_hash = hashlib.sha256(new_code.encode()).hexdigest()

            return {
                "success": False,
                "error": f"Invalid code. {remaining} attempts remaining.",
                "action": "retry",
                "remaining_attempts": remaining,
                "new_code": new_code,
            }

    def deny_device(self, device_instance_id: str) -> dict:
        session = self._sessions.get(device_instance_id)
        if session:
            session.status = "denied"
        logger.info(f"Device denied: {device_instance_id}")
        return {"success": True, "action": "deny"}

    def get_session(self, device_instance_id: str) -> Optional[AuthSession]:
        session = self._sessions.get(device_instance_id)
        if session and session.is_expired:
            session.status = "expired"
        return session

    def cleanup_expired(self):
        expired = [
            k for k, s in self._sessions.items()
            if s.is_expired and s.status == "pending"
        ]
        for k in expired:
            self._sessions[k].status = "expired"
            logger.info(f"Auth session expired for {k}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    mgr = AuthenticationManager()

    session = mgr.create_session("USB\\VID_TEST&PID_0001\\12345", "Test Keyboard")
    print(f"Auth code: {session.code}")
    print(f"Expires in: {session.time_remaining_seconds:.0f}s")

    result = mgr.verify_code("USB\\VID_TEST&PID_0001\\12345", "000000")
    print(f"Wrong code: {result}")

    result = mgr.verify_code("USB\\VID_TEST&PID_0001\\12345", session.code)
    print(f"Correct code: {result}")
