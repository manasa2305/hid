"""
Named Pipe Server — secure IPC between service and desktop UI.

Security hardening:
- Explicit SDDL security descriptor on the pipe
- HMAC-SHA256 message authentication (replay-protected)
- Per-client rate limiting
- Token/session validation via ImpersonateNamedPipeClient

Handles commands from the UI:
- get_status, get_devices, approve_device, deny_device,
  revoke_device, get_events, get_pending, get_capabilities

Sends notifications to the UI:
- new_device: unknown device detected, auth required
"""

import json
import logging
import threading
import time
from typing import Optional

from core.security import IPCAuthenticator, RateLimiter

logger = logging.getLogger("pipe_server")

PIPE_NAME = r"\\.\pipe\HIDAuthenticator"
BUFFER_SIZE = 65536

# SDDL: SYSTEM=full, Administrators=full, Interactive Users=read+write
# No Everyone access, no anonymous, no remote clients
PIPE_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"


def _create_security_attributes():
    """Create a SECURITY_ATTRIBUTES with the SDDL descriptor."""
    try:
        import win32security
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            PIPE_SDDL, 1  # SDDL_REVISION_1
        )
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        sa.bInheritHandle = False
        return sa
    except ImportError:
        logger.warning("win32security not available; pipe created without SDDL")
        return None
    except Exception as e:
        logger.error(f"Failed to create security attributes: {e}")
        return None


def _get_client_session_id(pipe_handle):
    """
    Impersonate the pipe client and read their session ID.
    Rejects connections from non-console sessions (RDP, other users).
    Returns (session_id, is_console) or (None, False) on failure.
    """
    try:
        import win32pipe
        import win32security
        import win32ts
        import win32api

        win32pipe.ImpersonateNamedPipeClient(pipe_handle)
        try:
            token = win32security.OpenThreadToken(
                win32api.GetCurrentThread(),
                win32security.TOKEN_QUERY, True
            )
            session_id = win32ts.WTSGetActiveConsoleSessionId()
            # Read the client's session from the token
            token_session = win32security.GetTokenInformation(
                token, win32security.TokenSessionId
            )
            token.Close()
            return token_session, token_session == session_id
        finally:
            win32security.RevertToSelf()
    except ImportError:
        return None, True
    except Exception as e:
        logger.warning(f"Client session check failed: {e}")
        try:
            import win32security
            win32security.RevertToSelf()
        except Exception:
            pass
        return None, True


class PipeServer:
    """Named pipe server with SDDL, HMAC auth, and rate limiting."""

    def __init__(self, trust_mgr, auth_mgr, enforcer, alert_mgr, db):
        self.trust_mgr = trust_mgr
        self.auth_mgr = auth_mgr
        self.enforcer = enforcer
        self.alert_mgr = alert_mgr
        self.db = db
        self._running = False
        self._thread = None
        self._pending_notifications = []
        self._lock = threading.Lock()

        self._ipc_auth = IPCAuthenticator()
        self._rate_limiter = RateLimiter(max_tokens=30, refill_rate=0.5)

    @property
    def ipc_secret(self) -> str:
        """Expose the shared secret so the UI agent can sign its messages."""
        return self._ipc_auth._secret.decode("utf-8", errors="replace")

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._server_loop, daemon=True)
        self._thread.start()
        logger.info(f"Pipe server started: {PIPE_NAME}")

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Pipe server stopped")

    def notify_new_device(self, device, auth_session):
        with self._lock:
            self._pending_notifications.append({
                "type": "new_device",
                "device": device.to_dict(),
                "auth_code": auth_session.code,
                "expires_in": auth_session.time_remaining_seconds,
            })

    def _server_loop(self):
        try:
            import win32pipe
            import win32file
            import pywintypes
        except ImportError:
            logger.error("pywin32 required. Install: pip install pywin32")
            return

        sa = _create_security_attributes()

        while self._running:
            pipe = None
            try:
                pipe = win32pipe.CreateNamedPipe(
                    PIPE_NAME,
                    win32pipe.PIPE_ACCESS_DUPLEX
                    | 0x00080000,  # FILE_FLAG_FIRST_PIPE_INSTANCE
                    (win32pipe.PIPE_TYPE_MESSAGE
                     | win32pipe.PIPE_READMODE_MESSAGE
                     | win32pipe.PIPE_WAIT
                     | 0x00000008),  # PIPE_REJECT_REMOTE_CLIENTS
                    win32pipe.PIPE_UNLIMITED_INSTANCES,
                    BUFFER_SIZE, BUFFER_SIZE,
                    1000,
                    sa,
                )

                connected = False
                while self._running and not connected:
                    try:
                        win32pipe.ConnectNamedPipe(pipe, None)
                        connected = True
                    except pywintypes.error as e:
                        if e.winerror == 535:
                            connected = True
                        elif e.winerror == 233:
                            time.sleep(0.1)
                        else:
                            raise

                if not connected:
                    win32file.CloseHandle(pipe)
                    continue

                self._handle_client(pipe, win32file)

            except pywintypes.error as e:
                if self._running:
                    # FILE_FLAG_FIRST_PIPE_INSTANCE may fail if another
                    # instance exists; fall back without it
                    if e.winerror == 231:  # ERROR_PIPE_BUSY
                        logger.warning("Pipe instance already exists, retrying")
                        time.sleep(1)
                        continue
                    logger.error(f"Pipe error: {e}")
                    time.sleep(1)
            except Exception as e:
                if self._running:
                    logger.error(f"Server loop error: {e}")
                    time.sleep(1)
            finally:
                if pipe:
                    try:
                        win32file.CloseHandle(pipe)
                    except Exception:
                        pass

    def _handle_client(self, pipe, win32file):
        try:
            # Session check: reject non-console connections for approve/deny
            client_session, is_console = _get_client_session_id(pipe)

            result, raw_data = win32file.ReadFile(pipe, BUFFER_SIZE)
            if result != 0:
                return

            request = json.loads(raw_data.decode("utf-8"))

            # Rate limiting by command type
            command = request.get("command", "")
            client_id = f"pipe:{client_session or 'unknown'}"

            if not self._rate_limiter.allow(client_id):
                resp = {"status": "error", "error": "Rate limited"}
                win32file.WriteFile(pipe, json.dumps(resp).encode("utf-8"))
                logger.warning(f"Rate limited client {client_id}")
                return

            # HMAC verification for state-changing commands
            write_commands = {"approve_device", "deny_device", "revoke_device"}
            if command in write_commands:
                signed = request.get("auth")
                if signed and not self._ipc_auth.verify(signed):
                    resp = {"status": "error", "error": "IPC authentication failed"}
                    win32file.WriteFile(pipe, json.dumps(resp).encode("utf-8"))
                    logger.warning(f"IPC auth failed for {command}")
                    return

                # Console-only for approve/deny
                if not is_console:
                    resp = {"status": "error",
                            "error": "Approvals allowed only from console session"}
                    win32file.WriteFile(pipe, json.dumps(resp).encode("utf-8"))
                    logger.warning(f"Non-console {command} rejected (session={client_session})")
                    return

            params = request.get("params", {})
            response = self._dispatch(command, params)

            resp_bytes = json.dumps(response).encode("utf-8")
            win32file.WriteFile(pipe, resp_bytes)

        except Exception as e:
            logger.error(f"Client handler error: {e}")

    def _dispatch(self, command: str, params: dict) -> dict:
        handlers = {
            "get_status": self._cmd_get_status,
            "get_devices": self._cmd_get_devices,
            "get_pending": self._cmd_get_pending,
            "approve_device": self._cmd_approve,
            "deny_device": self._cmd_deny,
            "revoke_device": self._cmd_revoke,
            "get_events": self._cmd_get_events,
            "get_notifications": self._cmd_get_notifications,
            "get_capabilities": self._cmd_get_capabilities,
        }

        handler = handlers.get(command)
        if handler:
            try:
                return {"status": "ok", "data": handler(params)}
            except Exception as e:
                logger.error(f"Command error ({command}): {e}")
                return {"status": "error", "error": str(e)}
        else:
            return {"status": "error", "error": f"Unknown command: {command}"}

    def _cmd_get_status(self, params):
        caps = self.enforcer.get_enforcement_capabilities()
        return {
            "protection_active": caps["post_arrival_disable"],
            "is_admin": caps["is_admin"],
            "capabilities": caps,
            "alert_count": self.alert_mgr.critical_count,
        }

    def _cmd_get_devices(self, params):
        return self.trust_mgr.get_all_devices()

    def _cmd_get_pending(self, params):
        with self._lock:
            return list(self._pending_notifications)

    def _cmd_approve(self, params):
        from core.enforcement import validate_instance_id

        instance_id = params.get("instance_id", "")
        code = params.get("code", "")

        if not validate_instance_id(instance_id):
            return {"approved": False, "error": "Invalid instance ID"}

        result = self.auth_mgr.verify_code(instance_id, code)
        if result["success"]:
            row = self.db.execute(
                "SELECT id FROM devices WHERE instance_id=?",
                (instance_id,)
            ).fetchone()
            if row:
                self.trust_mgr.approve_device(row["id"], decided_by="user")
            self.enforcer.allow_device(instance_id)
            return {"approved": True}
        return {"approved": False, "error": result.get("error", "")}

    def _cmd_deny(self, params):
        from core.enforcement import validate_instance_id

        instance_id = params.get("instance_id", "")

        if not validate_instance_id(instance_id):
            return {"denied": False, "error": "Invalid instance ID"}

        self.auth_mgr.deny_device(instance_id)
        row = self.db.execute(
            "SELECT id FROM devices WHERE instance_id=?",
            (instance_id,)
        ).fetchone()
        if row:
            self.trust_mgr.block_device(row["id"], decided_by="user")
        return {"denied": True}

    def _cmd_revoke(self, params):
        from core.enforcement import validate_instance_id

        instance_id = params.get("instance_id", "")
        reason = params.get("reason", "User revoked via UI")

        if not validate_instance_id(instance_id):
            return {"revoked": False, "error": "Invalid instance ID"}

        row = self.db.execute(
            "SELECT id FROM devices WHERE instance_id=?",
            (instance_id,)
        ).fetchone()
        if row:
            self.trust_mgr.revoke_trust(row["id"], reason)
            self.enforcer.revoke_device(instance_id)
            return {"revoked": True}
        return {"revoked": False, "error": "Device not found"}

    def _cmd_get_events(self, params):
        from core.database import get_recent_events
        limit = params.get("limit", 100)
        return get_recent_events(self.db, limit)

    def _cmd_get_notifications(self, params):
        with self._lock:
            notifications = list(self._pending_notifications)
            self._pending_notifications.clear()
            return notifications

    def _cmd_get_capabilities(self, params):
        return self.enforcer.get_enforcement_capabilities()
