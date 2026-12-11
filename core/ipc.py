"""
IPC module — Named Pipe communication between service and UI on Windows.

Protocol: JSON messages over named pipes with HMAC authentication.
"""

import json
import hashlib
import hmac
import secrets
import struct
import logging
import threading
import time
from typing import Optional, Callable

logger = logging.getLogger("ipc")

PIPE_NAME = r"\\.\pipe\HIDAuthenticator"
BUFFER_SIZE = 65536


def generate_session_key() -> bytes:
    return secrets.token_bytes(32)


def sign_message(message: bytes, key: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def verify_message(message: bytes, signature: bytes, key: bytes) -> bool:
    expected = hmac.new(key, message, hashlib.sha256).digest()
    return hmac.compare_digest(signature, expected)


class IPCMessage:
    def __init__(self, msg_type: str, payload: dict, msg_id: str = ""):
        self.msg_type = msg_type
        self.payload = payload
        self.msg_id = msg_id or secrets.token_hex(8)
        self.timestamp = time.time()

    def to_bytes(self) -> bytes:
        data = json.dumps({
            "type": self.msg_type,
            "payload": self.payload,
            "id": self.msg_id,
            "timestamp": self.timestamp,
        }).encode("utf-8")
        length = struct.pack("!I", len(data))
        return length + data

    @classmethod
    def from_bytes(cls, data: bytes) -> "IPCMessage":
        obj = json.loads(data.decode("utf-8"))
        msg = cls(obj["type"], obj["payload"], obj.get("id", ""))
        msg.timestamp = obj.get("timestamp", 0)
        return msg


class NamedPipeServer:
    """Windows named pipe server for the security service."""

    def __init__(self, pipe_name: str = PIPE_NAME, session_key: Optional[bytes] = None):
        self.pipe_name = pipe_name
        self.session_key = session_key or generate_session_key()
        self._handlers: dict[str, Callable] = {}
        self._running = False

    def register_handler(self, msg_type: str, handler: Callable):
        self._handlers[msg_type] = handler

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._server_loop, daemon=True)
        self._thread.start()
        logger.info(f"Named pipe server started: {self.pipe_name}")

    def stop(self):
        self._running = False

    def _server_loop(self):
        import sys
        if sys.platform != "win32":
            logger.error("Named pipes only supported on Windows")
            return

        try:
            import win32pipe
            import win32file
            import pywintypes
        except ImportError:
            logger.error("pywin32 required for named pipe server")
            return

        while self._running:
            try:
                pipe = win32pipe.CreateNamedPipe(
                    self.pipe_name,
                    win32pipe.PIPE_ACCESS_DUPLEX,
                    win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
                    1, BUFFER_SIZE, BUFFER_SIZE, 0, None
                )
                win32pipe.ConnectNamedPipe(pipe, None)
                self._handle_client(pipe)
                win32file.CloseHandle(pipe)
            except pywintypes.error as e:
                if self._running:
                    logger.error(f"Pipe error: {e}")
                    time.sleep(1)

    def _handle_client(self, pipe):
        import win32file
        try:
            while self._running:
                result, data = win32file.ReadFile(pipe, BUFFER_SIZE)
                if result != 0:
                    break
                length = struct.unpack("!I", data[:4])[0]
                msg_data = data[4:4 + length]
                sig = data[4 + length:4 + length + 32]

                if sig and not verify_message(msg_data, sig, self.session_key):
                    logger.warning("IPC authentication failed — message rejected")
                    continue

                msg = IPCMessage.from_bytes(msg_data)
                handler = self._handlers.get(msg.msg_type)
                if handler:
                    response = handler(msg)
                    if response:
                        resp_bytes = response.to_bytes()
                        resp_sig = sign_message(resp_bytes[4:], self.session_key)
                        win32file.WriteFile(pipe, resp_bytes + resp_sig)
        except Exception as e:
            logger.error(f"Client handler error: {e}")


class NamedPipeClient:
    """Named pipe client for the desktop UI."""

    def __init__(self, pipe_name: str = PIPE_NAME, session_key: Optional[bytes] = None):
        self.pipe_name = pipe_name
        self.session_key = session_key or b""

    def send(self, msg: IPCMessage) -> Optional[IPCMessage]:
        import sys
        if sys.platform != "win32":
            return None

        try:
            import win32file
            pipe = win32file.CreateFile(
                self.pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None,
                win32file.OPEN_EXISTING, 0, None
            )
            msg_bytes = msg.to_bytes()
            sig = sign_message(msg_bytes[4:], self.session_key) if self.session_key else b""
            win32file.WriteFile(pipe, msg_bytes + sig)

            result, data = win32file.ReadFile(pipe, BUFFER_SIZE)
            win32file.CloseHandle(pipe)

            if result == 0 and data:
                length = struct.unpack("!I", data[:4])[0]
                resp_data = data[4:4 + length]
                return IPCMessage.from_bytes(resp_data)
        except Exception as e:
            logger.error(f"IPC client error: {e}")
        return None


class InProcessBridge:
    """
    In-process IPC bridge for when service and UI run in the same process.
    Used during development and for the standalone desktop app mode.
    """

    def __init__(self):
        self._handlers: dict[str, Callable] = {}
        self._event_callbacks: list[Callable] = []

    def register_handler(self, msg_type: str, handler: Callable):
        self._handlers[msg_type] = handler

    def add_event_callback(self, callback: Callable):
        self._event_callbacks.append(callback)

    def send(self, msg: IPCMessage) -> Optional[IPCMessage]:
        handler = self._handlers.get(msg.msg_type)
        if handler:
            return handler(msg)
        return None

    def emit_event(self, event_type: str, payload: dict):
        msg = IPCMessage(event_type, payload)
        for cb in self._event_callbacks:
            try:
                cb(msg)
            except Exception as e:
                logger.error(f"Event callback error: {e}")
