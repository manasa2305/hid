"""
Security Hardening — IPC authentication, rate limiting, log integrity.

Provides:
  - HMAC-SHA256 message signing for IPC channels
  - Per-client rate limiting
  - Log integrity verification via hash chain
  - Secure token generation and validation
"""

import hashlib
import hmac
import secrets
import time
import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("security")


def generate_token(length: int = 32) -> str:
    return secrets.token_hex(length)


def hash_chain_entry(data: str, previous_hash: str) -> str:
    """Produce a hash-chain entry: SHA-256(previous_hash || data)."""
    payload = (previous_hash + data).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass
class RateLimiter:
    """Token bucket rate limiter for IPC commands."""
    max_tokens: int = 60
    refill_rate: float = 1.0  # tokens per second
    _buckets: dict = field(default_factory=dict)

    def allow(self, client_id: str) -> bool:
        now = time.monotonic()
        if client_id not in self._buckets:
            self._buckets[client_id] = {"tokens": self.max_tokens - 1, "last": now}
            return True

        bucket = self._buckets[client_id]
        elapsed = now - bucket["last"]
        bucket["tokens"] = min(self.max_tokens, bucket["tokens"] + elapsed * self.refill_rate)
        bucket["last"] = now

        if bucket["tokens"] >= 1:
            bucket["tokens"] -= 1
            return True
        return False


class IPCAuthenticator:
    """HMAC-SHA256 authentication for IPC messages."""

    def __init__(self, shared_secret: Optional[str] = None):
        self._secret = (shared_secret or generate_token()).encode("utf-8")
        self._nonces = set()
        self._nonce_window = 300  # seconds
        self._nonce_cleanup_time = time.monotonic()

    def sign(self, message: str) -> dict:
        nonce = secrets.token_hex(16)
        timestamp = str(int(time.time()))
        payload = f"{timestamp}:{nonce}:{message}"
        signature = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return {
            "message": message,
            "nonce": nonce,
            "timestamp": timestamp,
            "signature": signature,
        }

    def verify(self, signed_message: dict) -> bool:
        message = signed_message.get("message", "")
        nonce = signed_message.get("nonce", "")
        timestamp = signed_message.get("timestamp", "")
        signature = signed_message.get("signature", "")

        if not all([message, nonce, timestamp, signature]):
            return False

        # Timestamp check
        try:
            ts = int(timestamp)
        except ValueError:
            return False
        if abs(time.time() - ts) > self._nonce_window:
            return False

        # Replay protection
        if nonce in self._nonces:
            return False

        payload = f"{timestamp}:{nonce}:{message}"
        expected = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return False

        self._nonces.add(nonce)
        self._cleanup_nonces()
        return True

    def _cleanup_nonces(self):
        now = time.monotonic()
        if now - self._nonce_cleanup_time < 60:
            return
        self._nonce_cleanup_time = now
        # We can't age individual nonces without timestamps, so just cap the set
        if len(self._nonces) > 10000:
            self._nonces.clear()


class LogIntegrity:
    """Hash-chain based log integrity verification."""

    def __init__(self, db_conn=None):
        self._previous_hash = "0" * 64  # genesis
        self._db = db_conn

    def append(self, event_type: str, details: dict) -> str:
        """Add an entry to the hash chain and return its hash."""
        entry = json.dumps({"type": event_type, "details": details, "ts": time.time()}, sort_keys=True)
        chain_hash = hash_chain_entry(entry, self._previous_hash)
        self._previous_hash = chain_hash

        if self._db:
            try:
                self._db.execute(
                    "INSERT INTO security_events (event_type, severity, details) VALUES (?, ?, ?)",
                    (f"chain:{event_type}", "info", json.dumps({"chain_hash": chain_hash, "entry": entry}))
                )
                self._db.commit()
            except Exception as e:
                logger.error(f"Log integrity write failed: {e}")

        return chain_hash

    def verify_chain(self, entries: list) -> bool:
        """Verify a sequence of hash chain entries."""
        prev = "0" * 64
        for entry in entries:
            expected = hash_chain_entry(entry["entry"], prev)
            if expected != entry["chain_hash"]:
                return False
            prev = entry["chain_hash"]
        return True

    @property
    def current_hash(self) -> str:
        return self._previous_hash


class SecureConfig:
    """Validate and sanitize configuration values."""

    VALID_RANGES = {
        "auth_timeout_sec": (30, 600),
        "auth_max_attempts": (1, 10),
        "lockout_duration_sec": (60, 3600),
        "poll_interval_ms": (100, 5000),
        "max_trusted_devices": (1, 10000),
        "ipc_rate_limit": (1, 1000),
    }

    @classmethod
    def validate(cls, key: str, value) -> bool:
        if key in cls.VALID_RANGES:
            lo, hi = cls.VALID_RANGES[key]
            try:
                v = int(value)
                return lo <= v <= hi
            except (ValueError, TypeError):
                return False
        return True

    @classmethod
    def sanitize(cls, key: str, value, default=None):
        if cls.validate(key, value):
            return value
        logger.warning(f"Invalid config {key}={value}, using default {default}")
        return default
