"""
SQLite database for device trust records and security events.

Security:
- WAL mode for concurrent readers
- Hash-chained security events for tamper detection
- Database path defaults to ProgramData on Windows (admin-only folder)
"""

import sqlite3
import os
import sys
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path

logger = logging.getLogger("database")

_FALLBACK_DB_PATH = Path(__file__).parent.parent / "data" / "hid_authenticator.db"


def _get_programdata_path() -> Path:
    """Get the admin-only ProgramData path on Windows, with fallback."""
    if sys.platform == "win32":
        pd = os.environ.get("ProgramData", r"C:\ProgramData")
        path = Path(pd) / "HIDAuth"
        try:
            path.mkdir(parents=True, exist_ok=True)
            return path / "hidauth.db"
        except PermissionError:
            pass
    return _FALLBACK_DB_PATH


DEFAULT_DB_PATH = _get_programdata_path()


def get_db_path() -> Path:
    path = DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    instance_id TEXT UNIQUE NOT NULL,
    vendor_id TEXT DEFAULT '',
    product_id TEXT DEFAULT '',
    serial_number TEXT DEFAULT '',
    device_name TEXT DEFAULT '',
    manufacturer TEXT DEFAULT '',
    service TEXT DEFAULT '',
    hardware_ids TEXT DEFAULT '[]',
    compatible_ids TEXT DEFAULT '[]',
    descriptor_hash TEXT DEFAULT '',
    location_info TEXT DEFAULT '',
    parent_id TEXT DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS trust_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id),
    status TEXT NOT NULL CHECK(status IN ('trusted', 'blocked', 'pending', 'revoked')),
    decided_by TEXT DEFAULT 'user',
    decided_at TEXT NOT NULL,
    auth_code_hash TEXT DEFAULT '',
    revoked_at TEXT,
    revoke_reason TEXT DEFAULT '',
    notes TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id),
    code_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts INTEGER DEFAULT 0,
    max_attempts INTEGER DEFAULT 3,
    status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'denied', 'expired', 'locked')),
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'critical', 'alert')),
    device_instance_id TEXT DEFAULT '',
    device_name TEXT DEFAULT '',
    details TEXT DEFAULT '{}',
    enforcement_result TEXT DEFAULT '',
    source TEXT DEFAULT 'system',
    chain_hash TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_devices_instance ON devices(instance_id);
CREATE INDEX IF NOT EXISTS idx_trust_device ON trust_decisions(device_id, status);
CREATE INDEX IF NOT EXISTS idx_events_time ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_auth_device ON auth_sessions(device_id, status);
"""


def init_db(db_path: Optional[Path] = None):
    conn = get_connection(db_path)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
    logger.info(f"Database initialized at {db_path or get_db_path()}")


def upsert_device(conn: sqlite3.Connection, device_info: dict) -> int:
    now = datetime.now(timezone.utc).isoformat()
    row = conn.execute(
        "SELECT id FROM devices WHERE instance_id = ?",
        (device_info["instance_id"],)
    ).fetchone()

    if row:
        conn.execute(
            "UPDATE devices SET last_seen=?, device_name=?, manufacturer=?, service=? WHERE id=?",
            (now, device_info.get("device_name", ""), device_info.get("manufacturer", ""),
             device_info.get("service", ""), row["id"])
        )
        return row["id"]
    else:
        cur = conn.execute(
            """INSERT INTO devices
               (instance_id, vendor_id, product_id, serial_number, device_name,
                manufacturer, service, hardware_ids, compatible_ids, location_info,
                parent_id, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                device_info["instance_id"],
                device_info.get("vendor_id", ""),
                device_info.get("product_id", ""),
                device_info.get("serial_number", ""),
                device_info.get("device_name", ""),
                device_info.get("manufacturer", ""),
                device_info.get("service", ""),
                json.dumps(device_info.get("hardware_ids", [])),
                json.dumps(device_info.get("compatible_ids", [])),
                device_info.get("location_info", ""),
                device_info.get("parent_id", ""),
                now, now
            )
        )
        return cur.lastrowid


def get_device_trust_status(conn: sqlite3.Connection, instance_id: str) -> Optional[str]:
    row = conn.execute(
        """SELECT td.status FROM trust_decisions td
           JOIN devices d ON td.device_id = d.id
           WHERE d.instance_id = ? AND td.status IN ('trusted', 'blocked')
           ORDER BY td.decided_at DESC LIMIT 1""",
        (instance_id,)
    ).fetchone()
    return row["status"] if row else None


def set_device_trust(conn: sqlite3.Connection, device_id: int, status: str,
                     decided_by: str = "user", auth_code_hash: str = "") -> int:
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        """INSERT INTO trust_decisions (device_id, status, decided_by, decided_at, auth_code_hash)
           VALUES (?, ?, ?, ?, ?)""",
        (device_id, status, decided_by, now, auth_code_hash)
    )
    conn.commit()
    return cur.lastrowid


_previous_chain_hash = "0" * 64


def _compute_chain_hash(data: str, previous: str) -> str:
    payload = (previous + data).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def log_security_event(conn: sqlite3.Connection, event_type: str, severity: str,
                       device_instance_id: str = "", device_name: str = "",
                       details: dict = None, enforcement_result: str = "",
                       source: str = "system"):
    global _previous_chain_hash
    now = datetime.now(timezone.utc).isoformat()
    details_json = json.dumps(details or {}, sort_keys=True)

    entry_data = json.dumps({
        "ts": now, "type": event_type, "severity": severity,
        "device": device_instance_id, "details": details_json,
    }, sort_keys=True)
    chain_hash = _compute_chain_hash(entry_data, _previous_chain_hash)
    _previous_chain_hash = chain_hash

    conn.execute(
        """INSERT INTO security_events
           (timestamp, event_type, severity, device_instance_id, device_name,
            details, enforcement_result, source, chain_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now, event_type, severity, device_instance_id, device_name,
         details_json, enforcement_result, source, chain_hash)
    )
    conn.commit()


def verify_event_chain(conn: sqlite3.Connection) -> dict:
    """Verify the hash chain integrity of all security events."""
    rows = conn.execute(
        "SELECT * FROM security_events ORDER BY id ASC"
    ).fetchall()

    prev_hash = "0" * 64
    verified = 0
    for row in rows:
        row_dict = dict(row)
        stored_hash = row_dict.get("chain_hash", "")
        if not stored_hash:
            verified += 1
            continue

        entry_data = json.dumps({
            "ts": row_dict["timestamp"], "type": row_dict["event_type"],
            "severity": row_dict["severity"],
            "device": row_dict["device_instance_id"],
            "details": row_dict["details"],
        }, sort_keys=True)
        expected = _compute_chain_hash(entry_data, prev_hash)

        if expected != stored_hash:
            return {
                "valid": False, "verified": verified,
                "total": len(rows),
                "tampered_at_id": row_dict["id"],
            }
        prev_hash = stored_hash
        verified += 1

    return {"valid": True, "verified": verified, "total": len(rows)}


def get_all_trusted_devices(conn: sqlite3.Connection) -> list:
    rows = conn.execute(
        """SELECT d.*, td.status as trust_status, td.decided_at
           FROM devices d
           JOIN trust_decisions td ON td.device_id = d.id
           WHERE td.status = 'trusted'
           ORDER BY td.decided_at DESC"""
    ).fetchall()
    return [dict(r) for r in rows]


def get_recent_events(conn: sqlite3.Connection, limit: int = 50) -> list:
    rows = conn.execute(
        "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?",
        (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def hash_auth_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    test_path = get_db_path()
    init_db(test_path)
    print(f"Database created at: {test_path}")

    conn = get_connection(test_path)
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ).fetchall()
    print(f"Tables: {[t['name'] for t in tables]}")
    conn.close()
