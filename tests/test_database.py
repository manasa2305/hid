"""Tests for the database module."""

import sys, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.database import init_db, get_connection, upsert_device, get_device_trust_status, set_device_trust, log_security_event


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "test.db")
        init_db(self.db_path)
        self.conn = get_connection(self.db_path)

    def tearDown(self):
        self.conn.close()

    def test_tables_exist(self):
        tables = [r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]
        for t in ("devices", "trust_decisions", "auth_sessions", "security_events"):
            self.assertIn(t, tables)

    def test_upsert_device(self):
        dev_id = upsert_device(self.conn, {
            "instance_id": "INST001", "device_name": "Test KB",
            "vendor_id": "1234", "product_id": "5678",
            "serial_number": "serial1", "service": "kbdhid"
        })
        self.assertIsNotNone(dev_id)
        row = self.conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
        self.assertEqual(row["instance_id"], "INST001")
        self.assertEqual(row["device_name"], "Test KB")

    def test_upsert_updates_existing(self):
        info = {"instance_id": "INST002", "device_name": "KB",
                "vendor_id": "1234", "product_id": "5678",
                "serial_number": "s1", "service": "kbdhid"}
        id1 = upsert_device(self.conn, info)
        info["device_name"] = "KB Updated"
        id2 = upsert_device(self.conn, info)
        self.assertEqual(id1, id2)
        row = self.conn.execute("SELECT * FROM devices WHERE id=?", (id1,)).fetchone()
        self.assertEqual(row["device_name"], "KB Updated")

    def test_trust_status_default_none(self):
        upsert_device(self.conn, {
            "instance_id": "INST003", "device_name": "KB",
            "vendor_id": "1234", "product_id": "5678"
        })
        status = get_device_trust_status(self.conn, "INST003")
        self.assertIsNone(status)

    def test_set_trust(self):
        dev_id = upsert_device(self.conn, {
            "instance_id": "INST004", "device_name": "KB",
            "vendor_id": "1234", "product_id": "5678"
        })
        set_device_trust(self.conn, dev_id, "trusted")
        status = get_device_trust_status(self.conn, "INST004")
        self.assertEqual(status, "trusted")

    def test_log_security_event(self):
        log_security_event(self.conn, "test_event", "info", details={"key": "value"})
        row = self.conn.execute(
            "SELECT * FROM security_events WHERE event_type='test_event'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["severity"], "info")


if __name__ == "__main__":
    unittest.main()
