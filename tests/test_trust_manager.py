"""Tests for the trust manager module."""

import sys, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.database import init_db, get_connection, upsert_device
from core.trust_manager import TrustManager


class TestTrustManager(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "test.db")
        init_db(self.db_path)
        self.conn = get_connection(self.db_path)
        self.tm = TrustManager(self.conn)
        self.dev_id = upsert_device(self.conn, {
            "instance_id": "INST100", "device_name": "Test KB",
            "vendor_id": "1234", "product_id": "5678",
            "serial_number": "s1", "service": "kbdhid"
        })

    def tearDown(self):
        self.conn.close()

    def test_new_device_not_trusted(self):
        self.assertFalse(self.tm.is_trusted("INST100"))

    def test_approve_device(self):
        self.tm.approve_device(self.dev_id, decided_by="test")
        self.assertTrue(self.tm.is_trusted("INST100"))

    def test_block_device(self):
        self.tm.block_device(self.dev_id, decided_by="test")
        self.assertTrue(self.tm.is_blocked("INST100"))

    def test_revoke_trust(self):
        self.tm.approve_device(self.dev_id, decided_by="test")
        self.assertTrue(self.tm.is_trusted("INST100"))
        self.tm.revoke_trust(self.dev_id, reason="test revoke")
        self.assertFalse(self.tm.is_trusted("INST100"))

    def test_get_trusted_devices(self):
        self.tm.approve_device(self.dev_id, decided_by="test")
        trusted = self.tm.get_trusted_devices()
        ids = [d["instance_id"] for d in trusted]
        self.assertIn("INST100", ids)

    def test_get_blocked_devices(self):
        self.tm.block_device(self.dev_id, decided_by="test")
        blocked = self.tm.get_blocked_devices()
        ids = [d["instance_id"] for d in blocked]
        self.assertIn("INST100", ids)

    def test_get_all_devices(self):
        devices = self.tm.get_all_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["trust_status"], "unknown")

    def test_device_history(self):
        self.tm.approve_device(self.dev_id, decided_by="test")
        self.tm.revoke_trust(self.dev_id, reason="test")
        history = self.tm.get_device_history(self.dev_id)
        self.assertEqual(len(history), 1)  # only 1 non-revoked decision initially


if __name__ == "__main__":
    unittest.main()
