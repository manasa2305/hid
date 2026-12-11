"""Tests for IPC message protocol."""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.ipc import IPCMessage, InProcessBridge, sign_message, verify_message, generate_session_key


class TestIPCMessage(unittest.TestCase):

    def test_roundtrip(self):
        msg = IPCMessage(msg_type="test", payload={"key": "value"})
        data = msg.to_bytes()
        # from_bytes expects the data WITHOUT the 4-byte length prefix
        msg2 = IPCMessage.from_bytes(data[4:])
        self.assertEqual(msg2.msg_type, "test")
        self.assertEqual(msg2.payload["key"], "value")

    def test_empty_payload(self):
        msg = IPCMessage(msg_type="ping", payload={})
        data = msg.to_bytes()
        msg2 = IPCMessage.from_bytes(data[4:])
        self.assertEqual(msg2.msg_type, "ping")
        self.assertEqual(msg2.payload, {})

    def test_msg_id_generated(self):
        msg = IPCMessage(msg_type="test", payload={})
        self.assertTrue(len(msg.msg_id) > 0)


class TestInProcessBridge(unittest.TestCase):

    def test_send_with_handler(self):
        bridge = InProcessBridge()
        bridge.register_handler("hello", lambda m: IPCMessage("reply", {"echo": m.payload}))
        response = bridge.send(IPCMessage("hello", {"who": "world"}))
        self.assertIsNotNone(response)
        self.assertEqual(response.msg_type, "reply")

    def test_send_no_handler(self):
        bridge = InProcessBridge()
        response = bridge.send(IPCMessage("unknown", {}))
        self.assertIsNone(response)

    def test_event_callback(self):
        bridge = InProcessBridge()
        received = []
        bridge.add_event_callback(lambda m: received.append(m))
        bridge.emit_event("device_added", {"id": "123"})
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].msg_type, "device_added")


class TestHMAC(unittest.TestCase):

    def test_sign_verify(self):
        key = generate_session_key()
        data = b"test data"
        sig = sign_message(data, key)
        self.assertTrue(verify_message(data, sig, key))

    def test_tampered_fails(self):
        key = generate_session_key()
        sig = sign_message(b"test data", key)
        self.assertFalse(verify_message(b"tampered", sig, key))

    def test_wrong_key_fails(self):
        k1 = generate_session_key()
        k2 = generate_session_key()
        sig = sign_message(b"data", k1)
        self.assertFalse(verify_message(b"data", sig, k2))


if __name__ == "__main__":
    unittest.main()
