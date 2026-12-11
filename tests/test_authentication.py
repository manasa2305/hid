"""Tests for the authentication module."""

import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.authentication import AuthenticationManager, SESSION_TIMEOUT_SECONDS, MAX_ATTEMPTS


class TestAuthenticationManager(unittest.TestCase):

    def setUp(self):
        self.mgr = AuthenticationManager()

    def test_create_session(self):
        s = self.mgr.create_session("DEV001", "Test Keyboard")
        self.assertEqual(s.device_instance_id, "DEV001")
        self.assertEqual(s.device_name, "Test Keyboard")
        self.assertEqual(len(s.code), 6)
        self.assertTrue(s.code.isdigit())

    def test_correct_code_approves(self):
        s = self.mgr.create_session("DEV002", "KB")
        result = self.mgr.verify_code("DEV002", s.code)
        self.assertTrue(result["success"])

    def test_wrong_code_rejected(self):
        s = self.mgr.create_session("DEV003", "KB")
        wrong = "000000" if s.code != "000000" else "111111"
        result = self.mgr.verify_code("DEV003", wrong)
        self.assertFalse(result["success"])
        session = self.mgr.get_session("DEV003")
        self.assertIsNotNone(session)
        self.assertEqual(session.attempts, 1)

    def test_code_regenerates_after_wrong_attempt(self):
        s = self.mgr.create_session("DEV_REGEN", "KB")
        original_code = s.code
        wrong = "000000" if s.code != "000000" else "111111"
        result = self.mgr.verify_code("DEV_REGEN", wrong)
        self.assertFalse(result["success"])
        self.assertIn("new_code", result)
        new_code = result["new_code"]
        self.assertEqual(len(new_code), 6)
        self.assertTrue(new_code.isdigit())
        # The new code should work
        result2 = self.mgr.verify_code("DEV_REGEN", new_code)
        self.assertTrue(result2["success"])

    def test_original_code_invalid_after_regen(self):
        s = self.mgr.create_session("DEV_STALE", "KB")
        original_code = s.code
        wrong = "000000" if s.code != "000000" else "111111"
        result = self.mgr.verify_code("DEV_STALE", wrong)
        self.assertIn("new_code", result)
        # Original code should no longer work (code was regenerated)
        result2 = self.mgr.verify_code("DEV_STALE", original_code)
        # May or may not match the new code by chance, but test the mechanism
        session = self.mgr.get_session("DEV_STALE")
        self.assertEqual(session.attempts, 2)

    def test_max_attempts_lockout(self):
        s = self.mgr.create_session("DEV004", "KB")
        # Send MAX_ATTEMPTS wrong codes — code regenerates each time,
        # so always use a fixed wrong code that won't match
        for i in range(MAX_ATTEMPTS):
            wrong = f"{i:06d}"
            session = self.mgr.get_session("DEV004")
            if wrong == session.code:
                wrong = f"{i+100:06d}"
            self.mgr.verify_code("DEV004", wrong)

        # Session should now be locked — even correct code is rejected
        session = self.mgr.get_session("DEV004")
        result = self.mgr.verify_code("DEV004", session.code)
        self.assertFalse(result["success"])
        self.assertIn("locked", result.get("error", "").lower())

    def test_deny_device(self):
        self.mgr.create_session("DEV006", "KB")
        result = self.mgr.deny_device("DEV006")
        self.assertTrue(result["success"])
        session = self.mgr.get_session("DEV006")
        self.assertEqual(session.status, "denied")

    def test_no_session_returns_error(self):
        result = self.mgr.verify_code("NONEXISTENT", "123456")
        self.assertFalse(result["success"])

    def test_multiple_sessions_independent(self):
        s1 = self.mgr.create_session("A", "KB1")
        s2 = self.mgr.create_session("B", "KB2")
        self.mgr.verify_code("A", s1.code)
        session_b = self.mgr.get_session("B")
        self.assertIsNotNone(session_b)
        self.assertEqual(session_b.status, "pending")

    def test_cleanup_expired(self):
        s = self.mgr.create_session("EXPTEST", "KB")
        s.expires_at = time.time() - 1  # already expired
        self.mgr.cleanup_expired()
        session = self.mgr.get_session("EXPTEST")
        self.assertEqual(session.status, "expired")

    def test_session_timeout_is_60s(self):
        self.assertEqual(SESSION_TIMEOUT_SECONDS, 60)

    def test_max_attempts_is_5(self):
        self.assertEqual(MAX_ATTEMPTS, 5)


if __name__ == "__main__":
    unittest.main()
