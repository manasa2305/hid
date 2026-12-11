"""Tests for the security hardening module."""

import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.security import (
    generate_token, hash_chain_entry, RateLimiter,
    IPCAuthenticator, LogIntegrity, SecureConfig
)


class TestTokenGeneration(unittest.TestCase):

    def test_token_length(self):
        t = generate_token(16)
        self.assertEqual(len(t), 32)  # hex doubles the byte count

    def test_tokens_unique(self):
        tokens = {generate_token() for _ in range(100)}
        self.assertEqual(len(tokens), 100)


class TestHashChain(unittest.TestCase):

    def test_deterministic(self):
        h1 = hash_chain_entry("data", "0" * 64)
        h2 = hash_chain_entry("data", "0" * 64)
        self.assertEqual(h1, h2)

    def test_different_data(self):
        h1 = hash_chain_entry("a", "0" * 64)
        h2 = hash_chain_entry("b", "0" * 64)
        self.assertNotEqual(h1, h2)

    def test_chain_links(self):
        h1 = hash_chain_entry("first", "0" * 64)
        h2 = hash_chain_entry("second", h1)
        h3 = hash_chain_entry("second", "0" * 64)
        self.assertNotEqual(h2, h3)


class TestRateLimiter(unittest.TestCase):

    def test_allows_within_limit(self):
        rl = RateLimiter(max_tokens=5, refill_rate=1.0)
        for _ in range(5):
            self.assertTrue(rl.allow("client1"))

    def test_blocks_over_limit(self):
        rl = RateLimiter(max_tokens=2, refill_rate=0.0)
        self.assertTrue(rl.allow("c"))
        self.assertTrue(rl.allow("c"))
        self.assertFalse(rl.allow("c"))

    def test_independent_clients(self):
        rl = RateLimiter(max_tokens=1, refill_rate=0.0)
        self.assertTrue(rl.allow("a"))
        self.assertTrue(rl.allow("b"))
        self.assertFalse(rl.allow("a"))


class TestIPCAuthenticator(unittest.TestCase):

    def test_sign_and_verify(self):
        auth = IPCAuthenticator("test-secret")
        signed = auth.sign("hello world")
        self.assertTrue(auth.verify(signed))

    def test_tampered_message_rejected(self):
        auth = IPCAuthenticator("test-secret")
        signed = auth.sign("hello")
        signed["message"] = "tampered"
        self.assertFalse(auth.verify(signed))

    def test_replay_rejected(self):
        auth = IPCAuthenticator("test-secret")
        signed = auth.sign("hello")
        self.assertTrue(auth.verify(signed))
        self.assertFalse(auth.verify(signed))

    def test_wrong_secret_rejected(self):
        auth1 = IPCAuthenticator("secret-a")
        auth2 = IPCAuthenticator("secret-b")
        signed = auth1.sign("message")
        self.assertFalse(auth2.verify(signed))

    def test_missing_fields_rejected(self):
        auth = IPCAuthenticator("s")
        self.assertFalse(auth.verify({}))
        self.assertFalse(auth.verify({"message": "x"}))


class TestLogIntegrity(unittest.TestCase):

    def test_chain_builds(self):
        li = LogIntegrity()
        h1 = li.append("event1", {"a": 1})
        h2 = li.append("event2", {"b": 2})
        self.assertNotEqual(h1, h2)
        self.assertEqual(li.current_hash, h2)

    def test_genesis_hash(self):
        li = LogIntegrity()
        self.assertEqual(li.current_hash, "0" * 64)


class TestSecureConfig(unittest.TestCase):

    def test_valid_values(self):
        self.assertTrue(SecureConfig.validate("auth_timeout_sec", 120))
        self.assertTrue(SecureConfig.validate("auth_max_attempts", 3))

    def test_out_of_range(self):
        self.assertFalse(SecureConfig.validate("auth_timeout_sec", 10))
        self.assertFalse(SecureConfig.validate("auth_timeout_sec", 999))

    def test_sanitize_returns_default(self):
        self.assertEqual(SecureConfig.sanitize("auth_timeout_sec", 10, default=120), 120)

    def test_sanitize_valid_passthrough(self):
        self.assertEqual(SecureConfig.sanitize("auth_timeout_sec", 120, default=60), 120)

    def test_unknown_key_valid(self):
        self.assertTrue(SecureConfig.validate("unknown_key", "anything"))


if __name__ == "__main__":
    unittest.main()
