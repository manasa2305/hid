"""Tests for the enforcement module — safe-to-block logic (no admin needed)."""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.enforcement import EnforcementManager


class TestEnforcementSafety(unittest.TestCase):

    def setUp(self):
        self.em = EnforcementManager()

    def test_external_usb_is_safe(self):
        self.assertTrue(self.em.is_safe_to_block("USB\\VID_1234&PID_5678\\ABC"))

    def test_acpi_device_is_protected(self):
        self.assertFalse(self.em.is_safe_to_block("ACPI\\ELAN0514\\4&2CD3472&0"))

    def test_synaptics_device_is_protected(self):
        self.assertFalse(self.em.is_safe_to_block("HID\\SYNA1234\\5&ABC"))

    def test_alps_device_is_protected(self):
        self.assertFalse(self.em.is_safe_to_block("HID\\ALPS0001\\1"))

    def test_ps2_service_is_protected(self):
        self.assertFalse(self.em.is_safe_to_block("USB\\VID_1234", service="i8042prt"))

    def test_kbdhid_service_is_protected(self):
        self.assertFalse(self.em.is_safe_to_block("USB\\VID_1234", service="kbdhid"))

    def test_mouhid_service_is_protected(self):
        self.assertFalse(self.em.is_safe_to_block("USB\\VID_1234", service="mouhid"))

    def test_hidusb_service_is_allowed(self):
        self.assertTrue(self.em.is_safe_to_block("USB\\VID_1234", service="HidUsb"))

    def test_block_protected_returns_error(self):
        result = self.em.block_device("ACPI\\ELAN0514\\4", service="i8042prt")
        self.assertFalse(result["success"])
        self.assertIn("Protected", result["error"])

    def test_case_insensitive_pattern(self):
        self.assertFalse(self.em.is_safe_to_block("acpi\\elan0514\\4"))


if __name__ == "__main__":
    unittest.main()
