"""Tests for the recovery module."""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.recovery import RecoveryManager


class TestRecoveryManager(unittest.TestCase):

    def setUp(self):
        self.rm = RecoveryManager()

    def test_builtin_elan_detected(self):
        self.assertTrue(self.rm.is_builtin_device("ACPI\\ELAN0514\\4&2CD3472&0"))

    def test_builtin_synaptics_detected(self):
        self.assertTrue(self.rm.is_builtin_device("HID\\SYNA1234\\5"))

    def test_builtin_alps_detected(self):
        self.assertTrue(self.rm.is_builtin_device("HID\\ALPS0001\\1"))

    def test_usb_device_not_builtin(self):
        self.assertFalse(self.rm.is_builtin_device("USB\\VID_1234&PID_5678\\ABC"))

    def test_should_never_block_builtin(self):
        self.assertTrue(self.rm.should_never_block("ACPI\\ELAN0514\\4"))

    def test_should_never_block_ps2_service(self):
        self.assertTrue(self.rm.should_never_block("USB\\VID_1234", service="i8042prt"))

    def test_should_never_block_kbdhid(self):
        self.assertTrue(self.rm.should_never_block("USB\\VID_1234", service="kbdhid"))

    def test_should_never_block_mouhid(self):
        self.assertTrue(self.rm.should_never_block("USB\\VID_1234", service="mouhid"))

    def test_external_usb_can_block(self):
        self.assertFalse(self.rm.should_never_block("USB\\VID_1234&PID_5678\\ABC", service="HidUsb"))

    def test_protected_services_constant(self):
        self.assertIn("i8042prt", self.rm.PROTECTED_SERVICES)
        self.assertIn("kbdhid", self.rm.PROTECTED_SERVICES)
        self.assertIn("mouhid", self.rm.PROTECTED_SERVICES)
        self.assertIn("hidi2c", self.rm.PROTECTED_SERVICES)

    def test_safe_mode_instructions(self):
        output = self.rm.get_safe_mode_instructions()
        self.assertIn("RECOVERY", output.upper())
        self.assertIn("Safe Mode", output)


if __name__ == "__main__":
    unittest.main()
