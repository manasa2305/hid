"""Tests for the alerts module."""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from core.alerts import AlertManager, AlertSeverity


class TestAlertManager(unittest.TestCase):

    def setUp(self):
        self.mgr = AlertManager()

    def test_emit_alert(self):
        alert = self.mgr.emit(AlertSeverity.INFO, "Title", "Test alert")
        alerts = self.mgr.get_recent()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].message, "Test alert")

    def test_severity_levels(self):
        for sev in AlertSeverity:
            self.mgr.emit(sev, f"T-{sev.name}", f"Alert {sev.name}")
        self.assertEqual(len(self.mgr.get_recent()), len(AlertSeverity))

    def test_callback_fired(self):
        received = []
        self.mgr.add_callback(lambda a: received.append(a))
        self.mgr.emit(AlertSeverity.WARNING, "CB", "CB test")
        self.assertEqual(len(received), 1)

    def test_max_alerts_cap(self):
        mgr = AlertManager(max_alerts=5)
        for i in range(10):
            mgr.emit(AlertSeverity.INFO, f"T{i}", f"Alert {i}")
        self.assertEqual(len(mgr.get_recent(20)), 5)

    def test_acknowledge(self):
        alert = self.mgr.emit(AlertSeverity.INFO, "T", "msg")
        self.mgr.acknowledge(alert.id)
        self.assertEqual(len(self.mgr.get_unacknowledged()), 0)

    def test_critical_count(self):
        self.mgr.emit(AlertSeverity.INFO, "T", "info")
        self.mgr.emit(AlertSeverity.CRITICAL, "T", "crit")
        self.mgr.emit(AlertSeverity.ALERT, "T", "alert")
        self.assertEqual(self.mgr.critical_count, 2)


if __name__ == "__main__":
    unittest.main()
