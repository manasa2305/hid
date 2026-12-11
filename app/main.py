"""
Native HID Authenticator — Main Application

Launches the PySide6 desktop application with sidebar navigation:
- Overview Dashboard
- USB Device Monitor
- Trusted Devices
- Authentication Requests
- Hardware Test Lab
- Security Logs
- Settings

Runs device monitoring in the background and triggers auth dialogs on new devices.
"""

import sys
import os
import ctypes
import logging
import time
import json
import threading
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QStackedWidget, QFrame, QScrollArea, QComboBox,
    QPushButton, QCheckBox, QMessageBox, QSizePolicy
)
from PySide6.QtCore import Qt, QTimer, Signal, QObject
from PySide6.QtGui import QFont

from app.ui.styles import STYLESHEET, COLORS
from app.ui.sidebar import SidebarNav
from app.ui.dashboard import DashboardView
from app.ui.device_manager import DeviceManagerView
from app.ui.authentication_dialog import AuthenticationDialog
from app.ui.security_logs import SecurityLogsView
from app.ui.hardware_lab import HardwareLabView

from core.device_monitor import snapshot_hid_devices, USBDeviceInfo
from core.enforcement import EnforcementManager
from core.authentication import AuthenticationManager
from core.trust_manager import TrustManager
from core.alerts import AlertManager, AlertSeverity
from core.database import init_db, get_connection, get_recent_events, log_security_event

logger = logging.getLogger("app")


class DeviceEventBridge(QObject):
    """Thread-safe bridge for device events → Qt signals."""
    new_device_detected = Signal(object)
    device_removed = Signal(str)
    stats_updated = Signal()


class TrustedDevicesView(QWidget):
    """Trusted device list — filtered view of approved devices."""

    device_action = Signal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(18)

        header = QLabel("Trusted Devices")
        header.setObjectName("page_title")
        layout.addWidget(header)

        desc = QLabel("Devices you have approved. Revoke trust to require re-authentication.")
        desc.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 13px;")
        layout.addWidget(desc)

        from app.ui.device_manager import DeviceManagerView
        self._table = DeviceManagerView()
        self._table.device_action.connect(self.device_action)
        layout.addWidget(self._table)

    @property
    def refresh_btn(self):
        return self._table.refresh_btn

    def load_devices(self, all_devices: list):
        trusted = [d for d in all_devices if d.get("trust_status") == "trusted"]
        self._table.load_devices(trusted)


class AuthRequestsView(QWidget):
    """Pending authentication requests overview."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(18)

        header = QLabel("Authentication Requests")
        header.setObjectName("page_title")
        layout.addWidget(header)

        desc = QLabel(
            "Pending authentication prompts for newly detected USB HID devices. "
            "Authentication dialogs appear automatically when an unknown device is connected."
        )
        desc.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 13px;")
        desc.setWordWrap(True)
        layout.addWidget(desc)

        self._pending_container = QVBoxLayout()
        self._pending_container.setSpacing(8)

        self._no_pending = QLabel("No pending authentication requests")
        self._no_pending.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 14px;")
        self._no_pending.setAlignment(Qt.AlignCenter)
        self._no_pending.setMinimumHeight(120)
        self._pending_container.addWidget(self._no_pending)

        layout.addLayout(self._pending_container)
        layout.addStretch()

    def update_pending(self, count: int):
        if count == 0:
            self._no_pending.show()
            self._no_pending.setText("No pending authentication requests")
        else:
            self._no_pending.setText(
                f"{count} authentication request(s) in progress — check the popup dialog"
            )
            self._no_pending.setStyleSheet(
                f"color: {COLORS['accent_orange']}; font-size: 14px; font-weight: bold;"
            )


class SettingsView(QWidget):
    """Application settings page."""

    def __init__(self, parent=None):
        super().__init__(parent)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(24)

        header = QLabel("Settings")
        header.setObjectName("page_title")
        layout.addWidget(header)

        # Monitoring section
        self._add_section(layout, "Device Monitoring", [
            ("Poll interval (ms):", "500"),
            ("Auto-trust existing devices on startup:", "Enabled"),
        ])

        # Enforcement section
        self._add_section(layout, "Enforcement", [
            ("Block unknown devices (requires admin):", "Enabled"),
            ("Enforcement method:", "CfgMgr32 + Layered Policy"),
            ("Policy type:", "Device Installation Restriction"),
            ("Post-block action:", "LockWorkStation"),
        ])

        # Authentication section
        self._add_section(layout, "Authentication", [
            ("Code length:", "6 digits"),
            ("Session timeout:", "60 seconds"),
            ("Max attempts:", "5"),
            ("Lockout duration:", "900 seconds (15 min)"),
            ("Code regeneration:", "After each wrong attempt"),
            ("Input ignore delay:", "500ms"),
        ])

        # About
        about = QFrame()
        about.setObjectName("card")
        al = QVBoxLayout(about)
        al.setContentsMargins(20, 16, 20, 16)
        al.setSpacing(6)
        al.addWidget(QLabel("Native HID Authenticator v1.0.0"))
        al.addWidget(QLabel("Hardware-Integrated BadUSB Prevention System"))
        plat = QLabel(f"Platform: Windows 11  |  Admin: checking...")
        plat.setObjectName("about_platform")
        al.addWidget(plat)
        layout.addWidget(about)

        layout.addStretch()
        scroll.setWidget(content)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _add_section(self, parent_layout, title, items):
        section = QFrame()
        section.setObjectName("card")
        sl = QVBoxLayout(section)
        sl.setContentsMargins(20, 16, 20, 16)
        sl.setSpacing(10)

        t = QLabel(title)
        t.setObjectName("section_title")
        sl.addWidget(t)

        for label_text, value_text in items:
            row = QHBoxLayout()
            lbl = QLabel(label_text)
            lbl.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 13px;")
            val = QLabel(value_text)
            val.setStyleSheet(f"color: {COLORS['text_primary']}; font-size: 13px; font-weight: 600;")
            row.addWidget(lbl)
            row.addStretch()
            row.addWidget(val)
            sl.addLayout(row)

        parent_layout.addWidget(section)

    def set_admin(self, is_admin: bool):
        plat = self.findChild(QLabel, "about_platform")
        if plat:
            plat.setText(f"Platform: Windows 11  |  Admin: {'Yes' if is_admin else 'No'}")


PAGE_INDEX = {
    "overview": 0,
    "devices":  1,
    "trusted":  2,
    "auth":     3,
    "hardware": 4,
    "logs":     5,
    "settings": 6,
}


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Native HID Authenticator")
        self.setMinimumSize(1100, 700)
        self.resize(1340, 820)

        self._is_admin = self._check_admin()
        self._init_backend()
        self._init_ui()
        self._init_monitoring()
        self._log_startup()

    def _check_admin(self) -> bool:
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False

    def _init_backend(self):
        init_db()
        self.db = get_connection()
        self.trust_mgr = TrustManager(self.db)
        self.auth_mgr = AuthenticationManager()
        self.alert_mgr = AlertManager()
        self.enforcer = EnforcementManager()

        self.known_device_ids = set()
        self.pending_auths = {}

        self.event_bridge = DeviceEventBridge()
        self.event_bridge.new_device_detected.connect(self._on_new_device)
        self.event_bridge.device_removed.connect(self._on_device_removed)
        self.event_bridge.stats_updated.connect(self._refresh_stats)

    def _init_ui(self):
        self.setStyleSheet(STYLESHEET)

        # Central container: sidebar + stacked pages
        central = QWidget()
        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Sidebar
        self.sidebar = SidebarNav()
        self.sidebar.page_changed.connect(self._switch_page)
        self.sidebar.set_protection_status(True, self._is_admin)
        root_layout.addWidget(self.sidebar)

        # Page stack
        self.pages = QStackedWidget()

        self.dashboard = DashboardView()
        self.device_mgr = DeviceManagerView()
        self.trusted_view = TrustedDevicesView()
        self.auth_view = AuthRequestsView()
        self.hardware_lab = HardwareLabView()
        self.security_logs = SecurityLogsView()
        self.settings_view = SettingsView()

        self.pages.addWidget(self.dashboard)      # 0
        self.pages.addWidget(self.device_mgr)      # 1
        self.pages.addWidget(self.trusted_view)    # 2
        self.pages.addWidget(self.auth_view)       # 3
        self.pages.addWidget(self.hardware_lab)    # 4
        self.pages.addWidget(self.security_logs)   # 5
        self.pages.addWidget(self.settings_view)   # 6

        root_layout.addWidget(self.pages, stretch=1)
        self.setCentralWidget(central)

        # Connect signals
        self.device_mgr.device_action.connect(self._handle_device_action)
        self.device_mgr.refresh_btn.clicked.connect(self._refresh_devices)
        self.trusted_view.device_action.connect(self._handle_device_action)
        self.trusted_view.refresh_btn.clicked.connect(self._refresh_devices)
        self.security_logs.refresh_btn.clicked.connect(self._refresh_logs)
        self.hardware_lab.test_requested.connect(self._run_hardware_test)

        # Admin status
        self.dashboard.set_admin(self._is_admin)
        self.settings_view.set_admin(self._is_admin)

        # Refresh timer
        self._refresh_timer = QTimer(self)
        self._refresh_timer.timeout.connect(self._periodic_refresh)
        self._refresh_timer.start(2000)

        # Initial data load
        self._refresh_devices()
        self._refresh_logs()
        self._refresh_stats()

    def _switch_page(self, page_key: str):
        idx = PAGE_INDEX.get(page_key, 0)
        self.pages.setCurrentIndex(idx)

        if page_key == "devices":
            self._refresh_devices()
        elif page_key == "trusted":
            self._refresh_trusted()
        elif page_key == "logs":
            self._refresh_logs()
        elif page_key == "auth":
            self.auth_view.update_pending(len(self.pending_auths))

    def _init_monitoring(self):
        devices = snapshot_hid_devices()
        existing_ids = []
        for d in devices:
            self.known_device_ids.add(d.instance_id)
            self.trust_mgr.register_device(d.to_dict())
            existing_ids.append(d.instance_id)
            if not self.trust_mgr.is_trusted(d.instance_id) and \
               not self.trust_mgr.is_blocked(d.instance_id):
                dev_id = self.trust_mgr.register_device(d.to_dict())
                self.trust_mgr.approve_device(dev_id, decided_by="system-existing")

        # Bootstrap layered policy with existing (trusted) device IDs
        if self._is_admin:
            try:
                self.enforcer.bootstrap_policy(existing_ids)
            except Exception as e:
                logger.warning(f"Policy bootstrap failed: {e}")

        self._monitor_running = True
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()

        log_security_event(
            self.db, "system_start", "info",
            details={
                "known_devices": len(self.known_device_ids),
                "admin": self._is_admin,
                "policy_bootstrapped": self._is_admin,
            }
        )

    def _monitor_loop(self):
        while self._monitor_running:
            try:
                current = snapshot_hid_devices()
                current_ids = {d.instance_id for d in current}
                new_ids = current_ids - self.known_device_ids

                for d in current:
                    if d.instance_id in new_ids:
                        self.known_device_ids.add(d.instance_id)
                        self.event_bridge.new_device_detected.emit(d)

                removed = self.known_device_ids - current_ids
                for rid in removed:
                    self.known_device_ids.discard(rid)
                    self.event_bridge.device_removed.emit(rid)

            except Exception as e:
                logger.error(f"Monitor error: {e}")

            time.sleep(0.5)

    def _on_new_device(self, device: USBDeviceInfo):
        logger.info(f"New device: {device.device_name} ({device.instance_id})")
        dev_id = self.trust_mgr.register_device(device.to_dict())

        if self.trust_mgr.is_trusted(device.instance_id):
            self.alert_mgr.emit(
                AlertSeverity.INFO,
                "Known device connected",
                f"{device.device_name} (trusted)",
                device.instance_id, device.device_name
            )
            return

        if self._is_admin:
            result = self.enforcer.block_device(device.instance_id)
            log_security_event(
                self.db, "enforcement_attempted", "alert",
                device_instance_id=device.instance_id,
                device_name=device.device_name,
                enforcement_result=json.dumps(result),
            )

        self.alert_mgr.emit(
            AlertSeverity.CRITICAL,
            "Unknown USB device detected",
            f"{device.device_name} — authentication required",
            device.instance_id, device.device_name,
            action_required=True
        )

        log_security_event(
            self.db, "device_detected", "warning",
            device_instance_id=device.instance_id,
            device_name=device.device_name,
            details={"vid": device.vendor_id, "pid": device.product_id}
        )

        try:
            session = self.auth_mgr.create_session(device.instance_id, device.device_name)
            self.pending_auths[device.instance_id] = {
                "session": session, "device": device, "device_id": dev_id
            }

            dialog = AuthenticationDialog(
                instance_id=device.instance_id,
                device_name=device.device_name,
                auth_code=session.code,
                device_details={
                    "vendor_id": device.vendor_id,
                    "product_id": device.product_id,
                    "serial_number": device.serial_number,
                    "location_info": device.location_info,
                    "risk_factors": self._assess_risks(device),
                },
                parent=self
            )
            self.pending_auths[device.instance_id]["dialog"] = dialog
            dialog.code_submitted.connect(self._on_code_submitted)
            dialog.denied.connect(self._on_device_denied)
            dialog.exec()

        except PermissionError as e:
            logger.error(f"Auth session error: {e}")

    def _on_code_submitted(self, instance_id: str, code: str):
        info = self.pending_auths.get(instance_id)
        if not info:
            return

        result = self.auth_mgr.verify_code(instance_id, code)
        dialog = info.get("dialog")

        if result["success"]:
            self.pending_auths.pop(instance_id, None)
            self.trust_mgr.approve_device(info["device_id"], decided_by="user")

            if self._is_admin:
                self.enforcer.allow_device(instance_id)

            self.alert_mgr.emit(
                AlertSeverity.INFO, "Device approved",
                f"{info['device'].device_name} — now trusted",
                instance_id, info["device"].device_name
            )
            log_security_event(
                self.db, "device_approved", "info",
                device_instance_id=instance_id,
                device_name=info["device"].device_name
            )
            if dialog:
                dialog.close_approved()
        elif result.get("action") == "lockout":
            self._on_device_denied(instance_id)
            if dialog:
                dialog._on_deny()
        else:
            # Wrong code — show the regenerated code, keep dialog open
            new_code = result.get("new_code", "")
            remaining = result.get("remaining_attempts", 0)
            if dialog and new_code:
                dialog.show_wrong_code(new_code, remaining)

        self._refresh_stats()

    def _on_device_denied(self, instance_id: str):
        info = self.pending_auths.pop(instance_id, None)
        if info:
            self.trust_mgr.block_device(info["device_id"], decided_by="user")
            self.alert_mgr.emit(
                AlertSeverity.WARNING, "Device blocked",
                f"{info['device'].device_name} — denied by user",
                instance_id, info["device"].device_name
            )
            log_security_event(
                self.db, "device_blocked", "alert",
                device_instance_id=instance_id,
                device_name=info["device"].device_name
            )
        self._refresh_stats()

    def _on_device_removed(self, instance_id: str):
        log_security_event(
            self.db, "device_removed", "info",
            device_instance_id=instance_id
        )

    def _handle_device_action(self, instance_id: str, action: str):
        row = self.db.execute(
            "SELECT id, device_name FROM devices WHERE instance_id=?",
            (instance_id,)
        ).fetchone()
        if not row:
            return

        if action == "approve":
            self.trust_mgr.approve_device(row["id"], decided_by="user-manual")
            if self._is_admin:
                self.enforcer.allow_device(instance_id)
        elif action == "block":
            self.trust_mgr.block_device(row["id"], decided_by="user-manual")
            if self._is_admin:
                self.enforcer.block_device(instance_id)
        elif action == "revoke":
            self.trust_mgr.revoke_trust(row["id"], reason="User revoked")
            if self._is_admin:
                self.enforcer.revoke_device(instance_id)

        self._refresh_devices()
        self._refresh_trusted()
        self._refresh_stats()

    def _assess_risks(self, device: USBDeviceInfo) -> list:
        risks = []
        if not device.serial_number or device.serial_number.startswith("&"):
            risks.append("No unique serial number — identity can be cloned")
        if device.vendor_id in ("0000", ""):
            risks.append("Missing or invalid Vendor ID")
        return risks

    def _refresh_devices(self):
        devices = self.trust_mgr.get_all_devices()
        self.device_mgr.load_devices(devices)

    def _refresh_trusted(self):
        devices = self.trust_mgr.get_all_devices()
        self.trusted_view.load_devices(devices)

    def _refresh_logs(self):
        events = get_recent_events(self.db, limit=200)
        self.security_logs.load_events(events)

    def _refresh_stats(self):
        all_devs = self.trust_mgr.get_all_devices()
        trusted = sum(1 for d in all_devs if d.get("trust_status") == "trusted")
        blocked = sum(1 for d in all_devs if d.get("trust_status") == "blocked")
        connected = len(self.known_device_ids)
        pending = len(self.pending_auths)
        events = len(get_recent_events(self.db, limit=1000))

        self.dashboard.update_stats(connected, trusted, blocked, pending, events)

        alerts = self.alert_mgr.get_recent(10)
        for a in reversed(alerts):
            if not a.acknowledged:
                ts = datetime.fromtimestamp(a.timestamp).strftime("%H:%M:%S")
                self.dashboard.add_alert(a.severity.value, a.title, a.message, ts)
                a.acknowledged = True

    def _periodic_refresh(self):
        self.auth_mgr.cleanup_expired()
        for iid, info in list(self.pending_auths.items()):
            session = self.auth_mgr.get_session(iid)
            if session and session.status in ("expired", "locked"):
                self._on_device_denied(iid)

    def _run_hardware_test(self, board: str, profile: str):
        self.hardware_lab.log_output.clear()
        self.hardware_lab.measure_table.setRowCount(0)

        test_names = [
            "Device Detection",
            "Identity Collection",
            "Enforcement (Disable)",
            "Authentication Flow",
            "Re-enable After Approval",
            "Latency Measurement",
        ]
        self.hardware_lab.setup_test_suite(test_names)
        self.hardware_lab.append_log(
            f"=== Hardware Test: {board} / {profile} ===",
            COLORS["accent_blue"]
        )
        self.hardware_lab.append_log(
            f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        self.hardware_lab.append_log(f"Admin: {self._is_admin}")
        self.hardware_lab.append_log("")
        self.hardware_lab.append_log(
            "Connect the test board now. The authenticator will detect it.",
            COLORS["accent_orange"]
        )
        self.hardware_lab.append_log(
            "Tests will run automatically when a new device is detected."
        )

        caps = self.enforcer.get_enforcement_capabilities()
        self.hardware_lab.add_measurement(
            "Admin Privileges", str(caps["is_admin"]), "True", caps["is_admin"]
        )
        self.hardware_lab.add_measurement(
            "Post-Arrival Disable", str(caps["post_arrival_disable"]),
            "True", caps["post_arrival_disable"]
        )
        self.hardware_lab.add_measurement(
            "Pre-Input Blocking", str(caps["pre_input_blocking"]),
            "True (ideal)", caps["pre_input_blocking"]
        )

    def _log_startup(self):
        caps = self.enforcer.get_enforcement_capabilities()
        logger.info(f"Application started — admin={self._is_admin}")
        logger.info(f"Enforcement caps: {json.dumps(caps, indent=2)}")
        logger.info(f"Known devices: {len(self.known_device_ids)}")

    def closeEvent(self, event):
        self._monitor_running = False
        log_security_event(self.db, "system_stop", "info")
        self.db.close()
        super().closeEvent(event)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(
                os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "app.log"),
                encoding="utf-8"
            ),
        ]
    )

    os.makedirs(
        os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs"),
        exist_ok=True
    )

    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
