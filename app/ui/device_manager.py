"""
USB Device Monitor — premium device management table with status badges and actions.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget,
    QTableWidgetItem, QPushButton, QLineEdit, QComboBox,
    QHeaderView, QFrame, QMenu
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QColor

from app.ui.styles import COLORS


class StatusBadge(QLabel):
    """Rounded status badge with colored background."""

    STATUS_STYLES = {
        "trusted":  (COLORS["accent_green"], "#35D07F20"),
        "blocked":  (COLORS["accent_red"],   "#FF536420"),
        "pending":  (COLORS["accent_orange"], "#FFB54720"),
        "revoked":  (COLORS["text_muted"],    "#5A6B8220"),
        "unknown":  (COLORS["text_secondary"],"#91A3BA15"),
    }

    def __init__(self, status: str, parent=None):
        super().__init__(parent)
        fg, bg = self.STATUS_STYLES.get(status, self.STATUS_STYLES["unknown"])
        self.setText(status.capitalize())
        self.setAlignment(Qt.AlignCenter)
        self.setFont(QFont("Segoe UI", 10, QFont.DemiBold))
        self.setFixedWidth(80)
        self.setFixedHeight(26)
        self.setStyleSheet(
            f"color: {fg}; background-color: {bg}; "
            f"border-radius: 6px; padding: 2px 10px;"
        )


class DeviceManagerView(QWidget):
    """Device management with premium table, search, filters, and inline actions."""

    device_action = Signal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(18)

        # Toolbar
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("\U0001F50D  Search devices by name, VID, PID, serial...")
        self.search_input.setMinimumHeight(38)
        self.search_input.textChanged.connect(self._filter_table)

        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["All Devices", "Trusted", "Blocked", "Unknown", "Connected"])
        self.filter_combo.setMinimumWidth(140)
        self.filter_combo.setMinimumHeight(38)
        self.filter_combo.currentTextChanged.connect(self._filter_table)

        self.refresh_btn = QPushButton("↻  Refresh")
        self.refresh_btn.setMinimumWidth(100)
        self.refresh_btn.setMinimumHeight(38)

        toolbar.addWidget(self.search_input, stretch=1)
        toolbar.addWidget(self.filter_combo)
        toolbar.addWidget(self.refresh_btn)
        layout.addLayout(toolbar)

        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(8)
        self.table.setHorizontalHeaderLabels([
            "Status", "Device Name", "VID", "PID", "Serial",
            "Service", "Last Seen", "Actions"
        ])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(7, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 95)
        self.table.setColumnWidth(2, 55)
        self.table.setColumnWidth(3, 55)
        self.table.setColumnWidth(4, 120)
        self.table.setColumnWidth(5, 100)
        self.table.setColumnWidth(6, 150)
        self.table.setColumnWidth(7, 200)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)

        layout.addWidget(self.table)

        # Footer
        self.info_label = QLabel("0 devices")
        self.info_label.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px;")
        layout.addWidget(self.info_label)

    def load_devices(self, devices: list):
        self.table.setRowCount(0)
        self._all_devices = devices

        for device in devices:
            self._add_device_row(device)

        self.info_label.setText(f"{len(devices)} devices")

    def _add_device_row(self, device: dict):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setRowHeight(row, 44)

        status = device.get("trust_status", "unknown")
        iid = device.get("instance_id", "")

        # Status badge as cell widget
        badge = StatusBadge(status)
        badge_container = QWidget()
        badge_layout = QHBoxLayout(badge_container)
        badge_layout.setContentsMargins(8, 0, 0, 0)
        badge_layout.addWidget(badge)
        badge_layout.addStretch()
        self.table.setCellWidget(row, 0, badge_container)

        # Device data
        name_item = QTableWidgetItem(device.get("device_name", ""))
        name_item.setFont(QFont("Segoe UI", 11))
        self.table.setItem(row, 1, name_item)

        for col, key in [(2, "vendor_id"), (3, "product_id"), (4, "serial_number"), (5, "service")]:
            item = QTableWidgetItem(device.get(key, ""))
            item.setForeground(QColor(COLORS["text_secondary"]))
            self.table.setItem(row, col, item)

        last_seen = device.get("last_seen", "")[:19].replace("T", " ")
        ls_item = QTableWidgetItem(last_seen)
        ls_item.setForeground(QColor(COLORS["text_muted"]))
        self.table.setItem(row, 6, ls_item)

        # Action buttons
        actions = QWidget()
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(4, 4, 4, 4)
        actions_layout.setSpacing(6)

        if status == "trusted":
            btn = QPushButton("Revoke")
            btn.setObjectName("danger")
            btn.setFixedHeight(28)
            btn.setFixedWidth(70)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _, x=iid: self.device_action.emit(x, "revoke"))
            actions_layout.addWidget(btn)
        elif status == "blocked":
            btn = QPushButton("Approve")
            btn.setObjectName("approve")
            btn.setFixedHeight(28)
            btn.setFixedWidth(70)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _, x=iid: self.device_action.emit(x, "approve"))
            actions_layout.addWidget(btn)
        else:
            for label, obj_name, action in [("Approve", "approve", "approve"), ("Block", "danger", "block")]:
                btn = QPushButton(label)
                btn.setObjectName(obj_name)
                btn.setFixedHeight(28)
                btn.setFixedWidth(70)
                btn.setCursor(Qt.PointingHandCursor)
                btn.clicked.connect(lambda _, x=iid, a=action: self.device_action.emit(x, a))
                actions_layout.addWidget(btn)

        actions_layout.addStretch()
        self.table.setCellWidget(row, 7, actions)

        # Store instance_id for context menu
        name_item.setData(Qt.UserRole, iid)

    def _filter_table(self):
        search = self.search_input.text().lower()
        filter_status = self.filter_combo.currentText().lower()

        visible = 0
        for row in range(self.table.rowCount()):
            show = True
            if search:
                match = False
                for col in range(1, self.table.columnCount() - 1):
                    item = self.table.item(row, col)
                    if item and search in item.text().lower():
                        match = True
                        break
                show = match

            if show and filter_status != "all devices":
                # Read status from badge widget
                badge_w = self.table.cellWidget(row, 0)
                if badge_w:
                    badge = badge_w.findChild(StatusBadge)
                    if badge:
                        show = badge.text().lower() == filter_status

            self.table.setRowHidden(row, not show)
            if show:
                visible += 1

        self.info_label.setText(f"{visible} of {self.table.rowCount()} devices")

    def _context_menu(self, pos):
        row = self.table.rowAt(pos.y())
        if row < 0:
            return

        name_item = self.table.item(row, 1)
        if not name_item:
            return
        iid = name_item.data(Qt.UserRole)
        if not iid:
            return

        menu = QMenu(self)
        menu.addAction("Approve", lambda: self.device_action.emit(iid, "approve"))
        menu.addAction("Block", lambda: self.device_action.emit(iid, "block"))
        menu.addAction("Revoke Trust", lambda: self.device_action.emit(iid, "revoke"))
        menu.exec_(self.table.viewport().mapToGlobal(pos))
