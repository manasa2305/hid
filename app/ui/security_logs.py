"""
Security Logs — premium event log viewer with filtering, severity badges, and CSV export.
"""

import csv
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget,
    QTableWidgetItem, QPushButton, QLineEdit, QComboBox,
    QHeaderView, QFileDialog, QFrame
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QColor

from app.ui.styles import COLORS


class SeverityBadge(QLabel):
    """Color-coded severity badge."""

    STYLES = {
        "critical": (COLORS["accent_red"],    "#FF536425"),
        "alert":    (COLORS["accent_orange"],  "#FFB54720"),
        "warning":  (COLORS["accent_orange"],  "#FFB54720"),
        "info":     (COLORS["accent_blue"],    "#5B8CFF20"),
    }

    def __init__(self, severity: str, parent=None):
        super().__init__(parent)
        fg, bg = self.STYLES.get(severity, self.STYLES["info"])
        self.setText(severity.upper())
        self.setAlignment(Qt.AlignCenter)
        self.setFont(QFont("Segoe UI", 9, QFont.Bold))
        self.setFixedWidth(70)
        self.setFixedHeight(24)
        self.setStyleSheet(
            f"color: {fg}; background-color: {bg}; border-radius: 5px; padding: 1px 6px;"
        )


class SecurityLogsView(QWidget):
    """Security event log viewer with filtering and CSV export."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._all_events = []
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(18)

        # Toolbar
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("\U0001F50D  Search events...")
        self.search_input.setMinimumHeight(38)
        self.search_input.textChanged.connect(self._filter_table)

        self.severity_combo = QComboBox()
        self.severity_combo.addItems(["All Severities", "Critical", "Alert", "Warning", "Info"])
        self.severity_combo.setMinimumWidth(140)
        self.severity_combo.setMinimumHeight(38)
        self.severity_combo.currentTextChanged.connect(self._filter_table)

        self.type_combo = QComboBox()
        self.type_combo.addItems([
            "All Types", "device_detected", "device_approved", "device_blocked",
            "enforcement_attempted", "device_removed", "trust_revoked",
            "system_start", "system_stop"
        ])
        self.type_combo.setMinimumWidth(160)
        self.type_combo.setMinimumHeight(38)
        self.type_combo.currentTextChanged.connect(self._filter_table)

        self.export_btn = QPushButton("⇩  Export CSV")
        self.export_btn.setMinimumWidth(110)
        self.export_btn.setMinimumHeight(38)
        self.export_btn.clicked.connect(self._export_csv)

        self.refresh_btn = QPushButton("↻  Refresh")
        self.refresh_btn.setMinimumWidth(90)
        self.refresh_btn.setMinimumHeight(38)

        toolbar.addWidget(self.search_input, stretch=1)
        toolbar.addWidget(self.severity_combo)
        toolbar.addWidget(self.type_combo)
        toolbar.addWidget(self.export_btn)
        toolbar.addWidget(self.refresh_btn)
        layout.addLayout(toolbar)

        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "Timestamp", "Severity", "Event Type", "Device",
            "Details", "Enforcement", "Source"
        ])
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 160)
        self.table.setColumnWidth(1, 90)
        self.table.setColumnWidth(2, 160)
        self.table.setColumnWidth(3, 180)
        self.table.setColumnWidth(5, 110)
        self.table.setColumnWidth(6, 70)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setSortingEnabled(True)

        layout.addWidget(self.table)

        # Footer
        self.count_label = QLabel("0 events")
        self.count_label.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px;")
        layout.addWidget(self.count_label)

    def load_events(self, events: list):
        self._all_events = events
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)

        for event in events:
            self._add_event_row(event)

        self.table.setSortingEnabled(True)
        self.count_label.setText(f"{len(events)} events")

    def _add_event_row(self, event: dict):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setRowHeight(row, 40)

        severity = event.get("severity", "info")

        ts = event.get("timestamp", "")[:19].replace("T", " ")
        ts_item = QTableWidgetItem(ts)
        ts_item.setForeground(QColor(COLORS["text_secondary"]))
        self.table.setItem(row, 0, ts_item)

        # Severity badge
        badge = SeverityBadge(severity)
        badge_w = QWidget()
        bl = QHBoxLayout(badge_w)
        bl.setContentsMargins(6, 0, 0, 0)
        bl.addWidget(badge)
        bl.addStretch()
        self.table.setCellWidget(row, 1, badge_w)

        # Store severity text for filtering
        sev_item = QTableWidgetItem(severity)
        sev_item.setForeground(QColor("transparent"))
        self.table.setItem(row, 1, sev_item)

        type_item = QTableWidgetItem(event.get("event_type", ""))
        type_item.setForeground(QColor(COLORS["text_primary"]))
        self.table.setItem(row, 2, type_item)

        name_item = QTableWidgetItem(event.get("device_name", ""))
        name_item.setForeground(QColor(COLORS["text_secondary"]))
        self.table.setItem(row, 3, name_item)

        det_item = QTableWidgetItem(event.get("details", ""))
        det_item.setForeground(QColor(COLORS["text_muted"]))
        self.table.setItem(row, 4, det_item)

        enf_item = QTableWidgetItem(event.get("enforcement_result", ""))
        enf_item.setForeground(QColor(COLORS["text_muted"]))
        self.table.setItem(row, 5, enf_item)

        src_item = QTableWidgetItem(event.get("source", ""))
        src_item.setForeground(QColor(COLORS["text_muted"]))
        self.table.setItem(row, 6, src_item)

    def _filter_table(self):
        search = self.search_input.text().lower()
        severity = self.severity_combo.currentText().lower()
        event_type = self.type_combo.currentText()

        visible = 0
        for row in range(self.table.rowCount()):
            show = True

            if search:
                match = False
                for col in [0, 2, 3, 4]:
                    item = self.table.item(row, col)
                    if item and search in item.text().lower():
                        match = True
                        break
                show = match

            if show and severity != "all severities":
                sev_item = self.table.item(row, 1)
                if sev_item:
                    show = sev_item.text().lower() == severity

            if show and event_type != "All Types":
                type_item = self.table.item(row, 2)
                if type_item:
                    show = type_item.text() == event_type

            self.table.setRowHidden(row, not show)
            if show:
                visible += 1

        self.count_label.setText(f"{visible} of {self.table.rowCount()} events")

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Security Log", "security_events.csv", "CSV Files (*.csv)"
        )
        if not path:
            return

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            headers = []
            for col in range(self.table.columnCount()):
                headers.append(self.table.horizontalHeaderItem(col).text())
            writer.writerow(headers)

            for row in range(self.table.rowCount()):
                if not self.table.isRowHidden(row):
                    row_data = []
                    for col in range(self.table.columnCount()):
                        item = self.table.item(row, col)
                        row_data.append(item.text() if item else "")
                    writer.writerow(row_data)
