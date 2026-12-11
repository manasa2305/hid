"""
Hardware Test Lab — premium interface for Pico / ATtiny85 controlled USB HID testing.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox,
    QPushButton, QTextEdit, QFrame, QGridLayout,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QSplitter, QSizePolicy
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QColor, QPainter, QPen, QPainterPath

from app.ui.styles import COLORS, FONT_MONO


class BoardIcon(QWidget):
    """Visual board connection indicator."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(36, 36)
        self._connected = False

    def set_connected(self, connected: bool):
        self._connected = connected
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        color = QColor(COLORS["accent_green"]) if self._connected else QColor(COLORS["text_muted"])

        # Chip body
        p.setPen(QPen(color, 1.5))
        p.setBrush(QColor(color.red(), color.green(), color.blue(), 20))
        p.drawRoundedRect(8, 6, 20, 24, 3, 3)

        # Pins
        for y in [10, 16, 22]:
            p.drawLine(4, y, 8, y)
            p.drawLine(28, y, 32, y)

        p.end()


class TestResultCard(QFrame):
    """Test result row with status indicator."""

    def __init__(self, test_name: str, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setMaximumHeight(44)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 8, 14, 8)
        layout.setSpacing(12)

        self._dot = QLabel()
        self._dot.setFixedSize(8, 8)
        self._dot.setStyleSheet(
            f"background-color: {COLORS['text_muted']}; border-radius: 4px;"
        )

        self.name_label = QLabel(test_name)
        self.name_label.setFont(QFont("Segoe UI", 11))

        self.status_label = QLabel("PENDING")
        self.status_label.setFont(QFont("Segoe UI", 10, QFont.Bold))
        self.status_label.setStyleSheet(f"color: {COLORS['text_muted']};")
        self.status_label.setFixedWidth(80)
        self.status_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        self.detail_label = QLabel("")
        self.detail_label.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 11px;")

        layout.addWidget(self._dot)
        layout.addWidget(self.name_label, stretch=1)
        layout.addWidget(self.detail_label)
        layout.addWidget(self.status_label)

    def set_result(self, passed: bool, detail: str = ""):
        if passed:
            self.status_label.setText("PASS")
            self.status_label.setStyleSheet(f"color: {COLORS['accent_green']}; font-weight: bold;")
            self._dot.setStyleSheet(f"background-color: {COLORS['accent_green']}; border-radius: 4px;")
        else:
            self.status_label.setText("FAIL")
            self.status_label.setStyleSheet(f"color: {COLORS['accent_red']}; font-weight: bold;")
            self._dot.setStyleSheet(f"background-color: {COLORS['accent_red']}; border-radius: 4px;")
        self.detail_label.setText(detail)

    def set_running(self):
        self.status_label.setText("RUNNING")
        self.status_label.setStyleSheet(f"color: {COLORS['accent_cyan']}; font-weight: bold;")
        self._dot.setStyleSheet(f"background-color: {COLORS['accent_cyan']}; border-radius: 4px;")

    def set_skipped(self, reason: str = ""):
        self.status_label.setText("SKIPPED")
        self.status_label.setStyleSheet(f"color: {COLORS['text_muted']}; font-weight: bold;")
        self.detail_label.setText(reason)


class HardwareLabView(QWidget):
    """Hardware test lab for Pico and ATtiny85 controlled testing."""

    test_requested = Signal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._test_cards = []
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(18)

        # === Controls Row ===
        controls = QFrame()
        controls.setObjectName("card")
        ctrl_layout = QHBoxLayout(controls)
        ctrl_layout.setContentsMargins(20, 16, 20, 16)
        ctrl_layout.setSpacing(16)

        # Board icon
        self._board_icon = BoardIcon()
        ctrl_layout.addWidget(self._board_icon)

        # Board selector
        board_col = QVBoxLayout()
        board_col.setSpacing(4)
        bl = QLabel("TEST BOARD")
        bl.setObjectName("metric_label")
        self.board_combo = QComboBox()
        self.board_combo.addItems([
            "Raspberry Pi Pico (TinyUSB)",
            "ATtiny85 / Digispark (V-USB)",
            "Any USB Keyboard (manual)"
        ])
        self.board_combo.setMinimumWidth(240)
        self.board_combo.setMinimumHeight(36)
        board_col.addWidget(bl)
        board_col.addWidget(self.board_combo)
        ctrl_layout.addLayout(board_col)

        # Profile selector
        prof_col = QVBoxLayout()
        prof_col.setSpacing(4)
        pl = QLabel("TEST PROFILE")
        pl.setObjectName("metric_label")
        self.profile_combo = QComboBox()
        self.profile_combo.addItems([
            "1 - Normal Keyboard",
            "2 - Rapid Injection",
            "3 - Delayed Injection (5s)",
            "4 - Identity Change",
            "5 - Re-enumeration",
            "6 - Composite Device",
            "Full Test Suite"
        ])
        self.profile_combo.setMinimumWidth(220)
        self.profile_combo.setMinimumHeight(36)
        prof_col.addWidget(pl)
        prof_col.addWidget(self.profile_combo)
        ctrl_layout.addLayout(prof_col)

        ctrl_layout.addStretch()

        # Run button
        self.run_btn = QPushButton("▶  Run Test")
        self.run_btn.setObjectName("primary")
        self.run_btn.setMinimumHeight(56)
        self.run_btn.setMinimumWidth(130)
        self.run_btn.setFont(QFont("Segoe UI", 13, QFont.Bold))
        self.run_btn.setCursor(Qt.PointingHandCursor)
        self.run_btn.clicked.connect(self._on_run_test)
        ctrl_layout.addWidget(self.run_btn, alignment=Qt.AlignBottom)

        layout.addWidget(controls)

        # === Splitter: Results + Log ===
        splitter = QSplitter(Qt.Vertical)

        # Results + Measurements side by side
        top_split = QSplitter(Qt.Horizontal)

        # Test results
        results_w = QWidget()
        rl = QVBoxLayout(results_w)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(8)
        rh = QLabel("Test Results")
        rh.setObjectName("section_title")
        rl.addWidget(rh)
        self.results_container = QVBoxLayout()
        self.results_container.setSpacing(4)
        rl.addLayout(self.results_container)
        rl.addStretch()
        top_split.addWidget(results_w)

        # Measurements table
        measure_w = QWidget()
        ml = QVBoxLayout(measure_w)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(8)
        mh = QLabel("Measurements")
        mh.setObjectName("section_title")
        ml.addWidget(mh)

        self.measure_table = QTableWidget()
        self.measure_table.setColumnCount(4)
        self.measure_table.setHorizontalHeaderLabels(["Metric", "Value", "Threshold", "Status"])
        self.measure_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.measure_table.setColumnWidth(1, 100)
        self.measure_table.setColumnWidth(2, 100)
        self.measure_table.setColumnWidth(3, 70)
        self.measure_table.verticalHeader().setVisible(False)
        self.measure_table.setShowGrid(False)
        self.measure_table.setAlternatingRowColors(True)
        ml.addWidget(self.measure_table)
        top_split.addWidget(measure_w)
        top_split.setSizes([400, 400])

        splitter.addWidget(top_split)

        # Log output
        log_w = QWidget()
        ll = QVBoxLayout(log_w)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(6)

        log_header = QHBoxLayout()
        lh = QLabel("Test Console")
        lh.setObjectName("section_title")
        self.clear_log_btn = QPushButton("Clear")
        self.clear_log_btn.setFixedWidth(60)
        self.clear_log_btn.setFixedHeight(28)
        self.clear_log_btn.clicked.connect(lambda: self.log_output.clear())
        self.export_btn = QPushButton("⇩  Export")
        self.export_btn.setFixedWidth(90)
        self.export_btn.setFixedHeight(28)
        log_header.addWidget(lh)
        log_header.addStretch()
        log_header.addWidget(self.clear_log_btn)
        log_header.addWidget(self.export_btn)
        ll.addLayout(log_header)

        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setFont(QFont("Cascadia Code", 11))
        ll.addWidget(self.log_output)

        splitter.addWidget(log_w)
        splitter.setSizes([250, 200])

        layout.addWidget(splitter)

    def _on_run_test(self):
        board = self.board_combo.currentText().split("(")[0].strip()
        profile = self.profile_combo.currentText()
        self.test_requested.emit(board, profile)

    def setup_test_suite(self, test_names: list):
        for card in self._test_cards:
            card.deleteLater()
        self._test_cards.clear()
        for name in test_names:
            card = TestResultCard(name)
            self.results_container.addWidget(card)
            self._test_cards.append(card)

    def set_test_running(self, index: int):
        if 0 <= index < len(self._test_cards):
            self._test_cards[index].set_running()

    def set_test_result(self, index: int, passed: bool, detail: str = ""):
        if 0 <= index < len(self._test_cards):
            self._test_cards[index].set_result(passed, detail)

    def add_measurement(self, metric: str, value: str, threshold: str, passed: bool):
        row = self.measure_table.rowCount()
        self.measure_table.insertRow(row)
        self.measure_table.setRowHeight(row, 36)

        self.measure_table.setItem(row, 0, QTableWidgetItem(metric))
        self.measure_table.setItem(row, 1, QTableWidgetItem(value))
        self.measure_table.setItem(row, 2, QTableWidgetItem(threshold))

        status_item = QTableWidgetItem("PASS" if passed else "FAIL")
        color = COLORS["accent_green"] if passed else COLORS["accent_red"]
        status_item.setForeground(QColor(color))
        status_item.setFont(QFont("Segoe UI", 10, QFont.Bold))
        self.measure_table.setItem(row, 3, status_item)

    def append_log(self, text: str, color: str = ""):
        if color:
            self.log_output.append(f'<span style="color:{color}">{text}</span>')
        else:
            self.log_output.append(text)
