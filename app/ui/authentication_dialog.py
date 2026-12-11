"""
Authentication Dialog — premium security prompt for USB HID device approval.

DENY is the safe default. Focus starts on DENY.
Closing the dialog = DENY. Timeout = DENY.
"""

from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QFrame, QGridLayout, QWidget, QProgressBar
)
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QFont, QPainter, QColor, QPen, QPainterPath

from app.ui.styles import COLORS, FONT_MONO


class WarningShield(QWidget):
    """Warning shield icon for the auth dialog header."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(48, 52)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        cx, cy = 24, 26
        color = QColor(COLORS["accent_red"])

        path = QPainterPath()
        path.moveTo(cx, 4)
        path.lineTo(cx + 20, 12)
        path.lineTo(cx + 20, 32)
        path.quadTo(cx + 20, 48, cx, 50)
        path.quadTo(cx - 20, 48, cx - 20, 32)
        path.lineTo(cx - 20, 12)
        path.closeSubpath()

        pen = QPen(color, 2)
        p.setPen(pen)
        p.setBrush(QColor(255, 83, 100, 25))
        p.drawPath(path)

        # Exclamation mark
        p.setPen(QPen(color, 3, Qt.SolidLine, Qt.RoundCap))
        p.drawLine(cx, cy - 8, cx, cy + 2)
        p.drawPoint(cx, cy + 7)
        p.end()


class AuthenticationDialog(QDialog):
    """
    Premium modal authentication dialog for USB HID device approval.
    Default action is DENY. Timeout auto-denies.
    """

    approved = Signal(str, str)
    denied = Signal(str)
    code_submitted = Signal(str, str)  # instance_id, code — stays open for verification

    TIMEOUT_SECONDS = 60
    INPUT_IGNORE_MS = 500

    def __init__(self, instance_id: str, device_name: str, auth_code: str,
                 device_details: dict = None, parent=None):
        super().__init__(parent)
        self.instance_id = instance_id
        self.device_name = device_name
        self.auth_code = auth_code
        self.device_details = device_details or {}
        self._remaining = self.TIMEOUT_SECONDS
        self._input_enabled = False
        self._denied_already = False

        self.setWindowTitle("USB Device Authentication Required")
        self.setFixedSize(540, 620)
        self.setModal(True)
        self.setWindowFlags(
            Qt.Dialog | Qt.WindowStaysOnTopHint | Qt.CustomizeWindowHint | Qt.WindowTitleHint
        )
        self._setup_ui()
        self._start_timer()

        # Ignore all input for INPUT_IGNORE_MS after dialog appears
        self.code_input.setEnabled(False)
        self.approve_btn.setEnabled(False)
        QTimer.singleShot(self.INPUT_IGNORE_MS, self._enable_input)

    def _enable_input(self):
        self._input_enabled = True
        self.code_input.setEnabled(True)
        self.approve_btn.setEnabled(True)

    def _setup_ui(self):
        self.setStyleSheet(f"""
            QDialog {{ background-color: {COLORS['bg_main']}; }}
            QLabel {{ color: {COLORS['text_primary']}; background: transparent; }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)

        # === Warning Header ===
        header = QFrame()
        header.setStyleSheet(
            f"background-color: {COLORS['accent_red']}18; "
            f"border: 1px solid {COLORS['accent_red']}40; border-radius: 10px;"
        )
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(16, 14, 16, 14)
        header_layout.setSpacing(14)

        shield = WarningShield()
        header_layout.addWidget(shield)

        header_text = QVBoxLayout()
        header_text.setSpacing(2)
        h_title = QLabel("UNKNOWN USB DEVICE DETECTED")
        h_title.setFont(QFont("Segoe UI", 14, QFont.Bold))
        h_title.setStyleSheet(f"color: {COLORS['accent_red']};")
        h_desc = QLabel("An unrecognized USB input device was connected. Verify before allowing.")
        h_desc.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px;")
        h_desc.setWordWrap(True)
        header_text.addWidget(h_title)
        header_text.addWidget(h_desc)
        header_layout.addLayout(header_text, stretch=1)

        layout.addWidget(header)

        # === Device Details Card ===
        details = QFrame()
        details.setObjectName("card")
        details.setStyleSheet(
            f"QFrame#card {{ background-color: {COLORS['bg_card']}; "
            f"border: 1px solid {COLORS['border']}; border-radius: 10px; }}"
        )
        det_layout = QGridLayout(details)
        det_layout.setContentsMargins(18, 14, 18, 14)
        det_layout.setSpacing(8)
        det_layout.setColumnMinimumWidth(0, 90)

        self._add_detail(det_layout, 0, "Device", self.device_name)
        vid_pid = f"{self.device_details.get('vendor_id', '?')}:{self.device_details.get('product_id', '?')}"
        self._add_detail(det_layout, 1, "VID:PID", vid_pid)
        self._add_detail(det_layout, 2, "Serial", self.device_details.get("serial_number", "None"))
        self._add_detail(det_layout, 3, "Port", self.device_details.get("location_info", "Unknown"))

        layout.addWidget(details)

        # === Risk Factors ===
        risks = self.device_details.get("risk_factors", [])
        if risks:
            risk_frame = QFrame()
            risk_frame.setStyleSheet(
                f"background-color: {COLORS['accent_orange']}10; "
                f"border: 1px solid {COLORS['accent_orange']}30; border-radius: 8px;"
            )
            risk_layout = QVBoxLayout(risk_frame)
            risk_layout.setContentsMargins(14, 10, 14, 10)
            risk_layout.setSpacing(4)
            for risk in risks:
                rl = QLabel(f"⚠  {risk}")
                rl.setStyleSheet(f"color: {COLORS['accent_orange']}; font-size: 11px;")
                rl.setWordWrap(True)
                risk_layout.addWidget(rl)
            layout.addWidget(risk_frame)

        # === Authentication Code ===
        code_frame = QFrame()
        code_frame.setStyleSheet(
            f"background-color: {COLORS['bg_card']}; "
            f"border: 1px solid {COLORS['border']}; border-radius: 10px;"
        )
        code_layout = QVBoxLayout(code_frame)
        code_layout.setContentsMargins(18, 14, 18, 14)
        code_layout.setSpacing(6)

        code_label = QLabel("AUTHENTICATION CODE")
        code_label.setAlignment(Qt.AlignCenter)
        code_label.setObjectName("metric_label")

        self.code_display = QLabel(self.auth_code)
        self.code_display.setAlignment(Qt.AlignCenter)
        self.code_display.setFont(QFont("Cascadia Code", 34, QFont.Bold))
        self.code_display.setStyleSheet(f"color: {COLORS['accent_cyan']}; letter-spacing: 10px;")
        self.code_display.setTextInteractionFlags(Qt.TextSelectableByMouse)
        code_display = self.code_display

        code_layout.addWidget(code_label)
        code_layout.addWidget(code_display)
        layout.addWidget(code_frame)

        # === Code Input ===
        self.code_input = QLineEdit()
        self.code_input.setPlaceholderText("Enter the 6-digit code to approve")
        self.code_input.setMaxLength(6)
        self.code_input.setAlignment(Qt.AlignCenter)
        self.code_input.setFont(QFont("Cascadia Code", 18))
        self.code_input.setMinimumHeight(48)
        # Return key in code input = submit for verification (not approve)
        self.code_input.returnPressed.connect(self._on_approve)
        layout.addWidget(self.code_input)

        # === Timer ===
        timer_row = QHBoxLayout()
        self.timer_label = QLabel(f"Time remaining: {self._remaining}s")
        self.timer_label.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px;")

        self.timer_bar = QProgressBar()
        self.timer_bar.setRange(0, self.TIMEOUT_SECONDS)
        self.timer_bar.setValue(self._remaining)
        self.timer_bar.setFixedHeight(4)
        self.timer_bar.setTextVisible(False)

        timer_row.addWidget(self.timer_label)
        timer_row.addWidget(self.timer_bar, stretch=1)
        layout.addLayout(timer_row)

        # === Warning disclaimer ===
        disclaimer = QLabel(
            "⚠ USB device identifiers can be spoofed. Authentication confirms "
            "physical access but does not prove a device is safe."
        )
        disclaimer.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 10px;")
        disclaimer.setWordWrap(True)
        disclaimer.setAlignment(Qt.AlignCenter)
        layout.addWidget(disclaimer)

        # === Buttons ===
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(14)

        self.deny_btn = QPushButton("DENY DEVICE")
        self.deny_btn.setObjectName("danger")
        self.deny_btn.setMinimumHeight(46)
        self.deny_btn.setFont(QFont("Segoe UI", 12, QFont.Bold))
        self.deny_btn.setCursor(Qt.PointingHandCursor)
        self.deny_btn.clicked.connect(self._on_deny)

        self.approve_btn = QPushButton("APPROVE DEVICE")
        self.approve_btn.setObjectName("approve")
        self.approve_btn.setMinimumHeight(46)
        self.approve_btn.setFont(QFont("Segoe UI", 12, QFont.Bold))
        self.approve_btn.setCursor(Qt.PointingHandCursor)
        self.approve_btn.clicked.connect(self._on_approve)

        btn_layout.addWidget(self.deny_btn, stretch=1)
        btn_layout.addWidget(self.approve_btn, stretch=1)
        layout.addLayout(btn_layout)

        self.deny_btn.setFocus()

    def _add_detail(self, grid, row, label_text, value_text):
        label = QLabel(label_text)
        label.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px; font-weight: 600;")
        value = QLabel(str(value_text))
        value.setStyleSheet(f"color: {COLORS['text_primary']}; font-size: 13px;")
        value.setTextInteractionFlags(Qt.TextSelectableByMouse)
        grid.addWidget(label, row, 0)
        grid.addWidget(value, row, 1)

    def _start_timer(self):
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)

    def _tick(self):
        self._remaining -= 1
        self.timer_label.setText(f"Time remaining: {self._remaining}s")
        self.timer_bar.setValue(self._remaining)

        if self._remaining <= 30:
            self.timer_label.setStyleSheet(f"color: {COLORS['accent_red']}; font-weight: bold; font-size: 12px;")
            self.timer_bar.setStyleSheet(f"""
                QProgressBar {{ background-color: {COLORS['bg_elevated']}; border: none; border-radius: 2px; height: 4px; }}
                QProgressBar::chunk {{ background-color: {COLORS['accent_red']}; border-radius: 2px; }}
            """)

        if self._remaining <= 0:
            self._timer.stop()
            self._on_deny()

    def _on_approve(self):
        code = self.code_input.text().strip()
        if len(code) != 6 or not code.isdigit():
            self.code_input.setStyleSheet(
                f"border: 2px solid {COLORS['accent_red']}; "
                f"background-color: {COLORS['bg_input']}; "
                f"color: {COLORS['text_primary']}; border-radius: 8px; padding: 9px 14px;"
            )
            return
        # Don't close — emit code_submitted so caller can verify and either
        # accept (close_approved) or reject (show_wrong_code)
        self.code_submitted.emit(self.instance_id, code)

    def close_approved(self):
        """Called by the parent after successful verification."""
        self._timer.stop()
        self.approved.emit(self.instance_id, self.code_input.text().strip())
        self._denied_already = True  # prevent deny on close
        self.accept()

    def show_wrong_code(self, new_code: str, remaining: int):
        """Called by the parent after wrong code — update display, stay open."""
        self.update_code(new_code)
        self.code_input.setStyleSheet(
            f"border: 2px solid {COLORS['accent_red']}; "
            f"background-color: {COLORS['bg_input']}; "
            f"color: {COLORS['text_primary']}; border-radius: 8px; padding: 9px 14px;"
        )

    def update_code(self, new_code: str):
        """Update the displayed code after regeneration on wrong attempt."""
        self.auth_code = new_code
        self.code_display.setText(new_code)
        self.code_input.clear()

    def _on_deny(self):
        if self._denied_already:
            return
        self._denied_already = True
        self._timer.stop()
        self.denied.emit(self.instance_id)
        super().reject()

    def closeEvent(self, event):
        if not self._denied_already:
            self._denied_already = True
            self._timer.stop()
            self.denied.emit(self.instance_id)
        super().closeEvent(event)

    def reject(self):
        if not self._denied_already:
            self._denied_already = True
            self._timer.stop()
            self.denied.emit(self.instance_id)
        super().reject()
