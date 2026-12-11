"""
Premium sidebar navigation with branding, nav items, and status footer.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QSizePolicy, QSpacerItem
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QPainter, QColor, QPen, QLinearGradient

from app.ui.styles import COLORS

NAV_ITEMS = [
    ("overview",       "Overview"),
    ("devices",        "USB Device Monitor"),
    ("trusted",        "Trusted Devices"),
    ("auth",           "Authentication"),
    ("hardware",       "Hardware Test Lab"),
    ("logs",           "Security Logs"),
    ("settings",       "Settings"),
]

ICONS = {
    "overview":  "◉",  # ◉
    "devices":   "⬢",  # ⬢
    "trusted":   "✔",  # ✔
    "auth":      "⚿",  # ⚿
    "hardware":  "⚙",  # ⚙
    "logs":      "☰",  # ☰
    "settings":  "✱",  # ✱
}


class ShieldIcon(QWidget):
    """Animated shield icon for the sidebar branding."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(40, 46)
        self._pulse = 0
        self._is_active = True

    def set_active(self, active: bool):
        self._is_active = active
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)

        cx, cy = 20, 23
        color = QColor(COLORS["accent_cyan"]) if self._is_active else QColor(COLORS["text_muted"])

        # Shield shape
        pen = QPen(color, 2)
        p.setPen(pen)
        p.setBrush(Qt.NoBrush)

        from PySide6.QtGui import QPainterPath
        path = QPainterPath()
        path.moveTo(cx, 4)
        path.lineTo(cx + 16, 10)
        path.lineTo(cx + 16, 26)
        path.quadTo(cx + 16, 38, cx, 42)
        path.quadTo(cx - 16, 38, cx - 16, 26)
        path.lineTo(cx - 16, 10)
        path.closeSubpath()
        p.drawPath(path)

        # Inner glow gradient
        if self._is_active:
            grad = QLinearGradient(cx, 8, cx, 40)
            grad.setColorAt(0, QColor(0, 217, 255, 30))
            grad.setColorAt(1, QColor(0, 217, 255, 5))
            p.setBrush(grad)
            p.setPen(Qt.NoPen)
            p.drawPath(path)

        # Checkmark
        pen2 = QPen(color, 2.5)
        p.setPen(pen2)
        p.drawLine(cx - 6, cy + 1, cx - 1, cy + 6)
        p.drawLine(cx - 1, cy + 6, cx + 7, cy - 4)

        p.end()


class SidebarNav(QWidget):
    """Left sidebar with branding, navigation, and status footer."""

    page_changed = Signal(str)

    SIDEBAR_WIDTH = 230

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("sidebar")
        self.setFixedWidth(self.SIDEBAR_WIDTH)
        self._buttons = {}
        self._current = "overview"
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 16, 12, 12)
        layout.setSpacing(0)

        # Branding
        brand_layout = QHBoxLayout()
        brand_layout.setSpacing(10)
        brand_layout.setContentsMargins(4, 0, 0, 0)

        self._shield = ShieldIcon()
        brand_layout.addWidget(self._shield)

        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        name_label = QLabel("HID Authenticator")
        name_label.setFont(QFont("Segoe UI", 13, QFont.Bold))
        name_label.setStyleSheet(f"color: {COLORS['text_primary']};")
        sub_label = QLabel("BadUSB Prevention")
        sub_label.setFont(QFont("Segoe UI", 9))
        sub_label.setStyleSheet(f"color: {COLORS['text_muted']};")
        brand_text.addWidget(name_label)
        brand_text.addWidget(sub_label)
        brand_layout.addLayout(brand_text)
        brand_layout.addStretch()

        layout.addLayout(brand_layout)
        layout.addSpacing(20)

        # Separator
        sep = QFrame()
        sep.setObjectName("sidebar_separator")
        sep.setFrameShape(QFrame.HLine)
        sep.setFixedHeight(1)
        layout.addWidget(sep)
        layout.addSpacing(12)

        # Navigation
        for key, label in NAV_ITEMS:
            btn = QPushButton(f"  {ICONS.get(key, '')}   {label}")
            btn.setObjectName("sidebar_btn")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFont(QFont("Segoe UI", 12))
            btn.setFixedHeight(40)
            btn.clicked.connect(lambda checked, k=key: self._on_nav(k))
            layout.addWidget(btn)
            layout.addSpacing(2)
            self._buttons[key] = btn

        self._set_active("overview")

        layout.addStretch()

        # Footer separator
        sep2 = QFrame()
        sep2.setObjectName("sidebar_separator")
        sep2.setFrameShape(QFrame.HLine)
        sep2.setFixedHeight(1)
        layout.addWidget(sep2)
        layout.addSpacing(10)

        # Status footer
        self._status_dot = QLabel()
        self._status_dot.setFixedSize(8, 8)
        self._status_dot.setStyleSheet(
            f"background-color: {COLORS['accent_green']}; border-radius: 4px;"
        )
        self._status_label = QLabel("Protection Active")
        self._status_label.setFont(QFont("Segoe UI", 10))
        self._status_label.setStyleSheet(f"color: {COLORS['accent_green']};")

        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        status_row.addWidget(self._status_dot)
        status_row.addWidget(self._status_label)
        status_row.addStretch()
        layout.addLayout(status_row)
        layout.addSpacing(4)

        self._platform_label = QLabel("Windows 11  |  v1.0.0")
        self._platform_label.setFont(QFont("Segoe UI", 9))
        self._platform_label.setStyleSheet(f"color: {COLORS['text_muted']};")
        layout.addWidget(self._platform_label)

    def set_protection_status(self, is_active: bool, is_admin: bool):
        self._shield.set_active(is_active)
        if is_active:
            if is_admin:
                self._status_label.setText("Protection Active")
                self._status_label.setStyleSheet(f"color: {COLORS['accent_green']};")
                self._status_dot.setStyleSheet(
                    f"background-color: {COLORS['accent_green']}; border-radius: 4px;"
                )
            else:
                self._status_label.setText("Limited (No Admin)")
                self._status_label.setStyleSheet(f"color: {COLORS['accent_orange']};")
                self._status_dot.setStyleSheet(
                    f"background-color: {COLORS['accent_orange']}; border-radius: 4px;"
                )
        else:
            self._status_label.setText("Protection Inactive")
            self._status_label.setStyleSheet(f"color: {COLORS['accent_red']};")
            self._status_dot.setStyleSheet(
                f"background-color: {COLORS['accent_red']}; border-radius: 4px;"
            )

    def _on_nav(self, key: str):
        self._set_active(key)
        self.page_changed.emit(key)

    def _set_active(self, key: str):
        self._current = key
        for k, btn in self._buttons.items():
            if k == key:
                btn.setObjectName("sidebar_btn_active")
            else:
                btn.setObjectName("sidebar_btn")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
