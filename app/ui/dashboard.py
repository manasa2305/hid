"""
Dashboard view — premium security overview with hero card, stat cards, and activity feed.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QGridLayout, QSizePolicy, QScrollArea, QSpacerItem
)
from PySide6.QtCore import Qt, QTimer, Signal, QRectF
from PySide6.QtGui import QFont, QPainter, QColor, QPen, QLinearGradient, QRadialGradient, QPainterPath

from app.ui.styles import COLORS


class PulseShield(QWidget):
    """Animated shield visualization for the hero card."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(100, 110)
        self._pulse_radius = 0.0
        self._pulse_opacity = 0.5
        self._is_active = True

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._animate)
        self._timer.start(40)

    def set_active(self, active: bool):
        self._is_active = active
        self.update()

    def _animate(self):
        self._pulse_radius += 0.8
        self._pulse_opacity = max(0, 0.5 - self._pulse_radius / 80)
        if self._pulse_radius > 60:
            self._pulse_radius = 0
            self._pulse_opacity = 0.5
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        cx, cy = 50, 55
        color = QColor(COLORS["accent_cyan"]) if self._is_active else QColor(COLORS["text_muted"])

        # Pulse rings
        if self._is_active:
            ring_color = QColor(color)
            ring_color.setAlphaF(self._pulse_opacity)
            pen = QPen(ring_color, 1.5)
            p.setPen(pen)
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(QRectF(cx - self._pulse_radius, cy - self._pulse_radius,
                                  self._pulse_radius * 2, self._pulse_radius * 2))

        # Shield body
        path = QPainterPath()
        path.moveTo(cx, 14)
        path.lineTo(cx + 28, 24)
        path.lineTo(cx + 28, 52)
        path.quadTo(cx + 28, 76, cx, 86)
        path.quadTo(cx - 28, 76, cx - 28, 52)
        path.lineTo(cx - 28, 24)
        path.closeSubpath()

        # Gradient fill
        grad = QLinearGradient(cx, 14, cx, 86)
        if self._is_active:
            grad.setColorAt(0, QColor(0, 217, 255, 40))
            grad.setColorAt(0.5, QColor(0, 217, 255, 20))
            grad.setColorAt(1, QColor(0, 217, 255, 5))
        else:
            grad.setColorAt(0, QColor(90, 107, 130, 30))
            grad.setColorAt(1, QColor(90, 107, 130, 5))
        p.setBrush(grad)
        pen2 = QPen(color, 2)
        p.setPen(pen2)
        p.drawPath(path)

        # Checkmark
        pen3 = QPen(color, 3)
        pen3.setCapStyle(Qt.RoundCap)
        p.setPen(pen3)
        p.drawLine(cx - 10, cy + 2, cx - 3, cy + 10)
        p.drawLine(cx - 3, cy + 10, cx + 12, cy - 8)

        p.end()


class StatCard(QFrame):
    """Metric card with icon indicator, value, and label."""

    def __init__(self, label: str, value: str = "0", color: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setMinimumSize(170, 100)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self._color = color or COLORS["text_primary"]

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(6)

        # Indicator dot + label row
        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        dot = QLabel()
        dot.setFixedSize(8, 8)
        dot.setStyleSheet(f"background-color: {self._color}; border-radius: 4px;")
        top_row.addWidget(dot)
        self._label = QLabel(label.upper())
        self._label.setObjectName("metric_label")
        top_row.addWidget(self._label)
        top_row.addStretch()
        layout.addLayout(top_row)

        # Value
        self._value = QLabel(value)
        self._value.setObjectName("metric_value")
        self._value.setStyleSheet(f"color: {self._color};")
        layout.addWidget(self._value)

    def set_value(self, value: str, color: str = ""):
        self._value.setText(value)
        if color:
            self._color = color
            self._value.setStyleSheet(f"color: {color};")


class StatusBanner(QFrame):
    """Hidden compatibility shim — the hero card replaced this."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._is_admin = False
        self.hide()

    def set_status(self, text: str, style: str = "statusSafe"):
        pass

    def set_admin(self, is_admin: bool):
        self._is_admin = is_admin


class AlertItem(QFrame):
    """A single alert entry in the activity feed."""

    def __init__(self, severity: str, title: str, message: str, time_str: str, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setMaximumHeight(64)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(14)

        # Severity indicator
        indicator = QFrame()
        indicator.setFixedSize(3, 36)
        color_map = {
            "critical": COLORS["accent_red"],
            "alert": COLORS["accent_orange"],
            "warning": COLORS["accent_orange"],
            "info": COLORS["accent_blue"],
        }
        indicator.setStyleSheet(
            f"background-color: {color_map.get(severity, COLORS['accent_blue'])}; border-radius: 1px;"
        )

        # Severity badge
        badge = QLabel(severity[0].upper())
        badge.setFixedSize(28, 28)
        badge.setAlignment(Qt.AlignCenter)
        badge.setFont(QFont("Segoe UI", 10, QFont.Bold))
        badge_color = color_map.get(severity, COLORS["accent_blue"])
        badge.setStyleSheet(
            f"background-color: {badge_color}22; color: {badge_color}; "
            f"border-radius: 6px; font-weight: bold;"
        )

        # Text
        text_layout = QVBoxLayout()
        text_layout.setSpacing(2)
        title_lbl = QLabel(title)
        title_lbl.setFont(QFont("Segoe UI", 11, QFont.DemiBold))
        msg_lbl = QLabel(message)
        msg_lbl.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 11px;")
        text_layout.addWidget(title_lbl)
        text_layout.addWidget(msg_lbl)

        # Time
        time_lbl = QLabel(time_str)
        time_lbl.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 11px;")
        time_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        time_lbl.setFixedWidth(60)

        layout.addWidget(indicator)
        layout.addWidget(badge)
        layout.addLayout(text_layout, stretch=1)
        layout.addWidget(time_lbl)


class DashboardView(QWidget):
    """Premium security dashboard with hero card, metrics, and activity."""

    auth_requested = Signal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.status_banner = StatusBanner()
        self._setup_ui()

    def _setup_ui(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(24)

        # === Hero Card ===
        hero = QFrame()
        hero.setObjectName("hero_card")
        hero.setMinimumHeight(140)
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(28, 20, 28, 20)
        hero_layout.setSpacing(24)

        self._shield = PulseShield()
        hero_layout.addWidget(self._shield)

        hero_text = QVBoxLayout()
        hero_text.setSpacing(4)

        self._hero_status = QLabel("PROTECTION ACTIVE")
        self._hero_status.setFont(QFont("Segoe UI", 20, QFont.Bold))
        self._hero_status.setStyleSheet(f"color: {COLORS['accent_cyan']};")

        self._hero_desc = QLabel("Monitoring USB HID devices — Post-arrival detection mode")
        self._hero_desc.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 13px;")

        self._hero_detail = QLabel("Standard User  |  Device enforcement requires admin privileges")
        self._hero_detail.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px;")

        hero_text.addStretch()
        hero_text.addWidget(self._hero_status)
        hero_text.addWidget(self._hero_desc)
        hero_text.addSpacing(4)
        hero_text.addWidget(self._hero_detail)
        hero_text.addStretch()

        hero_layout.addLayout(hero_text, stretch=1)

        # Right side stats in hero
        hero_right = QVBoxLayout()
        hero_right.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        hero_right.setSpacing(2)

        self._hero_device_count = QLabel("0")
        self._hero_device_count.setFont(QFont("Segoe UI", 36, QFont.Bold))
        self._hero_device_count.setStyleSheet(f"color: {COLORS['accent_cyan']};")
        self._hero_device_count.setAlignment(Qt.AlignRight)

        hero_devices_label = QLabel("DEVICES MONITORED")
        hero_devices_label.setObjectName("metric_label")
        hero_devices_label.setAlignment(Qt.AlignRight)

        hero_right.addWidget(self._hero_device_count)
        hero_right.addWidget(hero_devices_label)

        hero_layout.addLayout(hero_right)
        layout.addWidget(hero)

        # === Statistics Cards ===
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(14)

        self.card_connected = StatCard("Connected", "0", COLORS["accent_cyan"])
        self.card_trusted = StatCard("Trusted", "0", COLORS["accent_green"])
        self.card_blocked = StatCard("Blocked", "0", COLORS["accent_red"])
        self.card_pending = StatCard("Pending Auth", "0", COLORS["accent_orange"])
        self.card_events = StatCard("Security Events", "0", COLORS["accent_purple"])

        cards_layout.addWidget(self.card_connected)
        cards_layout.addWidget(self.card_trusted)
        cards_layout.addWidget(self.card_blocked)
        cards_layout.addWidget(self.card_pending)
        cards_layout.addWidget(self.card_events)

        layout.addLayout(cards_layout)

        # === Recent Activity ===
        activity_header = QHBoxLayout()
        activity_title = QLabel("Recent Security Events")
        activity_title.setObjectName("section_title")
        activity_header.addWidget(activity_title)
        activity_header.addStretch()
        layout.addLayout(activity_header)

        self.alerts_container = QVBoxLayout()
        self.alerts_container.setSpacing(6)

        self._no_alerts_label = QLabel("No recent security events")
        self._no_alerts_label.setStyleSheet(
            f"color: {COLORS['text_muted']}; font-size: 13px;"
        )
        self._no_alerts_label.setAlignment(Qt.AlignCenter)
        self._no_alerts_label.setMinimumHeight(60)
        self.alerts_container.addWidget(self._no_alerts_label)

        layout.addLayout(self.alerts_container)
        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def set_admin(self, is_admin: bool):
        self.status_banner.set_admin(is_admin)
        if is_admin:
            self._hero_detail.setText("Administrator  |  Full enforcement capabilities")
            self._hero_status.setText("PROTECTION ACTIVE")
            self._hero_status.setStyleSheet(f"color: {COLORS['accent_green']};")
            self._shield.set_active(True)
        else:
            self._hero_detail.setText("Standard User  |  Device enforcement requires admin privileges")
            self._hero_status.setText("LIMITED PROTECTION")
            self._hero_status.setStyleSheet(f"color: {COLORS['accent_orange']};")
            self._shield.set_active(True)

    def update_stats(self, connected: int, trusted: int, blocked: int,
                     pending: int, events: int):
        self._hero_device_count.setText(str(connected))
        self.card_connected.set_value(str(connected))
        self.card_trusted.set_value(str(trusted))
        self.card_blocked.set_value(
            str(blocked),
            COLORS["accent_red"] if blocked > 0 else ""
        )
        self.card_pending.set_value(
            str(pending),
            COLORS["accent_orange"] if pending > 0 else ""
        )
        self.card_events.set_value(str(events))

    def add_alert(self, severity: str, title: str, message: str, time_str: str):
        if self._no_alerts_label.isVisible():
            self._no_alerts_label.hide()
        item = AlertItem(severity, title, message, time_str)
        self.alerts_container.insertWidget(0, item)
        if self.alerts_container.count() > 15:
            w = self.alerts_container.itemAt(self.alerts_container.count() - 1).widget()
            if w:
                w.deleteLater()
