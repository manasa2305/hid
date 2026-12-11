"""
Alert system — generates and queues security alerts for the UI.
"""

import time
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from collections import deque

logger = logging.getLogger("alerts")


class AlertSeverity(Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    ALERT = "alert"


@dataclass
class SecurityAlert:
    id: int
    timestamp: float
    severity: AlertSeverity
    title: str
    message: str
    device_instance_id: str = ""
    device_name: str = ""
    action_required: bool = False
    acknowledged: bool = False

    @property
    def age_seconds(self) -> float:
        return time.time() - self.timestamp


class AlertManager:
    def __init__(self, max_alerts: int = 500):
        self._alerts: deque[SecurityAlert] = deque(maxlen=max_alerts)
        self._counter = 0
        self._callbacks: list = []

    def add_callback(self, callback):
        self._callbacks.append(callback)

    def emit(self, severity: AlertSeverity, title: str, message: str,
             device_instance_id: str = "", device_name: str = "",
             action_required: bool = False) -> SecurityAlert:
        self._counter += 1
        alert = SecurityAlert(
            id=self._counter,
            timestamp=time.time(),
            severity=severity,
            title=title,
            message=message,
            device_instance_id=device_instance_id,
            device_name=device_name,
            action_required=action_required,
        )
        self._alerts.append(alert)
        logger.log(
            logging.CRITICAL if severity == AlertSeverity.CRITICAL else logging.WARNING,
            f"[{severity.value}] {title}: {message}"
        )
        for cb in self._callbacks:
            try:
                cb(alert)
            except Exception as e:
                logger.error(f"Alert callback error: {e}")
        return alert

    def get_recent(self, count: int = 20) -> list:
        return list(self._alerts)[-count:]

    def get_unacknowledged(self) -> list:
        return [a for a in self._alerts if not a.acknowledged]

    def acknowledge(self, alert_id: int):
        for a in self._alerts:
            if a.id == alert_id:
                a.acknowledged = True
                break

    @property
    def critical_count(self) -> int:
        return sum(1 for a in self._alerts
                   if a.severity in (AlertSeverity.CRITICAL, AlertSeverity.ALERT)
                   and not a.acknowledged)
