"""
USB HID Device Monitor — Phase 1 Proof of Concept

Detects USB HID device arrival/removal using WMI events on Windows.
Measures detection latency and reports device identity.
"""

import sys
import time
import json
import ctypes
import logging
import threading
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional

logger = logging.getLogger("hid_monitor")


@dataclass
class USBDeviceInfo:
    instance_id: str = ""
    device_name: str = ""
    vendor_id: str = ""
    product_id: str = ""
    serial_number: str = ""
    manufacturer: str = ""
    service: str = ""
    device_class: str = ""
    compatible_ids: list = field(default_factory=list)
    hardware_ids: list = field(default_factory=list)
    location_info: str = ""
    parent_id: str = ""
    first_seen: str = ""
    is_hid: bool = False

    def to_dict(self):
        return asdict(self)


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


class WMIDeviceMonitor:
    """Monitors USB device connections using WMI __InstanceOperationEvent."""

    def __init__(self, on_device_arrived=None, on_device_removed=None):
        self.on_device_arrived = on_device_arrived
        self.on_device_removed = on_device_removed
        self._running = False
        self._thread = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        logger.info("WMI device monitor started")

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("WMI device monitor stopped")

    def _monitor_loop(self):
        try:
            import wmi
        except ImportError:
            logger.error("wmi package not installed. Run: pip install wmi pywin32")
            return

        c = wmi.WMI()
        watcher = c.Win32_DeviceChangeEvent.watch_for(
            notification_type="Creation",
        )

        while self._running:
            try:
                event = watcher(timeout_ms=1000)
                if event:
                    timestamp = datetime.now(timezone.utc).isoformat()
                    logger.info(f"Device change event at {timestamp}: type={event.EventType}")
                    self._handle_device_event(c, timestamp)
            except wmi.x_wmi_timed_out:
                continue
            except Exception as e:
                logger.error(f"WMI monitor error: {e}")
                time.sleep(1)

    def _handle_device_event(self, wmi_conn, timestamp):
        """Query current USB HID devices and check for new ones."""
        try:
            devices = self._enumerate_hid_devices(wmi_conn)
            for dev in devices:
                dev.first_seen = timestamp
                if self.on_device_arrived:
                    self.on_device_arrived(dev)
        except Exception as e:
            logger.error(f"Error handling device event: {e}")

    def _enumerate_hid_devices(self, wmi_conn):
        """Enumerate USB HID devices using WMI."""
        devices = []
        try:
            for item in wmi_conn.Win32_PnPEntity():
                if not item.DeviceID:
                    continue
                did = item.DeviceID.upper()
                if "USB" in did and ("HID" in did or self._is_hid_service(item)):
                    info = USBDeviceInfo(
                        instance_id=item.DeviceID or "",
                        device_name=item.Name or "",
                        manufacturer=item.Manufacturer or "",
                        service=item.Service or "",
                        device_class=item.PNPClass or "",
                        hardware_ids=list(item.HardwareID or []),
                        compatible_ids=list(item.CompatibleID or []),
                        is_hid=True,
                        first_seen=datetime.now(timezone.utc).isoformat(),
                    )
                    info.vendor_id, info.product_id = self._parse_vid_pid(item.DeviceID)
                    info.serial_number = self._parse_serial(item.DeviceID)
                    devices.append(info)
        except Exception as e:
            logger.error(f"Enumeration error: {e}")
        return devices

    @staticmethod
    def _is_hid_service(item):
        svc = getattr(item, "Service", "") or ""
        return svc.lower() in ("hidusb", "kbdhid", "mouhid", "hid")

    @staticmethod
    def _parse_vid_pid(device_id: str) -> tuple:
        vid = pid = ""
        parts = device_id.upper()
        if "VID_" in parts:
            idx = parts.index("VID_") + 4
            vid = parts[idx:idx + 4]
        if "PID_" in parts:
            idx = parts.index("PID_") + 4
            pid = parts[idx:idx + 4]
        return vid, pid

    @staticmethod
    def _parse_serial(device_id: str) -> str:
        parts = device_id.split("\\")
        if len(parts) >= 3:
            return parts[2]
        return ""


class SetupAPIMonitor:
    """
    Alternative monitor using cfgmgr32 / SetupAPI for lower-latency detection.
    Registers for CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE notifications.
    """

    GUID_DEVINTERFACE_HID = "{4D1E55B2-F16F-11CF-88CB-001111000030}"

    def __init__(self, on_device_arrived=None, on_device_removed=None):
        self.on_device_arrived = on_device_arrived
        self.on_device_removed = on_device_removed
        self._running = False

    def enumerate_current_hid_devices(self) -> list:
        """Enumerate currently connected HID devices using SetupAPI via PowerShell.
        Also detects USB devices in Error state (no driver) — a common BadUSB indicator."""
        import subprocess
        # Query 1: Normal HID devices
        result = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-PnpDevice -Class HIDClass -Status OK | "
                "Select-Object InstanceId, FriendlyName, Manufacturer, Service, HardwareID | "
                "ConvertTo-Json -Depth 3"
            ],
            capture_output=True, text=True, timeout=10
        )

        devices = []
        if result.returncode == 0 and result.stdout.strip():
            try:
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for item in data:
                    iid = item.get("InstanceId", "")
                    info = USBDeviceInfo(
                        instance_id=iid,
                        device_name=item.get("FriendlyName", ""),
                        manufacturer=item.get("Manufacturer", ""),
                        service=item.get("Service", ""),
                        hardware_ids=item.get("HardwareID", []) or [],
                        is_hid=True,
                        first_seen=datetime.now(timezone.utc).isoformat(),
                    )
                    info.vendor_id, info.product_id = WMIDeviceMonitor._parse_vid_pid(iid)
                    info.serial_number = WMIDeviceMonitor._parse_serial(iid)
                    devices.append(info)
            except json.JSONDecodeError:
                logger.error("Failed to parse HID device enumeration JSON")

        # Query 2: USB devices in Error/Unknown state (driverless — potential BadUSB)
        result2 = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-PnpDevice | Where-Object { $_.InstanceId -like 'USB\\VID_*' -and "
                "($_.Status -eq 'Error' -or $_.Status -eq 'Unknown' -or $_.Status -eq 'Degraded') } | "
                "Select-Object InstanceId, FriendlyName, Manufacturer, Service, HardwareID, Status | "
                "ConvertTo-Json -Depth 3"
            ],
            capture_output=True, text=True, timeout=10
        )

        if result2.returncode == 0 and result2.stdout.strip():
            try:
                data2 = json.loads(result2.stdout)
                if isinstance(data2, dict):
                    data2 = [data2]
                known_ids = {d.instance_id for d in devices}
                for item in data2:
                    iid = item.get("InstanceId", "")
                    if iid in known_ids:
                        continue
                    name = item.get("FriendlyName", "") or "Unknown USB Device (no driver)"
                    info = USBDeviceInfo(
                        instance_id=iid,
                        device_name=f"[SUSPICIOUS] {name}",
                        manufacturer=item.get("Manufacturer", ""),
                        service=item.get("Service", "") or "",
                        hardware_ids=item.get("HardwareID", []) or [],
                        is_hid=True,
                        first_seen=datetime.now(timezone.utc).isoformat(),
                    )
                    info.vendor_id, info.product_id = WMIDeviceMonitor._parse_vid_pid(iid)
                    info.serial_number = WMIDeviceMonitor._parse_serial(iid)
                    devices.append(info)
                    logger.warning(f"Driverless USB device detected: {iid} (potential BadUSB)")
            except json.JSONDecodeError:
                pass

        return devices


def snapshot_hid_devices():
    """Take a snapshot of all currently connected HID devices."""
    monitor = SetupAPIMonitor()
    devices = monitor.enumerate_current_hid_devices()
    return devices


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s"
    )

    print("=" * 60)
    print("HID Device Monitor — Phase 1 Proof of Concept")
    print("=" * 60)
    print(f"Admin privileges: {is_admin()}")
    print(f"Platform: {sys.platform}")
    print()

    print("--- Current HID Devices ---")
    devices = snapshot_hid_devices()
    for d in devices:
        print(f"  {d.device_name}")
        print(f"    ID: {d.instance_id}")
        print(f"    VID:{d.vendor_id} PID:{d.product_id} Serial:{d.serial_number}")
        print(f"    Service: {d.service}")
        print()

    print(f"Total HID devices: {len(devices)}")
    print()

    if "--watch" in sys.argv:
        print("Watching for USB device changes (Ctrl+C to stop)...")
        print("Connect or disconnect a USB device to test detection.")
        print()

        known_ids = {d.instance_id for d in devices}

        def on_arrival(dev):
            if dev.instance_id not in known_ids:
                known_ids.add(dev.instance_id)
                print(f"\n*** NEW DEVICE DETECTED ***")
                print(f"  Name: {dev.device_name}")
                print(f"  ID: {dev.instance_id}")
                print(f"  VID:{dev.vendor_id} PID:{dev.product_id}")
                print(f"  Time: {dev.first_seen}")

        monitor = WMIDeviceMonitor(on_device_arrived=on_arrival)
        monitor.start()
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            monitor.stop()
            print("\nMonitor stopped.")
