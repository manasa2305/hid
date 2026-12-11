"""
Linux Service — HID Authenticator daemon using USBGuard + D-Bus.

Can run as a systemd service or standalone daemon.
Communicates with the desktop UI via Unix domain sockets.

Usage:
  python linux/service.py                   # Run in foreground
  python linux/service.py --install         # Install systemd unit
  python linux/service.py --uninstall       # Remove systemd unit

Requires: root or usbguard group membership
"""

import sys
import os
import json
import time
import socket
import logging
import threading
import signal
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.authentication import AuthenticationManager
from core.trust_manager import TrustManager
from core.alerts import AlertManager, AlertSeverity
from core.database import init_db, get_connection, log_security_event
from linux.usbguard_manager import USBGuardManager, SysfsAuthorizer

logger = logging.getLogger("linux_service")

SOCKET_PATH = "/var/run/hid-authenticator.sock"

SYSTEMD_UNIT = """[Unit]
Description=HID Authenticator Security Service
After=usbguard.service
Wants=usbguard.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 {script_path}
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
"""


class UnixSocketServer:
    """Unix domain socket server for UI communication on Linux."""

    def __init__(self, socket_path, handler):
        self.socket_path = socket_path
        self.handler = handler
        self._running = False
        self._thread = None

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._server_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        try:
            os.unlink(self.socket_path)
        except OSError:
            pass

    def _server_loop(self):
        try:
            os.unlink(self.socket_path)
        except OSError:
            pass

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(self.socket_path)
        os.chmod(self.socket_path, 0o660)
        sock.listen(5)
        sock.settimeout(1.0)

        logger.info(f"Unix socket server listening: {self.socket_path}")

        while self._running:
            try:
                conn, _ = sock.accept()
                threading.Thread(
                    target=self._handle_client, args=(conn,), daemon=True
                ).start()
            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    logger.error(f"Socket error: {e}")

        sock.close()

    def _handle_client(self, conn):
        try:
            data = conn.recv(65536)
            if data:
                request = json.loads(data.decode("utf-8"))
                response = self.handler(request)
                conn.sendall(json.dumps(response).encode("utf-8"))
        except Exception as e:
            logger.error(f"Client handler error: {e}")
        finally:
            conn.close()


class LinuxHIDService:
    """Main Linux service using USBGuard for enforcement."""

    def __init__(self):
        init_db()
        self.db = get_connection()
        self.trust_mgr = TrustManager(self.db)
        self.auth_mgr = AuthenticationManager()
        self.alert_mgr = AlertManager()
        self.usbguard = USBGuardManager()
        self.sysfs = SysfsAuthorizer()
        self._running = False
        self._pending_notifications = []

    def run(self):
        self._running = True
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)

        caps = self.usbguard.get_enforcement_capabilities()
        logger.info(f"USBGuard available: {caps['is_available']}")
        logger.info(f"Pre-input blocking: {caps['pre_input_blocking']}")

        if not caps["is_available"]:
            logger.warning("USBGuard not available. Using sysfs fallback.")
            logger.warning("Install USBGuard: sudo apt install usbguard")

        log_security_event(self.db, "service_start", "info",
                           details={"platform": "linux", "usbguard": caps["is_available"]})

        # Snapshot existing devices as trusted
        self._snapshot_existing()

        # Start IPC server
        socket_server = UnixSocketServer(SOCKET_PATH, self._handle_command)
        socket_server.start()

        # Main monitoring loop
        logger.info("Monitoring USB HID devices...")
        known_numbers = set()
        while self._running:
            try:
                if self.usbguard.is_available():
                    devices = self.usbguard.list_devices()
                    for dev in devices:
                        if dev.number not in known_numbers:
                            known_numbers.add(dev.number)
                            if dev.target == "block":
                                self._on_blocked_device(dev)
                else:
                    sysfs_devices = self.sysfs.list_usb_devices()
                    for dev in sysfs_devices:
                        bus_id = dev.get("bus_id", "")
                        if bus_id not in known_numbers:
                            known_numbers.add(bus_id)
            except Exception as e:
                logger.error(f"Monitor error: {e}")

            time.sleep(1)

        socket_server.stop()
        log_security_event(self.db, "service_stop", "info")
        self.db.close()

    def _snapshot_existing(self):
        if self.usbguard.is_available():
            devices = self.usbguard.list_devices()
            for dev in devices:
                if dev.target == "allow":
                    dev_info = {
                        "instance_id": f"usb:{dev.vendor_id}:{dev.product_id}:{dev.number}",
                        "vendor_id": dev.vendor_id,
                        "product_id": dev.product_id,
                        "serial_number": dev.serial,
                        "device_name": dev.name,
                        "service": "usbguard",
                    }
                    dev_id = self.trust_mgr.register_device(dev_info)
                    if not self.trust_mgr.is_trusted(dev_info["instance_id"]):
                        self.trust_mgr.approve_device(dev_id, decided_by="system-existing")
            logger.info(f"Snapshot: {len(devices)} USB devices")

    def _on_blocked_device(self, dev):
        logger.warning(f"Blocked device detected: {dev.name} ({dev.vendor_id}:{dev.product_id})")

        dev_info = {
            "instance_id": f"usb:{dev.vendor_id}:{dev.product_id}:{dev.number}",
            "vendor_id": dev.vendor_id,
            "product_id": dev.product_id,
            "serial_number": dev.serial,
            "device_name": dev.name,
            "service": "usbguard",
        }
        dev_id = self.trust_mgr.register_device(dev_info)

        if self.trust_mgr.is_trusted(dev_info["instance_id"]):
            self.usbguard.allow_device(dev.number, permanent=False)
            logger.info(f"Auto-allowed trusted device: {dev.name}")
            return

        session = self.auth_mgr.create_session(dev_info["instance_id"], dev.name)
        self._pending_notifications.append({
            "type": "new_device",
            "device": dev.to_dict(),
            "auth_code": session.code,
            "device_id": dev_id,
        })

        log_security_event(
            self.db, "device_detected", "warning",
            device_instance_id=dev_info["instance_id"],
            device_name=dev.name,
            details={"vid": dev.vendor_id, "pid": dev.product_id}
        )

    def _handle_command(self, request: dict) -> dict:
        command = request.get("command", "")
        params = request.get("params", {})

        if command == "get_status":
            caps = self.usbguard.get_enforcement_capabilities()
            return {"status": "ok", "data": caps}
        elif command == "get_devices":
            return {"status": "ok", "data": self.trust_mgr.get_all_devices()}
        elif command == "approve_device":
            return self._cmd_approve(params)
        elif command == "deny_device":
            return self._cmd_deny(params)
        elif command == "get_notifications":
            notifications = list(self._pending_notifications)
            self._pending_notifications.clear()
            return {"status": "ok", "data": notifications}
        elif command == "get_capabilities":
            return {"status": "ok", "data": self.usbguard.get_enforcement_capabilities()}
        else:
            return {"status": "error", "error": f"Unknown command: {command}"}

    def _cmd_approve(self, params):
        instance_id = params.get("instance_id", "")
        code = params.get("code", "")
        device_number = params.get("device_number")

        result = self.auth_mgr.verify_code(instance_id, code)
        if result["success"]:
            row = self.db.execute(
                "SELECT id FROM devices WHERE instance_id=?", (instance_id,)
            ).fetchone()
            if row:
                self.trust_mgr.approve_device(row["id"], decided_by="user")
            if device_number is not None:
                self.usbguard.allow_device(int(device_number), permanent=True)
            return {"status": "ok", "data": {"approved": True}}
        return {"status": "ok", "data": {"approved": False, "error": result.get("error")}}

    def _cmd_deny(self, params):
        instance_id = params.get("instance_id", "")
        device_number = params.get("device_number")

        self.auth_mgr.deny_device(instance_id)
        row = self.db.execute(
            "SELECT id FROM devices WHERE instance_id=?", (instance_id,)
        ).fetchone()
        if row:
            self.trust_mgr.block_device(row["id"], decided_by="user")
        if device_number is not None:
            self.usbguard.reject_device(int(device_number))
        return {"status": "ok", "data": {"denied": True}}

    def _signal_handler(self, signum, frame):
        logger.info(f"Signal {signum} received, stopping...")
        self._running = False


def install_systemd():
    script_path = os.path.abspath(__file__)
    unit_content = SYSTEMD_UNIT.format(script_path=script_path)
    unit_path = "/etc/systemd/system/hid-authenticator.service"
    try:
        with open(unit_path, "w") as f:
            f.write(unit_content)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "hid-authenticator"], check=True)
        print(f"Service installed: {unit_path}")
        print("Start with: sudo systemctl start hid-authenticator")
    except PermissionError:
        print("Run with sudo to install the systemd service.")
    except Exception as e:
        print(f"Install failed: {e}")


def uninstall_systemd():
    unit_path = "/etc/systemd/system/hid-authenticator.service"
    try:
        subprocess.run(["systemctl", "stop", "hid-authenticator"], check=False)
        subprocess.run(["systemctl", "disable", "hid-authenticator"], check=False)
        os.unlink(unit_path)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        print("Service uninstalled.")
    except Exception as e:
        print(f"Uninstall failed: {e}")


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )

    if "--install" in sys.argv:
        import subprocess
        install_systemd()
    elif "--uninstall" in sys.argv:
        import subprocess
        uninstall_systemd()
    else:
        service = LinuxHIDService()
        service.run()
