"""
USBGuard Integration — Linux USB device authorization.

USBGuard provides kernel-level USB device authorization on Linux.
Unlike the Windows user-mode approach, USBGuard can truly block
devices BEFORE their drivers load, providing genuine pre-input prevention.

Requirements:
  - Linux with USBGuard installed (apt install usbguard)
  - usbguard-daemon running
  - User in the usbguard group or running as root
  - D-Bus access to org.usbguard1

Security advantage over Windows user-mode:
  Linux USB authorization (sysfs authorize attribute) blocks the device
  at the kernel level before any driver binds. Zero keystroke leakage.
"""

import subprocess
import json
import logging
import re
from typing import Optional
from dataclasses import dataclass, field

logger = logging.getLogger("usbguard")


@dataclass
class USBGuardDevice:
    number: int = 0
    name: str = ""
    vendor_id: str = ""
    product_id: str = ""
    serial: str = ""
    port: str = ""
    interface_types: list = field(default_factory=list)
    target: str = ""  # allow, block, reject
    rule_id: int = -1
    hash: str = ""

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "name": self.name,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "serial": self.serial,
            "port": self.port,
            "interface_types": self.interface_types,
            "target": self.target,
            "rule_id": self.rule_id,
            "hash": self.hash,
        }


class USBGuardManager:
    """Interface to USBGuard for device policy management."""

    def __init__(self):
        self._available = None

    def is_available(self) -> bool:
        """Check if USBGuard is installed and the daemon is running."""
        if self._available is not None:
            return self._available

        try:
            proc = subprocess.run(
                ["usbguard", "version"],
                capture_output=True, text=True, timeout=5
            )
            self._available = proc.returncode == 0
        except FileNotFoundError:
            self._available = False
        except Exception:
            self._available = False

        if not self._available:
            logger.warning("USBGuard not available")
        return self._available

    def list_devices(self) -> list:
        """List all USB devices known to USBGuard."""
        if not self.is_available():
            return []

        try:
            proc = subprocess.run(
                ["usbguard", "list-devices"],
                capture_output=True, text=True, timeout=10
            )
            if proc.returncode != 0:
                logger.error(f"list-devices failed: {proc.stderr}")
                return []

            devices = []
            for line in proc.stdout.strip().split("\n"):
                if not line.strip():
                    continue
                dev = self._parse_device_line(line)
                if dev:
                    devices.append(dev)
            return devices

        except Exception as e:
            logger.error(f"list-devices error: {e}")
            return []

    def allow_device(self, device_number: int, permanent: bool = False) -> bool:
        """Allow a device by its USBGuard device number."""
        cmd = ["usbguard", "allow-device", str(device_number)]
        if permanent:
            cmd.append("-p")

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                logger.info(f"Device {device_number} allowed (permanent={permanent})")
                return True
            else:
                logger.error(f"allow-device failed: {proc.stderr}")
                return False
        except Exception as e:
            logger.error(f"allow-device error: {e}")
            return False

    def block_device(self, device_number: int, permanent: bool = False) -> bool:
        """Block a device by its USBGuard device number."""
        cmd = ["usbguard", "block-device", str(device_number)]
        if permanent:
            cmd.append("-p")

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                logger.info(f"Device {device_number} blocked (permanent={permanent})")
                return True
            else:
                logger.error(f"block-device failed: {proc.stderr}")
                return False
        except Exception as e:
            logger.error(f"block-device error: {e}")
            return False

    def reject_device(self, device_number: int, permanent: bool = False) -> bool:
        """Reject a device (removes from USB bus entirely)."""
        cmd = ["usbguard", "reject-device", str(device_number)]
        if permanent:
            cmd.append("-p")

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                logger.info(f"Device {device_number} rejected")
                return True
            else:
                logger.error(f"reject-device failed: {proc.stderr}")
                return False
        except Exception as e:
            logger.error(f"reject-device error: {e}")
            return False

    def list_rules(self) -> list:
        """List all USBGuard rules."""
        if not self.is_available():
            return []

        try:
            proc = subprocess.run(
                ["usbguard", "list-rules"],
                capture_output=True, text=True, timeout=10
            )
            if proc.returncode == 0:
                return proc.stdout.strip().split("\n")
            return []
        except Exception as e:
            logger.error(f"list-rules error: {e}")
            return []

    def append_rule(self, rule: str) -> bool:
        """Add a permanent rule to USBGuard policy."""
        try:
            proc = subprocess.run(
                ["usbguard", "append-rule", rule],
                capture_output=True, text=True, timeout=10
            )
            if proc.returncode == 0:
                logger.info(f"Rule added: {rule}")
                return True
            else:
                logger.error(f"append-rule failed: {proc.stderr}")
                return False
        except Exception as e:
            logger.error(f"append-rule error: {e}")
            return False

    def remove_rule(self, rule_id: int) -> bool:
        """Remove a rule by ID."""
        try:
            proc = subprocess.run(
                ["usbguard", "remove-rule", str(rule_id)],
                capture_output=True, text=True, timeout=10
            )
            return proc.returncode == 0
        except Exception as e:
            logger.error(f"remove-rule error: {e}")
            return False

    def set_default_policy(self, target: str = "block") -> bool:
        """
        Set the default policy for new USB devices.
        target: 'block' (recommended), 'allow', or 'reject'
        """
        valid = {"block", "allow", "reject"}
        if target not in valid:
            logger.error(f"Invalid target: {target}. Must be one of {valid}")
            return False

        rule = f"{target} with-interface {{ 03:*:* }}"
        return self.append_rule(rule)

    def get_enforcement_capabilities(self) -> dict:
        """Report Linux USBGuard enforcement capabilities."""
        available = self.is_available()
        return {
            "is_available": available,
            "pre_input_blocking": available,
            "post_arrival_disable": available,
            "kernel_level": available,
            "keystroke_leakage_possible": not available,
            "leakage_window_ms": "0 (kernel-level)" if available else "N/A",
            "platform": "linux",
            "note": (
                "USBGuard provides true kernel-level device authorization. "
                "Devices are blocked before drivers bind — zero keystroke leakage."
                if available else
                "USBGuard not available. Install: sudo apt install usbguard"
            ),
        }

    @staticmethod
    def _parse_device_line(line: str) -> Optional[USBGuardDevice]:
        """Parse a line from 'usbguard list-devices' output."""
        # Format: <number>: <target> id <vid>:<pid> serial "<serial>" name "<name>" ...
        match = re.match(
            r'(\d+):\s+(allow|block|reject)\s+id\s+([0-9a-f]{4}):([0-9a-f]{4})',
            line, re.IGNORECASE
        )
        if not match:
            return None

        dev = USBGuardDevice(
            number=int(match.group(1)),
            target=match.group(2),
            vendor_id=match.group(3),
            product_id=match.group(4),
        )

        serial_match = re.search(r'serial\s+"([^"]*)"', line)
        if serial_match:
            dev.serial = serial_match.group(1)

        name_match = re.search(r'name\s+"([^"]*)"', line)
        if name_match:
            dev.name = name_match.group(1)

        hash_match = re.search(r'hash\s+"([^"]*)"', line)
        if hash_match:
            dev.hash = hash_match.group(1)

        port_match = re.search(r'via-port\s+"([^"]*)"', line)
        if port_match:
            dev.port = port_match.group(1)

        iface_match = re.search(r'with-interface\s+\{([^}]*)\}', line)
        if iface_match:
            dev.interface_types = [i.strip() for i in iface_match.group(1).split()]

        return dev


class SysfsAuthorizer:
    """
    Direct sysfs USB authorization — works without USBGuard.

    The Linux kernel exposes /sys/bus/usb/devices/*/authorized
    which controls whether a device is allowed to function.

    Writing 0 deauthorizes (blocks), writing 1 authorizes (allows).
    This is the mechanism USBGuard uses internally.
    """

    SYSFS_USB = "/sys/bus/usb/devices"

    def deauthorize_device(self, bus_id: str) -> bool:
        """Deauthorize a USB device by its bus ID (e.g., '1-2')."""
        auth_path = f"{self.SYSFS_USB}/{bus_id}/authorized"
        try:
            with open(auth_path, "w") as f:
                f.write("0")
            logger.info(f"Device deauthorized: {bus_id}")
            return True
        except PermissionError:
            logger.error(f"Permission denied writing to {auth_path}. Run as root.")
            return False
        except FileNotFoundError:
            logger.error(f"Device not found: {auth_path}")
            return False
        except Exception as e:
            logger.error(f"Deauthorize error: {e}")
            return False

    def authorize_device(self, bus_id: str) -> bool:
        """Authorize a USB device."""
        auth_path = f"{self.SYSFS_USB}/{bus_id}/authorized"
        try:
            with open(auth_path, "w") as f:
                f.write("1")
            logger.info(f"Device authorized: {bus_id}")
            return True
        except Exception as e:
            logger.error(f"Authorize error: {e}")
            return False

    def set_default_authorization(self, authorized: bool = False) -> bool:
        """
        Set the default authorization for new USB devices.
        authorized=False means new devices are blocked by default.
        """
        auth_default = f"{self.SYSFS_USB}/usb*/authorized_default"
        try:
            import glob
            for path in glob.glob(auth_default):
                with open(path, "w") as f:
                    f.write("1" if authorized else "0")
            logger.info(f"Default USB authorization: {'allow' if authorized else 'block'}")
            return True
        except Exception as e:
            logger.error(f"Set default authorization error: {e}")
            return False

    def list_usb_devices(self) -> list:
        """List USB devices from sysfs."""
        import glob
        devices = []
        for dev_path in glob.glob(f"{self.SYSFS_USB}/[0-9]*-[0-9]*"):
            dev = {"path": dev_path, "bus_id": dev_path.split("/")[-1]}
            for attr in ("idVendor", "idProduct", "serial", "manufacturer", "product", "authorized"):
                try:
                    with open(f"{dev_path}/{attr}") as f:
                        dev[attr] = f.read().strip()
                except Exception:
                    dev[attr] = ""
            devices.append(dev)
        return devices
