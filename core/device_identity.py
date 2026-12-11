"""
USB Device Identity — deep identity collection and fingerprinting.

Collects as much identifying information as possible about a USB device,
including descriptor data, topology, and interface details.
"""

import json
import hashlib
import subprocess
import logging
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("device_identity")


@dataclass
class DeviceFingerprint:
    instance_id: str = ""
    vendor_id: str = ""
    product_id: str = ""
    revision: str = ""
    serial_number: str = ""
    device_name: str = ""
    manufacturer: str = ""
    service: str = ""
    device_class: str = ""
    hardware_ids: list = field(default_factory=list)
    compatible_ids: list = field(default_factory=list)
    location_path: str = ""
    parent_id: str = ""
    bus_reported_name: str = ""
    container_id: str = ""
    interface_classes: list = field(default_factory=list)
    children: list = field(default_factory=list)
    is_composite: bool = False
    fingerprint_hash: str = ""

    def compute_hash(self) -> str:
        data = f"{self.vendor_id}:{self.product_id}:{self.revision}:" \
               f"{self.serial_number}:{','.join(self.hardware_ids)}:" \
               f"{','.join(sorted(self.interface_classes))}"
        self.fingerprint_hash = hashlib.sha256(data.encode()).hexdigest()[:16]
        return self.fingerprint_hash

    def to_dict(self) -> dict:
        return {
            "instance_id": self.instance_id,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "revision": self.revision,
            "serial_number": self.serial_number,
            "device_name": self.device_name,
            "manufacturer": self.manufacturer,
            "service": self.service,
            "device_class": self.device_class,
            "hardware_ids": self.hardware_ids,
            "compatible_ids": self.compatible_ids,
            "location_path": self.location_path,
            "parent_id": self.parent_id,
            "bus_reported_name": self.bus_reported_name,
            "container_id": self.container_id,
            "interface_classes": self.interface_classes,
            "children": self.children,
            "is_composite": self.is_composite,
            "fingerprint_hash": self.fingerprint_hash,
        }

    @property
    def risk_factors(self) -> list:
        risks = []
        if not self.serial_number or self.serial_number.startswith("&"):
            risks.append("No unique serial number — device identity can be cloned")
        if self.is_composite:
            risks.append("Composite device — may hide malicious interfaces")
        if len(self.interface_classes) > 2:
            risks.append(f"Multiple interface classes ({len(self.interface_classes)}) — unusual")
        if any("mass_storage" in ic.lower() for ic in self.interface_classes):
            risks.append("Has mass storage interface — could autorun payloads")
        if self.vendor_id == "0000" or self.product_id == "0000":
            risks.append("Invalid VID/PID — suspicious device")
        return risks


def collect_device_identity(instance_id: str) -> Optional[DeviceFingerprint]:
    """Collect deep identity info for a device using PowerShell Get-PnpDeviceProperty."""
    try:
        ps_cmd = f"""
$dev = Get-PnpDevice -InstanceId '{instance_id}' -ErrorAction Stop
$props = Get-PnpDeviceProperty -InstanceId '{instance_id}' -ErrorAction SilentlyContinue
$result = @{{
    InstanceId = $dev.InstanceId
    FriendlyName = $dev.FriendlyName
    Manufacturer = $dev.Manufacturer
    Service = $dev.Service
    Class = $dev.Class
    Status = $dev.Status
    HardwareID = @($dev.HardwareID)
    CompatibleID = @($dev.CompatibleID)
}}
foreach ($p in $props) {{
    $key = $p.KeyName -replace 'DEVPKEY_', ''
    if ($p.Data -ne $null) {{
        $result[$key] = if ($p.Data -is [array]) {{ $p.Data -join '|' }} else {{ [string]$p.Data }}
    }}
}}
$result | ConvertTo-Json -Depth 3
"""
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=10
        )
        if proc.returncode != 0:
            logger.error(f"Identity collection failed: {proc.stderr[:200]}")
            return None

        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
        fp = DeviceFingerprint(
            instance_id=data.get("InstanceId", instance_id),
            device_name=data.get("FriendlyName", ""),
            manufacturer=data.get("Manufacturer", ""),
            service=data.get("Service", ""),
            device_class=data.get("Class", ""),
            hardware_ids=data.get("HardwareID", []) or [],
            compatible_ids=data.get("CompatibleID", []) or [],
            location_path=data.get("Device_LocationPaths", ""),
            parent_id=data.get("Device_Parent", ""),
            bus_reported_name=data.get("Device_BusReportedDeviceDesc", ""),
            container_id=data.get("Device_ContainerId", ""),
        )

        vid, pid, rev = _parse_vid_pid_rev(instance_id)
        fp.vendor_id = vid
        fp.product_id = pid
        fp.revision = rev
        fp.serial_number = _parse_serial(instance_id)

        fp.children = _get_children(instance_id)
        fp.is_composite = len(fp.children) > 0
        fp.interface_classes = _collect_interface_classes(fp.children, data)
        fp.compute_hash()
        return fp

    except Exception as e:
        logger.error(f"Identity collection error: {e}")
        return None


def _parse_vid_pid_rev(device_id: str) -> tuple:
    vid = pid = rev = ""
    upper = device_id.upper()
    m = re.search(r"VID_([0-9A-F]{4})", upper)
    if m:
        vid = m.group(1)
    m = re.search(r"PID_([0-9A-F]{4})", upper)
    if m:
        pid = m.group(1)
    m = re.search(r"REV_([0-9A-F]{4})", upper)
    if m:
        rev = m.group(1)
    return vid, pid, rev


def _parse_serial(device_id: str) -> str:
    parts = device_id.split("\\")
    if len(parts) >= 3:
        serial = parts[2]
        if serial.startswith("&"):
            return ""
        return serial
    return ""


def _get_children(instance_id: str) -> list:
    try:
        proc = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                f"Get-PnpDevice | Where-Object {{ "
                f"(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Parent "
                f"-ErrorAction SilentlyContinue).Data -eq '{instance_id}' }} | "
                f"Select-Object InstanceId, FriendlyName, Class, Service | ConvertTo-Json -Depth 2"
            ],
            capture_output=True, text=True, timeout=15
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            if isinstance(data, dict):
                data = [data]
            return [d.get("InstanceId", "") for d in data if d.get("InstanceId")]
    except Exception:
        pass
    return []


def _collect_interface_classes(children: list, properties: dict) -> list:
    classes = set()
    compat = properties.get("CompatibleID", []) or []
    for cid in compat:
        if "Class_" in cid:
            m = re.search(r"Class_([0-9A-Fa-f]{2})", cid)
            if m:
                code = m.group(1).upper()
                classes.add(_usb_class_name(code))
    return sorted(classes)


def _usb_class_name(hex_code: str) -> str:
    names = {
        "00": "per_interface",
        "01": "audio",
        "02": "cdc",
        "03": "hid",
        "05": "physical",
        "06": "image",
        "07": "printer",
        "08": "mass_storage",
        "09": "hub",
        "0A": "cdc_data",
        "0B": "smart_card",
        "0D": "content_security",
        "0E": "video",
        "0F": "healthcare",
        "DC": "diagnostic",
        "E0": "wireless",
        "EF": "misc",
        "FE": "application_specific",
        "FF": "vendor_specific",
    }
    return names.get(hex_code, f"class_{hex_code}")
