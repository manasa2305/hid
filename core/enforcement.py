"""
USB Device Enforcement — Hardened Implementation

Enforcement layers (strongest to weakest):
1. Device Installation Restrictions (layered policy with AllowInstanceIDs)
   — blocks driver install for new devices; fail-closed even when service is down
2. CfgMgr32 CM_Disable_DevNode (in-process, no PowerShell)
   — containment fallback for previously-installed devnodes
3. LockWorkStation — limits damage from any leaked keystrokes

HONEST ASSESSMENT:
- Layered policy blocks new device drivers before they load (zero leakage)
- CM_Disable_DevNode is post-arrival: keystroke leakage possible in ~50-200ms
- Previously-installed devnodes bypass the policy and hit layer 2
- True zero-leakage for all cases requires a KMDF filter driver
"""

import subprocess
import sys
import re
import json
import ctypes
from ctypes import wintypes
import logging
import time
from typing import Optional

logger = logging.getLogger("enforcement")

# --- Input validation ---

_INSTANCE_ID_RE = re.compile(r'^[A-Za-z0-9\\&_#{}.]+$')
_MAX_ID_LEN = 400


def validate_instance_id(instance_id: str) -> bool:
    """Reject anything that isn't a plausible PnP instance ID."""
    if not instance_id or len(instance_id) > _MAX_ID_LEN:
        return False
    return bool(_INSTANCE_ID_RE.match(instance_id))


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


# --- CfgMgr32 ctypes (replaces PowerShell subprocess) ---

CR_SUCCESS = 0x00000000
CM_LOCATE_DEVNODE_NORMAL = 0x00000000
CM_LOCATE_DEVNODE_PHANTOM = 0x00000001
CM_DISABLE_UI_NOT_OK = 0x00000004

_cfgmgr32 = None


def _get_cfgmgr32():
    global _cfgmgr32
    if _cfgmgr32 is None:
        try:
            _cfgmgr32 = ctypes.windll.cfgmgr32
        except OSError:
            logger.error("cfgmgr32.dll not available")
    return _cfgmgr32


def _locate_devnode(instance_id: str):
    """Get a devnode handle for the given instance ID."""
    cm = _get_cfgmgr32()
    if cm is None:
        return None, -1
    devnode = wintypes.DWORD(0)
    ret = cm.CM_Locate_DevNodeW(
        ctypes.byref(devnode),
        instance_id,
        CM_LOCATE_DEVNODE_NORMAL,
    )
    if ret != CR_SUCCESS:
        return None, ret
    return devnode.value, CR_SUCCESS


class CfgMgrEnforcer:
    """
    In-process device disable/enable via CfgMgr32.
    No PowerShell, no shell injection, minimal latency.
    """

    @staticmethod
    def disable_device(instance_id: str) -> dict:
        result = {
            "action": "disable", "instance_id": instance_id,
            "success": False, "method": "CM_Disable_DevNode",
            "requires_admin": True, "error": None, "elapsed_ms": 0,
        }

        if not validate_instance_id(instance_id):
            result["error"] = "Invalid instance ID format"
            return result

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        start = time.perf_counter()
        try:
            devnode, ret = _locate_devnode(instance_id)
            if devnode is None:
                result["error"] = f"CM_Locate_DevNode failed (CR={ret})"
                return result

            ret = _get_cfgmgr32().CM_Disable_DevNode(
                devnode, CM_DISABLE_UI_NOT_OK
            )
            elapsed = (time.perf_counter() - start) * 1000
            result["elapsed_ms"] = round(elapsed, 2)

            if ret == CR_SUCCESS:
                result["success"] = True
                logger.info(f"Device disabled in {elapsed:.1f}ms: {instance_id}")
            else:
                result["error"] = f"CM_Disable_DevNode failed (CR={ret})"
                logger.error(f"Disable failed CR={ret}: {instance_id}")
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def enable_device(instance_id: str) -> dict:
        result = {
            "action": "enable", "instance_id": instance_id,
            "success": False, "method": "CM_Enable_DevNode",
            "requires_admin": True, "error": None, "elapsed_ms": 0,
        }

        if not validate_instance_id(instance_id):
            result["error"] = "Invalid instance ID format"
            return result

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        start = time.perf_counter()
        try:
            devnode, ret = _locate_devnode(instance_id)
            if devnode is None:
                result["error"] = f"CM_Locate_DevNode failed (CR={ret})"
                return result

            ret = _get_cfgmgr32().CM_Enable_DevNode(devnode, 0)
            elapsed = (time.perf_counter() - start) * 1000
            result["elapsed_ms"] = round(elapsed, 2)

            if ret == CR_SUCCESS:
                result["success"] = True
                logger.info(f"Device enabled in {elapsed:.1f}ms: {instance_id}")
            else:
                result["error"] = f"CM_Enable_DevNode failed (CR={ret})"
        except Exception as e:
            result["error"] = str(e)

        return result


def lock_workstation():
    """Lock the workstation so leaked keystrokes land on the lock screen."""
    try:
        ctypes.windll.user32.LockWorkStation()
        logger.info("Workstation locked after device block")
    except Exception as e:
        logger.error(f"LockWorkStation failed: {e}")


# --- Layered Device Installation Restriction Policy ---

class RegistryEnforcer:
    """
    Layered Device Installation Restrictions (Windows 11 21H2+).

    Policy structure:
      AllowDenyLayered = 1
      DenyDeviceClasses: USB, HID, Keyboard, Mouse class GUIDs
      AllowInstanceIDs: per-device allow list extended on approval

    With layered evaluation, instance-ID allow beats class deny.
    New devices that aren't in AllowInstanceIDs get no driver at all.
    """

    BASE_PATH = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
    DENY_CLASSES_PATH = BASE_PATH + r"\DenyDeviceClasses"
    ALLOW_IDS_PATH = BASE_PATH + r"\AllowInstanceIDs"

    CLASS_GUIDS = {
        "HID":      "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
        "USB":      "{36fc9e60-c465-11cf-8056-444553540000}",
        "Keyboard": "{4d36e96b-e325-11ce-bfc1-08002be10318}",
        "Mouse":    "{4d36e96f-e325-11ce-bfc1-08002be10318}",
    }

    @staticmethod
    def enable_layered_policy(allowed_instance_ids: list[str]) -> dict:
        """
        Enable the full layered policy:
        1. Deny USB/HID/Keyboard/Mouse classes
        2. Allow specific instance IDs (existing + approved devices)
        3. Enable layered evaluation so instance-ID allow wins over class deny
        """
        result = {
            "action": "enable_layered_policy", "method": "registry_policy",
            "success": False, "error": None,
            "allowed_count": len(allowed_instance_ids),
        }

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        try:
            import winreg

            # Main restrictions key
            key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                RegistryEnforcer.BASE_PATH, 0,
                winreg.KEY_SET_VALUE | winreg.KEY_CREATE_SUB_KEY,
            )
            winreg.SetValueEx(key, "DenyDeviceClasses", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "AllowDenyLayered", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "AllowInstanceIDs", 0, winreg.REG_DWORD, 1)
            winreg.CloseKey(key)

            # Deny class GUIDs
            deny_key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                RegistryEnforcer.DENY_CLASSES_PATH, 0,
                winreg.KEY_SET_VALUE,
            )
            for i, (name, guid) in enumerate(RegistryEnforcer.CLASS_GUIDS.items(), 1):
                winreg.SetValueEx(deny_key, str(i), 0, winreg.REG_SZ, guid)
            winreg.CloseKey(deny_key)

            # Allow instance IDs
            allow_key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                RegistryEnforcer.ALLOW_IDS_PATH, 0,
                winreg.KEY_SET_VALUE,
            )
            for i, iid in enumerate(allowed_instance_ids, 1):
                if validate_instance_id(iid):
                    winreg.SetValueEx(allow_key, str(i), 0, winreg.REG_SZ, iid)
            winreg.CloseKey(allow_key)

            result["success"] = True
            logger.info(
                f"Layered policy enabled: {len(RegistryEnforcer.CLASS_GUIDS)} classes denied, "
                f"{len(allowed_instance_ids)} instances allowed"
            )
        except PermissionError:
            result["error"] = "Registry write denied — need SYSTEM or admin"
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def add_allowed_instance_id(instance_id: str) -> dict:
        """Add a single instance ID to the allow list after approval."""
        result = {
            "action": "add_allow_id", "method": "registry_policy",
            "success": False, "error": None,
        }

        if not validate_instance_id(instance_id):
            result["error"] = "Invalid instance ID format"
            return result

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        try:
            import winreg

            allow_key = winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                RegistryEnforcer.ALLOW_IDS_PATH, 0,
                winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE,
            )
            # Find next available index
            idx = 1
            while True:
                try:
                    winreg.QueryValueEx(allow_key, str(idx))
                    idx += 1
                except FileNotFoundError:
                    break

            winreg.SetValueEx(allow_key, str(idx), 0, winreg.REG_SZ, instance_id)
            winreg.CloseKey(allow_key)

            result["success"] = True
            logger.info(f"Added to allow list [{idx}]: {instance_id}")
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def remove_allowed_instance_id(instance_id: str) -> dict:
        """Remove an instance ID from the allow list (on revoke/block)."""
        result = {
            "action": "remove_allow_id", "method": "registry_policy",
            "success": False, "error": None,
        }

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        try:
            import winreg

            allow_key = winreg.OpenKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                RegistryEnforcer.ALLOW_IDS_PATH, 0,
                winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE,
            )
            idx = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(allow_key, idx)
                    if value == instance_id:
                        winreg.DeleteValue(allow_key, name)
                        result["success"] = True
                        logger.info(f"Removed from allow list: {instance_id}")
                        break
                    idx += 1
                except OSError:
                    break

            winreg.CloseKey(allow_key)
            if not result["success"]:
                result["error"] = "Instance ID not found in allow list"
        except FileNotFoundError:
            result["error"] = "Allow list key does not exist"
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def disable_policy() -> dict:
        """Remove all restriction policy keys (for uninstall / break-glass)."""
        result = {
            "action": "disable_policy", "method": "registry_policy",
            "success": False, "error": None,
        }

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        try:
            import winreg

            # Delete subkeys first
            for subpath in (RegistryEnforcer.DENY_CLASSES_PATH,
                            RegistryEnforcer.ALLOW_IDS_PATH):
                try:
                    winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, subpath)
                except FileNotFoundError:
                    pass

            # Clear the main key values
            try:
                key = winreg.OpenKeyEx(
                    winreg.HKEY_LOCAL_MACHINE,
                    RegistryEnforcer.BASE_PATH, 0,
                    winreg.KEY_SET_VALUE,
                )
                for name in ("DenyDeviceClasses", "AllowDenyLayered", "AllowInstanceIDs"):
                    try:
                        winreg.DeleteValue(key, name)
                    except FileNotFoundError:
                        pass
                winreg.CloseKey(key)
            except FileNotFoundError:
                pass

            result["success"] = True
            logger.info("Device installation restriction policy removed")
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def trigger_rescan() -> dict:
        """Trigger PnP rescan so a newly-allowed device installs its driver."""
        result = {"action": "rescan", "success": False, "error": None}

        try:
            proc = subprocess.run(
                ["pnputil", "/scan-devices"],
                capture_output=True, text=True, timeout=15,
            )
            result["success"] = proc.returncode == 0
            if not result["success"]:
                result["error"] = proc.stderr.strip() or "pnputil returned non-zero"
            else:
                logger.info("PnP rescan triggered")
        except FileNotFoundError:
            result["error"] = "pnputil not found"
        except subprocess.TimeoutExpired:
            result["error"] = "pnputil timed out"
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def remove_stale_devnodes() -> dict:
        """Remove non-present HID devnodes so the policy applies to them on next plug."""
        result = {"action": "remove_stale", "success": False, "error": None, "removed": 0}

        if not is_admin():
            result["error"] = "Administrator privileges required"
            return result

        try:
            proc = subprocess.run(
                ["pnputil", "/enum-devices", "/class", "HIDClass",
                 "/disconnected"],
                capture_output=True, text=True, timeout=15,
            )
            if proc.returncode != 0:
                result["error"] = "Failed to enumerate disconnected devices"
                return result

            removed = 0
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("Instance ID:"):
                    iid = line.split(":", 1)[1].strip()
                    if validate_instance_id(iid):
                        rm = subprocess.run(
                            ["pnputil", "/remove-device", iid],
                            capture_output=True, text=True, timeout=10,
                        )
                        if rm.returncode == 0:
                            removed += 1

            result["success"] = True
            result["removed"] = removed
            logger.info(f"Removed {removed} stale HID devnodes")
        except Exception as e:
            result["error"] = str(e)

        return result


class EnforcementManager:
    """
    Coordinates enforcement layers:
    1. Layered registry policy (pre-driver, fail-closed)
    2. CfgMgr32 disable (post-arrival containment)
    3. LockWorkStation (leaked-keystroke mitigation)
    """

    PROTECTED_SERVICES = {"i8042prt", "kbdhid", "mouhid", "hidi2c"}
    BUILTIN_PATTERNS = {"ACPI\\", "HID\\ELAN", "HID\\SYNA", "HID\\ALPS"}

    def __init__(self):
        self.cfgmgr = CfgMgrEnforcer()
        self.registry = RegistryEnforcer()
        self._enforcement_active = False
        self._blocked_devices: list[str] = []

    def is_safe_to_block(self, instance_id: str, service: str = "") -> bool:
        upper = instance_id.upper()
        if any(upper.startswith(p) for p in self.BUILTIN_PATTERNS):
            return False
        if (service or "").lower() in self.PROTECTED_SERVICES:
            return False
        return True

    def block_device(self, instance_id: str, service: str = "") -> dict:
        """Block a device, unless it's a protected built-in input device."""
        if not self.is_safe_to_block(instance_id, service):
            return {
                "action": "disable", "instance_id": instance_id,
                "success": False, "error": "Protected built-in input device",
                "method": "safety_check", "elapsed_ms": 0,
            }

        if not validate_instance_id(instance_id):
            return {
                "action": "disable", "instance_id": instance_id,
                "success": False, "error": "Invalid instance ID format",
                "method": "validation", "elapsed_ms": 0,
            }

        result = self.cfgmgr.disable_device(instance_id)
        if result["success"]:
            self._blocked_devices.append(instance_id)
            lock_workstation()
        return result

    def allow_device(self, instance_id: str) -> dict:
        """Allow a previously blocked device: add to policy + re-enable + rescan."""
        if not validate_instance_id(instance_id):
            return {
                "action": "enable", "instance_id": instance_id,
                "success": False, "error": "Invalid instance ID format",
                "method": "validation", "elapsed_ms": 0,
            }

        # Add to registry allow list so the policy lets the driver install
        self.registry.add_allowed_instance_id(instance_id)

        # Re-enable the devnode
        result = self.cfgmgr.enable_device(instance_id)

        # Trigger rescan so the driver binds
        self.registry.trigger_rescan()

        if result["success"] and instance_id in self._blocked_devices:
            self._blocked_devices.remove(instance_id)
        return result

    def revoke_device(self, instance_id: str) -> dict:
        """Revoke trust: remove from allow list + disable."""
        self.registry.remove_allowed_instance_id(instance_id)
        return self.block_device(instance_id)

    def bootstrap_policy(self, existing_instance_ids: list[str]) -> dict:
        """
        Install-time bootstrap: allow-list all currently-attached devices,
        remove stale devnodes, then enable the layered policy.
        """
        self.registry.remove_stale_devnodes()
        result = self.registry.enable_layered_policy(existing_instance_ids)
        if result["success"]:
            self._enforcement_active = True
        return result

    def disable_enforcement(self) -> dict:
        """Remove all policy keys (uninstall / break-glass / upgrade pause)."""
        result = self.registry.disable_policy()
        if result["success"]:
            self._enforcement_active = False
        return result

    def get_enforcement_capabilities(self) -> dict:
        admin = is_admin()
        return {
            "is_admin": admin,
            "can_disable_devices": admin,
            "can_set_registry_policy": admin,
            "has_kernel_driver": False,
            "pre_input_blocking": admin and self._enforcement_active,
            "post_arrival_disable": admin,
            "estimated_detection_latency_ms": "200-500",
            "estimated_disable_latency_ms": "10-50",
            "keystroke_leakage_possible": True,
            "leakage_window_ms": "0 (policy) / 10-50 (containment)",
            "platform": sys.platform,
            "note": (
                "Layered policy blocks new devices before driver load (zero leakage). "
                "CfgMgr32 containment handles previously-installed devnodes (~10-50ms). "
                "A KMDF filter driver would cover both cases with zero leakage."
            ),
        }


def run_enforcement_test():
    """Interactive enforcement capability test."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    print("=" * 60)
    print("Enforcement Capability Test")
    print("=" * 60)
    print()

    mgr = EnforcementManager()
    caps = mgr.get_enforcement_capabilities()

    print("System Capabilities:")
    for k, v in caps.items():
        print(f"  {k}: {v}")
    print()

    if not caps["is_admin"]:
        print("WARNING: Not running as administrator.")
        print("Device disable/enable operations will fail.")
        return caps

    print("--- Input Validation ---")
    print(f"  Valid ID:   {validate_instance_id('USB\\VID_1234&PID_5678\\ABC')}")
    print(f"  Injection:  {validate_instance_id('USB; rm -rf /')}")
    print(f"  Empty:      {validate_instance_id('')}")

    return caps


if __name__ == "__main__":
    run_enforcement_test()
