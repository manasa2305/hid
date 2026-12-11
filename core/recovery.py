"""
Break-Glass Recovery — emergency override when enforcement locks out the user.

Recovery paths:
1. Pre-registered recovery code: a one-time code generated at install,
   printed by the user, whose SHA-256 hash the service stores. Entering it
   admits the next device for 60 seconds.
2. Policy removal: disable_enforcement() strips the registry policy keys.
3. CfgMgr32 emergency re-enable of all disabled HID devices.
4. Safe Mode: documented manual procedure.

The recovery code is never stored in plaintext.
"""

import sys
import os
import json
import ctypes
from ctypes import wintypes
import hashlib
import secrets
import time
import logging
from pathlib import Path

from core.enforcement import (
    validate_instance_id, is_admin, _get_cfgmgr32, _locate_devnode,
    CR_SUCCESS, RegistryEnforcer,
)

logger = logging.getLogger("recovery")


def _get_state_path() -> Path:
    if sys.platform == "win32":
        pd = os.environ.get("ProgramData", r"C:\ProgramData")
        return Path(pd) / "HIDAuth" / "recovery.json"
    return Path("/var/lib/hidauth/recovery.json")


class RecoveryManager:
    """Handles safe recovery from device lockout situations."""

    PROTECTED_SERVICES = {"i8042prt", "kbdhid", "mouhid", "hidi2c"}
    BUILTIN_PATTERNS = {"ACPI\\", "HID\\ELAN", "HID\\SYNA", "HID\\ALPS"}

    def __init__(self):
        self._grace_until = 0.0

    def is_builtin_device(self, instance_id: str) -> bool:
        upper = instance_id.upper()
        return any(upper.startswith(p) for p in self.BUILTIN_PATTERNS)

    def is_protected_service(self, service: str) -> bool:
        return (service or "").lower() in self.PROTECTED_SERVICES

    def should_never_block(self, instance_id: str, service: str = "") -> bool:
        return self.is_builtin_device(instance_id) or self.is_protected_service(service)

    @property
    def in_grace_period(self) -> bool:
        return time.time() < self._grace_until

    # --- Recovery code ---

    @staticmethod
    def generate_recovery_code() -> dict:
        """Generate a one-time recovery code. Show it once, store only the hash."""
        code = secrets.token_hex(8).upper()
        code_hash = hashlib.sha256(code.encode()).hexdigest()

        state = {
            "code_hash": code_hash,
            "created_at": time.time(),
            "used": False,
        }

        path = _get_state_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(state), encoding="utf-8")
            logger.info("Recovery code generated and hash stored")
        except Exception as e:
            logger.error(f"Failed to store recovery hash: {e}")

        display = "-".join(code[i:i + 4] for i in range(0, len(code), 4))
        return {
            "code": code,
            "code_display": display,
            "hash": code_hash,
            "instructions": (
                "Print this code and store it securely. "
                "It is your emergency override if enforcement locks you out. "
                "This code will not be shown again."
            ),
        }

    def verify_recovery_code(self, submitted_code: str) -> dict:
        """Verify a recovery code. On success, opens a 60-second grace window."""
        clean = submitted_code.strip().replace("-", "").upper()
        submitted_hash = hashlib.sha256(clean.encode()).hexdigest()

        path = _get_state_path()
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"valid": False, "error": "No recovery code configured"}
        except Exception as e:
            return {"valid": False, "error": str(e)}

        if state.get("used"):
            return {"valid": False, "error": "Recovery code already used"}

        if submitted_hash != state["code_hash"]:
            return {"valid": False, "error": "Invalid recovery code"}

        state["used"] = True
        state["used_at"] = time.time()
        try:
            path.write_text(json.dumps(state), encoding="utf-8")
        except Exception:
            pass

        self._grace_until = time.time() + 60
        logger.warning("Recovery code used — 60-second grace window active")
        return {"valid": True, "grace_seconds": 60}

    # --- Emergency device re-enable (via CfgMgr32, no PowerShell) ---

    @staticmethod
    def emergency_unblock_all() -> dict:
        """Re-enable all disabled HID devices via CfgMgr32."""
        result = {
            "action": "emergency_unblock_all",
            "success": False,
            "re_enabled": 0,
            "errors": [],
        }

        if not is_admin():
            result["errors"].append("Administrator privileges required")
            return result

        try:
            import subprocess
            proc = subprocess.run(
                ["pnputil", "/enum-devices", "/class", "HIDClass",
                 "/problem"],
                capture_output=True, text=True, timeout=15,
            )
            if proc.returncode != 0:
                result["errors"].append("Failed to enumerate problem devices")
                return result

            count = 0
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("Instance ID:"):
                    iid = line.split(":", 1)[1].strip()
                    if validate_instance_id(iid):
                        devnode, ret = _locate_devnode(iid)
                        if devnode is not None:
                            ret = _get_cfgmgr32().CM_Enable_DevNode(devnode, 0)
                            if ret == CR_SUCCESS:
                                count += 1
                            else:
                                result["errors"].append(f"Enable failed CR={ret}: {iid}")

            result["success"] = True
            result["re_enabled"] = count
            logger.info(f"Emergency re-enabled {count} HID devices")
        except Exception as e:
            result["errors"].append(str(e))

        return result

    # --- Policy removal ---

    @staticmethod
    def remove_all_restrictions() -> dict:
        """Remove all Device Installation Restriction policy keys."""
        return RegistryEnforcer.disable_policy()

    def full_recovery(self) -> dict:
        """Complete recovery: remove policy + re-enable all blocked devices."""
        return {
            "policy": self.remove_all_restrictions(),
            "devices": self.emergency_unblock_all(),
        }

    @staticmethod
    def get_safe_mode_instructions() -> str:
        return """
SAFE MODE RECOVERY PROCEDURE
=============================

If you are locked out and cannot use the recovery code:

1. Restart Windows and enter Safe Mode:
   - Hold Shift and click Restart
   - Choose Troubleshoot > Advanced > Startup Settings > Restart
   - Press 4 for Safe Mode

2. Open Registry Editor (regedit) as Administrator

3. Navigate to:
   HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceInstall\\Restrictions

4. Delete these values:
   - DenyDeviceClasses
   - AllowDenyLayered
   - AllowInstanceIDs

5. Delete these subkeys (folders):
   - DenyDeviceClasses
   - AllowInstanceIDs

6. Restart normally. All USB devices will work again.

7. Re-run the HID Authenticator installer to restore protection.
""".strip()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    if "--emergency" in sys.argv:
        print("EMERGENCY RECOVERY — removing policy and re-enabling devices...")
        mgr = RecoveryManager()
        result = mgr.full_recovery()
        print(json.dumps(result, indent=2))
    elif "--generate-code" in sys.argv:
        result = RecoveryManager.generate_recovery_code()
        print(f"\nRECOVERY CODE: {result['code_display']}")
        print(f"\n{result['instructions']}")
    elif "--safe-mode" in sys.argv:
        print(RecoveryManager.get_safe_mode_instructions())
    else:
        print("HID Authenticator Recovery Tool")
        print()
        print("Usage:")
        print("  python recovery.py --emergency        Remove policy + re-enable all")
        print("  python recovery.py --generate-code    Generate a new recovery code")
        print("  python recovery.py --safe-mode        Show Safe Mode instructions")
        print()
        print(f"Admin: {is_admin()}")
