"""
Phase 1 Proof-of-Concept: Integrated Enforcement Test

This script demonstrates the full detection → block → authenticate → allow flow.

MUST BE RUN AS ADMINISTRATOR for enforcement to work.
Without admin, it will still detect devices but cannot disable/enable them.

Usage:
    # As administrator:
    python poc_enforcement_test.py

    # For device monitoring only (no admin needed):
    python poc_enforcement_test.py --detect-only

What it does:
    1. Takes a snapshot of currently connected HID devices
    2. Monitors for new USB HID device connections
    3. When a new device appears:
       a. Logs the device identity
       b. Attempts to disable it (requires admin)
       c. Generates an authentication code
       d. Waits for user to enter the code in the console
       e. On correct code: re-enables the device
       f. On deny/timeout: keeps the device disabled
    4. Measures detection latency and enforcement timing

SAFETY:
    - Your built-in keyboard/touchpad (non-USB) are NOT affected
    - Only newly connected USB HID devices are targeted
    - Already-connected devices are ignored
    - Type 'quit' to exit cleanly
"""

import sys
import os
import time
import json
import ctypes
import logging
import threading
import subprocess
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.device_monitor import SetupAPIMonitor, WMIDeviceMonitor, USBDeviceInfo, snapshot_hid_devices
from core.enforcement import PnPEnforcer, EnforcementManager
from core.authentication import AuthenticationManager
from core.database import init_db, get_connection, upsert_device, log_security_event, set_device_trust

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("poc")


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


class ProofOfConcept:
    def __init__(self, detect_only=False):
        self.detect_only = detect_only
        self.admin = is_admin()
        self.enforcer = EnforcementManager()
        self.auth_mgr = AuthenticationManager()
        self.known_device_ids = set()
        self.pending_auth = {}
        self._running = True

        init_db()
        self.db = get_connection()

    def run(self):
        self._print_banner()
        self._snapshot_existing()

        monitor_thread = threading.Thread(target=self._polling_monitor, daemon=True)
        monitor_thread.start()

        self._input_loop()

    def _print_banner(self):
        print("=" * 65)
        print("  Native HID Authenticator — Phase 1 Proof of Concept")
        print("=" * 65)
        print(f"  Admin: {self.admin}")
        print(f"  Mode: {'detect-only' if self.detect_only else 'full enforcement'}")
        print(f"  Enforcement: {'PnP disable/enable' if self.admin else 'UNAVAILABLE (not admin)'}")
        print()

        caps = self.enforcer.get_enforcement_capabilities()
        print("  Security Capabilities:")
        print(f"    Post-arrival disable:  {caps['post_arrival_disable']}")
        print(f"    Pre-input blocking:    {caps['pre_input_blocking']}")
        print(f"    Keystroke leakage:     {caps['keystroke_leakage_possible']}")
        print(f"    Est. detection latency: {caps['estimated_detection_latency_ms']}ms")
        print()

        if not self.admin:
            print("  *** WARNING: Not running as administrator ***")
            print("  Device disable/enable will not work.")
            print("  Detection and authentication will still function.")
            print()

        print("  Connect a USB device to test detection.")
        print("  Commands: 'quit' to exit, 'status' for current devices,")
        print("            'trust' to list trusted devices")
        print("=" * 65)
        print()

    def _snapshot_existing(self):
        """Record all currently connected HID devices so we don't block them."""
        devices = snapshot_hid_devices()
        for d in devices:
            self.known_device_ids.add(d.instance_id)
            upsert_device(self.db, d.to_dict())

        # Auto-trust existing devices
        for d in devices:
            row = self.db.execute(
                "SELECT id FROM devices WHERE instance_id = ?",
                (d.instance_id,)
            ).fetchone()
            if row:
                set_device_trust(self.db, row["id"], "trusted", decided_by="system-existing")

        log_security_event(
            self.db, "system_start", "info",
            details={"known_devices": len(self.known_device_ids), "admin": self.admin}
        )

        print(f"[*] Snapshot: {len(self.known_device_ids)} existing HID devices recorded as trusted.")
        print()

    def _polling_monitor(self):
        """Poll for new devices every 500ms (reliable, cross-platform)."""
        while self._running:
            try:
                current = snapshot_hid_devices()
                current_ids = {d.instance_id for d in current}
                new_ids = current_ids - self.known_device_ids

                for d in current:
                    if d.instance_id in new_ids:
                        self._on_new_device(d)
                        self.known_device_ids.add(d.instance_id)

                # Also detect removals
                removed_ids = self.known_device_ids - current_ids
                for rid in removed_ids:
                    logger.info(f"Device removed: {rid}")
                    self.known_device_ids.discard(rid)
                    log_security_event(
                        self.db, "device_removed", "info",
                        device_instance_id=rid
                    )

            except Exception as e:
                logger.error(f"Monitor error: {e}")

            time.sleep(0.5)

    def _on_new_device(self, device: USBDeviceInfo):
        """Handle a newly detected USB HID device."""
        detect_time = time.perf_counter()
        timestamp = datetime.now(timezone.utc).isoformat()

        print()
        print("!" * 60)
        print("  *** NEW USB HID DEVICE DETECTED ***")
        print(f"  Name: {device.device_name}")
        print(f"  Instance: {device.instance_id}")
        print(f"  VID:{device.vendor_id}  PID:{device.product_id}")
        print(f"  Serial: {device.serial_number}")
        print(f"  Service: {device.service}")
        print(f"  Time: {timestamp}")
        print("!" * 60)

        # Record in database
        device_id = upsert_device(self.db, device.to_dict())
        log_security_event(
            self.db, "device_detected", "warning",
            device_instance_id=device.instance_id,
            device_name=device.device_name,
            details={"vid": device.vendor_id, "pid": device.product_id}
        )

        # Attempt enforcement
        if not self.detect_only and self.admin:
            print("[!] Attempting to disable device...")
            result = self.enforcer.block_device(device.instance_id)
            enforce_time = time.perf_counter()
            latency_ms = (enforce_time - detect_time) * 1000

            print(f"    Disable result: {'SUCCESS' if result['success'] else 'FAILED'}")
            print(f"    Enforcement latency: {latency_ms:.1f}ms")
            if result.get("error"):
                print(f"    Error: {result['error']}")

            log_security_event(
                self.db, "enforcement_attempted", "alert",
                device_instance_id=device.instance_id,
                device_name=device.device_name,
                enforcement_result=json.dumps(result),
                details={"latency_ms": round(latency_ms, 2)}
            )

        # Create authentication session
        try:
            session = self.auth_mgr.create_session(device.instance_id, device.device_name)
            self.pending_auth[device.instance_id] = {
                "session": session,
                "device": device,
                "device_id": device_id,
            }
            print()
            print(f"  Authentication code: {session.code}")
            print(f"  Enter the code to approve, 'deny' to block, or wait for timeout.")
            print(f"  Timeout: {session.time_remaining_seconds:.0f}s  |  Max attempts: {session.max_attempts}")
            print(f"  >>> ", end="", flush=True)
        except PermissionError as e:
            print(f"  Auth error: {e}")

    def _input_loop(self):
        """Main input loop for user interaction."""
        while self._running:
            try:
                user_input = input().strip()
            except (EOFError, KeyboardInterrupt):
                self._running = False
                break

            if user_input.lower() == "quit":
                self._running = False
                print("[*] Shutting down...")
                break
            elif user_input.lower() == "status":
                self._print_status()
            elif user_input.lower() == "trust":
                self._print_trusted()
            elif user_input.lower() == "deny":
                self._deny_pending()
            elif user_input.isdigit() and len(user_input) == 6:
                self._try_approve(user_input)
            elif user_input:
                print("Commands: quit, status, trust, deny, or enter 6-digit code")

    def _try_approve(self, code: str):
        """Try to approve a pending device with the given code."""
        if not self.pending_auth:
            print("No pending authentication.")
            return

        for iid, info in list(self.pending_auth.items()):
            result = self.auth_mgr.verify_code(iid, code)
            if result["success"]:
                print(f"[+] Device APPROVED: {info['device'].device_name}")

                # Re-enable device
                if not self.detect_only and self.admin:
                    enable_result = self.enforcer.allow_device(iid)
                    print(f"    Re-enable: {'SUCCESS' if enable_result['success'] else 'FAILED'}")

                set_device_trust(self.db, info["device_id"], "trusted", decided_by="user")
                log_security_event(
                    self.db, "device_approved", "info",
                    device_instance_id=iid,
                    device_name=info["device"].device_name
                )
                del self.pending_auth[iid]
                return
            else:
                print(f"[-] {result['error']}")
                if result["action"] in ("lockout", "deny"):
                    self._block_device(iid, info)
                    del self.pending_auth[iid]
                return

        print("No matching pending authentication.")

    def _deny_pending(self):
        """Deny all pending devices."""
        for iid, info in list(self.pending_auth.items()):
            self.auth_mgr.deny_device(iid)
            self._block_device(iid, info)
            del self.pending_auth[iid]

    def _block_device(self, instance_id: str, info: dict):
        """Mark device as blocked."""
        set_device_trust(self.db, info["device_id"], "blocked", decided_by="user")
        log_security_event(
            self.db, "device_blocked", "alert",
            device_instance_id=instance_id,
            device_name=info["device"].device_name
        )
        print(f"[x] Device BLOCKED: {info['device'].device_name}")

    def _print_status(self):
        print(f"\n--- Status ---")
        print(f"Known devices: {len(self.known_device_ids)}")
        print(f"Pending auth: {len(self.pending_auth)}")
        current = snapshot_hid_devices()
        print(f"Current HID devices: {len(current)}")
        for d in current:
            marker = "[PENDING]" if d.instance_id in self.pending_auth else "[KNOWN]"
            print(f"  {marker} {d.device_name}  VID:{d.vendor_id} PID:{d.product_id}")
        print()

    def _print_trusted(self):
        from core.database import get_all_trusted_devices
        trusted = get_all_trusted_devices(self.db)
        print(f"\n--- Trusted Devices ({len(trusted)}) ---")
        for d in trusted:
            print(f"  {d['device_name']}  VID:{d['vendor_id']} PID:{d['product_id']}")
            print(f"    Instance: {d['instance_id']}")
            print(f"    Trusted at: {d['decided_at']}")
        print()


if __name__ == "__main__":
    detect_only = "--detect-only" in sys.argv
    poc = ProofOfConcept(detect_only=detect_only)
    poc.run()
