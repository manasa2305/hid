"""
Windows Service — HID Authenticator Background Service

Runs with administrator/SYSTEM privileges to perform device enforcement.
Communicates with the desktop UI via named pipes.

Install:   python windows/service.py install
Start:     python windows/service.py start
Stop:      python windows/service.py stop
Remove:    python windows/service.py remove
Debug:     python windows/service.py debug

Requires: pywin32 (pip install pywin32)
Must be run from an elevated (administrator) command prompt.
"""

import sys
import os
import time
import json
import logging
import threading
import servicemanager
import win32serviceutil
import win32service
import win32event

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.device_monitor import snapshot_hid_devices
from core.enforcement import EnforcementManager
from core.authentication import AuthenticationManager
from core.trust_manager import TrustManager
from core.alerts import AlertManager, AlertSeverity
from core.database import init_db, get_connection, log_security_event
from windows.named_pipe_server import PipeServer

logger = logging.getLogger("hid_service")

SERVICE_NAME = "HIDAuthenticator"
SERVICE_DISPLAY = "HID Authenticator Security Service"
SERVICE_DESC = "Monitors and enforces USB HID device authentication policy."


class HIDAuthenticatorService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY
    _svc_description_ = SERVICE_DESC

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._running = False

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self._running = False
        win32event.SetEvent(self.stop_event)
        logger.info("Service stop requested")

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, "")
        )
        self._running = True
        self._main()

    def _main(self):
        log_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
        os.makedirs(log_dir, exist_ok=True)
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            handlers=[
                logging.FileHandler(os.path.join(log_dir, "service.log"), encoding="utf-8"),
            ]
        )

        logger.info("Service starting")

        init_db()
        db = get_connection()
        trust_mgr = TrustManager(db)
        auth_mgr = AuthenticationManager()
        enforcer = EnforcementManager()
        alert_mgr = AlertManager()

        log_security_event(db, "service_start", "info",
                           details={"admin": True, "service_mode": True})

        # Snapshot existing devices as trusted
        known_ids = set()
        for d in snapshot_hid_devices():
            known_ids.add(d.instance_id)
            dev_id = trust_mgr.register_device(d.to_dict())
            if not trust_mgr.is_trusted(d.instance_id) and \
               not trust_mgr.is_blocked(d.instance_id):
                trust_mgr.approve_device(dev_id, decided_by="service-existing")

        logger.info(f"Initial snapshot: {len(known_ids)} devices")

        # Start named pipe server for UI communication
        pipe_server = PipeServer(trust_mgr, auth_mgr, enforcer, alert_mgr, db)
        pipe_server.start()

        # Main monitoring loop
        while self._running:
            try:
                current = snapshot_hid_devices()
                current_ids = {d.instance_id for d in current}
                new_ids = current_ids - known_ids

                for d in current:
                    if d.instance_id in new_ids:
                        known_ids.add(d.instance_id)
                        dev_id = trust_mgr.register_device(d.to_dict())

                        if trust_mgr.is_trusted(d.instance_id):
                            logger.info(f"Known device reconnected: {d.device_name}")
                            continue

                        logger.warning(f"NEW DEVICE: {d.device_name} ({d.instance_id})")

                        # Enforce: disable unknown device
                        result = enforcer.block_device(d.instance_id)
                        log_security_event(
                            db, "enforcement_attempted", "alert",
                            device_instance_id=d.instance_id,
                            device_name=d.device_name,
                            enforcement_result=json.dumps(result),
                        )

                        # Create auth session and notify UI via pipe
                        try:
                            session = auth_mgr.create_session(d.instance_id, d.device_name)
                            pipe_server.notify_new_device(d, session)
                        except PermissionError as e:
                            logger.error(f"Auth session error: {e}")

                # Track removals
                removed = known_ids - current_ids
                for rid in removed:
                    known_ids.discard(rid)
                    log_security_event(db, "device_removed", "info",
                                       device_instance_id=rid)

            except Exception as e:
                logger.error(f"Monitor loop error: {e}")

            # Wait 500ms or until stop signal
            if win32event.WaitForSingleObject(self.stop_event, 500) == win32event.WAIT_OBJECT_0:
                break

        pipe_server.stop()
        log_security_event(db, "service_stop", "info")
        db.close()
        logger.info("Service stopped")


def run_as_console():
    """Run the service logic directly in a console (for development/testing)."""
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("WARNING: Not running as administrator. Enforcement will fail.")
        print("Right-click your terminal and select 'Run as administrator'.")
        print()

    log_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
    os.makedirs(log_dir, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(os.path.join(log_dir, "service.log"), encoding="utf-8"),
        ]
    )

    print("=" * 60)
    print("  HID Authenticator Service — Console Mode")
    print("=" * 60)
    print()

    init_db()
    db = get_connection()
    trust_mgr = TrustManager(db)
    auth_mgr = AuthenticationManager()
    enforcer = EnforcementManager()
    alert_mgr = AlertManager()

    caps = enforcer.get_enforcement_capabilities()
    print(f"Admin: {caps['is_admin']}")
    print(f"Enforcement: {'ACTIVE' if caps['post_arrival_disable'] else 'UNAVAILABLE'}")
    print()

    # Snapshot
    known_ids = set()
    for d in snapshot_hid_devices():
        known_ids.add(d.instance_id)
        dev_id = trust_mgr.register_device(d.to_dict())
        if not trust_mgr.is_trusted(d.instance_id) and \
           not trust_mgr.is_blocked(d.instance_id):
            trust_mgr.approve_device(dev_id, decided_by="service-existing")

    print(f"Monitoring {len(known_ids)} devices. Press Ctrl+C to stop.")
    print()

    pipe_server = PipeServer(trust_mgr, auth_mgr, enforcer, alert_mgr, db)
    pipe_server.start()

    try:
        while True:
            current = snapshot_hid_devices()
            current_ids = {d.instance_id for d in current}
            new_ids = current_ids - known_ids

            for d in current:
                if d.instance_id in new_ids:
                    known_ids.add(d.instance_id)
                    dev_id = trust_mgr.register_device(d.to_dict())

                    if trust_mgr.is_trusted(d.instance_id):
                        print(f"[OK] Known device: {d.device_name}")
                        continue

                    print(f"\n[!!] NEW DEVICE: {d.device_name}")
                    print(f"     VID:{d.vendor_id} PID:{d.product_id}")

                    if caps["post_arrival_disable"]:
                        result = enforcer.block_device(d.instance_id)
                        status = "DISABLED" if result["success"] else "FAILED"
                        print(f"     Enforcement: {status}")

                    session = auth_mgr.create_session(d.instance_id, d.device_name)
                    print(f"     Auth code: {session.code}")
                    print(f"     Waiting for UI approval...")
                    pipe_server.notify_new_device(d, session)

            removed = known_ids - current_ids
            for rid in removed:
                known_ids.discard(rid)

            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\nStopping...")
        pipe_server.stop()
        db.close()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "console":
        run_as_console()
    elif len(sys.argv) == 1:
        run_as_console()
    else:
        win32serviceutil.HandleCommandLine(HIDAuthenticatorService)
