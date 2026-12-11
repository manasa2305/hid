# Native HID Authenticator

**Hardware-Integrated BadUSB Prevention System**

A desktop security application that detects, authenticates, and enforces policy on USB HID devices (keyboards, mice) to prevent BadUSB attacks. When an unknown USB device is plugged in, it is immediately blocked at the driver level and the user must approve it via a 6-digit authentication code before it can send any input.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![PySide6](https://img.shields.io/badge/GUI-PySide6-green)
![Platform](https://img.shields.io/badge/Platform-Windows%2011-lightgrey)

---

## Features

### Core Security
- **Real-time USB HID device monitoring** — detects new devices within 500ms via WMI + SetupAPI polling
- **Pre-input blocking** — Device Installation Restriction layered policy blocks new HID devices before driver load (zero keystroke leakage)
- **Post-arrival containment** — CfgMgr32 `CM_Disable_DevNode` disables already-installed devnodes in 10-50ms
- **Workstation lock** — automatically locks the screen when a device is blocked
- **Driverless device detection** — flags USB devices in Error/Unknown state (common BadUSB indicator)

### Authentication
- 6-digit code verification with SHA-256 hashing
- Code regeneration after each wrong attempt (prevents replay)
- 5 attempt limit with 15-minute lockout
- 60-second auto-deny timeout
- 500ms input ignore delay on dialog open (prevents focus-steal attacks)
- DENY is the safe default — closing the dialog, timeout, or pressing Escape all deny the device

### Enforcement
- Device Installation Restriction — registry-based layered policy denies HID/USB/Keyboard/Mouse device classes by default
- Allow-list management — approved devices are added to the registry allow list
- Instance ID validation — regex-based input sanitization prevents command injection
- No PowerShell/subprocess — all device operations use ctypes (CfgMgr32, WinAPI) directly

### Security Hardening
- Named Pipe IPC with SDDL security descriptor, HMAC-SHA256 authentication, nonce-based replay protection, and token bucket rate limiting
- Hash-chained security event log — tamper-evident audit trail with integrity verification
- Break-glass recovery — one-time recovery code (hash-only storage), emergency device re-enable, Safe Mode instructions
- Database stored in ProgramData (admin-only folder), SQLite WAL mode

### Desktop UI
- Premium cybersecurity dashboard with sidebar navigation (PySide6)
- Pages: Overview, USB Device Monitor, Trusted Devices, Authentication, Hardware Test Lab, Security Logs, Settings
- Real-time stats, alert feed, device table with search/filter, CSV log export

---

## Quick Start

### Prerequisites

- **Python 3.10+**
- **Windows 10/11**
- **Administrator privileges** (required for device enforcement; runs in limited monitoring mode without admin)

### Install Dependencies

```bash
pip install PySide6 wmi pywin32
```

### Run the Application

```bash
cd C:\VIT\hid
python -m app.main
```

For full enforcement (device blocking, registry policy, workstation lock), run as administrator:

```powershell
Start-Process powershell -Verb RunAs -ArgumentList '-NoExit', '-Command', 'cd C:\VIT\hid; python -m app.main'
```

### Run Tests

```bash
python -m pytest tests/ -v
```

---

## How It Works

```
USB Device Plugged In
        |
        v
  Device Monitor (500ms poll)
        |
        v
  Known device? --Yes--> Allow (trusted)
        |
        No
        |
        v
  Block device (CfgMgr32)
  Lock workstation
        |
        v
  Show Auth Dialog
  +--------------------+
  | 6-digit code       |
  | 60s timeout        |
  | DENY = default     |
  +--------------------+
        |
   +----+----+
   v         v
 APPROVE    DENY
   |         |
   v         v
 Add to    Keep blocked
 allow     Log event
 list
```

### Layered Policy (Admin Mode)

On startup, the app sets a Device Installation Restriction policy in the Windows registry:

1. **DenyDeviceClasses** — blocks HID, USB, Keyboard, and Mouse device classes
2. **AllowInstanceIDs** — allows specific approved device instance IDs
3. **AllowDenyLayered = 1** — enables the allow/deny layered evaluation

New USB HID devices are blocked before their driver loads — zero keystroke leakage.

---

## Project Structure

```
hid/
├── app/
│   ├── main.py                 # Application entry point + backend wiring
│   └── ui/
│       ├── styles.py           # Theme, colors, global stylesheet
│       ├── sidebar.py          # Sidebar navigation
│       ├── dashboard.py        # Overview dashboard with stats + alerts
│       ├── device_manager.py   # USB device table with actions
│       ├── authentication_dialog.py  # Auth code dialog (DENY default)
│       ├── security_logs.py    # Security event log viewer + CSV export
│       └── hardware_lab.py     # Hardware test lab
├── core/
│   ├── device_monitor.py       # WMI + SetupAPI device enumeration
│   ├── enforcement.py          # CfgMgr32 disable/enable + registry policy
│   ├── authentication.py       # 6-digit code sessions + lockout
│   ├── trust_manager.py        # Device trust database
│   ├── database.py             # SQLite schema + hash-chained event log
│   ├── alerts.py               # Alert manager
│   ├── security.py             # HMAC auth, rate limiter, config
│   └── recovery.py             # Break-glass recovery + Safe Mode guide
├── windows/
│   ├── service.py              # Windows service
│   └── named_pipe_server.py    # Secure IPC (SDDL + HMAC + rate limiting)
├── linux/
│   ├── usbguard_manager.py     # USBGuard CLI wrapper
│   └── service.py              # systemd service
├── hardware/
│   └── test_runner.py          # Pico + ATtiny test profiles
└── tests/                      # Unit and integration tests
```

---

## Testing with a Digispark ATtiny85

To test BadUSB detection with a real device:

1. Upload this sketch to a Digispark (Arduino IDE, Board: "Digispark Default 16.5mhz"):

```cpp
#include "DigiKeyboard.h"

void setup() {
  pinMode(1, OUTPUT);
  DigiKeyboard.delay(5000);
  DigiKeyboard.println("HELLO_BADUSB_TEST");
  while (true) {
    digitalWrite(1, HIGH);
    DigiKeyboard.delay(500);
    digitalWrite(1, LOW);
    DigiKeyboard.delay(500);
  }
}

void loop() {}
```

2. Unplug the Digispark, start the app, then plug it in
3. The app detects and blocks it before the 5-second delay types anything

---

## Recovery

If enforcement locks you out:

### Recovery Code
```bash
python -m core.recovery --generate-code
```

### Emergency Reset (admin)
```powershell
python -m core.recovery --emergency
```

### Safe Mode (manual)
```bash
python -m core.recovery --safe-mode
```

---

## Security Limitations (Honest)

| Feature | Status |
|---------|--------|
| Detect new USB HID devices | YES (~500ms) |
| Disable devices after detection | YES (requires admin) |
| Pre-driver-load blocking (layered policy) | YES (requires admin) |
| Authentication-gated approval | YES |
| Trust persistence | YES (SQLite) |
| Zero keystroke leakage (admin mode) | YES (via Device Installation Restriction) |
| Zero keystroke leakage (non-admin) | NO (10-50ms window) |

A kernel-mode filter driver (KMDF) would provide zero-leakage blocking for all cases. The current user-mode approach relies on Device Installation Restriction policy (admin) or CfgMgr32 disable (10-50ms window).
