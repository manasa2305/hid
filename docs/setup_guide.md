# HID Authenticator — Setup Guide

## Windows Installation

### Prerequisites
- Windows 11 (Windows 10 also works)
- Python 3.10+ (3.14 tested)
- Administrator privileges for enforcement features

### Quick Setup

```powershell
# 1. Install dependencies
pip install wmi pywin32 PySide6 cryptography

# 2. Launch the desktop app
python app/main.py

# 3. (Optional) Install as Windows service
# Run in an admin PowerShell:
python windows/service.py install
net start HIDAuthenticator
```

### Running Without Admin
The app works without admin privileges but with limited protection:
- Device detection: **YES** (always works)
- Authentication prompts: **YES** (always works)
- Trust database: **YES** (always works)
- Device blocking: **NO** (requires admin)
- Registry restrictions: **NO** (requires admin)

### Windows Service
The Windows service provides persistent background protection:

```powershell
# Install
python windows/service.py install

# Start
net start HIDAuthenticator

# Check status
sc query HIDAuthenticator

# Stop
net stop HIDAuthenticator

# Remove
python windows/service.py remove

# Development mode (console, no service install)
python windows/service.py console
```

## Linux Installation

### Prerequisites
- Linux with USBGuard or sysfs USB authorization
- Python 3.10+
- Root or usbguard group membership

### Quick Setup

```bash
# 1. Install USBGuard
sudo apt install usbguard

# 2. Install Python dependencies
pip install PySide6 cryptography

# 3. Run the service
sudo python linux/service.py

# 4. (Optional) Install as systemd service
sudo python linux/service.py --install
sudo systemctl start hid-authenticator
```

### USBGuard Configuration
USBGuard provides kernel-level blocking — zero keystroke leakage:

```bash
# Check USBGuard status
sudo systemctl status usbguard

# List current USB devices
sudo usbguard list-devices

# Set default policy to block
sudo usbguard generate-policy > /etc/usbguard/rules.conf
sudo systemctl restart usbguard
```

## Hardware Test Lab

### Raspberry Pi Pico
1. Install CircuitPython on the Pico
2. Copy `hardware/pico/firmware/boot.py` and `code.py` to the Pico
3. The Pico will appear as a USB HID device
4. Run test profiles: `python hardware/test_runner.py --board pico --all`

### ATtiny85 / Digispark
1. Install Arduino IDE with Digistump board support
2. Flash `hardware/attiny85/firmware/hid_test_basic.ino`
3. Plug in the Digispark
4. Run: `python hardware/test_runner.py --board attiny85 --all`

## Building from Source

```powershell
# Install build dependencies
pip install pyinstaller

# Build desktop app
python build.py

# Build Windows service
python build.py --service

# Build everything
python build.py --all

# Clean build artifacts
python build.py --clean
```

## Emergency Recovery

If the authenticator blocks your keyboard or touchpad:

```powershell
# Method 1: Recovery tool (admin PowerShell)
python core/recovery.py --emergency

# Method 2: Show recovery instructions
python core/recovery.py --instructions

# Method 3: Manual — re-enable all HID devices
Get-PnpDevice -Class HIDClass | Where Status -eq Error | Enable-PnpDevice -Confirm:$false

# Method 4: Safe Mode
# Boot into Safe Mode (hold Shift while clicking Restart)
# All USB devices work normally in Safe Mode
```

## Running Tests

```powershell
# Run all tests
python -m pytest tests/ -v

# Run specific test module
python -m pytest tests/test_authentication.py -v

# Run with coverage (install pytest-cov first)
python -m pytest tests/ --cov=core --cov-report=term-missing
```

## Project Structure

```
hid/
├── app/                    Desktop application (PySide6)
│   ├── main.py            Main window and event bridge
│   └── ui/                UI views and dialogs
├── core/                   Core modules (platform-independent)
│   ├── alerts.py          Alert system
│   ├── authentication.py  6-digit auth codes
│   ├── database.py        SQLite trust database
│   ├── device_identity.py Device fingerprinting
│   ├── device_monitor.py  USB HID enumeration
│   ├── enforcement.py     PnP disable/enable + registry policy
│   ├── ipc.py             Named pipe IPC protocol
│   ├── recovery.py        Emergency recovery mechanism
│   ├── security.py        IPC auth, rate limiting, log integrity
│   └── trust_manager.py   Trust lifecycle management
├── windows/                Windows-specific code
│   ├── service.py         Win32 service
│   └── named_pipe_server.py IPC command handlers
├── linux/                  Linux-specific code
│   ├── service.py         Systemd service + Unix sockets
│   └── usbguard_manager.py USBGuard + sysfs integration
├── hardware/               Test hardware firmware
│   ├── pico/              Raspberry Pi Pico firmware
│   ├── attiny85/          ATtiny85/Digispark firmware
│   └── test_runner.py     Automated hardware test runner
├── tests/                  Test suite (78 tests)
├── docs/                   Documentation
├── build.py               PyInstaller build script
└── build.spec             PyInstaller specification
```
