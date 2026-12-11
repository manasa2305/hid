# Raspberry Pi Pico — HID Test Device

Controlled USB HID test device for validating the HID Authenticator's
detection, enforcement, and authentication capabilities.

## Firmware Options

### Option A: CircuitPython (Recommended for beginners)

CircuitPython provides the simplest path to USB HID emulation on the Pico.

**Setup:**
1. Download CircuitPython for Pico from https://circuitpython.org/board/raspberry_pi_pico/
2. Hold BOOTSEL on the Pico, connect USB, release BOOTSEL
3. Copy the .uf2 file to the RPI-RP2 drive that appears
4. The Pico reboots as CIRCUITPY drive
5. Copy the firmware files to the CIRCUITPY drive

**Required library:**
- `adafruit_hid` — copy from the CircuitPython library bundle to `CIRCUITPY/lib/`

### Option B: TinyUSB / Pico SDK (Advanced)

For custom USB descriptors, identity spoofing tests, and re-enumeration.
Requires the Pico C SDK and CMake toolchain.

## Test Profiles

| # | Profile | Purpose |
|---|---------|---------|
| 1 | Normal Keyboard | Types slowly, verifies basic detection |
| 2 | Rapid Injection | Types as fast as possible, measures leakage |
| 3 | Delayed Injection | Waits 5 seconds before typing |
| 4 | Identity Change | Changes USB VID/PID (TinyUSB only) |
| 5 | Re-enumeration | Disconnects and reconnects USB |
| 6 | Composite Device | Presents as keyboard + mouse |

## Safety

All test payloads type ONLY into a designated test window.
No firmware opens shells, runs commands, or modifies system files.
The typed text is always a known, benign test string.
