# ATtiny85 / Digispark — HID Test Device Evaluation

## Board Identification

The ATtiny85 does NOT have native USB hardware. If your board connects
directly via USB, it is almost certainly a **Digispark** or Digispark clone,
which uses the **V-USB** (formerly AVR-USB) software USB implementation.

### How to identify your board:

1. **Digispark / Digispark clone**: Small board with ATtiny85 chip, direct
   USB-A connector or micro-USB. Uses Micronucleus bootloader.
   - VID: 0x16C0 PID: 0x05DF (bootloader) / 0x27DB (HID mode)

2. **Bare ATtiny85 chip**: No USB — requires external components for V-USB
   and a separate ISP programmer (USBasp, Arduino as ISP, etc.)

## Capabilities Assessment

| Capability | Digispark (V-USB) | Bare ATtiny85 |
|-----------|-------------------|---------------|
| USB connectivity | Yes (software USB) | No (needs V-USB circuit) |
| HID keyboard emulation | Yes (DigiKeyboard) | Possible with V-USB |
| Typing speed | Slow (~50ms per key minimum) | Same |
| Custom VID/PID | Limited (compile-time only) | Same |
| USB re-enumeration | No (bootloader manages USB) | No |
| Composite HID | Very limited (8KB flash) | Same |
| Serial number | Not supported by V-USB | Same |

## Limitations

1. **Low USB speed**: V-USB is software-emulated USB 1.1 Low Speed.
   Maximum throughput is much lower than hardware USB (Pico).

2. **No runtime identity change**: VID/PID are compiled into the firmware.
   Changing them requires reflashing.

3. **No re-enumeration control**: The Micronucleus bootloader manages the
   USB connection. The user firmware cannot do a soft disconnect/reconnect.

4. **8KB flash**: Very limited space for firmware. Complex test profiles
   must be compiled separately.

5. **No serial number**: V-USB on ATtiny85 does not expose a USB serial number,
   which actually makes it useful for testing "no serial" detection.

## What It CAN Test

- Basic HID device detection (device appears as new USB keyboard)
- Identity collection with missing serial number
- Slow keystroke injection (useful as a contrast to Pico's fast injection)
- Multiple firmware profiles (flash different .hex files for each test)
- "No serial number" risk detection validation

## Firmware

### Prerequisites

- Arduino IDE with Digistump board support
  - Add URL: `http://digistump.com/package_digistump_index.json`
  - Install "Digistump AVR Boards" via Board Manager
  - Select "Digispark (Default - 16.5mhz)"

### Flashing

1. Open the .ino file in Arduino IDE
2. Click Upload
3. When prompted, plug in the Digispark
4. The Micronucleus bootloader has a ~5 second window to upload

## Recommendation

Use the **Raspberry Pi Pico** as the primary test device. It has hardware
USB, fast injection, runtime identity changes (via TinyUSB), and
re-enumeration capability.

Use the **ATtiny85/Digispark** as a secondary test device for:
- Testing detection of devices with no serial number
- Testing slow injection detection
- Validating that the authenticator works with low-speed USB devices
