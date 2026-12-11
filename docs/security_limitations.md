# Security Limitations — Honest Assessment

## The Fundamental Problem

USB HID devices are trusted by the operating system kernel at the driver level.
When a USB keyboard is plugged in, the OS loads the HID driver and begins accepting
input within milliseconds — BEFORE any user-mode application can intervene.

## What This Application CAN Do

1. **Detect** new USB HID devices within ~100-500ms of connection
2. **Disable** devices after detection via PnPUtil/SetupAPI (post-arrival)
3. **Authenticate** users before re-enabling a disabled device
4. **Log** all USB device events for forensic analysis
5. **Alert** users to suspicious device behavior
6. **Remember** trusted devices to reduce friction

## What This Application CANNOT Do (Without a Kernel Driver)

1. **Prevent the first keystrokes** — A fast BadUSB device can inject 10-50
   characters before user-mode detection kicks in
2. **Intercept at the driver level** — User-mode code runs after the HID driver
3. **Guarantee zero keystroke leakage** — There is always a race condition

## Enforcement Mechanism Comparison

| Mechanism | Pre-input? | Reliability | Requires |
|-----------|-----------|-------------|----------|
| KMDF Filter Driver | YES | High | Kernel driver signing, WHQL |
| Device Installation Restriction (Registry) | PARTIAL | Medium | Pre-configured, admin |
| PnPUtil disable after detection | NO | High | Admin privileges |
| SetupAPI DeviceInstallation policy | PARTIAL | Medium | Registry access, admin |
| WMI event + disable | NO | Medium | Admin, ~200-500ms latency |
| Input hook/filter (user-mode) | NO | Low | Cannot block raw HID |

## The Honest Security Guarantee

This application provides **post-arrival detection and disablement** with
**authentication-gated re-enablement**. It significantly raises the bar for
BadUSB attacks but cannot guarantee zero keystroke leakage without a signed
kernel-mode filter driver.

For the highest security guarantee, a KMDF USB filter driver would be needed,
which requires:
- Windows Driver Kit (WDK)
- C/C++ kernel development
- Microsoft driver signing (EV certificate + WHQL for Windows 10+)
- Extensive testing to avoid BSODs

This is documented as a future enhancement path, not a current capability.
