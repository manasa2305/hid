# Threat Model — Native HID Authenticator

## Assets Protected

1. **User input integrity** — preventing unauthorized keystroke injection
2. **System integrity** — preventing malicious commands via USB HID
3. **Device trust database** — maintaining accurate trust records
4. **Authentication flow** — preventing bypass of device approval

## Threat Actors

### 1. Opportunistic Attacker (Low Skill)
- Plugs a commodity BadUSB device (Rubber Ducky, Bash Bunny, Digispark)
- Uses pre-built payloads from public repositories
- No knowledge of target system configuration

### 2. Targeted Attacker (Medium Skill)
- Custom firmware on Pico/Teensy/ATmega32U4
- Knows target has HID authentication
- May clone VID/PID/serial of trusted device
- May use composite devices to bypass class filtering

### 3. Supply Chain Attacker (High Skill)
- Compromises a legitimate keyboard at the hardware/firmware level
- Device has valid manufacturer identity and trust chain
- Implant activates after trust is established

### 4. Physical Access Attacker
- Has physical access to the target machine
- May replace a trusted keyboard with a cloned device
- May use a USB implant on a trusted cable

## Attack Vectors

### V1: Rapid Keystroke Injection
**Threat:** BadUSB injects keystrokes before detection
**Mitigation:** Post-arrival disable within ~300-700ms
**Residual Risk:** 10-50 keystrokes may leak. MEDIUM risk.

### V2: Trusted Device Impersonation
**Threat:** Attacker clones VID/PID/serial of a trusted device
**Mitigation:** Port-based detection, descriptor hashing, anomaly alerts
**Residual Risk:** Same-port cloning is indistinguishable. HIGH risk.

### V3: Composite Device Hiding
**Threat:** Device presents as keyboard + mass storage, keyboard hidden
**Mitigation:** Interface class enumeration, composite device warning
**Residual Risk:** Depends on how interfaces are enumerated. MEDIUM risk.

### V4: Authentication Bypass
**Threat:** Attacker sends approval command to IPC/named pipe
**Mitigation:** HMAC-authenticated IPC, process validation
**Residual Risk:** Local admin could bypass. LOW risk for user-mode.

### V5: Database Tampering
**Threat:** Modify SQLite trust database to pre-approve attacker device
**Mitigation:** File permissions, integrity checks, WAL mode
**Residual Risk:** Local admin could modify. LOW risk.

### V6: Service Disruption
**Threat:** Kill the monitoring service, then inject keystrokes
**Mitigation:** Service auto-restart, watchdog, event logging
**Residual Risk:** Admin-level attacker could stop service. MEDIUM risk.

### V7: Inline USB Implant
**Threat:** Implant between trusted keyboard and USB port (e.g., KeySweeper)
**Mitigation:** NONE — appears as the trusted device
**Residual Risk:** Completely invisible to software. HIGH risk.

### V8: Pre-Boot Attack
**Threat:** BadUSB injects keystrokes during BIOS/boot before OS loads
**Mitigation:** NONE — OS-level protection isn't loaded yet
**Residual Risk:** Completely unprotected. HIGH risk.

## Security Controls

| Control | Layer | Effectiveness |
|---------|-------|---------------|
| Device Installation Restriction | Preventive | Partial |
| WMI/SetupAPI event detection | Detective | Good (200-500ms) |
| PnPUtil device disable | Reactive | Good (50-200ms after detect) |
| 6-digit auth code | Authentication | Strong |
| HMAC IPC authentication | Authorization | Strong |
| Attempt limiting + lockout | Anti-brute-force | Strong |
| Descriptor hashing | Integrity | Moderate |
| Security event logging | Forensic | Strong |

## What This System Does NOT Protect Against

1. Already trusted devices that become malicious (firmware update attacks)
2. USB implants on trusted cables
3. Pre-boot / BIOS-level USB attacks
4. Attacks by local administrators
5. Kernel-level input injection bypassing user-mode hooks
6. Same-port device swapping when USB topology doesn't change
7. Thunderbolt/DMA attacks (different attack surface entirely)

## Assumptions

1. The Windows kernel and USB stack are not compromised
2. The monitoring service has administrator privileges
3. The user has at least one trusted input device (built-in keyboard/touchpad)
4. The SQLite database file has appropriate filesystem permissions
5. The named pipe server validates client process identity
