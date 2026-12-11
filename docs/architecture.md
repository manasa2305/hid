# Native HID Authenticator — Architecture

## Overview

A desktop security application that detects, blocks, and authenticates USB HID devices
to prevent BadUSB attacks (unauthorized keystroke injection).

## Components

### 1. Core Engine (`core/`)
- **device_monitor.py** — WMI/SetupAPI event listener for USB device arrival/removal
- **device_identity.py** — Collects VID, PID, serial, descriptors, port topology
- **enforcement.py** — Dispatches to platform-specific blocking mechanism
- **authentication.py** — 6-digit code generation, verification, attempt limiting
- **trust_manager.py** — CRUD for trusted device database
- **audit_logger.py** — Structured security event logging
- **database.py** — SQLite schema and access layer
- **ipc.py** — Named pipe protocol between service and UI

### 2. Windows Service (`windows/`)
- **service.py** — Win32 service wrapper (runs as SYSTEM or admin)
- **pnp_manager.py** — PnPUtil / SetupAPI device control
- **policy_enforcement.py** — Registry-based device installation restrictions
- **named_pipe_server.py** — Secure named pipe server

### 3. Linux Service (`linux/`)
- **usbguard_manager.py** — USBGuard policy/rule management
- **device_authorization.py** — sysfs authorize interface
- **service.py** — systemd service

### 4. Desktop UI (`app/`)
- **PySide6** dashboard, device manager, auth dialog, hardware lab, logs viewer

### 5. Hardware Test Lab (`hardware/`)
- Raspberry Pi Pico — controlled HID test device (TinyUSB/CircuitPython)
- ATtiny85 — secondary test device (Digispark V-USB)

## IPC Protocol
Named Pipes on Windows, Unix domain sockets on Linux.
Messages are JSON with HMAC authentication.

## Database
SQLite with tables: devices, trust_decisions, auth_sessions, security_events.
