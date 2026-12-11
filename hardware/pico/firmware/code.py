"""
Pico HID Test Firmware — CircuitPython

Controlled USB HID test device for the Native HID Authenticator.
Select test profiles using the onboard button or by editing TEST_PROFILE.

SAFETY: All payloads type only benign test strings.
No shell commands, no system modifications, no destructive actions.
"""

import time
import board
import digitalio
import usb_hid

try:
    from adafruit_hid.keyboard import Keyboard
    from adafruit_hid.keycode import Keycode
    from adafruit_hid.keyboard_layout_us import KeyboardLayoutUS
except ImportError:
    print("ERROR: adafruit_hid library not found.")
    print("Copy adafruit_hid from the CircuitPython bundle to CIRCUITPY/lib/")
    while True:
        time.sleep(10)

# ============================================================
# CONFIGURATION
# ============================================================

# Select test profile (1-6)
# Change this value and save to run a different test.
TEST_PROFILE = 1

# Test string — ALWAYS benign, never a command
TEST_STRING = "HID_AUTH_TEST_1234567890_ABCDEFGHIJ"

# Delay before starting (seconds) — gives time to focus the target window
STARTUP_DELAY = 3

# ============================================================
# SETUP
# ============================================================

led = digitalio.DigitalInOut(board.LED)
led.direction = digitalio.Direction.OUTPUT

# Onboard button (BOOTSEL is not GPIO-accessible, use GP15 if wired)
try:
    button = digitalio.DigitalInOut(board.GP15)
    button.direction = digitalio.Direction.INPUT
    button.pull = digitalio.Pull.UP
    HAS_BUTTON = True
except Exception:
    HAS_BUTTON = False

keyboard = Keyboard(usb_hid.devices)
layout = KeyboardLayoutUS(keyboard)


def blink(count, interval=0.2):
    """Blink LED to indicate status."""
    for _ in range(count):
        led.value = True
        time.sleep(interval)
        led.value = False
        time.sleep(interval)


def wait_for_button():
    """Wait for button press if button is available."""
    if not HAS_BUTTON:
        return
    print("Waiting for button press...")
    while button.value:  # Active low
        time.sleep(0.05)
    while not button.value:  # Wait for release
        time.sleep(0.05)


# ============================================================
# TEST PROFILES
# ============================================================

def profile_1_normal():
    """Profile 1: Normal keyboard emulation.
    Types the test string slowly, one character every 100ms.
    Tests: basic detection, identity collection, trust workflow.
    """
    print("Profile 1: Normal Keyboard Emulation")
    blink(1)
    time.sleep(STARTUP_DELAY)

    for char in TEST_STRING:
        layout.write(char)
        time.sleep(0.1)  # 100ms per character — normal typing speed

    keyboard.release_all()
    print("Profile 1 complete")
    blink(3, 0.1)


def profile_2_rapid():
    """Profile 2: Rapid keystroke injection.
    Types as fast as the USB HID polling rate allows.
    Tests: enforcement latency, keystroke leakage measurement.
    """
    print("Profile 2: Rapid Keystroke Injection")
    blink(2)
    time.sleep(STARTUP_DELAY)

    # Type as fast as possible — no delay between characters
    # At 1000Hz USB polling, this sends ~100 chars in ~100ms
    layout.write(TEST_STRING)

    keyboard.release_all()
    print("Profile 2 complete")
    blink(3, 0.1)


def profile_3_delayed():
    """Profile 3: Delayed keystroke injection.
    Waits 5 seconds after USB enumeration before typing.
    Tests: whether enforcer blocks before payload fires.
    """
    print("Profile 3: Delayed Injection (5s)")
    blink(3)

    # 5 second delay simulating a delayed BadUSB payload
    print("Waiting 5 seconds before injection...")
    time.sleep(5)

    layout.write(TEST_STRING)
    keyboard.release_all()
    print("Profile 3 complete")
    blink(3, 0.1)


def profile_4_identity():
    """Profile 4: Identity change test.
    NOTE: Changing USB VID/PID at runtime requires TinyUSB/C SDK.
    In CircuitPython, this test reports the current identity and
    types an identification string.

    For true identity change tests, use the TinyUSB C firmware.
    """
    print("Profile 4: Identity Report")
    print("NOTE: VID/PID change requires TinyUSB C firmware")
    blink(4)
    time.sleep(STARTUP_DELAY)

    # Type identity information
    identity_msg = f"[IDENTITY_TEST] Profile=4 String={TEST_STRING}"
    layout.write(identity_msg)

    keyboard.release_all()
    print("Profile 4 complete")
    blink(3, 0.1)


def profile_5_reenumeration():
    """Profile 5: Re-enumeration test.
    NOTE: True USB re-enumeration (soft disconnect/reconnect)
    requires TinyUSB/C SDK or specific CircuitPython board support.

    This test simulates the effect by releasing all keys and
    waiting before restarting.
    """
    print("Profile 5: Re-enumeration Simulation")
    print("NOTE: True re-enumeration requires TinyUSB C firmware")
    blink(5)
    time.sleep(STARTUP_DELAY)

    # First burst
    layout.write("RENUM_BEFORE_")
    keyboard.release_all()

    # Simulate re-enumeration pause
    print("Simulating re-enumeration pause (3s)...")
    time.sleep(3)

    # Second burst after "re-enumeration"
    layout.write("RENUM_AFTER_")
    keyboard.release_all()

    print("Profile 5 complete")
    blink(3, 0.1)


def profile_6_composite():
    """Profile 6: Composite device test.
    Types the test string using keyboard HID.
    NOTE: Adding mouse HID requires boot.py modification.
    """
    print("Profile 6: Composite Device Test (keyboard only)")
    blink(6)
    time.sleep(STARTUP_DELAY)

    layout.write(f"[COMPOSITE_TEST] {TEST_STRING}")
    keyboard.release_all()

    print("Profile 6 complete")
    blink(3, 0.1)


# ============================================================
# MAIN
# ============================================================

PROFILES = {
    1: profile_1_normal,
    2: profile_2_rapid,
    3: profile_3_delayed,
    4: profile_4_identity,
    5: profile_5_reenumeration,
    6: profile_6_composite,
}

print(f"HID Authenticator Test Device — Profile {TEST_PROFILE}")
print(f"Test string: {TEST_STRING}")
print()

# Signal ready
blink(TEST_PROFILE, 0.3)
time.sleep(1)

# Run selected profile
profile_fn = PROFILES.get(TEST_PROFILE)
if profile_fn:
    profile_fn()
else:
    print(f"Unknown profile: {TEST_PROFILE}")

# Done — keep LED on steady
led.value = True
print("Test complete. Reset Pico to run again.")

while True:
    time.sleep(10)
