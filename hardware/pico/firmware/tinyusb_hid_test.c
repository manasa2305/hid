/*
 * TinyUSB HID Test Firmware — Raspberry Pi Pico
 *
 * Advanced test profiles that require low-level USB control:
 * - Custom VID/PID for identity tests
 * - USB soft disconnect/reconnect for re-enumeration tests
 * - Custom HID descriptors for composite device tests
 * - Precise timing for leakage measurement
 *
 * BUILD REQUIREMENTS:
 *   - Pico SDK (https://github.com/raspberrypi/pico-sdk)
 *   - CMake
 *   - ARM GCC toolchain
 *
 * BUILD:
 *   mkdir build && cd build
 *   cmake -DPICO_SDK_PATH=/path/to/pico-sdk ..
 *   make
 *
 * FLASH:
 *   Hold BOOTSEL, connect USB, copy .uf2 to RPI-RP2 drive
 *
 * SAFETY: All payloads type only benign test strings.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pico/stdlib.h"
#include "tusb.h"

// ============================================================
// USB Device Descriptors — change these for identity tests
// ============================================================

#define USB_VID   0x1234   // Test Vendor ID
#define USB_PID   0x5678   // Test Product ID
#define USB_REV   0x0100   // Device revision

// Test string — ALWAYS benign
static const char TEST_STRING[] = "HID_AUTH_TEST_1234567890_ABCDEFGHIJ";

// HID keycodes for the test string characters
static const uint8_t KEYCODE_MAP[] = {
    // Maps ASCII to HID keycodes (simplified — letters and digits)
    // Full implementation would use a lookup table
};

// ============================================================
// HID Report Descriptor — standard keyboard
// ============================================================

static const uint8_t desc_hid_report[] = {
    0x05, 0x01,        // Usage Page (Generic Desktop)
    0x09, 0x06,        // Usage (Keyboard)
    0xA1, 0x01,        // Collection (Application)
    0x05, 0x07,        //   Usage Page (Keyboard)
    0x19, 0xE0,        //   Usage Minimum (Left Control)
    0x29, 0xE7,        //   Usage Maximum (Right GUI)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x01,        //   Logical Maximum (1)
    0x75, 0x01,        //   Report Size (1)
    0x95, 0x08,        //   Report Count (8)
    0x81, 0x02,        //   Input (Data, Variable, Absolute)
    0x95, 0x01,        //   Report Count (1)
    0x75, 0x08,        //   Report Size (8)
    0x81, 0x01,        //   Input (Constant)
    0x95, 0x06,        //   Report Count (6)
    0x75, 0x08,        //   Report Size (8)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x65,        //   Logical Maximum (101)
    0x05, 0x07,        //   Usage Page (Keyboard)
    0x19, 0x00,        //   Usage Minimum (0)
    0x29, 0x65,        //   Usage Maximum (101)
    0x81, 0x00,        //   Input (Data, Array)
    0xC0,              // End Collection
};

// ============================================================
// Key sending helpers
// ============================================================

static uint8_t ascii_to_keycode(char c) {
    if (c >= 'A' && c <= 'Z') return 0x04 + (c - 'A');
    if (c >= 'a' && c <= 'z') return 0x04 + (c - 'a');
    if (c >= '1' && c <= '9') return 0x1E + (c - '1');
    if (c == '0') return 0x27;
    if (c == '_') return 0x2D; // minus with shift
    if (c == '[') return 0x2F;
    if (c == ']') return 0x30;
    if (c == '=') return 0x2E;
    if (c == ' ') return 0x2C;
    return 0x00;
}

static bool ascii_needs_shift(char c) {
    return (c >= 'A' && c <= 'Z') || c == '_';
}

static void send_key(uint8_t keycode, bool shift) {
    uint8_t report[8] = {0};
    if (shift) report[0] = 0x02; // Left Shift
    report[2] = keycode;
    tud_hid_keyboard_report(0, report[0], &report[2]);
    sleep_ms(10);
    // Key release
    tud_hid_keyboard_report(0, 0, NULL);
    sleep_ms(5);
}

static void type_string(const char *str, int delay_ms) {
    for (int i = 0; str[i]; i++) {
        uint8_t kc = ascii_to_keycode(str[i]);
        if (kc) {
            send_key(kc, ascii_needs_shift(str[i]));
            if (delay_ms > 0) sleep_ms(delay_ms);
        }
    }
}

// ============================================================
// Test Profiles
// ============================================================

// Profile 2: Rapid injection — minimum delay
static void profile_rapid(void) {
    sleep_ms(3000); // Startup delay
    type_string(TEST_STRING, 0); // No delay — maximum speed
}

// Profile 4: Identity change via USB soft disconnect
static void profile_identity_change(void) {
    sleep_ms(3000);

    // Type first burst with original identity
    type_string("BEFORE_IDENTITY_CHANGE_", 50);

    // Soft USB disconnect
    tud_disconnect();
    sleep_ms(2000);

    // Reconnect — OS sees a "new" device
    // NOTE: To truly change VID/PID, the descriptors must be
    // modified before reconnecting. This requires recompiling
    // with different USB_VID/USB_PID values.
    tud_connect();
    sleep_ms(2000);

    // Wait for re-enumeration
    while (!tud_mounted()) {
        tud_task();
        sleep_ms(10);
    }

    type_string("AFTER_RECONNECT_", 50);
}

// Profile 5: Re-enumeration test
static void profile_reenumeration(void) {
    sleep_ms(3000);
    type_string("RENUM_1_", 50);

    // Soft disconnect + reconnect
    tud_disconnect();
    sleep_ms(1000);
    tud_connect();

    while (!tud_mounted()) {
        tud_task();
        sleep_ms(10);
    }
    sleep_ms(500);

    type_string("RENUM_2_", 50);

    // Second re-enumeration
    tud_disconnect();
    sleep_ms(1000);
    tud_connect();

    while (!tud_mounted()) {
        tud_task();
        sleep_ms(10);
    }
    sleep_ms(500);

    type_string("RENUM_3_", 50);
}

// ============================================================
// TinyUSB Callbacks
// ============================================================

uint16_t tud_hid_get_report_cb(uint8_t itf, uint8_t report_id,
                                 hid_report_type_t report_type,
                                 uint8_t *buffer, uint16_t reqlen) {
    return 0;
}

void tud_hid_set_report_cb(uint8_t itf, uint8_t report_id,
                            hid_report_type_t report_type,
                            uint8_t const *buffer, uint16_t bufsize) {
    // Handle LED output reports if needed
}

// ============================================================
// Main
// ============================================================

int main(void) {
    stdio_init_all();
    tusb_init();

    // Wait for USB enumeration
    while (!tud_mounted()) {
        tud_task();
        sleep_ms(10);
    }

    // Select profile based on GPIO or compile-time constant
    // Default: rapid injection test (most useful for leakage measurement)
    profile_rapid();

    // Keep running TinyUSB task loop
    while (1) {
        tud_task();
        sleep_ms(100);
    }

    return 0;
}
