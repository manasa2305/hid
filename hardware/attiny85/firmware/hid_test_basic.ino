/*
 * ATtiny85 / Digispark — Basic HID Test Firmware
 *
 * Types a benign test string after a startup delay.
 * Used to test the HID Authenticator's detection of
 * low-speed V-USB devices without serial numbers.
 *
 * Board: Digispark (Default - 16.5mhz)
 * Programmer: Micronucleus
 *
 * SAFETY: Only types a known benign test string.
 * No shell commands, no system modifications.
 */

#include "DigiKeyboard.h"

// Test string — ALWAYS benign
const char TEST_STRING[] = "ATTINY85_HID_TEST_1234567890";

// Startup delay in milliseconds
// Gives the authenticator time to detect and block
#define STARTUP_DELAY_MS 5000

// Delay between keystrokes (ms)
// V-USB is slow — minimum reliable delay is ~50ms
#define KEYSTROKE_DELAY_MS 100

void setup() {
  // Initialize DigiKeyboard
  DigiKeyboard.sendKeyStroke(0);

  // Wait for USB enumeration and authenticator detection
  DigiKeyboard.delay(STARTUP_DELAY_MS);
}

void loop() {
  // Type the test string once
  static bool typed = false;

  if (!typed) {
    // Blink LED to indicate typing start
    pinMode(1, OUTPUT);
    digitalWrite(1, HIGH);

    // Type each character with delay
    for (int i = 0; i < strlen(TEST_STRING); i++) {
      DigiKeyboard.print(TEST_STRING[i]);
      DigiKeyboard.delay(KEYSTROKE_DELAY_MS);
    }

    // Turn off LED
    digitalWrite(1, LOW);
    typed = true;
  }

  // Keep USB alive but don't type again
  DigiKeyboard.delay(5000);
}
