/*
 * ATtiny85 / Digispark — Rapid Injection Test
 *
 * Types as fast as V-USB allows (~50ms per keystroke).
 * Contrast with Pico's hardware USB speed for leakage comparison.
 *
 * Board: Digispark (Default - 16.5mhz)
 *
 * SAFETY: Only types a known benign test string.
 */

#include "DigiKeyboard.h"

const char TEST_STRING[] = "ATTINY85_RAPID_TEST_ABCDEFGHIJ";

#define STARTUP_DELAY_MS 3000
#define KEYSTROKE_DELAY_MS 20  // Minimum reliable for V-USB

void setup() {
  DigiKeyboard.sendKeyStroke(0);
  DigiKeyboard.delay(STARTUP_DELAY_MS);
}

void loop() {
  static bool typed = false;

  if (!typed) {
    pinMode(1, OUTPUT);
    digitalWrite(1, HIGH);

    // Type as fast as V-USB allows
    for (int i = 0; i < strlen(TEST_STRING); i++) {
      DigiKeyboard.print(TEST_STRING[i]);
      DigiKeyboard.delay(KEYSTROKE_DELAY_MS);
    }

    digitalWrite(1, LOW);
    typed = true;
  }

  DigiKeyboard.delay(5000);
}
