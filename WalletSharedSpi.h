#ifndef HEXWALLET_SHARED_SPI_H
#define HEXWALLET_SHARED_SPI_H

#include "WalletBoardPins.h"

#if defined(HEXWALLET_SHARED_SPI_PIN_SCK)
#include <Arduino.h>
#include <SPI.h>

namespace hexwallet {
// Load the latch while the pad is still high impedance. Enabling a default
// low output first would select a peripheral before the bus is configured.
inline void board_output_start(uint8_t pin, int level)
{
  pinMode(pin, INPUT);
  digitalWrite(pin, level);
  pinMode(pin, OUTPUT);
}

// A hard short must not leave a push-pull output driving the opposite rail.
// Retry a released select only after the weak pull-up reads high. After
// startup all access to this state is under the shared transaction lock.
inline bool board_spi_check_cs(uint8_t pin, int expected)
{
  static uint8_t released = 0;
  const uint8_t bit = pin == HEXWALLET_EPD_PIN_CS ? 1 : 2;
  if (expected == HIGH && (released & bit) && digitalRead(pin) == HIGH) {
    board_output_start(pin, HIGH);
    released &= ~bit;
  }
  if (!(released & bit) && digitalRead(pin) == expected) return true;
  if (expected == LOW) digitalWrite(pin, HIGH);
  else {
    pinMode(pin, INPUT_PULLUP);
    released |= bit;
  }
  Serial.print(pin == HEXWALLET_EPD_PIN_CS ? "ERR: EINK_CS (GPIO16)" : "ERR: SPI_NSS (GPIO13)");
  Serial.println(expected == LOW ? " did not go low" : " did not go high");
  return false;
}

// Called from the Arduino setup/loop task before either driver starts I/O.
// Later display or NFC retries must not reconfigure the other device's CS.
inline bool board_shared_spi_begin()
{
  static bool ready = false;
  static bool primed = false;
  if (!ready)
  {
    if (!primed) {
      board_output_start(HEXWALLET_EPD_PIN_CS, HIGH);
      board_output_start(HEXWALLET_NFC_PIN_CS, HIGH);
      primed = true;
    }
    const bool display_ok = board_spi_check_cs(HEXWALLET_EPD_PIN_CS, HIGH);
    const bool nfc_ok = board_spi_check_cs(HEXWALLET_NFC_PIN_CS, HIGH);
    if (!display_ok || !nfc_ok) return false;
    ready = SPI.begin(HEXWALLET_SHARED_SPI_PIN_SCK, HEXWALLET_SHARED_SPI_PIN_MISO,
                      HEXWALLET_SHARED_SPI_PIN_MOSI, -1);
  }
  return ready;
}

// Call only between beginTransaction and endTransaction, while holding the bus.
inline bool board_spi_select(uint8_t pin)
{
  const uint8_t peer = pin == HEXWALLET_EPD_PIN_CS ? HEXWALLET_NFC_PIN_CS : HEXWALLET_EPD_PIN_CS;
  if (!board_spi_check_cs(peer, HIGH) || !board_spi_check_cs(pin, HIGH)) return false;
  digitalWrite(pin, LOW);
  if (board_spi_check_cs(pin, LOW) && board_spi_check_cs(peer, HIGH)) return true;
  digitalWrite(pin, HIGH);
  return false;
}

inline bool board_spi_deselect(uint8_t pin)
{
  digitalWrite(pin, HIGH);
  const uint8_t peer = pin == HEXWALLET_EPD_PIN_CS ? HEXWALLET_NFC_PIN_CS : HEXWALLET_EPD_PIN_CS;
  return board_spi_check_cs(pin, HIGH) && board_spi_check_cs(peer, HIGH);
}

static_assert(HEXWALLET_EPD_PIN_CS != HEXWALLET_NFC_PIN_CS, "Shared SPI requires independent selects");
#if CONFIG_DISABLE_HAL_LOCKS
#error "Board 7 requires Arduino SPI transaction locks across tasks"
#endif
}
#endif
#endif
