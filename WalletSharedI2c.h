#pragma once

#include <atomic>
#include <Arduino.h>
#include <Wire.h>

namespace hexwallet {

// Wire locks individual transfers. Reserve the entire exchange, including
// buffer resizing, repeated starts and the gap between T=1 write and read.
class Wire1Lease {
 public:
  Wire1Lease() : held_(!busy_.test_and_set(std::memory_order_acquire)) {
    // Arduino frees buffers even if HAL teardown fails. A subsequent begin()
    // can otherwise report success with a started controller and null buffers.
    if (held_ && needs_end_) {
      end_bus();
      if (needs_end_) {
        held_ = false;
        release();
      }
    }
  }
  Wire1Lease(const Wire1Lease &) = delete;
  Wire1Lease &operator=(const Wire1Lease &) = delete;
  ~Wire1Lease() { if (held_) release(); }
  explicit operator bool() const { return held_; }
  void transfer_to_session() { held_ = false; }
  static void end_bus() { needs_end_ = !Wire1.end(); }
  static void release() { busy_.clear(std::memory_order_release); }

 private:
  inline static std::atomic_flag busy_ = ATOMIC_FLAG_INIT;
  inline static bool needs_end_ = false;  // accessed only under busy_
  bool held_;
};

inline bool hold_iso7816_reset(uint8_t pin) {
  pinMode(pin, OUTPUT);
  digitalWrite(pin, LOW);
  delayMicroseconds(10);
  if (digitalRead(pin) == LOW) return true;
  pinMode(pin, INPUT_PULLDOWN);
  return false;
}

}  // namespace hexwallet
