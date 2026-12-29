#pragma once

#include <stdint.h>

namespace hexwallet {

// Accept one key per debounced release. A transient chord cancels the
// current gesture immediately, before LVGL can emit a click or long press.
class ButtonFilter {
 public:
  static constexpr uint32_t kDebounceMs = 25;

  void disarm() { *this = ButtonFilter{}; }
  bool blocked() const { return blocked_; }
  uint8_t pressed() const { return pressed_; }

  uint8_t sample(uint8_t raw, uint32_t now, bool inhibit = false) {
    if (!observed_ || raw != candidate_) {
      observed_ = true;
      candidate_ = raw;
      since_ = now;
    }
    if (raw && (inhibit || (raw & (raw - 1U)) || (gesture_ && gesture_ != raw))) {
      blocked_ = true;
      pressed_ = 0;
    }
    if (!blocked_ && raw) gesture_ = raw;
    if (uint32_t(now - since_) >= kDebounceMs) {
      if (!raw) {
        blocked_ = false;
        gesture_ = 0;
      }
      pressed_ = blocked_ ? 0 : raw;
    }
    return pressed_;
  }

 private:
  uint32_t since_ = 0;
  uint8_t candidate_ = 0, gesture_ = 0, pressed_ = 0;
  bool blocked_ = true, observed_ = false;
};

}  // namespace hexwallet
