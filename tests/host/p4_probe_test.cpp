// Run the SRAM program with virtual GPIO pads and USB FIFO. Only the ROM
// entry trampoline and hardware accessors are replaced.
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include "WalletBoardPins.h"

namespace {
constexpr int SOC_RTCIO_PIN_COUNT = 16, RTCIO_LL_FUNC_DIGITAL = 0, PIN_FUNC_GPIO = 1, SIG_GPIO_OUT_IDX = 2;
struct Pin { bool input, output, high, up, down; };
struct Pads {
  struct { uint32_t val; } out;
  struct { bool out_inv_sel; } func_out_sel_cfg[64];
  Pin pins[64];
} GPIO{};
struct gpio_io_config_t {
  bool oe, oe_ctrl_by_periph, oe_inv, ie, od;
  int fun_sel, sig_out;
};
// The freestanding ROM entry never returns. Stop at the next input request
// after a complete report, without C++ exceptions crossing the C entry point.
std::jmp_buf stop_probe;
struct Simulation {
  unsigned us = 0, busy_until = 0, clocks = 0, selects = 0, nfc_clocks = 0;
  int stuck = -1;
  bool forced = false, open_busy = false, ignore_reset = false;
  uint8_t request = 0, command = 0;
  std::string result;
  std::vector<uint8_t> commands;
} sim;

#define CHECK(condition) do { if (!(condition)) { \
  std::fprintf(stderr, "probe check failed on line %d: %s\n%s\n", __LINE__, #condition, sim.result.c_str()); \
  std::exit(1); \
} } while (0)

void ets_delay_us(uint32_t us) {
  sim.us += us;
  CHECK(sim.us < 4000000);
}
void rtcio_ll_function_select(unsigned, int) {}
void gpio_ll_func_sel(Pads *, unsigned, int) {}
void gpio_matrix_out(unsigned, int, bool, bool) {}
void gpio_ll_set_output_enable_ctrl(Pads *, unsigned, bool, bool) {}
void gpio_ll_od_disable(Pads *, unsigned) {}
bool gpio_ll_is_digital_io_hold(Pads *, unsigned) { return false; }
void gpio_ll_input_enable(Pads *p, unsigned i) { p->pins[i].input = true; }
void gpio_ll_output_enable(Pads *p, unsigned i) { p->pins[i].output = true; }
void gpio_ll_output_disable(Pads *p, unsigned i) { p->pins[i].output = false; }
void gpio_ll_pullup_en(Pads *p, unsigned i) { p->pins[i].up = true; }
void gpio_ll_pullup_dis(Pads *p, unsigned i) { p->pins[i].up = false; }
void gpio_ll_pulldown_en(Pads *p, unsigned i) { p->pins[i].down = true; }
void gpio_ll_pulldown_dis(Pads *p, unsigned i) { p->pins[i].down = false; }
void gpio_ll_get_io_config(Pads *p, unsigned i, gpio_io_config_t *cfg) {
  *cfg = {p->pins[i].output, false, false, p->pins[i].input, false, PIN_FUNC_GPIO, SIG_GPIO_OUT_IDX};
}
bool gpio_ll_get_level(Pads *p, unsigned i) {
  const Pin &pin = p->pins[i];
  CHECK(pin.input);
  if (int(i) == sim.stuck) return sim.forced;
  if (i == 18 && !sim.open_busy) return (sim.us < sim.busy_until) == bool(HEXWALLET_EPD_BUSY_ACTIVE_LEVEL);
  if (i == 30 && sim.us >= 40000 && sim.us < 50000) return false; // bounce
  constexpr unsigned keys[] = {30, 31, 32, 33, 35};
  for (unsigned k = 0; k < 5; ++k) {
    const unsigned start = 60000 + k * 80000;
    if (i == keys[k] && sim.us >= start && sim.us < start + 40000) return false;
  }
  return pin.output ? pin.high : pin.up;
}
void gpio_ll_set_level(Pads *p, unsigned i, bool high) {
  auto &pin = p->pins[i];
  if (i == 16 && !high) {
    ++sim.selects;
    sim.command = 0;
    sim.clocks = 0;
  }
  if (i == 7 && high && !pin.high) {
    if (!gpio_ll_get_level(p, 13)) ++sim.nfc_clocks;
    if (!gpio_ll_get_level(p, 16)) {
      CHECK(gpio_ll_get_level(p, 13) && !gpio_ll_get_level(p, 15));
      sim.command = uint8_t((sim.command << 1) | gpio_ll_get_level(p, 8));
      if (++sim.clocks == 8) {
        sim.commands.push_back(sim.command);
        if (sim.command == 0x12 && !sim.ignore_reset) sim.busy_until = sim.us + 3000;
      }
    }
  }
  pin.high = high;
  if (i < 32) {
    if (high) p->out.val |= 1u << i;
    else p->out.val &= ~(1u << i);
  }
}
void usb_serial_jtag_ll_read_rxfifo(uint8_t *out, int) {
  if (sim.request) { *out = sim.request; sim.request = 0; }
  else if (sim.result.find("END RAM PROBE") != std::string::npos ||
           (sim.us > 470000 && sim.result.find("KEYS") == 0)) std::longjmp(stop_probe, 1);
}
bool usb_serial_jtag_ll_write_txfifo(const uint8_t *in, int) { sim.result += char(*in); return true; }
void usb_serial_jtag_ll_txfifo_flush() {}
}  // namespace

#define HEXWALLET_PROBE_HOST_TEST 1
#include "../../tools/p4_ram_probe/probe.cpp"

static void run(char mode, int stuck = -1, bool high = false, bool open = false, bool ignore = false) {
  GPIO = {};
  sim = Simulation{};
  sim.request = mode;
  sim.stuck = stuck;
  sim.forced = high;
  sim.open_busy = open;
  sim.ignore_reset = ignore;
  if (setjmp(stop_probe) == 0) probe_main();
  for (unsigned i : {7, 8, 13, 15, 16, 17, 18, 19, 34}) CHECK(!GPIO.pins[i].output);
}

int main() {
  run('k');
  const std::string prefix = "KEYS GPIO30/31/32/33/35 pressed=";
  const std::string idle = prefix + "00000\r\n";
  std::string expected = idle;
  for (const char *mask : {"10000", "01000", "00100", "00010", "00001"})
    expected += prefix + mask + "\r\n" + idle;
  CHECK(sim.result == expected);
  for (unsigned i = 0; i < 64; ++i) {
    const bool key = (i >= 30 && i <= 33) || i == 35;
    CHECK(GPIO.pins[i].input == key && GPIO.pins[i].up == key && !GPIO.pins[i].output);
  }
  run('s');
  CHECK(sim.result.find("SE_I2C_48=NACK") != std::string::npos && !sim.selects);
  for (unsigned i = 0; i < 64; ++i) CHECK(GPIO.pins[i].input == (i >= 10 && i <= 12));
  run('s', 12, true);
  CHECK(sim.result.find("ISO_RESET_STUCK_HIGH") != std::string::npos && !GPIO.pins[12].output);
  for (unsigned pin : {13, 16, 15, 34, 7, 8}) {
    run('?', pin, pin != 13 && pin != 16);
    CHECK(!sim.nfc_clocks && !sim.selects && sim.commands.empty() && !GPIO.pins[17].input);
    CHECK(sim.result.find("READBACK_FAILED") != std::string::npos);
  }
  run('?');
  CHECK(sim.nfc_clocks == 24 && sim.result.find("SPI_DIRECTION_NOT_READY") != std::string::npos);
#if defined(HEXWALLET_PROBE_NO_PANEL)
  CHECK(!sim.selects && sim.commands.empty() && sim.result.find("03ff0203") != std::string::npos);
  CHECK(sim.result.find("PANEL=SKIPPED") != std::string::npos);
  for (unsigned i : {17,18,19}) CHECK(!GPIO.pins[i].input);
#else
  CHECK(sim.result.find("03010203") != std::string::npos && sim.result.find("SWRESET_BUSY_CYCLE") != std::string::npos);
#if HEXWALLET_EPD_PROFILE == 0
  CHECK((sim.commands == std::vector<uint8_t>{0x12, 0x2f, 0x2f}));
#else
  CHECK((sim.commands == std::vector<uint8_t>{0x12}));
#endif
  for (bool high : {false, true}) {
    run('?', 17, high);
    CHECK(sim.commands.empty() && sim.result.find(high ? "RESET_STUCK_HIGH" : "RESET_STUCK_LOW") != std::string::npos);
  }
  run('?', -1, false, true);
  CHECK(sim.commands.empty() && sim.result.find("BUSY_UNSTABLE_OR_OPEN") != std::string::npos);
  run('?', -1, false, false, true);
  CHECK(sim.commands.size() == 1 && sim.result.find("NO_BUSY_EDGE") != std::string::npos);
#endif
}
