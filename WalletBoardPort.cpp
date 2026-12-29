#include "WalletBoardPort.h"
#include "WalletSharedI2c.h"
#include "WalletBoardPins.h"
#include "WalletButtons.h"
#include "WalletSharedSpi.h"
#include "EinkFrame.h"
#include "SecureElementPort.h"
#include "WalletSecurity.h"
#if defined(ARDUINO_ARCH_ESP32) && defined(CONFIG_IDF_TARGET_ESP32P4) && defined(HEXWALLET_EPD_NATIVE_SSD1680)
#define HEXWALLET_PANEL_PPA 1
#include "P4PanelRotation.h"
#include <esp_heap_caps.h>
#endif

#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
#include "EinkPanel.h"
#include <atomic>
#include <string.h>
#if defined(ARDUINO_ARCH_ESP32)
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#endif
#endif

#include <Arduino.h>
#include <SPI.h>
#include <Wire.h>

#if HEXWALLET_ENABLE_LVGL
#include <lvgl.h>
#endif

#if defined(HEXWALLET_DISPLAY_KIND_EINK)
#if HEXWALLET_BOARD == HEXWALLET_BOARD_T_DECK_MAX
#ifndef HEXWALLET_EPD_DRIVER_HEADER
#define HEXWALLET_EPD_DRIVER_HEADER <gdeq/GxEPD2_310_GDEQ031T10.h>
#define HEXWALLET_EPD_DRIVER_CLASS GxEPD2_310_GDEQ031T10
#endif
#endif
#if defined(HEXWALLET_EPD_DRIVER_HEADER)
#if __has_include(HEXWALLET_EPD_DRIVER_HEADER)
#include HEXWALLET_EPD_DRIVER_HEADER
#define HEXWALLET_HAS_GXEPD2 1
#endif
#endif
#ifndef HEXWALLET_HAS_GXEPD2
#define HEXWALLET_HAS_GXEPD2 0
#endif
#if defined(HEXWALLET_REQUIRE_EPD_DRIVER) && !HEXWALLET_HAS_GXEPD2
#error "Required GxEPD2 panel header was not found"
#endif
#endif

namespace hexwallet
{
  namespace
  {
    bool g_display_ready = false;
    bool g_touch_ready = false;
    bool g_review_frame_pending = true;
    void *board_alloc(size_t bytes)
    {
#if defined(BOARD_HAS_PSRAM)
      if (void *p = ps_malloc(bytes))
        return p;
#endif
      return malloc(bytes);
    }

#if defined(HEXWALLET_PIN_BAT_VOLT)
    uint16_t read_battery_mv()
    {
      return static_cast<uint16_t>(analogReadMilliVolts(HEXWALLET_PIN_BAT_VOLT) * 2);
    }
#endif

#if HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3_AMOLED || HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3_AMOLED_PLUS

    struct LcdCmd
    {
      uint8_t cmd;
      uint8_t data[4];
      uint8_t len; // bit 0x80 = delay(120) after the command
    };

    static const LcdCmd kRm67162SpiInit[] = {
        {0xFE, {0x00}, 0x01}, // PAGE
        {0x36, {0x00}, 0x01}, // Scan direction control (MADCTL)
        {0x3A, {0x75}, 0x01}, // Interface pixel format: 16bpp
        {0x51, {0x00}, 0x01}, // Write display brightness
        {0x11, {0x00}, 0x81}, // Sleep out + delay(120)
        {0x29, {0x00}, 0x81}, // Display on + delay(120)
        {0x51, {0xD0}, 0x01}, // Brightness 0xD0
    };

    static void rm67162_write_command(uint8_t cmd)
    {
      digitalWrite(HEXWALLET_LCD_PIN_CS, LOW);
      SPI.beginTransaction(SPISettings(HEXWALLET_LCD_SPI_FREQ, MSBFIRST, SPI_MODE0));
      digitalWrite(HEXWALLET_LCD_PIN_DC, LOW);
      SPI.write(cmd);
      digitalWrite(HEXWALLET_LCD_PIN_DC, HIGH);
      SPI.endTransaction();
      digitalWrite(HEXWALLET_LCD_PIN_CS, HIGH);
    }

    static void rm67162_write_data(const uint8_t *data, size_t len)
    {
      digitalWrite(HEXWALLET_LCD_PIN_CS, LOW);
      SPI.beginTransaction(SPISettings(HEXWALLET_LCD_SPI_FREQ, MSBFIRST, SPI_MODE0));
      digitalWrite(HEXWALLET_LCD_PIN_DC, HIGH);
      SPI.writeBytes(data, len);
      SPI.endTransaction();
      digitalWrite(HEXWALLET_LCD_PIN_CS, HIGH);
    }

    static void rm67162_send_cmd(uint8_t cmd, const uint8_t *data, uint8_t len)
    {
      rm67162_write_command(cmd);
      if (len & 0x7F)
        rm67162_write_data(data, len & 0x7F);
      if (len & 0x80)
        delay(120);
    }

    static void rm67162_set_rotation(uint8_t rotation)
    {
      uint8_t madctl = 0x00; // RGB order
      switch (rotation)
      {
      case 1:
        madctl = 0x40 | 0x20;
        break; // MV | MX  (landscape)
      case 2:
        madctl = 0x40 | 0x80;
        break; // MX | MY
      case 3:
        madctl = 0x20 | 0x80;
        break; // MV | MY
      default:
        break;
      }
      rm67162_send_cmd(0x36, &madctl, 1);
    }

    static void rm67162_set_window(uint16_t x1, uint16_t y1, uint16_t x2, uint16_t y2)
    {
      uint8_t caset[4] = {uint8_t(x1 >> 8), uint8_t(x1), uint8_t(x2 >> 8), uint8_t(x2)};
      uint8_t paset[4] = {uint8_t(y1 >> 8), uint8_t(y1), uint8_t(y2 >> 8), uint8_t(y2)};
      rm67162_send_cmd(0x2A, caset, 4);   // column address set
      rm67162_send_cmd(0x2B, paset, 4);   // page address set
      rm67162_send_cmd(0x2C, nullptr, 0); // memory write
    }

    static void rm67162_push_pixels(uint16_t x, uint16_t y, uint16_t w, uint16_t h,
                                    const uint8_t *pixels)
    {
      rm67162_set_window(x, y, uint16_t(x + w - 1), uint16_t(y + h - 1));
      digitalWrite(HEXWALLET_LCD_PIN_CS, LOW);
      SPI.beginTransaction(SPISettings(HEXWALLET_LCD_SPI_FREQ, MSBFIRST, SPI_MODE0));
      digitalWrite(HEXWALLET_LCD_PIN_DC, HIGH);
      SPI.writeBytes(pixels, size_t(w) * h * 2);
      SPI.endTransaction();
      digitalWrite(HEXWALLET_LCD_PIN_CS, HIGH);
    }

    static bool rm67162_init()
    {
#if defined(HEXWALLET_PIN_LED)
      pinMode(HEXWALLET_PIN_LED, OUTPUT);
      digitalWrite(HEXWALLET_PIN_LED, HIGH);
#endif

      pinMode(HEXWALLET_LCD_PIN_CS, OUTPUT);
      pinMode(HEXWALLET_LCD_PIN_RST, OUTPUT);
      digitalWrite(HEXWALLET_LCD_PIN_RST, LOW);
      delay(300);
      digitalWrite(HEXWALLET_LCD_PIN_RST, HIGH);
      delay(200);

      SPI.begin(HEXWALLET_LCD_PIN_SCK, -1, HEXWALLET_LCD_PIN_MOSI, HEXWALLET_LCD_PIN_CS);
      SPI.setFrequency(HEXWALLET_LCD_SPI_FREQ);
      pinMode(HEXWALLET_LCD_PIN_DC, OUTPUT);

      for (int pass = 0; pass < 3; ++pass)
      {
        for (size_t i = 0; i < sizeof(kRm67162SpiInit) / sizeof(kRm67162SpiInit[0]); ++i)
        {
          rm67162_send_cmd(kRm67162SpiInit[i].cmd, kRm67162SpiInit[i].data,
                           kRm67162SpiInit[i].len);
        }
      }
      rm67162_set_rotation(0); // portrait: matches the 240 x 536 LVGL/touch coordinates
      return true;
    }

#elif HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3

#include <soc/soc.h>
#include <soc/gpio_reg.h>

    static inline void gpio_fast_set(uint8_t pin)
    {
      if (pin < 32)
      {
        REG_WRITE(GPIO_OUT_W1TS_REG, (1UL << pin));
      }
      else
      {
        REG_WRITE(GPIO_OUT1_W1TS_REG, (1UL << (pin - 32)));
      }
    }
    static inline void gpio_fast_clr(uint8_t pin)
    {
      if (pin < 32)
      {
        REG_WRITE(GPIO_OUT_W1TC_REG, (1UL << pin));
      }
      else
      {
        REG_WRITE(GPIO_OUT1_W1TC_REG, (1UL << (pin - 32)));
      }
    }

    static const uint8_t kStDataPins[8] = {
        HEXWALLET_LCD_PIN_D0,
        HEXWALLET_LCD_PIN_D1,
        HEXWALLET_LCD_PIN_D2,
        HEXWALLET_LCD_PIN_D3,
        HEXWALLET_LCD_PIN_D4,
        HEXWALLET_LCD_PIN_D5,
        HEXWALLET_LCD_PIN_D6,
        HEXWALLET_LCD_PIN_D7,
    };

    static uint64_t s_st_set_pat[256];
    static uint64_t s_st_clr_pat[256];

    static void st_write_byte(uint8_t b)
    {
      REG_WRITE(GPIO_OUT_W1TS_REG, uint32_t(s_st_set_pat[b]));
      REG_WRITE(GPIO_OUT1_W1TS_REG, uint32_t(s_st_set_pat[b] >> 32));
      REG_WRITE(GPIO_OUT_W1TC_REG, uint32_t(s_st_clr_pat[b]));
      REG_WRITE(GPIO_OUT1_W1TC_REG, uint32_t(s_st_clr_pat[b] >> 32));
      gpio_fast_clr(HEXWALLET_LCD_PIN_WR);
      __asm__ __volatile__("nop");
      gpio_fast_set(HEXWALLET_LCD_PIN_WR);
    }

    static void st_write_cmd(uint8_t cmd)
    {
      gpio_fast_clr(HEXWALLET_LCD_PIN_CS);
      gpio_fast_clr(HEXWALLET_LCD_PIN_DC); // command phase
      st_write_byte(cmd);
      gpio_fast_set(HEXWALLET_LCD_PIN_CS);
    }

    static void st_write_data(const uint8_t *data, size_t len)
    {
      gpio_fast_clr(HEXWALLET_LCD_PIN_CS);
      gpio_fast_set(HEXWALLET_LCD_PIN_DC); // data phase
      for (size_t i = 0; i < len; ++i)
        st_write_byte(data[i]);
      gpio_fast_set(HEXWALLET_LCD_PIN_CS);
    }

    static void st_write_cmd_data(uint8_t cmd, const uint8_t *data, size_t len)
    {
      st_write_cmd(cmd);
      if (len)
        st_write_data(data, len);
    }

    struct StCmd
    {
      uint8_t cmd;
      uint8_t data[14];
      uint8_t len; // 0x80 = delay(120) after
    };

    // Official LilyGO T-Display-S3 ST7789 init (lcd_st7789v in tft.ino).
    static const StCmd kSt7789Init[] = {
        {0x11, {0}, 0x80},
        {0x3A, {0x05}, 1},
        {0xB2, {0x0B, 0x0B, 0x00, 0x33, 0x33}, 5},
        {0xB7, {0x75}, 1},
        {0xBB, {0x28}, 1},
        {0xC0, {0x2C}, 1},
        {0xC2, {0x01}, 1},
        {0xC3, {0x1F}, 1},
        {0xC6, {0x13}, 1},
        {0xD0, {0xA7}, 1},
        {0xD0, {0xA4, 0xA1}, 2},
        {0xD6, {0xA1}, 1},
        {0xE0, {0xF0, 0x05, 0x0A, 0x06, 0x06, 0x03, 0x2B, 0x32, 0x43, 0x36, 0x11, 0x10, 0x2B, 0x32}, 14},
        {0xE1, {0xF0, 0x08, 0x0C, 0x0B, 0x09, 0x24, 0x2B, 0x22, 0x43, 0x38, 0x15, 0x16, 0x2F, 0x37}, 14},
    };

    static void st_set_window(uint16_t x1, uint16_t y1, uint16_t x2, uint16_t y2)
    {
      // +35 CGRAM offset for the 170-column visible area of the 240-wide panel.
      const uint16_t ox = 35;
      uint8_t caset[4] = {uint8_t((ox + x1) >> 8), uint8_t(ox + x1),
                          uint8_t((ox + x2) >> 8), uint8_t(ox + x2)};
      uint8_t paset[4] = {uint8_t(y1 >> 8), uint8_t(y1), uint8_t(y2 >> 8), uint8_t(y2)};
      st_write_cmd_data(0x2A, caset, 4);
      st_write_cmd_data(0x2B, paset, 4);
      st_write_cmd(0x2C);
    }

    static void st_push_pixels(uint16_t x, uint16_t y, uint16_t w, uint16_t h,
                               const uint8_t *pixels)
    {
      st_set_window(x, y, uint16_t(x + w - 1), uint16_t(y + h - 1));
      gpio_fast_clr(HEXWALLET_LCD_PIN_CS);
      gpio_fast_set(HEXWALLET_LCD_PIN_DC);
      const size_t total = size_t(w) * h * 2;
      for (size_t i = 0; i < total; ++i)
        st_write_byte(pixels[i]);
      gpio_fast_set(HEXWALLET_LCD_PIN_CS);
    }

    static bool st7789_init()
    {
      // Power rail and reset.
      pinMode(HEXWALLET_LCD_PIN_RST, OUTPUT);
      pinMode(HEXWALLET_LCD_PIN_CS, OUTPUT);
      pinMode(HEXWALLET_LCD_PIN_DC, OUTPUT);
      pinMode(HEXWALLET_LCD_PIN_WR, OUTPUT);
      pinMode(HEXWALLET_LCD_PIN_RD, OUTPUT);
      pinMode(HEXWALLET_LCD_PIN_BL, OUTPUT);
      for (int i = 0; i < 8; ++i)
        pinMode(kStDataPins[i], OUTPUT);
      digitalWrite(HEXWALLET_LCD_PIN_RD, HIGH); // read strobe idle
      digitalWrite(HEXWALLET_LCD_PIN_WR, HIGH);
      digitalWrite(HEXWALLET_LCD_PIN_CS, HIGH);
      digitalWrite(HEXWALLET_LCD_PIN_BL, HIGH);
#if defined(HEXWALLET_PIN_POWER_ON)
      pinMode(HEXWALLET_PIN_POWER_ON, OUTPUT);
      digitalWrite(HEXWALLET_PIN_POWER_ON, HIGH);
#endif

      // Precompute the byte->bus pattern lookup tables.
      for (int b = 0; b < 256; ++b)
      {
        uint64_t set = 0, clr = 0;
        for (int i = 0; i < 8; ++i)
        {
          if (b & (1 << i))
            set |= (uint64_t(1) << kStDataPins[i]);
          else
            clr |= (uint64_t(1) << kStDataPins[i]);
        }
        s_st_set_pat[b] = set;
        s_st_clr_pat[b] = clr;
      }

      // Hardware reset.
      digitalWrite(HEXWALLET_LCD_PIN_RST, HIGH);
      delay(20);
      digitalWrite(HEXWALLET_LCD_PIN_RST, LOW);
      delay(20);
      digitalWrite(HEXWALLET_LCD_PIN_RST, HIGH);
      delay(120);

      for (size_t i = 0; i < sizeof(kSt7789Init) / sizeof(kSt7789Init[0]); ++i)
      {
        const StCmd &c = kSt7789Init[i];
        st_write_cmd_data(c.cmd, c.data, c.len & 0x7F);
        if (c.len & 0x80)
          delay(120);
      }
      // Portrait, RGB order, no mirror. (Inversion is enabled on this panel.)
      static const uint8_t kMadctl = 0x00;
      st_write_cmd_data(0x36, &kMadctl, 1);
      static const uint8_t kColmod = 0x05; // 16bpp
      st_write_cmd_data(0x3A, &kColmod, 1);
      st_write_cmd(0x21); // display inversion on
      st_write_cmd(0x29); // display on
      delay(120);
      return true;
    }

#elif defined(HEXWALLET_HAS_DISPLAY) && defined(HEXWALLET_DISPLAY_KIND_EINK)

#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
    static bool s_epd_pins_active = false;

    static void epd_write_bytes(const uint8_t *bytes, size_t size)
    {
      // Arduino-ESP32 3.3.13 spiWriteNL reads ceil(length / 4) words.
      // Supply aligned storage for the last word but clock only real bytes.
      uint32_t words[16];
      while (size != 0) {
        const size_t count = size < sizeof(words) ? size : sizeof(words);
        words[(count - 1) / sizeof(uint32_t)] = 0;
        memcpy(words, bytes, count);
        SPI.writeBytes(reinterpret_cast<const uint8_t *>(words), count);
        bytes += count;
        size -= count;
      }
    }

    static inline void epd_control_delay()
    {
#if HEXWALLET_EPD_PROFILE == 3 || HEXWALLET_EPD_PROFILE == 4
      // HINK A/0 section 10: D/C setup and hold >= 150 ns, CS >= 120/60 ns.
      delayMicroseconds(1);
#endif
    }

    static bool epd_write_selected(bool is_data, const uint8_t *bytes, size_t size)
    {
      if (!s_epd_pins_active || !bytes || !size) return false;
      if (digitalRead(HEXWALLET_EPD_PIN_RST) != HIGH) {
        pinMode(HEXWALLET_EPD_PIN_RST, INPUT);
        return false;
      }
      if (digitalRead(HEXWALLET_EPD_PIN_BUSY) == HEXWALLET_EPD_BUSY_ACTIVE_LEVEL) return false;
      digitalWrite(HEXWALLET_EPD_PIN_DC, is_data ? HIGH : LOW);
      epd_control_delay();
      if (digitalRead(HEXWALLET_EPD_PIN_DC) != (is_data ? HIGH : LOW)) {
        pinMode(HEXWALLET_EPD_PIN_DC, INPUT);
        return false;
      }
      if (!board_spi_select(HEXWALLET_EPD_PIN_CS)) return false;
      epd_control_delay();
      if (is_data) epd_write_bytes(bytes, size);
      else SPI.transfer(bytes[0]);
      epd_control_delay();
      const bool released = board_spi_deselect(HEXWALLET_EPD_PIN_CS);
      epd_control_delay();
      return released;
    }

    static bool epd_write_command(void *, uint8_t command, const uint8_t *data,
                                  size_t size)
    {
      SPI.beginTransaction(SPISettings(HEXWALLET_EPD_SPI_FREQ, MSBFIRST, SPI_MODE0));
      const bool ok = epd_write_selected(false, &command, 1) &&
                      (size == 0 || epd_write_selected(true, data, size));
      SPI.endTransaction();
      return ok;
    }

    static bool epd_set_reset(void *, bool asserted)
    {
      const int expected = asserted ? LOW : HIGH;
      digitalWrite(HEXWALLET_EPD_PIN_RST, expected);
      // Limit contention if RES# is shorted. Pulse timing is owned by EinkPanel.
      delayMicroseconds(10);
      if (digitalRead(HEXWALLET_EPD_PIN_RST) == expected)
        return true;
      pinMode(HEXWALLET_EPD_PIN_RST, INPUT);
      Serial.println(asserted ? "ERR: e-paper RESET stuck high (GPIO17, FPC pin 10)"
                              : "ERR: e-paper RESET stuck low (GPIO17, FPC pin 10)");
      return false;
    }

    static bool epd_busy(void *)
    {
      return digitalRead(HEXWALLET_EPD_PIN_BUSY) == HEXWALLET_EPD_BUSY_ACTIVE_LEVEL;
    }

    static bool epd_write_data(void *, const uint8_t *data, size_t size)
    {
      SPI.beginTransaction(SPISettings(HEXWALLET_EPD_SPI_FREQ, MSBFIRST, SPI_MODE0));
      const bool ok = epd_write_selected(true, data, size);
      SPI.endTransaction();
      return ok;
    }

    static void epd_delay(void *, uint32_t milliseconds) { delay(milliseconds); }

    static const EinkBus kEpdBus = {nullptr, epd_write_command, epd_set_reset,
                                    epd_busy, epd_delay, epd_write_data,
                                    [](void *) -> uint32_t { return millis(); }};
    static EinkPanel s_epd_native;

    static void epd_release_controls()
    {
      if (!s_epd_pins_active) return;
      pinMode(HEXWALLET_EPD_PIN_RST, INPUT);
      pinMode(HEXWALLET_EPD_PIN_DC, INPUT);
      s_epd_pins_active = false;
    }
#if defined(HEXWALLET_EPD_COLORS) && HEXWALLET_EPD_COLORS >= 4
    constexpr EinkColorMode kEpdColorMode = EinkColorMode::FourColor;
    constexpr uint8_t kEpdConvertDepth = 4;
#else
    constexpr EinkColorMode kEpdColorMode = EinkColorMode::Mono;
    constexpr uint8_t kEpdConvertDepth = 1;
#endif

    static bool epd_native_init()
    {
      if (!board_shared_spi_begin()) return false;
      s_epd_pins_active = true;
      board_output_start(HEXWALLET_EPD_PIN_DC, HIGH);
      if (digitalRead(HEXWALLET_EPD_PIN_DC) != HIGH) {
        epd_release_controls();
        return false;
      }
      // An open BUSY wire must inhibit commands, even before the first frame.
      pinMode(HEXWALLET_EPD_PIN_BUSY, HEXWALLET_EPD_BUSY_ACTIVE_LEVEL ? INPUT_PULLUP : INPUT_PULLDOWN);
      EinkPanelConfig config = {};
      config.width = HEXWALLET_EPD_WIDTH;
      config.height = HEXWALLET_EPD_HEIGHT;
      config.color = kEpdColorMode;
#if HEXWALLET_EPD_PROFILE == 3 || HEXWALLET_EPD_PROFILE == 4
      config.controller = EinkController::HinkE029A01;
#if HEXWALLET_EPD_PROFILE == 4
      Serial.println("INFO: E029A01N16C355, HINK A/0 sequence, 2 MHz, full refresh only (25 C OTP)");
#else
      Serial.println("INFO: HINK-E029A01, 2 MHz, mono full refresh (25 C OTP)");
#endif
#endif
      Serial.println(HEXWALLET_EPD_BUSY_ACTIVE_LEVEL ? "INFO: e-paper BUSY active high"
                                                   : "INFO: e-paper BUSY active low");
#if HEXWALLET_EPD_PROFILE == 1
      config.controller = EinkController::Ssd1683;
#if defined(HEXWALLET_EPD_COLOR_INIT)
      static const EinkInitCommand kEpdColorInit[] = HEXWALLET_EPD_COLOR_INIT;
      config.color_init = kEpdColorInit;
      config.color_init_count = sizeof(kEpdColorInit) / sizeof(kEpdColorInit[0]);
#endif
#endif
      if (kEpdColorMode == EinkColorMode::Mono)
      {
#if defined(HEXWALLET_EPD_PARTIAL_LUT)
        config.partial_lut = HEXWALLET_EPD_PARTIAL_LUT;
        config.partial_lut_size = sizeof(HEXWALLET_EPD_PARTIAL_LUT);
#endif
      }
      config.full_timeout_ms = 45000;
      config.partial_timeout_ms = 4000;
      config.partial_budget = 8;
      // begin_panel() checks high immediately. Keep serial logging and
      // configuration work out of the interval before that first check.
      board_output_start(HEXWALLET_EPD_PIN_RST, HIGH);
      const bool ready = s_epd_native.begin(kEpdBus, config);
      if (!ready) {
        epd_release_controls();
        if (s_epd_native.stats().busy_timeouts)
          Serial.println("ERR: e-paper BUSY held active during init (GPIO18, FPC pin 9)");
      }
      return ready;
    }

#else

#if HEXWALLET_HAS_GXEPD2
#if defined(HEXWALLET_EPD_DRIVER_CLASS)
    // LVGL owns the framebuffer; the panel class avoids an unused GFX framebuffer.
    class WalletEpd : public HEXWALLET_EPD_DRIVER_CLASS
    {
    public:
      using HEXWALLET_EPD_DRIVER_CLASS::HEXWALLET_EPD_DRIVER_CLASS;
      bool busy() const { return _busy < 0 || digitalRead(_busy) == _busy_level; }
    };
    static WalletEpd s_epd(HEXWALLET_EPD_PIN_CS, HEXWALLET_EPD_PIN_DC,
                           HEXWALLET_EPD_PIN_RST, HEXWALLET_EPD_PIN_BUSY);
    static_assert(HEXWALLET_EPD_DRIVER_CLASS::WIDTH == HEXWALLET_EPD_WIDTH &&
                      HEXWALLET_EPD_DRIVER_CLASS::HEIGHT == HEXWALLET_EPD_HEIGHT,
                  "Configured EPD dimensions must match the panel driver");
#endif
#endif

#endif

#endif

//  CST816S capacitive touch (I2C 0x15) - AMOLED Touch / T-Display S3 Touch
#if defined(HEXWALLET_TOUCH_CST816S)

    static int16_t s_touch_x = 0;
    static int16_t s_touch_y = 0;
    static bool s_touch_pressed = false;

    static bool cst816s_probe()
    {
      Wire.begin(HEXWALLET_PIN_TOUCH_SDA, HEXWALLET_PIN_TOUCH_SCL);
      Wire.beginTransmission(0x15);
      return Wire.endTransmission() == 0;
    }

    static void cst816s_read()
    {
      s_touch_pressed = false;
      Wire.beginTransmission(0x15);
      Wire.write(0x01); // touch data starts at register 0x01
      if (Wire.endTransmission(false) != 0)
        return;
      uint8_t buf[6] = {0};
      if (Wire.requestFrom(static_cast<uint8_t>(0x15), static_cast<uint8_t>(6)) != 6)
        return;
      for (int i = 0; i < 6; ++i)
      {
        const int value = Wire.read();
        if (value < 0) return;
        buf[i] = static_cast<uint8_t>(value);
      }
      const uint8_t fingers = buf[1];
      if (fingers != 1)
        return;
      const int16_t x = static_cast<int16_t>(((buf[2] & 0x0F) << 8) | buf[3]);
      const int16_t y = static_cast<int16_t>(((buf[4] & 0x0F) << 8) | buf[5]);
      if (x >= HEXWALLET_LCD_WIDTH || y >= HEXWALLET_LCD_HEIGHT) return;
      s_touch_x = x;
      s_touch_y = y;
      s_touch_pressed = true;
    }

#endif // HEXWALLET_TOUCH_CST816S

//  LVGL glue (LVGL 9.5 API: lv_display_t / lv_indev_t)
#if HEXWALLET_ENABLE_LVGL
    static uint8_t *g_draw_buf = nullptr;
    static size_t g_draw_bytes = 0;
    static lv_display_t *g_display = nullptr;
    static lv_indev_t *g_keypad = nullptr;
    static lv_indev_t *g_touch = nullptr;
    static lv_group_t *g_key_group = nullptr;

    static uint32_t display_tick() { return static_cast<uint32_t>(millis()); }

#if defined(HEXWALLET_DISPLAY_KIND_COLOR)
    static void color_flush_cb(lv_display_t *disp, const lv_area_t *area, uint8_t *px_map)
    {
#if HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3_AMOLED || HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3_AMOLED_PLUS
      rm67162_push_pixels(area->x1, area->y1, uint16_t(area->x2 - area->x1 + 1),
                          uint16_t(area->y2 - area->y1 + 1), px_map);
#elif HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3
      st_push_pixels(area->x1, area->y1, uint16_t(area->x2 - area->x1 + 1),
                     uint16_t(area->y2 - area->y1 + 1), px_map);
#endif
      if (lv_display_flush_is_last(disp))
        g_review_frame_pending = false;
      lv_display_flush_ready(disp);
    }
#endif

#if defined(HEXWALLET_DISPLAY_KIND_EINK)
    static uint8_t *s_eink_bw = nullptr;
    static bool s_eink_dirty = false;
    static uint32_t s_eink_dirty_ms = 0;
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
    static uint8_t *s_last_frame = nullptr;
    static bool s_have_frame = false;
    static bool s_supports_partial = false;
    static EinkDamage s_mono_damage;
    static uint32_t s_last_panel_update_ms = 0;
    constexpr uint32_t kPanelIdleSleepMs = 30000;
    enum class PanelJob { Idle, Running, Complete, Sleeping, Slept, Failed };
    static std::atomic<PanelJob> s_panel_job{PanelJob::Idle};
    static EinkRect s_panel_window;
    static bool s_panel_partial, s_panel_frame_current;
    static bool s_frame_packed = false;

    static void put_panel_to_sleep()
    {
      const bool ok = s_epd_native.sleep() == EinkRefreshResult::Ok;
      if (!ok) Serial.println("ERR: e-paper sleep failed");
      s_panel_job.store(ok ? PanelJob::Slept : PanelJob::Failed, std::memory_order_release);
    }

    static void refresh_panel_frame()
    {
      const size_t size = s_epd_native.frame_bytes();
      const auto result = !s_epd_native.wake() ? s_epd_native.last_error() :
          s_panel_partial ? s_epd_native.partial_refresh(s_eink_bw, size, s_panel_window)
                          : s_epd_native.full_refresh(s_eink_bw, size);
      if (result == EinkRefreshResult::BusyNotAsserted)
        Serial.println("ERR: e-paper BUSY did not assert after refresh");
      else if (result == EinkRefreshResult::BusyTimeout)
        Serial.println("ERR: e-paper BUSY did not return to idle");
      else if (result != EinkRefreshResult::Ok)
        Serial.println("ERR: e-paper frame transfer or wake failed");
      else if (s_epd_native.stats().full_refreshes == 1 && s_epd_native.stats().partial_refreshes == 0)
        Serial.println("INFO: e-paper first refresh completed");
      s_panel_job.store(result == EinkRefreshResult::Ok ? PanelJob::Complete : PanelJob::Failed, std::memory_order_release);
    }

#if defined(ARDUINO_ARCH_ESP32)
    static TaskHandle_t s_panel_task = nullptr;
    static void panel_task(void *)
    {
      for (;;)
      {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        const auto job = s_panel_job.load(std::memory_order_acquire);
        if (job == PanelJob::Running) refresh_panel_frame();
        else if (job == PanelJob::Sleeping) put_panel_to_sleep();
      }
    }
#elif defined(HEXWALLET_SHARED_SPI_TEST)
    static bool s_test_defer_refresh = false;
#endif

    static void collect_panel_frame(PanelJob job)
    {
      if (job == PanelJob::Failed) {
        epd_release_controls();
        g_display_ready = false;
        g_review_frame_pending = true;
      }
      else if (job == PanelJob::Complete)
      {
        memcpy(s_last_frame, s_eink_bw, s_epd_native.frame_bytes());
        s_have_frame = true;
        s_last_panel_update_ms = millis();
        if (s_panel_frame_current) g_review_frame_pending = false;
      }
      s_panel_job.store(PanelJob::Idle, std::memory_order_relaxed);
    }
#endif

#if !defined(HEXWALLET_EPD_NATIVE_SSD1680)
    constexpr uint8_t kEpdConvertDepth = 1;
#endif
    static void eink_convert_frame(const uint8_t *frame16, uint16_t w, uint16_t h)
    {
      eink_convert_rgb565(frame16, w, h, kEpdConvertDepth,
                          false,
                          s_eink_bw, eink_frame_size(w, h, kEpdConvertDepth));
    }

    static void eink_service()
    {
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
      const PanelJob job = s_panel_job.load(std::memory_order_acquire);
      if (job == PanelJob::Running || job == PanelJob::Sleeping) return;
      if (job != PanelJob::Idle)
      {
        collect_panel_frame(job);
        if (!g_display_ready) return;
      }
      if (!s_eink_dirty && s_have_frame && !s_epd_native.sleeping() &&
          millis() - s_last_panel_update_ms >= kPanelIdleSleepMs) {
        s_panel_job.store(PanelJob::Sleeping, std::memory_order_release);
#if defined(ARDUINO_ARCH_ESP32)
        xTaskNotifyGive(s_panel_task);
#else
        put_panel_to_sleep();
        collect_panel_frame(s_panel_job.load(std::memory_order_acquire));
#endif
        return;
      }
#endif
      if (!s_eink_dirty) return;
      if (
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
          s_epd_native.stats().full_refreshes != 0 &&
#endif
          millis() - s_eink_dirty_ms < 120U)
        return;
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
      if (s_eink_bw == nullptr || g_draw_buf == nullptr)
        return;
      const auto width = board_display_width(), height = board_display_height();
      if (!s_frame_packed) {
        const bool diff_mono = s_have_frame && kEpdColorMode == EinkColorMode::Mono;
        const EinkRect dirty = diff_mono ? s_mono_damage.bounds() : EinkRect{0, 0, width, height};
        bool rotated = false;
#if HEXWALLET_PANEL_PPA
        if (kEpdConvertDepth == 1) rotated = p4_panel_rotate_mono(g_draw_buf, dirty, s_eink_bw);
#endif
        if (!rotated && !eink_pack_landscape(g_draw_buf, width, height, dirty, kEpdConvertDepth,
                                             s_eink_bw, s_epd_native.frame_bytes())) {
          epd_release_controls();
          g_display_ready = false;
          return;
        }
        s_mono_damage.reset(width, height);
        s_panel_window = diff_mono ? eink_mono_changes(s_last_frame, s_eink_bw)
                                   : EinkRect{0, 0, HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT};
        if (!s_panel_window.width || (s_have_frame && !diff_mono &&
            !memcmp(s_last_frame, s_eink_bw, s_epd_native.frame_bytes()))) {
          s_eink_dirty = false;
          g_review_frame_pending = false;
          return;
        }
        s_frame_packed = true;
      }
      if (s_have_frame && uint32_t(millis() - s_last_panel_update_ms) < ui_policy().eink_min_refresh_ms)
        return;
      s_frame_packed = false;
      s_eink_dirty = false;
      s_panel_partial = s_epd_native.partial_supported() &&
          uint32_t(s_panel_window.width) * s_panel_window.height * 100 < uint32_t(kEink29Width) * kEink29Height * 60;
      s_panel_frame_current = true;
      s_panel_job.store(PanelJob::Running, std::memory_order_release);
#if defined(ARDUINO_ARCH_ESP32)
      xTaskNotifyGive(s_panel_task);
#else
#if defined(HEXWALLET_SHARED_SPI_TEST)
      if (s_test_defer_refresh) return;
#endif
      refresh_panel_frame();
      collect_panel_frame(s_panel_job.load(std::memory_order_acquire));
#endif
#elif HEXWALLET_HAS_GXEPD2 && defined(HEXWALLET_EPD_DRIVER_CLASS)
      s_eink_dirty = false;
      if (s_eink_bw == nullptr || g_draw_buf == nullptr)
        return;
      eink_convert_frame(g_draw_buf, HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT);
      s_epd.writeImageForFullRefresh(s_eink_bw, 0, 0,
                                     HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT, true, false, false);
      s_epd.refresh(false);
      s_epd.powerOff();
      if (s_epd.busy())
      {
        g_display_ready = false;
        return;
      }
      g_review_frame_pending = false;
#endif
    }

    static void eink_flush_cb(lv_display_t *disp, const lv_area_t *area, uint8_t *px_map)
    {
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
      s_frame_packed = false;
      s_panel_frame_current = false;
      if (kEpdColorMode == EinkColorMode::Mono)
        s_mono_damage.add({uint16_t(area->x1), uint16_t(area->y1), uint16_t(area->x2 - area->x1 + 1),
                           uint16_t(area->y2 - area->y1 + 1)});
#endif
      g_review_frame_pending = true;
      (void)area;
      (void)px_map;
      if (lv_display_flush_is_last(disp) && !s_eink_dirty)
      {
        s_eink_dirty = true;
        s_eink_dirty_ms = millis();
      }
      lv_display_flush_ready(disp);
    }
#endif // eink

#if defined(HEXWALLET_TOUCH_CST816S)
    static void touch_read_cb(lv_indev_t *indev, lv_indev_data_t *data)
    {
      (void)indev;
      cst816s_read();
      data->point.x = s_touch_x;
      data->point.y = s_touch_y;
      data->state = s_touch_pressed ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
    }
#endif

// ---------------------------------------------------------------------------
//  Physical buttons as a keypad input device
//
// A board without a touch controller still has to approve or reject a
// transaction, and to poke the companion. Four buttons map to
// prev / next / enter / escape, which is everything LVGL group navigation
// needs. Debounced here: a bouncing contact must never count as a second press
// on an APPROVE button.
// ---------------------------------------------------------------------------
#if defined(HEXWALLET_PIN_BUTTON_1) && (HEXWALLET_PIN_BUTTON_1 >= 0)

    static ButtonFilter button_input;
    static uint32_t held_key = LV_KEY_ENTER;

    static uint8_t button_mask()
    {
      uint8_t mask = 0;
      if (digitalRead(HEXWALLET_PIN_BUTTON_1) == LOW)
        mask |= 0x01;
#if defined(HEXWALLET_PIN_BUTTON_2)
      if (digitalRead(HEXWALLET_PIN_BUTTON_2) == LOW)
        mask |= 0x02;
#endif
#if defined(HEXWALLET_PIN_BUTTON_3)
      if (digitalRead(HEXWALLET_PIN_BUTTON_3) == LOW)
        mask |= 0x04;
#endif
#if defined(HEXWALLET_PIN_BUTTON_4)
      if (digitalRead(HEXWALLET_PIN_BUTTON_4) == LOW)
        mask |= 0x08;
#endif
      return mask;
    }

    static uint32_t button_key(uint8_t mask)
    {
#if HEXWALLET_BOARD == HEXWALLET_BOARD_ESP32P4_EINK
      // Looking at the bottom-side keys with the panel on the left: SW4..SW1 nets.
      switch (mask) {
        case 8: return LV_KEY_ENTER;
        case 4: return LV_KEY_PREV;
        case 2: return LV_KEY_NEXT;
        default: return LV_KEY_ESC;
      }
#else
      if ((mask & 0x01) != 0)
        return LV_KEY_PREV;
      if ((mask & 0x02) != 0)
        return LV_KEY_NEXT;
      if ((mask & 0x04) != 0)
        return LV_KEY_ENTER;
      if ((mask & 0x08) != 0)
        return LV_KEY_ESC;
      return LV_KEY_ENTER;
#endif
    }

    static void buttons_read_cb(lv_indev_t *indev, lv_indev_data_t *data)
    {
      const uint8_t raw = button_mask();
      const bool early_enter = raw && !button_input.pressed() &&
                               button_key(raw) == LV_KEY_ENTER && !board_display_review_ready();
      const uint8_t pressed = button_input.sample(raw, millis(), early_enter);
      if (button_input.blocked()) lv_indev_wait_release(indev);
      if (pressed) held_key = button_key(pressed);
      data->key = held_key;
      data->state = pressed ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
    }

    static void buttons_init_pins()
    {
      button_input.disarm();
      held_key = LV_KEY_ENTER;
      pinMode(HEXWALLET_PIN_BUTTON_1, INPUT_PULLUP);
#if defined(HEXWALLET_PIN_BUTTON_2)
      pinMode(HEXWALLET_PIN_BUTTON_2, INPUT_PULLUP);
#endif
#if defined(HEXWALLET_PIN_BUTTON_3)
      pinMode(HEXWALLET_PIN_BUTTON_3, INPUT_PULLUP);
#endif
#if defined(HEXWALLET_PIN_BUTTON_4)
      pinMode(HEXWALLET_PIN_BUTTON_4, INPUT_PULLUP);
#endif
    }

#endif

    static bool lvgl_register_display(
        uint16_t width, uint16_t height, bool full_frame,
        void (*flush_cb)(lv_display_t *, const lv_area_t *, uint8_t *))
    {
      const size_t buf_px =
          full_frame ? size_t(width) * height
                     : size_t(width) * (size_t(height) / 10 < 16 ? 16 : size_t(height) / 10);
      uint8_t *buf = nullptr;
#if HEXWALLET_PANEL_PPA
      if (full_frame) buf = static_cast<uint8_t *>(heap_caps_aligned_alloc(128, buf_px * 2, MALLOC_CAP_DMA | MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
      const bool dma_buffer = buf != nullptr;
#endif
      if (!buf) buf = static_cast<uint8_t *>(board_alloc(buf_px * 2));
      if (buf == nullptr)
        return false;
      lv_display_t *disp = lv_display_create(width, height);
      if (disp == nullptr)
      {
        free(buf);
        return false;
      }
#if defined(HEXWALLET_DISPLAY_KIND_COLOR)
      lv_display_set_color_format(disp, LV_COLOR_FORMAT_RGB565_SWAPPED);
#else
      lv_display_set_color_format(disp, LV_COLOR_FORMAT_RGB565);
#endif
      lv_display_set_buffers(disp, buf, nullptr, buf_px * 2,
                             full_frame ? LV_DISPLAY_RENDER_MODE_DIRECT
                                        : LV_DISPLAY_RENDER_MODE_PARTIAL);
      lv_display_set_flush_cb(disp, flush_cb);
      lv_display_set_antialiasing(disp, false);
#if defined(HEXWALLET_PIN_BUTTON_1) && (HEXWALLET_PIN_BUTTON_1 >= 0)
      lv_group_t *group = lv_group_create();
      lv_indev_t *keypad = lv_indev_create();
      if (group == nullptr || keypad == nullptr)
      {
        if (keypad != nullptr) lv_indev_delete(keypad);
        if (group != nullptr) lv_group_delete(group);
        lv_display_delete(disp);
        free(buf);
        return false;
      }
      buttons_init_pins();
      lv_group_set_default(group);
      lv_indev_set_display(keypad, disp);
      lv_indev_set_type(keypad, LV_INDEV_TYPE_KEYPAD);
      lv_indev_set_read_cb(keypad, buttons_read_cb);
      lv_indev_set_group(keypad, group);
      g_keypad = keypad;
      g_key_group = group;
#endif
      g_draw_buf = buf;
      g_draw_bytes = buf_px * 2;
#if HEXWALLET_PANEL_PPA
      if (dma_buffer && width == 296 && height == 128) p4_panel_rotation_begin(buf);
#endif
      g_display = disp;
      return true;
    }

    static void release_display()
    {
#if HEXWALLET_PANEL_PPA
      p4_panel_rotation_end();
#endif
      g_display_ready = false;
      g_touch_ready = false;
      g_review_frame_pending = true;
      if (g_touch != nullptr) lv_indev_delete(g_touch);
      if (g_keypad != nullptr) lv_indev_delete(g_keypad);
      g_touch = g_keypad = nullptr;
      if (g_key_group != nullptr)
      {
        if (lv_group_get_default() == g_key_group) lv_group_set_default(nullptr);
        lv_group_delete(g_key_group);
        g_key_group = nullptr;
      }
      if (g_display != nullptr) lv_display_delete(g_display);
      g_display = nullptr;
      if (g_draw_buf) secure_zero(g_draw_buf, g_draw_bytes);
      g_draw_bytes = 0;
      free(g_draw_buf);
      g_draw_buf = nullptr;
#if defined(HEXWALLET_DISPLAY_KIND_EINK)
      if (s_eink_bw) secure_zero(s_eink_bw, eink_frame_size(HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT, kEpdConvertDepth));
      free(s_eink_bw);
      s_eink_bw = nullptr;
      s_eink_dirty = false;
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
      if (s_last_frame) secure_zero(s_last_frame, eink_frame_size(HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT, kEpdConvertDepth));
      free(s_last_frame);
      s_last_frame = nullptr;
      s_have_frame = false;
      s_frame_packed = false;
      epd_release_controls();
      s_supports_partial = false;
      s_mono_damage.reset(board_display_width(), board_display_height());
#endif
#endif
    }

#endif

  }

  //  Public board port API
  const char *board_name()
  {
    return HEXWALLET_BOARD_NAME;
  }

  DisplayKind board_display_kind()
  {
#if defined(HEXWALLET_DISPLAY_KIND_COLOR)
    return DisplayKind::Color;
#elif defined(HEXWALLET_DISPLAY_KIND_EINK)
    return DisplayKind::MonoEink;
#else
    return DisplayKind::Color;
#endif
  }

  bool board_has_display()
  {
#if defined(HEXWALLET_HAS_DISPLAY)
    return true;
#else
    return false;
#endif
  }

  bool board_has_touch()
  {
#if defined(HEXWALLET_TOUCH_CST816S)
    return true;
#else
    return false;
#endif
  }

  bool board_is_color()
  {
    return board_display_kind() == DisplayKind::Color;
  }
  bool board_is_eink()
  {
    return board_display_kind() == DisplayKind::MonoEink;
  }

  bool board_partial_refresh_supported()
  {
#if defined(HEXWALLET_EPD_NATIVE_SSD1680) && HEXWALLET_ENABLE_LVGL
    return g_display_ready && s_supports_partial;
#else
    return false;
#endif
  }

  uint8_t board_display_colors()
  {
#if defined(HEXWALLET_EPD_COLORS)
    return static_cast<uint8_t>(HEXWALLET_EPD_COLORS);
#else
    return 1;
#endif
  }

  uint16_t board_display_width()
  {
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
    return HEXWALLET_EPD_HEIGHT;
#elif defined(HEXWALLET_DISPLAY_KIND_COLOR)
    return HEXWALLET_LCD_WIDTH;
#elif defined(HEXWALLET_DISPLAY_KIND_EINK)
    return HEXWALLET_EPD_WIDTH;
#else
    return 0;
#endif
  }

  uint16_t board_display_height()
  {
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
    return HEXWALLET_EPD_WIDTH;
#elif defined(HEXWALLET_DISPLAY_KIND_COLOR)
    return HEXWALLET_LCD_HEIGHT;
#elif defined(HEXWALLET_DISPLAY_KIND_EINK)
    return HEXWALLET_EPD_HEIGHT;
#else
    return 0;
#endif
  }

  void board_power(bool on)
  {
#if defined(HEXWALLET_PIN_POWER_ON)
    digitalWrite(HEXWALLET_PIN_POWER_ON, on ? HIGH : LOW);
#endif
#if defined(HEXWALLET_LCD_PIN_BL)
    digitalWrite(HEXWALLET_LCD_PIN_BL, on ? HIGH : LOW);
#endif
#if defined(HEXWALLET_LCD_PIN_TE)
    (void)on;
#endif
#if defined(HEXWALLET_PIN_LED)
    digitalWrite(HEXWALLET_PIN_LED, on ? HIGH : LOW);
#endif
  }

  uint16_t board_battery_millivolts()
  {
#if defined(HEXWALLET_PIN_BAT_VOLT)
    return read_battery_mv();
#else
    return 0;
#endif
  }

  bool board_has_user_button()
  {
#if defined(HEXWALLET_PIN_USER_BUTTON) && HEXWALLET_PIN_USER_BUTTON >= 0
    return true;
#else
    return false;
#endif
  }

  bool board_user_button_pressed()
  {
#if defined(HEXWALLET_PIN_USER_BUTTON) && HEXWALLET_PIN_USER_BUTTON >= 0
    static bool configured = false;
    if (!configured)
    {
      pinMode(HEXWALLET_PIN_USER_BUTTON, INPUT_PULLUP);
      configured = true;
    }
    static ButtonFilter boot;
    const bool down = digitalRead(HEXWALLET_PIN_USER_BUTTON) == LOW;
    // Stop the USB hold timer on the first release sample, including bounce.
    return boot.sample(down, millis()) && down;
#else
    return false;
#endif
  }

  namespace
  {

#if defined(HEXWALLET_SE051_I2C_SDA) && defined(HEXWALLET_SE051_I2C_SCL)
    constexpr int kSecureElementSda = HEXWALLET_SE051_I2C_SDA;
    constexpr int kSecureElementScl = HEXWALLET_SE051_I2C_SCL;
#elif defined(HEXWALLET_SE050_I2C_SDA) && defined(HEXWALLET_SE050_I2C_SCL)
    constexpr int kSecureElementSda = HEXWALLET_SE050_I2C_SDA;
    constexpr int kSecureElementScl = HEXWALLET_SE050_I2C_SCL;
#else
    constexpr int kSecureElementSda = -1;
    constexpr int kSecureElementScl = -1;
#endif

#ifndef HEXWALLET_SE051_I2C_ADDRESS
    constexpr uint8_t kSecureElementAddress = 0x48;
#else
    constexpr uint8_t kSecureElementAddress = HEXWALLET_SE051_I2C_ADDRESS;
#endif

    bool secure_element_bus_ready()
    {
      if (kSecureElementSda < 0 || kSecureElementScl < 0) return false;
#ifdef HEXWALLET_SE051_ISO7816_RST_N
      if (!hold_iso7816_reset(HEXWALLET_SE051_ISO7816_RST_N)) return false;
#endif
      // The NXP transport calls Wire1.end() on close. A cached 'started'
      // flag would let the next probe use freed receive/transmit buffers.
      if (!Wire1.begin(kSecureElementSda, kSecureElementScl, 100000)) return false;
      Wire1.setTimeOut(100);
      return true;
    }

  } // namespace

  bool board_secure_element_atr(uint8_t *out, size_t capacity, size_t *size)
  {
    if (size != nullptr)
      *size = 0;
    if (out != nullptr)
      secure_zero(out, capacity);
    return false;
  }

  SecureElementProbeState board_secure_element_probe()
  {
    Wire1Lease lease;
    if (!lease) return SecureElementProbeState::Busy;
    if (!secure_element_bus_ready())
      return SecureElementProbeState::NotConfigured;
    Wire1.beginTransmission(kSecureElementAddress);
    return Wire1.endTransmission() == 0 ? SecureElementProbeState::PresentUnverified
                                        : SecureElementProbeState::NoResponse;
  }

#if defined(HEXWALLET_CAMERA_SCCB_SDA) && defined(HEXWALLET_CAMERA_SCCB_SCL)
  namespace
  {

    bool camera_sccb_write(void *, uint8_t address, uint16_t reg, uint8_t value)
    {
      Wire1.beginTransmission(address);
      if (Wire1.write(uint8_t(reg >> 8)) != 1 || Wire1.write(uint8_t(reg)) != 1 || Wire1.write(value) != 1) {
        Wire1.flush();
        Wire1.endTransmission();
        return false;
      }
      return Wire1.endTransmission() == 0;
    }

    bool camera_sccb_read(void *, uint8_t address, uint16_t reg, uint8_t *value)
    {
      if (value == nullptr)
        return false;
      Wire1.beginTransmission(address);
      if (Wire1.write(uint8_t(reg >> 8)) != 1 || Wire1.write(uint8_t(reg)) != 1) {
        Wire1.flush();
        Wire1.endTransmission();
        return false;
      }
      if (Wire1.endTransmission(false) != 0)
        return false;
      if (Wire1.requestFrom(address, static_cast<uint8_t>(1)) != 1)
        return false;
      const int received = Wire1.read();
      if (received < 0) return false;
      *value = static_cast<uint8_t>(received);
      return true;
    }

  }
#endif

  CameraProbeState board_camera_probe(CameraInfo *info)
  {
    Wire1Lease lease;
    return board_camera_probe(lease, info);
  }

  CameraProbeState board_camera_probe(const Wire1Lease &lease, CameraInfo *info)
  {
    if (info) *info = {};
#if defined(HEXWALLET_CAMERA_SCCB_SDA) && defined(HEXWALLET_CAMERA_SCCB_SCL)
    if (!lease || !Wire1.begin(HEXWALLET_CAMERA_SCCB_SDA, HEXWALLET_CAMERA_SCCB_SCL, 100000))
      return CameraProbeState::NotConfigured;
    Wire1.setTimeOut(100);
    const CameraSccbBus bus = {nullptr, camera_sccb_write, camera_sccb_read, [](void *, uint32_t ms) { delay(ms); }};
    return camera_probe(bus, info);
#else
    (void)lease;
    return CameraProbeState::NotConfigured;
#endif
  }

  bool board_display_init()
  {
#if !HEXWALLET_ENABLE_LVGL
    return false;
#else
    if (g_display_ready) return true;
    lv_init();
    lv_tick_set_cb(display_tick);
    release_display();
#if defined(HEXWALLET_DISPLAY_KIND_COLOR)
#if HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3_AMOLED || HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3_AMOLED_PLUS
    if (!rm67162_init())
      return false;
#elif HEXWALLET_BOARD == HEXWALLET_BOARD_T_DISPLAY_S3
    if (!st7789_init())
      return false;
#endif
    if (!lvgl_register_display(HEXWALLET_LCD_WIDTH, HEXWALLET_LCD_HEIGHT,
                               false, color_flush_cb))
    {
      return false;
    }
    g_display_ready = true;

#elif defined(HEXWALLET_DISPLAY_KIND_EINK)
#if defined(HEXWALLET_EPD_COLORS) && HEXWALLET_EPD_COLORS == 3
    Serial.println("ERR: 3-color panels need the two-plane driver; not "
                   "implemented in this build");
    g_display_ready = false;
    return false;
#elif defined(HEXWALLET_EPD_COLORS) && HEXWALLET_EPD_COLORS > 4
    Serial.println("ERR: only 1-color and 4-color e-paper profiles exist");
    g_display_ready = false;
    return false;
#endif
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
    s_eink_bw = static_cast<uint8_t *>(
        board_alloc(eink_frame_size(HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT,
                                    kEpdConvertDepth)));
    if (s_eink_bw == nullptr)
      return false;
    s_last_frame = static_cast<uint8_t *>(board_alloc(
        eink_frame_size(HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT, kEpdConvertDepth)));
    if (s_last_frame == nullptr)
    {
      release_display();
      return false;
    }
    if (!epd_native_init())
    {
      Serial.println("ERR: e-paper panel did not initialise");
      release_display();
      return false;
    }
    s_supports_partial = s_epd_native.partial_supported();
    memset(s_eink_bw, 0, s_epd_native.frame_bytes());
    if (!lvgl_register_display(board_display_width(), board_display_height(),
                               true, eink_flush_cb))
    {
      release_display();
      return false;
    }
#if defined(ARDUINO_ARCH_ESP32)
    if (!s_panel_task && xTaskCreate(panel_task, "hexwallet-epd", 4096, nullptr, 1, &s_panel_task) != pdPASS)
    {
      release_display();
      return false;
    }
#endif
    g_display_ready = true;
#elif HEXWALLET_HAS_GXEPD2 && defined(HEXWALLET_EPD_DRIVER_CLASS)
    s_eink_bw = static_cast<uint8_t *>(
        board_alloc(eink_frame_size(HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT,
                                    kEpdConvertDepth)));
    if (s_eink_bw == nullptr)
      return false;
    SPI.begin(HEXWALLET_EPD_PIN_SCK, -1, HEXWALLET_EPD_PIN_MOSI, HEXWALLET_EPD_PIN_CS);
    s_epd.selectSPI(SPI, SPISettings(4000000, MSBFIRST, SPI_MODE0));
    s_epd.init(0, true, 10, false);
    if (!lvgl_register_display(HEXWALLET_EPD_WIDTH, HEXWALLET_EPD_HEIGHT,
                               true, eink_flush_cb))
    {
      release_display();
      return false;
    }
    g_display_ready = true;
#else
    Serial.println("WARN: e-paper target needs the GxEPD2 library (and, for "
                   "T-Echo Lite, a HEXWALLET_EPD_DRIVER_CLASS definition)");
    g_display_ready = false;
    return false;
#endif
#else
    g_display_ready = false;
    return false;
#endif

#if defined(HEXWALLET_TOUCH_CST816S)
    if (cst816s_probe())
    {
#if HEXWALLET_ENABLE_LVGL
      lv_indev_t *indev = lv_indev_create();
      if (indev != nullptr)
      {
        lv_indev_set_type(indev, LV_INDEV_TYPE_POINTER);
        lv_indev_set_read_cb(indev, touch_read_cb);
        g_touch = indev;
        g_touch_ready = true;
      }
#endif
    }
#endif

    return g_display_ready;
#endif // HEXWALLET_ENABLE_LVGL
  }

  void board_display_service()
  {
#if HEXWALLET_ENABLE_LVGL
    if (!g_display_ready)
      return;
    lv_timer_handler();
#if defined(HEXWALLET_DISPLAY_KIND_EINK)
    eink_service();
#endif
#endif
  }

  void board_display_prepare_review()
  {
    g_review_frame_pending = true;
#if HEXWALLET_ENABLE_LVGL
    // A held key or touch belongs to the previous screen, never the new review.
    if (g_keypad != nullptr) lv_indev_wait_release(g_keypad);
#if defined(HEXWALLET_PIN_BUTTON_1) && (HEXWALLET_PIN_BUTTON_1 >= 0)
    button_input.disarm();
#endif
    if (g_touch != nullptr) lv_indev_wait_release(g_touch);
#endif
#if HEXWALLET_ENABLE_LVGL && defined(HEXWALLET_DISPLAY_KIND_EINK)
    s_eink_dirty = false;
#if defined(HEXWALLET_EPD_NATIVE_SSD1680)
    s_panel_frame_current = false;
#endif
#endif
  }

  bool board_display_review_ready()
  {
#if HEXWALLET_ENABLE_LVGL && defined(HEXWALLET_EPD_NATIVE_SSD1680)
    if (s_panel_job.load(std::memory_order_acquire) != PanelJob::Idle) return false;
#endif
    return g_display_ready && !g_review_frame_pending;
  }

  bool board_display_operational() { return g_display_ready; }

}
