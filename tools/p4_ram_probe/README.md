# Board 7 SRAM probe

The ESP32-P4 ROM loads this probe into internal SRAM over USB Serial/JTAG. It uses the board 7 pin map and the ROM symbols for P4 revisions v3.1–v3.99. Reset or loss of power ends the session. No flash or PSRAM is required. The probe sends no wallet APDUs and does not read or write credentials.

## Buttons only

Use a board with a verified USB Serial/JTAG connection. The [original rev A USB1 routing](../../wiki/Boards-and-Display.md) needs a wiring change for this interface. Replace `COM6` with the actual port. With the isolated Arduino-ESP32 3.3.13 installation from the README, run the following commands in PowerShell.

```powershell
$espTools = Join-Path $env:ARDUINO_DIRECTORIES_DATA 'packages/esp32/tools'
./tools/p4_ram_probe/build.ps1 -EspTools $espTools
& "$espTools/esptool_py/5.3.1/esptool.exe" --chip esp32p4 -p COM6 --before usb-reset --no-stub load-ram build/p4-ram-probe/probe.bin
if ($LASTEXITCODE) { throw 'SRAM load failed' }
./tools/p4_ram_probe/read.ps1 -Port COM6 -ButtonsOnly -Seconds 30
```

The first `k` request selects button mode until reset. The probe configures only the five pull-up inputs. It samples every 5 ms and reports the initial state and changes stable for 25 ms. `KEYS GPIO30/31/32/33/35 pressed=10000` means OK is down. The remaining positions are Previous, Next, Back and BOOT. Idle is `00000`. Check each press and release separately. Extra bits indicate simultaneous low levels. The firmware's approval logic must be tested separately.

## Peripheral diagnostics

Reload `probe.bin` before changing modes. For an address check and T=1 interface reset on ACK, use `./tools/p4_ram_probe/read.ps1 -Port COM6 -SecureElementOnly` as the first request. This leaves SPI pins untouched.

To also check a powered PN7161, omit `-SecureElementOnly` on the first read after loading the probe. The probe selects normal NCI mode, cycles VEN, and checks SPI readiness before sending CORE_RESET with configuration retention. Subsequent reads return the cached report. Reload the probe for a fresh test.

Without a panel flag the peripheral test leaves EINK_CS high, skips panel commands and reports `PANEL=SKIPPED`. Expect `CS_GPIO idle/panel/nfc/idle=03ff0203` for a passing select check. With an explicit panel profile, `03010203` means the MCU read both pads high, only EINK_CS low, only SPI_NSS low, then both high. Bit 1 represents EINK_CS and bit 0 represents SPI_NSS. `ff` marks a skipped sample. Check FPC pin 12 and PN7161 pin 1 at the receiving devices separately.

The probe skips both SPI protocols if the CS check fails. It also reads OV9281 ID registers `0x300a/0x300b` on GPIO10/11. Only a panel-specific build checks RESET after disabling the PN7161. On RESET failure, the probe releases the pin and reports `released_rst_pullup/pulldown`. Each byte is the digital level under the corresponding weak bias. `0101` means the MCU sampled high under both biases. Stop on a control fault and disconnect power before handling the flex.

## Panel-specific builds

For a verified SSD1680, use `-Ssd1680` and `build/p4-ram-probe-ssd1680/probe.bin`. The `0x2f` status read follows a completed software-reset BUSY cycle. `BUSY_UNSTABLE_OR_OPEN` stops the test before issuing the reset command.

For a HINK-E029A01 run the following sequence. Its profile uses active-low BUSY and the HINK software reset. An observed BUSY cycle measures the response to reset. Visible refresh still requires an application frame.

```powershell
./tools/p4_ram_probe/build.ps1 -EspTools $espTools -HinkE029A01
& "$espTools/esptool_py/5.3.1/esptool.exe" --chip esp32p4 -p COM6 --before usb-reset --no-stub load-ram build/p4-ram-probe-hink/probe.bin
if ($LASTEXITCODE) { throw 'SRAM load failed' }
./tools/p4_ram_probe/read.ps1 -Port COM6
```

The `E029A01N16C355` reference configuration uses `-E029A01N16C355` and `build/p4-ram-probe-n16c355/probe.bin`. Its BUSY polarity is provisional. The report shows `profile=04` and the configured BUSY level. A failed RESET exits before the software-reset command or any BUSY-cycle measurement. The [recorded COM6 unit](../../wiki/validation.md#com6-bring-up) failed this check. Keep the display disconnected from power until the fault is resolved.

`rst_latch/oe/gpio/hold` gives four bytes sampled while driving RES# low. `00010100` means the output latch is low, GPIO controls the enabled output, the pad uses the non-inverted push-pull GPIO route with input enabled, and the individual pad hold is clear. Compare `rst_low` with this snapshot. The pin 10 voltage at the display connector needs a separate measurement.

An I²C ACK at `0x48` shows that a device answered the address. `INTERFACE_RESET_OK` requires a T=1 response with the expected PCB and a valid CRC. Neither identifies the secure element SKU. For NFC, `SPI_DIRECTION_NOT_READY` gives the byte sampled on MISO and the number of selection attempts. `CORE_RESET_OK` requires both a successful NCI response and the matching reset notification. RF and tag reading require a separate test.
