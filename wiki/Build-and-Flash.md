# Build and flash

[中文](Build-and-Flash-zh) · [Home](Home)

## Toolchain

| Tool | Version used here |
| --- | --- |
| arduino-cli | 1.5.1 |
| esp32 core | 3.3.13 for board 7, 3.3.10 for the other profiles |
| LVGL | 9.5.0 (`v9.5.0`) |
| Python | 3.8+ for image checks, Python 3 for generators and host tests |
| Visual Studio 2022 C++ tools | host test suite (MSVC `cl.exe`) |
| mbedTLS | 3.6.5 checkout in `build/chain-mbedtls` for the native chain tests |

```powershell
$env:ARDUINO_BOARD_MANAGER_ADDITIONAL_URLS = 'https://espressif.github.io/arduino-esp32/package_esp32_index.json'
arduino-cli core update-index
arduino-cli core install esp32:esp32@3.3.10
git clone --depth 1 --branch v9.5.0 https://github.com/lvgl/lvgl.git "$HOME/Arduino/libraries/lvgl"
powershell -ExecutionPolicy Bypass -File tools/prepare_lvgl.ps1 -Directory "$HOME/Arduino/libraries/lvgl"
```

The preparation script fixes five LVGL 9.5.0 mask callbacks whose function signatures did not match the callback's `void *` parameter. It verifies the source SHA-256 before and after editing, accepts an already patched file, and refuses unknown source. Use `pwsh -File` on Linux/macOS.

## Compile

### S3 AMOLED (board 1)

The default S3 profile targets the [LilyGO T-Display-S3 AMOLED](https://github.com/Xinyuan-LilyGO/LilyGo-AMOLED-Series/blob/1f2f3fb67c646e1f8c5184a1640a4f1acc27d6f4/README.MD) with 16 MiB flash and 8 MiB OPI PSRAM. The manufacturer's `app3M_fat9M_16MB` layout provides two 3 MiB application slots at `0x10000` and `0x310000`. The display firmware exceeds the 1,966,080-byte slots in `min_spiffs`.

```powershell
arduino-cli compile --fqbn esp32:esp32:esp32s3:FlashSize=16M,PartitionScheme=app3M_fat9M_16MB,PSRAM=opi `
  --build-path build/ci-s3-display --library "$HOME/Arduino/libraries/lvgl" `
  --build-property "compiler.cpp.extra_flags=-DLV_CONF_INCLUDE_SIMPLE -DHEXWALLET_BOARD=1" `
  --build-property "compiler.c.extra_flags=-DLV_CONF_INCLUDE_SIMPLE -DHEXWALLET_BOARD=1" .
if ($LASTEXITCODE) { throw 'S3 display build failed' }
python tools/check_esp32_image.py build/ci-s3-display s3-display
```

### Headless CLI (board 6)

Both headless builds use 4 MiB flash, two `min_spiffs` slots and no PSRAM. They require no LVGL installation.

```powershell
arduino-cli compile --fqbn esp32:esp32:esp32s3:FlashSize=4M,PartitionScheme=min_spiffs,PSRAM=disabled `
  --build-path build/ci-s3-headless `
  --build-property compiler.cpp.extra_flags=-DHEXWALLET_BOARD=6 `
  --build-property compiler.c.extra_flags=-DHEXWALLET_BOARD=6 .
if ($LASTEXITCODE) { throw 'S3 headless build failed' }
python tools/check_esp32_image.py build/ci-s3-headless s3-headless
```

For P4 headless, replace `esp32s3` with `esp32p4` and every `s3-headless` with `p4-headless`. The BOOT input defaults to GPIO0 on S3 and GPIO35 on P4. Different wiring requires an explicit `HEXWALLET_PIN_USER_BUTTON` override.

### P4 e-paper (board 7)

```powershell
arduino-cli core install esp32:esp32@3.3.13
./tools/build_p4_board.ps1 -FlashSizeMiB 8 -UsbSerialJtag -E029A01N16C355
```

### Build checks

CI verifies the chip and flash headers, binary partition table, both OTA slots, image digests and merged component offsets for all four profiles. The Actions summary reports free space using the complete application `.bin`, including headers and padding. Board 7 runs the checks inside its build script.

The S3 and headless profiles pass preprocessor definitions through `--build-property compiler.{cpp,c}.extra_flags` or the Arduino IDE's `build_opt.h`. Use `tools/build_p4_board.ps1` for Board 7. It also configures the partition hook, image recipes and `--wrap=nvs_flash_init` linker option.

The three flags that matter most:

| Flag | Effect |
| --- | --- |
| `HEXWALLET_BOARD` | selects pins, panel and defaults |
| `HEXWALLET_ENABLE_LVGL` | `0` drops the whole UI; implied by board 6 |
| `HEXWALLET_ALLOW_HOST_ONLY_CONFIRMATION` | Only host tests may enable serial confirmation without a display. Device builds reject `1` at compile time |

## Flash layout

Select the Board 7 partition table by installed NOR capacity, then select the panel and serial interface. The original PCB specifies a 64 Mbit WT25Q64X at U7. The [COM6 assembly](validation#com6-bring-up) has an 8 MiB W25Q64JV and an E029A01N16C355 panel. If using the isolated checkout from the README, also pass `-Lvgl $env:HEXWALLET_LVGL_DIR`.

| Configuration | `tools/build_p4_board.ps1` arguments | Output directory |
| --- | --- | --- |
| 32 MiB, SSD1680, UART | `-FlashSizeMiB 32 -Ssd1680` | `build/hexwallet-p4-v3` |
| 8 MiB, SSD1680, UART | `-FlashSizeMiB 8 -Ssd1680` | `build/hexwallet-p4-v3-8mb` |
| 8 MiB, HINK-E029A01, UART | `-FlashSizeMiB 8 -HinkE029A01` | `build/hexwallet-p4-v3-8mb-hink` |
| 8 MiB, N16, USB Serial/JTAG | `-FlashSizeMiB 8 -UsbSerialJtag -E029A01N16C355` | `build/hexwallet-p4-v3-8mb-usb-n16c355` |

Both layouts produce an 8,388,608-byte factory image for address zero. The OTA slots at `0x10000` and `0x410000` each hold 3,932,160 bytes. LittleFS occupies 128 KiB at `0x7d0000` on the 8 MiB board and 24 MiB at `0x800000` on the 32 MiB board. The stock SDK produces a diagnostic image with credential provisioning disabled.

The 32 MB in ESP32-P4NRW32X denotes in-package PSRAM. Determine U7 capacity from the fitted part and a stable ROM `flash-id` result. The script requires a capacity and one panel, uses DIO at 80 MHz and checks both image headers for P4 v3.1–v3.99. Run `python tools/check_p4_image.py build/hexwallet-p4-v3-8mb-usb-n16c355 8` to repeat the local checks. The final argument is the external capacity in MiB.

Before Arduino initializes NVS, `P4Storage.cpp` checks the NOR ID, physical and configured sizes, seven partition descriptors and the running OTA slot. It suppresses Arduino's automatic NVS erase on incompatible or full storage. A failed check, a missing startup hook or unavailable PSRAM stops wallet startup. Preserve the original data and diagnose the logged failure before any write. The merged image also overwrites the entire 8 MiB board's LittleFS volume.

The ROM needs power at U7 before the application can run. On the [recorded rev A assembly](validation#com6-bring-up), U1 pad 74 feeds U7 and pad 73 feeds the PSRAM inputs. USB-assisted startup has been observed. Independent cold boot still needs electrical verification. `start_p4_board7_usb.ps1` checks the recorded chip identity and trim before changing volatile LDO fields. It is specific to that unit. A wired USB Serial/JTAG connection can load the [SRAM probe](../tools/p4_ram_probe/README.md) even with U7 absent.

The factory image includes padding over NVS, its keys and the legacy SPIFFS volume. Use it on blank hardware. For an existing 32 MiB board using the older table, preserve these partitions and use the individual bootloader at `0x2000`, table at `0x8000`, OTA initialization data at `0xe000` and application at `0x10000` together in a maintenance session. The old second slot starts at `0x1f0000` and an app-only OTA cannot migrate the table. Secure-boot or encrypted devices need their provisioning-specific update procedure. Once migrated, an ordinary OTA writes the inactive app slot. The token store reads the existing NVS table when no asset file exists, then commits subsequent changes to LittleFS. A volume that fails to mount is formatted automatically only if every byte is erased.

Display builds also enable PSRAM: `PSRAM=enabled` for P4 and `PSRAM=opi` for the board 1 S3 AMOLED. The P4 RGB565 frame requires 75,776 bytes; the board allocator prefers PSRAM for display buffers, preserving internal RAM for task stacks and other allocations. Static RAM usage from the linker is not a runtime heap budget. Verify PSRAM initialization, minimum free heap and task stack high-water marks on the board. Headless configurations do not require PSRAM.

The COM6 command selects USB Serial/JTAG with `-UsbSerialJtag`. Omit that switch for the original rev A UART0 wiring. For other boards using native USB, set `CDCOnBoot=cdc` in both build and upload FQBNs and select `USBMode` for the fitted controller.

The separate `partitions/hexwallet-16mb-ota.csv` recovery layout uses different programming offsets from the S3 AMOLED profile.

| Partition | Offset | Size |
| --- | --- | --- |
| nvs | 0x9000 | 24 KiB |
| otadata | 0xF000 | 8 KiB |
| recovery (factory) | 0x20000 | 3 MiB |
| ota_0 | 0x320000 | 5 MiB |
| ota_1 | 0x820000 | 5 MiB |
| storage (spiffs) | 0xD20000 | 2.875 MiB |

A root-level `partitions.csv` overrides the Arduino menu selection. Keep it outside the sketch root for the standard profiles. The recovery layout requires a dedicated programming procedure because the stock Arduino recipe writes OTA data at `0xe000` and the application at `0x10000`.

## Flash

Use a 3.3 V UART0 adapter for board 7 ROM downloads and boot logs. Connect adapter RX to board `TX` (GPIO37), adapter TX to board `RX` (GPIO38), and join the grounds. The primary PCB routes the `USB1` data lines to GPIO22/23. In ROM download mode, `esptool --chip esp32p4 --port COMx chip-id` and `esptool --chip esp32p4 --port COMx flash-id` identify the silicon and flash before image selection.

For board 1, confirm 16 MiB flash with `esptool --chip esp32s3 --port COM7 flash-id`. Use the same Arduino core and verified build directory as the S3 display compile above. Replace `COM7` with the device port.

```powershell
arduino-cli upload -p COM7 --fqbn esp32:esp32:esp32s3:FlashSize=16M,PartitionScheme=app3M_fat9M_16MB,PSRAM=opi `
  --build-path build/ci-s3-display .
```

Migration from `min_spiffs` moves the second slot from `0x1f0000` to `0x310000` and replaces SPIFFS with FAT. Preserve NVS and back up any filesystem data before migrating. Update the bootloader, partition table, OTA initialization data and application together. An app-only OTA cannot change the partition table.

Use 115200 baud, 8N1 for UART. The stock Board 7 build reports `INFO diagnostic CLI only; protected credential storage unavailable`. Builds with accessible credential storage report `HexWallet authenticated CLI ready; use help` after successful initialization. This message indicates that the authentication service is ready. The session starts locked.

## Secure boot, flash encryption, eFuses

- Validate recovery, signing-key backups and rollback on a test board before programming irreversible eFuses.
- `HEXWALLET_REQUIRE_VERIFIED_BOOT` defaults to `1` on Board 7 and `0` on the other profiles. When enabled, signing requires verified secure boot, a verified boot key policy, Flash encryption and protected credential storage. The macro does not program eFuses. Custody and local review remain mandatory.
- Flash encryption protects data at rest. Secure boot verifies code authenticity. Board 7 also requires encrypted NVS for credential storage.
- The application reports `running_from_ota_slot`. The bootloader controls anti-rollback.

## Sizing notes

Device builds omit the full vector suite by default (`HEXWALLET_DEVICE_SELF_TESTS=0`). CI runs it on the host. The crypto worker defaults to a 24 KiB stack and a 120-second job timeout. The loop task has a 32 KiB stack. Use `wallet_worker_stack_free()` on hardware to check the worker's remaining stack after exercising memory-intensive operations.
