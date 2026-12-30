# HexWallet

[中文说明](README_CN.md) · [Documentation](wiki/Home.md) · [Validation records](wiki/validation.md) · [Four-screenshot review](wiki/Capability-Review.md) · [Contributing](Contribution.md#contributing)

HexWallet is offline transaction-review firmware for ESP32-P4 and ESP32-S3. It parses unsigned requests, displays the network, recipients, amounts and fees, and binds local approval to the reviewed request. The phone handles node access and broadcast.

**Board 7 runs diagnostic firmware.** Production wallet sessions return `CustodyUnavailable`. The repository includes the SE051C2HQ1 transport, SCP03 and selected applet commands. Provisioning, derivation and signing with non-exportable keys still require integration and physical card tests. The signature tests use public credentials on the host. [Secure element](wiki/Secure-Element.md) · [Security model](wiki/Security-Model.md)

## Board 7 and the review screen

| English | 简体中文 |
| --- | --- |
| ![Board 7 home in English](wiki/ui-gallery/en-home.png) | ![7 号板中文主页](wiki/ui-gallery/zh-home.png) |
| ![EIP-1559 payment and gas ceiling](wiki/ui-gallery/en-review.png) | ![EIP-1559 付款和 Gas 费用上限](wiki/ui-gallery/zh-review.png) |
| ![Phone pairing approval](wiki/ui-gallery/en-pairing-approve.png) | ![手机配对确认](wiki/ui-gallery/zh-pairing-approve.png) |

[English and Chinese screen captures](wiki/UI-Gallery.md) · [Filterable gallery](wiki/ui-gallery/index.html) · [Display tests](wiki/Testing.md#display-and-local-approval) · [UI audit of 2026-11-24](wiki/UI-Audit-2026-11-24.md)

**Transaction review.** The Ethereum payment above shows chain ID 1, the complete recipient address, 0.05 ETH in value and a maximum gas fee of 0.00042 ETH. The 0.05042 ETH subtotal covers those two components. Some networks charge additional fees. The detail view includes the sender, nonce, gas limit and gas prices.

**Local approval.** Previous and Next scroll by line. OK advances by page and selects Reject at the end. To approve a phone request or pairing, select the approval button and hold OK for 750 ms. Back rejects. Touch controls require the same hold. Pairing displays a six-digit code and the full 32-byte fingerprint. Serial transactions use the confirmation code shown on the device. The firmware rechecks the displayed text against the original review digest before authorization.

**Display validation.** The host runs LVGL and the panel packing code. All 132 bilingual frames at 296 × 128 pixels matched across MSVC Release and Clang ASan/UBSan builds. ZXing decoded the receive address while the address and derivation path scrolled beside the fixed QR code. Physical orientation, refresh time, ghosting and power consumption await measurement. [Board and display guide](wiki/Boards-and-Display.md)

| Component | Board 7 configuration |
| --- | --- |
| Processor and screen | ESP32-P4NRW32X with 32 MB in-package PSRAM, 2.9-inch e-paper and four application buttons. Select the fitted panel explicitly. The COM6 assembly carries E029A01N16C355 |
| Peripherals | SE051C2HQ1 over I²C. The display and PN7161 share SPI clock and data on GPIO7/8. PN7161 uses GPIO9 for MISO. Chip selects are GPIO16 and GPIO13 respectively |
| Flash | 8 MiB or 32 MiB external NOR with two OTA slots. The original PCB specifies 8 MiB at U7. Select the installed capacity at build time |
| Asset registry | 80 pinned token records. The application can persist 64 additional user-declared records |

Host tests cover all five BIP39 lengths in English, Simplified Chinese and Traditional Chinese, Bitcoin WIF and hex keys, direct BIP38 encryption and recovery of direct and EC-multiplied backups. NFC tests simulate an NFC-A Type 4 tag. Camera tests decode a grayscale frame.

**Hardware record.** On 2026-11-24, the COM6 assembly booted from 8 MiB NOR with USB-assisted power initialization. The panel's RESET line remained high when driven low. SRAM diagnostics read the OV9281 ID and recorded intermittent T=1 responses, including a successful interface reset. Independent cold boot, visible refresh, optical scanning and NFC radio operation remain unverified. [COM6 observations](wiki/validation.md#com6-bring-up)

## Build and validation

For the [S3 AMOLED and headless builds](wiki/Build-and-Flash.md#compile), use Arduino-ESP32 3.3.10. The T-Display-S3 AMOLED profile uses 16 MiB flash with two 3 MiB OTA slots. Both headless profiles retain the 4 MiB layout.

For the P4 e-paper board, run these PowerShell commands from the repository root with Git, Arduino CLI and Python 3.8+ installed. The build uses an isolated Arduino data directory and the repository's LVGL patch. On Windows, a long SDK path can prevent GCC from finding `bits/c++config.h`. In that case, choose a short data directory such as `D:\hw-sdk` before installing the core.

```powershell
$env:ARDUINO_DIRECTORIES_DATA = Join-Path $PWD 'build/arduino-data'
$env:ARDUINO_BOARD_MANAGER_ADDITIONAL_URLS = 'https://espressif.github.io/arduino-esp32/package_esp32_index.json'
arduino-cli core update-index
arduino-cli core install esp32:esp32@3.3.13
git clone --depth 1 --branch v9.5.0 https://github.com/lvgl/lvgl.git build/lvgl
$env:HEXWALLET_LVGL_DIR = (Resolve-Path build/lvgl).Path
./tools/prepare_lvgl.ps1 -Directory $env:HEXWALLET_LVGL_DIR
./tools/build_p4_board.ps1 -Lvgl $env:HEXWALLET_LVGL_DIR -FlashSizeMiB 8 -UsbSerialJtag -E029A01N16C355
```

The command builds the COM6 configuration locally. Confirm the external NOR capacity (`8` or `32` MiB), choose one of `-Ssd1680`, `-HinkE029A01` and `-E029A01N16C355`, and use `-UsbSerialJtag` only on assemblies wired for it. The script verifies the DIO 80 MHz headers, partition table, write offsets and image digests. **Reserve the merged 8 MiB image for blank boards.** It overwrites NVS, its keys and SPIFFS on both layouts, plus LittleFS on 8 MiB boards. [Build and flash](wiki/Build-and-Flash.md) · [Board pinouts](wiki/Boards-and-Display.md)

**Before connecting the display**, disconnect power and check the FPC orientation and supply rails. The N16 profile uses the HINK A/0 room-temperature sequence at 2 MHz with OTP full refresh only. Its exact waveform and BUSY polarity still need physical confirmation. If RESET reads high when driven low, stop testing the panel. The [SRAM button test](tools/p4_ram_probe/README.md) checks GPIO30–33 and GPIO35 without configuring the display or writing flash.

## Validation scope

| Coverage | Recorded result |
| --- | --- |
| Catalog | 211 of 214 entries pass the protocol checks for receiving. Hive, Ryo and Zano are excluded. Receiving also requires an active custody session |
| Signatures | The firmware matched all 1,435 applicable Wycheproof ECDSA results on secp256k1 and P-256 and all 15 official BIP 340 results for 32-byte messages. [Vectors and scope](wiki/Testing.md#transaction-review-and-signatures) |
| Payment review | XRP and native ALGO totals include fees. TRON shows the full transaction ID and distinguishes network-set fees from the energy fee limit. A mixed Kaspa P2SH/P2PK payment passed recipient, amount, fee, encoding and Schnorr signature checks |
| Bitcoin and forks | 172 PSBT v0/v2 checks and 13 Taproot checks passed. Compatible nodes accepted payments for 106 configurations. Seven currency-native nodes confirmed 16 payments |
| EVM | 82 native transfers on 62 network profiles matched ethers. A Chromium DApp discovered HexWallet through EIP-6963 and submitted an ETH transfer, Lido stake, Uniswap V2 swap and ERC-721 transfer. All four executed on a local Ethereum fork |
| Solana, Aptos and Cosmos | Eight transactions executed in LiteSVM. An Aptos private validator confirmed a payment. Twenty-four two-recipient Cosmos transactions on six networks matched CosmJS byte for byte |
| Zcash and ZERO | Zebra 8.0.1 confirmed two transparent ZEC NU8 v5/ZIP-244 payments on private regtest, including a mixed `t1` and single-key `t3` spend. ZERO retains v4/ZIP-243. [Test procedure](wiki/Testing.md#zcash-and-zero) |
| Ryo and Zano | With simulated approval and host signing, `ryod` confirmed two payments on a private fork at heights 133 and 134. A Zano test network confirmed two payments at heights 39 and 40. Recipient wallets recovered the amounts and payment IDs. [Receipts](wiki/validation.md) |

Per-chain evidence identifies the verifier, network, operation and outcome. Hardware custody, physical approval through phone broadcast and third-party security review remain open. [Chain capabilities](wiki/Supported-Chains.md) · [Validation receipts](wiki/validation.md)

### Zcash transparent addresses

ZEC derives `t1` addresses from the wallet's compressed secp256k1 public keys at `m/44'/133'/account'/change/index`. Use `0` for receiving and `1` for change. ZERO uses coin type `323` and shares the `t1` and `t3` prefixes. Check the **network, full address and path** on the device. The receive command returns `t1`. Spending a `t3` output requires the matching single-key P2SH-P2PK redeem script. Shielded transfers and Unified Addresses are outside this adapter.

[NU8](https://zips.z.cash/zip-0280) activated at mainnet height 3,685,000. Both the request and the v5 header must specify `0x42e13092`. The upgrade leaves the derivation path unchanged. Host tests use public keys and seeds published for testing. **Do not send funds to test addresses or use Board 7 for custody.** [Payload and limits](wiki/Chain-Payloads.md#zcash)

### Host checks

Use Windows with Visual Studio C++ Build Tools, CMake and Node.js 22.12 or later. Continue in the same PowerShell session. Clone the pinned Mbed TLS tree once.

```powershell
$env:ESP32_CORE_VERSION = '3.3.13'
$env:HEXWALLET_ESP32_LIBS = Join-Path $env:ARDUINO_DIRECTORIES_DATA 'packages/esp32/tools/esp32-libs/3.3.13'
$env:HEXWALLET_ESP32_CORE = Join-Path $env:ARDUINO_DIRECTORIES_DATA 'packages/esp32/hardware/esp32/3.3.13'
git clone --depth 1 --branch mbedtls-3.6.5 --recurse-submodules --shallow-submodules https://github.com/Mbed-TLS/mbedtls.git build/chain-mbedtls
python -m pip install -r tests/host/reference-requirements.txt
npm ci --prefix tools --ignore-scripts
npm ci --prefix tests/host/protocol-oracles --ignore-scripts
$env:NODE_PATH = (Resolve-Path tests/host/protocol-oracles/node_modules).Path
./tests/host/build.ps1
./tests/host/build_chain_native.ps1
node tests/host/protocol_sdk_check.cjs build/chain-native/Release/chain_probe.exe
./tests/host/psbt_audit/run.ps1
./tests/host/taproot_audit/run.ps1
./tests/host/ui_check.ps1
```

`psbt_audit/run.ps1` uses the pinned Mbed TLS checkout in `build/chain-mbedtls`. It records source hashes and individual results in `build/psbt-audit`. The serial CLI exposes its command list through `help`. Protocol integrations should use the published network identifiers, request formats, limits and approval lifecycle. [Testing](wiki/Testing.md) · [Payloads](wiki/Chain-Payloads.md) · [Phone protocol](wiki/Phone-Link.md)

## License

HexWallet Personal Non-Commercial Source License 1.0 permits personal non-commercial use by an individual. Commercial use requires a signed license. Third-party components retain their own terms. [License](LICENSE) · [Third-party notices](NOTICE)
