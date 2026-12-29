# 编译与刷机

[English](Build-and-Flash) · [首页](Home-zh)

## 工具链

| 工具 | 这里使用的版本 |
| --- | --- |
| arduino-cli | 1.5.1 |
| esp32 core | 7 号板使用 3.3.13，其余档位使用 3.3.10 |
| LVGL | 9.5.0（`v9.5.0`） |
| Python | 镜像检查需要 3.8 或更高版本，生成器和主机测试使用 Python 3 |
| Visual Studio 2022 C++ 工具 | host 测试套件（MSVC `cl.exe`） |
| mbedTLS | `build/chain-mbedtls` 下的 3.6.5，用于原生链测试 |

```powershell
$env:ARDUINO_BOARD_MANAGER_ADDITIONAL_URLS = 'https://espressif.github.io/arduino-esp32/package_esp32_index.json'
arduino-cli core update-index
arduino-cli core install esp32:esp32@3.3.10
git clone --depth 1 --branch v9.5.0 https://github.com/lvgl/lvgl.git "$HOME/Arduino/libraries/lvgl"
powershell -ExecutionPolicy Bypass -File tools/prepare_lvgl.ps1 -Directory "$HOME/Arduino/libraries/lvgl"
```

准备脚本修复 LVGL 9.5.0 的五个软件遮罩回调签名：它们必须与回调类型的 `void *` 参数一致，不能通过强制转换函数指针调用。脚本校验修改前后的 SHA-256，可重复执行；遇到不同版本或本地改动会停止。Linux/macOS 使用 `pwsh -File` 执行同一脚本。

## 编译

### S3 AMOLED（1 号板）

默认 S3 配置适用于配备 16 MiB Flash 和 8 MiB OPI PSRAM 的 [LilyGO T-Display-S3 AMOLED](https://github.com/Xinyuan-LilyGO/LilyGo-AMOLED-Series/blob/1f2f3fb67c646e1f8c5184a1640a4f1acc27d6f4/README.MD)。厂商推荐的 `app3M_fat9M_16MB` 布局在 `0x10000` 和 `0x310000` 各提供一个 3 MiB 应用槽。显示版固件已超过 `min_spiffs` 每槽 1,966,080 字节的限制。

```powershell
arduino-cli compile --fqbn esp32:esp32:esp32s3:FlashSize=16M,PartitionScheme=app3M_fat9M_16MB,PSRAM=opi `
  --build-path build/ci-s3-display --library "$HOME/Arduino/libraries/lvgl" `
  --build-property "compiler.cpp.extra_flags=-DLV_CONF_INCLUDE_SIMPLE -DHEXWALLET_BOARD=1" `
  --build-property "compiler.c.extra_flags=-DLV_CONF_INCLUDE_SIMPLE -DHEXWALLET_BOARD=1" .
if ($LASTEXITCODE) { throw 'S3 display build failed' }
python tools/check_esp32_image.py build/ci-s3-display s3-display
```

### 无屏 CLI（6 号板）

两种无屏配置均使用 4 MiB Flash 和 `min_spiffs` 双槽布局，禁用 PSRAM，无需安装 LVGL。

```powershell
arduino-cli compile --fqbn esp32:esp32:esp32s3:FlashSize=4M,PartitionScheme=min_spiffs,PSRAM=disabled `
  --build-path build/ci-s3-headless `
  --build-property compiler.cpp.extra_flags=-DHEXWALLET_BOARD=6 `
  --build-property compiler.c.extra_flags=-DHEXWALLET_BOARD=6 .
if ($LASTEXITCODE) { throw 'S3 headless build failed' }
python tools/check_esp32_image.py build/ci-s3-headless s3-headless
```

编译 P4 无屏版时，将 `esp32s3` 改为 `esp32p4`，并将所有 `s3-headless` 改为 `p4-headless`。BOOT 引脚在 S3 上默认为 GPIO0，在 P4 上默认为 GPIO35。其他接线可通过 `HEXWALLET_PIN_USER_BUTTON` 指定。

### P4 墨水屏（7 号板）

```powershell
arduino-cli core install esp32:esp32@3.3.13
./tools/build_p4_board.ps1 -FlashSizeMiB 8 -UsbSerialJtag -E029A01N16C355
```

### 构建检查

CI 对四种配置校验镜像头中的芯片型号和 Flash 容量、二进制分区表、两个 OTA 槽、镜像摘要及合并镜像的组件偏移。Actions 摘要按包含文件头和填充字节的完整应用 `.bin` 计算每槽余量。7 号板由构建脚本直接执行校验。

S3 和无屏配置通过 `--build-property compiler.{cpp,c}.extra_flags` 或 Arduino IDE 的 `build_opt.h` 传递宏定义。7 号板使用 `tools/build_p4_board.ps1`，由脚本同时设置分区选择、镜像生成规则和 `--wrap=nvs_flash_init` 链接参数。

显示版命令同时启用 PSRAM：P4 使用 `PSRAM=enabled`，1 号 S3 AMOLED 使用 `PSRAM=opi`。P4 的 RGB565 完整帧需要 75,776 字节；板级分配器优先把显示缓冲放入 PSRAM，保留内部 RAM 给任务栈等用途。不能仅凭编译器的静态 RAM 统计判断运行时余量；实机仍需确认 PSRAM 初始化、最小空闲堆和任务栈高水位。无屏配置不依赖 PSRAM。

COM6 对应命令通过 `-UsbSerialJtag` 启用 USB Serial/JTAG。原版 rev A 使用 UART0，省略该开关。其他板型使用原生 USB 时，在构建和上传的 FQBN 中追加 `CDCOnBoot=cdc`，并按实际 USB 控制器选择 `USBMode`。

最关键的三个宏：

| 宏 | 作用 |
| --- | --- |
| `HEXWALLET_BOARD` | 选择引脚、面板和默认值 |
| `HEXWALLET_ENABLE_LVGL` | `0` 时整个 UI 不编译；6 号板自动如此 |
| `HEXWALLET_ALLOW_HOST_ONLY_CONFIRMATION` | 仅主机测试允许无屏串口确认。设备构建将此宏设为 `1` 会触发编译错误 |

## Flash 分区

7 号板按实装 NOR 容量选择分区布局，再指定屏幕和串口。原工程 U7 标注为 64 Mbit 的 WT25Q64X。[COM6 实测板](validation#com6-bring-up)使用 8 MiB W25Q64JV 和 E029A01N16C355 屏幕。使用 README 中的独立 LVGL 目录时，另加 `-Lvgl $env:HEXWALLET_LVGL_DIR`。

| 配置 | `tools/build_p4_board.ps1` 参数 | 输出目录 |
| --- | --- | --- |
| 32 MiB、SSD1680、UART | `-FlashSizeMiB 32 -Ssd1680` | `build/hexwallet-p4-v3` |
| 8 MiB、SSD1680、UART | `-FlashSizeMiB 8 -Ssd1680` | `build/hexwallet-p4-v3-8mb` |
| 8 MiB、HINK-E029A01、UART | `-FlashSizeMiB 8 -HinkE029A01` | `build/hexwallet-p4-v3-8mb-hink` |
| 8 MiB、N16、USB Serial/JTAG | `-FlashSizeMiB 8 -UsbSerialJtag -E029A01N16C355` | `build/hexwallet-p4-v3-8mb-usb-n16c355` |

两种布局的出厂镜像均为 8,388,608 字节，起始地址为 `0x0`，两个 OTA 槽分别从 `0x10000` 和 `0x410000` 开始，每槽 3,932,160 字节。8 MiB 布局的 LittleFS 位于 `0x7d0000`，容量为 128 KiB。32 MiB 布局的 LittleFS 位于 `0x800000`，容量为 24 MiB。预编译 SDK 生成的诊断镜像禁止写入认证凭据。

ESP32-P4NRW32X 的 32 MB 指封装内 PSRAM。U7 容量以实装料号和稳定的 ROM `flash-id` 结果为准。脚本要求指定容量并选择一种面板，采用 DIO 80 MHz，核对引导程序和应用镜像头的 P4 修订范围 v3.1–v3.99。执行 `python tools/check_p4_image.py build/hexwallet-p4-v3-8mb-usb-n16c355 8` 可在本地复验，末尾参数为外置 NOR 容量，单位 MiB。

Arduino 初始化 NVS 前，`P4Storage.cpp` 检查 NOR ID、物理容量、配置容量、七个分区的描述和当前运行槽。NVS 空间不足或版本不兼容时，拦截 Arduino 的自动擦除。检查失败、启动钩子缺失或 PSRAM 不可用时，钱包停止启动。保留原有数据，查明日志中的错误后再决定是否写入。8 MiB 板使用合并镜像会覆盖整个 LittleFS 分区。

ROM 读取 U7 时应用尚未运行，U7 必须已供电。[历史 rev A 样板](validation#com6-bring-up)由 U1 焊盘 74 给 U7 供电，焊盘 73 给 PSRAM 输入供电。已有 USB 辅助启动记录，独立冷启动仍需电气验收。`start_p4_board7_usb.ps1` 在临时设置 LDO 前检查指定样板的芯片身份和校准字，仅适用于该板。若已接通 USB Serial/JTAG，U7 空焊时仍可运行 [SRAM 诊断](../tools/p4_ram_probe/README.md)。

出厂镜像在 NVS、NVS 密钥和旧 SPIFFS 的位置也有填充字节，适用于空板。使用旧表的 32 MiB 板迁移时应保留这三个分区，在一次维护操作中分别写入 `0x2000` 的引导程序、`0x8000` 的分区表、`0xe000` 的 OTA 初始化数据和 `0x10000` 的应用。旧版第二槽从 `0x1f0000` 开始，仅 OTA 更新应用无法完成布局迁移。已启用安全启动或加密的设备须使用其配置对应的升级流程。迁移后的常规 OTA 只写非活动应用槽。若币种数据文件尚不存在，钱包读取旧 NVS 代币表，下次修改时写入 LittleFS。挂载失败时，仅在逐字节确认整个分区均已擦除后才会自动格式化。

独立的 `partitions/hexwallet-16mb-ota.csv` 恢复布局使用与 S3 AMOLED 配置不同的写入偏移。

| 分区 | 偏移 | 大小 |
| --- | --- | --- |
| nvs | 0x9000 | 24 KiB |
| otadata | 0xF000 | 8 KiB |
| recovery（factory） | 0x20000 | 3 MiB |
| ota_0 | 0x320000 | 5 MiB |
| ota_1 | 0x820000 | 5 MiB |
| storage（spiffs） | 0xD20000 | 2.875 MiB |

Arduino 会优先采用工程根目录的 `partitions.csv`。编译标准配置时应将该文件移出根目录。Arduino 默认将 OTA 初始化数据写入 `0xe000`，将应用写入 `0x10000`，因此恢复布局需要单独的烧录流程。

## 刷机

7 号板的 ROM 下载和首启日志使用 3.3 V UART0。将 USB 转串口适配器的 RX 接板上 `TX`（GPIO37），TX 接板上 `RX`（GPIO38），并共地。主 PCB 的 `USB1` 数据线接 GPIO22/23。首次连接可在 ROM 下载模式执行 `esptool --chip esp32p4 --port COMx chip-id` 和 `esptool --chip esp32p4 --port COMx flash-id`，核对硅片修订及 Flash 容量后再选择镜像。

1 号板先用 `esptool --chip esp32s3 --port COM7 flash-id` 确认 Flash 容量为 16 MiB。上传时使用编译 S3 显示版所用的 Arduino 核心和已通过校验的构建目录。将 `COM7` 替换为实际端口。

```powershell
arduino-cli upload -p COM7 --fqbn esp32:esp32:esp32s3:FlashSize=16M,PartitionScheme=app3M_fat9M_16MB,PSRAM=opi `
  --build-path build/ci-s3-display .
```

从 `min_spiffs` 迁移时，第二个应用槽从 `0x1f0000` 移到 `0x310000`，文件系统由 SPIFFS 改为 FAT。迁移前应保留 NVS 并备份文件系统数据。引导程序、分区表、OTA 初始化数据和应用须一并更新，仅通过 OTA 更新应用无法改变分区表。

UART 参数为 115200 8N1。使用预编译 SDK 的 7 号板会报告 `INFO diagnostic CLI only; protected credential storage unavailable`。凭据存储可用且初始化成功时，固件报告 `HexWallet authenticated CLI ready; use help`。此时认证服务已就绪，会话仍处于锁定状态。

## 安全启动、Flash 加密、eFuse

- eFuse 烧写不可逆。烧写前应在测试板上验证恢复镜像、签名密钥备份和回滚路径。
- `HEXWALLET_REQUIRE_VERIFIED_BOOT` 在 7 号板默认为 `1`，其余板型默认为 `0`。启用后，签名须通过安全启动、启动密钥策略、Flash 加密和受保护凭据存储检查。该宏不会烧写 eFuse。安全托管和本地审阅仍为必要条件。
- Flash 加密保护静态数据，安全启动验证代码真实性。7 号板的凭据存储还要求 NVS 加密。
- 应用程序报告 `running_from_ota_slot`，防回滚由引导程序控制。

## 尺寸

设备镜像默认不包含完整测试向量（`HEXWALLET_DEVICE_SELF_TESTS=0`）。CI 在主机上运行该套件。加密任务默认使用 24 KiB 栈，单次任务超时为 120 秒。主循环任务使用 32 KiB 栈。执行内存占用较高的操作后，可在实板调用 `wallet_worker_stack_free()` 检查加密任务的栈余量。
