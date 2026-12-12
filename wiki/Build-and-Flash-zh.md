# 编译与刷机

[English](Build-and-Flash) · [首页](Home-zh)

## 工具链

| 工具 | 这里使用的版本 |
| --- | --- |
| arduino-cli | 1.5.1 |
| esp32 core | 7 号板使用 3.3.13，其余档位使用 3.3.10 |
| LVGL | 9.5.0（`v9.5.0`） |
| Python | 3.x，用于 7 号板镜像检查、生成器和主机测试 |
| Visual Studio 2022 C++ 工具 | host 测试套件（MSVC `cl.exe`） |
| mbedTLS | `build/chain-mbedtls` 下的 3.6.5，用于原生链测试 |

```powershell
arduino-cli core install esp32:esp32@3.3.10
git clone --depth 1 --branch v9.5.0 https://github.com/lvgl/lvgl.git "$HOME/Arduino/libraries/lvgl"
powershell -ExecutionPolicy Bypass -File tools/prepare_lvgl.ps1 -Directory "$HOME/Arduino/libraries/lvgl"
```

准备脚本修复 LVGL 9.5.0 的五个软件遮罩回调签名：它们必须与回调类型的 `void *` 参数一致，不能通过强制转换函数指针调用。脚本校验修改前后的 SHA-256，可重复执行；遇到不同版本或本地改动会停止。Linux/macOS 使用 `pwsh -File` 执行同一脚本。

## 编译

带屏钱包（1 号板，默认）：

```powershell
arduino-cli compile --fqbn esp32:esp32:esp32s3:PartitionScheme=min_spiffs,PSRAM=opi `
  --library "$HOME/Arduino/libraries/lvgl" `
  --build-property compiler.cpp.extra_flags=-DLV_CONF_INCLUDE_SIMPLE `
  --build-property compiler.c.extra_flags=-DLV_CONF_INCLUDE_SIMPLE .
```

P4 墨水屏钱包（`esp32p4` 上必须显式指定 7 号板）：

```powershell
arduino-cli core install esp32:esp32@3.3.13
./tools/build_p4_board.ps1
```

无屏 CLI 构建省去 LVGL 和显示驱动。

```powershell
arduino-cli compile --fqbn esp32:esp32:esp32s3:PartitionScheme=min_spiffs `
  --build-property compiler.cpp.extra_flags=-DHEXWALLET_BOARD=6 `
  --build-property compiler.c.extra_flags=-DHEXWALLET_BOARD=6 .
```

`arduino-cli compile` 没有 `-D` 选项，所有宏都必须走 `--build-property compiler.{cpp,c}.extra_flags`。
在 Arduino IDE 里则把同样的宏写进 `HexWallet.ino` 旁边的 `build_opt.h`。

P4 无屏版将最后一个命令的目标改为 `esp32p4`，仍使用 6 号板。CI 完整构建 S3 显示、S3 无屏、P4 电子纸、P4 无屏四种组合。无屏版的 BOOT 引脚按目标选择：S3 为 GPIO0，P4 为 GPIO35；不同接线可显式定义 `HEXWALLET_PIN_USER_BUTTON`。

显示版命令同时启用 PSRAM：P4 使用 `PSRAM=enabled`，1 号 S3 AMOLED 使用 `PSRAM=opi`。P4 的 RGB565 完整帧需要 75,776 字节；板级分配器优先把显示缓冲放入 PSRAM，保留内部 RAM 给任务栈等用途。不能仅凭编译器的静态 RAM 统计判断运行时余量；实机仍需确认 PSRAM 初始化、最小空闲堆和任务栈高水位。无屏配置不依赖 PSRAM。

上述命令保留 core 的 UART 串口配置。使用芯片原生 USB 接口运行 CLI 时，须在构建和上传的 FQBN 中追加 `CDCOnBoot=cdc`，并按实际 USB 控制器选择 `USBMode`。UART 构建成功不等于原生 USB CDC 已启用。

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
| 32 MiB、SSD1680、UART | `-FlashSizeMiB 32` | `build/hexwallet-p4-v3` |
| 8 MiB、SSD1680、UART | `-FlashSizeMiB 8` | `build/hexwallet-p4-v3-8mb` |
| 8 MiB、N16、USB Serial/JTAG | `-FlashSizeMiB 8 -UsbSerialJtag -E029A01N16C355` | `build/hexwallet-p4-v3-8mb-usb-n16c355` |

两种布局的出厂镜像均为 8,388,608 字节，起始地址为 `0x0`，两个 OTA 槽分别从 `0x10000` 和 `0x410000` 开始，每槽 3,932,160 字节。8 MiB 布局的 LittleFS 位于 `0x7d0000`，容量为 128 KiB。32 MiB 布局的 LittleFS 位于 `0x800000`，容量为 24 MiB。预编译 SDK 生成的诊断镜像禁止写入认证凭据。

U7 空焊时，ESP32-P4 仍可从 USB ROM 下载并运行内部 SRAM 诊断。普通钱包镜像需要外置 Flash 才能断电保存。P4 v3.1–v3.99 的板级探测命令见 [SRAM 诊断](../tools/p4_ram_probe/README.md)。

出厂镜像在 NVS、NVS 密钥和旧 SPIFFS 的位置也有填充字节，适用于空板。使用旧表的 32 MiB 板迁移时应保留这三个分区，在一次维护操作中分别写入 `0x2000` 的引导程序、`0x8000` 的分区表、`0xe000` 的 OTA 初始化数据和 `0x10000` 的应用。旧版第二槽从 `0x1f0000` 开始，仅 OTA 更新应用无法完成布局迁移。已启用安全启动或加密的设备须使用其配置对应的升级流程。迁移后的常规 OTA 只写非活动应用槽。若币种数据文件尚不存在，钱包读取旧 NVS 代币表，下次修改时写入 LittleFS。挂载失败时，仅在逐字节确认整个分区均已擦除后才会自动格式化。

`partitions/hexwallet-16mb-ota.csv` 是 16 MB 布局，含恢复镜像和两个 5 MB OTA 槽：

| 分区 | 偏移 | 大小 |
| --- | --- | --- |
| nvs | 0x9000 | 24 KiB |
| otadata | 0xF000 | 8 KiB |
| recovery（factory） | 0x20000 | 3 MiB |
| ota_0 | 0x320000 | 5 MiB |
| ota_1 | 0x820000 | 5 MiB |
| storage（spiffs） | 0xD20000 | 2.875 MiB |

ESP32 core 只认 sketch 根目录的 `partitions.csv`，不认 `partitions/` 子目录。编发布镜像前先复制：

```powershell
Copy-Item partitions\hexwallet-16mb-ota.csv partitions.csv
```

同时在构建和上传的 FQBN 中设置 `FlashSize=16M`。不要在 8 MB 模组上用这张表。根目录存在 `partitions.csv` 时，它会覆盖菜单选择的分区；需要回到本页的 4 MB 构建时，先将该文件移出 sketch 根目录。

## 刷机

7 号板的 ROM 下载和首启日志使用 3.3 V UART0。将 USB 转串口适配器的 RX 接板上 `TX`（GPIO37），TX 接板上 `RX`（GPIO38），并共地。主 PCB 的 `USB1` 数据线接 GPIO22/23。首次连接可在 ROM 下载模式执行 `esptool --chip esp32p4 --port COMx chip-id` 和 `esptool --chip esp32p4 --port COMx flash-id`，核对硅片修订及 Flash 容量后再选择镜像。

```powershell
arduino-cli upload -p COM7 --fqbn esp32:esp32:esp32s3:PartitionScheme=min_spiffs,PSRAM=opi .
```

这个上传命令对应上面的 S3 显示版。上传其他配置时使用与其编译命令完全一致的 FQBN 和构建产物。

UART 参数为 115200 8N1。使用预编译 SDK 的 7 号板会报告 `INFO diagnostic CLI only; protected credential storage unavailable`。凭据存储可用且初始化成功时，固件报告 `HexWallet authenticated CLI ready; use help`。此时认证服务已就绪，会话仍处于锁定状态。

## 安全启动、Flash 加密、eFuse

- eFuse 烧写不可逆。烧写前应在测试板上验证恢复镜像、签名密钥备份和回滚路径。
- `HEXWALLET_REQUIRE_VERIFIED_BOOT` 在 7 号板默认为 `1`，其余板型默认为 `0`。启用后，签名须通过安全启动、启动密钥策略、Flash 加密和受保护凭据存储检查。该宏不会烧写 eFuse。安全托管和本地审阅仍为必要条件。
- Flash 加密保护静态数据，安全启动验证代码真实性。7 号板的凭据存储还要求 NVS 加密。
- 应用程序报告 `running_from_ota_slot`，防回滚由引导程序控制。

## 尺寸

设备镜像默认不包含完整测试向量（`HEXWALLET_DEVICE_SELF_TESTS=0`）。CI 在主机上运行该套件。加密任务默认使用 24 KiB 栈，单次任务超时为 120 秒。主循环任务使用 32 KiB 栈。执行内存占用较高的操作后，可在实板调用 `wallet_worker_stack_free()` 检查加密任务的栈余量。
