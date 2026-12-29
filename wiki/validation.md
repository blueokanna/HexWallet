> Dated validation log. Kept as the evidence trail; entries are not rewritten.

# HexWallet - validation

## 2026-12-29　Zcash NU8 透明收款与签名

主网在高度 3,685,000 激活 [NU8](https://zips.z.cash/zip-0280)。本次使用公开测试凭据和主机上的固件代码，未向主网提交交易。主网区块 3,706,853 的 388 字节交易来自 `zec.rocks` 与 `na.zec.rocks` 的 lightwalletd，两个服务返回相同原文。固件按 ZIP-244 计算的 RPC 交易 ID 为 `6042e21e38ab33697492f800805a0ad7fb89fa29f5e6ee3267831521a475e4b7`。

**隔离节点验收**使用 [Zebra 8.0.1](https://github.com/ZcashFoundation/zebra/releases/tag/v8.0.1) 的官方 Linux x86-64 发布包，压缩包 SHA-256 为 `bcca8c8d6b88b9e7dbba4244f14a5104cdbe906bd09f7c714045f94b4c551e4a`。Windows 上的 MSVC 探针运行真实 BIP32 和 ECDSA，手机批准由回调模拟。节点运行在无网卡的临时 QEMU Linux 虚拟机中。测试使用 `zcash_ledger_check.py` 的配置及交易检查，通过临时串口转发访问虚拟机回环地址上的 RPC。高度 104 的当前分支为 `77190ad9`，下一块为 `42e13092`。高度 105 的当前和下一块分支均为 `42e13092`。

| regtest 高度 | 已确认交易 ID | 区块哈希 |
| ---: | --- | --- |
| 106 | `73b56cd8463aee4da4f0267497f90b50d36aa14fb09b945d3fafe0b8602a4147` | `4d96f9924bb9d17b917ef9a459f210506c0ae4adc956d8707b3a2c2e7dbca760` |
| 107 | `7ee64c605067a4e70c39467ac26bdd6ffd50729ef2d6cfcece377e8ac0531302` | `7a1b4532b33349cb5ccd59acbd7bfb9b743ed01310adca0bc337aef6bb27069b` |

第一笔将成熟的 6.25 测试币拆为 6.2489 的 P2PKH 输出和 0.001 的 P2SH 输出。第二笔同时花费两者，输出 6.2498。两笔手续费各为 10,000 zatoshi。签名前后的交易 ID 均与节点一致。节点读回的 239 和 357 字节交易与提交的签名字节完全一致，输出脚本及金额也逐项相符。[载荷与签名字节](https://github.com/blueokanna/HexWallet/blob/main/tests/host/protocol-oracles/zcash-nu8-regtest.json)可用于离线重放。重建私链时区块和交易 ID 会变化。

**地址和拒签回归**使用 [Zcash 官方向量](https://github.com/zcash/zcash-test-vectors/tree/78321beacb0e0477e33cd002b56585a107c2708c)中 12 个账户的 36 个 P2PKH 接收器，以及 4 个带口令的 BIP39 派生样例。ZEC 与 ZERO 各核对 7 条有效路径的显示回调及手机应答，覆盖账户和索引上限，各拒绝 4 条无效路径。两个网络的第 1 号账户、找零分支、索引 7 在 `ZEC4` 和 `ZEC5` 布局下签名相同。

两条链各使用 0、1、8 个 P2SH 输入填满 8 个输入和 16 行审阅。地址、金额和签名字节与独立参考实现一致。第 9 个输入、第 17 行审阅、NU7 旧分支、审阅后金额重分配和被替换的输出地址等用例均拒签。ZERO 本次使用 ZIP-243 参考比对，历史节点记录保留在下方。[复验步骤](Testing-zh#zcash-与-zero)

**输入所有权**使用同一公开助记词和不同 BIP39 口令生成第二个钱包。两笔 Zebra 回执对应的载荷及两条链的混合输入样例都能在第二个钱包中解析，请求哈希与独立计算结果一致。签名阶段均返回 `WrongWallet`，签名输出为 0 字节。

**收款二维码**使用公开测试钱包的账户 0、收款分支、索引 0。主机上切换 ZEC 和 ZERO，中英文 LVGL 画面都通过了网络、地址和路径核对。quirc 从滚动前后的单色帧解出对应地址。另用 ZXing 2.3.0 核对 296 × 128 原图、222 × 96 轻度模糊图和 148 × 64 缩略图，12 次解码结果均与手机回复及独立派生一致。此项未使用实体屏幕或摄像头。

Arduino-ESP32 3.3.13 的 8 MiB、USB Serial/JTAG、E029A01N16C355 配置完成链接与镜像校验。应用 2,265,008 字节，每个 OTA 槽余量 1,667,152 字节，应用 SHA-256 为 `c6942d6281b2e5b82a31a6e7eb690909eb48784fb1daed2226d25c9cb44d31b1`。未刷写实板。生产钱包仍返回 `CustodyUnavailable`，SE051 不可导出派生和签名、实屏及实机批准待验收。

## 2026-12-20　7 号板诊断固件构建与主机验证

本次仅执行本地构建、反汇编、主机测试和模拟器验证。串口枚举为 0，未连接 COM6、写入 Flash、操作供电寄存器或驱动实屏。以下摘要对应本次本地构建产物，时间戳及构建路径可能影响重建结果。

| Arduino-ESP32 3.3.13 配置 | 应用字节数 | 单槽余量（字节） | 应用 SHA-256 |
| --- | ---: | ---: | --- |
| 8 MiB、USB Serial/JTAG、E029A01N16C355 | 2,264,528 | 1,667,632 | `8c890bf1f05168fb24e81307bf070b83e48ac97fcc1282946e406647b0ec3fc7` |
| 32 MiB、UART0、SSD1680 | 2,277,184 | 1,654,976 | `7e3fc69a06966a6f1bc756be266c2f2b9e0b29d3c6b0d77a31818deb2c62ad40` |

两种镜像均通过 DIO 80 MHz、修订范围、分区、写入计划和摘要检查。`initArduino` 的两处 NVS 初始化调用均指向 `__wrap_nvs_flash_init`。两种容量分别通过 46 个模拟断电点、组件迁移和双 OTA 槽边界检查。MSVC Release 和 Clang 22 ASan/UBSan 各通过 17 项测试，132 帧中英文画面逐字节一致，二维码解码结果符合预期。默认、SSD1680、HINK 和 N16 四种 SRAM 镜像通过 esptool 校验。[测试步骤](Testing-zh#7-号板启动与存储)

N16 当前仅启用 2 MHz、固定 25 ℃ 的 OTP 全刷。下方历史记录中的 30 字节局刷波形已移除。原样板插屏时的 RESET 故障尚未排除。独立冷启动、面板波形、按键装配、SE051 实卡托管和 PN7161 射频仍待实板验收。

## COM6 bring-up

### 2026-11-24　N16 最终镜像与 USB 辅助启动复验

用 `tools/start_p4_board7_usb.ps1 -Port COM6 -VerifyBuild build/p4-com6-n16-manual` 独立复验了 BUSY 低有效的最终应用（2,240,784 字节，SHA-256 `e8ddca0ee6faf768eb05219142017f577f481d6efcc2156857300dc611506e66`）。四段 ROM 校验全部匹配。应用打印 `e-paper BUSY active low`，随后在第一条屏幕 SPI 命令之前报告 `e-paper RESET stuck high (GPIO17, FPC pin 10)`；应用继续进入诊断模式。记录见 `build/audit-logs/panel-driver-final-assisted-verify.log`、`build/audit-logs/panel-driver-final-assisted-boot.log`。最终源代码的 ASan/UBSan 测试为 12/12，见 `build/audit-logs/panel-driver-manual-sanitized-test.log`。

辅助启动脚本在 Windows 暂时打不开原生 USB 端口时会重试最初的芯片身份读取。模拟测试覆盖短暂丢失端口后恢复、板卡身份不符时停止、稳压器寄存器写失败时停止。实板辅助启动成功。完全断电后，当前 U7 的供电接线仍依赖辅助启动。

### 2026-11-24　按用户提供的 HINK A/0 手册复核复位

附件 `HINK-E029A01-0629.pdf` 的 SHA-256 为 `234366db11036ab6dfe71d1768ebd79e9901fb2ca970be1f7bece9272fe05071`。第 7–8 页将 10 脚定义为低有效 RES#，9 脚定义为低忙、高空闲的 BUSY，8 脚接地选择四线 SPI。重新解析所附 EDA 主板网表，EINK_RST 只有 U1.18 与屏座 10 两个器件焊盘，EINK_BUSY 连接 U1.19 与屏座 9。ESP32-P4 封装表将 U1.18、U1.19 分别列为 GPIO17、GPIO18。

按该手册将 N16 配置的默认 BUSY 修正为低有效，GPIO17 先以输入模式预装高电平再打开输出。主机测试独立模拟低忙、高空闲以及输出锁存器上电为低的情况，12/12 项通过。COM6 的 SRAM 探针在拉低 1 ms 后采样：`profile=04 busy_active=00 rst_low=01 rst_latch/oe/gpio/hold=00010100`。输出寄存器为 0，输出已使能并由 GPIO 控制，推挽路由与输入采样均启用，单引脚保持位为 0，焊盘输入仍为 1。探针随即释放输出，弱上拉／弱下拉均读高 (`0101`)，屏幕命令与 BUSY 周期检测均未执行。日志见 `build/audit-logs/com6-n16-manual-probe.log` 和 `com6-n16-manual-ctest.log`。

接收端验收点在屏座第 10 脚，示波器地接第 17 脚。按第 18 页，VIL ≤ 0.2 × VDDIO，VIH ≥ 0.8 × VDDIO；VDDIO 应在第 15 脚实测。若需用电阻档定位，先断开 USB 和电池，比较不插排线、插排线时第 10 脚到板上 3.3 V 的稳定电阻。光学首帧、连续局刷和唤醒后首帧仍待真实复位成功后验证。

正式固件仅更新 COM6 的 `0x10000` 应用分区，2,240,784 字节，SHA-256 `e8ddca0ee6faf768eb05219142017f577f481d6efcc2156857300dc611506e66`。ROM 对四段镜像的摘要均匹配。辅助启动实录先打印 `e-paper BUSY active low`，随后报告 `e-paper RESET stuck high (GPIO17, FPC pin 10)`，在初始化及首帧前退出。原始记录为 `build/audit-logs/com6-n16-manual-write.log`、`com6-n16-manual-verify.log` 和 `com6-n16-manual-boot.log`。

### 2026-11-24 22:09　HINK 驱动复核与新版应用实测

复核了 A/0 手册中的四线 SPI 时序、128 × 296 黑白显存窗口和全刷顺序。Arduino-ESP32 3.3.13 的 `spiWriteNL` 从源地址按整字取数。屏驱动现将数据分段复制到对齐缓冲区，填零尾字，并按实际长度发送。HINK 命令和数据的 D/C、CS 切换保留 1 µs 建立和保持时间。写 HINK 显存、波形表和进入休眠前先等待 BUSY 空闲，发送刷新激活命令后要求观察到本次 BUSY 生效、释放。

Release 和 ASan/UBSan 主机测试各通过 12/12。测试从 LVGL 首帧核对了 4,736 个面板数据字节，覆盖非对齐源地址跨两个 64 字节块、尾字节、片选故障、BUSY 卡住和遗留 BUSY 脉冲。两次测试记录分别在 `build/audit-logs/panel-driver-audit-ui-tests.log` 和 `build/audit-logs/panel-driver-audit-ui-sanitized-tests.log`。

沿用板上 E029A01N16C355 档 4，仅写 `0x10000` 应用区。新版应用长 2,240,768 字节，SHA-256 为 `31026b19e5bb92dbf83c40752be237b80e33007dbcd82fa8f34ff2f407fd71e5`。写后校验阶段串口报错，随后独立连接 ROM，四段镜像逐段校验均匹配，辅助启动成功。新版应用仍报告 `e-paper RESET stuck high (GPIO17, FPC pin 10)`，在首次屏幕 SPI 命令之前退出。板上首帧、BUSY 极性和局刷光学效果仍待测。写入、独立校验和启动记录在 `build/audit-logs/panel-driver-review-write.log`、`build/audit-logs/panel-driver-review-verify.log`、`build/audit-logs/panel-driver-review-boot.log`。

### E029A01 排线照片核对（2026-11-24）

用户提供的照片可见 `E029A01-FPC-A1`、`SYX 1553`、`Date:20151223`。按照片中文字正读、金手指朝下的视角，最左为 1 脚、最右为 24 脚。用户报告的 `E029A01N16C355` 为面板标记；此图显示的是排线丝印，未拍到 PCB 屏座。按 E029A01 A/0 手册第 7 页及本板网表，9 脚为 BUSY，10 脚为低有效 RESET，12 脚为低有效 CS。PCB 屏座的 1 脚在 C47 一端，24 脚在 C42 一端。

公开拆机示例记载的丝印为 `HINK-E029A01-FPC-A1`。其 MSP430 示例以 `(P2IN & BIT5) == 1` 等待 BUSY，BIT5 掩码为 `0x20`，表达式在两种电平下均为假，不能用该示例确认 BUSY 极性。当前 COM6 证据停在 RESET 拉低失败，尚无成功复位后的 BUSY 波形。[拆机记录与示例](https://github.com/ieiao/hanshow-2in9-epaper/blob/master/main.c) · [E029A01 A/0 手册](https://github.com/ieiao/hanshow-2in9-epaper/blob/master/docs/HINK-E029A01-0629.pdf)

### 2026-11-24　重新插入 E029A01N16C355 黑白屏

用户确认此次面板完整标记为 `E029A01N16C355`。重新插屏后，在 COM6 先以 HINK 系列探针配置复测，再以 `-E029A01N16C355` 的档 4 探针独立复测，结果一致。后一次 MCU 实测为 `CS_GPIO idle/panel/nfc/idle=03010203`，以及 `PANEL=RESET_STUCK_HIGH profile=04 busy_active=01 rst_low=01 released_rst_pullup/pulldown=0101`。RESET 拉低 2 ms 后仍读高，切回输入并分别施加内部弱上拉、弱下拉均读高。先前同板拔屏的驱低、驱高读数为 `00`、`01`。本次尚未进入屏幕软件复位或刷新，BUSY 高有效是参考配置值。原始记录见 `build/audit-logs/n16-config-probe.log`、`n16-reseat-probe.log`、`com6-epd-fpc-removed.log`。

EDA 工程中屏座为华明通 `FPC0.5-WFB11-24P111-H20`（C42407951，0.5 mm、24 针、上下双侧触点）。在 PCB 顶视图中 1 脚靠 C47 一端，24 脚靠 C42 一端；第 10 脚为 RESET，第 15、16 脚接 3.3 V，第 17 脚接地。RESET 靠屏座的过孔中心位于工程坐标 `(2955,-590)`，距第 10 脚焊盘中心约 1.42 mm。优先断电比较插、拔排线时第 10 脚到 3.3 V 的稳定电阻，并按 1 脚对位核对排线。当前缺少屏座接收端的实测电阻和波形。

档 4 按同系列参考实现了 30 字节差分 LUT、窗口局刷、两份 RAM 同步及唤醒首帧全刷，BUSY 完成前保持本地批准锁定。12/12 个主机测试通过；`board_p4_n16c355` 连续三次切换同一窗口的黑白状态，并检查写入另一份 RAM 的像素字节。日志为 `build/audit-logs/n16-final-ctest.log`。待实屏验证的项目包括 BUSY 极性、首帧、连续黑白切换的残影、窗口外像素及休眠恢复。波形来源：[微雪 2.9 英寸黑白 V1](https://github.com/waveshareteam/e-Paper/blob/16d3b59ae20b55cc8672d3f0cdb8f8ce568a65c7/Arduino/epd2in9/epd2in9.cpp)。

本次只写 `0x10000` 的应用分区，镜像长 2,240,496 字节，SHA-256 为 `4d1c5b527384e62a32e1980d156171389fe70ba9f0045e55136ef5c960dd8584`，ROM 校验四段镜像均匹配。固件启动时打印 `E029A01N16C355, E029A01 family reference, 2 MHz, OTP full / 30-byte partial`，随后报告 `e-paper RESET stuck high (GPIO17, FPC pin 10)`，未进入首帧。详见 `build/audit-logs/n16-config-write.log`、`n16-config-verify.log`、`n16-config-boot.log`。

### 2026-11-24 屏幕与 PN7161 片选实测

核对用户提供的 `ProPrj_c26102103_2026-10-28.epro2` 主 PCB，按封装焊盘、铜线和过孔追踪，`EINK_CS` 从 U1.17（GPIO16）接到屏座第 12 脚，`SPI_NSS` 从 U1.14（GPIO13）接到 U3.1，`EINK_RST` 从 U1.18（GPIO17）接到屏座第 10 脚。三条布线各经过两个过孔。

COM6 的 SRAM 探针保持 SCK、VEN 为低，依次测得 `CS_GPIO idle/panel/nfc/idle=03010203`。按 `(EINK_CS, SPI_NSS)` 顺序，MCU 焊盘读回 `(1,1)`、`(0,1)`、`(1,0)`、`(1,1)`。随后 PN7161 的三次 SPI 写方向握手均读到 `00`，屏幕探针驱低 RESET 后仍读回 `1`，停止发送面板命令。负载端焊脚波形待实测。记录见 `build/audit-logs/com6-cs-probe.log`。

屏幕和 NFC 驱动在 SPI 事务锁内核对片选电平，选通失败时停止发时钟，释放失败时向调用方返回错误。`build/audit-ui` 的 Release CTest 11/11 通过，包括片选驱动与释放故障的注入测试。HINK 应用镜像 `build/p4-com6-hink-cs/HexWallet.ino.bin` 长 2,240,224 字节，SHA-256 为 `766f046280d0c3ca6fa4557bdf997d66ce06f08dc8f1d1231077ad81798fe18c`。

仅更新 COM6 的 `0x10000` 应用区后，ROM 校验四段固件均匹配。辅助启动后的应用仍报 `e-paper RESET stuck high (GPIO17, FPC pin 10)`，在屏幕 SPI 命令前退出。PN7161 应用驱动报告 `CORE_INIT failed`，本次启动日志未报告片选电平异常。写入、校验、启动原始记录分别为 `build/audit-logs/com6-cs-write.log`、`com6-cs-verify.log`、`com6-cs-boot.log`。

### 2026-11-24 HINK 专用 SRAM 程序复核片选与 RESET

COM6 上运行以 `-HinkE029A01` 构建的 SRAM 程序，日志见
`build/audit-logs/com6-hink-cs-reset-bias.log`。在不发 SPI 时钟的情况下，两路
片选的管脚读回顺序为 `03010203`。按（屏幕 GPIO16，NFC GPIO13）表示，
依次为（高，高）、（低，高）、（高，低）、（高，高）。接收端的实物焊盘尚未测量。

程序报告 `RESET_STUCK_HIGH profile=03 busy_active=00 rst_low=01`。
释放 GPIO17 再施加内部弱上拉、弱下拉，两种情况下均读高
（`released_rst_pullup/pulldown=0101`）。程序在发送屏幕软件复位命令之前退出，
本轮无 BUSY 响应或刷新结果。此前拔屏时 RESET 低/高读回为 0/1，见
`build/audit-logs/com6-epd-fpc-removed.log`。需要在实物插座定位故障，
GPIO 读回无法区分排线对位、接触异常、焊接短路或面板损伤。

独立的 NFC SRAM 测试三次读回方向字节 `00`，本轮 SE 地址有 ACK 但 T=1 读超时，
摄像头未返回完整 ID。应用回归中的 HINK、两种 BUSY 极性、共享总线初始化顺序与 NFC
测试共六项通过，见 `build/audit-logs/hink-cs-regression.log`。

### 2026-11-24 21:24 USB 重连后的显示复测

COM6 仍为同一块 ESP32-P4 v3.2。重连后被动监听和 `status` 均无回复，应用在重连瞬间的启动状态未知。此次进入 ROM 后、运行辅助供电脚本前，已读出 Winbond `EF 40 17`（8 MiB）。辅助启动时 HINK 固件四段摘要全部匹配。应用再次报告 `ERR: e-paper RESET stuck high (GPIO17, FPC pin 10)`，在发送刷新命令前停止初始化。

复核主 PCB 工程 `ProPrj_c26102103_2026-10-28.epro2`，`EINK_RST` 网络只有 U1.18（GPIO17）和屏座第 10 脚两个焊盘。屏座第 9、11 脚分别是 BUSY、D/C，第 15、16 脚接 3.3 V。此前插屏时 GPIO17 驱低／驱高分别读回 1／1，拔屏后分别为 0／1。屏座处的实际电压、排线 1 脚是否对齐，以及插屏和拔屏时 RESET 对 3.3 V 的断电电阻仍待现场确认。

本次记录见 `build/audit-logs/com6-reconnect-20261124-212344-rom.log`、`com6-reconnect-20261124-212425-verify.log` 和 `com6-reconnect-20261124-212425-boot.log`。

### 2026-11-24 再连接验收：HINK 固件一致，硬件故障仍在

用户确认继续使用 HINK-E029A01、Flash 供电未改，实物没有画面。本轮重新读取
COM6 身份为 ESP32-P4 v3.2 / `e8:f6:0a:ed:68:52`，USB Serial/JTAG。
未经辅助供电时 ROM 的 Flash ID 仍是 `00:007f`；运行板级身份校验及临时供电
脚本后识别为 Winbond `EF 40 17`、8 MiB。安全信息只读检查显示 Secure Boot
和 Flash Encryption 均未启用，未烧写任何 eFuse。

使用 Arduino-ESP32 3.3.13 重新构建 `-FlashSizeMiB 8 -UsbSerialJtag -HinkE029A01`。
应用长度仍为 2,239,744 字节，SHA-256 为
`0d65ea804409ecabaf2995d90b4c598c5d7bce28574ac409b2110c9bf9a78baa`。
ROM `verify-flash` 对 `0x2000` 引导程序、`0x8000` 分区表、`0xe000` OTA 初始数据、
`0x10000` 应用四段均返回 `Verification successful (digest matched)`。
板上已是本轮构建的固件，因此没有重复擦写，未改变 NVS 或密钥分区。

本轮重新编译并加载 SRAM 探测程序，带屏状态实测：

| 检查 | 实测结果 | 能证明的范围 |
| --- | --- | --- |
| SE I2C / T=1 | `0x48 ACK`，`INTERFACE_RESET_OK` | 接口复位成功，不证明 SKU、开卡或签名可用 |
| 摄像头 SCCB | `0x60`，ID `0x9281` | OV9281 身份读取成功，未验证 MIPI 图像采集 |
| PN7161 | 三次 `SPI_DIRECTION_NOT_READY`，MISO `00`，IRQ `00` | 控制器通信未建立，RF 未验收 |
| 屏幕 RESET | 输出低/高时读回 `01/01` | GPIO17 低电平未能建立，具体电气原因尚未定位 |
| 屏幕 BUSY | 上拉/下拉均读 `00` | 没有有效刷新证据；不能据旧探测器的高有效假设确认 HINK 极性 |

辅助启动后应用确认 HINK / 2 MHz / 25 ℃ OTP / BUSY 低有效，随即报
`ERR: e-paper RESET stuck high (GPIO17, FPC pin 10)` 并停止面板初始化。
同时报告 `diagnostic CLI only; protected credential storage unavailable`、
配对存储不可用和 `nfc=init-failed detail=CORE_INIT failed`。串口公开状态命令未收到
回复；当前应用要求实体 BOOT 长按开放 USB 数据，不能把无回复称为命令通过。
本轮未验收独立冷启动、PSRAM 容量/压力测试、屏幕刷新、四键、RF、实拍扫码或钱包签名。
代码的非主机 `WalletSession.cpp` 仍返回 `CustodyUnavailable`，修复硬件不等于补齐托管实现。

日志：`build/audit-logs/p4-session-hink-build.log`、`com6-session-flash-id.log`、
`com6-session-security-info.log`、`com6-session-probe.log`、
`com6-session-assisted-power.log`、`com6-session-verify.log`、`com6-session-boot.log`。
下一步为断开 USB 和电池后拔屏，再只接 USB 做 RESET / NFC 对照；等待现场操作确认。

### 2026-11-24 HINK-E029A01 型号复核与驱动测试

用户确认实物为黑白屏，标记 HINK-E029A01 / E029A01N16C355。此前微雪 G 型四色命令表不适用于
该 HINK 型号。已核对 HINK A/0 手册第 8、11–16、19 页：128×296、1bpp、低有效 RESET、
手册定义 BUSY 低有效、30 字节主机 LUT，以及 250 ns 最小时钟周期。原厂手册副本位于
`build/hink-reference/HINK-E029A01-0629.pdf`，SHA-256 为
`234366db11036ab6dfe71d1768ebd79e9901fb2ca970be1f7bece9272fe05071`。

档 3 采用手册规定的 `0x0C=CF CE 8D`、`0x3A=1A`、`0x3B=08`，通过 `0x1A=19 00`
提供室温值，用 `0x22=DF` 加 `0x20` 加载 OTP 并全刷。板上 TSCL/TSDA 未接外部温度计，
故跳过外部温度读取。该路径不使用 SSD1680 的内置温度选择和旧 RAM 指令，也不接受其 159 字节
局刷表。HINK 主机局刷波形尚未实现。GDEH029A1 参考驱动的 BUSY 极性与 HINK 手册相反，
因此提供显式 `HEXWALLET_EPD_BUSY_ACTIVE_LEVEL` 配置；没有据此认定实装屏属于某个变体。

`ctest --test-dir build/audit-ui -C Release --output-on-failure`：11/11 通过。新增 HINK 的
低/高有效 BUSY 板级测试，覆盖实际 LVGL 帧转换、相同帧跳过、全刷退路、休眠恢复、NFC 共用总线、
RESET 两种卡死电平、BUSY 超时/不响应，以及失败时批准屏障保持关闭。面板自测还拒绝不匹配的
SSD1680 波形表，检查 HINK 只发送一份 4736 字节 RAM。模拟测试不代表实物显示已经成功。

更新前通过辅助启动脚本再次核对 COM6 的四段 Flash，全部摘要匹配旧的 `build/p4-com6-8m-usb`。
旧应用重启仍报告 `ERR: e-paper BUSY did not assert after refresh`。日志为
`build/audit-logs/com6-hink-preflight.log` 和 `com6-hink-old-boot.log`。

HINK 的 8 MiB / USB Serial-JTAG 应用构建通过，文件为
`build/hexwallet-p4-v3-8mb-usb-hink/HexWallet.ino.bin`，长度 2,239,744 字节，SHA-256 为
`0d65ea804409ecabaf2995d90b4c598c5d7bce28574ac409b2110c9bf9a78baa`。
构建脚本验证了镜像芯片/容量/版本范围、ELF 摘要、分区表和工厂镜像布局。
新旧引导程序、分区表、OTA 初始数据的摘要一致。

首次写入因 USB 下载复位清除临时 Flash 供电而失败（`Failed to communicate with the flash chip` / `0106`），
记录在 `build/audit-logs/com6-hink-write.log`。辅助脚本新增 `-StayInBootloader`：完成身份、校准字、
JEDEC ID 检查并启用供电后保留 ROM 下载模式。紧接着的 esptool 操作必须用 `--before no-reset`，
避免再次清掉供电配置。此选项仅供这块经过身份检查的装配使用。

恢复供电并保持下载模式后，用 ROM 的未压缩写入路径将应用写至 `0x10000`；2,239,744 字节
写入完成，设备摘要校验通过，见 `build/audit-logs/com6-hink-write-powered.log`。
实际插屏型号经用户再次确认为 HINK-E029A01。
P4 真实 Arduino-ESP32 3.3.13 头文件编译检查也通过，包括显示档位 0/1/2/3 和 LVGL UI。
脚本增加 `-LvglSourceDirectory`，本机使用 `build/audit-arduino/libraries/lvgl`。
原有 UI 的 LVGL 枚举位运算产生弃用警告，无编译错误；日志为 `build/audit-logs/p4-hink-runtime-compile.log`。

新应用写入后的四段 ROM 摘要校验全部匹配，辅助启动后串口明确报告 HINK / 2 MHz / 25 ℃ OTP / BUSY 低有效，
紧接着是 `ERR: e-paper RESET stuck high (GPIO17, FPC pin 10)`。初始化立即失败，未发送刷新；
没有取得屏幕显示成功的证据。新代码把这个故障传播为 `ResetFault`，显示批准保持不可用。
日志为 `build/audit-logs/com6-hink-verified-boot.log` 和 `com6-hink-boot.log`。

结合此前插屏时 RESET 拉低仍读高、拔掉排线后能正常拉低的记录，当前排查重点为带屏负载下的 RESET
电气路径：断电检查排线接触面、是否偏位、FPC 座触点；测 GPIO17 到 FPC 第 10 脚的连通，
以及 RESET 与相邻脚/3V3 的异常短接。不能仅凭 GPIO 读回确定是排线、座子、PCB 还是面板损坏。
BUSY 极性和实际全刷效果仍需 RESET 恢复后验证；本次没有宣称屏幕已修复。

### 华邦 W25Q64JV 刷写与断电复测

用户提供的 `W25Q64JV.PDF` 将顶标 `25Q64JVSIQ` 对应到 `W25Q64JVSSIQ`，容量 64 Mbit（8 MiB），电压 2.7–3.6 V。临时开启 U1 第 74 脚的 3.3 V 输出后，ROM 稳定读出 `EF 40 17` 和 SFDP 签名 `53 46 44 50`。原分区表扇区为空白。

已将 8 MiB 版的引导程序、分区表、OTA 启动数据和应用分段写入 U7，从设备读回的四个文件均与本地文件逐字节一致。应用长 2,238,624 字节，SHA-256 为 `e008d2e7324be306891dcdbc4b27df9e3787adb77ebb81ede11a2b1a4f6e60fb`。USB 硬复位后应用打印 `INFO: display 296x128 (HexWallet P4 E-Paper 2.9)` 和诊断 CLI 启动信息。第一次启动报 PSRAM 未连接。启动日志报告安全凭据存储不可用及 PN7161 `CORE_INIT failed`。屏幕显示效果需要现场观察。

用户切断 USB 和电池供电并重新上电后，ROM 在 `SPI_FAST_FLASH_BOOT` 中重复报告 `invalid header`，U1 第 74 脚对应稳压器 XPD=0。通过 USB 重新启用 Flash 供电，ROM 再次核对四段固件摘要，全部匹配。为 PSRAM 的实际供电通道加载本机 1.8 V 校准配置后，USB 复位启动再次进入 HexWallet。独立冷启动仍受挂接在默认关闭输出上的 U7 供电限制。

已在此机测试 `powershell -ExecutionPolicy Bypass -File tools/start_p4_board7_usb.ps1`。脚本核对芯片身份、校准字和 Flash ID，配置易失的稳压器寄存器并复位。可选的 `-VerifyBuild build/p4-com6-8m-usb` 在复位前逐段校验 Flash 摘要。记录位于 `build/audit-logs/com6-w25q64-{write,readback,cold-start,assisted-boot}.log`。[USB 辅助启动脚本](../tools/start_p4_board7_usb.ps1)

### 启动 Flash 的供电复核

原始工程 `ProPrj_c26102103_2026-10-28.epro2` 与 `C26102103_R4.epro2` 的主 PCB 焊盘记录一致。下表按 ESP32-P4 封装脚号列出稳压器输出。板上的 `VO1` 至 `VO4` 是网络名称。

| U1 输出脚 | 芯片定义 | PCB 网络 | 同网负载 |
| --- | --- | --- | --- |
| 71 | `VDDO_FLASH` | `VO4` | U1.85 `VDD_IO_5` |
| 72 | `VDDO_PSRAM` | `VO3` | U1.41 `VDD_MIPI_DPHY` |
| 73 | `VDDO_3` | `VO2` | U1.59、67，1.8 V PSRAM 电源 |
| 74 | `VDDO_4` | `VO1` | U1.30 `VDD_FLASHIO`、U7.8 `VCC` |

按原始 PCB 的铜线、过孔和焊盘复核，上表每一行的焊盘均在同一条导电路径上。U1 至 U7 的六根 SPI 信号线也分别连通。`build/audit-logs/board7-flash-rail-routing.log` 列出了每个网络的焊盘。这是设计文件的连通性结果，实板电压要在通电时测量。

ROM 执行 `flash-id` 后保持在下载模式。随后通过 `--before no-reset --after no-reset --no-stub read-mem` 读取 PMU。Flash 稳压器控制字 `0x501151b8` 为 `0x00200100`（XPD=1），供 U7 的第 4 路控制字 `0x501151d8` 为 `0x40200000`（XPD=0）。Flash ID 仍为 `00:007f`。日志位于 `build/audit-logs/com6-flash-power-readback.log`。实板 U7 顶部料号和 U7.8 相对 U7.4 的电压仍待现场确认。按乐鑫参考接法，U7 与 `VDD_FLASHIO` 在 ROM 读片前由 `VDDO_FLASH` 供电。[芯片资料](https://documentation.espressif.com/esp32-p4_datasheet_en.html) · [供电设计指南](https://docs.espressif.com/projects/esp-hardware-design-guidelines/en/latest/esp32p4/schematic-checklist-esp32p4.html#internal-voltage-regulators-and-external-dcdc)

板 7 保留 OV9281 的 SCCB 身份读取。当前接线上的第 3 路为 PSRAM 供电，固件禁用原来请求该路 2.5 V 的 CSI 采集路径。该路径只适用于已核实 D-PHY 独立供电通道的板型。

2026-11-24，esptool 5.3.1 经原生 USB Serial/JTAG 识别出 ESP32-P4 v3.2。ROM 和 stub 均读到 Flash ID `00:007f`，SFDP 起始字节为 `00 7f ff ff`。没有取得可用容量，本次未擦写 NOR。附件主 PCB 的 U7 标注为 WT25Q64X（64 Mbit）。`ESP32-P4NRW32X` 的 32 MB 指封装内 PSRAM，用户拟装的外置 NOR 应按实装料号和 JEDEC ID 确定容量。

SRAM 诊断实测中，OV9281 在 `0x60` 两次返回 `0x9281`。U2 在 `0x48` 先后出现应答后读超时、三次无应答、T=1 接口复位成功（含 CRC 校验）的结果。PN7161 的三次 SPI 选择均读到 `00`，没有收到就绪字节 `ff`。在保持 NFC 片选为高时单独发送屏幕软复位，未观察到 BUSY 有效沿。尚未验证屏显、RF 读卡、卡内签名或实拍扫码。复现入口见[诊断程序](../tools/p4_ram_probe/README.md)。

最后一次硬复位后，ROM 选择 `SPI_FAST_FLASH_BOOT`，报告 `invalid header: 0xff7f0000` 和 `HP_SYS_HP_WDT_RESET`。本轮生成的 USB Serial/JTAG 32 MiB 配置应用为 2,294,768 字节，SHA-256 为 `e6d9f709bb2bebd15cd643f92e45f01616d6bddc9bb21c44de38440a1dd7209e`。诊断记录位于 `build/audit-logs/com6-*.log`。

## 2026-11-24　四键备份、Type 4 标签及 132 张主机画面

Release 和 ASan/UBSan 的 UI/NFC 测试各通过 8/8。两种界面语言均用公开的英文词句，以四键走完 12、15、18、21、24 词的创建、重输及恢复提交。真实密码实现通过三种词表的 ethers 对照和 9 个 BIP38 官方向量。主机注入 scrypt 工作区分配失败，分别在运行中及结果待领取时取消，检查工作区释放前已清零，任务可再次提交。生产策略仍要求安全托管。

66 个状态共 132 张主机渲染图，两套构建的 PBM 逐字节一致。NFC 测试运行实际 PN7161 驱动，SPI/NCI 控制器与标签响应由主机模拟。实物屏幕、射频、SE051 签名和手机广播仍待验收。[图库](UI-Gallery) · [本次构建与复现](UI-Audit-2026-11-24-zh)

## 2026-11-24　双向配对、完整 16 KiB 加密帧及 92 图更新

本次后续构建更新了同日的 UI／配对实现，旧记录和摘要保留。最新 [92 图界面审计](UI-Audit-2026-11-24-zh)、[配对格式](Mutual-Pairing) 与[钱包加固核查](Wallet-Hardening-2026-11-24) 记录当前产物。

Node Ed25519 验证设备挑战、手机回复和设备响应；原生及服务测试覆盖缺少扫码、篡改、公钥／nonce 替换、旧回复重放、跨设备、NVS 打开／写入／提交失败、60 秒边界、计时器回绕、NFC 离场和 USB／NFC 互斥。HMAC 原有 4,638 字节栈复制限制与 16 KiB 协议预算不一致，已改为分段认证。Node X25519／HKDF／ChaCha20／HMAC 对照通过 1、4,608、4,609、16,384 字节完整请求及响应；重放、16,385 字节载荷及末字节篡改被拒绝。相机、实体键及存储故障仍为模拟。

Release 与 ASan/UBSan UI 各 7/7，46 状态的中英文共 92 个 PBM 一致；收款 QR 可独立读回，314 字形逐字节复现。Chromium 验证 92 张图、46/46 语言筛选及 360/768/1366 px 同源 iframe 无水平溢出。安全、服务存储、生产策略、CLI 批准、签名审计和 SDK 回归通过；配对／完整帧互操作及服务生命周期另通过 ASan/UBSan。62 个 EVM 配置的 82 笔原生转账签名匹配 ethers。收款协议准入为 211 项，禁收 Hive／Ryo／Zano 共 3 项，不代表实卡能力。14 个 Ryo／Zano 手机请求均拒绝显示收款地址，底层编码器的 14 个独立对照用例也通过。配对测试已接入原生构建脚本与 CI；644 个本地文档链接有效。

旧主机测试环境已补充分段 HMAC，`tests/host/build.ps1` 全部通过；Node 也通过 `tests/host/link_pipe.exe` 验证配对及完整加密帧。此环境中的 SE051、相机、NFC 标签对应测试夹具和模拟外设，不代表实物验收。CI 同时运行真实 Mbed TLS 与主机 shim 的链路互操作。

7 号板最终应用文件 1,515,424 字节，程序空间 1,514,682 字节、静态内存 242,800 字节；芯片、分区、组件及 ELF 摘要校验通过。出厂镜像 SHA-256 为 `366ef10a08d4158eab45033cf3f899df50799e0e9dc53d612d9548ab55d340c0`，应用为 `ce54049b3857eea835d2ab5d56df351bb859604974e6b2cbecfb7b99b5bcc969`，ELF 为 `13491922c8ff681c284141daa577a0c54965d0851a59d4950e2ecd2c5a57c32f`。图库 manifest 摘要为 `8115a07667b7979e4631942b7ee60c870f5b03d5d03b0ef42fdc00e2b5ad3557`。

P4 SDK 已配置部分密码加速，最终链接图保留 SHA／MPI／ECC 硬件路径；未测运行性能和侧信道。Secure Boot／Flash Encryption／NVS Encryption 未启用，SE051 托管及相机未贯通，独立创建／恢复和本机 passphrase 尚未完成。当前 0 个串口；未刷机、提交、发布或新增节点入块验收。

## 2026-11-24　双语界面、88 张独立画面及 7 号板重建

横屏 UI 的 Release 与 Clang ASan/UBSan 各通过 7/7：英文／中文行为与帧导出、P4 两种 SPI 初始化顺序、S3 显示生命周期。44 个命名状态的两种语言共 88 个 PBM 逐字节一致，导出为独立 PNG；ZXing-C++ 从两种语言的收款首屏均读回公开测试地址。304 字形的 Noto 子集从固定 OTF 和 `lv_font_conv@1.5.3` 重新生成，`--check` 逐字节匹配生成文件和字符清单。所有画面为主机测试夹具。详见[中文审计](UI-Audit-2026-11-24-zh)、[English audit](UI-Audit-2026-11-24) 和[逐格图库](UI-Gallery)。

修复了英文按钮文字高度不足、配对指纹截断、串口确认码及配对正文无法四键滚动、重复批准回调、无效审阅残留、显示错误时 OTP 未清除和签名审阅入口静默截断输出数。不可完整显示的审阅文字（缺字、无效 UTF-8、方向控制符）不能授权。语言切换在活动审阅、配对、OTP 和待处理决定期间被禁止。真实按键事件覆盖语言切换、短按／长按、配对成功／拒绝、显示未提交及重复交付。资产夹具对 Ryo/Zano 按发布门控显示签名不可用。

重建的主机 `chain_probe` 与 `production_policy` 通过安全回归、`signing-audit all`、生产托管拒绝和协议 SDK 对照。EVM 的 62 个配置、82 个原生付款签名匹配 ethers；Solana、Cosmos 和广播适配器检查通过。本轮未新增节点入块证据。UI 测试的 seal 和显示提交为模拟，不能证明真实卡内签名及显示绑定。

7 号板 Arduino-ESP32 3.3.13 / P4 post-v3 / LVGL 9.5.0 构建成功，程序空间 1,513,240 字节、静态内存 242,904 字节。镜像分区、组件及 ELF 摘要校验通过。

| 产物 | 字节数 | SHA-256 |
| --- | ---: | --- |
| 空板出厂镜像 | 8,388,608 | `2f4f1f140a4113b79b742c4e3ddbf523b54d39f8ba5a4ee6c6db242ccc9f1106` |
| 应用镜像 | 1,513,984 | `4a71e5b82dcfb7d3f2dc8d19458b879417195123d728640aa34506c6f8fa6a0c` |
| ELF | 20,759,136 | `9d477cd1c7358ec369f374b4dabd53c78c015e01fa8c043a5130d555e5a37d84` |
| [图片摘要清单](ui-gallery/manifest.json) | — | `31f1dce7c7968e172f9796999eaa58a05e0e98fb590bd58934e549234e57d9f9` |

当前本机无串口；生产创建／恢复、BIP38、相机采集、实卡签名及实板性能仍未贯通。各协议动态详情和非横屏界面未全面中文化。上述结果不扩展 214/214 地址登记的含义。产物尚未刷机或发布。

## Gaia 与 Osmosis 的双向 ICS-20 到账、确认及超时退款

两个独立创世分别使用官方 Gaia v14.2.0 和 Osmosis v6.4.0。每条链初始均无 IBC 客户端、连接或通道。为匹配固件的固定路径，测试将 Gaia 的起始通道编号设为 141，Osmosis 从 0 起。`@confio/relayer` 0.12.0 执行 Tendermint 轻客户端、连接和通道握手，随后提交每笔收包、确认或超时所需的证明。两端使用公开的测试账户，签名与批准在主机固件中运行。本节记录隔离链的执行结果。主网付款、实体键批准和卡内签名仍待验收。

| 付款 | 源链发包高度 | 对端到账高度 | 源链结果 | 已核对的余额 |
| --- | ---: | ---: | --- | --- |
| Gaia → Osmosis，序号 1 | 32 | 30 | 高度 38 确认 | Osmosis 收款地址增加 1.234567 ATOM 的 ICS-20 凭证 |
| Osmosis → Gaia，序号 1 | 35 | 43 | 高度 42 确认 | Gaia 收款地址增加 2.345678 OSMO 的 ICS-20 凭证 |
| Gaia → Osmosis，序号 2，故意延迟中继 | 48 | 无收包 | 高度 61 超时退款 | 3.456789 ATOM 本金全额退回，发送者支付 0.002700 ATOM 手续费，对端余额无变化 |

| 交易阶段 | Gaia → Osmosis | Osmosis → Gaia |
| --- | --- | --- |
| 源链发包 | `6D105BA91CA4E8B910C2CE32D06FC4F77B32938EAB45EC8393A648994331050F` | `8CAC2BD9CE354F64268262AFAF9B9C4C67D37257872A1D939A35C0BC89AB2ED4` |
| 对端收包 | `417242F4804F1BF3B8EBF27C1DDDF4E48A1323C88A977549C252A2EC80E92AAC` | `2CB7549431E014935996686413A8B7E9C83E31B0625711C6812DF10DA4C71920` |
| 源链确认 | `E115418119BE8D96DFAFB994A305E234D678D2DB2DAECFF63FD9ED247F748F4A` | `FB05334876C9973CB0948AB603A8DCA582536D561D32B8A5558003DD12A3E464` |

对端余额按 `ibc/SHA256(transfer/<对端通道>/<原生面额>)` 查询。两次成功收包均记录 `received=true`，确认包结果为 `AQ==`，测试按字节核对其链上摘要。退款样本的发包交易为 `94CD998726E7495667696D3E9E3A4A502F6CA1F8F4CABA708A697DEFE67130AC`，超时交易为 `B773835489CB137949435133951F098F228EDDD4A1A84F1C5829AE912CA7AF0F`，对端查询为 `received=false`。确认和退款后，源链都已清除对应的 packet commitment。

这轮双链测试的创世文件 SHA-256 为 Gaia `46BBB4B057FB761042897A352CC9F5A77A721989D4BE55EB7B71ABDA8A579E8D`、Osmosis `C5D5DDEE3ECC2287083BF50489B85D49C9516B1B5DA344B53408D4B1BC89CE8C`。Osmosis 独立付款测试另建创世 `DB7FB4DB345C631865C1161A8C214ED4B8F99685DBD8CEA13AE22FBBAC38CD2B`，在高度 4 执行 1.234567 OSMO 的 Amino 付款，高度 6 和 7 分别确认限额授权与撤销。交易 ID 依次为 `A7A027DCD69861397E60B17A860147CF6A67FA668EC0654F3CE11020CFA1DA15`、`A8FB62C64A53546BB5C5E9C429EC1BFDA44E3EDA0CF6609EE3740B250622CAB6`、`FB6F0BD65B4F12EEF5CE25A68FC5611AF49FC9F4C470F324B06C7024977A979E`。链上查询核对了限额、到期时间、撤销后的空授权和 8,100 uosmo 总手续费。

### Reproduce on two private ledgers

Use the official Gaia v14.2.0 and Osmosis v6.4.0 binaries and a Release `chain_probe`. The Windows SHA-256 digests are `09b57ac4116498fd1fcb193d5c7a003feefbee71c2ce62b959d25f425a41b885` and `dd6ddd48697bc984adcc1a4fe372ca4a2cd5680ddea434973383a6a5e15fffce`. Both node homes and validator keys are temporary. Each run creates fresh genesis files and prints their digests and the resulting transaction hashes. [Gaia release](https://github.com/cosmos/gaia/releases/tag/v14.2.0) · [Osmosis release](https://github.com/osmosis-labs/osmosis/releases/tag/v6.4.0)

```powershell
npm ci --prefix tools --ignore-scripts
npm install --prefix build/ledger-tests/ibc-relayer --save-exact --ignore-scripts @confio/relayer@0.12.0
$env:NODE_PATH = (Resolve-Path build/ledger-tests/ibc-relayer/node_modules).Path
$probe = 'build/chain-native/Release/chain_probe.exe'
$gaia = 'build/ledger-tests/gaia/gaiad-v14.2.0-windows-amd64.exe'
$osmo = 'build/ledger-tests/osmosis/osmosisd-6.4.0-windows-amd64.exe'
node tests/host/cosmos_ledger_check.cjs $probe $gaia
node tests/host/cosmos_ledger_check.cjs $probe $osmo osmo
node tests/host/cosmos_ibc_ledger_check.cjs $probe $gaia $osmo
```

## 2026-11-24　横屏 7 号板、Cosmos 手机广播与 Gaia 节点回执

公开 BIP39 测试账户经主机固件的手机入口取得审阅和一次性签名。`tools/cosmos_payment.cjs` 根据原始请求独立重建 Cosmos 消息、手续费和签名字节，验证签名者和 RPC chain ID，然后广播。`tests/host/cosmos_ledger_check.cjs` 在独立创世的单验证人 Gaia v14.2.0 上测试。节点使用 `cosmoshub-4` 和 `uatom`，只监听本机。每笔均核对交易哈希、成功执行码和区块中的完整字节。

| 操作 | 高度 | 交易 SHA-256 | 链上查询 |
| --- | ---: | --- | --- |
| 原生 Amino `MsgSend` | 2 | `A859C612F70F6916005A81F94E16E145B52342227C3B815DE14DCA5C77C85E0E` | 收款人新增 1,234,567 uatom |
| `MsgGrant` | 3 | `2D793F03D8F50C21DF38FF4A54A0FC11822C5A2D1EE9F3F9AAD02C49E086BC60` | `SendAuthorization` 限额 1,234,567 uatom，到期时间与请求相同 |
| `MsgRevoke` | 4 | `523D98DC0F3B58A63A8B139817609115B586EDEDF1404B5DC8637823F556F689` | 授权列表为空，三笔总手续费 8,100 uatom |

Gaia 固定上游提交 `3aa6e5058b4cbb4729300b239abfabd9a5b5691f`，Windows 节点 SHA-256 为 `09b57ac4116498fd1fcb193d5c7a003feefbee71c2ce62b959d25f425a41b885`。安装 `tools` 的锁定依赖后运行 `node tests/host/cosmos_ledger_check.cjs <chain_probe> <gaiad>`。每次运行会创建新的临时创世和授权期限，区块哈希和授权交易哈希随之变化。[官方发行](https://github.com/cosmos/gaia/releases/tag/v14.2.0)

六条链的 24 笔 direct 双收款人交易与 CosmJS 完整 `TxRaw` 匹配。两条链各再匹配五笔，分别为固定路径 ICS-20、限额授权、撤销、零费和非零费 Amino 付款。公开 REST 端点报告 Hub 高度 34,015,254 的 `transfer/channel-141` 对接 Osmosis `channel-0`，Osmosis 高度 75,928,143 的 `transfer/channel-0` 对接 Hub `channel-141`，两端均为 `STATE_OPEN`、`ORDER_UNORDERED`、`ics20-1`。这两笔主机生成的 ICS-20 尚缺中继、确认包及对端到账。上述三笔 Gaia 回执只覆盖 Hub 配置的本地付款及授权。[Hub 通道](https://rest.cosmos.directory/cosmoshub/ibc/core/channel/v1/channels/channel-141/ports/transfer) · [Osmosis 通道](https://rest.cosmos.directory/osmosis/ibc/core/channel/v1/channels/channel-0/ports/transfer)

Release 和 Clang ASan/UBSan 均通过上述 34 笔完整 `TxRaw` 对照。手机广播测试覆盖两链的四种新消息，重建后核对交易、签名和 RPC chain ID。额度、被授权人或 RPC 网络与请求不符时拒绝广播。

7 号板使用 Arduino-ESP32 3.3.13、P4 post-v3、LVGL 9.5.0。构建脚本检查芯片和版本，`check_p4_image.py` 验证 ELF 摘要、合并镜像、双 OTA 和 `0x800000` 起始的 24 MiB LittleFS 分区。静态内存 242,520 字节。运行时栈、功耗、残影和实体按键仍待实测。

| 产物 | 字节 | SHA-256 |
| --- | ---: | --- |
| 空板出厂镜像 | 8,388,608 | `bb0f7e17e51925538f1a8d8ede70bf28db13e7e01c32dcbbd19d6037fb68448c` |
| 应用镜像 | 1,495,200 | `e070f1539e37b7af6b392c714d2dbeb955d450f4f3c9c7b8635af706b15a688b` |
| ELF | 20,708,392 | `332c00c4691c766ce08a13c7a5faf614834b01a2e89d76fdfae4eb3842c90936` |
| 十二幅横屏像素合图 | 9,455 | `62f8ef5544afe3498f3327a89473c162ef92f14ad3091c8e4ccaf20c7a690346` |

Release 和 ASan/UBSan 的 UI 与板卡测试各通过 5/5。两套构建从最终帧导出同一份 296 × 128 横屏画面合图，ZXing 从收款页读回 `0x70997970C51812dc3A010C7d01b50e0d17dc79C8`。主机 APDU 回归核对了认证状态和 BIP39 的对象间 PBKDF2 指令。软件会话限英文词表和至多 128 字节 ASCII passphrase。7 号板的生产会话仍返回 `CustodyUnavailable`，本机建钱包、BIP38、卡内派生签名和实拍扫码仍待贯通。[横屏画面](P4-Review.png) · [安全芯片](Secure-Element-zh)

## 2026-11-24　Zano 自建付款入块与独立收款扫描

手机构建器生成了两笔普通 v4 原生资产付款。主机固件从公开测试账户派生付款密钥，重建收款与找零输出，核对金额、0.01 ZANO 费用和 payment ID。模拟按键批准后，固件为每个输入生成 CLSAG_GGX。手机复核签名和全部证明，隔离脚本向本地节点提交交易。节点在内存池和区块中均返回相应交易 ID，入块后取回的完整交易与提交字节一致。

| 隔离测试链高度 | 交易 ID | 输入 × 环成员 | 字节 | 收款原子单位 |
| ---: | --- | ---: | ---: | ---: |
| 39 | `624fc5ce0e3de58c2f0cd6348e96344486704fbdd0d9a902c680199326d881a3` | 1 × 16 | 3,206 | 12,345,678 |
| 40 | `aacddd743c48b3200eceb5526368ff44bae858580c40c64790f19bfafbbe9e22` | 2 × 16 | 4,572 | 24,691,356 |

区块哈希依次为 `20fad720ec9da672e0766c68212bf4123d0460e37ca86436c97f16bc5ea36965` 和 `0ebde3d40897c6d70c0069fd84189f6b9de5650c730940634266231dd2235554`。上游 `simplewallet` 在付款前为新建的标准地址导出只读钱包。它随后同步区块，并通过 `payments 0807060504030201` 独立查到表中两个交易 ID、高度及金额。两笔各付 10,000,000,000 原子单位手续费。较早一轮的两笔入块记录以 `8646ee31` 和 `51223c12` 开头。

节点和收款钱包均编译自 Zano `b543053953f74c38a32d29a087ec586943b4a321`。测试仅将 testnet HF4 至 HF7 的 `AFTER_HEIGHT` 改为 1、2、3、4，使用创世哈希 `610f3b7d7bd87df12c4c56d7a48c111aa389700a49979d246c6366bf0243e5ed`。`zano_private_ledger.py` 使用成熟区块奖励与真实环成员。普通手机广播函数另行核对主网创世哈希。Release 与 Clang ASan/UBSan 均通过单输入恰好花完和双输入找零、错误归属、篡改、拒签、取消、超时、离场、旧 ID 及一次性领取检查。发布目录对 Zano 和 Ryo 开放地址，实板批准、卡内派生、key image 与签名仍待验收。复现命令见仓库 `tests/host/privacy/README.md`。

| 7 号板本次重建 | 字节 | SHA-256 |
| --- | ---: | --- |
| 8 MiB 出厂镜像 | 8,388,608 | `1b0f90e3cf3a323815f12b3b858b3738a2a9c774d4e5def88f1a6367693fa2e8` |
| 应用镜像 | 1,487,680 | `032045159891ddb14693eeea8d3310c5f4e52f98e26d9d5af9e779e75fee652f` |
| ELF | | `aa107579877d9da4dc73f5edc45b0d8e7e269f338a89975a95d1bfe7b834b375` |

7 号板静态内存为 242,504 字节。ELF 包含 Zcash 和共享 secp256k1 DER 签名符号，`nm` 未检出 `mbedtls_ecdsa_sign` 或 Zano 主机付款入口。反汇编显示 `cache_hal_init` 从 `0x40000000` 和 `0x48000000` 起分别使用选择器 3、16，共四次调用 `Cache_Invalidate_Addr`。24 MiB LittleFS 模拟通过 17 MiB 读回、46 次断写检查、保留凭据迁移和两个 OTA 槽的写入。PSBT 审计通过 172 项，0 失败；源码清单 SHA-256 为 `92d9544de28de63a51beb61725a910d8783b0942bc2be8c8b5a31555590783ae`。

默认配置重跑 `build_chain_native.ps1`，地址派生通过 214/214，日志以 `chain-native: probe and policy self-tests passed` 结束。PSBT v2 审计分别拒绝了缺少 amount、缺少 script 和空输出 map。输入要求锁定时间时，省略 sequence 按 final 处理；所有输入均为 final 时拒绝，双输入中另一输入使用 `0xfffffffe` 时接受并保留所要求的交易级锁定时间。

P4 无屏、S3 无屏和 S3 显示配置也完成链接。Release 与 Clang ASan/UBSan 的 UI 和板卡测试各通过 5/5，两种构建都从最终帧导出了与 `P4-Review.png` 逐字节相同的图片。ZXing-C++ 从中解出 `0x70997970C51812dc3A010C7d01b50e0d17dc79C8`。四张需求图与用户原件逐字节一致，双语 README 和 wiki 中 370 处相对链接均找到目标文件，公告表中 97 个来源网址均返回 HTTP 200。

Chromium `158.0.8127.36` 的 DApp 通过 EIP-6963 发现测试钱包并取得账户授权。在 Ethereum 高度 20,000,000 的本地 Anvil 分叉上，ETH 转账确认，Lido 铸出 855,865,592,928,634 份额单位，Uniswap V2 兑换收到 3,808,042 个 USDC 最小单位，ERC-721 代币 1 的链上所有者变为指定收款地址。四笔回执状态均为 `0x1`。第一次使用的归档 RPC 在等待 Lido 回执时超时，更换归档 RPC 后从同一分叉高度重跑通过。主机探针使用公开测试密钥及模拟批准，仍待在实板和手机上验证相同操作。

## 2026-11-24　Zano 主网验签、Ryo 官方观察钱包和固件重建

| Zano 主网高度 | 普通 v4 交易 ID | 输入 × 环大小 | 字节数 |
| ---: | --- | ---: | ---: |
| 3,916,101 | `7b3d2ebc61f636ba0e7e8846a74ec13621c08a4fb93e692c26abadbe720a7520` | 1 × 16 | 3,206 |
| 3,916,213 | `908710d3b0b1796916f8a2eaa6d3a882b70688297e3ec71916ee0cc877157563` | 2 × 16 | 4,572 |

两笔交易的费用均为 10,000,000,000 原子单位。原始字节、区块哈希和环成员来源都在 `tests/fixtures/privacy/zano-mainnet-payments.json`。手机重编码与原始字节一致，前缀哈希与节点交易 ID 一致。手机验证 CLSAG_GGX、资产成员、范围聚合、Bulletproof+ 和余额证明，拒绝 7,778 个截断输入及各类证明的篡改。两种主机构建的固件验签器通过三个真实输入。修正前缀哈希转标量后，固定上游对照通过 11 组、337 次固件调用。Zano 付款构建、实卡签名及钱包付款的节点回执仍缺。

官方 `ryod 0.6.1.0` 在隔离分叉高度 133 确认 `6310720fbc94aae9a4fb9a3bf72c553e02e44ebb5ca92e7502918567ad3e52b7`，高度 134 确认 `1cb93ff39b3688b69ab1713374e10d9cc14bdecf96a3de6aedb487b60f9daa39`。第一笔费用恰好为 0.1 RYO。官方 `ryo-wallet-rpc` 使用 testnet 创世块和同一组收款公钥，仅凭查看私钥扫出 12,345,678 和 24,691,356 原子单位，并核对交易 ID、高度、地址和全部 32 字节 payment ID。

Release 与 Clang ASan/UBSan 均通过 Ryo 费用上限与上限加一的测试。一个 109 成员环的有效请求恰好占满 16,384 字节应用帧并进入审阅，增加一个偏移编码字节被拒绝。16,368 字节载荷和 10,780 字节交易缓冲区的前一字节、边界及后一字节组合共 9 项复制检查通过。

| 7 号板当前产物 | 字节数 | SHA-256 |
| --- | ---: | --- |
| 出厂合并镜像 | 8,388,608 | `6df46f06f50e972e9b5d94de5d7913ce0ab5a3c5c24a23c76438d5a5bcf053af` |
| 应用镜像 | 1,487,680 | `772f37189ddd0ee6e847d20e65721de5cc9ecd20cc43cb86022c85a7daef4fc6` |
| 应用 ELF | | `4bbada9aa19d5fa9aa2e658f8a9ea0b787c98cb51514301ab2da0ab5cf139e27` |

四种固件均完成链接。7 号板静态内存为 242,504 字节。24 MiB LittleFS 模拟通过 17 MiB 读回和 46 处断写。`nm` 确认共享 DER 签名器和 `zcash_sign_request`，`cache_hal_init` 反汇编有四次 `Cache_Invalidate_Addr` 调用。PSBT 审计通过 172 项，源码清单 SHA-256 为 `e4756fddd4b5e217472e9b88b9d7cdde99cd255dc14d117564fa25b3f7cd15c2`。实板运行时测量和实卡付款仍待验收。

## 2026-11-24　Ryo 隔离链付款与 7 号板镜像

官方 `ryod 0.6.1.0` 离线挖出 testnet 的前 46 个非创世区块，随后在 `--stagenet` 模式下继续使用该数据库。此次隔离分叉的创世哈希为 `7a39f4eb486def57a3ff7364f6f0f170b316e07768960f97ee7c65430c967a65`，高度 46 的哈希为 `82a1379cf489d5759cc219aa983b57ae295d3545cf8586a13127128c143081f7`。测试从分叉后挖出的成熟输出取资，按节点返回的全局索引、一次性公钥及承诺构建 25 成员环。

| 输入数 | 交易哈希 | 区块高度与哈希 | 收款原子单位 |
| --- | --- | --- | ---: |
| 1 | `b4e5f565503db44221e13c99642ddaf69ba8b1818bb63d828c499c26a1d9828c` | 133 · `b4252482bfceaa00ad024e050e678352ebb65c807d01839aa658ec7ef8853b46` | 12,345,678 |
| 2 | `4733cdec6c78fb967e697b4a37929498824e8ac6b940ef4af89053197b6a00b6` | 134 · `d91d8f8d2353b9619cc5209d698f322af712908ae9d113d809b2fed2348926ed` | 24,691,356 |

手机侧使用查看密钥验证资金归属与金额承诺，并以真实输出的一次性公钥验证 key image 的单成员环签名。测试中的 key image 由公开测试账户生成。主机运行固件的 `BEGIN_SIGN`、模拟面板批准、worker 签名和一次性 `RESULT`。手机侧复核交易与 MLSAG，测试脚本向隔离节点提交。两笔均先出现在内存池，入块后按交易 ID 取回完整字节，收款方用查看密钥扫出金额和完整的 32 字节 payment ID。发布手机广播函数固定核对 Ryo 主网创世哈希。实卡 key image 导出、实板批准和公网付款仍待验收。

Release 与 Clang ASan/UBSan 各完成四笔主机批准的付款，固定上游每轮验证 4 个原版 Bulletproof 和 6 个 MLSAG。取消请求、超时、拒绝、离场、旧请求 ID、重复领取及未获准的 Zano 签名请求均未返回签名。默认目录仅开放两币地址。PSBT 审计通过 172 项，0 失败，源码清单 SHA-256 为 `bed1dfc5f9b161b24044ef1c90cbea5ad26cc8b453c2ea061f9688150a9c90db`。

| 7 号板产物 | 字节数 | SHA-256 |
| --- | ---: | --- |
| 出厂合并镜像 | 8,388,608 | `8a6ea9dedef0201116971d990f148f66b1ec28d0c1cb09fc83c46df2981f67ce` |
| 应用镜像 | 1,487,680 | `af3d8227f9f008ea1233dd97fe201bafadbf0d684649f5a6bbf083f3da39385d` |
| 应用 ELF | | `b6046904eed8d8362e76e679979d2b119869b06272cdc3a119ee0e4d7c7e9525` |

四种固件配置均完成链接。7 号板静态内存为 242,504 字节，较缩减 Ryo 请求缓冲区前少 4,864 字节。24 MiB LittleFS 模拟通过 17 MiB 读回、46 个断写点、凭据迁移、双 OTA 和出厂写入。此 ELF 的网络配置数为 246，包含共享 DER 签名器与 `zcash_sign_request`，`cache_hal_init` 保留四次缓存失效调用。7 号板编译器报告的单函数栈帧包括 `ryo_phone_prepare` 688 字节、`ryo_bulletproof_verify` 2,848 字节及 `ed25519_extended_add_scaled` 3,824 字节。worker 运行时栈余量、实板时延和功耗仍待测量。

## 2026-11-23　Ryo 费用与两币手机地址复验

| 项目 | 输入与结果 |
| --- | --- |
| Ryo 手续费 | 上游 `FORK_FEE_V2` 按第一输入环大小计费一次，再按整笔字节数计费。两笔 25 成员环付款长 2,836 和 4,586 字节，费用分别为 13,884,765 和 14,739,257 原子单位。余额守恒且少付一个单位的付款在签名前被拒绝。 |
| 签名后端 | `payment_interop.py` 共 116 项，Release 与 ASan/UBSan 通过。上游 `MLSAG_Ver` 接受两笔付款的全部三个输入签名，完整签名字节的 SHA-256 分别为 `98aed1a1d9577e19330ee33f9e973d1bb980989b9b6046628d32225b2eb9fbc6` 与 `902140b8930f7f9cb16ce547e6aed2a50e20987275ad9e9f8fe0c516007eabc1`。下方早一轮的两笔签名使用较低手续费。 |
| Ryo 节点 | 官方 `ryod 0.6.1.0`，发布压缩包 SHA-256 `fd7e031c255e2c4e89edb826b7a6a34bb91555001d4ad0495d320d0f6c621902`。独立数据目录、离线主网配置、高度 1，向 `/sendrawtransaction` 提交两笔签名交易均返回 `Failed / invalid output`，内存池为空。该高度尚未启用 Bulletproof，夹具的全局输出索引也为合成值。成熟可花输入、真实环成员、当前分叉入块与收款扫描仍缺。 |
| 手机地址入口 | 使用公开测试助记词、真实应用回调及模拟面板，在 Release 与 ASan/UBSan 核对 14 项。独立 BIP32、Keccak、Edwards25519 及 CryptoNote Base58 计算覆盖非零账户和索引、显式标准地址、子地址及路径超长拒绝。Ryo 官方校验器识别 6 个地址响应。离线 `zanod 2.2.3.609 [2ae520c]` 对 5 个有效地址响应执行 `get_integrated_address`，所得集成地址及 payment ID 均与独立结果一致。Zano 发布压缩包 SHA-256 `449caa4c21e4c24d3749374ee56ea06ea2e646861af38268738c3019bcea692c`。这些 RPC 仅验证地址编码。 |
| PSBT 与固件 | PSBT 172 项通过，0 失败。源码清单 SHA-256 `4b0e616386b947548dbae436ae616d7651373723751e89158c4b898ee7541e6e`。四种配置均构建成功。7 号板出厂镜像 8,388,608 字节，SHA-256 `1e4bffcd968a6b8d1c6c18d3c2a1f030ad4dae674b408b4bbea0d5cae0830d96`。应用 1,468,688 字节，SHA-256 `32dba78fdf5992c7048c4a779bfb778e44a94a3a93e521fb70520d4142e46690`。应用头 ELF 摘要与实际 ELF 的 SHA-256 `6872a8b002a2fb08b2678e48244553b504d763ca79536093b37e72cb06403ae1` 一致。 |
| 存储与 ELF | 24 MiB LittleFS 模拟通过 17 MiB 读回、46 处断写、保留凭据迁移、两个 OTA 槽与出厂镜像写入。已复核当前 ELF 的共享 DER 签名器、`zcash_sign_request`、246 个网络配置和 `cache_hal_init` 的四次缓存失效调用。 |

## 2026-11-23　付款签名、浏览器与 7 号板镜像复验

| 复验项目 | 产物及范围 |
| --- | --- |
| 全链主机套件 | 固定 Mbed TLS 3.6.5 的 `build_chain_native.ps1` 完成，输出 `chain-native: probe and policy self-tests passed`，包含本轮付款回归。`policy_check.ps1` 通过注册表与无界字符串拷贝策略检查。 |
| Ryo 与 Zano | `payment_interop.py` 在 Release 和 Clang ASan/UBSan 构建各通过 115 项。上游 `MLSAG_Ver` 验证了 Ryo v3 单输入和双输入交易的三个签名。两笔完整签名交易的 SHA-256 分别为 `afe670a34e65508b30af8fcf436c6620ef202289fda2a06f8a40b7e880c8ae5c` 和 `7a89f99a5d7ed628764644a4073a77be573bb35feb9e05f8b92eb68a4c6036ea`。Zano 覆盖普通 Zarcanum 输出构造、归属扫描、资产和金额承诺。这些交易使用合成输入；原生节点入块待验收。 |
| PSBT | 172 项通过，0 项失败。`BitcoinTransaction.cpp` SHA-256 `ddb5f1980e505f27c80b7141908abb53633ce072dc61b2b38c11db50d6b0edac`，本轮 `build/psbt-audit/source-hashes.json` SHA-256 `9c849044d877ca41a852c8e287b28a267408bfecfc90bc52c748445ec621ee88`。 |
| Chromium DApp | Chromium 158.0.8127.36 的页面通过 ethers EIP-6963 发现、请求账户并提交交易。公开测试密钥、模拟设备按键和应用层测试管道。设备拒签、审阅中离场、签后 RPC 换链、同一载荷被另一把密钥签名，四种情况下合计零次广播，nonce 未变。 |
| Ethereum 本地分叉 | 高度 20,000,000 的归档状态。ETH 转账 `0x06735e8183cf556ebf66a568c1684eeeab210bf009802715c490a04eecb1c52a`，Lido `0xa1d4ef450a6a1e0245c236113d83e6c058a8e0dd79292cb3ff72858c3768f8dc` 增加 855865592928634 份额，Uniswap V2 `0x10de43a40be126d25f6f54c6b9a4945adce14e923ed69d0d03e51671f149bd45` 到账 3808042 USDC 最小单位，ERC-721 `0xb9f00c20d1fc7568647ba7d84ee6835ad503dde05ebb584a6f337f2606eec00d` 核对新所有者。四笔回执状态均为 `0x1`，仅广播至本地 Anvil。 |
| 新 7 号板诊断固件 | 合并镜像 8,388,608 字节，SHA-256 `7407dc55a8b303f64d9d5d2d7bf03bc66399e1d6fcda36dca6cfec88ab83ecc4`。应用 1,468,480 字节，SHA-256 `f96a546c4393fb2dbf461143e8ac5ef24b1c2bfa3dbf40b0a2e809a9abd51c1f`。内嵌 ELF 摘要 `7784868df5e09b81953fe6616c07838d04b21724474f6875d02437d7aebeca0d` 与 ELF 文件一致。S3 有屏、S3 无屏和 P4 无屏配置均完成链接。 |
| Flash 与公告 | 在本轮出厂镜像上重跑 24 MiB LittleFS 模拟，17 MiB 读回、46 个断写点、旧凭据迁移、两个 OTA 槽和出厂写入检查均通过。ELF 中 `kNetworkProfileCount` 为 246。重新核对了共享 DER 签名器符号与 `cache_hal_init` 的四处失效调用。[97 条公告](P4-Advisories-2026-11-23.csv) |

上一轮新增付款输出解码时，出厂镜像 SHA-256 为 `21ce2dcf1534364faee7ac4b702749441f5984538f23460aaa47fe44a24495c6`，应用 SHA-256 为 `6e63e6826e69037a84e76a1d1090145bf526636bf1844b8129dcfebf75810b89`，ELF SHA-256 为 `b6c61fb9cb74d10b5ead68db6938218f7ba9a74036c367a078691e74aec5ca2c`。下方保留更早两轮各自的镜像记录。四份原始截图的逐项核对及实物验收缺口见[功能与安全核对](Capability-Review-zh)。

## 2026-11-23 当前源码复核

| 项目 | 实际执行及结果 |
| --- | --- |
| Bitcoin PSBT | `tests/host/psbt_audit/run.ps1` 重新构建并执行，172 项通过，0 项失败，退出码 0。`BitcoinTransaction.cpp` 的 SHA-256 为 `ddb5f1980e505f27c80b7141908abb53633ce072dc61b2b38c11db50d6b0edac`。逐项结果和运行前后校验的源码清单位于 `build/psbt-audit`。 |
| v2 输出 map | 遇到终止符后同时检查 amount 和 script。缺任一项、两项均缺、只有派生字段均返回 `MissingField`。真实归属和伪造归属分别通过或拒绝。 |
| required locktime | 高度和时间锁分别进入最终交易。省略 sequence 时按 final 处理。所有输入均 final 时拒绝强制锁定请求，另一个输入设置非 final 即可使整笔交易的锁定生效。 |
| 曲线 | Ed25519 与 X25519 主机自检通过，含 RFC 7748 的 1,000 次迭代及 Ed25519 公钥转换。转换拒绝非规范编码、无曲线点、单位元、小阶和含扭率分量的点，失败输出清零。Clang ASan/UBSan 构建通过同一组测试。 |
| 隐私证明 | 固定上游验证器对照 Ryo MLSAG、Zano CLSAG_GGX，共 11 组、337 次固件调用。Ryo 原版 Bulletproof 共 13 组、48 次调用。Ryo v2/v3 type-3 完整交易验证共 4 组夹具、214 次调用。两币的真实付款构建、卡内签名及各自节点的入块记录仍缺。 |
| 屏幕 | 普通及 ASan/UBSan 构建各通过 5 项 UI/板卡测试。三幅单色帧导出的 PNG 字节一致，SHA-256 为 `8da76505c88cff13a77074323294770e070728503af9bfd3680207c2ade096d3`。ZXing 从完整收款页读取 `0x70997970C51812dc3A010C7d01b50e0d17dc79C8`。[显示画面](P4-Review.png) |
| 7 号板构建 | 合并镜像 8,388,608 字节，SHA-256 `96ac914f4d4d18de5305a299d1718277644800e1497bfd7616a8b0c20da2cff5`。应用 1,468,480 字节，SHA-256 `5a7d96e2235be4ee6eaca93d9b8d639c7edc10635ccc5813946ca866c0f71304`。ELF SHA-256 `a04d44c20a09e7ae4b7a67efef77b3edc0a22ad80f30542a0d97718e8fb3d4d6`。板卡仍待实测。 |

## 2026-11-23　7 号板诊断镜像和主机验收

7 号板使用 Arduino-ESP32 3.3.13 和 LVGL 9.5.0 构建。该轮空板镜像 `HexWallet.ino.merged.bin` 的 SHA-256 为 `6356dffc6bad91e131fedb4755efa3ac81dbaefa87a7631b526f2ec18b57840b`。应用 `HexWallet.ino.bin` 为 1,467,664 字节，SHA-256 为 `a7a42a6ffb7ebd97490153cfd6862712456bd3a8e4c65918a7cdac5f6e6529b2`。该轮公告使用的 ELF 摘要为 `e4afa56737470757888761e5a53e9c0d05d61099dd18502bb9b3260d49ef8027`。

| 检查项 | 已验证的范围 |
| --- | --- |
| Flash | 32 MiB 布局，出厂镜像 8,388,608 字节，`assets` 分区 25,165,824 字节。镜像与二进制分区表由 `tools/check_p4_image.py` 校验。 |
| 代币持久化 | `p4_token_storage` 链接固件的注册表、编解码和存储代码。在主机上验证旧版 NVS 迁移、首次提交、短写、同步失败、关闭失败、替换失败，以及删除最后一条记录后重新挂载。 |
| 断电和升级模拟 | `p4_storage_check.py` 在 LittleFS 模拟 Flash 上写入并读回 17 MiB，覆盖 16 MiB 地址边界；46 个写入中断点均能恢复完整记录。按构建的 `flash_args` 模拟旧布局迁移后，NVS、密钥及 SPIFFS 保留；模拟两个 OTA 槽的擦写后，数据区摘要一致。 |
| 目录和 EVM | 214 个目录配置通过地址或账户公钥派生与能力一致性检查。62 个 EVM 配置的 82 笔原生转账经过手机协议审阅，签名字节与 ethers 一致；同时检查链 ID、付款地址、收款地址、金额和最高费用。 |
| Bitcoin Gold | Core v0.17.3 的本地 regtest 在高度 2002 确认了三笔固件签名交易，分别花费 P2PKH、P2SH-P2WPKH 和 P2WPKH 输出。每笔交易对比 PSBT v0 和 v2，两者均接受显式或默认 `0x41`，并拒绝 Bitcoin 的 `0x01`。 |
| Bitcoin | Bitcoin Core 32.1 在 regtest 高度 111 确认四笔付款，覆盖 P2PKH、嵌套及原生 SegWit 和 BIP86 Taproot。Taproot 的 64 字节 DEFAULT 和 65 字节 ALL 签名分别通过 `testmempoolaccept`，其中 DEFAULT 交易入块。 |
| Litecoin 和 Groestlcoin | Litecoin Core 0.21.5.8 在高度 111、Groestlcoin Core 32.1 在高度 126 各确认三笔付款，均覆盖 P2PKH、P2SH-P2WPKH 和 P2WPKH。Litecoin 验证范围为透明交易。 |
| Dogecoin | Dogecoin Core 1.14.9 以默认费用策略在高度 111 确认 P2PKH 付款 `d6437a9e222fede9a61fbdc8b55c631470cd5c743f6696a89420f7179dc3ddef`。主机捕获的审阅金额以 DOGE 显示，费用为 0.00193 DOGE。对同一笔付款，费率上限再加一个 koinu 时，两种 PSBT 均被拒绝。 |
| Bitcoin Cash 和 eCash | Bitcoin Cash Node 29.2.0 与 Bitcoin ABC 0.34.5 在各自 regtest 高度 111 各确认一笔 ForkID 0 的 P2PKH 付款。与节点核对脚本和金额时，BCH 使用八位小数，XEC 使用两位小数。 |
| ZERO | 使用 v4.0.0 发布包中的 `zerod` 在隔离 regtest 上开采 720 个区块使 coinbase 成熟。节点在高度 721 确认固件签出的第一笔付款，在高度 722 确认合并 P2PKH 和 P2SH-P2PK 两个输入的第二笔付款。两笔均核对上链输出脚本和金额。 |
| ZEC | Zebra v7.1.0 在隔离 regtest 高度 105 激活 NU7，并在高度 106、107 确认了两笔 ZIP-244 交易。第二笔交易同时花费 P2PKH 和 P2SH-P2PK 输出。 |
| 本地账本 | ETH 主网高度 20,000,000 的本地 Anvil 分叉执行转账、Lido、Uniswap V2、ERC-721，4 笔回执均为 `0x1`。Solana LiteSVM 执行 8 笔，覆盖 SOL 转账、单发行量 SPL 转账、委托与停用、SPL Token Swap 和 Orca。 |
| 其他独立核验 | Aptos 的两个链 ID 已与 SDK 对照完整签名交易。ZEC NU7、ZERO 和历史 ZEC NU6.2 透明交易已与独立序列化及签名逐字节比对。 |
| Aptos 本地入块 | 官方 Aptos CLI 9.6.0 运行单验证人节点，使用隔离创世和链 ID 2。经手机协议批准的付款在区块 11、账本版本 22 执行成功。收款地址增加 12,345,678 octas，付款地址扣除相同本金和 10,335 gas × 100 octas。交易 ID `0x6013b9236f34906141fc2420f8314b1ed911c188d203e2c17db355847960dd04`，区块 `0x90392f87d525ec5debaccf533cd4c7972f3c9c2ae54f42b97717227e85a36168`。 |
| Cosmos SDK | ATOM、OSMO、TIA、KAVA、LUNA 和 LUNC 各测四组账户号与序号，覆盖两个字段分别为零和非零。24 笔双收款人付款均经手机协议回调审阅，逐项核对派生地址、路径、收款人、金额、费用、链 ID、备注和签名后的完整 `TxRaw`。其中六笔使用空的费用币种列表表示零费用。对照实现为 CosmJS 0.39.0。本次为离线 SDK 对照，六条链的原生节点验收待完成。 |

实板待测项目包括 32 MiB Flash 的高地址寻址、断电恢复、共享 SPI 同时刷屏和 NFC 通信、刷新延迟与残影、功耗、任务栈余量，以及 SE051 实卡签名到手机广播。生产钱包会话当前返回 `CustodyUnavailable`。完整的逐链节点验收仍待完成。

| 本次本地账本 | 高度 | 双输入交易 ID | 区块哈希 |
| --- | ---: | --- | --- |
| ZEC NU7 | 107 | `8c6ccbc63cb7ef88c19e960bfdcd8b8b3dfdb55f0547220c8387583239bfa3a6` | `b7c4ce3877916b5227c60a94094fcf2dbdb8cdff4364076291e73f3a300a5faa` |
| ZERO | 722 | `0731277a60c0945b879195823f337cae2ae5b6ff2337aed3c490058a0faf9069` | `0e999532d0a65a89593d9228b80f3e1ccc5b28962cfc1d9a3bdb1cb94b42447e` |

下表列出按币种启动原生节点的 16 笔 PSBT 付款。每个配置在主机上对同一付款分别审阅 PSBT v0 和 v2，两种格式生成同一笔交易。区块高度属于各自独立的 regtest。

| 节点 | 高度 | 配置 | 交易 ID |
| --- | ---: | --- | --- |
| Bitcoin Core 32.1 | 111 | `btc44` | `2f400f2422b911b8d6e04186955ad0ca157268c215380db89fdda9a7b2dedc58` |
| Bitcoin Core 32.1 | 111 | `btc49` | `869c7d8b8570937beebfef3a201ed1828568d93a6cdb563c2fbfeb74e9292a34` |
| Bitcoin Core 32.1 | 111 | `btc` | `72f52d3e9b2f6f42e502a92d4543b03105b0e80064cd09c0d6ec8cc68a17939f` |
| Bitcoin Core 32.1 | 111 | `btc86` | `dbd2db96301c83f1969915c37a68b64bc4ca90873101b6eab2f764d582cc2b78` |
| Litecoin Core 0.21.5.8 | 111 | `ltc` | `be0f33946e55d9d3d0adbb7949ad5258197e13f29e99a6e98797130c7dcaf20f` |
| Litecoin Core 0.21.5.8 | 111 | `ltc49` | `6fdcbfdb42f89e4e15ecb7b8714e3a03e17fab2c215a2c8bad069cb35a4477e4` |
| Litecoin Core 0.21.5.8 | 111 | `ltc84` | `0213801a79abb256a4141ba7afd742ad906da0d80a8ce778fb5227e66f3265bb` |
| Dogecoin Core 1.14.9 | 111 | `doge` | `d6437a9e222fede9a61fbdc8b55c631470cd5c743f6696a89420f7179dc3ddef` |
| Groestlcoin Core 32.1 | 126 | `grs` | `830bc1568b7bf05d9f5a82bc4547fa6203815d0fb3c0579830f87346815328b9` |
| Groestlcoin Core 32.1 | 126 | `grs49` | `9cd00bcc39226d1af65e3997f1085d3c0f35ce2754a157d88dfc17a9ae71ecb1` |
| Groestlcoin Core 32.1 | 126 | `grs84` | `62b342a02a80810f80caae2f42cb5718643eb4e7c3bac5a9eb077d9734a4b62e` |
| Bitcoin Gold Core 0.17.3 | 2002 | `btg` | `52382912016e703e88eb6885f35b78b987d2c5cd2d5438d641369c3ad1b7629e` |
| Bitcoin Gold Core 0.17.3 | 2002 | `btg49` | `8e3f077749243bebcea21b166d71249a223a0947fb32fcda975e6d3d9787c9f0` |
| Bitcoin Gold Core 0.17.3 | 2002 | `btg84` | `c854367706d7e93b96c9d92879281e4ff98f7110e668acbdedcd3d830d4a8c03` |
| Bitcoin Cash Node 29.2.0 | 111 | `bch` | `6539f995d69e71dc4f3408b3db145dfe09c4a845e565db899270fe8dbd59c5aa` |
| Bitcoin ABC 0.34.5 | 111 | `xec` | `0d72eaaa575db27628a8ffe7495a58378741c3c31aa0fce09715e494745b8e5e` |

另一次运行按签名算法遍历 `catalog_dump --psbt` 导出的 106 个配置。每个配置使用自己的派生路径与签名规则，通过指定节点的脚本检查并入块。原生节点版本、升级高度、费用规则和共识差异仍需在各派生币自己的节点上验收。

| 验证节点 | 配置数 | 高度 | 区块哈希 |
| --- | ---: | ---: | --- |
| Bitcoin Core 32.1 | 97 | 198 | `5144c71f999fd6f2af0b4ae31ec46aa3c5a6ae4f38c757e03fc123fd01cd64a6` |
| Bitcoin Cash Node 29.2.0，ForkID 0 | 3 | 111 | `074d630ae07159cb2243608bbaf0408e0ecc0a3c69d55fb7cddfc14077756d0b` |
| Groestlcoin Core 32.1 | 3 | 126 | `000064ca8ef22c08a1f6c5c7f820da1792553f0994a1323a848519de1397d232` |
| Bitcoin Gold Core 0.17.3，ForkID 79 | 3 | 2002 | `6314518750694a645eb6d79ded6b5d8b8a9eb10ff3005870d92b64b97f97d090` |

Aptos 可用 `python tests/host/aptos_ledger_check.py <chain_probe> <aptos-cli> <head.mrb>` 复验。脚本使用 `aptos-sdk==0.11.0`，在临时目录生成单独的验证人和创世数据，校验框架包摘要后通过本机 REST 接口提交并查询交易。[Aptos CLI 9.6.0](https://github.com/aptos-labs/aptos-core/releases/tag/aptos-cli-v9.6.0) · [同版本框架包](https://raw.githubusercontent.com/aptos-labs/aptos-core/aptos-cli-v9.6.0/aptos-move/framework/cached-packages/src/head.mrb)

最新本地回归及未验收边界见 [2026-10-31 生产签名补齐记录](hardening-2026-10-31.md) 与 [2026-10-31 代币登记与自定义代币](hardening-2026-10-31-tokens.md)。历史记录保留当时运行范围，不代表后续修改自动通过。

## 2026-11-01：Groestlcoin 锚定交易取证（结论：先要 Groestl-512）

- 取到一条真实主网交易做锚，块高 6323381，txid
  `e32bec4eaeccf21bb5dd88b8ec9c582374a111e5dc82b84d1e4d60bfceadcffd`：1 个 P2PKH 输入
  （`scriptSig` 带 DER 签名 + `02a7863e…` 压缩公钥，SIGHASH_ALL），输出 25.18313539 GRS 到
  `Fa5oaNLoshov4C6HtcnwVYnGamYJ7qXN9W` 与 109.63742195 GRS 到
  `grs1qj0w0z9ggm50nw74xzyclf3m4xp7wyqyp3hzrs4`，`locktime` 6323380。
- 本想把这条交易当作地址层 KAT 落进 `run_network_profile_self_tests()`，实测直接否掉了这个
  方案：把该输出的 hash160 用双 SHA-256 做 base58check（版本 0x24）得到
  `Fa5oaNLoshov4C6HtcnwVYnGamYJ7qnnEn`，链上是 `…J7q**XN9W**`。Groestlcoin 把校验和与
  txid 的哈希换成了**双 Groestl-512**，因此连地址渲染都依赖这个哈希。
- 结论：注册表里没有留 GRS。加一个用 SHA-256 校验和的 GRS 地址会生成链上不存在的地址，
  比"暂不支持"危险得多。改动已整体回退，`networks=pass`、`catalog=pass`。
- 下一步只需补 `Groestl512.cpp`（P/Q 各 14 轮、1024-bit 状态），用上面这条交易的
  `scriptSig` 验签作为验收：sighash 算错、序列化错、哈希错，三种情况都会验签失败。
  锚定交易与期望地址已写入 [chain-support.md](chain-support.md)。

## 2026-11-01：airgap 传输状态机（发送/接收/重扫）落地

- `AirgapFrame` 之前只有帧格式和计划枚举，没有"谁来驱动动画"。本轮补上两端状态机：
  - `AirgapSender`：按 blob 哈希派生计划索引，切块，逐帧渲染。chunk 数与帧数会一起收缩直到
    存在合法计划（小 blob 不会要求超过它能填满的帧数）。
  - `AirgapReceiver`：第一帧定计划（unrank 校验分组和等于 chunk 数），其余帧按 chunk_index
    落到计划区间；乱序、重复扫描、中途漏帧都能处理，重复帧是幂等的，缺帧时
    `airgap_receiver_next()` 直接给出该重扫的帧号。
- 两处帧头字段是被实测逼出来的，不是设计洁癖：
  - `max_group` 必须上线。同一个 `plan_index` 在不同上界下表示**不同**分组，接收端无法从索引
    反推上界，早期版本因此永远解不出计划（`airgap_plan_count` 直接 `OutOfRange`）。
  - `chunk_bytes` 必须上线。首帧可能携带 4 个 chunk，用"首帧 payload 长度"当 chunk 大小会得到
    76 而真实值是 19，随后每帧都被判成截断。帧头因此从 24 字节变为 26 字节，CRC 覆盖到它。
- 自检覆盖：300 字节 blob（不能被 chunk 数整除，末块短）的正序/逆序重组、丢第 2 帧后按提示
  补扫、重复帧幂等、异号 blob_tag 拒绝、CRC 损坏拒绝且不破坏已接受状态、计划外的 chunk_index
  拒绝、5 类参数边界。`airgap=pass`。
- 回归：`build.ps1` exit 0；`device_compile_check.ps1 -Target esp32p4` 全源通过；
  `policy_check.ps1` pass。

## 2026-11-01：Groestlcoin 取证（txid 之谜解开，地址校验和仍缺）

按官方规范文档（`http://www.groestl.info/Groestl.pdf`，3.4.4 与 3.4.6 节）核对了自己写的
Groestl 原型，抓到两处真实偏差：

- **ShiftBytes 表用错了**。规范里短变体（8 列，摘要 ≤256）用 `P=[0,1,2,3,4,5,6,7]`、
  `Q=[1,3,5,7,0,2,4,6]`；长变体（16 列，摘要 >256）用 **ShiftBytesWide**
  `P=[0,1,2,3,4,5,6,11]`、`Q=[1,3,5,11,0,2,4,6]`。我一开始把 wide 的
  `[1,3,5,11,…]` 当成了两种变体共用的 Q 表，于是 512 位的 P 少了 `11`、256 位的 Q 把
  `11 mod 8 = 3` 当成了 `7`。
- **漏了输出变换**。`Ω(x) = trunc_n(P(x) ⊕ x)`，我原来直接取了链值。

改掉之后仍未复现链上数值，所以 `grs`/`grs49`/`grs84` 没有进注册表，`kUtxoGroestl` 也已删除。

同时用一条真实主网交易（块 6323381，txid `e32bec4e…dcffd`）做了一次决定性测量：

| 假设 | 结果 |
| --- | --- |
| `txid == SHA-256(raw_tx)` 反转 | **成立** |
| `txid == SHA-256d(raw_tx)` 反转 | 不成立 |
| `txid == BLAKE2b-256(raw_tx)` 反转 | 不成立 |

256 位对上不可能是巧合，所以 **Groestlcoin 的交易哈希是单次 SHA-256**，legacy sighash 仍是
Bitcoin 那套（`SHA256d`）。这推翻了我上一轮"txid 用双 Groestl-512"的判断。

仍然阻塞的是 base58check：真实地址反解得 `version=0x24`、`hash160=35ead48b…16fc43`、
校验和 `b77ec511`；`sha256`/`sha256d` 的首/尾、正/反四种截断分别是
`56541b08`/`b7fc49cd`/`b7aca9fb`/`eaa3c044`，都不匹配。也就是说 Groestl-512 只用于地址
校验和这一处，但必须是已验证的实现。等在规范文档里拿到附录测试向量再落 `Groestl512.cpp`。

## 2026-11-01：airgap 分帧器（枚举帧索引）、Kava 拆分与 Cosmos 表校验

- `AirgapFrame.cpp`：分帧头（magic/version/blob tag/plan index/chunk index/chunk count/
  CRC-32）与**枚举帧索引**。帧计划定义为把 `chunks` 拆成 `frames` 个非空组、相邻组相差
  ≤1 的有界合成：连续帧的符号密度不会突变，摄像头不用反复拉风箱找对焦。计数用精确 64 位
  DP，溢出即 `CountOverflow`，不截断——截断会破坏 rank/unrank 的双射。`airgap=pass`：
  - 穷举证明双射：`chunks=6, frames=3, max_group=3` 逐索引 unrank→rank 回到原索引，
    总数与手写三重循环的暴力计数一致；
  - 64×8×6 的宽空间做中点取值往返；
  - `IndexOutOfRange`、`OutOfRange`、`EmptyPlanSpace`、非法参数、步长为 2、和不对齐，
    六类拒绝；
  - 帧头在 `frame_size` 内**逐字节翻转**都必须被拒（CRC 覆盖头部与载荷）；
  - 计划索引由 `SHA-256(seed‖blob_tag‖counter)` 做拒绝采样得到，避免取模偏置，且同一
    (种子, 标签) 必然得到同一索引——索引不上线传输。
- Kava 拆分：EVM 侧改名 `kavaevm`（chain 2222，仍在 EIP-1559 名单），Cosmos 侧新增
  `kava`（`kava_2222-N`、`ukava`）。之前 `kava` 同时想当两个东西，结果只有 EVM 能用、
  Cosmos 侧根本调不到参数表。
- Cosmos 新增 `terra`（`phoenix-N`、`uluna`，BIP44 330）与 `terraclassic`（`columbus-N`、
  `uluna`）。三者的 bank `MsgSend` 编码与 atom/osmo/tia 完全一致，差别只有 bech32 前缀、
  chain-id 前缀和显示 denom，所以是参数而不是新代码路径。
- 新增 `cosmos_chain_table_is_consistent()`：参数表的 id 必须能在网络注册表里找到且
  `Bech32Cosmos` + hrp 一致，hrp 只能小写字母数字，denom 非空，decimals ≤ 18，id 不许重复，
  (denom, chain_prefix, decimals, symbol) 组合不许撞车。这类错误以前只会表现为"某条链的地
  址前缀莫名不对"。
- 回归：`build.ps1` 全项通过（新增 `airgap`；`cosmos`、`networks`、`catalog` 均 pass）。

## 2026-11-01：SE051 安全通道、曲线装载编排与 EVM 网络补登记

- `Se051Scp03.cpp`：SCP03 全链路实现（AES-CMAC KDF、卡/主机 cryptogram、命令包裹与
  C-MAC、响应 R-MAC 校验与解密、链值与计数推进、失败即清会话）。`SecureElementPort` 补
  AES-128 逆密码（`aes128_decrypt_block`），自检里用 FIPS-197 C.1 的加密向量做双向验证。
  `build.ps1` 输出 `scp03=pass`。
- 对照值来自独立的纯 Python AES-128/CMAC 实现（先用 FIPS-197 C.1 与 RFC 4493 自证），钉死
  S-ENC/S-MAC/S-RMAC、两个 cryptogram、一条 21 字节命令的密文与 C-MAC、一条响应的 R-MAC；
  另有篡改 R-MAC、截断响应、超长数据、无会话包裹、缓冲不足五类拒绝路径。
- `Se051Provisioning`：把 `0x6A80`/`0x6A88` 归类为"曲线未装载"，只允许装载一次 + 重试一次，
  重试再报缺曲线即判死；其它状态字不触发装载。`se051-provisioning=pass` 覆盖 9 种分支，
  含"回调失败"与"装载成功但重试失败"。`WriteECCurve` 的实际 APDU 属于 applet 协议，仓库里
  没有可核对来源，因此没有编造字节。
- EVM 网络补登记：`ronin`（chain 2020）、`theta`（chain 361，只能搬 TFUEL）、`acalaevm`
  （chain 787）。三者都没有进 EIP-1559 名单，只签 EIP-155 legacy——typed envelope 在拒绝它的
  链上等于一笔花不出去的签名。`networks=pass`、`catalog=pass`。
- CI：`qr_cross_check.ps1` 不再写死 `%ProgramFiles%\Microsoft Visual Studio\2022\Community`，
  改用 `vswhere`（保留 `HEXWALLET_VS_INSTALL` 覆盖）。本机跑通：
  `qr-cross-check: cases=320 matrix_mismatches=0`。
- 回归：`build.ps1` 全项通过（新增 `scp03`、`se051-provisioning`）；`device_compile_check.ps1
  -Target esp32p4` 全源编译通过（含两个新文件）。

## 2026-11-02：面板双配置、P-256/ES256 原语与认证传输边界

- 墨水屏驱动拆成两种物理模式：`EinkColorMode::Mono`（1bpp，SSD1680）与
  `EinkColorMode::FourColor`（2bpp，SSD1683 类，128×296，黑/白/红/黄）。`EinkFrame` 按模式
  给出行宽与整帧字节数，`EinkPanel` 用 `0x21`/`0x18` 打开四色窗口与内部 LUT 选择，四色走
  `0x10` RAM + `0x12` 刷新，黑白继续走 `0x24`/`0x22`/`0x20`。四色没有局刷波形，
  `partial_refresh()` 在碰 BUSY 之前返回 `PartialUnsupported`；`begin()` 见到四色 + LUT 直接拒绝。
- 局刷波形改为控制器 OTP：驱动不再向 `0x32` 写任何厂商表，`third_party/` 整个目录已删除，
  仓库内不再有第三方代码或数据文件。板子若确实需要 tuned 波形，在自己的 pins 头文件里定义
  153 字节 `HEXWALLET_EPD_PARTIAL_LUT`，驱动检测到才写。自检把原来的
  “无 LUT 必须拒绝” 换成 “无 LUT 走 OTP：不写 `0x32`、窗口与 `0x22` 模式仍然生效”。
- `src/P256Sign.h`：P-256 ECDSA 全在仓库内实现（8×32-bit Montgomery 域、全宽乘积 + REDC、
  Jacobian a=−3 点运算、double-and-add-always、RFC 6979 nonce、low-S 归一、严格 DER、签名前自验）。
  KAT 用 RFC 6979 A.2.5（P-256/SHA-256/"sample"）：`r` 与 `k` 逐字节一致，`s` 与 `n − s_RFC` 一致；
  RFC 原文的高 `s` 也必须验签通过；DER 逐字节检查最短编码（INTEGER 长度非零、无多余前导零、
  总长与 `SEQUENCE` 头一致）；篡改 `r`、零 `s`、错误摘要、私钥 `0` 与私钥 `n` 全部拒绝。
  `build.ps1` 输出 `p256-ecdsa=pass`。
- 这套自检抓出两个真 bug：`add_mod()` 在 `a+b ≥ 2^256` 时用“减模数”处理进位，正确做法是
  加 `2^256 − modulus`（可观测后果是 `3α` 少 2，公钥直接错）；签名 `s` 曾写成
  `k·(e+rd)^{-1}`，应为 `(e+rd)·k^{-1}`。两者都由 KAT 钉死，不靠人工审查发现。
- 认证部分的实现边界（TOTP 账户表、USB/NFC 传输、CTAPHID 只到传输层、没有 CTAP2 命令）
  单独记在 [authentication-status.md](authentication-status.md)，不在这里重复宣称能力。
- 回归：`build.ps1` 全项通过（含 `eink-panel=pass`、`p256-ecdsa=pass`）；
  `build_chain_native.ps1`、`build_clang_ubsan.ps1`、`policy_check.ps1` 通过；
  `device_compile_check.ps1 -Target esp32p4` 全源编译通过。`epd_driver_compile_check.ps1`
  需要外部 GxEPD2 检出（`build/epd-deps/GxEPD2`），本机没有该目录，因此这一项未运行。

## 2026-11-02：Starknet 批量调用与跨链自定义代币

- `StarknetTransaction.cpp` 从"恰一笔 transfer"扩到 1–4 笔：calldata 布局改成
  `[N, (token, transfer, 3, recipient, low, high)*, 3N, span...]`，设备重算 `2+9N` 与载荷长度、
  要求每笔 span 为 3、行内数组与尾部 span 逐 felt 相同；第 5 笔起 `unsupported`。
  每笔一行写进 `ChainReview.calls`（target/recipient/amount/declared），
  `WalletSigning::show_chain_review` 按行渲染，不再把多笔压成一句摘要。
- 两笔批量的 v3 摘要与 r/s 签名由独立 Python 参考实现产出并钉死在 `chain.starknet`：
  `0x6cf464fb…b673b` / `0x74c2bcca…f0a2` / `0x13b96249…dc059`。
- 代币元数据：`custom_token_add("stark", <32 字节合约>, …, decimals)` 后同一笔交易的金额按记录换算
  （`1.5 USDC`），记录移除后回到 `1500000 raw`；两次的 v3 摘要逐字节相同——标签不参与签名。
- `WalletCustomTokens` 的 `standard_for_network()` 接受 `AddressEncoding::StarknetKey`，键宽固定 32 字节；
  自检里补了"20 字节的以太坊式地址塞进 Starknet 记录必须 `InvalidArgument`"。
- 拒绝路径从 14 条扩到 17 条（新增零代币地址、零调用、超过四笔）；`zero_amount` 一例改为同时清零
  行内与尾部两份拷贝，否则先命中的是 span 不一致而不是金额为零。
- 回归：`build.ps1` 输出 `chain=pass`、`custom-tokens=pass`；`build_chain_native.ps1` 输出
  `stark-derivation=pass`、`production_policy=pass`；UBSan 与 esp32p4 编译通过。

## 2026-11-02：Starknet（STRK）密码学核心与 v3 交易适配器

- `StarknetCrypto.cpp`：Stark 曲线（`p = 2^251 + 17·2^192 + 1`，`y² = x³ + x + β`）的
  8×32-bit limb Montgomery 域运算（CIOS 乘法、模幂逆元）、仿射点加/倍、固定 252 轮
  double-and-add-always 标量乘、Pedersen（SHIFT + low248/high4 四点组合与链式多元素）、
  Poseidon（Hades，8 全轮 + 83 部分轮、立方 S-box、[[3,1,1],[1,-1,1],[1,1,-2]] MDS、
  `SHA-256("Hades" + i)` 轮常数）、RFC 6979 Stark ECDSA（`r,w < 2^251−256`，不做 low-S
  归一，签名前自验）、`grindKey`、SNIP-5 合约地址、Cairo v3 `invoke`/`deploy_account` 摘要。
- 公开向量锚定：StarkWare `pedersen_params.json`（506 个常量点）的 Pedersen 向量、
  `@scure/starknet` 的 Stark key 与 ECDSA 签名向量（`0x5f49…`/`0x4e86…`）、`@scure`
  的 `hashOnElements([1,2,3])`、`starknet-rs` 的 Poseidon pair/single 向量。以上全部在
  `run_starknet_crypto_self_tests()` 内逐字节比对，`build.ps1` 输出 `starknet-crypto=pass`。
- `StarknetTransaction.cpp`：只准入 Cairo v3 `deploy_account` 与「账户 `execute` 入口 +
  单笔 ERC-20 `transfer`」两种 `invoke`。账户地址由设备按
  `pedersen_many([0x5354…4553, 0, salt, class_hash, pedersen_many([pubkey])]) mod (2^251−256)`
  现算；构造参数只接受单公钥且必须等于本机 Stark 公钥；链 ID 钉死 `SN_MAIN`。
  `invoke` 的编译 calldata 按 Cairo 序列化解析（调用数组长度=1、span=3、行内数组与尾部
  span 逐 felt 相同），因此屏上收方/金额就是摘要覆盖的 felt。
- `chain.starknet` 自检钉死：`execute` 与 `transfer` 选择子
  （`0x240060cd…c44` / `0x83afd3f4…d12e`）、账户地址、两种 v3 摘要、r/s 签名，全部由独立
  Python 参考实现（Pedersen/Poseidon/keccak 均为独立代码，且先通过公开向量）产出；
  另覆盖 14 条拒绝路径：伪造构造参数（`WrongWallet`）、未知 kind / 多公钥构造 / 非法 DA /
  错误入口 / 错误选择子（`Unsupported`）、span 不一致 / 截断 / 错误魔数（`Malformed`）、
  零金额 / 零收方（`InvalidAmount`）、零 gas 上限（`FeePolicy`）、错误钱包（`WrongWallet`
  且输出长度归零）、缓冲区不足（`BufferTooSmall`）。
- 目录/网络：`WalletNetworks.cpp` 新增 `stark` profile（BIP44、coin type 9004、
  `AddressEncoding::StarknetKey`），`WalletCustody.cpp` 新增 `StarkEcdsa` 托管方案
  （SE050/SE051 无 Stark 曲线能力，密钥留在 MCU RAM 并如实标注），`WalletCatalog.cpp`
  新增 `stark` 行，`ChainTransaction` 增加 `ChainFamily::Starknet` 审阅/签名分派。
- 金额显示策略：任意 ERC-20 的小数位无法由设备证明，因此代币金额按 base unit 原样显示并
  标注 `raw`；最大费用 `tip + Σ max_amount×max_price` 用 256 位精确十进制显示为 STRK，
  不做浮点近似。
- 派生：`tests/host/chain/chain_probe.cpp` 新增 `stark-selftest`，在真实 Mbed TLS 上按
  `m/44'/9004'/0'/0/0` 派生，校验 profile→编码器映射与 SNIP-5 地址随 class hash/salt 变化；
  `build_chain_native.ps1` 输出 `stark-derivation=pass`。主机套件的 `mbedtls_host.c` 不含
  secp256k1 曲线运算，因此 `derive_address` 在 `build.ps1` 里对任何 BIP32 链都返回
  `CryptoFailure`（ETH 同样如此），这是既有主机限制，不是本次改动引入的回归。
- 回归：`tests/host/build.ps1` 输出 `starknet-crypto=pass`、`chain=pass`
  （内含 `chain.starknet=pass`）、`catalog=pass`、`networks=pass`；
  `build_chain_native.ps1` 输出 `stark-derivation=pass`、`production_policy=pass`。

## 2026-11-01：多链自定义代币（TRON / Solana / Stellar）

- `WalletCustomTokens` 升级到 v2 记录：`network_id + standard + identifier(≤32) + issuer(32) +
  code(13) + symbol + name + decimals`。EVM 20 字节合约、TRON 21 字节账户地址（含 0x41）、
  Solana 32 字节 mint、Stellar 32 字节 issuer + 资产代码各有固定宽度，`custom_token_add`
  按网络派生标准并拒绝宽度不符的键。v1（EVM-only）blob 在加载时按原布局解析并升级，
  不需要用户重新录入。
- **TRON TRC-20**：`find_trc20()` 未命中注册表时查询自定义表；命中后 `TronTransferReview.
  token_user_declared = true`，屏上额外显示 `TOKEN NOT VERIFIED`，签名前重解析仍要求同一
  记录。自检把一条真实 TRC-20 主网向量的合约字段替换成未登记地址：无记录时
  `UnknownToken`，录入后 review 通过且 symbol/decimals 来自记录，删除后再次拒绝。
- **Solana SPL**：`solana_review_message()` 在解析 `TransferChecked` 后按 mint 查询自定义表，
  只填充分显示标签；签名仍绑定消息里的 mint/decimals。新增 `run_solana_self_tests()`：
  手工构造 legacy 消息（5 个账户、1 条 TransferChecked），校验金额/精度/mint、录入后
  `token_user_declared` 与符号、签名输出可由 Ed25519 验证、篡改金额返回 `Malformed`、
  每个截断前缀被拒绝、外部 payer 返回 `WrongWallet`。
- **Stellar 发行资产**：`stellar_review_request()` 用 issuer 原始 32 字节 + 资产代码查询
  自定义表；XDR 里的 issuer/code 仍是签名对象。自检构造一条 USDC/4 字符资产的 Payment
  XDR：未录入时可审阅且 `asset_user_declared=false`，录入后标记与标签生效，签名成功。
- 设备侧入口：`token custom-list`、`token custom-add <network> <id-hex> <symbol> <name>
  <decimals>`、`token custom-add-stellar <issuer-hex> <code> <symbol> <name> <decimals>`、
  `token custom-remove` / `token custom-remove-stellar`。
- 回归：`build.ps1` 输出 `tron=pass`、`stellar=pass`、`solana=pass`、`custom-tokens=pass`；
  `build_clang_ubsan.ps1` 与 `build_chain_native.ps1` 通过；`device_compile_check.ps1
  -Target esp32p4` 通过。

## 2026-11-01：QRL v2（ML-DSA-87）账户与动态费信封

- `MlDsa87.cpp`：FIPS 204 ML-DSA-87 的 keygen / sign / verify 全部在仓库内实现，
  只用 SHAKE-128、SHAKE-256 与普通模运算；没有 `third_party`，也没有外部 PQC 库。
- KAT：`run_ml_dsa_87_self_tests()` 用 NIST ACVP 的 keyGen tc51 校验 `pk`/`sk`
  逐字节一致，用 sigGen tc61 校验签名逐字节一致，再从签名私钥反推公钥验证 ACVP
  签名，并拒绝篡改签名与错误消息。`build.ps1` 输出 `ml-dsa-87=pass`。
- UBSan：`build_clang_ubsan.ps1` 发现并修复了 keygen 中 `t1` 借用 `y`（长度 `kL`）
  导致的越界写；修复后整套 UBSan 通过。
- `QrlV2Transaction.cpp`：严格 RLP（规范整数、无尾随字节、11 个字段）、
  `chain_id == 1`、`descriptor == 01 00 00`、空 `extra_params`、`fee_cap >= tip_cap`、
  64 字节或空的 `to`；`keccak256` 只对收到的原始字节计算，签名消息为
  `00 08 "ZOND" 01 01 00 00 ‖ digest`；签名前重建账户并拒绝不是屏上发送方的请求。
- 地址：BIP32 子私钥 → ML-DSA 种子 → `SHAKE256(01 00 00‖pk)` → `Q`+128 hex。
  两组校验和向量由独立 Python `hashlib.shake_256` 生成后在自检中钉死。
- `build_chain_native.ps1`：`chain=pass` 覆盖带真实 BIP32 的完整签名路径；
  `production_policy=pass` 现在要求 Chia 派生成功（仓内 BLS 已常时化，旧的手动禁用
  已删除）。
- 以上均为宿主机与交叉编译验证，没有连接实体钱包或广播 QRL v2 交易。

## 2026-10-31：QRL / Chia / DOT-KSM / Aptos 生产签名，EVM 任意 calldata

- `tests/host/qrl_oracle_check.ps1`：本仓库的 `qrl_xmss_sign_digest()` 与 qrllib
  `xmss_alt` 的 `xmss_Signmsg()` 在 h=4/6/10、索引 0/1/末叶逐字节相同；同一测试还验证
  了预留失败必须不产出签名、高水位只会前进。oracle 固定在同一 qrllib 提交
  （`2492c60788b47055994e5d123b02482202f38262`），`diff --exit-code` 保证没被本地改过。
- `build.ps1`：`chain.qrl` 用真实种子走完整路径——派生账户、重建 QRL 转账预映像、
  预留叶、签名、自检验签，并验证第二次签名使用下一片叶、写入失败时不释放签名。
- `chain.aptos` 和 `aptos_protocol_check.py` 使用 aptos-sdk 0.11.0 核对签名消息和 BCS authenticator，并验证主网及测试网 ID 对应的本地签名交易。零金额、错误 chain id、
  未准入 EntryFunction、零收款、截断与“密钥不拥有该地址”全部拒绝。
- `chain.polkadot`：`DOT2` 摘要用独立 Python `blake2b` 复现；`spec_version` 不在钉死
  表内时返回 `RuntimeMismatch`。
- `device_compile_check.ps1 -Target esp32p4`：全部固件源文件（含仓内
  `Bls12381.cpp`）在 riscv32 工具链下编译通过；`QrlOtsStore.cpp` 另以 `-DARDUINO`
  的真实 Arduino 包含集编译，证明 NVS 分支可构建。
- `p4_runtime_compile_check.ps1`：WalletSigning / LinkService / CLI / 草图对真实 P4
  头文件编译通过。
- 以上都是主机编译与自检通过，**没有**连接实体钱包、没有广播交易，也没有对主网
  runtime 做在线校验。

## 2026-10-29：access list、安全托管边界与显示修正

- `evm_access_list_check.ps1`：201 项检查通过。六组有效交易与 ethers 6.15.0
  的完整签名和摘要一致，另含完整审阅文本、结构错误、截断、变造与输出清零检查。
  具体协议边界见 [EVM access list](evm-access-lists.md)。
- `build.ps1`：退出码 0，含密码核心、链解析、托管、宠物行为和 QR 自检。
  该套测试使用 host crypto shim；原生 Mbed TLS 的 chain-selftest 和 EVM 独立向量另行通过。
- P4 核心编译、真实 P4 Arduino 签名编排编译，以及六种板型的真实 LVGL 9.5
  头文件编译通过。编译成功不代表已经完成固件整包链接、真实显示或烧录测试。
- `policy_check.ps1`：143 个 已撤回资产 身份、五张注册表检查通过，名单日期仍为
  2026-10-23。递归扫描漏检和缺少生产策略二进制时错误放行的回归检查通过。
- NXP 固定版本的 Arduino Wire 端口已通过故障注入单测和 P4 编译；这不包括
  实际 SCP03 配钥、applet 会话或非导出钱包密钥托管。详见 [SE051 状态](se051-integration.md)。

单色 QR 和宠物缓冲都为调色板保留八字节，像素跟随实际 stride。宠物素材由
`pack_maid_sprite.ps1` 转为八张 64×64 位图，确认和拒绝交易均不影响亲密度。
新增加的 Node 脚本只用于复现独立 ethers 向量，正常测试与固件都不依赖 Node。

> **Tooling note (2026-10-28).** The Python/Node oracle harness (	ests/*.py, 	ests/reference/*, 	ools/*.py) was removed at the owner's request: this repository now needs exactly two toolchains, Arduino/xtensa for the device and MSVC or clang plus PowerShell for the host. Every vector those harnesses produced is still pinned in `src/generated/*.inc` and executed by `tests/host/host_test.exe`, so the checks still run on every build. The prose below records the original independent-SDK comparisons; bring the SDKs back if you need to regenerate a fixture.

## 2026-10-28 地址扩展与 BEP-20 验证

本轮只增加**可证明**的能力，没有把“看起来像地址”的字符串塞进目录。

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| `tests/host/build.ps1` | 退出码 0 | 新增 `aeternity`、`ryo`、`zano` 地址向量与 20 个 BEP-20 profile 全部通过 |
| `tests/host/device_compile_check.ps1 -Target esp32p4` | 退出码 0 | 32 位 P4 编译，`NetworkProfile` 新增 64 位 CryptoNote profile 指针未破坏布局 |
| `tests/host/build_clang_ubsan.ps1` | 退出码 0 | 补上 CameraPort/TrustAnchor/Mascot 三个源文件后，UBSan 链接与全部自检通过 |
| `tests/host/build_chain_native.ps1` | 退出码 0 | 链接真实 BIP32/ECDSA，执行 `chain_probe zcash-sign-selftest`：ZEC t1 P2PKH 与 t3 P2SH-P2PK 的完整签名、scriptSig 结构与 DER 验签；并执行 `chain_probe dash-sign-selftest`：Dash 先用两笔真实主网交易的摘要锚定序列化与 legacy sighash，再用 RFC 6979 生成的向量逐字节比对设备产出的签名交易，并从 scriptSig 反解 DER 与公钥做曲线验签 |
| `tests/host/build_chain_native.ps1` | 退出码 0 | `chain_probe cosmos-sign-selftest`：逐条签名 Cosmos v1/v2 固定向量并与 `TxRaw` 逐字节比较，同时验证错误私钥被拒绝 |
| `tests/host/policy_check.ps1` | 退出码 0 | 新增“助记词/私钥不得进入任何输出路径”的静态门禁与 `HEXWALLET_ENABLE_SECRET_EXPORT` 编译期拒绝检查 |
| `tests/host/board_port_compile_check.ps1` | 退出码 0 | 真实 LVGL 9.5 下 `WalletUi.cpp` / `WalletBoardPort.cpp` 全板卡编译 |
| `tests/host/p4_runtime_compile_check.ps1` | 退出码 0 | `WalletCli` / `WalletSigning` / `WalletLinkService` / `.ino` 使用真实 P4 头文件编译 |
| BSC RPC `eth_call(symbol, decimals)` | 20/20 匹配 | WBNB、CAKE、FDUSD、TUSD、LINK、DOT、ADA、XRP、DOGE、SHIB、UNI、AAVE、ATOM、XVS、BSW、ANKR、COMP、BETH、AVAX、PENDLE；CAKE 链上 symbol 为 `Cake` |

证据边界：

- **Aeternity**：`ak_` 地址 = `base58(ed25519_pubkey || SHA-256d(pubkey)[0..3])`，来源是 `aeserialization/src/aeser_api_encoder.erl`；固定 Ed25519 公钥向量在 `run_alt_address_self_tests()`。
- **RyoCurrency**：CryptoNote long address 的 3 字节 varint 前缀 `0x2ce192` 已用官方 `cryptonote_config.h` 和 dev-fund 地址逐字节复核；`RYoL...` 向量在 `run_cryptonote_self_tests()`。
- **Zano**：直接复现 `hyle-team/zano/tests/unit_tests/base58.cpp` 的 `ZxDqHy6...` 向量；`0xc5` 前缀和双密钥 body 一致。
- 这三条链**没有**交易审阅/签名路径，目录能力只有 `ADDRESS`。不要把地址可用当成收付可用。
- Beam / Grin / MimbleWimbleCoin / Epic Cash 没有静态链上地址；Swap / Evolution / VeriBlock 没有 SLIP-0044 coin type。原因与拒绝策略见 [准入策略](Admission-Policy-zh)。

## 2026-10-23 验证记录

*Merged from docs/validation-2026-10-23.md.*

本次检查针对当前工作区，不能替代完整固件链接、实机测试或新签交易的节点验收。设备代码未增加联网客户端；参考实现下载和广播属于电脑/手机侧工作。

### 已执行

| 检查 | 结果 | 范围 |
| --- | --- | --- |
| `tests/host/build.ps1` | 退出码 0 | 加密、交易、目录、NFC 协议自检及 worker 生命周期回归 |
| `python -m unittest discover -s tests -p "test_*.py"` | 33 项通过 | 生成物、独立 Monero 证据、篡改拒绝、链路与覆盖报告 |
| `tests/host/build_clang_ubsan.ps1` | 退出码 0 | 启用 undefined-behavior sanitizer，出错即停止 |
| `tests/host/device_compile_check.ps1 -Target esp32p4` | 退出码 0 | P4 32 位目标的加密与交易模块编译 |
| `tests/host/p4_runtime_compile_check.ps1` | 退出码 0 | 使用真实 P4 Arduino/FreeRTOS 头文件编译 worker、签名调度和草图 |

主机使用 MSVC/Clang；目标 SDK 为 Arduino ESP32 3.3.10。CI 已加入 P4 运行流程编译检查，但本次没有提交或执行 GitHub Actions。

### 修复与拒绝边界

- worker 超时不会释放仍被任务借用的栈对象、密钥或交易缓冲区。结果过期后等待任务结束，再清除数据；超时签名不会返回给手机。等待期间服务 UI，不接收新的签名请求。
- XMR 签名也在 worker 执行。worker 不可用时拒绝请求，不在主循环的小栈上重试。
- 新的签名请求先使旧批准失效；拒绝时清除请求内容。无效参数会清除 CryptoNote 签名状态。
- 无法生成完整目的地址时不显示批准按钮；签名输出数量不能超过显示容量。
- 审阅检查完整 `extra`，拒绝重复交易公钥、重复附加公钥向量、未知字段、重复 nonce、截断字段和非法填充；XMR payload v3 会继续逐项验证 additional public key 与秘密、公钥和输出索引的绑定。

### 尚未完成

币种范围以 `coin-coverage.md` 为准。SIGN 只表示目录声明签名入口，并不表示全部交易类型可用。SOL、ADA、DOT、FIL、XCH、DCR、FIRO 等仍缺已接入的交易适配器；不能用地址原语代替发送支持。


## 2026-10-24 变更与验收范围

*Merged from docs/validation-2026-10-24.md.*


SOL 转账新增真实消息解析、费用计算、可信显示数据、单次批准签名和完整交易输出。范围扩展为单付款账户的 legacy/v0 System Transfer、经典 SPL 与 Token-2022 TransferChecked；不含 ATA 创建、质押和地址查找表。Token-2022 会显示“扩展不可离线核验”警告，要求额外 hook 账户的指令在解析阶段即被拒绝。未登记 mint 可通过精确 mint/代币账户/数量审阅转账，但不信任手机提供的代币名称或账户 owner。协议与离线限制见 [solana-signing.md](chain-protocols.md)。

本机 MSVC 主机自检通过，45 项 Python 测试通过；P4 加密模块和使用真实 Arduino/FreeRTOS 头文件的签名、链路及 worker 编译检查通过。SOL 独立向量来自 solders 0.26.0，SPL 指令由 solana-py 0.36.6 编码，包含完整预期签名交易字节，未使用待测钱包生成期望值。

经典 SPL 新增 16 组合法 SDK 向量、26 组拒绝案例、legacy/v0 全截断和批准摘要篡改检查。固件实际签出的交易在 solders 0.28.0 LiteSVM 中通过 9 项执行检查：2 项成功转账验证资产变动及费用，7 项错误状态/签名验证拒绝且代币账户不变。签名及 blockhash 验证开启；初始账户是明确注入的测试状态。记录见 `build/spl-svm-execution.json`，CI 已增加对应执行步骤及证据上传，尚未远程触发 Actions。

Clang UBSan 主机自检及 11 项 SOL/SPL Python 测试通过；真实 LVGL 9.5.0 头文件下的全部既有屏幕配置编译检查通过。主机构建仍有既有 mbedtls 测试兼容层和 Bitcoin 模块的整数窄化警告，不能称为全仓零警告。

尚未执行整机烧录、屏幕按键验收、NFC 电气/时序测量、SE050 解封或链上广播。SDK 向量使用合成 blockhash，不能作为全节点验收证据。

SE050 目前仍只有探测与能力规划，`WalletSession.cpp` 的助记词保存在 MCU RAM；不能称为已由安全芯片托管。接入前需要完整芯片料号、Applet 版本、设备独立 SCP03 配置方式以及板级连线。不要把生产密钥写进代码或提交到仓库，也不要用 NXP 默认演示凭据宣称完成保护。

ADA、DOT、FIL、CHIA、DCR、FIRO 等交易适配器尚未补齐。当前完成度以 [coin-coverage.md](chain-support.md) 为准，不将目录或地址生成能力视作完整链支持。

### 同日追加：TRON、Token-2022 与 EVM 网络扩展

- 原生 TRX 与已登记 TRC-20 的 `raw_data` 严格解析、owner 权限校验、SHA-256 txID 绑定和 65 字节 `r||s||v` 签名接入 `BEGIN_SIGN kind=7`；范围与限制见 [tron-signing.md](chain-protocols.md)。
- TRON 向量由 `tools/generate_tron_vectors.py` 用纯 Python 实现 protobuf/BIP32/RFC 6979/secp256k1 生成，每条签名先经 OpenSSL 独立验签；`tests/test_tron.py` 用真实 C++ probe 覆盖完整字段、14 组拒绝、截断与外部 owner。设备启动自检在真实 mbedtls 上比较完整签名。
- Token-2022 使用 vendored solders 0.28.0 生成独立向量；`tests/test_spl2022.py` 比较完整签名字节、5 组合法交易、7 组拒绝指令与全截断。经典 SPL 夹具中“Token-2022 必须拒绝”的旧断言已移除，改由新夹具覆盖。
- 新增 EVM 网络 Unichain(130)、Monad(143)、Plasma(9745)、Berachain(80094)、Arc(5042)，链 ID 取自各自官方网络文档；USDC 合约取自 Circle 官方合约表，XAUT 取自 Tether 官方协议表且精度经链上 API 核实。Arc 的原生气体质押代币是 18 位 USDC，因此只登记网络、不重复登记代币合约。
- 当前主机自检 59 项 Python 测试通过；ESP32-S3/ESP32-P4 纯 C++ 编译与 P4 运行时签名/链路/ino 编译检查通过。
- 仍未执行 TRON 主网广播、能量/带宽实测、整机按键验收或 Token-2022 扩展的链上执行验证。

### 同日追加：Cosmos SDK 原生 MsgSend

- ATOM/OSMO/TIA 接入 `BEGIN_SIGN kind=8`：设备自行构建 `MsgSend`、`TxBody`、`AuthInfo`（`SIGN_MODE_DIRECT`）、`SignDoc` 与 `TxRaw`；手机只提供紧凑审阅字段，不提供交易结构。
- 严格校验 chain-id 前缀、bech32 HRP/校验和/20 字节 payload、本机地址与公钥绑定、原生 denom、单消息、无 memo、fee ≤ 10 枚、gas ≤ 2,000,000；签名前重建 `SignDoc` 并比较摘要。
- `tools/generate_cosmos_vectors.py` 用独立 Python 实现 protobuf/bech32/BIP32/RFC 6979/secp256k1，签名经 OpenSSL 验签；`tests/test_cosmos.py` 比较 C++ 实际构建的 `body`/`auth_info`/摘要与三组向量，并覆盖 12 组拒绝、采样截断、外部 owner/公钥。
- 顺带修复设备端 `EvmTransaction.cpp` 的 `evm_same_review` 未定义导致 ESP32-S3/P4 编译失败的问题：新增对审阅字段的显式比较（类型、网络、代币、金额、收款方、calldata 与全部显示文本）。
- 当前 67 项 Python 测试通过；ESP32-S3/ESP32-P4 编译与 P4 运行时检查通过。尚未执行 Cosmos 主网广播或节点验收。

### 同日追加：EVM 网络与证据整理

- X Layer(196)、zkSync Era(324)、OKT Chain(66) 通过 `chainid.network` 的 EIP-155 注册表加入；
  X Layer 与 zkSync Era 的 USDC 使用 Circle 官方合约表，OKT 暂不登记代币。
- 清理并发修改产生的重复 `xlayer`/`zksync` profile、catalog 行与 EIP-1559 名单重复项；
  重复 id 会让 `run_network_profile_self_tests()` 失败。
- 新增 `docs/chain-protocols.md` 记录链 ID 与代币来源；Starknet（Cairo）、Aptos、Sui、
  TON、NEAR 明确不是 EVM，不能用 EVM profile 冒充。
- `USDT0` 行按部署地址登记，尚未由本仓库独立核实发行方公告；正式资金路径前必须再次确认。

### 同日追加：Stellar XDR 与能力声明修正

- 新增 `StellarTransaction`：SEP-0005 派生和 G 地址、主网签名域、严格 XDR 解析、1–8 个 Payment/CreateAccount、原生/发行资产、memo、有限有效期和费用策略。接入 `BEGIN_SIGN kind=9`、设备审阅和单次批准；签名前逐字段重验。设备不增加网络访问。
- 固件启动自检比较官方 SEP-0005 地址及独立 SDK 生成的完整签名 envelope。测试同时经过实际 `WalletEngine::derive_address`，检查收款地址、派生路径、签名者和 Ed25519 托管类型一致。
- 固定 `stellar-sdk==13.1.0` 的 12 组合格交易和 13 组拒绝向量已生成并独立重生成一致；覆盖金额边界、全部 memo 类型、发行者、多个操作、截断、XDR 填充、错误网络/账户及签名前审阅篡改。CI 已添加 SDK 重生成校验，未远程执行。
- 修复主机测试退出码漏算 TRON/Cosmos 自检结果的问题；新增 Stellar 的结果也参与总判定。修正 EVM 目录和中文说明：NFT ABI 解析器存在，但当前未登记 NFT 合约，不能宣称已完成 NFT 转账。
- MSVC 主机自检通过；74 项 Python 测试全部通过、无跳过。ESP32-S3/P4 模块编译及 P4 运行时签名/链路/ino 编译通过。本机日志位于 `build/stellar-*.log`。
- Clang UBSan 主机自检通过，7 项 Stellar 专项测试在 UBSan probe 上通过，无未定义行为诊断；已有其他模块的编译警告仍存在，不宣称全仓零警告。
- 这仍不是全链实现或生产验收。未执行 Stellar 节点提交、整机屏幕/按键验收及物理安全验证。剩余适配器和 NFT 缺口见 [adapter-status.md](chain-support.md)，XLM 精确边界见 [stellar-signing.md](chain-protocols.md)。

### 同日追加：Algorand / NEAR 适配器与 SHA-512/256 修复

- Algorand 与 NEAR 均已接入独立解析、设备审阅、Ed25519 签名和 `BEGIN_SIGN` 分发；两者不访问网络，交易由手机或桌面端组装，设备只接受原始未签名字节。
- **关键修复**：`CryptoExtended.cpp` 的 SHA-512/256 单次实现对 ≥126 字节消息复用了上一分块，未清零 128 位长度字段的高 64 位，导致 Algorand 交易 txID 错误（真实支付交易均超过该长度）。现已清零整个尾块并写入高位长度，新增 128 字节分块 KAT；`extended-crypto` 启动自检通过。
- Algorand：严格 canonical MessagePack，主网 genesis 绑定，仅 `pay`/`axfer`；拒绝 group、rekey、close、clawback、LogicSig 和应用调用；fee 1,000–1,000,000 microAlgo，有效期窗口 ≤1000 轮；输出 canonical `{sig, txn}`。
- NEAR：严格 Borsh `TransactionV0`，仅 1–16 个原生 Transfer；128 位总额溢出拒绝；签名 SHA-256 摘要；输出 `tx || 0x00 || sig`；不声称命名账户所有权或 block hash 的链上新鲜性。
- 新增 `tests/fixtures/algorand-sdk.json`（py-algorand-sdk 2.11.1，11 合格/12 拒绝）与 `tests/fixtures/near-sdk.json`（near-api-js 5.1.1，11 合格/16 拒绝）；`algorand_probe`、`near_probe` 在 MSVC 与 Clang UBSan 下逐组匹配全部字段和签名字节，Python 测试用派生公钥独立验签。
- 新增 `src/generated/AlgorandVectorsTest.inc`、`NearVectorsTest.inc` 与对应 `--check` 生成器；固件启动自检比较完整 SDK 签名并验证错误 owner 被拒绝。`HexWallet.ino` 自检清单加入 algorand/near。
- 结果：86 项 Python 测试通过；MSVC 主机自检 `algorand=pass`、`near=pass`；Clang UBSan 主机自检通过；ESP32-S3、ESP32-P4 模块编译及 P4 运行时（WalletWorker/WalletSigning/WalletLinkService/ino）编译通过。
- 边界与缺口见 [algorand-signing.md](chain-protocols.md)、[near-signing.md](chain-protocols.md)。尚未执行主网广播、节点验收或整机物理安全测试；ADA、DOT/KSM、XRP、TON、SUI 等仍未实现，不以地址编码或原语存在冒充完整适配器。

### 同日追加：Algorand / NEAR 签名入口实现

- 补齐 `wallet_signing_begin_algorand`、`wallet_signing_begin_near` 及审阅 UI、签名分发和 worker 签名任务；`WalletLinkService` 的 kind=10/11 不再引用未定义符号。
- 审阅显示：Algorand 的发送方、收款方、金额/ASA id、费用、有效轮次、lease、完整 note hex 与路径；NEAR 的 signer、public key、block hash、nonce、逐笔金额、总额与路径。NEAR 无交易内手续费字段，UI 不伪造费用。
- 两个入口均先校验网络、catalog 签名能力和本机 owner，再解析；签名前由 `algorand_sign_transaction`/`near_sign_transaction` 重新解析并逐字段比较。P4 运行时编译通过，`HexWallet.ino` 自检包含 algorand/near。

### 同日追加：PAXG/XAUT/MANA、离线 TOTP、TRC-721/1155 与 EPD 刷新

- 代币登记：新增 Ethereum PAXG（`0x45804880De22913dAFE09f4980848ECE6EcbAf78`，18 位）、
  Ethereum MANA（`0x0F5D2fB29fb7d3CFeE444a200298f468908cC942`，18 位）和 Polygon MANA
  （`0xA1c57f48F0Deb89f569dFbE6E2B7f46D33606fD4`，18 位）。三者与既有 XAUT 均通过公开 RPC
  的 `symbol()`/`decimals()` 复核；PAXG、MANA 已进入 `coin-coverage` 的 TOKEN 行。
- TRON：`TronTransaction` 新增唯一 selector 的 TRC-721 `safeTransferFrom(0x42842e0e)` 与
  TRC-1155 `safeTransferFrom(0xf242432a，空 bytes 尾)`；校验 calldata `from == owner`，
  拒绝共享 selector 的 `transferFrom`、批量转移和回调数据。NFT 合约未登记时仍可审阅，但
  设备显示合约地址、标准、token id 与 UNREGISTERED 警告。生成器扩为 4 组合格/19 组拒绝，
  `tests/test_tron.py` 与设备启动自检均覆盖。
- TOTP：新增 `Totp.cpp`，严格 Base32、HMAC-SHA1/256/512、RFC 4226 动态截断、6–8 位、
  可配置周期；`millis()` 锚点时钟对回绕安全、对倒退 fail-closed。认证 CLI 提供
  `totp time <unix>` / `totp <base32> [digits] [period] [sha1|sha256|sha512]`，密钥不回显、
  不落盘。自检覆盖 RFC 6238 的 18 个向量、RFC 2202 HMAC-SHA1 与 RFC 4648 Base32；
  `tests/test_totp.py` 用 hashlib/hmac 独立复算并由 C++ 探针比对。
- EPD：LVGL 全帧 flush 改为 dirty 标记 + 120 ms 合并提交；每次提交使用完整刷新
  (`refresh(false)`)，写屏前 `powerOn()`、刷新后 `powerOff()`，修正了此前直接局刷和
  4×4 Bayer 阈值方向的问题。`board_display_colors()` 暴露 1/3/4 色能力；当前后端仍只有
  1bpp，若把 `HEXWALLET_EPD_COLORS` 设为 3/4 而没有匹配的 GxEPD2 3C/4C 驱动类，初始化
  会明确失败，不会用黑白类冒充彩色。具体面板型号/控制器/BUSY 极性未提供，三色/四色驱动
  仍未实现（边界见 `epd-lvgl.md`）。
- 结果：92 项 Python 测试通过；MSVC 主机自检 `totp=pass`、`tron=pass`、`tokens=pass`；
  Clang UBSan 主机自检通过；ESP32-S3/P4 模块编译、P4 运行时（含 `WalletCli.cpp`/`Totp.cpp`）
  与全板卡 `WalletBoardPort`/`WalletUi` 编译检查通过。
- 本轮未新增 ADA、DOT/KSM、XRP、TON、SUI、FIL 等原生适配器；没有独立序列化/签名向量
  就不写入占位实现。列表与缺口仍以 `adapter-status.md` 为准。
- 三色/四色 EPD 仍缺具体面板型号、控制器与排线，当前只验证 1bpp；把
  `HEXWALLET_EPD_COLORS` 设为 3/4 会 fail-closed，不会静默按黑白驱动。

### 同日追加：EinkFrame 与 128×296/四色 UI 准备

- 新增 `EinkFrame.cpp`：RGB565 → 1bpp/2bpp 原生帧转换，支持 1/3/4 色；红色先于亮度
  分类（纯红亮度仅 76，不能先判黑），2bpp 按 MSB-first 每字节四像素；3 色面板将黄色降级
  为白色。启动自检覆盖黑/白/红/黄、字节交换、容量与非法深度，`eink=pass`。
- `WalletBoardPort.cpp` 的 1bpp 转换改用该模块，移除本地 Bayer 表。
- `WalletUi.cpp`：128 px 宽目标使用 12 px 字体、缩放下限 0.45；3/4 色主题的标题、费用、
  确认码改用主题色（红/黄），不再硬编码绿色/深红。
- 新增 `docs/hardware-e029a182.md`，记录照片可确认的 ESP32-S3、四按键、128×296 EPD、
  USB-C 与缺失的网表/面板 datasheet。E029A182/SSD1680/四色三项在公开资料上不完全一致，
  未拿到厂商 demo 前不写驱动。

### 同日追加：Tezos 验证与 XRP r-address 修复

- Tezos（XTZ）：确认 `TezosTransaction` 已接入 `BEGIN_SIGN kind=12`、catalog、WalletEngine 与启动自检；7 项 `tests/test_tezos.py` 全部通过，主机 `tezos=pass`。边界与证据补入 `tezos-signing.md`。
- XRP：发现并修复地址层错误——旧 `xrp` profile 用 Bitcoin base58 字母表生成 P2PKH，得到的是 `16...` 而不是合法的 `r...`。新增 `AddressEncoding::Ripple` 与 `address_ripple()`（Ripple base58 + hash160 + double-SHA256 校验），已知向量得到 `rBgGZ9tc4him9KBzD8fKFiQz3fSZpaSwMH`；catalog 只声明地址能力，Payment 二进制/签名仍未接入，避免把错误地址当收款地址。
- 结果：104 项 Python 测试通过；ESP32-S3 模块编译（含 Tezos/EinkFrame/Totp）、P4 runtime 与全板卡 UI 编译通过。XRP 仍不可发送，coverage 显示 ADDRESS，不是 SIGN。

### 同日追加：XRP Payment 收发签名接入

- 新增 `XrpTransaction`：设备从 50 字节紧凑审阅结构构建规范 XRPL Payment 二进制，校验 amount/fee/sequence/last ledger/destination tag、目的账户与 source 绑定；签名摘要为 `SHA-512Half(0x53545800 || unsigned)`，签名以低 S secp256k1 DER 插入 `0x74` TxnSignature 字段。
- 修复 XRP 地址层：旧 profile 误用 Bitcoin base58，现为 Ripple base58 + hash160；固定向量 `rBgGZ9tc4him9KBzD8fKFiQz3fSZpaSwMH`，接入 `address_ripple()`、`AddressEncoding::Ripple`、catalog 与 WalletEngine。
- 接入 `BEGIN_SIGN kind=13`、设备审阅（source/destination/r-address、金额、fee、sequence、last ledger、tag、hash）、worker 签名、catalog 签名能力与启动自检 `xrp`。
- `tests/fixtures/xrp-sdk.json` 由 xrpl-py binary codec 生成：3 组合格（无 tag、tag、零 tag）、10 组拒绝；`xrp_probe` 与 `tests/test_xrp.py` 独立比较 unsigned/hash/字段。
- 结果：107 项 Python 测试通过；主机 `xrp=pass`、`tezos=pass`、`extended-crypto=pass`；S3 编译与 Clang UBSan 通过；P4 runtime 编译通过。
- 未执行 rippled 提交、主网 sequence/费用实测或硬件按键验收；不支持 issued currency、path、memo、partial payment、多签名。

## 2026-11-02（续）：airgap 栈清理、面板配置对齐与首编译修正

这一轮没有新增协议，全部是把已有代码改成能在真实任务栈和真实编译选项下跑起来的样子。

- **airgap 去掉两处 2 KB 栈临时**：`airgap_sender_render()` 不再把 payload 拼进中间缓冲，chunk 在
  blob 里本来就是连续的，直接切 `blob + chunk_offset[first_chunk]` 交给 `airgap_frame_pack()`；
  `airgap_receiver_blob()` 直接按 chunk 序号写进调用方的 `out`。4 KB 任务栈上省下的这 4 KB
  不是优化，是能不能跑起来的区别。
- **`AirgapScratch` 不再藏在函数里**：`airgap_receiver_accept()` 原来用函数内 `static` 持有
  37 KB 的取样表，等于把它钉在 .bss 且整个函数不可重入。现在它是显式参数，由调用方持有；
  唯一保留 `static` 的是自检函数，因为启动任务栈放不下，而且自检只跑一次。
- **`Se051Provisioning.cpp` 第一次真正被编译**：上一轮它是靠 `device_compile_check` 报
  `C1083` 才发现的，主机侧从没编译过。第一次编译就炸出两处：自检里
  `for (const uint16_t w : {...})` 需要 `std::initializer_list`，而文件只有 `<stdint.h>`，
  MSVC 直接给 `C3312 no callable 'begin'`；还有 `size_t` 缺 `<stddef.h>`。前者改成普通数组
  循环，后者补头文件。**结论：文件存在不等于编译过。**
- **面板配置头/源对齐**：`EinkPanel.h` 和 `EinkPanel.cpp` 当时已经是两个版本——头文件还叫
  `EinkController::Waveshare29G`，源文件和板级已经在用 `Ssd1683`；头文件还留着
  `otp_partial_verified` 开关，`partial_supported()` 因此要求"有 LUT 或显式声明 OTP 已验证"，
  而实际驱动早就默认走 OTP。对齐后的规则是：黑白面板只要初始化成功就支持局刷，LUT 是可选
  覆盖项；四色一律拒绝 LUT 和局刷；`Ssd1683` 必须由板级提供 `color_init` 表，驱动不猜模拟
  电压。自检补了这张表，四色路径才真正被跑起来。
- **局刷表长度统一成 159 字节**：前 153 字节写 `0x32`，其余是 EOPT `0x3f`、VGH `0x03`、
  VSH1/VSH2/VSL `0x04`、VCOM `0x2c`。文档之前写的 153 只覆盖波形，漏掉了电压和收尾，按那个
  长度给出的表会被 `begin()` 拒掉。
- 结果：`build.ps1` 61 项全 pass（含 `airgap`、`scp03`、`se051-provisioning`、`eink-panel`、
  `eink`）；`build_clang_ubsan.ps1` 通过；`device_compile_check.ps1 -Target esp32p4` 全源通过；
  `policy_check.ps1` 通过。仍没有实机：SCP03 与曲线装载没有实卡互验，airgap 也没有接屏幕
  动画和摄像头解码。
- **四色档位原本是条死路**：`EinkPanel::begin()` 要求 `Ssd1683` 必须带板级 `color_init` 表，
  但 `WalletBoardPort` 从来没有接过这张表，选了 `HEXWALLET_EPD_PROFILE=1` 只会在开屏时报
  `ERR: e-paper panel did not initialise`。现在板级用 `HEXWALLET_EPD_COLOR_INIT` 提供表，
  `p4_runtime_compile_check.ps1` 的三个档位会真的把这行编译进去（档位 1 用带花括号的
  `-D` 传一张样例表），不再只是"编过就行"。

## 2026-11-02（三）：Groestl-512、Groestlcoin 地址与原生 THETA SendTx

这一轮全部用可核对的外部数据推进，没有一项是靠"看起来对"落地的。

- **Groestl-512 落地**（`Groestl512.h/.cpp`）。关键细节是输出变换
  `Ω(x) = trunc_n(P(x) ⊕ x)` 取的**不是首 n 字节而是末 n 字节**：之前几轮实现把 128 字节的
  `P(x) ⊕ x` 整段当摘要，于是空串的输出末尾明明已经等于官方值、却被自己的截断规则判成错误。
  S 盒不粘贴 256 项常量表，而是按规范定义 `inv(x) ⊕ rotl(inv,1..4) ⊕ 0x63` 在首次使用时算出来，
  表有问题就只能说明公式照抄错了。
- 验收用的是 NIST 提交包里的 `KAT_MCT/ShortMsgKAT_512.txt`（8 组：空串、1/2/3 字节、
  32 字节、64 字节、128 字节、`abc`）。注意 KAT 的 `Len` 是**位**长度，非 8 倍数时消息最后
  一个字节要按位掩码，按字节取会全线失败——第一次就踩了这个坑，所以自检只取字节对齐的组。
- **Groestlcoin 的校验和定案**：`base58check` 的 4 字节校验和是 **Groestl-512 做两次取前 4 字节**，
  单次不行、取末尾 4 字节也不行。用 `0x24 ‖ 35ead48b…16fc43` 能精确还原主网地址
  `Fa5oaNLoshov4C6HtcnwVYnGamYJ7qXN9W`，这就是 `grs-address=pass` 的锚点。网络登记为
  `grs`（SLIP-44 17、p2pkh version 0x24、bech32 hrp `grs`），能力只有 `WalletCapabilityAddress`。
- **GRS 的 legacy sighash 仍然没有解开，而且这次证伪了上一轮的猜测**。上一轮文档写过"txid 是
  SHA-256，所以 sighash 也还是 Bitcoin 那套"。实际上把那条主网交易的两个输出、`0xfffffffd`
  序列号、`SIGHASH_ALL` 和 P2PKH/P2PK 两种 scriptCode 都还原之后，签名在
  `sha256`、`sha256d`、`Groestl-512` 单/双次的三种截断、`Groestl-256` 单/双次下**全部验不过**，
  高低 S 都试过。结论：这条链的 legacy sighash 不是上述任何一种朴素组合，缺一份能对上签名的
  来源就不能开签名——GRS 保持"能收不能发"。（`sha256(raw)=txid` 这一条仍然成立，是独立事实。）
- **原生 THETA SendTx 打通**（`ThetaTransaction.h/.cpp`）。方案本身在 Theta 的
  `ledger/types/tx.go` 里：`SignBytes = RLP(chainID) ‖ RLP(type=2) ‖ RLP({fee, inputs, outputs})`，
  再套一层只有 `input` 非零的六字段以太坊信封，摘要取 `keccak-256`。
- 三处实测踩点：① `TxInput.Signature` 为空时是 `0x80`（空串），不是零长度——写成"什么都不写"
  整条 RLP 长度全错；② 信封里 nonce/gasPrice/gasLimit/value 四个 0 同样是 `0x80`；③ chain id
  是 **`mainnet`** 而不是 `theta-mainnet-1`，试错前四种全不匹配。
- 验收：`explorer.thetatoken.org:8443` 的 `/api/transaction/<hash>` 取到 block 1000000 里的真实
  转账 `0x1ccc4b6e…063e17bca`（该浏览器把 SendTx 标成 `type: 2`，coinbase 才是 `0`）。
  `theta_sendtx_sign_bytes()` 逐字节复现 121 字节信封，`theta_sendtx_digest()` 得到
  `03490f71…e01cbe`，而这个摘要正是让那笔交易的 65 字节签名恢复出输入地址
  `0x2623912…98de62` 的那个。另外覆盖了 chain id、fee、sequence、输出数量任一变化都必须换摘要，
  以及空输入、零发送方、零输出、缓冲不足四类拒绝。
- 结果：`build.ps1` 全项 pass（新增 `groestl512`、`grs-address`、`theta`）；
  `build_clang_ubsan.ps1` 通过；`device_compile_check.ps1 -Target esp32p4` 全源通过；
  `policy_check.ps1` 通过。
- 仍未做：THETA 还没接进 `ChainFamily`/审阅界面/APDU，也就是"能算对、还不能点"；
  GRS 签名、P-256 验签命令、SE051 的 T=1 帧与 APDU 常量这一轮都没有动，也没有编任何字节。

## 2026-11-02（四）：原生 THETA 接入链适配层

`ThetaTransaction` 从"算得对"变成"点得动"：`ChainFamily::Theta` 已进 `kFamilyMap`、审阅分支、
签名分支和 `run_chain_self_tests`，`chain_family_for_network("theta")` 现在返回 `Theta`。

- 设备请求固定 46 字节：版本(1) / 链选择(1，0=mainnet、1=testnet、2=privatenet) / 收款方(20) /
  金额(8，TFuelWei) / 手续费(8) / sequence(8)，全部大端。没有发送方字段——发送方永远是派生地址，
  否则设备就会替别人的币签名。
- 审阅把 `TFUEL`、收款方 `0x…`、金额、手续费、"seq N mainnet" 打进 `ChainReview`，摘要就是
  要签的那 32 字节。自检把**同一笔主网交易的请求形式**喂进适配器，摘要必须还是
  `03490f71…e01cbe`，这样"面板显示"和"签名覆盖"就不可能各说各话。
- 拒绝路径：版本号错、链选择器越界、金额为 0、手续费为 0、收款方全零、载荷长度不对，一律
  `Malformed`；签名缓冲小于 65 返回 `BufferTooSmall`；零私钥返回 `CryptoFailure`。
- 一个诚实的边界：主机测试链接的是**桩版 mbedtls**（`mbedtls_ecp_mul`、`mbedtls_ecdsa_sign_det_ext`
  直接返回 `MBEDTLS_ERR_ECP_BAD_INPUT_DATA`），所以 secp256k1 的签名/派生在主机上跑不了。
  自检因此只验证"签名前必须拒绝什么"，真正的签名输出由设备与原生探针覆盖。这也是为什么
  `public_key_from_private` 在这条路径上不再被调用——发送方地址从审阅结果传入，少一层依赖。
- 网络 id 复用 `theta`：EVM 转账继续走 EVM 适配器，原生 SendTx 走 `ChainFamily::Theta`，
  由载荷格式决定走哪条路。两边都动 TFUEL，别把两者的签名字节混为一谈。
- 结果：`build.ps1` 全项 pass（`theta=pass`）、`build_clang_ubsan.ps1` 通过、
  `device_compile_check.ps1 -Target esp32p4` 全源通过、`policy_check.ps1` 通过。

## SUI/FIL 验证记录 — 2026-10-26

*Merged from docs/sui-filecoin-validation-2026-10-26.md.*

按用户后续要求，本会话集中 SUI/FIL；其他会话正在继续修改同一工作区的其他链。
本记录不对并发产生的其他适配器作完整性结论。

### 已完成

- SUI Ed25519 地址派生、原生 BCS 两命令转账解析与 97 字节签名输出。
- FIL f1 地址编码修复：未压缩公钥、`f1` 前缀与 BLAKE2b 校验和。
- FIL canonical CBOR Send、发送人归属校验、CID 签名域与 SignedMessage CBOR 输出。
- 签名入口容量传递、失败清除输出、批准后重解析/对比；屏幕审阅增加发送人和地址索引。
- SUI/FIL 接入既有 `kind=14` 设备签名入口、网络/目录、密钥类型与构建清单。
- 增加真实 `WalletSecurity.cpp` + Mbed TLS 3.6.5 主机探针，CI 构建步骤及独立 SDK fixture。

### 实际运行结果

| 检查 | 结果 | 范围 |
| --- | --- | --- |
| 原主机回归 `tests/host/build.ps1` | 通过 | 执行时的整个工作区；不能覆盖随后其他会话的修改 |
| 真实密钥/签名探针构建 | 通过 | MSVC + 固件 WalletSecurity.cpp + Mbed TLS；平台 RNG 使用 BCrypt |
| `test_sui_filecoin.py` | 6 个测试组通过 | 12 个 SDK 正向向量、75 个拒绝向量；另含完整截断、尾随字节、非规范格式、异账户、批准内容替换与缓冲区边界 |
| SUI/FIL SDK fixture 重生成 `--sui-filecoin --check` | 通过 | 专用 fixture 与 SDK 重新生成的结果一致 |
| 嵌入的 SDK 自测向量 `generate_chain_selftest.py --check` | 通过 | 生成文件未发生漂移 |
| 相关已跟踪文件 `git diff --check` | 通过 | 无补丁空白错误 |
| ESP32-P4 目标编译 | 未执行 | 自动审批服务额度耗尽，无法完成该命令的自动审核；不是编译失败，也不是判定命令不安全 |
| 真机地址/屏幕/NFC/批准/锁定/断电 | 未执行 | 尚无本会话的设备操作证据 |
| 节点接收/广播/执行 | 未执行 | SDK 离线一致性不等于节点验收 |

因此，这次完成了限定交易类型的固件实现和主机独立验证，不能称为
“所有硬件钱包全部功能完成”或“所有主网交易均已可用”。

接口、支持子集、手机广播适配及构建命令见 [sui-filecoin-signing.md](chain-protocols.md)。
审批可用后，仍需执行：

```powershell
powershell -ExecutionPolicy Bypass -File tests/host/device_compile_check.ps1 -Target esp32p4
```

## 2026-11-02（五）：GRS 签名解封、双曲线 ECDSA、X25519、THETA CLI 与 SE051 APDU

这一轮的每一项都对得上外部来源：链上数据、NXP 公开源码、或两个互不相关的库。

### GRS 的 legacy sighash 解开了，而且上一轮的"证伪"是错的

结论：**预映像就是 Bitcoin 的 `CTransactionSignatureSerializer`，一个字节都不差；摘要只做
一次 SHA-256**。依据是 Groestlcoin Core 的 `src/hash.h` —— `HashWriter::GetHash()` 里第二次
`ctx.Reset().Write(...).Finalize(...)` 被注释掉了，只剩一次 `ctx.Finalize()`；`src/script/
interpreter.cpp` 的 `SignatureHash()` 最后就是 `ss << nHashType; return ss.GetHash();`。同一条
链上 `CTransaction::GetHash()` 也是这条路径，所以 txid = `SHA256(raw)` 而不是 `SHA256d(raw)`
—— 这与上一轮量到的 txid 事实其实是同一个原因，只是当时没往这一步想。该链
`git grep -i forkid -- src/` 为 0 命中，没有 SIGHASH_FORKID。

判定用的是链上签名，不是"看起来对"：块 6324419 的交易
`b566ddf7ae1374d13081bc01ddee3d5a1f2390773c6c910b4414063ba95f6c92`，1 入 2 出，
`8d6026d9…:0`、`0xfffffffd`、`SIGHASH_ALL`、`nLockTime` 6324417。用它 scriptSig 里的 DER 签名
和压缩公钥：

| 摘要 | 结果 |
| --- | --- |
| 单次 SHA-256 = `df00bdc1…11b3be` | **验签通过** |
| 双 SHA-256 = `eb2479aa…a79f0d` | 验签失败 |

先用 libsecp256k1（`coincurve`）独立复核同一结论，再在固件里用新写的 in-tree 验签器复现。
`run_groestlcoin_sighash_self_tests()` 现在钉死四件事：预映像→单次摘要、该摘要验签通过、
改成 `SighashFamily::Bitcoin` 后摘要变成 `eb2479aa…`、同一签名对它必须**失败**，以及
`SIGHASH_FORKID` 位在 GRS 上返回 `InvalidArgument` 而不是被悄悄改走 BIP143。

落地方式：新增 `SighashFamily::GroestlLegacy`（不是给 Bitcoin 分支加 if，而是让 family 决定
最后一次哈希），`legacy_digest()` 里只有终止哈希不同；`kNetworkSigningPolicies` 增加
`{"grs", GroestlLegacy, 0}`，`grs` 因此获得 `TransactionReview | Signing`。网络自检增加双向
约束：`GroestlLegacy` 只能配 `P2pkhGroestl`，非 `GroestlLegacy` 不能配 `P2pkhGroestl`。

顺带补了一个会露馅的地方：`review` 里渲染收款地址原来走 `address_from_script()`（SHA-256
校验和），GRS 必须走新的 `address_from_script_groestl()`，否则屏上显示的是一条链上不存在的
地址。自检把这个也钉住了：同一笔交易的 P2WPKH 输出必须渲染成
`grs1q94gj9xhh0kgfkwe7ca9f8jertlm56es75xlrpg`（bech32 只依赖 program 与 hrp，可以独立复算），
而 P2PKH 输出在两种校验和下必须得到不同字符串。

### 双曲线 ECDSA：`src/EcdsaCurve.h`

secp256k1 一直只经 mbedtls 签名，而主机链接的是**桩版 mbedtls**，所以"产出的签名是否正确"
在主机上从来没被验证过，也没法验签链上数据。新引擎把两条 256 位素数曲线放进同一个实现：

- 8×32 位 Montgomery 域、全宽乘积 + REDC、Jacobian 点运算，`a` 作为曲线参数
  （P-256 `a = -3` 用 `3(X-Z²)(X+Z²)`，secp256k1 `a = 0` 只剩 `3X²`）；
- RFC 6979 §3.2 确定性 nonce、low-S、严格 DER（最小长度、非负、单字节补零、无尾随字节）；
- 最容易抄错的两个常量不抄：`n0 = -p⁻¹ mod 2³²` 用牛顿迭代从模数算，`R² = 2⁵¹² mod p` 用
  512 次模加倍算。算出来的 `n0`/`R²` 与 libsecp256k1 和本仓库 P-256 的既有常量逐字节一致。

自检不用自己的输出当期望值：G 在曲线上、`n·G = ∞`、`(n-1)·G` 的 x 等于 Gx 且 y 等于 -Gy；
P-256 复现 RFC 6979 A.2.5 的 r 与 low-S 化的 s；secp256k1 用同一把钥匙和同一条消息，r/s 取自
libsecp256k1 与 python-ecdsa（两者互相一致）；再验一遍上面那条 GRS 主网签名。拒绝路径覆盖
篡改、零 r/s、错摘要、坐标 ≥ p、曲线外压缩公钥、零私钥、私钥 = n、DER 截断/尾随/非最小补零。

### X25519 与 Ed25519↔Curve25519

原树只有 Edwards 群上的 `ed25519_ecdh`，说 "x25519" 的对手方（HPKE、age 一类）用不了。新增
`x25519_scalar_mult` / `x25519_public_key` / `x25519_ecdh`（常数时间 Montgomery ladder，a24 走
真正的域乘而不是裸标量乘 —— 后者会把 limb 撑到 43 位、下一次乘直接溢出 int64）、
`ed25519_public_to_x25519`（`u = (1+y)/(1-y)`，把 Ed25519 基点映到 u=9）与
`ed25519_seed_to_x25519`。没有提供 x25519→ed25519：那个方向恢复不出 x 的符号，编一个"某个"
符号等于给上层埋一个会产生不同公钥的坑。

自检：RFC 7748 §5.2 两条向量、§6.1 Alice/Bob 双向共享密钥、迭代 1 次与 1000 次、
`ed25519_public_key(RFC8032 种子1)` 的 Curve25519 对应值（`d85e07ec…f6b62e`）、以及
小阶点（全零、u=1）必须被 `x25519_ecdh` 拒绝而不是返回全零。

### THETA 的主机侧入口

`wallet_signing_begin_chain()` 已经在手机链路（`kTxChain = 14`）上工作，缺的是串口侧。新增：

```text
chain begin <network> <index> <payload-hex>    # THETA 原生 SendTx 载荷是 46 字节
chain sign <code>
chain reject
```

走的是和 `tx` / `zec` 相同的流程：`SigningRequest` 传输策略先要求可信显示、六位批准码、
两分钟过期、失败即清、`clear_pending_transaction()` 一并擦掉新的 `pending_chain_transaction`。
链适配器自己重算发送方与摘要，主机不能指定发送方。

**顺带发现一个真实的死路**：`wallet_signing_begin_chain()` 会先问
`catalog_can_sign(network_id)`，而目录里 `theta` 一项只有
`Address | TokenAccount`——也就是说 46 字节载荷在手机链路（`kTxChain = 14`）和串口上都会在
进适配器之前被拒，"`wallet_signing_begin_chain` 已经能用"只对代码成立、对 `theta` 不成立。
现在补上 `TransactionReview | Signing` 两个位，并在 `run_chain_self_tests()` 里加了断言：
只测 `chain_family_for_network("theta")` 是不够的，目录能力必须同时为真，否则这条链会再次
静默变成"能编不能点"。目录自检里"声明签名必须有适配器背书"的规则本来就把
`chain_family_for_network` 认作合法来源，所以这不是绕过规则。

同时把 `WalletCli.cpp` 纳入了本地目标编译检查：此前它只在 CI 的 arduino-cli 构建里被编译，
而 `tests/host/device_compile_check.ps1` 的 arduino-parity 段已经证明可以本地复现——现在它直接
读 SDK 自带的 `flags/includes` 生成包含路径（经响应文件传入，避免 Windows 命令行长度限制），
`WalletCli.cpp` 因此进入该段，P4 与 ESP32 两个目标都 rc=0。

### SE051：命令字节有了，出处可核对

见 [se051-integration.md](se051-integration.md)。`Se051Apdu.h/.cpp` 按 NXP plug-and-trust 的
`se05x_tlv.h` / `se05x_enums.h` / `se05x_APDU_impl.h` / `se05x_tlv.c` / `sm_const.h` 逐项实现：
CLA 0x80、INS 位域、P1/P2 表、TLV 标签、AID、曲线 id 与曲线参数类型。
`CreateECCurve`、`SetECCurveParam`、`ReadECCurveList`、`Sign`、`ECDH`、单次 HMAC、会话创建/策略/
`VerifySessionUserID`、`GetRandom` 都能生成完整帧，主机自检把每条帧逐字节钉死。
仍然没有实卡互验；空命令（`GetVersion`/`ReadECCurveList`）的 Le 编码是按 ISO 7816-4 case 2
推出的，第一次上卡应先复核这两帧。

### 结果

`build.ps1` 全项 pass（新增 `ecdsa-curve`、`x25519`、`se051-apdu`；`sighash` 现在同时包含
GRS 用例）；`device_compile_check.ps1 -Target esp32p4` 与不带参数的 ESP32 目标全源通过；
`policy_check.ps1` 通过。

### 仍未做

- GRS：只开了 P2PKH legacy 输入的单笔转账；P2SH/bech32 花费、多输入费策略、实机与节点接收未验收。
- 曲线：secp256k1 的**生产**签名仍走 mbedtls（有 RNG 盲化）；in-tree 引擎目前用于验签与
  主机可测性，没有替换生产签名路径。Ed25519 PKCS#8/SPKI 导入、P-256 密钥协商（ECDH）未做。
- `WalletLinkCrypto` 仍用 Ed25519 群上的 ECDH，没有切到 X25519：改握手要同时改手机端，
  这一轮只补了原语。
- SE051：实卡、曲线参数块、PIN 会话接续、托管门。

## 2026-11-02（六）：修掉两条 CI 断链，曲线收拢成一个引擎

这一轮的起点是两个 CI 失败，两处都修在根因上，不是绕过。

### `dash_validate_inputs` 从未有定义

`WalletSigning.cpp` 在展示审阅前调用它，头文件声明了它，`DashTransaction.cpp` 里却没有实现——arduino-cli 全量编译时立刻 `undefined reference`。修法不是补一个空壳，而是把 `dash_sign_transaction()` 里那段"结构 + 手续费 + 归属"的校验抽成 `validate_request()`，`dash_validate_inputs()` 与签名器共用同一条路径：

```text
dash_validate_inputs(req, master)  -> validate_request(req, master, nullptr, nullptr)
dash_sign_transaction(req, ...)    -> validate_request(req, master, keys, pubs) -> 签名
```

好处不只是链接通过：审阅和签名不再可能用两套规则判断同一笔交易。派生结果按需回传，`nullptr` 时在循环内清零，所以校验路径不会把私钥留在栈上。

### `build_chain_native.ps1` 的链接错误

`tests/host/chain/CMakeLists.txt` 的源列表缺 `Groestl512.cpp` 与 `ThetaTransaction.cpp`，所以 `chain_probe` 与 `production_policy` 都找不到 `groestl512`、`theta_review_payload`、`theta_sign_payload`。补进列表即可——这两个文件是本轮之前新增的，CMake 那边没跟。

### `WalletMiningCatalog.cpp` 的断链

`tests/host/catalog_dump.cpp` 的 `--selftest` 调用 `run_mining_catalog_self_tests()`，但 `build.ps1` 的 `catalogSources` 里没有 `WalletMiningCatalog.cpp`；同时自检本身把 `MiningCoinType::Merged` 当成越界值，而目录里确实有合并挖矿条目。现在源文件进了列表，类型上界改成 `Merged`。

自检顺带变强了，而且每一条都能从这个数据集合里证伪：

- 每一行都必须解析到一个**同符号**的目录条目——这条取代了原来"BIT 不能存在"式的硬编码名单，因为一条解析不到的挖矿条目会让矿机页面提供钱包根本不能寻址的币；
- `source_id` 是矿池列表主键，必须唯一（符号可以重复，一个币按算法出现多次）；
- 仍要求 `BTC` 可签名、`XMR`/`XCH` 按名称解析到各自的目录 id。

### secp256k1 的生产签名搬进仓库

`src/Secp256k1Sign.h` 原来是 mbedtls 的 `mbedtls_ecdsa_sign_det_ext`。它有三个问题：主机链接的是桩版 mbedtls（所有 EC 操作直接 `BAD_INPUT`），所以**主机测试从来没有验证过任何一枚产出的签名**；设备为这一个操作把 mbedtls 的 EC 代码整段链接进来；仓库里因此同时存在两份 256 位曲线实现。

现在 `WalletSecurity.cpp` 里已经没有任何 mbedtls EC 调用（`grep mbedtls_ecp|mbedtls_ecdsa|mbedtls_mpi` 为 0），全部走 `src/EcdsaCurve.h`：

- `public_key_from_private` / `uncompressed_…`：`ecdsa_public_key[_compressed]`
- `valid_private_key`：`ecdsa_scalar_is_valid`
- `hd_private_derive`：`ecdsa_scalar_add`（`k_child = (IL + k_par) mod n`，零结果与越界 IL 都返回 `InvalidChild`）
- `hd_public_derive`：`point(IL) + K_par`，结果必须能编码成 SEC1 压缩点
- `secp256k1_sign_digest_recoverable`：`ecdsa_sign_digest_recoverable`，恢复位随 low-S 归一翻转；`R.x` 溢出（恢复位 bit 1）在 65 字节 `r||s||v` 里没有表示，直接失败而不是签一个 `v` 错的签名
- `secp256k1_schnorr_sign` / `_verify` / `xonly`：BIP340 落在 `EcdsaCurve` 里，签名返回前按验证器的方式自检

BIP340 那次 `tagged_hash` 一上来就写错了：`SHA256(tag)` 被算了两次而不是重复一次，`bip340=FAIL` 立刻抓出来。这就是为什么这些向量必须真的跑。

### P-256 的两份实现合成一份

`src/P256Sign.h` 从 841 行降到 193 行：Montgomery 域、Jacobian 点运算、RFC 6979、DER 编解码全部删掉，只留下 ES256 的视角（`X||Y` 公钥、`r||s` 签名）转发给 `EcdsaCurve`。RFC 6979 A.2.5 的 KAT、high-S 接受、篡改/零 r,s/错摘要/曲线外公钥/零私钥/私钥=n 全部保留并通过。两份 1300 行的手写曲线算术，风险从来不在"写得对不对"，而在"只改对了一份"。

### GRS：P2SH 与 bech32 花费

上一轮只解封了 legacy P2PKH。这次读了 Groestlcoin Core 的真实源码（`git clone --filter=blob:none --sparse`，只取 `src`）：

```c
/* src/script/interpreter.cpp */
uint256 GetPrevoutsSHA256(const T& txTo)  { HashWriter ss{}; ... return ss.GetSHA256(); }
uint256 GetSequencesSHA256(const T& txTo) { ... ss.GetSHA256(); }
uint256 GetOutputsSHA256(const T& txTo)   { ... ss.GetSHA256(); }
/* src/hash.h */
uint256 GetHash() { ctx.Finalize(result.begin()); /* GRS ctx.Reset()... */ return result; }
```

也就是说 GRS 的 BIP143 等价预映像在**四个位置**都是单次 SHA-256，而 Bitcoin 的 BIP143 三个子哈希是双次（用 BIP143 自己的向量验证过：outpoints 的 dSHA256 才是 `96b827c8…`）。只把最后一步改成单次会得到一个没有节点接受的预映像。

`bip143_digest()` 现在统一走 `sighash_hash(family, …)`，四个哈希一起切。`grs49`/`grs84` 两个账户（coin type 17、派生 49/84、地址 `P2shP2wpkh`/`P2wpkh`）随之进网表与目录，`SighashFamily::GroestlLegacy` 与 GRS 地址族的绑定改成按 **utxo 档案**判定（0x24/0x05/`grs`），因为三条 GRS 账户只有导出路径和地址形式不同，编码并不都是 `P2pkhGroestl`。

自检新增 segwit 用例，两个期望值都来自独立的 Python 实现（同一份字段、两种哈希规则），并且互相为反面：GRS 得到 `390905ce…1978f`，同一笔按 Bitcoin 规则得到 `94828586…af3b4f`；`grs1q…` 地址必须渲染出来。

诚实边界：legacy 路径有真实主网签名作锚，segwit 路径**没有**链上签名向量——它的依据是 GRS 源码本身加上独立实现的交叉复算。首次实机/节点验收应优先补这一条。

### 手机链路改成 X25519

`WalletLink` 的临时交换从 Ed25519 群换成 RFC 7748：`scalar = SHA512(seed)[0..31]`，`shared = X25519(scalar, peer)`。身份密钥仍是 Ed25519（签名不变），但线上的 `PK_*_eph` 现在是 Curve25519 u 坐标，**协议版本从 1 升到 2**——v1 手机与 v2 设备必须直接失败，否则两端对同一段 transcript 派生出不同密钥，症状是"握手成功、之后每帧都认证失败"。手机端要同步改，这是有意的破坏性变更。

### SE051：参数块、装载序列、PIN 会话

`Se051Curves.cpp` 把 `se05x_ecc_curves_values.h` 里 secp256k1 与 prime256v1 的 prime/a/b/G/order 逐字节搬进来，并提供：

- `se051_install_curve()`：`CreateECCurve` + A/B/G/N/PRIME 五条 `SetECCurveParam`（顺序与 SDK 的 `Se05x_API_CreateCurve_*` 一致），任何一条非 `0x9000` 立即停止并交回状态字；
- `se051_curve_present()`：`0x6A88`/`0x6A80` 当错误，不当"没有曲线"；
- `Se051PinSession`：会话创建 → 策略 → `VerifySessionUserID`，只按 ISO 7816-4 的 `0x63Cx` 解释剩余次数，`0x63C0` 锁死；未认证会话里 `se051_pin_hmac()` 在本地就拒绝，不把命令发给卡。

自检最硬的一条是**反向校验参数块**：从 `src/EcdsaCurve.h` 重算 prime/order/b/G 再逐字节比对（`a` 按 `a=-3`/`a=0` 现算）。写错一个字节的后果是卡接受参数、然后签出固件验不过的签名——静默、且只有网络能发现。

装载序列、列表解析、PIN 状态机都用假卡验证：帧数、帧内偏移、部分失败时的停止点（第 2 条失败 → 只发出 2 条）、`0x63C2` → `attempts_left=2`、`0x63C0` → `Locked`。

策略层和驱动层之间原来要调用方自己写接线，两处规则（每条命令必须 `0x9000`；`0x6A88` 不等于缺曲线）很容易漏一个。现在 `Se051Provisioning` 里有 `se051_curve_query()` / `se051_curve_provision()`，自检用一张"第 6 条命令之后才把曲线列进列表"的假卡把 `Absent → 装载 → Ready → Ready` 整条路径跑完。半装载的曲线只能报成 `Absent`（`ReadECCurveList` 不区分"没建过"和"没写完"），重复 `CreateECCurve` 会失败，所以调用方拿到的是 `ProvisionFailed`，不会拿到一条参数是 0 的曲线去签名。

顺手清掉了 `Se051Apdu.cpp` 里的调试脚手架：一个从未被用到的 `SAY()` 宏（连带 `<stdio.h>`）、两处 `::printf("sw-fail …")`、一句 `passed = passed && true;`，以及 6 个未初始化的 `FakeCard`（`response_size` 是随机值，靠运气才能通过）。`AirgapFrame.cpp` 里也有一处同样的残留：同一调用被打印一遍再断言一遍，把调试输出写到了 stderr，CI 上表现为一串 PowerShell `NativeCommandError`。这些都在，说明自检里混进了没清干净的一次性代码；它们不影响断言，但会让人以为测试跑出了错。

### 托管门

`secure_custody_backend_ready()` 原来是字面 `return false;`。这个结论本身是对的，但写法有隐患：真正接入后端的人只要"顺手"改成 `true`，没有任何地方能证明那是对的。

现在是五个事实的合取，每个来自不同的层：

| 事实 | 来源 |
| --- | --- |
| `backend_registered` | `secure_element_name()` |
| `channel_authenticated` | `secure_element_ready()`（SCP03，认证的是主机） |
| `user_authenticated` | 后端新钩子 `user_authenticated()`（认证的是人，接 `Se051PinSession`） |
| `keys_non_exportable` | 后端新钩子 `keys_non_exportable()` |
| `wallet_uses_handles` | `WalletSession` 自己注册的查询 |

`custody_gate_blocker()` 按修复顺序返回第一个不成立的事实，`custody_blocker_text()` 给可读原因，`custody <coin>` 直接打进 CLI。自检逐条伪证：五个事实全真必须开；分别打掉一个必须落到各自的 blocker；打掉两个必须报顺序更靠前的那个；再验证注册钱包层查询后门不会被它单独打开，且查询恢复后状态回到原样。

`production_policy` 里那个"已认证传输"的假后端现在把 `user_authenticated` 和 `keys_non_exportable` 都答成 `true`——它能开的最多到卡这一侧，门仍然由 `WalletLayerNotConverted` 关着。这正是想要的性质：**换后端不改变结论，改钱包层才会。**

### 结果

- `build.ps1` 全项 pass（`se051-apdu`、`ecdsa-curve`、`x25519`、`p256-ecdsa`、`sighash`、`mining-catalog` 均 pass）；
- `device_compile_check.ps1 -Target esp32p4` 与 ESP32 目标全源通过（含 `WalletCli.cpp` 的 arduino-parity 段）；
- `build_chain_native.ps1` 新增 `wallet-selftest` 子命令并接入：`bip39/bip32/bip84/evm-derive/secp256k1/bip340` 六项全部在真实密钥、真曲线、真 mbedtls 哈希下 pass——这是主机套件（桩 mbedtls）根本跑不到的一层；
- `build_clang_ubsan.ps1`、`policy_check.ps1` 通过。

### 仍未做

- GRS segwit 缺链上签名向量（见上）；P2SH 多签、非 P2WPKH 的 bech32 花费不在范围。
- SE051 实卡互验、曲线装载权限、PIN 派生（PIN → user id）、PIN 会话接续；托管门已经会用这些事实，但它们目前都还不成立。
- `Ed25519` 的 PKCS#8/SPKI 导入、P-256 密钥协商未做。
- 手机端 X25519 同步改造在固件之外。

## 2026-11-02（七）：PSBT v2 与 ZERO

### PSBT 只有两个版本，第三个不存在

要求里写的是"PSBT v1 和 v2"。线上没有 v1：BIP370 自己的脚注交代得很清楚，这个编号被跳过了，因为 v0 在设计阶段一直被口头叫作"版本 1"，定稿时干脆改成 2 以免混淆。所以这里做的是 **v0 与 v2**，并且明确拒绝 `PSBT_GLOBAL_VERSION = 1`——接受一个不存在的版本号，等于替对手方定义共识。

v0 把整笔交易塞在 `PSBT_GLOBAL_UNSIGNED_TX` 里；v2 把它拆开：全局放交易版本、兜底 locktime、输入/输出条数，每个输入 map 自带 outpoint 与 sequence，每个输出 map 自带金额与脚本。两套读取器最后汇到同一个 `BitcoinSigningRequest`，所以**审阅和签名只有一条路径**，不存在"v2 走了另一段代码"这种事。

自检里最硬的一条不是"两个都能解析"，而是**同一笔交易分别编码成 v0 和 v2，必须签出逐字节相同的交易**。结构一致只说明字段读对了；签名一致才说明摘要、脚本、vsize、手续费判定全部落在同一个结论上。

字段顺序在 BIP370 里没有规定，所以读取器从不假设顺序：non-witness UTXO 要等整个输入 map 读完，才拿 outpoint 去校验前一交易；输出的 BIP32 派生要等脚本出现才应用。这两种"逆序"在自检里都真的写了一遍。

拒绝规则逐条独立，每条有自己的错误码，构造器的 bug 因此是可定位的，而不是被悄悄重新解释：v2 带 unsigned tx → `NonCanonical`；v0 带任何 v2 专有全局 → `NonCanonical`；v2 缺 tx version / 输入数 / 输出数 → `MissingField`；`PSBT_GLOBAL_TX_MODIFIABLE` 任一位置位 → `Unsupported`（构造器还没定稿的交易不签）；required time locktime < 500000000 或 height ≥ 500000000 → `NonCanonical`（把一个高度当时间戳收下，等于悄悄换了交易语义）；同时存在"只要高度"和"只要时间"的输入 → `Unsupported`。

`PSBT_GLOBAL_XPUB` 接受但忽略：本机每个签名密钥都由设备种子派生，主机塞进来的账户 xpub 影响不了任何签名，拒绝它只会把正常构造器挡在门外。其它未知或专有全局一律拒绝——签名器看不懂的字段，不该出现在它即将授权的花费里。

顺带修掉一个真问题：`run_bitcoin_transaction_self_test()` 之前**只在设备上跑**（`HexWallet.ino` 与 `selftest` 命令），CI 的主机套件从来没碰过 PSBT。现在 `chain_probe` 增加 `bitcoin-tx-selftest` 模式并接进 `build_chain_native.ps1`，用真 mbedtls、真 BIP32、真曲线，PSBT v0 与 v2 的解析和签名每次 CI 都真的执行。失败时它打印 `bitcoin-stage=N`（`bitcoin_self_test_stage()`）：设备上没有可读控制台，这一步把"比特币测试挂了"变成"挂在第 120 步"。

### ZERO（ZER）

`zerocurrency.io` 指向的 ZERO 是 Zcash 的分叉，节点源码在 `github.com/zerocurrencycoin/Zero`。新网络不是靠"看起来像 Zcash"加进去的，是照着它自己的 `chainparams.cpp` 与 `consensus/upgrades.cpp` 抄的：

- 透明地址版本字节 `0x1CB8` / `0x1CBD`（与 Zcash 相同），只有 P2PKH/P2SH，没有 segwit；
- 网络升级表 Sprout → Overwinter `0x6f76727a` → Sapling/Cosmos `0x7361707a` → Blossom `0x2bb40e60`，主网 `vUpgrades` 里 Blossom 是 `NO_ACTIVATION_HEIGHT`，COSMOS 在高度 620450 激活，所以 ZIP-243 的 branch id 是 `0x7361707a`；
- SLIP-0044 323，总量 17,000,000 ZER。

这几条让 ZER 落在既有的 ZIP-243 引擎上，而不是复制一份 Zcash 代码。网络自检里专门加了一条：两条链**共用地址字节但不共用 branch id**。这一条值得单独写，因为把 Zcash 的分支 ID 和 ZERO 的地址拼在一起，能签出一个"本地验得过、链上没人收"的签名——"它签出来了"这类测试永远发现不了这种错。

屏蔽地址（z/zs）两条链都不支持：花屏蔽池需要 Sapling 证明与 note 追踪，看不见 note 的设备没有资格声称审阅过这笔花费。Ledger 和 Trezor 对 Zcash 画的也是这条线。

### 没做的，写在这里

- **BIP86 / Taproot**：地址派生、BIP341 key-path 摘要、BIP340 签名是三块活，其中 BIP341 摘要要按脚本公钥、金额、annex 逐段哈希，并对着 BIP341 的 wallet test vectors 校准。本轮没有动：半套 taproot 比没有更危险——能算出地址却签不对摘要，或者反过来。
- **Stacks（STX）**：c32check 地址、anchored/Nakamoto 交易格式、Clarity post-condition 是独立一条链的工作量，不能拿 EVM profile 或 UTXO 交易冒充。
- **Lightning**：链下通道，硬件钱包在这里没有"普通转账"可签；没有 validating signer（通道状态机）就无从谈起，Trezor/Ledger 也只做通道开启/关闭这类链上交易。
- 要求的 EVM 网络（BSC、Polygon、Flare、Arbitrum One、AVAX C-Chain、Arc、Aurora、Fantom、Bitlayer、Base、X Layer、Rootstock、opBNB）在 `WalletNetworks.cpp` 里**本来就已经全部存在**，chain id 也都对得上（56/137/14/42161/43114/5042/1313161554/250/200901/8453/196/30/204）。这轮做的是逐个核对，不是新增。

### 结果

- `build.ps1`：67 项 pass；
- `build_chain_native.ps1`：`wallet-selftest`、`bitcoin-tx-selftest`、`chain/zcash/cosmos/dash/evm/stark` 与 `production_policy` 全 pass；
- `psbt_audit`（独立审计程序）：64 项检查 0 失败；
- `build_clang_ubsan.ps1`、`policy_check.ps1`、`device_compile_check.ps1`（esp32 与 esp32p4）通过。

## 2026-11-03（八）：BIP86 Taproot 单密钥花费打通

### 先纠正一个说法

"BIP341 签名摘要"和"BIP371 的 PSBT 字段"不是两件独立的事：BIP341 定的是摘要怎么算，BIP371 定的是 PSBT 里怎么表达一棵脚本树的承诺。本轮做的是 **BIP86 单密钥 key-path 花费**：没有脚本树，所以 BIP371 只需要 `PSBT_IN_TAP_BIP32_DERIVATION`(0x16) 与 `PSBT_IN_TAP_INTERNAL_KEY`(0x17)，`PSBT_IN_TAP_MERKLE_ROOT`(0x18) 出现即拒绝——有 merkle root 就说明输出键不是 BIP86 的 tweak，本机签不了。

### TapTweak 与地址

`taproot_bip86_output_key()` 与 `taproot_bip86_private_key()`（`WalletSecurity.cpp`，走仓库内 secp256k1）：`t = TaggedHash("TapTweak", xonly(P))`，`Q = P + t·G`；私钥侧先把 k 归一到偶 Y（`k' = n - k`，当 P 的 Y 是奇数），再 `k_Q = k' + t`。地址是 bech32m(witness v1, 32 字节 Q)，编码放在 `WalletAddresses`，tweak 留在 `WalletSecurity`——地址层不该拿到曲线运算。

对 BIP86 官方向量跑通：助记词 `abandon … about`、路径 `m/86'/0'/0'/0/0`，内部键 `cc8a4bc6…6fc115`、输出键 `a60869f0…dc684c`、地址 `bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr` 三者逐字节一致。

### BIP341 摘要

`bitcoin_sighash_taproot()` 实现完整的 SigMsg：epoch `0x00`、hash type、nVersion、nLockTime、`sha_prevouts`/`sha_amounts`/`sha_scriptpubkeys`/`sha_sequences`、`sha_outputs`（SIGHASH_SINGLE 时改为 `sha_single_output`）、spend_type、input_index，外加可选 annex。**完整的六种 hash type 都实现**，因为 BIP341 的官方向量用的正是 `SIGHASH_SINGLE`——只实现钱包自己要签的那两种，就等于给自己判卷。

验证用的是 BIP341 `wallet-test-vectors.json` 的第一组：9 输入 2 输出、`hashType=3`。三条独立检查同时成立：

1. 本机算出的摘要必须等于向量公布的 `sigHash`（`2514a627…5526d555`）；
2. 向量公布的签名必须能被本机的 BIP340 验签通过（说明摘要是签名者真正签的那一个）；
3. 用向量公布的内部键重算 TapTweak，必须得到该 UTXO 的 `scriptPubKey`（说明 tweak 也没错）。

顺带把 `kBitcoinMaxInputs` 从 8 提到 16：BIP341 的向量就是 9 个输入，原来的上限让"逐字节核对上游向量"这件事根本做不到。内存代价是一个 `BitcoinSigningRequest` 多几百字节，换来的是上游向量可复现。

一个坑值得记下来：`secp256k1_schnorr_detail::tagged_hash()` 的输入有 96 字节上限（它是为 BIP340 的 32 字节消息写的）。BIP341 的 SigMsg 有 175 字节，直接复用会静默返回 `CryptoFailure`。现在摘要函数自己拼 `SHA256(tag)||SHA256(tag)||SigMsg`，没有这个上限。

### 端到端：PSBT v2 花掉一个 BIP86 输出

自检里有一条完整链路：用同一个助记词派生 `m/86'/0'/0'/0/0`，构造一个 PSBTv2（witness_utxo = `5120||Q`、`0x16` 带 leaf-count=0 的派生、`0x17` 内部键），解析 → 签名 → 检查最终交易：

- witness 恰好是 **1 项 64 字节**（SIGHASH_DEFAULT 不追加 sighash 字节）；
- 把那一项取出来，用输出键对本机重算的摘要做 BIP340 验签，必须通过。

这条路径上有三个"顺序无关"的细节是真的写进去过的：non-witness UTXO 在 outpoint 之前、输出的 BIP32 派生在脚本之前、`0x16` 派生在 witness_utxo 之前。任何一条读错，签出来的东西自己验不过。

### 明确不做的部分

- **脚本树 / 多签 / Lightning 通道签名**：BIP341 的 script-path 需要 leaf script 的承诺、control block 校验和脚本解释器（至少 CHECKSIG/CHECKSIGADD/multi_a 的语义），那是"在设备上跑一个受限解释器"的工程量，不是补几个字段。Lightning 通道签名更是长期在线状态机（revocation、commitment 编号、数据丢失保护），Trezor/Ledger 也没有在设备上做。
- **Taproot 多签**：需要 MuSig2 nonce 管理（两次交互、nonce 复用即致命），以及 `PSBT_IN_TAP_SCRIPT_SIG`/`TAP_LEAF_SCRIPT` 的准入策略。
- BEAM、PRL：见下。

### BEAM 与 PRL

**BEAM** 是 Mimblewimble：没有地址、没有"输入→输出"的交易，只有交互式构造的 kernel 与 rangeproof，双方要在线交换部分签名。硬件钱包在这里能做的只有存密钥并参与交互，而"审阅一笔交易"这件事本身不成立——屏上显示不了没有地址、没有接收方、金额还被承诺隐藏的交易。这里不做，是因为做不到诚实，不是因为难。

**PRL**：CoinGecko 上叫 PRL 的至少有三个（Perle、Parallel Governance、Pearl 的桥接 WPRL），地址格式、coin type、是否 EVM 各不相同。没有官方链参数就加一条网络，等于编一个地址出来。等拿到确切项目（官网或区块浏览器），一个 profile + 一条签名策略就能接上。

### 结果

- `build.ps1`：67 项 pass；
- `build_chain_native.ps1`：`bitcoin-tx=pass`（BIP341 向量 + BIP86 地址 + BIP86 端到端签名）、`wallet-selftest`、chain/zcash/cosmos/dash/evm/stark、`production_policy` 全 pass；
- `psbt_audit`：64 项检查 0 失败；
- `build_clang_ubsan.ps1`、`policy_check.ps1`、`device_compile_check.ps1`（esp32 与 esp32p4）通过。

### 仍未做

- Taproot script-path、多签、Lightning 通道签名（见上）。
- SE051 实卡：曲线装载权限、PIN 派生、会话接续、托管门——全是实卡才能定的问题。
- Kaspa/Zcash/Monero 的确切边界仍按各自文档：KAS 只签原生转账，ZEC/ZER 只签透明，XMR 只签标准地址单笔；不宣称全面生产可用。
- Stacks（STX）与 Lightning 仍未接入。

## 2026-11-03（九）：Taproot 与 BIP371 的对抗性审计，以及为什么 Lightning / Stacks 这一轮没有进代码

### 本轮做了什么

上一轮把 BIP86 单密钥花费打通了，但"能签出正确的东西"和"会拒绝错误的东西"是两件事。这一轮补的是后者：每一行都对应一条会被伪造者利用的规则，测试的期望值是**拒绝**。

新增的对抗性用例（都在 `run_bitcoin_transaction_self_test()` 里，真曲线上跑）：

| 伪造方式 | 期望结果 |
| --- | --- |
| v2 输出 map 只有脚本、没有金额 | `MissingField` |
| v2 输出 map 两个必需字段都没有 | `MissingField` |
| `0x16` 派生里 leaf-count = 1（即脚本树） | `Unsupported` |
| PSBT 自带 `0x13`（主机收集的 taproot 签名） | `Unsupported` |
| 带 `0x18` merkle root（输出键不是 BIP86 tweak） | `Unsupported` |
| 非 taproot 输入带 taproot 专有字段 | `Unsupported` |
| taproot 输入的 sighash 声明为 2 | `Unsupported` |
| `0x17` 内部键与路径派生结果不一致 | `WrongWallet` |
| `SIGHASH_SINGLE` 但 input_index ≥ 输出数 | `InvalidArgument` |
| annex 首字节不是 `0x50` | `InvalidArgument` |
| hash type 0x04 / 0x84（保留位） | `InvalidArgument` |
| hash type 0x83（ANYONECANPAY\|SINGLE） | `Ok`（合法组合必须仍能算） |

写这些用例的过程中暴露了一个测试自身的陷阱，值得记下来：`0x84 & 0x7f = 4`，所以 0x84 是**非法**的 hash type，而 `ANYONECANPAY|SINGLE` 是 `0x83`。差点把非法值写成"合法"的期望——如果那条断言通过了，恰恰说明实现漏了保留位检查。

另外确认了一件此前没有明说的事：`SIGHASH_SINGLE` 在 input_index 超出输出数时，BIP341 要求**失败**而不是套用 Bitcoin legacy 的 "hash 等于 1" 特例。代码原本就是 `InvalidArgument`，现在有测试钉住。

### 顺带核对：v2 输出 map 的"提前返回"问题

2026-11-02 的独立审计记录里提到过 v2 输出 map 在遇到 map 终止符时提前 `return`，导致 `!has_amount || !has_script` 的检查不可达。当前代码里这个位置是对的：

```cpp
if (result != TransactionError::Ok)
  return result;
if (end)
  break;
```

本轮把它写进了测试（"只有脚本没有金额"这条），这条路径以后不会再退化。

### Lightning：为什么不是"再补几个字段"

硬件钱包能在 Lightning 里签的唯一**链上**交易是通道开启的 funding transaction，以及协作关停的 closing transaction。这两笔本身是普通 Bitcoin 交易，funding 输出是 `P2WSH 2-of-2`，closing 输出是 `P2WPKH`——也就是说，**要先把 P2WSH 多签的准入和签名做出来**，Lightning 的链上部分才谈得上。

真正的通道签名（commitment 与 HTLC 的 `SIGHASH_SINGLE|ANYONECANPAY`）不是交易签名，是一个长期在线的状态机：commitment 编号单调递增、revocation secret 必须保存到确认对手方已失去旧状态、数据丢失时要用 `option_data_loss_protect` 恢复。Trezor 和 Ledger 都不在设备侧实现它，正是因为它需要持久化状态与在线交互，而这两样恰好是"离线签名设备"的反面。

所以 Lightning 的正确顺序是：P2WSH 多签 → funding/closing 交易 → （若要做）通道状态机。本轮没有动，因为它前面那一层还没做。

### Stacks：能验证的部分和不能验证的部分

本轮把 SIP-005 读到可以动手的深度，也拉了真实主网交易做对照，结论是**不能就这样进代码**：

- 能从真实数据确认的：`chain_id` 实际是 `0x00000001`（SIP-005 正文写的是 `0x00000000`，已经过时，以链上为准）；标准单签的 hash mode 是 `0x00`、地址版本 22（`SP`）；`0x04` 授权、`0x03` anchor、`0x02` post-condition mode、`0x00` 载荷、`0x05` 收款方类型这些字段位置与 API 报出的 nonce/fee/收款地址逐字节吻合。
- **不能**确认的：`presign-sighash` 的具体构造。按 SIP-005 描述（`sha256(h1 ‖ 0x04 ‖ fee_be ‖ nonce_be)`）从主网交易反推，恢复出的公钥 hash160 与发送方地址对不上；`/extended/v1/tx/{id}/raw` 返回的字节算出的 sha256 也不等于该交易的 txid，说明那个接口给的不是签名字节的原像。

一段签不出、也验不了的 Stacks 代码，比没有更危险：地址看着对，签名上不了链，用户的钱就卡在"能收不能花"。所以本轮不写。需要的是一条能对上 txid 的原始字节，或者官方 SDK（`@stacks/transactions`）生成的固定向量——拿到任一条，c32check 与 SIP-005 编码就能一次做完并钉死。

### BEAM 与 PRL

同上一轮的结论，且这一轮没有变化：BEAM 是 Mimblewimble，没有地址、没有可显示的输入输出，交易靠双方在线交换部分签名构造，硬件钱包在这里连"审阅"都不成立；PRL 至少有三种资产共用这个代号（Perle、Parallel Governance、Pearl 的桥接 WPRL），链参数各不相同，没有官方链参数就加 profile 等于编一个地址出来。

### 结果

- `build.ps1`：67 项 pass；
- `build_chain_native.ps1`：`bitcoin-tx=pass`（BIP341 向量、BIP86 地址、BIP86 端到端签名、12 条对抗性用例）、`wallet-selftest`、chain/zcash/cosmos/dash/evm/stark、`production_policy` 全 pass；
- `psbt_audit`：**90 项检查 0 失败**（上一轮是 64 项）；
- `build_clang_ubsan.ps1`、`policy_check.ps1`、`device_compile_check.ps1`（esp32 与 esp32p4）通过。

### 并发审计在我这版代码里找出的五个真缺陷

同一时间另一路审计用 BIP341 官方向量和自造的 annex 边界向量跑了我上一轮写的 `bitcoin_sighash_taproot()`，发现五处实打实的错误，全部已修：

1. **`SIGHASH_NONE` 仍然提交了输出集合**。BIP341 只在 hash type 既不是 NONE 也不是 SINGLE 时才把 `sha_outputs` 放进 SigMsg，我写成了 `output_type != 3`，漏掉 NONE（2）。
2. **`ANYONECANPAY` 没有提交当前输入的 outpoint/金额/scriptPubKey/sequence**。ACP 省略的是那四个聚合值，代之以当前输入自身的这四个字段；只省不补，等于签了一个不绑定自己输入的摘要。
3. **annex 少了 CompactSize 长度前缀**。BIP341 定义的是 `SHA256(CompactSize(len) || annex)`，我直接哈希了 annex 本身，1–252 与 ≥253 字节两种编码因此都不对。
4. **SigMsg 缓冲区容量不够**。annex 长度前缀最长 3 字节，原容量把这种情形算漏了。
5. **`0x80` 这种未定义的 hash type 没被拒绝**，而 `SIGHASH_DEFAULT` 在非 taproot 输入上被解析接受、签名时又悄悄当成 ALL。

第 1、2 条尤其说明"照着自己的理解实现一遍再自测"是不够的：这两处用自造向量永远测不出来，因为自造向量也是按同样的误解构造的。只有拿官方钱包向量逐字节比对才会暴露。

独立回归（`tests/host/taproot_audit/`）：七组官方 key-path 摘要 + 三组 annex 边界 + 非法参数，**13/13 通过**，用的是未修改的上游向量文件并校验源码 SHA-256。

### 明确的边界

- BIP86 key-path 可签；**脚本树、多签、Lightning 通道签名未实现**。
- Stacks、Lightning 未接入。
- SE051：曲线装载权限、PIN 派生、会话接续、托管门仍只有实卡能定。
- KAS / ZEC / ZER / XMR：仍是各自的受限路径（KAS 原生转账、ZEC/ZER 仅透明、XMR 标准地址单笔），不宣称全面生产可用。

## 2026-11-03（十）：P2WSH 多签的密码学地基，用 BIP143 自己的 6-of-6 向量锚住

这一轮做的正是原计划的第一步：**先把能对上 BIP143 官方向量的那部分做完**。签名准入没开——原因在最后一节。

### 一个必须先纠正的映射错误

BIP143 的 hash type 是 `ALL=1 / NONE=2 / SINGLE=3`，不是 `0/1/2`。我第一版独立复算时按 `0/1/2` 写，结果六组官方向量里只有两组 ANYONECANPAY 的对上——因为 ACP 恰好把 `hashPrevouts`/`hashSequence` 全置零，掩盖了错位。把映射改对之后六组全中。

这件事的教训比代码本身重要：**如果只实现钱包自己要签的那一种 hash type，这个错误永远不会暴露**。正是因为照抄了向量里的全部六种，`NONE` 和 `SINGLE` 才会逼出"hashSequence 在 NONE/SINGLE 下也要置零"这条规则——BIP143 写的是 "$hashSequence$ is the double SHA256 of the serialization of all input nSequence ... **unless** ANYONECANPAY, SINGLE, or NONE is set"。这一条我第一版也漏了。

### 新增的密码学原语

`BitcoinTransaction.h` 里三个纯函数，都不碰密钥：

- `bitcoin_sighash_witness_v0(request, index, hash_type, script_code, script_code_size, out)` —— 通用 witness-v0 摘要，`scriptCode` 由调用方给（P2WPKH 是 25 字节 P2PKH 脚本，P2WSH 是整个 witnessScript）。支持 ALL/NONE/SINGLE × ANYONECANPAY，因为向量就是这么给的。`scriptCode` 按 CompactSize 前缀序列化，这是 BIP143 的原始要求，P2WSH 的 witnessScript 长度不是 25。
- `bitcoin_multisig_script()` / `bitcoin_parse_multisig_script()` —— 规范的 `OP_m <33 字节公钥>… OP_n OP_CHECKMULTISIG`，只用 `OP_1..OP_16` 小整数操作码。用 `OP_PUSHBYTES_1 0x06` 代替 `OP_6` 在 VM 里等价，但本机解析器拒绝：**设备复现不出逐字节相同的脚本，就没有资格把它当成自己的脚本显示**。
- `bitcoin_p2wsh_program()` / `bitcoin_p2sh_p2wsh_redeem()` —— `sha256(witnessScript)` 与 `0x0020||sha256(witnessScript)`。

`bip143_digest()` 重构成 `witness_v0_digest()` 的薄包装，自己拼 25 字节 P2PKH scriptCode。行为不变，但**顺带修好了 `hashSequence` 在 NONE/SINGLE 下忘记置零**这个问题（此前 `valid_digest_request` 只放行 ALL，所以没被触发过，属于潜伏 bug）。

### 用官方向量钉住

拿 BIP143 的 **P2SH-P2WSH 6-of-6** 那组（一个输入、两个输出、`SIGHASH_*` 六种各签一次），逐项断言：

| 断言 | 值 |
| --- | --- |
| 6 个公钥重建 witnessScript | 与向量 207 字节逐字节相同 |
| `sha256(witnessScript)` | `a16b5755…0dcb54` |
| redeemScript `0x0020‖…` | `0020a16b…0dcb54` |
| `hash160(redeemScript)`（P2SH 地址载荷） | `9993a429037b5d912407a71c252019287b8d27a5` |
| 六组摘要 | `185c0be5…`/`e9733bc6…`/`1e1f1c30…`/`2a67f03e…`/`781ba15f…`/`511e8e52…` 全部命中 |

另外两条否定用例：`SINGLE` 但 `input_index ≥ output_count` 必须 `InvalidArgument`；非规范多签脚本（`OP_PUSHBYTES_1 0x01` 当 OP_1）必须解析失败。

### 为什么签名准入还没开

`bitcoin_sign_request()` 返回的是**完整已签交易**，而多签的本质是"设备签一份，别的签名者签其余"。要让多签真正可用，需要的是**返回部分签名**（逐输入签名 + 保留其它输入的现有 witness），也就是一次输出格式的改动：现在 `bitcoin_sign_request` 会重建整笔交易并把自己的签名塞进每个输入，多签场景下这会把别人已经收集好的签名丢掉。

这不是"再写几个函数"，而是产品形态的选择：Ledger 的 `signPsbt` 是就地更新 PSBT，Trezor 是返回 serialized tx 加 `signatures` 数组。这个决策要一次做对，所以本轮先把摘要、脚本、program 这三块**可独立验证**的地基打牢，而不是先接一个会丢签名的半成品。

下一步（顺序不变）：`bitcoin_sign_request_psbt()` 逐输入签名 + 部分结果回填 → P2WSH 2-of-2 准入 → Lightning funding/closing 交易。通道状态机仍在最后，理由见上一轮。

### 结果

- `build_chain_native.ps1`：`bitcoin-tx=pass`（BIP341 官方七组、BIP86 地址与端到端签名、BIP143 P2SH-P2WSH 6-of-6 六组摘要、12 条 taproot 对抗用例、4 条多签脚本用例）；
- `build.ps1` 67 项 pass；`psbt_audit` 90/90；`taproot_audit` 13/13；
- `build_clang_ubsan.ps1`、`policy_check.ps1`、`device_compile_check.ps1`（esp32 与 esp32p4）通过。

### 仍未做

- 多签的**部分签名输出格式**与准入（见上）。
- Lightning funding/closing 与通道状态机。
- Stacks：仍等一条能对上 txid 的原始字节，或官方 SDK 生成的固定向量。
- SE051 实卡项（曲线装载权限、PIN 派生、会话接续、托管门）。

## 2026-11-03（十一）：PSBT in / PSBT out —— 部分签名回填

### 为什么先做这一层

`bitcoin_sign_request()` 返回的是一笔**完整已签交易**。多签的本质是"设备签一份、别人签其余"，所以在它能用之前，必须先有一个能表达"我签了，但还差别人"的输出格式。这一轮做的就是这个格式，以及它需要的写入路径。

### `bitcoin_sign_psbt()`

```cpp
TransactionError bitcoin_sign_psbt(const uint8_t *psbt, size_t psbt_size,
                                   const HdPrivateNode &master,
                                   const BitcoinChainParams &chain,
                                   uint8_t *out_psbt, size_t out_capacity,
                                   size_t *out_size,
                                   BitcoinPsbtSignSummary *summary);
```

契约三句话：

1. **只加自己那一条**。每个输入写入 `0x02 || 33 字节压缩公钥 → DER ‖ sighash` 一条（taproot 是 `0x13`）。全局 map、其它输入、所有输出 map 全部**原样拷贝**，不重新序列化字段——构造函数放进去的东西（包括本固件只是"容忍"的字段）不会被改写。
2. **别人的签名不动**。输入 map 里已有的、key 不是我们的 `0x02` 条目原样保留。这是多签能协作的前提。
3. **同 key 同值幂等，同 key 异值拒绝**。`ECDSASign` 走 RFC 6979、BIP340 也确定性，所以重复调用会得到逐字节相同的结果，此时返回 `unchanged_inputs=1` 且输出与输入相同；如果同一个 key 下已有一条值不同的条目，返回 `DuplicateField` 而不是覆盖——覆盖等于扔掉别人（或另一次我们自己）的签名。

实现上没有重新拼装 PSBT，而是先**扫描出三段的字节区间**（global / 每个 input / 每个 output，含各自的 `0x00` 终止符），然后逐段原样拷贝、只在输入段终止符前插入新条目。这样"不碰别人东西"是结构保证，而不是靠枚举已知字段。

同时把逐输入签名抽成 `sign_one_input()`，让完整交易路径和 PSBT 路径**共用同一段代码**——两条路径若各自复制一份，迟早会签出不同的字节。

### 顺带修掉一个真 bug：解析器拒绝已经带签名的 PSBT

写测试时第一次跑就撞上：`bitcoin_sign_psbt()` 的输出**自己解析不了**。原因是输入 map 解析器只认识它枚举过的 key，遇到 `0x02`（partial signature）直接 `Unsupported`。也就是说，**任何已经被别人签过的 PSBT 都进不了这台设备**——多签流程第一步就断在这里。

现在 v0 与 v2 两套输入 map 都接受 `0x02`：要求 key 是 `0x02 || 33 字节`、值长度 2..73，并且限制单个输入的条目数。这里只校验形状，**不校验别人的签名是否正确**——那是验证者的事，而且本机不该因为别人签名格式瑕疵就拒绝整笔（它仍会照常拒签自己没有密钥的输入）。

### 测试钉住的四件事

| 断言 | 含义 |
| --- | --- |
| 签名后 PSBT 仍能被 `bitcoin_parse_psbt` 接受，且手续费不变 | 输出是合法 PSBT，不是自发明的格式 |
| 我们那条 `0x02` 存在，值末字节是 sighash | 条目形状正确 |
| 构造时预置的**外来** `0x02`（另一个公钥、另一段值）在签名后逐字节仍在 | 别人的签名没被抹掉 |
| 第二次调用：`unchanged=1`、输出与第一次逐字节相同；把我们的值改一位后调用 → `DuplicateField` | 幂等与冲突拒绝 |

### 结果

- `build_chain_native.ps1`：`bitcoin-tx=pass`（BIP341 官方七组、BIP86 地址与端到端、BIP143 6-of-6、12 条 taproot 对抗用例、4 条多签脚本用例、4 条 PSBT 回填用例）；
- `build.ps1` 67 项 pass；`psbt_audit` 90/90；`taproot_audit` 13/13；
- `build_clang_ubsan.ps1`、`policy_check.ps1`、`device_compile_check.ps1`（esp32 与 esp32p4）通过。

### 下一步（顺序不变）

1. **P2WSH 2-of-2 准入**：解析 `PSBT_IN_WITNESS_SCRIPT`(0x05) 与嵌套时的 `PSBT_IN_REDEEM_SCRIPT`(0x04)，允许**多条** `0x06` 派生（其中至少一条属于本机），用 `bitcoin_parse_multisig_script()` 逐字节重建脚本并核对 `sha256` / `hash160`。这里的关键约束是：脚本必须能被设备**完整复现并显示**，否则不签。
2. Lightning funding/closing 交易（形状就是 P2WSH 2-of-2 的花费）。
3. 通道状态机——仍在最后，它要求持久化状态与在线交互，与离线签名设备的前提相反。

### 仍未做

- 多签准入与部分签名的 witness 组装（本轮只把格式和写入打通，解析器仍要求每个输入都是本机的单签密钥）。
- Lightning funding/closing 与通道状态机。
- Stacks（等一条能对上 txid 的向量，或授权用官方 SDK 生成固定 fixture）。
- SE051 实卡项。

## 2026-11-03（十二）：多签准入的尝试失败并回退——一次诚实的记录

### 做了什么，为什么退回来

这一轮的目标是把多签准入接上：解析 `PSBT_IN_WITNESS_SCRIPT`(0x05)、允许多条 `0x06` 派生、用 `bitcoin_parse_multisig_script()` 重建脚本并核对 `sha256`/`hash160`。

改动写完了，编译通过，然后 `bitcoin-tx` 立刻红了：**上一轮已经验证通过的 BIP86 端到端用例失败**。原因是把"每次遇到 `0x06`/`0x16` 就地解析"改成"先收集、map 结束再解析"之后，taproot 输入走的单签分支拿到的公钥偏移错了（`0x16` 的键是 33 字节 `0x16 ‖ x-only`，我按 34 字节 `0x06 ‖ 压缩键` 去还原，随后又用 `public_key + 1` 取 x-only，多错了一位）。修了两次仍停在 `WrongWallet`。

到这一步只剩两个选择：继续在 12 分钟里盲改一个安全关键的状态机，或者退回。**退回**——因为一个"看着支持多签、实际把 taproot 弄坏"的解析器，比完全没有多签更危险。当前工作树已回到上一轮结束时的状态，全部检查重新变绿：

- `build.ps1` 67 项 pass；
- `build_chain_native.ps1`：`bitcoin-tx=pass`（BIP341 官方七组、BIP86 地址与端到端、BIP143 6-of-6、12 条 taproot 对抗用例、4 条多签脚本用例、4 条 PSBT 回填用例）；
- `psbt_audit` 90/90、`taproot_audit` 13/13；
- UBSan、policy、esp32、esp32p4 全通过。

### 这次失败暴露的真问题

**`BitcoinInput` 只有一个 `path`/`public_key` 字段，这是多签的结构性障碍。** 单签的模型是"一个输入 = 一把钥匙"，而多签是"一个输入 = 一个脚本 + 其中若干把钥匙属于我"。把后者的信息硬塞进前者的字段里，就必然要在解析顺序上做假设（先看到脚本还是先看到派生），而 BIP174 的 map 是无序的。

正确的做法是**先把数据模型改对**，而不是先改解析器：

```cpp
struct BitcoinInput {
  ...
  // 一个输入可能引用多把本机钥匙，每把都有自己的脚本位置与派生路径
  uint8_t device_key_count;
  uint8_t device_key_index[kMaxDeviceKeys];      // 在 witnessScript 中的位置
  uint32_t device_key_path[kMaxDeviceKeys][kMaxPathDepth];
  uint8_t device_key_path_depth[kMaxDeviceKeys];
  uint8_t witness_script[kMaxWitnessScript];     // 逐字节保留，witness 按脚本顺序组装
  uint8_t witness_script_size;
  uint8_t multisig_threshold;
};
```

而且这个结构的体积决定了准入上限：`kMaxWitnessScript` 取多大，就直接决定能签 2-of-3 还是 6-of-6，也决定 `BitcoinSigningRequest` 能不能塞进任务栈（现在 `bitcoin_parse_psbt()` 用的是**局部变量**，ESP32-P4 的默认任务栈只有 8 KB）。120 字节的脚本上限 + 每个输入两把本机钥匙，是能同时满足"2-of-2/2-of-3 + Lightning funding"和栈预算的取值——但这必须先算清楚，再动解析器。

### 下一步的做法（这次先设计再动手）

1. 先把 `BitcoinInput` 的多签字段定下来，并把 `bitcoin_parse_psbt()` 的局部 `BitcoinSigningRequest` 改成写入调用方提供的目标对象（现在它在栈上复制一整份，加了多签字段后必然溢出）。
2. 再改 v0 与 v2 两个解析器，**一次只改一个**，每改完立刻跑 `bitcoin-tx`。派生收集必须在 map 结束时解析，且 `0x06`（34 字节键）与 `0x16`（33 字节键）必须各自保留自己的键长与偏移。
3. 最后接签名：`bitcoin_sign_psbt()` 每个本机钥匙写一条 `0x02`；`bitcoin_sign_request()` 只在本机钥匙数 ≥ 阈值时组装完整 witness（dummy 空项 + 按脚本顺序的签名 + 脚本）。

### 仍未做（与前几轮一致）

- 多签准入与 multisig witness 组装；
- Lightning funding/closing 与通道状态机；
- Stacks；
- SE051 实卡项。

这一轮唯一的产出是一份"什么不该做"的记录，以及一个仍然全绿的树。写下来是因为下一轮（或下一个人）会再次想从解析器下手——而这次失败说明那不是最短路径。
## 2026-11-03（十三）：多签准入第二次回退——换一个顺序

上一节写下的"先设计再动手"清单，这一轮照做了：先定 `BitcoinInput` 的多签字段，再改解析器，最后接签名。结果**仍然红**，并且这次暴露出一个与解析无关的独立缺陷。两次失败在同一处，说明问题不在细节而在顺序，所以这一节的价值主要是把顺序定下来。

### 这一轮实际写了什么

- `BitcoinSpendType::P2wshMultisig`，`BitcoinInput` 增加 `witness_script_hash[32]` / `witness_script[105]` / `witness_script_size` / `multisig_threshold` / `multisig_key_count` / `device_key_count` / `device_key_index[2]` / `device_key_path[2][10]` / `device_key_path_depth[2]`；
- v2 解析器：`0x05` 读入脚本，`0x06` 收集进 `PendingDerivation[]`，map 结束时 `resolve_multisig_keys()` 用 `bitcoin_parse_multisig_script()` 重建脚本、核对 `sha256` 与 `hash160`，再记账"第 i 把钥匙是本机的、第几个槽位"；
- `bitcoin_sign_request()`：按槽位逐个 `SIGHASH_ALL` 签，witness 组装成 `dummy ‖ 按脚本顺序的签名 ‖ witnessScript`，vsize 按 `threshold` 重算；
- `bitcoin_sign_psbt()`：每把本机钥匙写一条 `0x02`；
- 一个 2-of-2 native P2WSH 端到端用例（两把钥匙都从 mnemonic 派生）。

编译干净，然后 `bitcoin-tx=FAIL`、`bitcoin-stage=801`。

### 801 说明什么，以及我为什么停下来

801 = `800 + (int)ms_sign`，即 `bitcoin_sign_request()` 返回 `InvalidArgument`。而这个函数里能返回 `InvalidArgument` 的只有开头那一个 guard，和 `sign_multisig_key()` 自己的 guard——按用例传进去的 `input_count=1`、`output_count=1`、`version=2`、非空指针、`slot < device_key_count`，这两处**都不该触发**。

也就是说：**我对"解析器最后交给我什么"的判断是错的**，而且错在我看不见的地方。这和上一节那次失败是同一类错误——不是算错了某个字节，而是默认了某个中间状态成立。连续两轮都栽在同一个假设上，再改一版大概率还是栽。

### 独立发现的真缺陷（这条本身就足以回退）

签名路径里我写了：

```cpp
uint8_t signatures[kBitcoinMaxInputs][kBitcoinMaxDeviceKeys][kBitcoinMaxDerSignatureSize + 1];
```

展开是 `16 × 2 × 74 = 2368` 字节，**无条件**分配在 `bitcoin_sign_request()` 的栈上——单签交易也一样付这个代价。ESP32-P4 的默认任务栈是 8 KB，`BitcoinSigningRequest` 本身已经占掉一大块。这一行会把"多签支持"直接变成"所有 Bitcoin 签名的栈预算被吃掉四分之一"。

安全关键路径上的栈溢出不会给你一个错误码，它会给你一次随机复位，或者更糟：在别处崩。这类改动不该混在一个还没跑通的特性里进来。

### 所以：回退，但换顺序

工作树已回到上一版（`bitcoin-tx=pass`，`psbt_audit` 90/90，`taproot_audit` 13/13，UBSan/esp32/esp32p4 全绿）。这一轮的 diff 没有丢，存成了补丁：`files/multisig-attempt-v2.patch`（444 插入 / 37 删除），下一轮可以直接读，不用重写。

下一轮**不再从解析器下手**，顺序反过来：

1. **先写一个不碰 PSBT 的纯内存用例**：手工填一个 `BitcoinSigningRequest`（2-of-2 native P2WSH，两把钥匙都本机），断言 `bitcoin_sign_request()` 产出的 witness 逐字节正确、`txid` 与独立算出来的一致。想上 BIP143 官方 6-of-6 向量也可以——`bitcoin_sighash_witness_v0()` 已经对齐那六条摘要，缺的只是 witness 组装。
2. 签名路径跑通后，再把 `bitcoin_sign_psbt()` 的"每把钥匙一条 `0x02`"接上，用第一步的请求对象驱动，**PSBT 只作为输入源参与一次**。
3. **最后**才是解析器：`0x05`/`0x06` 的收集与解析。到这一步，任何失败都只剩"解析出来的字段对不对"，而字段对不对可以在第 1 步那个已知正确的请求对象上逐字段比对。

这样做还有一个好处：第 1 步和第 2 步完全在主机上可测，不依赖 PSBT 编码，一旦红了，搜索范围只有 witness 序列化和 sighash——现在这个范围是"解析器 + 请求模型 + 签名 + 组装"四件事一起。

### 仍未做（与上几轮一致，不再重复理由）

- 多签准入与 multisig witness 组装；
- Lightning funding/closing 与通道状态机；
- Stacks（等一条能对上 txid 的向量，或授权用官方 SDK 生成固定 fixture）；
- SE051 实卡项。

### 顺带说明为什么这轮没有别的产出

用户这一轮要的四件事里，三件依赖多签准入（Lightning funding/closing 就是 P2WSH 2-of-2 的花费），Stacks 缺可验证向量，SE051 缺实卡。多签不通过，其余三件没有可交付的部分——与其把 `bitcoin_sign_psbt()` 的 `0x02` 写入说成"多签已支持"（它只写了自己那把钥匙的签名，组装不出完整 witness，广播必然失败），不如留着这个空档。
