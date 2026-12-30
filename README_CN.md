# HexWallet

[English](README.md) · [使用文档](wiki/Home-zh.md) · [验证记录](wiki/validation.md) · [四张原图逐项核对](wiki/Capability-Review-zh.md) · [参与贡献](Contribution.md#参与贡献)

HexWallet 是面向 ESP32-P4 和 ESP32-S3 的离线交易审阅固件。固件解析未签名请求，在设备上显示网络、收款人、金额和费用，并将本地批准绑定到当次请求。手机负责访问节点和广播交易。

**7 号板当前提供诊断固件。** 生产钱包会话返回 `CustodyUnavailable`。仓库已实现 SE051C2HQ1 传输、SCP03 和部分 applet 命令。使用不可导出密钥的开卡、派生与交易签名仍需完成集成和实卡验收。已记录的交易签名来自主机上的公开测试凭据。[安全芯片](wiki/Secure-Element-zh.md) · [安全模型](wiki/Security-Model-zh.md)

## 7 号板与设备审阅

| English | 简体中文 |
| --- | --- |
| ![7 号板英文主页](wiki/ui-gallery/en-home.png) | ![7 号板中文主页](wiki/ui-gallery/zh-home.png) |
| ![EIP-1559 payment and gas ceiling](wiki/ui-gallery/en-review.png) | ![EIP-1559 付款和 Gas 费用上限](wiki/ui-gallery/zh-review.png) |
| ![Phone pairing approval](wiki/ui-gallery/en-pairing-approve.png) | ![手机配对确认](wiki/ui-gallery/zh-pairing-approve.png) |

[逐屏查看中英文界面](wiki/UI-Gallery.md) · [可筛选图库](wiki/ui-gallery/index.html) · [显示测试](wiki/Testing-zh.md#显示与本地批准) · [2026-11-24 界面审计](wiki/UI-Audit-2026-11-24-zh.md)

**交易审阅**　上图中的以太坊转账显示链 ID 1、完整收款地址、转账金额 0.05 ETH 和最高 Gas 费 0.00042 ETH。小计 0.05042 ETH 仅包含这两项，部分网络还会收取其他费用。详情页列出发送地址、交易序号、Gas 上限及单价。

**本地批准**　上一个和下一个键逐行滚动，确定键逐页翻阅，到达末页后首先选中拒绝。批准手机交易或配对时，须切换至批准按钮并长按确定键 750 毫秒。返回键可直接拒绝。触摸屏采用相同的长按时长。配对时显示六位配对码和完整的 32 字节指纹。串口交易使用设备上显示的确认码。授权前，固件重新读取页面文字并核对原始审阅摘要。

**显示验证**　主机运行 LVGL 和面板打包代码，MSVC Release 与 Clang ASan/UBSan 两套构建生成的 132 帧中英文画面逐字节一致，分辨率为 296 × 128。滚动地址和派生路径时，二维码位置固定，ZXing 能从各滚动位置读回正确地址。安装方向、刷新耗时、残影和功耗仍待实测。[板卡与显示](wiki/Boards-and-Display-zh.md)

| 部件 | 7 号板配置 |
| --- | --- |
| 处理器与屏幕 | ESP32-P4NRW32X，封装内含 32 MB PSRAM，配备 2.9 英寸墨水屏和四枚应用按键。构建时须明确指定面板，COM6 实测板使用 E029A01N16C355 |
| 外设 | SE051C2HQ1 通过 I²C 连接。屏幕与 PN7161 共用 SPI 时钟和数据线 GPIO7/8，片选分别为 GPIO16、GPIO13。GPIO9 仅连接 PN7161 的 MISO |
| Flash | 支持 8 MiB 或 32 MiB 外置 NOR，两种布局均含双 OTA 槽。原工程 U7 预留 8 MiB，构建时按实装容量选择 |
| 资产登记 | 内置 80 条代币记录，应用最多另存 64 条用户声明的记录 |

主机测试覆盖 BIP39 英文、简体和繁体词表的全部五种长度，比特币 WIF 和十六进制私钥，以及 BIP38 直接加密和两种备份格式的恢复。NFC 测试模拟 NFC-A Type 4 标签，摄像头测试使用灰度图像。

**硬件记录**　2026-11-24，COM6 实测板经 USB 辅助初始化供电后从 8 MiB NOR 启动。屏幕 RESET 驱低后仍读高。SRAM 诊断读出 OV9281 传感器 ID，T=1 接口曾复位成功，也出现过应答异常。独立冷启动、实屏刷新、实拍扫码和 NFC 射频仍待验收。[COM6 实测记录](wiki/validation.md#com6-bring-up)

## 构建与验证

[S3 AMOLED 和无屏版](wiki/Build-and-Flash-zh.md#编译)使用 Arduino-ESP32 3.3.10。T-Display-S3 AMOLED 配置使用 16 MiB Flash，两个 OTA 槽各 3 MiB。两种无屏配置均保留 4 MiB 布局。

编译 P4 墨水屏版需安装 Git、Arduino CLI 和 Python 3.8 或更高版本。在仓库根目录通过 PowerShell 执行以下命令，构建使用独立的 Arduino 数据目录并应用仓库内的 LVGL 补丁。Windows 下 SDK 路径过长可能导致 GCC 找不到 `bits/c++config.h`。遇到此问题时，在安装核心前将数据目录改为 `D:\hw-sdk` 等短路径。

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

以上命令仅在本地构建 COM6 对应的镜像。其他装配须核对外置 NOR 容量（`8` 或 `32` MiB），并从 `-Ssd1680`、`-HinkE029A01`、`-E029A01N16C355` 中选择一项。仅接通原生 USB Serial/JTAG 的板卡使用 `-UsbSerialJtag`。脚本校验 DIO 80 MHz 镜像头、分区表、写入偏移及镜像摘要。**8 MiB 合并镜像仅用于空板。** 两种布局都会覆盖 NVS、密钥和 SPIFFS，8 MiB 版还会覆盖 LittleFS。[构建与刷写](wiki/Build-and-Flash-zh.md) · [引脚说明](wiki/Boards-and-Display-zh.md)

**接屏前先断电，核对排线方向及供电。** N16 档采用 HINK A/0 室温序列，SPI 为 2 MHz，仅启用 OTP 全刷。该型号的波形与 BUSY 极性仍待实物确认。若 RESET 驱低后仍读高，停止屏幕测试。[SRAM 按键诊断](tools/p4_ram_probe/README.md)可单独检查 GPIO30–33 和 GPIO35，全程不配置屏幕、不写 Flash。

## 验证范围

| 范围 | 已记录的验证结果 |
| --- | --- |
| 钱包目录 | 214 个条目中有 211 个通过协议层收款准入检查。Hive、Ryo 和 Zano 禁止收款。实际收款还需有效的安全托管会话 |
| 签名验证 | 固件在 secp256k1 和 P-256 上通过 1,435 组适用的 Wycheproof ECDSA 用例，另通过全部 15 组消息长度为 32 字节的 BIP 340 官方向量。[向量与范围](wiki/Testing-zh.md#交易审阅与签名验证) |
| 付款审阅 | XRP 和原生 ALGO 转账合计包含手续费。TRON 展示完整交易 ID，区分链上结算费用与能量费用上限。Kaspa 的 P2SH 与 P2PK 混合输出付款通过收款地址、金额、费用、交易编码及 Schnorr 验签检查 |
| Bitcoin 及分叉 | 通过 172 项 PSBT v0/v2 检查和 13 项 Taproot 检查。106 个配置的付款进入兼容节点区块，7 种货币的原生节点共确认 16 笔付款 |
| EVM | 62 个网络配置的 82 笔原生币转账与 ethers 签名一致。Chromium 中的 DApp 通过 EIP-6963 发现钱包并提交 ETH 转账、Lido 质押、Uniswap V2 兑换和 ERC-721 转账，四笔均在 Ethereum 本地分叉执行成功 |
| Solana、Aptos 与 Cosmos | LiteSVM 执行 8 笔交易。Aptos 私有验证节点确认一笔付款。6 个 Cosmos 网络的 24 笔双收款人交易与 CosmJS 逐字节一致 |
| Zcash 与 ZERO | Zebra 8.0.1 在隔离 regtest 上确认两笔 ZEC NU8 v5/ZIP-244 透明付款，其中一笔同时花费 `t1` 和单钥 `t3` 输出。ZERO 继续使用 v4/ZIP-243。[复验步骤](wiki/Testing-zh.md#zcash-与-zero) |
| Ryo 与 Zano | 模拟批准并在主机签名后，`ryod` 在隔离分叉的高度 133、134 确认两笔付款，Zano 测试链在高度 39、40 确认两笔付款。收款钱包均读出金额和付款 ID。[交易回执](wiki/validation.md) |

逐链记录列出验证器、网络、交易类型及结果。实卡托管、从设备确认到手机广播的实物验收，以及独立第三方安全审计仍待完成。[逐链能力表](wiki/Supported-Chains-zh.md) · [节点回执与验证记录](wiki/validation.md)

### Zcash 透明地址

ZEC 从钱包路径 `m/44'/133'/account'/change/index` 对应的 secp256k1 压缩公钥派生 `t1` 地址。`change=0` 用于收款，`change=1` 用于找零。ZERO 使用币种编号 `323`，与 ZEC 共用 `t1` 和 `t3` 前缀。请在设备上核对**网络、完整地址和路径**。收款指令返回 `t1`。花费 `t3` 输出需要与钱包密钥匹配的单钥 P2SH-P2PK 赎回脚本。当前不支持屏蔽交易或统一地址。

[NU8](https://zips.z.cash/zip-0280) 在主网高度 3,685,000 激活。请求载荷和 v5 交易头都必须使用 `0x42e13092`，地址派生路径保持不变。主机测试使用公开测试种子。**请勿向测试地址转账，也不要用 7 号板保管真实资产。** [载荷与限制](wiki/Chain-Payloads-zh.md#zcash)

### 主机检查

Windows 主机需安装 Visual Studio C++ 生成工具、CMake 和 Node.js 22.12 或更高版本。在同一 PowerShell 会话中继续执行以下命令。固定版本的 Mbed TLS 只需克隆一次。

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

`psbt_audit/run.ps1` 使用 `build/chain-mbedtls` 中固定版本的 Mbed TLS，在 `build/psbt-audit` 保存源码哈希与逐项结果。串口命令由 `help` 列出。对接手机时应使用协议文档中的网络标识、请求格式、长度限制和批准流程。[测试方法](wiki/Testing-zh.md) · [交易载荷](wiki/Chain-Payloads-zh.md) · [手机协议](wiki/Phone-Link-zh.md)

## 许可证

HexWallet Personal Non-Commercial Source License 1.0 允许个人非商业使用，商业用途须另行取得书面许可。第三方组件沿用各自的许可条款。[许可证](LICENSE) · [第三方声明](NOTICE)
