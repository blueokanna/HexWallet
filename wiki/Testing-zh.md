# 测试

[English](Testing) · [首页](Home-zh)

在仓库根目录执行命令。Arduino 核心、LVGL、Mbed TLS 和 SDK 依赖的安装步骤见 [Windows 构建说明](https://github.com/blueokanna/HexWallet/blob/main/README_CN.md#主机检查)。主机签名使用公开测试凭据。7 号板的生产钱包会话仍返回 `CustodyUnavailable`。屏幕时序、可信相机采集、初次配对和 SE051 不可导出密钥签名均待实机验收。

## 主机自检

```powershell
powershell -ExecutionPolicy Bypass -File tests/host/build.ps1
```

脚本使用 MSVC 和指定版本 Arduino-ESP32 核心中的 Mbed TLS 头文件编译固件源码，再运行 `host_test.exe`。每项检查单独输出结果。下表列出部分检查名称。

```text
crypto-primitives=pass      bip39=pass              bip32=pass
bip84=pass                  evm-derive=pass         address=pass
sighash=pass                kaspa=pass              zcash=pass
dash=pass                   cryptonote-clsag=pass   bulletproof-plus=pass
cryptonote-review=pass      cryptonote-signing=pass cryptonote-mainnet=pass
blake3=pass                 blake2b=pass            groestl512=pass
cli-policy=pass             battery=pass            kangarootwelve=pass
qrl-xmss=pass               qrl-ots=pass            ml-dsa-87=pass
starknet-crypto=pass        solana=pass             xrp=pass
cosmos=pass                 stellar=pass            algorand=pass
near=pass                   tezos=pass              totp=pass
link-crypto=pass            wallet-link=pass        nfc-apdu=pass
se051-apdu=pass             scp03=pass              trust-anchor=pass
random-source=pass          catalog=pass            mining-catalog=pass
```

套件还会生成 `link_pipe.exe`（手机链路测试程序）、`nfc_port_test.exe`、`worker_execution_test.exe`、`catalog_dump.exe` 和逐链探针。检查失败时，程序报告失败项并返回非零退出码。

| 套件 | 检查范围 |
| --- | --- |
| `build_clang_ubsan.ps1` | 使用 Clang 和 UBSan 检测已执行路径中的未定义行为 |
| `build_chain_native.ps1` | 使用 Mbed TLS 3.6.5 验证固件签名和生产托管策略 |
| `device_compile_check.ps1` | Xtensa 或 P4 RISC-V 交叉编译，检查生产版 CLI 对自检代码的引用。`-Target esp32p4 -StackBudget 5120` 将受检循环任务的单个栈帧限制在 5,120 字节内。运行时栈占用需另行测量 |
| `p4_runtime_compile_check.ps1` | P4 后台任务和签名流程编译检查 |
| `board_port_compile_check.ps1` | `WalletBoardPort.cpp` + `WalletUi.cpp` 在所有板型上对真实 LVGL 9.5 头文件编译 |
| `epd_driver_compile_check.ps1` | GxEPD2 路径能对固定提交编译 |
| `se051_port_check.ps1`（及 `-Device`） | SE051 传输故障行为，然后用真实 P4/Arduino 头文件编译 |
| `ui_check.ps1` | LVGL 对象生命周期、审阅摘要、本地批准、双语渲染和模拟板级输入输出 |
| `qr_cross_check.ps1` | 所有版本/等级/掩码矩阵与 nayuki/QR-Code-generator 一致 |
| `evm_access_list_check.ps1` | 独立生成的 EIP-2930 向量 |
| `policy_check.ps1` | 已撤回资产排除、挖矿目录解析、网络栈排除、托管拒绝和无界字符串复制限制 |
| 主机自检的 `admission=` | 验证已拒绝的资产标识无法解析为网络配置或目录条目。启动自检也执行此项检查 |
| `policy_check_test.ps1` | 验证策略检查器能够识别违规用例 |
| `tests/host/auth`（CMake） | TOTP、传输矩阵与本地批准 |
| `build_chain_native.ps1` 中的 `cli_auth_storage` | 在模拟 NVS 和板级输入输出下运行固件串口认证代码，覆盖重新认证、旧挑战与证明重放、计时器回绕、会话超时后批准及存储故障 |
| `mining_catalog_test.py` | 固定版本的 MiningPoolStats 资产标识映射 |
| `generate_mining_catalog.py --check` | 提交的表和报告与生成器一致 |
| `native_coverage.ps1` | 从编译产物重新生成能力矩阵 |

## 交易审阅与签名验证

`build_chain_native.ps1` 核对 `build/chain-mbedtls` 的提交和 [BIP 340 官方 CSV](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv) 的 SHA-256。编号 0–14 的 15 组 32 字节消息向量均得到预期验签结果。编号 15–18 的消息长度超出当前接口范围。secp256k1 与 P-256 的曲线测试覆盖零标量、互逆点和无穷远点。

[Wycheproof](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1) 测试覆盖两条曲线的 ECDSA/SHA-256 验签。构建原生链探针后运行以下命令。固定提交只需获取一次，脚本直接读取四个 Git 对象并核对 SHA-256。

```powershell
git init build/wycheproof-source
git -C build/wycheproof-source fetch --depth 1 https://github.com/C2SP/wycheproof.git c0cfeee0654850a5f407628a00381e6e685227cd
python tests/host/ecdsa_wycheproof.py
```

全部 1,474 组用例在 SEC1 压缩和未压缩公钥下均符合预期。固件验签函数处理了 960 组 DER 和 475 组固定长度 IEEE P1363 用例。其余 39 组 P1363 签名长度错误，主机探针在调用 64 字节接口前拒绝了这些输入。

运行 `build.ps1` 和 `build_chain_native.ps1`，在 `tools` 与 `tests/host/protocol-oracles` 安装锁定版本的依赖后，执行以下命令。

```powershell
$env:NODE_PATH = (Resolve-Path tests/host/protocol-oracles/node_modules).Path
node tests/host/protocol_sdk_check.cjs build/chain-native/Release/chain_probe.exe
./tests/host/evm_access_list_check.ps1
./tests/host/psbt_audit/run.ps1
./tests/host/taproot_audit/run.ps1
```

协议测试模拟手机请求与面板决定。62 个 EVM 网络的 82 笔原生转账签名均与 ethers 一致，另有一笔 EIP-1559 交易与界面测试共用。访问列表套件包含 502 项检查。

| 网络 | 独立检查内容 |
| --- | --- |
| TRON | 原生转账、TRC-10 和 TRC-20 的金额、费用标签、完整交易 ID 和可恢复签名 |
| XRP | 核对规范 Payment 编码、双方地址、含手续费的合计及低 S 值 DER 签名，分别覆盖无目标标签、零值标签和非零标签 |
| Algorand、NEAR、Tezos 和 Stellar | 核对已签名交易结构，使用 Web Crypto 和独立构造的签名输入验证 Ed25519 签名 |
| Solana 和 Cosmos | 对照 Solana SDK 和 CosmJS 的交易字节，部分操作包含模拟 RPC 检查 |

本地 Git 历史包含 `b930622` 时，可运行 `./tests/host/verification_bench.ps1 -Baseline b930622 -Rounds 7` 对比主机耗时。两套构建仅替换 `src/EcdsaCurve.h`。脚本核对输入哈希，逐轮交换两个版本的执行顺序，每种算法每轮验签 96 次。计时排除密钥派生、签名和负向检查。ESP32-P4 耗时需在实板测量。

`build/verification-bench/results.csv` 保存每轮的单次验签平均耗时。同目录的 `summary.json` 以微秒记录各轮均值的中位数、范围和中位绝对偏差，并保存处理器、编译器、源码版本及输入哈希。

2026-12-12 的主机测试使用 Intel Core i7-11850H、MSVC 19.52.37029 `/O2` 和 Mbed TLS 3.6.5，对比头文件的 Git 对象 `b1b7464` 与 `bd3a50f`。测试前后采样的 CPU 负载分别为 79% 和 57%。下表以中位数和中位绝对偏差表示七轮均值的分布，结果仅适用于本次主机环境。

| 验签算法 | 基线（微秒） | 更新后（微秒） | 中位耗时降幅 |
| --- | ---: | ---: | ---: |
| ECDSA secp256k1 | 1,794.6 ± 100.4 | 894.5 ± 89.4 | 50.16% |
| ECDSA P-256 | 1,854.2 ± 74.8 | 916.2 ± 89.7 | 50.59% |
| BIP 340 | 1,719.9 ± 41.0 | 851.6 ± 29.1 | 50.49% |

### 签名前的一致性回归

`build_chain_native.ps1` 会运行 `cosmos-sign-selftest` 与 `cryptonote-sign-selftest`，使用真实 Mbed TLS 后端。

Cosmos 保留原始请求，签名前重新生成审查字段和 protobuf。测试逐项篡改收款人、金额、费用、memo、链参数、长度与交易字节，要求拒签、返回长度为零且不写输出；合法夹具的完整 TxRaw 必须保持逐字节一致。解析测试还覆盖嵌入 NUL 的 chain-id/地址、截断载荷、无效 denom，以及失败后清除旧状态。

Monero/Zephyr 在签名前再次验证输入归属、输出派生、金额承诺、范围证明和费用，并核对缓存摘要与签名掩码。回归篡改金额、收款公钥、找零、费用、输入/输出计数和掩码，要求不输出签名且清零签名状态；合法交易仍需通过解析和 CLSAG 验证。

XRP/Kaspa 的 `chain_probe signing-audit all` 使用真实密码库，覆盖 22/29 项审阅篡改、数组越界和短输出缓冲区。XRP 从保留的原始载荷重新构建完整审阅；Kaspa 重算费用、地址与质量，并用 256 位摘要绑定所有已审阅字段和派生路径。失败时签名输出清零。

`kaspa_reference.py` 使用固定版本的上游消息定义和 Google Protobuf 独立比较 4 组交易编码、72 个签名哈希、交易 ID 与质量。含 P2SH 和 P2PK 两个输出的付款还会核对审阅地址、手续费、已签名交易字节与 Schnorr 签名。来源和校验和见 [Kaspa 参考测试](https://github.com/blueokanna/HexWallet/blob/main/tests/fixtures/kaspa/README.md)。生产策略测试中，214 个目录条目有 211 个通过协议层收款准入，Hive、Ryo、Zano 被拒绝。收款另需有效的托管会话。

上述用例验证各自的代码路径。Ryo 和 Zano 的隔离节点付款回执列在下文。MCU 上的最坏执行时间、worker 栈高水位、实板断电恢复与独立安全审计仍待实测。

## Zcash 与 ZERO

按[主机检查](https://github.com/blueokanna/HexWallet/blob/main/README_CN.md#主机检查)构建原生探针并安装锁定版本的 Node 依赖。首次运行需获取 [Zcash 官方测试向量](https://github.com/zcash/zcash-test-vectors/tree/78321beacb0e0477e33cd002b56585a107c2708c)。运行时请启用 Python 断言。

```powershell
$ref = 'build/ledger-tests/zcash-reference'
git init $ref
git -C $ref fetch --depth 1 https://github.com/zcash/zcash-test-vectors.git 78321beacb0e0477e33cd002b56585a107c2708c
git -C $ref checkout --detach FETCH_HEAD
$env:PYTHONPATH = (Resolve-Path $ref).Path
$env:NODE_PATH = (Resolve-Path tests/host/protocol-oracles/node_modules).Path
$probe = 'build/chain-native/Release/chain_probe.exe'
& $probe zcash-sign-selftest
python tests/host/zcash_protocol_check.py $probe
```

- **地址派生**使用 `unified_address.json` 内 12 个账户的 36 个 P2PKH 接收器核对 `t1` 地址。这里只验证透明部分。另用带口令的公开 BIP39 种子复验 4 个地址。每条链都核对 7 条有效路径和 4 条无效路径的手机回复与显示回调，包含账户和索引同时取上限 `2^31 − 1` 的情况。
- **审阅与签名**对照 ethers 和 ZIP-244/243 参考实现逐字节检查交易。在包含 0、1、8 个 P2SH 输入的三种情况下，分别填满 8 个输入和 16 行审阅。第 9 个输入或第 17 行必须被拒绝。用例还覆盖两种载荷布局、收款与找零子密钥、取消、超时和 NFC 离场。任一分支字段过期或两者同时过期都必须在批准前拒绝。原生自检还会改动已审阅字段，确认拒签时清空输出缓冲区。
- **离线重放**逐字节复现 `tests/host/protocol-oracles/zcash-nu8-regtest.json` 中的两笔签名付款。同一助记词换用另一 BIP39 口令后，请求哈希应保持一致，签名器应返回 `WrongWallet`，签名输出为 0 字节。另用主网高度 3,706,853 的 388 字节 NU8 交易复核 RPC 顺序，交易 ID 应为 `6042e21e38ab33697492f800805a0ad7fb89fa29f5e6ee3267831521a475e4b7`。
- **收款界面**通过 `tests/host/ui_check.ps1` 验证。中英文 LVGL 测试依次切换 `zec` 和 `zer`，核对网络、地址和路径标签，并在滚动前后用 quirc 直接解码最终的单色屏幕画面。两条链都使用公开测试钱包的账户 0、收款分支、索引 0。

节点验收使用相同参考依赖，在可同时启动探针和节点的环境执行 `python tests/host/zcash_ledger_check.py <chain_probe> zec <zebrad>`。[Zebra 8.0.1](https://github.com/ZcashFoundation/zebra/releases/tag/v8.0.1) 提供 Linux 二进制包。在开启 Windows 互操作的 WSL 中，可传入挂载的 Windows 探针路径和 Linux 版 `zebrad`。脚本启动隔离 regtest，检查高度 104 到 105 的 NU7、NU8 分支切换，并逐字节核对两笔已确认交易。ZERO v4 使用 `zer <zerod>` 参数及其官方参数文件。[回执和环境](validation) · [载荷](Chain-Payloads-zh#zcash)

**测试凭据全部公开，切勿向测试地址转账。** 实卡托管和物理批准仍需单独验收。

## 显示与本地批准

`ui_check.ps1` 使用已应用补丁的 LVGL 9.5.0、固件 `TrustAnchor.cpp` 和 Mbed TLS 3.6.5。测试程序提供确定性随机数并模拟显示就绪状态，按顺序遍历 LVGL 标签，核对审阅摘要和可见校验码。测试还覆盖翻页、默认聚焦拒绝、同一输入设备长按 750 毫秒、显示就绪检查和授权单次消费。

回归测试直接在当前页面修改金额、隐藏收款地址或替换校验码，三种情况均无法授权。拒绝后恢复原金额或收款地址，原凭据仍然失效。另一个用例在长按完成后、配对回调执行前修改指纹末位，回调收到拒绝结果。

MSVC Release 和 Clang 22 ASan/UBSan 各通过 17 项测试。两套构建在 66 个状态下生成的 132 帧双语画面逐字节一致。ZXing 在每种语言的三个滚动位置均解出预期收款地址。复现时按[字体说明](https://github.com/blueokanna/HexWallet/blob/main/assets/fonts/README.md)准备字体，设置 `HEXWALLET_LVGL_DIR`，在能调用 Ninja 与 clang-cl 的 x64 Visual Studio 开发者 PowerShell 中执行以下命令。

```powershell
./tests/host/ui_check.ps1
$san = '-fsanitize=address,undefined -fno-sanitize-recover=all'
cmake -S tests/host/ui -B build/ui-sanitized22 -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo `
  -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl "-DLVGL_SOURCE_DIR=$env:HEXWALLET_LVGL_DIR" `
  "-DCMAKE_C_FLAGS=$san" "-DCMAKE_CXX_FLAGS=$san" `
  '-DCMAKE_EXE_LINKER_FLAGS=clang_rt.asan_dynamic-x86_64.lib /wholearchive:clang_rt.asan_dynamic_runtime_thunk-x86_64.lib'
cmake --build build/ui-sanitized22 --parallel 4
ctest --test-dir build/ui-sanitized22 --output-on-failure
python -m pip install Pillow==12.3.0 zxing-cpp==2.3.0
python tests/host/ui/export_panel.py build/ui-test/panel-frames build/gallery --compare build/ui-sanitized22/panel-frames
```

## 7 号板启动与存储

`p4_boot_8m` 和 `p4_boot_32m` 通过模拟 ESP-IDF 接口调用固件启动钩子，覆盖容量不符、识别异常、分区缺失或重复、偏移错误、两个运行槽及 NVS 错误。板级测试还覆盖按住按键、组合键、提前确认、过期画面、RESET 与 BUSY 故障、SPI 片选。PN7161 测试注入残留通知、异常 NCI 响应和 GPIO 故障。

三项 `p4_probe_*` 测试通过模拟 USB 与 GPIO 运行 SRAM 探针，核对五键按下与释放、消抖、外设隔离、片选及 RESET、BUSY 故障下的命令字节。`p4_rom_check.ps1` 使用内存中的 ROM 寄存器模型检查芯片身份、校准字、寄存器回读、Flash ID 和复位顺序，同时检查构建和探针脚本是否拒绝错误参数。

[构建两种布局](Build-and-Flash-zh#flash-分区)后，使用以下命令在本地检查。测试使用模拟外设与 NOR，全程不打开串口。

```powershell
./tests/host/p4_rom_check.ps1
python -m pip install littlefs-python==0.19.0
python tests/host/p4_storage_check.py build/hexwallet-p4-v3-8mb-usb-n16c355
python tests/host/p4_storage_check.py build/hexwallet-p4-v3
```

每种布局模拟 46 次擦写中断，检查两个 OTA 槽边界，验证组件迁移保留 NVS、SPIFFS、密钥和资源分区。32 MiB 测试跨越 24 位地址边界回读 17 MiB。实板验收仍须覆盖独立冷启动、供电与屏座波形、可见图像、实体按键、射频及实卡认证交易。可先用 [SRAM 探针](../tools/p4_ram_probe/README.md)单独检查按键。

## 独立审计夹具

PSBT 和 Taproot 共用 `tests/host/bitcoin_audit.cmake` 中的固件依赖清单。脚本在执行前后核对受检源码与构建文件的哈希，文件在运行期间发生变化时判定失败。最近一次运行通过 172 项 PSBT 检查和 13 项 Taproot 检查。结果与哈希分别保存在 `build/psbt-audit` 和 `build/taproot-audit`。

| 夹具 | 参照实现 |
| --- | --- |
| `tests/host/psbt_audit/run.ps1` | BIP32/Schnorr、BIP371 v0/v2 解析、找零归属、最终 witness 验证 |
| `tests/host/taproot_audit/run.ps1` | 公开的 BIP341 wallet 向量，外加本地推导的 annex 长度用例；运行器记录源码哈希，测试期间源码变了就判失败 |
| `tests/host/pearl_audit/run.ps1` | 固定提交的 pearl-research-labs/pearl，用 Go 跑；六个公开夹具、两种 PSBT、含负向用例 |
| `tests/host/qrl_oracle_check.ps1` | qrllib 的 `xmss_Signmsg` 逐字节对比 |
| `tests/host/qr_cross_check.cpp` | nayuki QR 参考实现 |

## 隐私付款与浏览器测试

在仓库根目录执行 `python tests/host/privacy/payment_interop.py --probe <chain_probe.exe>`。116 项检查覆盖 Ryo v3 收款与找零的两种顺序、uniform payment ID、单输入及双输入签名，以及 Zano post-HF6 普通输出构造与扫描。Ryo 签名前核对输入归属、环索引、金额、范围证明和分叉手续费下限。金额守恒且手续费少一个原子单位的付款在审阅时被拒绝。Zano 收款端核对显式原生资产及隐藏资产的 ID、金额与承诺。增加 `--oracle <privacy_oracle.dll>` 可用固定上游 MLSAG 实现验证每个夹具输入。Release 与 ASan/UBSan 均已通过。

安装 `tests/host/protocol-oracles` 的锁定依赖后，`tests/host/privacy/address_interop.cjs` 验证 Ryo／Zano 手机 `ADDRESS` 请求在显示前被拒绝，再通过测试专用 `privacy-address` 命令核对底层编码器与独立密钥派生、CryptoNote Base58 的结果。执行 `python tests/host/privacy/native_rpc_check.py --probe <chain_probe> --ryod <ryod> --ryo-validator <ryo-address-validator> --zanod <zanod>` 可用官方发布程序复核编码器。脚本创建临时离线节点，检查 Ryo 创世状态提交失败且内存池为空。

使用 `TEST_RYO_PHONE_PAYMENTS=ON` 构建专用探针，再运行 `python tests/host/privacy/ryo_ledger_check.py --probe <专用探针> --oracle <privacy_oracle.dll> --ryod <ryod> --wallet-rpc <ryo-wallet-rpc>`。官方节点确认单输入和双输入付款。官方只读钱包用收款查看密钥独立恢复两笔金额与 32 字节 payment ID。`phone_payment_check.py` 还覆盖拒绝、取消、超时、离场、一次性批准、费率上限及 16,384 字节应用帧。[回执](validation)

安装 `tools` 的锁定依赖后，离线运行 `node tests/host/privacy/zano_ledger_check.cjs <chain_probe>`。夹具保存两笔 Zano 主网交易的原始字节和全部 48 条环记录。测试核对节点前缀哈希、费用、逐字节重编码、固件 CLSAG_GGX 验签及手机端整笔证明验证，拒绝每个截断位置及费用、环、签名和证明的篡改。两种币的发布收款仍禁用，待完成签名准入和托管。

以 `-DTEST_ZANO_PHONE_PAYMENTS=ON` 另建专用探针，运行 `node tests/host/privacy/zano_phone_check.cjs <专用探针> <默认探针>`，检查单输入及双输入付款的模拟批准和手机签后验证。`zano_private_ledger.py` 使用提前激活硬分叉的固定测试网节点，开采成熟输出，核对入池、入块和节点保存的交易字节。上游只读钱包用八字节 payment ID 独立检出两笔交易。完整命令见 `tests/host/privacy/README.md`。[回执](validation)

`tests/host/ethereum_ledger_check.cjs <chain_probe> <anvil> [归档 RPC]` 将批准的交易提交至本地 Anvil 节点。用 `npm ci --prefix tools --ignore-scripts` 安装锁定依赖，并将 `tools/node_modules` 加入 `NODE_PATH`。浏览器测试另在测试目录安装 `playwright-core@1.55.0`，将其 `node_modules` 加入 `NODE_PATH`，并将 `HEXWALLET_BROWSER` 设为 Chromium 可执行文件。分叉测试固定 Ethereum 高度 20,000,000，核对 ETH 余额、Lido 份额、USDC 到账和 ERC-721 所有者。拒签、审阅中离场、签名后 RPC 换链均须产生零次广播。主机测试管道模拟设备按键和手机传输。

逐链记录注明了哪些币种通过原生节点或 SDK 对照。实卡认证、侧信道、屏幕时序和手机 NFC 互通还需要硬件证据。[逐链回执](validation)

## 怎么加测试

1. 把向量放进 `src/generated/` 或 `tests/fixtures/`，写清来源和哈希。
2. 写一个 `run_*_self_tests()`，第一处不一致就返回 false；在 host 夹具里加一行具名输出。
3. 如果代码能从主机输入触达，补一条畸形输入的拒绝测试，而不是只测好路径。
4. 提交 PR 前跑 `build.ps1` 和 `policy_check.ps1`。

## Ryo / Zano 签名内核回归

`tests/host/privacy/privacy_interop.py` 校验固定向量、独立签名的验签、错误见证、非规范标量、低阶点、重复环成员、签名篡改及失败输出清零。`build_chain_native.ps1` 自动执行这组回归。夹具只包含公开测试密钥和环签名，不是链上交易。

`bulletproof_interop.py` 验证 Ryo 的旧版 64 位 Bulletproof。13 组向量包含上游固定有效/无效证明、零金额、`2^64−1`，以及 1/2/3/4/5/8/9/16 输出形状。独立生成的证明同时通过固定上游 `bulletproof_VERIFY` 和固件验证器；两个验证方也都拒绝各组成项的篡改。

传入 `--oracle` 时，脚本执行双向交叉验证：上游验证固件签名，固件验证独立生成的签名；额外重构测试密钥对应的真实 nonce，检查重复熵跨消息、跨环使用时没有 nonce 重用。上游库使用固定源码中的原始 `MLSAG_Ver` / `verify_CLSAG_GGX` 函数及上游 ref10、Keccak，不链接固件密码学代码。源码版本、校验和与复现命令见 [独立验证器说明](https://github.com/blueokanna/HexWallet/blob/main/tests/host/privacy/README.md)。

这组测试证明的是签名内核的协议兼容性，不覆盖完整交易广播、设备上的侧信道或故障注入。Ryo/Zano 的交易签名准入仍保持关闭。

`ryo_transaction_interop.py` 在其上验证 Ryo 原生 type-3 交易：4 组固定合成交易、214 次调用，对比前缀/base/prunable/交易/签名摘要，并验证范围证明、承诺平衡和逐输入 MLSAG。解析压力测试覆盖每个截断位置、40,000 次定向变异、4,000 组随机输入，失败时视图和摘要清零。此脚本已接入 native 构建；它不验证钱包归属、支付 ID、设备批准或节点接收。
