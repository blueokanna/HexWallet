# 安全模型

[English](Security-Model) · [首页](Home-zh)

生产固件强制要求安全托管。软件钱包会话仅供使用公开凭据的主机测试。下文列出各项控制的实现位置与验证依据。

## 资产与边界

| 资产 | 存放位置 | 会离开设备吗 |
| --- | --- | --- |
| BIP39 助记词 | 设置流程或主机测试的临时输入 | 串口拒绝导入助记词和导出秘密数据 |
| 软件钱包种子 | 主机测试的 `WalletSession` 内存 | 会话结束时清零 |
| PIN 校验值 `PBKDF2-SHA256(PIN, salt)` | NVS | 不会 |
| 审阅文本与批准状态 | 内存与屏幕 | 串口检查命令输出交易字段，完整审阅摘要保留在本地 |
| 链路身份密钥（Ed25519） | NVS | 配对时只给公钥 |
| 已签名交易 | 调用方缓冲区 | 批准后返回请求方 |

固件信任 MCU，将主机和手机传入的数据视为不可信输入。面板驱动报告刷新完成，审阅摘要将显示文本与一次授权绑定。驱动回执无法证明用户实际看到了哪些内容。

## 控制项

| 控制项 | 实现位置 | 行为 |
| --- | --- | --- |
| 秘密数据导出 | `WalletConfig.h` | 启用 `HEXWALLET_ENABLE_SECRET_EXPORT` 会触发编译错误 |
| 身份认证 | `WalletCli.cpp` | 8–64 字节的 PIN 与 16 字节随机盐经 PBKDF2-HMAC-SHA256 派生出 32 字节校验值，默认迭代 12 万次。设备以常量时间比较 `HMAC-SHA256(verifier, nonce)` |
| 认证挑战 | `WalletCli.cpp` | 接受 `auth begin` 时撤销旧会话，生成一次性 32 字节随机数，默认 5 分钟后过期。重新认证保留原 USB 截止时间 |
| 失败退避 | `WalletCli.cpp` | 证明错误时将失败次数写入 NVS。等待时间从 2 秒起逐次加倍，上限 10 分钟。退避期间拒绝 `auth begin` |
| 会话寿命 | `WalletCli.cpp` | `lock` 或默认空闲 5 分钟会清除钱包、动态验证码、手机链路和待审阅请求。串口批准时复核当前认证状态 |
| 传输策略 | `WalletTransportPolicy.cpp`、`WalletConfig.h` | 设备签名要求已认证会话和可信显示。仅串口主机测试可启用主机独立确认。 |
| 审阅完整性 | `TrustAnchor.cpp`、`WalletUi.cpp` | 请求保存审阅文本的 SHA-256 摘要。授权要求摘要匹配、屏幕就绪、审阅仍在有效期内且尚未使用。 |
| 批准有效期 | `WalletSigning.cpp`、`WalletCli.cpp` | 交易审阅有效期为 120 秒。过期或被拒绝的请求须重新审阅 |
| 批准消耗 | `WalletSigning.cpp` | 先消耗批准，再解封密钥；之后失败也不会恢复批准 |
| Dash 手续费可计算 | `DashTransaction.cpp` | 每个输入必须带资助交易；txid、输出序号、金额、脚本全部重新证明，手续费从被证明的值算出来，而不是采信主机。没有证明的旧载荷返回 `missing-field` |
| 输出清零 | `SensitiveValue.h` | `SigningOutputGuard` 在生产者没有提交合法非零长度时清零调用方缓冲区 |
| 托管门禁 | `WalletCustody.cpp` | 五个事实全部成立才算数；缺哪个就返回哪个 `CustodyBlocker`，没有静默降级 |
| 启动信任 | `TrustAnchor.cpp` | 7 号板默认要求验证安全启动及其密钥策略，启用 Flash 加密，并确认受保护的凭据存储可用 |
| 随机数 | `RandomSource.cpp` | 逐块健康测试 + HMAC-SHA256 DRBG；熵块失败会在本次开机内锁死钱包 |
| 一次性签名 | `QrlOtsJournal.cpp` | 签名前把 OTS 叶子写进两个冗余槽并回读验证；写坏的槽跳过；状态不明就拒绝 |
| 没有网络栈 | `tests/host/policy_check.ps1` | 固件文件一旦 include WiFi/HTTP/TLS/lwIP/esp_netif 头，构建直接失败 |

## 密钥处理

- `WalletSecurity.cpp` 支持 BIP39 英文、简体中文和繁体中文词表，支持 12、15、18、21、24 个词和可选附加密码。主机测试会话默认生成 24 个英文单词。
- 软件派生采用所选网络的路径。`SensitiveValue` 在离开作用域时清除自身存储，`secure_zero()` 调用 `mbedtls_platform_zeroize`。
- `src/EcdsaCurve.h` 对 ECDSA 和 BIP 340 公开验签使用联合标量乘法。私钥与签名随机数仍使用 `point_mul()`。点运算和有限域运算含数据相关路径，现有测试无法证明侧信道防护能力。

## 显示与批准

1. `wallet_ui_show_transaction()` 检查字形，依次对随机数、审阅标签数量及带长度前缀的 UTF-8 文本计算摘要。屏幕下方显示八位十六进制校验码，请求保存完整的 32 字节摘要。
2. 手机交易须选中批准并长按 750 毫秒。开始和完成长按时均须屏幕就绪，且使用同一输入设备。短按、焦点丢失或提前松开均无法批准。
3. 授权前，固件核对请求摘要与八位校验码，按顺序读取当前页面全部 LVGL 标签并重新计算摘要，包括已滚出可视区域的字段。字段被隐藏或页面摘要不符时，本次审阅凭据失效。签名流程复核会话和有效期，在访问密钥前消耗批准。
4. 串口签名须输入设备显示的六位确认码。串口交易、Beam 交互和 TOTP 请求分别保存各自的审阅摘要。关闭或替换页面会使原审阅失效。

设备构建中，`WalletConfig.h` 禁止启用 `HEXWALLET_ALLOW_HOST_ONLY_CONFIRMATION=1`。缺少可信显示的设备无法批准签名。[手机配对流程](Phone-Link-zh)验证签名挑战，界面在提交本地批准前再次核对配对码、完整指纹和按钮文字。配对凭据不能用于交易授权。

## 审阅字段校验

`ChainTransaction.cpp` 对使用 `ChainReview` 的适配器统一核对 `symbol`、`recipient`、`amount` 和 `fee`。字段为空或占满缓冲区可用空间时拒绝请求，以防显示截断。`run_chain_self_tests()` 验证 136 字节收款地址缓冲区的边界，接受 134 字节地址，拒绝 135 字节地址。

## 供电与签名限制

`BatteryMonitor.cpp` 的采样间隔至少为 5 秒，使用最近最多 5 次读数的中位数。`Critical`（≤ 3,350 mV）会阻止所有传输通道的 `SigningRequest` 和 `ApprovalResponse`。恢复时电压需高出阈值 60 mV 以上。`Unknown` 不触发此限制。`status` 报告 `battery=<mV> <level>`。

7 号板的黑白墨水屏在连续 30 秒没有画面变化后进入休眠。电源轨状态、实际电流和唤醒延迟仍需在该板上测量。[板卡与显示](Boards-and-Display-zh)

## 安全芯片现状

SE051 认证通道与部分 applet 命令已通过模拟传输测试。软件派生和签名流程仍依赖明文种子。`wallet_uses_handles` 为 `false`，即使通道认证成功，`secure_custody_backend_ready()` 仍返回 `false`。设备构建强制启用 `HEXWALLET_REQUIRE_SECURE_CUSTODY=1`。在不可导出密钥句柄集成完成前，`WalletSession` 拒绝生成、导入和访问钱包密钥。

## 验证过的内容

| 断言 | 对应测试 |
| --- | --- |
| 密码学原语与 KDF | `tests/host/build.ps1`（`crypto-primitives`、`bip39`、`bip32` 等） |
| 策略层拒绝 WiFi/TLS 头 | `policy_check.ps1` |
| 传输矩阵 | `run_transport_policy_self_test()` |
| 托管阻塞项顺序 | `run_custody_self_tests()` |
| 随机数健康规则与 DRBG 分离性 | `run_random_source_self_tests()` |
| 审阅凭据单次消费 | `run_trust_anchor_self_tests()` |
| 标签渲染、金额替换与长按批准 | `tests/host/ui_check.ps1` |
| 签名向量、签名前复核与生产托管拒绝 | `tests/host/build_chain_native.ps1` |
| 失败时输出缓冲被清零 | `host_test_main.cpp` 里的签名测试 |
| QRL 一次性索引预留 | host 套件中的 `qrl-ots` 检查 |

物理攻击抵抗能力和节点接收结果均需独立验证。详见[威胁模型](Threat-Model-zh)。
