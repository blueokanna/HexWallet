# 载荷格式

[English](Chain-Payloads) · [首页](Home-zh)

主机怎么把交易交给设备，设备又还回什么。CLI 上一律是十六进制，手机链路上是带长度前缀的二进制；
两边跑的是同一份解析代码。

## Cosmos

手机链路 `kind=8` 返回带签名的 protobuf `TxRaw`。六个 Cosmos 网络配置的 v1–v3 支持 direct 模式的一至四条银行转账。v4–v7 每笔只有一条原生币消息，chain ID 固定为 `cosmoshub-4` 或 `osmosis-1`，memo 为空。共同头部为 `version:u8, chain_id:text, account_number:u64, sequence:u64, fee:u64, gas_limit:u64`。整数为大端，每个文本字段前有一字节长度。

| 版本 | 头部后的字段顺序 | 批准的内容 |
| --- | --- | --- |
| 4 | `amount:u64, receiver:text, source_channel:text, timeout_ns:u64` | 从 Hub 的 `transfer/channel-141` 向 Osmosis 转账，或从 Osmosis 的 `transfer/channel-0` 向 Hub 转账。接收地址须用对端前缀，超时为非零 Unix 纳秒时间戳。 |
| 5 | `amount:u64, receiver:text` | 一条原生 `MsgSend`，使用 legacy Amino JSON 签名模式（127）。 |
| 6 | `grantee:text` | 撤销该被授权人的 `/cosmos.bank.v1beta1.MsgSend` 权限。 |
| 7 | `spend_limit:u64, grantee:text, expiry_seconds:u64` | 设置正数限额及 Unix 秒到期时间。被授权人可在额度内向任意地址付款，同类旧授权会被替换。 |

设备重建消息与费用、核对账户公钥，并在批准前显示操作内容。`broadcastCosmos()` 按手机原始请求复核签名字节，源链内存池接收后返回交易哈希。ICS-20 还须按通道及包序号核对对端到账和源链确认。未送达的付款超时后，中继器提交超时证明，发送者才能收到退款。隔离 Gaia 和 Osmosis 已确认两个方向到账，并验证另一笔 3.456789 ATOM 的超时退款。[节点回执与复现步骤](validation) · [Hub/Osmosis 通道登记](https://github.com/cosmos/chain-registry/blob/master/_IBC/cosmoshub-osmosis.json)

## Zephyr、Alephium 和 Quantus

**Zephyr** 使用手机链路 `kind=5` 和 `coin_id=zeph`。设备要求普通 ZPH 输入和带 view tag 的 ZPH 输出，换币相关的报价高度、销毁量和铸造量必须为零。设备重建前缀并验证 BP+、输入归属、找零及 CLSAG。诱饵和未花费状态仍需节点确认。[主网测试交易](https://explorer.zephyrprotocol.com/tx/7e2f3d9d1b5deaf3db873d5fe5d6c54272d127a84aa04ddc18bd46e66a9a7c12)

**Alephium** 的 `chain begin alph <index> <payload-hex>` 接收官方 SDK 的主网 UnsignedTx 字节。支持 1 至 16 个同一 P2PKH 密钥的输入、一个外部收款方及可选找零。拒绝脚本调用、代币、锁定输出、附加数据和重复输入。设备显示 ALPH 金额和 gas 费，签署 BLAKE2b-256 交易 ID，返回 64 字节低 S 签名。节点负责确认每个输出引用有效且未花费。[上游编码](https://github.com/alephium/alephium-web3/tree/c457e9f3959423b22ffa3e18dd0e14b1e26dcf20/packages/web3/src/codec)

**Quantus** 的 `chain begin quantus <index> <payload-hex>` 接收官方顺序的 `call || extra || implicit`，固定主网创世哈希、spec 153 和 transaction 6。支持 balances 普通转账与保活转账，审阅小费与有效期。基础费用由 runtime 计算。签名携带 `QUANTUS_EXTRINSIC` 上下文，返回完整 v4 extrinsic。升级后的 runtime 需要重新核验。[官方签名实现](https://github.com/Quantus-Network/quantus-wasm/blob/04174ffca2e385ca64d45ee0c9523cc1dd36707d/src/ext.rs)

## 通用规则

- 长度必须精确匹配。多余字节算错误，不当填充。
- 解析器无法完整校验的载荷一律拒绝，绝不截断后"尽力而为"。
- 上限：PSBT 4096 字节（`HEXWALLET_MAX_PSBT_BYTES`），原生适配器载荷 2048 字节（`kChainMaxPayload`），
  手机 `BEGIN_SIGN` 载荷 16384 字节。
- 设备返回的是已签名交易，不是裸签名；只有明确这样定义的适配器例外（HIVE 返回 65 字节 graphene 签名，
  XRP 返回签名后的二进制）。
- 主机提供交易输入，设备校验数据的一致性和钱包归属。当前链上状态由节点确认。

## 金额与费用显示

| 网络 | 审阅字段 |
| --- | --- |
| XRP 与 Algorand | 原生币转账合计包含手续费。Algorand 资产转账和资产登记分别显示资产数量与 ALGO 手续费。 |
| TRON | 原生币和 TRC-10 转账按网络规则和可用资源以 TRX 结算费用。TRC-20、TRC-721 和 TRC-1155 调用显示能量费用上限。审阅内容包括发送地址、过期时间和完整的 32 字节交易 ID。 |
| Solana | 转账合计包含预估手续费。涉及代币时，小计仅统计 SOL，代币数量按目标账户分列。 |
| NEAR 与 Tezos | 转账金额合计不含费用。NEAR 待签名请求不包含网络费用，Tezos 单列操作费用。 |
| Stellar | 逐项列出资产和金额，单独显示以 XLM 计价的最高费用。 |

## Beam

Beam 的设备端证明格式、双端命令及最终交易序列化见[原生交互转账](Beam-zh)。

## Xelis 原生账户

Xelis 的 24 个词直接编码 32 字节私钥，可附第 25 个校验词。当前恢复器支持英文和简体中文词表，检查校验词与标量范围。账户公钥为 `sk⁻¹·H`，普通主网地址前缀为 `xel:`。设备命令 `xelis check-address <address>` 检查校验和及压缩点，返回该外部地址的公钥。原生 Schnorr 签名通过独立向量验证。生产恢复入口、密文余额同步和机密转账证明仍待接入。[上游恢复格式](https://github.com/xelis-project/xelis-blockchain/blob/db59b5c246ab0e40386d6c241dcd77f0aea84b10/xelis_wallet/src/mnemonics/mod.rs)

## Ethereum 代币授权

授权审阅按链和合约区分同名 ABI。ERC-20 显示 spender 与额度，并区分无限额度和撤销。ERC-721 显示被授权的 token ID，ERC-721 和 ERC-1155 的整组授权明确区分授予与撤销。ENS Base Registrar 和 Name Wrapper 已按官方部署地址注册，并在同一以太坊主网区块 `0x1922794` 用 ERC-165 核对接口。[ENS 部署记录](https://docs.ens.domains/learn/deployments/)

## Quai 账户转账

`quai` 接受主网 Cyprus-1 的 type 0 转账。地址索引使用 quais.js 为该分片选中的实际子索引。设备按 `m/44'/994'/0'/0/index` 派生，并检查发送方和接收方均属于本区的 Quai 账户账本。

主机提交 go-quai 的 `ProtoEncodeTxSigningData` 字节。按字段号顺序编码 type、to、nonce、value、gas、data、chain_id、gas_price、access_list。type 为 0，chain_id 为 9，data 和 access_list 显式编码为空。value 和 gas_price 为最短大端正整数。审阅显示转账额、nonce、gas 上限、单价和最高费用。确认后返回 65 字节 `r || s || yParity`，由主机组装交易。

[go-quai](https://github.com/dominant-strategies/go-quai/blob/5917bf5e2ced1d3f1cafdde6bc6fa3345fb71c3e/core/types/transaction.go) · [Cyprus-1 type 0](https://quaiscan.io/tx/0x00060019fdf877647e4a9bab684b0c51732b590cb0ffebc058fb29702fe87f97)

## Bitcoin PSBT

`tx inspect [<coin>] <psbt-hex>` 接受 PSBT v0（BIP174）和 v2（BIP370）。全局、输入、输出三张 map
都按键规则解析；未知的 proprietary key 忽略，但"声称是已知类型、长度却不对"的 key 直接报错。
输入必须通过 `witness_utxo` 或 `non_witness_utxo` 指向本钱包的 UTXO，且派生出的 script 必须与钱包一致。

`tx sign <code>` 返回合并了签名的 PSBT，协调方可以继续加签名。支持的签名类型：legacy、BIP143、
Taproot key-path；sighash 为 `ALL`，P2TR 另支持 `SIGHASH_DEFAULT`。

## EVM

`evm inspect <network> <index> <unsigned-rlp-hex>` 接受未签名 RLP 信封：legacy
（`nonce, gasPrice, gas, to, value, data, chainId, 0, 0`）、EIP-2930（type `0x01`）或
EIP-1559（type `0x02`）。`chainId` 必须与该网络配置一致，否则在签名之前就拒绝。

手机与串口使用同一审阅格式，显示网络符号、链 ID、操作类型、目标地址、金额和最高 Gas 费。原生币转账采用带溢出检查的 256 位加法计算转账金额与最高 Gas 费之和。该小计不包含部分网络另收的数据费等费用。[界面图库](UI-Gallery) 中的交易金额为 0.05 ETH，最高 Gas 费为 0.00042 ETH，小计为 0.05042 ETH。

详情列出发送地址、交易序号、Gas 上限和单价字段。固件解码支持的调用，未解码的代码会提示用户独立核验，此时金额仅表示随调用发送的原生币。代币标签来自固件登记表或设备上的用户声明。`evm sign <code>` 返回已签名 RLP 和 `tx-hash`。

## Kaspa

`kaspa inspect <payload-hex>` 接受紧凑审查结构，整数小端：

```text
u16 version
u64 lock_time
u8  payload_size + payload
u8  input_count
input_count * {
      txid[32], u32 index, u64 sequence, u64 value,
      u16 script_version, u8 script_size + script,
      u32 account_index, u8 change, u32 address_index,
      u8 sigop_count }
u8  output_count
output_count * { u64 value, u16 script_version, u8 script_size + script }
```

设备根据请求提供的前序输出金额和脚本计算手续费与 KIP-0009 质量。每笔交易最多包含 8 个本钱包的 P2PK 输入和 16 个 P2PK 或 P2SH 输出。两类输出均使用 `script_version = 0`。版本字节 8 仅用于带校验和的 P2SH 地址编码。`payload` 必须为空。

手机和串口逐项显示输出地址、脚本类型及金额。金额和手续费均以 KAS 计价，保留八位小数。`kaspa sign <code>` 返回已签名的 v0 交易。

## Zcash

`zec inspect <payload-hex>` 和手机 `BEGIN_SIGN`（`zec`，`kind=4`）接受以下小端载荷。`ZEC4` 与 `ZEC5` 决定输入元数据的布局。ZEC 在两种布局下都要求使用**透明 v5 交易**。

[NU8](https://zips.z.cash/zip-0280) 在主网高度 3,685,000 激活。载荷与 [v5 交易头](https://zips.z.cash/zip-0225) 中的分支 ID 都必须为 `0x42e13092`（小端字节 `92 30 e1 42`）。交易以 `05 00 00 80 0a 27 a7 26 92 30 e1 42` 开头。任一处或两处同时使用旧分支都会在批准前遭拒。手机应按当前网络重新构造请求。

```text
"ZEC4" | "ZEC5"
u32 branch_id
u32 unsigned_transaction_size
未签名 NU8 v5 交易字节      （每个 scriptSig 必须为空）
u8  input_count             （必须等于交易的 vin 数量）
input_count * {
      u64 value, u8 script_size + scriptPubKey,
      u32 account, u8 change, u32 address_index,
      [u8 redeem_size + redeem script]     // 仅 ZEC5，P2PKH 时必须为 0
    }
```

- `ZEC4` 只接受 P2PKH 输入。`ZEC5` 的每个输入都带赎回脚本长度。P2SH 的赎回脚本必须是 `21 <33 字节压缩公钥> ac`，其 HASH160 必须与前序输出中的脚本哈希一致。签名器沿 `m/44'/133'/account'/change/address_index` 逐个派生并核对输入密钥。`change=0` 用于收款，`1` 用于找零。账户和索引均须小于 `2^31`。
- 按交易中的输入顺序提供前序输出的真实金额（单位为 zatoshi）和完整 `scriptPubKey`。离线设备据此计算手续费。手机需对照目标链核实这些记录及交易过期高度。载荷必须在最后一条记录之后结束。
- 交易最多 4,096 字节、8 个输入，审阅最多 16 行。每个输出及每个 P2SH 输入各占一行。输出可支付给 `t1` 或 `t3`。审阅不完整、多签输入、屏蔽组件和尾随字节都会被拒绝。
- 签名前，设备复核原始载荷的哈希，并从输出脚本重新计算每个显示地址。`zec sign <code>` 返回签名字节和按节点 RPC 显示顺序编码的 [ZIP-244](https://zips.z.cash/zip-0244) `txid`。手机 `RESULT` 返回签名字节。签名前后的 ZIP-244 `txid` 一致。

ZERO 使用 `zer`、`kind=4`、币种编号 `323`、v4/ZIP-243 和载荷分支 `0x7361707a`。其 v4 交易头不含分支字段。[网络参数与验证](chain-protocols#zcash-zec-and-zero-zer)

## CryptoNote（Monero）

手机链路上是 `kind=5`，或者走 `BEGIN_SIGN` 背后的 CryptoNote 路径：

```text
u8  version = 1、2 或 3
u16 tx_len
u8[] tx                      已序列化未签名交易（RCT type 6）
u8[32] tx_secret             标准地址为 R = rG，单一子地址为 R = rD
if version >= 3:
  u8   additional_tx_key_count
  u8[32] additional_tx_secret[count]
u8 input_count
u8 output_count
u8 flags                     保留字段，必须为 0
input[input_count]
output[output_count]
```

每个输入：

```text
u64 amount, u16 real_index, u16 ring_size, u8[32] original_tx_public,
u64 output_index, u8[32] pseudo_out_mask, u32 subaddress_major,
u32 subaddress_minor,
ring_size * u64 ring_offsets,
ring_size * { u8[32] dest, u8[32] mask }
```

每个输出：

```text
u8 out_flags（bit0 找零，bit1 子地址）, u8[32] spend_public,
u8[32] view_public, u64 amount, u32 subaddress_major, u32 subaddress_minor,
[u8[32] mask]                // 仅当头部 flags bit0 为 1
if version >= 3: u8 tx_key_index
```

`tx_key_index` 属于当前输出记录，必须紧跟该记录的 `mask`；主交易密钥为 0，第 i 个 additional key 为 `i+1`。
设备上限：XMR 8 输入 / 16 输出、ring 固定 16、序列化交易 6144 字节；超限返回 `unsupported`，绝不截断。

## 原生适配器（`chain begin`）

```text
chain begin <network> <index> <payload-hex>
chain sign <code>
chain reject
```

封装格式由各适配器定义，解析器旁边的头文件就是规范：

| 家族 | 载荷约定 |
| --- | --- |
| SUI | 原始 BCS `TransactionData`；返回 97 字节：flag、签名、公钥 |
| FIL | 原始 CBOR `Message`；返回完整已签名 CBOR |
| ADA | 原始 Conway body CBOR；返回 `[body, witness_set, true, null]` |
| DOT / KSM | `DOT2` 载荷，带短命期 era 和 tip；返回 v4 已签名 extrinsic |
| XRP | 50 字节 Payment 审查结构；返回已签名二进制 |
| THETA | 46 字节原生 `SendTx`；同一网络 id 也承载 EVM 转账 |
| DASH | `DAS2`/`DAS3` 审查载荷，见下文 |
| VET / ICX / TON / DCR / CKB / HIVE / SOL / TRX / XLM / ATOM 等 | 各家族自己的紧凑结构，带 magic 的写在 `<Name>Transaction.h` |

签名前 `chain_sign_transaction()` 会重新跑一遍审查并逐字段比对。载荷和审查结果对不上，就不签。

## Dash

`DAS2` 和 `DAS3` 只差最后一个字节；两者都带每个输入的资助交易，这是"屏上的输入金额是真的"而不是主机文本的唯一依据。

```text
"DAS2" | "DAS3"
u32 lock_time
u8  input_count
input_count * { u8[32] previous_txid, u32 previous_index, u32 sequence,
                u64 value, u8 script_size + script,
                u32 account, u8 change, u32 address_index }
u8  output_count
output_count * { u64 value, u8 script_size + script }
input_count * { u16 funding_size, funding_transaction }
u8  flags                     // 仅 DAS3；DAS2 视为 0
```

`flags` bit0 表示 InstantSend 意图。其它任何位都返回 `unsupported`：主机要求固件没实现的行为，
必须在审查之前知道，而不是签完之后。

每个资助交易必须是 type-0 Dash 交易，其 double-SHA256 等于 `previous_txid`，且 `previous_index`
指向的输出金额等于 `value`、脚本等于 `script`。任何不匹配都是 `WrongWallet`。随后设备用被证明的值
重算手续费，主机无法靠抬高输入金额把手续费藏起来。

旧 `DASH` 载荷没有资助证明。它仍然可以解析，让旧主机收到明确的 `missing-field`，但永远不能签名。

### InstantSend

InstantSend 不给交易加任何字节：LLMQ 是在已签名字节存在之后锁输入的。设备没有可签的字段，也没有
可校验的东西。所以这个声明就按"声明"处理：

- bit0 置位时，可信屏幕显示"主机会求 InstantSend"，并说明锁是广播后由 quorum 决定的，未上锁的交易
  不算确认；
- 标志在被哈希的载荷里，手机无法在设备渲染审查之后加上或去掉它；
- 带标志和不带标志签出的字节完全相同，这一点有测试断言。审查标志绝不能改变实际广播的内容。

固件永远不会把 Dash 交易报告为已锁、已确认或已终局。

## 链路状态码

`0` ok · `1` pending · `2` rejected · `3` unknown-coin · `4` invalid · `5` expired ·
`6` unsupported · `8` not-approved · `9` locked · `10` fee-policy。

`7` 已废弃，不再返回。拒绝时绝不返回部分输出。
