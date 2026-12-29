# Chain payloads

[中文](Chain-Payloads-zh) · [Home](Home)

How a host hands a transaction to the device, and what comes back. Everything is hex on the CLI and
length-prefixed binary on the phone link; the parser is the same code in both cases.

## Cosmos

Phone-link kind 8 returns a signed protobuf `TxRaw`. Versions 1–3 carry one to four direct-mode bank sends across the six Cosmos profiles. Versions 4–7 each carry one native-denomination message on `cosmoshub-4` or `osmosis-1`. They use an empty memo. The header is `version:u8, chain_id:text, account_number:u64, sequence:u64, fee:u64, gas_limit:u64`. Integers are big-endian. Each text field starts with a one-byte length.

| Version | Remaining fields in wire order | What the owner authorizes |
| --- | --- | --- |
| 4 | `amount:u64, receiver:text, source_channel:text, timeout_ns:u64` | ICS-20 `MsgTransfer` from Hub `transfer/channel-141` to Osmosis or from Osmosis `transfer/channel-0` to Hub. The receiver must have the destination prefix. The timeout is a nonzero Unix timestamp in nanoseconds. |
| 5 | `amount:u64, receiver:text` | One native `MsgSend` in legacy Amino JSON sign mode (127). |
| 6 | `grantee:text` | Revoke that grantee's `/cosmos.bank.v1beta1.MsgSend` authority. |
| 7 | `spend_limit:u64, grantee:text, expiry_seconds:u64` | Set a positive bank-send spending limit until the specified Unix time. The grantee can send to any recipient. This replaces any existing bank-send grant to that grantee. |

The device reconstructs the message and fee, checks the account key and shows the operation before approval. `broadcastCosmos()` verifies the approved bytes against the phone proposal and returns the source transaction hash on mempool admission. For ICS-20, use the packet sequence and channel to check destination credit and the source acknowledgement. A timed-out, undelivered transfer requires a relayer to submit the timeout proof before the sender receives a refund. Private Gaia and Osmosis nodes confirmed both directions and a separate refund of 3.456789 ATOM. [Node receipts and reproduction](validation) · [Hub/Osmosis channel registry](https://github.com/cosmos/chain-registry/blob/master/_IBC/cosmoshub-osmosis.json)

## Zephyr, Alephium and Quantus

Zephyr uses phone link kind 5 with network ID `zeph`. Native ZPH inputs and tagged ZPH outputs are mandatory. Pricing height, burnt and minted amounts must be zero. The device verifies the prefix, BP+, ownership, change and CLSAG. The node checks UTXO state and ring membership. [Mainnet fixture](https://explorer.zephyrprotocol.com/tx/7e2f3d9d1b5deaf3db873d5fe5d6c54272d127a84aa04ddc18bd46e66a9a7c12)

Alephium accepts the SDK's mainnet P2PKH UnsignedTx bytes. Up to 16 inputs may use the same public key. One external recipient and optional wallet change are supported. The device rejects tokens, scripts, time locks, duplicate inputs and output messages, reviews the gas fee and returns a 64-byte low-S signature over the BLAKE2b-256 ID. [Official codec](https://github.com/alephium/alephium-web3/tree/c457e9f3959423b22ffa3e18dd0e14b1e26dcf20/packages/web3/src/codec)

Quantus accepts `call || extra || implicit` for mainnet spec 153 and transaction version 6. Balances transfers and keep-alive transfers are supported. The device reviews the account, amount, tip, nonce, era and checkpoint. The runtime calculates the base fee. The result is a complete, hedged ML-DSA-87 v4 extrinsic. [Official implementation](https://github.com/Quantus-Network/quantus-wasm/blob/04174ffca2e385ca64d45ee0c9523cc1dd36707d/src/ext.rs)

## Rules that apply everywhere

- The payload length must match exactly. Trailing bytes are an error, not padding.
- A payload the parser cannot fully validate is refused; nothing is truncated to fit.
- Limits: PSBT 4096 bytes (`HEXWALLET_MAX_PSBT_BYTES`), native adapter payload 2048 bytes
  (`kChainMaxPayload`), phone `BEGIN_SIGN` payload 16384 bytes.
- The device returns a signed transaction, never a bare signature, except where an adapter is
  defined that way (HIVE returns a 65-byte graphene signature, XRP returns the signed binary).
- The host supplies transaction inputs. The device checks their internal consistency and wallet ownership. The node must confirm the current chain state.

## Amounts and fees on the display

| Network | Review fields |
| --- | --- |
| XRP and Algorand | Native payment totals include the fee. Algorand asset transfers and opt-ins show the asset quantity and ALGO fee separately. |
| TRON | Native and TRC-10 fees settle in TRX according to network rules and available resources. TRC-20, TRC-721 and TRC-1155 calls show the energy fee limit. The review includes the sender, expiry and all 32 bytes of the transaction ID. |
| Solana | Transfer totals include the estimated fee. If a transfer uses tokens, the subtotal covers only SOL. Each token amount appears next to its destination account. |
| NEAR and Tezos | The transfer total excludes fees. NEAR omits the network fee from the signed request. Tezos operation fees appear separately. |
| Stellar | Each operation identifies its asset and amount. The transaction shows the maximum fee in XLM. |

## Beam

The authenticated serial CLI exchanges a 162-byte offer and a 902-byte receiver contribution. Both peers review their side on the trusted display. The sender returns a serialized Beam transaction after checking the payment confirmation, kernel signature and output balance. [Commands, scope and tests](Beam-zh)

## Xelis native accounts

English and Simplified Chinese recovery directly decodes the private scalar from 24 words and checks the optional 25th checksum word. The public key is `sk⁻¹·H`. The device command `xelis check-address <address>` validates the checksum and Ristretto point of an external mainnet address. The native Schnorr primitive has an independent signature vector. Production recovery, confidential balances and transfer proofs are pending. [Upstream recovery](https://github.com/xelis-project/xelis-blockchain/blob/db59b5c246ab0e40386d6c241dcd77f0aea84b10/xelis_wallet/src/mnemonics/mod.rs)

## Ethereum token approvals

The registered contract standard distinguishes ERC-20 allowance amounts from ERC-721 token IDs. Reviews identify the spender or operator and distinguish grants, unlimited allowances and revocations. The ENS Base Registrar and Name Wrapper were checked against the official deployment list and their ERC-165 interfaces at Ethereum block `0x1922794`. [ENS deployments](https://docs.ens.domains/learn/deployments/)

## Quai account transfers

`quai` accepts mainnet Cyprus-1 type 0 transfers. Supply the actual child index selected by quais.js for this zone. The device derives `m/44'/994'/0'/0/index` and checks that both addresses belong to the local Quai account ledger.

Submit the bytes of go-quai's `ProtoEncodeTxSigningData` with type, to, nonce, value, gas, data, chain_id, gas_price and access_list in field-number order. Type is 0 and chain_id is 9. Encode data and access_list as present, empty fields. Value and gas_price are minimal positive big-endian integers. The device displays the amount, nonce, gas limit, price and maximum fee. Approval returns 65 bytes of `r || s || yParity` for assembly by the host.

[go-quai](https://github.com/dominant-strategies/go-quai/blob/5917bf5e2ced1d3f1cafdde6bc6fa3345fb71c3e/core/types/transaction.go) · [Cyprus-1 type 0](https://quaiscan.io/tx/0x00060019fdf877647e4a9bab684b0c51732b590cb0ffebc058fb29702fe87f97)

## Bitcoin PSBT

`tx inspect [<coin>] <psbt-hex>` accepts PSBT v0 (BIP174) and v2 (BIP370). Global, input and output
maps are parsed with per-key rules; unknown proprietary keys are ignored, but a key that claims a
known type with the wrong length is a hard error. Inputs must commit to a wallet-owned UTXO through
`witness_utxo` or `non_witness_utxo`, and the derived script must match the wallet.

`tx sign <code>` returns a PSBT with the signatures merged in, so a coordinator can keep adding
signers. Signature types honoured: legacy, BIP143 and Taproot key-path; sighash `ALL`, plus
`SIGHASH_DEFAULT` for P2TR.

## EVM

`evm inspect <network> <index> <unsigned-rlp-hex>` takes an unsigned RLP envelope: legacy
(`nonce, gasPrice, gas, to, value, data, chainId, 0, 0`), EIP-2930 (type `0x01`) or EIP-1559
(type `0x02`). The `chainId` must match the network profile, or the request is refused before any
signing.

Phone and serial reviews show the network symbol, chain ID, operation, destination, amount and maximum gas fee. For native payments, `VALUE + MAX GAS` adds the transfer value and the gas ceiling using checked 256-bit arithmetic. This subtotal excludes additional network charges such as rollup data fees. The [gallery](UI-Gallery) shows a 0.05 ETH transfer with a 0.00042 ETH gas ceiling and a 0.05042 ETH subtotal.

Details include the sender, nonce, gas limit and gas price fields. The firmware decodes supported calls and flags opaque code for independent inspection. For opaque calls the amount covers only native call value. Token labels come from the firmware registry or the device's user declarations. `evm sign <code>` returns the signed RLP and `tx-hash`.

## Kaspa

`kaspa inspect <payload-hex>` takes a compact review struct; all integers little-endian:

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

The device computes the fee and KIP-0009 masses from the supplied prevout values and scripts. It accepts up to 8 wallet-owned P2PK inputs and 16 P2PK or P2SH outputs. Both output types use `script_version = 0`. Address version 8 identifies P2SH only in the checksummed address. The payload must be empty.

Phone and serial reviews show each output address, script type and amount. Amounts and fees use eight decimal places in KAS. `kaspa sign <code>` returns the signed v0 transaction.

## Zcash

`zec inspect <payload-hex>` and phone `BEGIN_SIGN` (`zec`, kind `4`) accept the following little-endian envelope. `ZEC4` and `ZEC5` select the input metadata layout. Both require a **transparent v5** transaction for ZEC.

[NU8](https://zips.z.cash/zip-0280) activated at mainnet height 3,685,000. The envelope and the [v5 header](https://zips.z.cash/zip-0225) must both contain `0x42e13092` (wire bytes `92 30 e1 42`). The transaction starts with `05 00 00 80 0a 27 a7 26 92 30 e1 42`. An old branch in either or both places fails before approval. Rebuild stale requests for the active network.

```text
"ZEC4" | "ZEC5"
u32 branch_id
u32 unsigned_transaction_size
unsigned NU8 v5 transaction bytes    (every scriptSig must be empty)
u8  input_count                      (must equal the transaction's vin count)
input_count * {
      u64 value, u8 script_size + scriptPubKey,
      u32 account, u8 change, u32 address_index,
      [u8 redeem_size + redeem script]     // ZEC5 only, zero for P2PKH
    }
```

- `ZEC4` accepts only P2PKH inputs. `ZEC5` includes one redeem length per input. For P2SH the script must be `21 <33-byte compressed public key> ac` and its HASH160 must equal the prevout's script hash. The signer derives and verifies every input key at `m/44'/133'/account'/change/address_index`. Use `change=0` for receiving and `1` for change. Account and index must each be below `2^31`.
- Supply the actual previous output amount in zatoshis and the exact `scriptPubKey` for each input, in transaction order. The offline device computes the fee from those records. The phone must verify them against the intended chain and check the expiry height. End the envelope after the last record.
- The transaction is limited to 4,096 bytes, 8 inputs and 16 review rows. Each output and each P2SH input takes one row. Outputs may pay `t1` or `t3`. The device refuses incomplete reviews, multisig inputs, shielded bundles and trailing bytes.
- At signing, the device rechecks the original envelope hash and derives every displayed destination from its script. `zec sign <code>` returns the signed bytes and the [ZIP-244](https://zips.z.cash/zip-0244) `txid` in RPC display order. Phone `RESULT` returns the signed bytes. The ZIP-244 `txid` stays the same after signing.

ZERO uses `zer` with kind `4`, coin type `323`, v4/ZIP-243 and envelope branch `0x7361707a`. Its v4 header has no branch field. [Network parameters and tests](chain-protocols#zcash-zec-and-zero-zer)

## CryptoNote (Monero)

`kind=5` on the phone link, or the CryptoNote path behind `BEGIN_SIGN`:

```text
u8  version = 1, 2 or 3
u16 tx_len
u8[] tx                      serialized unsigned transaction (RCT type 6)
u8[32] tx_secret             R = rG for standard, R = rD for a single subaddress
if version >= 3:
  u8   additional_tx_key_count
  u8[32] additional_tx_secret[count]
u8 input_count
u8 output_count
u8 flags                     reserved; must be zero
input[input_count]
output[output_count]
```

Each input record:

```text
u64 amount, u16 real_index, u16 ring_size, u8[32] original_tx_public,
u64 output_index, u8[32] pseudo_out_mask, u32 subaddress_major,
u32 subaddress_minor,
ring_size * u64 ring_offsets,
ring_size * { u8[32] dest, u8[32] mask }
```

Each output record:

```text
u8 out_flags (bit0 change, bit1 subaddress), u8[32] spend_public,
u8[32] view_public, u64 amount, u32 subaddress_major, u32 subaddress_minor,
[u8[32] mask]                // only when header flags bit0 is set
if version >= 3: u8 tx_key_index
```

`tx_key_index` belongs to the output record and must appear immediately after that record's `mask`;
it is 0 for the main transaction key and `i+1` for the i-th additional key. Device limits: XMR 8
inputs / 16 outputs, ring size 16, serialised transaction 6144 bytes; anything larger is
`unsupported`, never truncated.

## Native adapters (`chain begin`)

```text
chain begin <network> <index> <payload-hex>
chain sign <code>
chain reject
```

The envelope is defined per adapter, and the header next to the parser is the specification:

| Family | Payload convention |
| --- | --- |
| SUI | raw BCS `TransactionData`; returns 97 bytes: flag, signature, public key |
| FIL | raw CBOR `Message`; returns a complete signed CBOR message |
| ADA | raw Conway body CBOR; returns `[body, witness_set, true, null]` |
| DOT / KSM | `DOT2` payload with short-lived era and tip; returns a v4 signed extrinsic |
| XRP | 50-byte Payment review struct; returns the signed binary |
| THETA | 46-byte native `SendTx`; the same network id also serves EVM transfers |
| DASH | `DAS2`/`DAS3` review payload; see below |
| VET / ICX / TON / DCR / CKB / HIVE / SOL / TRX / XLM / XRP / ATOM… | family-specific compact struct, magic-prefixed where documented in `<Name>Transaction.h` |

`chain_sign_transaction()` re-runs the review and compares it with the stored one field by field
before signing. If the payload and the review disagree, nothing is signed.

## Dash

`DAS2` and `DAS3` differ by one trailing byte; both carry every input's funding transaction, which
is what makes the reviewed input amounts real rather than host text.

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
u8  flags                     // DAS3 only; DAS2 implies 0
```

`flags` bit 0 declares InstantSend intent. Any other bit is refused with `unsupported`: a host
asking for behaviour the firmware does not implement has to learn that before review, not after.

Each funding transaction must be a type-0 Dash transaction whose double-SHA256 equals
`previous_txid`, with the output at `previous_index` paying exactly `value` to exactly `script`.
A mismatch is `WrongWallet`. The device then recomputes the fee from proven values, so a host
cannot inflate an input to bury a fee.

The legacy `DASH` payload has no funding proofs. It still parses, so an old host gets a precise
`missing-field`, and it can never be signed.

### InstantSend

InstantSend adds no bytes to a transaction: an LLMQ quorum locks the inputs after the signed bytes
exist. There is nothing for the device to sign and nothing it could check. So the claim is handled
as exactly that — a claim:

- with bit 0 set, the trusted screen says the host requested InstantSend, that the lock is a
  quorum decision made after broadcast, and that an unlocked transaction is not confirmed;
- the flag lives inside the hashed payload, so a phone cannot add or drop it after the device
  rendered the review;
- the signed bytes are identical with and without the flag, which is asserted by a test. A review
  flag must never be able to change what is broadcast.

The firmware never reports a Dash transaction as locked, confirmed or final.

## Status codes over the link

`0` ok · `1` pending · `2` rejected · `3` unknown-coin · `4` invalid · `5` expired ·
`6` unsupported · `8` not-approved · `9` locked · `10` fee-policy.

`7` is retired and never returned. A refusal never returns partial output.
