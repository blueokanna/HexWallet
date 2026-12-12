# Security model

[中文](Security-Model-zh) · [Home](Home)

The production firmware requires secure custody. The software wallet session is available in host tests with public credentials. The following sections describe the controls and the evidence for each.

## Assets and boundaries

| Asset | Lives in | Leaves the device? |
| --- | --- | --- |
| BIP39 mnemonic | Temporary input during setup or host tests | The serial interface rejects mnemonic import and secret export |
| Software wallet seed | Host-test `WalletSession` RAM | Cleared when the session ends |
| PIN verifier (`PBKDF2-SHA256(PIN, salt)`) | NVS | never |
| Review text and approval | RAM and panel | Serial inspection reports transaction fields. The full review digest stays local. |
| Link identity key (Ed25519) | NVS | public half only, during pairing |
| Signed transaction | Caller buffer | Returned to the requesting transport after approval |

The firmware trusts the MCU and treats host and phone data as untrusted. The panel driver reports refresh completion. The review seal binds the text to a single authorization. A driver acknowledgement cannot establish what a person actually saw.

## Controls

| Control | Enforced in | Behaviour |
| --- | --- | --- |
| Secret export | `WalletConfig.h` | Enabling `HEXWALLET_ENABLE_SECRET_EXPORT` causes a compile error |
| Authentication | `WalletCli.cpp` | An 8–64 byte PIN and a random 16-byte salt produce a 32-byte verifier via PBKDF2-HMAC-SHA256 (120,000 iterations by default). The device compares `HMAC-SHA256(verifier, nonce)` in constant time |
| Challenge | `WalletCli.cpp` | An accepted `auth begin` revokes the previous session and issues a single-use 32-byte nonce. It expires after five minutes by default. Reauthentication preserves the original USB deadline |
| Retry backoff | `WalletCli.cpp` | Failed proofs increment a persistent NVS counter. The delay starts at two seconds and doubles up to ten minutes. The device refuses `auth begin` during this interval |
| Session lifetime | `WalletCli.cpp` | `lock` or five minutes of inactivity clears the wallet, TOTP state, phone link and pending reviews. Serial approval checks the current authentication state |
| Transport policy | `WalletTransportPolicy.cpp`, `WalletConfig.h` | Device signing requires an authenticated session and a trusted display. Only serial host tests can enable host-only confirmation. |
| Review integrity | `TrustAnchor.cpp`, `WalletUi.cpp` | The request retains the SHA-256 digest of the review. Authorization requires the same digest, a ready display and a fresh, unused seal. |
| Approval lifetime | `WalletSigning.cpp`, `WalletCli.cpp` | A transaction review expires after 120 seconds. Expired or rejected requests require a new review |
| Approval consumption | `WalletSigning.cpp` | the approval is consumed before the key is unsealed; a failure after that point does not restore it |
| Computed fees on Dash | `DashTransaction.cpp` | every input must carry its funding transaction; the txid, output index, amount and script are re-proved, so the fee is computed from proven values instead of accepted from the host. Legacy payloads without proofs are refused with `missing-field` |
| Output clearing | `SensitiveValue.h` | `SigningOutputGuard` zeroes the caller buffer unless the producer commits a valid, non-zero length |
| Custody gate | `WalletCustody.cpp` | five facts must all hold; a missing one yields a specific `CustodyBlocker`, never a silent fallback |
| Boot trust | `TrustAnchor.cpp` | Board 7 requires verified secure boot, a verified boot key policy, Flash encryption and protected credential storage by default |
| Randomness | `RandomSource.cpp` | per-block health tests + HMAC-SHA256 DRBG; a failed entropy block latches the wallet closed for the boot |
| One-time signatures | `QrlOtsJournal.cpp` | the OTS leaf is reserved in two redundant slots with read-back proof before signing; torn writes are skipped; unknown state refuses |
| No network stack | `tests/host/policy_check.ps1` | the build fails if a firmware file includes WiFi, HTTP, TLS, lwIP or esp_netif headers |

## Key handling

- `WalletSecurity.cpp` supports the English, Simplified Chinese and Traditional Chinese BIP39 lists, 12 to 24 words in steps of three, and an optional passphrase. The host session's default generator selects 24 English words.
- Software derivation follows the path for the selected network. `SensitiveValue` clears its storage on scope exit. `secure_zero()` uses `mbedtls_platform_zeroize`.
- `src/EcdsaCurve.h` uses joint scalar multiplication for public ECDSA and BIP 340 verification. Private key and nonce multiplication use `point_mul()`. Point and field operations have data-dependent paths. These tests establish no side-channel resistance.

## Display and approval

1. `wallet_ui_show_transaction()` validates glyphs and hashes a random nonce, the number of review labels and their length-prefixed UTF-8 text. The eight hexadecimal characters below the review are a short reference. Requests retain the full 32-byte digest.
2. For phone transactions, the user selects approval and holds the button for 750 ms. The same input device must start and complete the hold with the display ready. A short press, lost focus or release cancels the hold.
3. Before authorization, the firmware compares the request digest, checks the eight-character code and hashes the current LVGL labels in order, including fields outside the viewport. A hidden field or digest mismatch invalidates the seal. The signing routine rechecks the session and deadline and consumes the approval before key access.
4. Serial signing requires the six-digit confirmation code displayed on the device. Serial transactions, Beam exchanges and TOTP requests each retain their own review digest. Closing or replacing the screen invalidates the old review.

`WalletConfig.h` rejects `HEXWALLET_ALLOW_HOST_ONLY_CONFIRMATION=1` in device builds. A device without a trusted display cannot approve signing. The [phone pairing flow](Phone-Link) verifies a signed challenge. The UI checks the pairing code, full fingerprint and button labels again before delivering local approval. A pairing seal cannot authorize a transaction.

## Review field validation

`ChainTransaction.cpp` validates `symbol`, `recipient`, `amount` and `fee` for adapters that use `ChainReview`. It rejects empty fields and values that reach the last available byte, where truncation may have occurred. `run_chain_self_tests()` verifies the boundary for the 136-byte recipient buffer. A 134-byte address passes and a 135-byte address fails.

## Power and the signing surface

`BatteryMonitor.cpp` samples at intervals of at least five seconds and uses the median of up to five readings. A level of `Critical` (≤ 3,350 mV) blocks `SigningRequest` and `ApprovalResponse` across transports. Recovery requires more than 60 mV above the threshold. `Unknown` does not trigger this block. `status` reports `battery=<mV> <level>`.

Board 7 puts the monochrome panel to sleep after 30 seconds without a changed frame. Power-rail behavior, actual current and wake latency still require measurements on this board. [Boards and display](Boards-and-Display)

## Secure element status

The SE051 channel and selected applet commands have mock-transport coverage. The wallet layer still requires a plaintext seed for software derivation and signing. `wallet_uses_handles` is false, so `secure_custody_backend_ready()` remains false even with an authenticated channel. Device builds require `HEXWALLET_REQUIRE_SECURE_CUSTODY=1`. `WalletSession` refuses generation, import and key access until non-exportable key handles are integrated.

## What is verified, and how

| Claim | Test |
| --- | --- |
| crypto primitives and KDFs | `tests/host/build.ps1` (`crypto-primitives`, `bip39`, `bip32`, …) |
| policy refuses WiFi/TLS includes | `policy_check.ps1` |
| transport matrix | `run_transport_policy_self_test()` |
| custody gate blocker order | `run_custody_self_tests()` |
| RNG health rules and DRBG separation | `run_random_source_self_tests()` |
| review seal single use | `run_trust_anchor_self_tests()` |
| Rendered labels, amount replacement and hold behavior | `tests/host/ui_check.ps1` |
| Signature vectors, revalidation and production custody refusal | `tests/host/build_chain_native.ps1` |
| output buffer cleared on failure | host signing tests in `host_test_main.cpp` |
| QRL one-time index reservation | `qrl-ots` checks in the host suite |

A green suite proves the code matches these tests. It does not prove the device resists a
physical attacker, and it does not prove a network accepts the transaction. Those limits are in
[Threat-Model](Threat-Model).
