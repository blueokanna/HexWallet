# Testing

[中文](Testing-zh) · [Home](Home)

Run the commands from the repository root. Follow the [Windows build instructions](https://github.com/blueokanna/HexWallet#host-checks) for the Arduino core, LVGL, Mbed TLS and SDK dependencies. Host signers use public test credentials. Board 7 still returns `CustodyUnavailable` for production wallet sessions. Physical display timing, trusted camera capture, first pairing and non-exportable SE051 signing require separate hardware acceptance.

## The main host suite

```powershell
powershell -ExecutionPolicy Bypass -File tests/host/build.ps1
```

Compiles the firmware sources with MSVC against the mbedTLS headers from the exact ESP32 core, then
runs `host_test.exe`. Each check prints its own result. Typical labels include the following.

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

The suite also builds `link_pipe.exe` (phone-link harness), `nfc_port_test.exe`,
`worker_execution_test.exe`, `catalog_dump.exe` and the per-chain probes. A failure exits non-zero
and names the check.

| Suite | Coverage |
| --- | --- |
| `build_clang_ubsan.ps1` | the same sources build under clang with UBSan; undefined behaviour in the exercised paths is reported |
| `build_chain_native.ps1` | Firmware signing and production custody policy with Mbed TLS 3.6.5 |
| `device_compile_check.ps1` | Xtensa or P4 RISC-V compilation and production CLI references to self-tests. `-Target esp32p4 -StackBudget 5120` limits each measured loop-task frame to 5,120 bytes. Runtime stack usage requires a separate measurement. |
| `p4_runtime_compile_check.ps1` | the worker and signing orchestration compile for the P4 |
| `board_port_compile_check.ps1` | `WalletBoardPort.cpp` + `WalletUi.cpp` compile for every board profile against real LVGL 9.5 headers |
| `epd_driver_compile_check.ps1` | the GxEPD2 path compiles against the pinned commit |
| `se051_port_check.ps1` (+ `-Device`) | SE051 transport fault behaviour, then the real P4/Arduino headers |
| `ui_check.ps1` | LVGL object lifetime, review digests, local approval, bilingual rendering and simulated board I/O |
| `qr_cross_check.ps1` | all version/level/mask matrices match nayuki/QR-Code-generator |
| `evm_access_list_check.ps1` | EIP-2930 vectors produced independently |
| `policy_check.ps1` | Retired identities, mining resolution, network stack exclusion, custody refusal and limits on unbounded string copies |
| `admission=` in the host suite | no refused identity (`WalletAdmission.cpp`) resolves to a network profile or a catalog entry; runs on the device boot self-test too |
| `policy_check_test.ps1` | the policy checker itself fails when it should |
| `tests/host/auth` (CMake) | TOTP, transport matrix and local approval |
| `cli_auth_storage` in `build_chain_native.ps1` | Firmware CLI handlers with simulated NVS and board I/O. Covers reauthentication, replaced and replayed proofs, expiry at timer rollover, approval after timeout and storage faults |
| `mining_catalog_test.py` | pinned MiningPoolStats identities |
| `generate_mining_catalog.py --check` | the committed tables and report match the generator |
| `native_coverage.ps1` | regenerates the capability matrix from the compiled objects |

## Transaction review and signatures

`build_chain_native.ps1` checks the Mbed TLS revision in `build/chain-mbedtls` and the SHA-256 of the [official BIP 340 CSV](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv). All 15 verification results for 32-byte messages match vectors 0–14. Vectors 15–18 use other message lengths outside this API. The curve tests cover zero scalars, inverse points and the point at infinity on secp256k1 and P-256.

The [Wycheproof](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1) suite covers ECDSA with SHA-256 on both curves. Run it after building the native probe. Fetch the pinned revision once. The script reads the four Git blobs directly and checks their SHA-256 hashes.

```powershell
git init build/wycheproof-source
git -C build/wycheproof-source fetch --depth 1 https://github.com/C2SP/wycheproof.git c0cfeee0654850a5f407628a00381e6e685227cd
python tests/host/ecdsa_wycheproof.py
```

All 1,474 cases matched the expected result with both compressed and uncompressed SEC1 keys. The firmware verified 960 DER cases and 475 fixed-length IEEE P1363 cases. The probe rejected the remaining 39 P1363 records at the length check before calling the 64-byte API.

The native probe checks whether modified reviews can still produce signatures. It covers 22 XRP and 29 Kaspa mutations, malformed lengths, short buffers, and Cosmos and CryptoNote review consistency. The [Kaspa reference test](https://github.com/blueokanna/HexWallet/blob/main/tests/fixtures/kaspa/README.md) compares four Protobuf encodings, 72 signature hashes, IDs and masses. A mixed P2SH/P2PK payment also checks the displayed recipients, fee, signed bytes and Schnorr signature. The production policy test admits 211 of 214 catalog entries for receiving at the protocol layer and excludes Hive, Ryo and Zano. Custody is a separate requirement.

After `build.ps1` and `build_chain_native.ps1`, run the following with the locked dependencies in `tools` and `tests/host/protocol-oracles`.

```powershell
$env:NODE_PATH = (Resolve-Path tests/host/protocol-oracles/node_modules).Path
node tests/host/protocol_sdk_check.cjs build/chain-native/Release/chain_probe.exe
./tests/host/evm_access_list_check.ps1
./tests/host/psbt_audit/run.ps1
./tests/host/taproot_audit/run.ps1
```

The protocol tests simulate phone requests and panel decisions. They compare 82 native transfers across 62 EVM networks with ethers and check a separate EIP-1559 fixture used by the UI. The access-list suite runs 502 checks.

| Network | Independent checks |
| --- | --- |
| TRON | Native, TRC-10 and TRC-20 amounts, fee labels, full transaction IDs and recoverable signatures |
| XRP | Canonical Payment bytes, both addresses, amount plus fee and low-S DER signatures for absent, zero and nonzero destination tags |
| Algorand, NEAR, Tezos and Stellar | Signed envelopes and Ed25519 signatures verified with Web Crypto over independently constructed signing inputs |
| Solana and Cosmos | Solana SDK and CosmJS transaction bytes, with simulated RPC checks for selected operations |

For a host timing comparison, run `./tests/host/verification_bench.ps1 -Baseline b930622 -Rounds 7` with that commit available locally. The two builds vary only `src/EcdsaCurve.h`. The script checks input hashes, alternates execution order and measures 96 verifications per algorithm per round. Timing excludes key derivation, signing and negative controls. ESP32-P4 timing requires a board measurement.

`build/verification-bench/results.csv` records each round's mean time per verification. `summary.json` in the same directory records the median, range and median absolute deviation across rounds in microseconds, along with the CPU, compiler, source revisions and input hashes.

The 2026-12-12 host run used an Intel Core i7-11850H, MSVC 19.52.37029 `/O2` and Mbed TLS 3.6.5. It compared header blobs `b1b7464` and `bd3a50f` over seven rounds. CPU load was 79% before the run and 57% afterwards. Values below give the median and median absolute deviation of the seven means. They describe this host workload only.

| Verification | Baseline (µs) | Updated (µs) | Median time reduction |
| --- | ---: | ---: | ---: |
| ECDSA secp256k1 | 1,794.6 ± 100.4 | 894.5 ± 89.4 | 50.16% |
| ECDSA P-256 | 1,854.2 ± 74.8 | 916.2 ± 89.7 | 50.59% |
| BIP 340 | 1,719.9 ± 41.0 | 851.6 ± 29.1 | 50.49% |

## Zcash and ZERO

Build the native probe and install the locked Node dependencies as described in [Host checks](https://github.com/blueokanna/HexWallet#host-checks). Fetch the official [Zcash vectors](https://github.com/zcash/zcash-test-vectors/tree/78321beacb0e0477e33cd002b56585a107c2708c) once. Keep Python assertions enabled.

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

- **Address derivation** covers 36 P2PKH receivers from 12 accounts in `unified_address.json`. Only the transparent component is tested. Four additional `t1` addresses use a public BIP39 seed with a passphrase. For each network the test checks the phone response and display callback for seven valid paths, including the largest account and index (`2^31 − 1`), and four invalid paths.
- **Review and signing** use ethers and the ZIP-244/243 reference code to check every signed byte. Tests fill all eight input slots and all 16 review rows with zero, one or eight P2SH inputs. The ninth input or seventeenth row must be refused. The suite also covers both envelope layouts, external and change keys, cancellation, expiry and field loss. A stale branch in either field, even if both agree, must fail before approval. The native self-test changes individual reviewed fields and verifies that signing failures clear the output buffer.
- **Offline replay** reproduces both signed payments in `tests/host/protocol-oracles/zcash-nu8-regtest.json`. A wallet derived from the same mnemonic with a different passphrase must compute the same request hash and return `WrongWallet` with zero signed bytes. The 388-byte NU8 transaction from mainnet block 3,706,853 must give `6042e21e38ab33697492f800805a0ad7fb89fa29f5e6ee3267831521a475e4b7` in RPC order.
- **Receive screen** checks run in `tests/host/ui_check.ps1`. The English and Chinese LVGL tests switch from `zec` to `zer`, check the network, address and path labels, then decode the QR with quirc from the final monochrome panel frame before and after scrolling. Both use account 0, external index 0 of the public phone fixture.

For node acceptance, run `python tests/host/zcash_ledger_check.py <chain_probe> zec <zebrad>` where Python can launch both executables, with the same reference directories. [Zebra 8.0.1](https://github.com/ZcashFoundation/zebra/releases/tag/v8.0.1) provides Linux binaries. On WSL with Windows interoperability enabled, use the Windows probe path mounted in Linux and a Linux `zebrad`. The script starts a private regtest, switches from NU7 at height 104 to NU8 at 105 and checks two confirmed payments, including the exact mined bytes. Use `zer <zerod>` for ZERO v4 with its official parameter files. [Receipts and environment](validation) · [Payload](Chain-Payloads#zcash)

**All test credentials are public. Never fund these addresses.** Hardware custody and physical approval require separate acceptance.

## Display and local approval

`ui_check.ps1` uses patched LVGL 9.5.0, firmware `TrustAnchor.cpp` and Mbed TLS 3.6.5. The harness supplies deterministic test entropy and simulated display readiness. It traverses the LVGL labels in order and checks the review digest and visible code. Tests cover paging, initial Reject focus, the 750 ms hold on one input device, display readiness and single-use authorization.

The tests change an amount, hide a recipient and replace the seal code directly on an existing page. Each attempt fails authorization. Restoring the amount or recipient after the failed attempt leaves the seal unusable. A separate test replaces one fingerprint digit after the hold and before the pairing callback. The callback receives a rejection.

MSVC Release and Clang 22 ASan/UBSan each passed 17/17 tests. The 132 panel frames matched byte for byte across 66 states in both languages. ZXing decoded the expected receive address at three scroll positions per language. To repeat the comparison, prepare the [font source](https://github.com/blueokanna/HexWallet/blob/main/assets/fonts/README.md), set `HEXWALLET_LVGL_DIR` and use an x64 Visual Studio developer shell with Ninja and clang-cl on `PATH`.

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

## Board 7 startup and storage

`p4_boot_8m` and `p4_boot_32m` exercise the firmware's startup hook with simulated ESP-IDF calls. They cover capacity mismatches, failed identification, missing and duplicate partitions, incorrect offsets, both running slots and NVS errors. Board tests also exercise held keys, chords, early confirmation, stale frames, RESET and BUSY faults and SPI chip selection. The PN7161 test injects stale notifications, invalid NCI responses and GPIO faults.

The three `p4_probe_*` tests run the SRAM program with simulated USB and GPIO. They check five key transitions, bounce rejection, peripheral isolation, chip selection and the command bytes issued under RESET and BUSY faults. `p4_rom_check.ps1` uses an in-memory ROM register map to check chip identity, trim, readback, flash ID and reset order. It also checks rejected build and probe arguments.

After [building both layouts](Build-and-Flash#flash-layout), run the following checks locally. They use simulated peripherals and NOR without opening a serial port.

```powershell
./tests/host/p4_rom_check.ps1
python -m pip install littlefs-python==0.19.0
python tests/host/p4_storage_check.py build/hexwallet-p4-v3-8mb-usb-n16c355
python tests/host/p4_storage_check.py build/hexwallet-p4-v3
```

Each simulation replays 46 interrupted erase or write operations, checks the two OTA slot boundaries and verifies preservation of NVS, SPIFFS, keys and assets during component migration. The 32 MiB test reads back 17 MiB across the 24-bit address boundary. Physical qualification still requires independent cold starts, measured rail and FPC signals, visible frames, each button, RF operation and authenticated card transactions. See the [SRAM probe](../tools/p4_ram_probe/README.md) for isolated key testing.

## Independent audit harnesses

PSBT and Taproot share the firmware source list in `tests/host/bitcoin_audit.cmake`. The runners record hashes of the selected source and build files before and after execution and reject changes during a run. The latest runs passed 172 PSBT checks and 13 Taproot checks. Results and hashes are under `build/psbt-audit` and `build/taproot-audit`.

| Harness | Oracle |
| --- | --- |
| `tests/host/psbt_audit/run.ps1` | BIP32/Schnorr, BIP371 v0/v2 parsing, change ownership, final witness verification |
| `tests/host/taproot_audit/run.ps1` | the published BIP341 wallet vectors, plus locally derived annex-length cases; source hashes are recorded so a run is rejected if sources move mid-test |
| `tests/host/pearl_audit/run.ps1` | pearl-research-labs/pearl at a pinned commit, executed with Go; six public fixtures, both PSBT versions, negative cases |
| `tests/host/qrl_oracle_check.ps1` | qrllib's `xmss_Signmsg` byte for byte |
| `tests/host/qr_cross_check.cpp` | nayuki QR reference |

## Payment and browser tests

Run `python tests/host/privacy/payment_interop.py --probe <chain_probe.exe>` from the repository root. The 116 checks cover Ryo v3 recipient and change in either order, uniform payment IDs, one- and two-input signing, and Zano post-HF6 output construction and scanning. The Ryo signer checks funding ownership, ring indices, amounts, the range proof and the fork's fee floor. A balanced payment one atomic unit below the floor fails review. The Zano scanner checks the asset ID, amount and commitment for explicit native and blinded assets. Pass `--oracle <privacy_oracle.dll>` to verify each Ryo input with the pinned upstream MLSAG implementation. Release and ASan/UBSan passed.

With the locked `tests/host/protocol-oracles` dependencies installed, `privacy/address_interop.cjs` under `tests/host` checks that Ryo/Zano phone `ADDRESS` requests are refused before reaching the panel. It also exercises the underlying encoders through the test-only `privacy-address` command and compares them against independently derived keys and CryptoNote Base58. Run `python tests/host/privacy/native_rpc_check.py --probe <chain_probe> --ryod <ryod> --ryo-validator <ryo-address-validator> --zanod <zanod>` to repeat the encoder checks against upstream binaries. It creates temporary offline nodes and checks the Ryo relay refusal and empty mempool at genesis.

For funded Ryo payments, run `python tests/host/privacy/ryo_ledger_check.py --probe <candidate-probe> --oracle <privacy_oracle.dll> --ryod <ryod> --wallet-rpc <ryo-wallet-rpc>`. Build the candidate probe with `TEST_RYO_PHONE_PAYMENTS=ON`. Stock `ryod` confirms one- and two-input payments. Stock `ryo-wallet-rpc` independently recovers their amounts and 32-byte payment IDs with the recipient's view key. `phone_payment_check.py` also exercises rejection, cancellation, expiry, field loss, single-use approval, the fee cap and the 16,384-byte application frame. [Receipts](validation)

With the locked `tools` dependencies installed, run `node tests/host/privacy/zano_ledger_check.cjs <chain_probe>` offline. The fixtures include the original transaction bytes and all 48 ring entries for two mainnet payments. The test checks the node's prefix hash, fee, byte-for-byte encoding, firmware CLSAG_GGX verification and phone proof verification. It rejects every truncated prefix and mutations of the fee, ring, signature or proof. Release receiving remains disabled for both currencies pending signing admission and custody.

Build a second probe with `-DTEST_ZANO_PHONE_PAYMENTS=ON`. Run `node tests/host/privacy/zano_phone_check.cjs <candidate-probe> <default-probe>` to exercise simulated approval and phone verification of new one- and two-input payments. `zano_private_ledger.py` uses a pinned testnet daemon with accelerated fork heights. It mines mature funds, checks pool admission and block inclusion, and compares the submitted bytes to the node's record. An upstream watch-only wallet independently finds both transactions by their eight-byte payment ID. The setup and exact commands are in `tests/host/privacy/README.md`. [Receipts](validation)

`tests/host/ethereum_ledger_check.cjs <chain_probe> <anvil> [archive-rpc]` submits the approved result to a local Anvil node. Install the locked wallet dependencies with `npm ci --prefix tools --ignore-scripts` and include `tools/node_modules` in `NODE_PATH`. For real browser discovery also install `playwright-core@1.55.0` in a test directory, add its `node_modules` to `NODE_PATH` and set `HEXWALLET_BROWSER` to the Chromium executable. The archive run pins Ethereum block 20,000,000 and checks the ETH balances, Lido shares, USDC output and ERC-721 owner. Rejection, field loss during review and an RPC chain change after signing must yield zero broadcasts. The application pipe models the panel decision and phone transport.

Native-node and SDK coverage varies by currency. Real-card authentication, side-channel resistance, panel timing and phone NFC interoperability require hardware evidence. [Per-chain receipts](validation)

## Adding a test

1. Put the vector in `src/generated/` or `tests/fixtures/` with its source and hash.
2. Add a `run_*_self_tests()` that returns false on the first mismatch, and a named line in the
   host harness.
3. If the code is reachable from host input, add a refusal test for the malformed case, not just the
   happy path.
4. Run `build.ps1` and `policy_check.ps1` before opening a pull request.
