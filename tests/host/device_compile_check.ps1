# Device-side compile smoke check.
#
# Compiles every firmware C++ source (excluding the Arduino-sketch-only files)
# with the selected Xtensa or P4 RISC-V toolchain from Arduino core 3.3.10,
# to prove the code compiles for the 32-bit target (catches 64-bit-only
# assumptions, non-portable printf formats, etc.) before flashing hardware.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File tests/host/device_compile_check.ps1
#
# Requires the esp32 core 3.3.10 installed under Arduino15. Override the
# toolchain/include roots with HEXWALLET_ESP32_LIBS (esp32-libs tool dir) and
# HEXWALLET_ESP32_CORE (core hardware dir) if they are not at the defaults.
param(
  [ValidateSet("esp32", "esp32p4")][string]$Target = "esp32",
  # Compile the sources with -fstack-usage and fail when a loop-task frame
  # exceeds this many bytes. 0 disables the check. The suggested value is one
  # sixth of the 32 KB loop stack the sketch configures through
  # SET_LOOP_TASK_STACK_SIZE(HEXWALLET_LOOP_TASK_STACK_SIZE).
  [int]$StackBudget = 0
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $PSScriptRoot "esp32_paths.ps1")
$libs = $espLibsRoot
if ($Target -eq "esp32p4") {
  $libs = Join-Path (Split-Path (Split-Path $espLibsRoot -Parent) -Parent) "esp32p4-libs\$coreVersion"
  if (-not (Test-Path $libs)) { throw "P4 SDK not found: $libs" }
  $mbedtlsInclude = Join-Path $libs "include\mbedtls\mbedtls\include"
  $mbedtlsPort = Join-Path $libs "include\mbedtls\port\include"
}
$core = $coreCandidate

# Never fall back to a different architecture when a compiler is absent.
$toolName = if ($Target -eq "esp32p4") { "esp-rv32" } else { "esp-x32" }
$compilerName = if ($Target -eq "esp32p4") { "riscv32-esp-elf-g++.exe" } else { "xtensa-esp32-elf-g++.exe" }
$toolRoot = Join-Path (Split-Path (Split-Path $espLibsRoot -Parent) -Parent) $toolName
$gcc = Get-ChildItem $toolRoot -Recurse -Filter $compilerName |
       Select-Object -First 1 -ExpandProperty FullName
if (-not $gcc) { throw "$compilerName not found" }
$architectureFlags = if ($Target -eq "esp32p4") {
  @("-march=rv32imafc_zicsr_zifencei_xesploop_xespv", "-mabi=ilp32f", "-DARDUINO_ARCH_ESP32")
} else { @() }

$includes = @(
  $root,
  (Join-Path $PSScriptRoot "mock"),
  $PSScriptRoot,
  (Join-Path $core "cores\esp32"),
  (Join-Path $libs "include"),
  (Join-Path $libs "include\esp_hw_support\include"),
  (Join-Path $libs "include\bootloader_support\include"),
  $mbedtlsInclude,
  $mbedtlsPort,
  (Join-Path $libs "include"),
  (Join-Path $libs "dio_qspi\include")
)

# Firmware sources that are pure C++ (no Arduino.h / ESP-IDF / LVGL).
# WalletSecurity.cpp needs Arduino.h + esp_system.h (esp_fill_random), and
# WalletUi/WalletBoardPort/WalletCli/WalletTransportPolicy need Arduino +
# LVGL configuration; those are exercised by the full arduino-cli build in CI.
# WalletEngine.cpp, EvmTransaction.cpp and BitcoinTransaction.cpp are compiled
# here too - the derive_address() seed-parameter refactor broke
# EvmTransaction.cpp and only the device build caught it, so any source that
# can compile with the curated include set is kept in this list.
$sources = @(
  "CryptoPrimitives.cpp", "Bls12381.cpp", "RyoBulletproof.cpp", "RyoTransaction.cpp", "RyoPhonePayment.cpp",
  "SolanaTransaction.cpp",
  "Blake2b.cpp", "Blake3.cpp", "Blake256.cpp", "Groestl512.cpp", "ThetaTransaction.cpp", "CryptoExtended.cpp", "Ed25519.cpp", "BlsG1.cpp",
  "WalletCliPolicy.cpp", "BatteryMonitor.cpp", "KangarooTwelve.cpp", "AeternityTransaction.cpp", "AlephiumTransaction.cpp", "QuaiTransaction.cpp",
  "QuantusAccount.cpp", "QuantusTransaction.cpp",
  "BeamAddress.cpp", "BeamOutput.cpp", "BeamPayment.cpp", "src/beam/core/ecc.cpp", "src/beam/core/ecc_bulletproof.cpp",
  "src/beam/core/uintBig.cpp", "src/beam/core/numeric_utils.cpp",
  "WalletLinkCrypto.cpp", "WalletLink.cpp", "WalletNfcApdu.cpp",
  "base58.cpp", "local_bech32.cpp", "local_segwit.cpp", "keccak256.cpp",
  "local_ripemd160.cpp", "WalletAddresses.cpp", "WalletAltAddresses.cpp",
  "CryptoNoteAddress.cpp", "CryptoNoteRingCt.cpp", "RyoMlsag.cpp", "ZanoClsag.cpp", "CryptoNoteAmounts.cpp", "CryptoNoteOutputScan.cpp", "CryptoNoteTransaction.cpp", "CryptoNoteSpend.cpp", "CryptoNoteBulletproofPlus.cpp", "CryptoNoteReview.cpp", "CryptoNoteSigning.cpp", "WalletNetworks.cpp", "QrlXmss.cpp",
  "WalletCustody.cpp", "SecureElementPort.cpp", "Se051Scp03.cpp", "Se051Provisioning.cpp", "Se051Apdu.cpp", "Se051Curves.cpp", "AirgapFrame.cpp", "RandomSource.cpp", "EinkPanel.cpp", "QrCode.cpp",
  "WalletSecurity.cpp", "Mascot.cpp", "MaidSprite.cpp",
  "WalletTokens.cpp", "WalletCatalog.cpp", "WalletMiningCatalog.cpp", "WalletSession.cpp",
  "WalletEngine.cpp", "EvmTransaction.cpp", "BitcoinTransaction.cpp", "KaspaTransaction.cpp", "TokenCalldata.cpp", "ZcashTransaction.cpp", "DashTransaction.cpp", "CoinIcons.cpp", "QrlOtsJournal.cpp", "QrlOtsStore.cpp", "QrlTransaction.cpp", "QrlV2Transaction.cpp", "MlDsa87.cpp", "StarknetCrypto.cpp", "AptosTransaction.cpp", "StarknetTransaction.cpp", "WalletCustomTokens.cpp", "TronTransaction.cpp", "CosmosTransaction.cpp", "StellarTransaction.cpp", "AlgorandTransaction.cpp", "ChainCommon.cpp", "ChainTransaction.cpp", "VeChainTransaction.cpp", "IconTransaction.cpp", "PolkadotTransaction.cpp", "SuiTransaction.cpp", "FilecoinTransaction.cpp", "TonCell.cpp", "TonTransaction.cpp", "DecredTransaction.cpp", "CkbTransaction.cpp", "HiveTransaction.cpp", "CardanoDerivation.cpp", "CardanoTransaction.cpp", "HederaTransaction.cpp", "SiaTransaction.cpp", "NemTransaction.cpp", "IcpTransaction.cpp", "ErgoTransaction.cpp", "Clvm.cpp", "ChiaTransaction.cpp", "BlsG2.cpp", "WalletSigning.cpp", "NearTransaction.cpp", "TezosTransaction.cpp", "XrpTransaction.cpp", "Totp.cpp", "EinkFrame.cpp"
)

$objDir = Join-Path $PSScriptRoot "obj-device/$Target"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# Include flags are passed directly (the curated set is small; the xtensa g++
# response-file handling mishandles backslash -I paths, so avoid @file).
$incArgs = foreach ($i in $includes) { "-I$i" }
$log = Join-Path $objDir "compile.log"
$fail = 0
# The loop-task sources are compiled with -fstack-usage as well, so the budget
# check below sees every frame and not only the Arduino-parity four.
$curatedStackFlags = @()
if ($StackBudget -gt 0) { $curatedStackFlags += "-fstack-usage" }
foreach ($s in $sources) {
  $src = Join-Path $root $s
  if (-not (Test-Path $src)) { throw "Missing required source: $s" }
  $obj = Join-Path $objDir (($s -replace '[/\\]', '_') -replace '\.cpp$', '.o')
  # Windows PowerShell wraps stderr warnings as non-terminating errors.
  # Judge native compilation by its exit status, not by the presence of stderr.
  $global:LASTEXITCODE = $null
  $ErrorActionPreference = "Continue"
  & $gcc @architectureFlags -std=c++17 -O2 -Wall -Wno-unused-parameter @curatedStackFlags -DMBEDTLS_ALLOW_PRIVATE_ACCESS $incArgs -c $src -o $obj *> $log
  $rc = $global:LASTEXITCODE
  $ErrorActionPreference = "Stop"
  Write-Output ("  {0} => rc={1}" -f $s, $rc)
  if ($rc -ne 0) {
    $fail++
    Write-Output "----- $s compiler output -----"
    Get-Content $log | Select-Object -First 30 | ForEach-Object { Write-Output $_ }
  }
}
# --- Arduino-parity compile ------------------------------------------------
# The curated include set above is smaller than the one arduino-cli uses, and it
# does not define ARDUINO. That combination let a build break in CI while every
# local check stayed green: TrustAnchor.cpp included <esp_flash_encryption.h>,
# which the Arduino core does not ship, and nothing here compiled that branch.
# These sources are therefore also compiled exactly the way arduino-cli does it:
# every component include directory plus -DARDUINO.
$paritySources = @("TrustAnchor.cpp", "QrlOtsStore.cpp", "WalletCustomTokensNvs.cpp", "WalletCli.cpp", "BeamCli.cpp", "BatteryMonitor.cpp")
# arduino-cli builds its include path from the SDK's flags/includes file, which
# is a list of "-iprefix + iwithprefixbefore" pairs. Reproducing that exact
# mechanism here turned out to be fragile, so this step spells the same directory
# set out with -I: every component include directory, the per-chip register
# headers, and the flash-mode directory that carries sdkconfig.h. A header that
# IDF has but the bundle lacks must fail here, not only in CI.
$parityArgs = @()
$parityArgs += "-I" + (Join-Path $core "cores\esp32")
$parityArgs += "-I" + $root
$parityArgs += "-I" + $mbedtlsInclude
$parityArgs += "-I" + $mbedtlsPort
# WalletCli.cpp is part of this list now, and it includes <Preferences.h> from
# the core's bundled library, so that directory has to be on the path too.
$parityArgs += "-I" + (Join-Path $core "libraries\Preferences\src")
# pins_arduino.h comes from the board variant, which arduino-cli adds for the
# selected board.
$variant = if ($Target -eq "esp32p4") { "esp32p4" } else { "esp32" }
$parityArgs += "-I" + (Join-Path $core "variants\$variant")

# The SDK ships its own include list (flags/includes) as a series of
# "-iwithprefixbefore <dir>" pairs relative to <libs>/include. Reading it beats
# guessing: every earlier attempt to hand-assemble this set missed a component
# (esp_rom, freertos/config, newlib/platform_include, ...) and produced errors
# that had nothing to do with the source under test.
$sdkIncludes = Join-Path $libs "flags\includes"
if (Test-Path $sdkIncludes) {
  $tokens = (Get-Content $sdkIncludes -Raw) -split '\s+'
  for ($tokenIndex = 0; $tokenIndex -lt $tokens.Count; ++$tokenIndex) {
    if ($tokens[$tokenIndex] -eq "-iwithprefixbefore" -and ($tokenIndex + 1) -lt $tokens.Count) {
      $parityArgs += "-I" + (Join-Path (Join-Path $libs "include") $tokens[$tokenIndex + 1])
      $tokenIndex++
    }
  }
}

foreach ($dir in Get-ChildItem (Join-Path $libs "include") -Directory -Recurse -ErrorAction SilentlyContinue) {
  # Component includes sit at include/<component>/include and, for per-chip
  # headers, at include/<component>/<chip>/include. Register maps are
  # "register" directories whose chips add a hw_ver* level. All of them are on
  # arduino-cli's include path.
  if ($dir.Name -eq "include" -or $dir.Name -eq "register" -or $dir.Name -like "hw_ver*") {
    $parityArgs += "-I" + $dir.FullName
  }
}
foreach ($mode in @("dio_qspi", "qio_qspi")) {
  $modeInclude = Join-Path $libs "$mode\include"
  if (Test-Path $modeInclude) { $parityArgs += "-I" + $modeInclude }
}
# The SDK include list is ~300 directories, which is well past the Windows
# command-line limit, so the flags go through a response file. g++ (libiberty)
# treats a backslash inside @file as an escape, so the paths are written with
# forward slashes - the same reason the curated list above avoids @file.
$parityRsp = Join-Path $objDir "parity-includes.rsp"
($parityArgs | ForEach-Object { $_ -replace '\\', '/' }) |
    Set-Content $parityRsp -Encoding ASCII
$parityRspArg = "@" + ($parityRsp -replace '\\', '/')
# The P4 HAL uses GNU typeof. Use the SDK's effective C++ dialect for the
# Arduino headers, keeping the portable source checks above in strict C++17.
$parityStandard = '-std=gnu++17'
$cppFlags = Join-Path $libs 'flags\cpp_flags'
if (Test-Path -LiteralPath $cppFlags) {
  foreach ($flag in ((Get-Content -LiteralPath $cppFlags -Raw) -split '\s+')) {
    if ($flag -match '^-std=(gnu|c)\+\+[a-z0-9]+$') { $parityStandard = $flag }
  }
}
$stackUsageFlags = @()
if ($StackBudget -gt 0) { $stackUsageFlags += "-fstack-usage" }
foreach ($s in $paritySources) {
  $src = Join-Path $root $s
  $obj = Join-Path $objDir ($s -replace '\.cpp$', '.arduino.o')
  $log = Join-Path $objDir "compile-arduino.log"
  $global:LASTEXITCODE = $null
  $ErrorActionPreference = "Continue"
  # LVGL is not on this include path; the parity step is about the Arduino/IDF
  # branches, so the UI is switched off instead of pointing at a missing header.
  & $gcc @architectureFlags $parityStandard -O2 -Wall -Wno-unused-parameter `
      -DARDUINO=10819 -DARDUINO_ARCH_ESP32 -DESP_PLATFORM -DHEXWALLET_ENABLE_LVGL=0 `
      -DMBEDTLS_ALLOW_PRIVATE_ACCESS @stackUsageFlags $parityRspArg -c $src -o $obj *> $log
  $rc = $global:LASTEXITCODE
  $ErrorActionPreference = "Stop"
  Write-Output ("  [arduino-parity] {0} => rc={1}" -f $s, $rc)
  if ($rc -ne 0) {
    $fail++
    Write-Output "----- $s [arduino-parity] compiler output -----"
    Get-Content $log | Select-Object -First 40 | ForEach-Object { Write-Output $_ }
  }
}

# Production firmware must not reference the self-test suites. The serial CLI used
# to call all of them, which kept ~500 KB of test scratch in .bss and every
# vector table in flash, because the linker can only drop a function that nobody
# calls. WalletCli.cpp is compiled here with HEXWALLET_DEVICE_SELF_TESTS=0, so any
# remaining `run_*_self_test*` undefined symbol means the gate was reopened.
$nmTool = Get-ChildItem $toolRoot -Recurse -Filter ($compilerName -replace 'g\+\+', 'nm') |
          Select-Object -First 1 -ExpandProperty FullName
$cliObject = Join-Path $objDir "WalletCli.arduino.o"
if ($nmTool -and (Test-Path $cliObject)) {
  $testRefs = & $nmTool -u $cliObject | Where-Object { $_ -match 'self_test' }
  if (@($testRefs).Count -gt 0) {
    Write-Output "----- production CLI still references self-tests -----"
    $testRefs | ForEach-Object { Write-Output ("  " + $_.Trim()) }
    $fail++
  } else {
    Write-Output "  [size] WalletCli.cpp pulls in no self-test code"
  }
}

if ($StackBudget -gt 0) {
  # gcc writes <object>.su next to each object. The budget applies to the sources
  # that execute on the Arduino loop task, where the stack is shared with the
  # phone link and the UI; the vector-heavy self-test suites run on their own
  # task (HEXWALLET_SELFTEST_STACK_BYTES) and are measured there, not here.
  $loopTaskSources = @("WalletCli", "BeamCli", "WalletCliPolicy", "WalletLinkService", "WalletLink", "Totp")
  $overBudget = @()
  $measured = 0
  $worstBytes = 0
  $worstName = ""
  foreach ($file in Get-ChildItem $objDir -Filter "*.su" -ErrorAction SilentlyContinue) {
    $isLoopTask = $false
    foreach ($prefix in $loopTaskSources) {
      if ($file.BaseName -like "$prefix*") { $isLoopTask = $true; break }
    }
    if (-not $isLoopTask) { continue }
    # Windows PowerShell 5.1 resolves a FileInfo passed to Get-Content against the
    # current directory, so the full path is spelled out here.
    foreach ($line in Get-Content $file.FullName) {
      $fields = $line -split "`t"
      if ($fields.Count -lt 2) { continue }
      $bytes = 0
      if (-not [int]::TryParse(($fields[1] -replace '[^0-9]', ''), [ref]$bytes)) { continue }
      $measured++
      if ($bytes -gt $worstBytes) {
        $worstBytes = $bytes
        $worstName = $fields[0]
      }
      if ($bytes -gt $StackBudget) { $overBudget += ("{0} = {1} bytes" -f $fields[0], $bytes) }
    }
  }
  if ($overBudget.Count -gt 0) {
    Write-Output "----- loop-task stack budget exceeded (limit $StackBudget bytes) -----"
    $overBudget | ForEach-Object { Write-Output ("  " + $_) }
    $fail++
  } else {
    Write-Output ("  [stack] {0} loop-task frames, worst {1} bytes ({2})" -f $measured, $worstBytes, $worstName)
  }
}

if ($fail -gt 0) {
  Write-Output "DEVICE COMPILE: $fail source(s) FAILED"
  exit 1
}
Write-Output "DEVICE COMPILE ($Target): all sources OK"
exit 0

