# Build with the same compiler, crypto objects and flags. Vary only EcdsaCurve.h.
param(
  [ValidatePattern('^[0-9a-fA-F]{7,40}$')][string]$Baseline = 'b930622',
  [ValidateRange(3, 99)][int]$Rounds = 7
)
$ErrorActionPreference = 'Stop'
function Get-VerificationMedian([double[]]$Samples) {
  $sorted = @($Samples | Sort-Object)
  $middle = [int][math]::Floor($sorted.Count / 2)
  if ($sorted.Count % 2) { return $sorted[$middle] }
  return ($sorted[$middle - 1] + $sorted[$middle]) / 2
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $root
try {
  $mbed = git -C build/chain-mbedtls rev-parse HEAD
  if ($LASTEXITCODE -or $mbed -ne 'e185d7fd85499c8ce5ca2a54f5cf8fe7dbe3f8df') { throw 'Expected Mbed TLS 3.6.5' }
  $dir = Join-Path $root 'build/verification-bench'
  New-Item -ItemType Directory -Force $dir | Out-Null
  git archive --format=zip "--output=$dir/base.zip" $Baseline src/EcdsaCurve.h
  if ($LASTEXITCODE) { throw 'Cannot extract baseline header. Check the local Git history.' }
  Expand-Archive "$dir/base.zip" -DestinationPath "$dir/base" -Force
  $baseBlob = git rev-parse "${Baseline}:src/EcdsaCurve.h"
  if ($LASTEXITCODE -or (git hash-object "$dir/base/src/EcdsaCurve.h") -cne $baseBlob) { throw 'Baseline header mismatch' }
  $currentBlob = git -c core.safecrlf=false hash-object src/EcdsaCurve.h
  if ($LASTEXITCODE) { throw 'Cannot hash current header' }
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if (!$vs) { throw 'Visual Studio C++ Build Tools required' }
  $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
  cmd /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($matches[1])" -Value $matches[2] }
  }
  $lib = 'build/chain-native/mbedtls/library/Release/mbedcrypto.lib'
  if (!(Test-Path $lib)) { throw 'Run tests/host/build_chain_native.ps1 first' }
  $flags = @('/nologo','/O2','/std:c++17','/utf-8','/MD','/EHsc','/DNDEBUG','/DHEXWALLET_HOST_TEST=1',
    '/DHEXWALLET_REAL_MBEDTLS=1','/DHEXWALLET_ENABLE_LVGL=0','/DHEXWALLET_BOARD=0',
    '/I.','/Ibuild/chain-mbedtls/include', '/Itests/host', '/Itests/host/mock')
  $common = foreach ($unit in 'CryptoPrimitives','keccak256','local_ripemd160') {
    & cl @flags /c "$unit.cpp" "/Fo$dir/$unit.obj" | Out-Host
    if ($LASTEXITCODE) { throw "Cannot compile $unit" }
    "$dir/$unit.obj"
  }
  foreach ($version in 'base','current') {
    $includes = if ($version -eq 'base') { "/I$dir/base" } else { '/I.' }
    & cl $includes @flags tests/host/verification_bench.cpp "/Fo$dir/$version.obj" "/Fe$dir/$version.exe" @common $lib bcrypt.lib /link /OPT:REF
    if ($LASTEXITCODE) { throw "Cannot build $version verifier" }
  }
  $algorithms = 'secp256k1','P-256','BIP340'
  $fingerprints = @{}
  $results = foreach ($round in 1..$Rounds) {
    $order = if ($round % 2) { 'base','current' } else { 'current','base' }
    foreach ($version in $order) {
      $output = & "$dir/$version.exe"
      if ($LASTEXITCODE -or $output.Count -ne $algorithms.Count) { throw "Verification failed in $version" }
      for ($i = 0; $i -lt $output.Count; ++$i) {
        $algorithm,$count,$us,$hash = $output[$i].Split(',')
        if ($algorithm -cne $algorithms[$i] -or $count -ne '96' -or $hash -cnotmatch '^[0-9a-f]{64}$' -or
            $us -notmatch '^[0-9]+\.[0-9]+$' -or [double]$us -le 0) { throw "Invalid timing record: $($output[$i])" }
        if ($fingerprints.ContainsKey($algorithm) -and $fingerprints[$algorithm] -cne $hash) { throw "Different inputs for $algorithm" }
        $fingerprints[$algorithm] = $hash
        [pscustomobject]@{Round=$round; Version=$version; Algorithm=$algorithm; Checks=$count; Microseconds=$us; InputSHA256=$hash}
      }
    }
  }
  if ((git -c core.safecrlf=false hash-object src/EcdsaCurve.h) -cne $currentBlob) { throw 'Header changed during benchmark' }
  $results | Export-Csv "$dir/results.csv" -NoTypeInformation -Encoding ASCII
  $summary = [ordered]@{
    base_blob=$baseBlob; current_blob=$currentBlob; mbedtls_commit=$mbed
    compiler=(Get-Command cl.exe).FileVersionInfo.FileVersion; flags=$flags
    cpu=(Get-CimInstance Win32_Processor | Select-Object -First 1).Name
    rounds=$Rounds; checks_per_round=96; csv_sha256=(Get-FileHash "$dir/results.csv").Hash.ToLowerInvariant()
    algorithms=[ordered]@{}
  }
  foreach ($algorithm in $algorithms) {
    $stats = [ordered]@{input_sha256=$fingerprints[$algorithm]}
    foreach ($version in 'base','current') {
      $samples = $results | Where-Object { $_.Algorithm -ceq $algorithm -and $_.Version -eq $version }
      $values = @([double[]]$samples.Microseconds | Sort-Object)
      $median = Get-VerificationMedian $values
      $mad = Get-VerificationMedian ($values | ForEach-Object { [math]::Abs($_ - $median) })
      $stats[$version] = [ordered]@{median_us=$median; min_us=$values[0]; max_us=$values[-1]; mad_us=[math]::Round($mad,4)}
      Write-Output "$algorithm, $version median=$median us/verification ($Rounds rounds)"
    }
    $stats['median_time_reduction_pct'] = [math]::Round(100 * (1 - $stats.current.median_us / $stats.base.median_us), 2)
    $summary.algorithms[$algorithm] = $stats
  }
  $summary | ConvertTo-Json -Depth 5 | Set-Content "$dir/summary.json" -Encoding UTF8
} finally { Pop-Location }
