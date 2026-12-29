# Exercise the unit-specific startup script without opening a port. The
# script calls this same file as its esptool, with a per-case register map.
$ErrorActionPreference = 'Stop'
if ($args.Count) {
  if ($args[0] -ne '--chip' -or $args[1] -ne 'esp32p4' -or $args[3] -ne 'SIMULATED' -or
      $args[8] -ne '--no-stub' -or !$simulation) { throw 'Unexpected ROM invocation' }
  $op = $args[9]
  $address = $args[10]
  $simulation.log.Add("$op $address $($args[7])")
  switch ($op) {
    'read-mac' {
      if ($simulation.fault -eq 'identity') { 'revision v3.20 e8:f6:0a:ed:68:52' }
      elseif ($simulation.fault -eq 'mac') { 'revision v3.2 e8:f6:0a:ed:68:53' }
      else { 'revision v3.2 e8:f6:0a:ed:68:52' }
    }
    'read-mem' {
      if (!$simulation.reg.ContainsKey($address)) { throw 'Unexpected ROM read' }
      $value = $simulation.reg[$address]
      if ($simulation.fault -eq 'trim' -and $address -eq '0x5012d050') { $value = 0 }
      if ($simulation.fault -eq 'readback' -and $address -eq '0x501151d8') { $value = 0 }
      '{0} = 0x{1:x8}' -f $address, $value
    }
    'write-mem' {
      if (!$simulation.reg.ContainsKey($address) -or $address -eq '0x5012d050') { throw 'Unexpected ROM write' }
      ++$simulation.writes
      if ($simulation.fault -eq 'write') { exit 1 }
      $mask = [Convert]::ToUInt32($args[12], 16)
      $bits = [Convert]::ToUInt32($args[11], 16)
      $simulation.reg[$address] = ($simulation.reg[$address] -band (-bnot $mask)) -bor ($bits -band $mask)
    }
    'flash-id' {
      if ($simulation.fault -eq 'flash') { 'Manufacturer: 00 Device: 007f' }
      elseif ($simulation.fault -eq 'prefix') { 'Manufacturer: ef Device: 40170 Detected flash size: 8MB' }
      else { 'Manufacturer: ef Device: 4017 Detected flash size: 8MB' }
    }
    default { throw "Unexpected ROM command $op" }
  }
  exit 0
}

function Test-StartupGuard([string]$Fault, [int]$Writes, [string]$ErrorPattern) {
  $simulation = @{
    fault = $Fault
    writes = 0
    log = [Collections.Generic.List[string]]::new()
    reg = @{'0x5012d050'=0x2c7282e2; '0x501151d8'=0x40200000; '0x501151dc'=0;
            '0x501151c0'=0; '0x501151c4'=0}
  }
  $failure = ''
  try {
    $null = & "$PSScriptRoot/../../tools/start_p4_board7_usb.ps1" -Port SIMULATED -Esptool $PSCommandPath -StayInBootloader:($Fault -eq 'stay')
  } catch { $failure = $_.Exception.Message }
  if ($simulation.writes -ne $Writes -or $failure -notmatch $ErrorPattern) {
    throw "Unexpected outcome for $Fault ($($simulation.writes) writes) $failure"
  }
  $resets = @($simulation.log | Where-Object { $_ -match 'hard-reset$' })
  if (!$failure) {
    $last = if ($Fault -eq 'stay') { 'no-reset' } else { 'hard-reset' }
    if ($resets.Count -ne [int]($Fault -ne 'stay') -or $simulation.log[-1] -ne "read-mem 0x501151c0 $last" -or
        $simulation.reg['0x501151d8'] -ne 0x40204180 -or $simulation.reg['0x501151dc'] -ne 0x04000000 -or
        $simulation.reg['0x501151c0'] -ne 0x180 -or $simulation.reg['0x501151c4'] -ne 0x66800000) {
      throw 'Unexpected simulated rail configuration or reset order'
    }
  } elseif ($resets.Count) { throw 'Reset after a failed guard' }
}

Test-StartupGuard 'identity' 0 'does not match'
Test-StartupGuard 'mac' 0 'does not match'
Test-StartupGuard 'trim' 0 'calibration word'
Test-StartupGuard 'write' 1 'write-mem failed'
Test-StartupGuard 'readback' 1 'readback differs'
Test-StartupGuard 'flash' 3 'did not respond'
Test-StartupGuard 'prefix' 3 'did not respond'
Test-StartupGuard 'normal' 6 '^$'
Test-StartupGuard 'stay' 6 '^$'
Write-Output 'p4-rom-guards=pass (simulated ROM only)'

function Test-RejectedOptions([string]$Script, [hashtable]$Options, [string]$Pattern) {
  try { & "$PSScriptRoot/../../tools/$Script" @Options }
  catch {
    if ($_.Exception.Message -match $Pattern) { return }
    throw
  }
  throw "Unexpected acceptance of invalid options by $Script"
}
Test-RejectedOptions 'build_p4_board.ps1' @{Ssd1680=$true; ArduinoCli='unused'} 'Specify -FlashSizeMiB'
Test-RejectedOptions 'build_p4_board.ps1' @{FlashSizeMiB=8; ArduinoCli='unused'} 'Select exactly one fitted panel'
Test-RejectedOptions 'build_p4_board.ps1' @{FlashSizeMiB=8; Ssd1680=$true; E029A01N16C355=$true; ArduinoCli='unused'} 'Select exactly one fitted panel'
Test-RejectedOptions 'p4_ram_probe/build.ps1' @{EspTools='unused'; EpdBusyActiveLevel=1} 'Select a panel'
Test-RejectedOptions 'p4_ram_probe/build.ps1' @{EspTools='unused'; Ssd1680=$true; HinkE029A01=$true} 'Select one e-paper profile'
Test-RejectedOptions 'p4_ram_probe/read.ps1' @{Port='SIMULATED'; ButtonsOnly=$true; SecureElementOnly=$true} 'single SRAM probe mode'
Write-Output 'p4-script-options=pass'
