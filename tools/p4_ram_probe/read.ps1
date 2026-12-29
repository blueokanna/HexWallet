param([Parameter(Mandatory)][string]$Port, [switch]$SecureElementOnly,
      [switch]$ButtonsOnly, [ValidateRange(1,300)][int]$Seconds = 30)
$ErrorActionPreference = 'Stop'
if ($SecureElementOnly -and $ButtonsOnly) { throw 'Select a single SRAM probe mode.' }
$serial = [IO.Ports.SerialPort]::new($Port, 115200)
try {
  $serial.WriteTimeout = 500
  $serial.Open()
  if ($ButtonsOnly) {
    $serial.ReadTimeout = 500
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $seen = $false
    $serial.Write('k')
    while ($elapsed.Elapsed.TotalSeconds -lt $Seconds) {
      try { $line = $serial.ReadLine().TrimEnd() }
      catch [TimeoutException] {
        if (!$seen) { $serial.Write('k') }
        continue
      }
      if ($line -match '^KEYS GPIO30/31/32/33/35 pressed=[01]{5}$') {
        $seen = $true
        Write-Output $line
      }
    }
    if (!$seen) { throw 'No button samples. Reload the SRAM probe before changing modes.' }
    return
  }
  $deadline = [DateTime]::UtcNow.AddSeconds(6)
  $answer = ''
  do {
    if ($SecureElementOnly) { $serial.Write('s') } else { $serial.Write('?') }
    Start-Sleep -Milliseconds 300
    $answer += $serial.ReadExisting()
    $start = $answer.IndexOf("HEXWALLET RAM PROBE`r`n")
    $end = $answer.IndexOf("END RAM PROBE`r`n")
    if ($start -ge 0 -and $end -gt $start) {
      Write-Output $answer.Substring($start, $end - $start + 13)
      return
    }
    if ($answer.Length -gt 4096) { throw 'Unexpected data on the probe port' }
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "No complete SRAM probe report on $Port"
} finally {
  $serial.Dispose()
}
