# The seed of a test run of the Windows image (plan 52 §5.1): a task of SYSTEM runs this script at each boot. A CD or
# a disk with the file magrathea-seed gives authorized_keys for admin (the keys of the administrators of OpenSSH) and
# an optional setup.ps1. Without such a drive, nothing happens. The result goes to COM1.
function Log([string]$m) {
  try {
    $p = New-Object System.IO.Ports.SerialPort "COM1", 115200
    $p.Open(); $p.WriteLine("magrathea-seed: $m"); $p.Close()
  } catch { }
}

foreach ($i in 1..30) {
  $seed = Get-PSDrive -PSProvider FileSystem | Where-Object { Test-Path "$($_.Root)magrathea-seed" } |
    Select-Object -First 1
  if ($seed) { break }
  Start-Sleep -Seconds 1
}
if (-not $seed) { Log "no seed"; exit 0 }
$root = $seed.Root
try {
  if (Test-Path "${root}authorized_keys") {
    $keys = "$env:ProgramData\ssh\administrators_authorized_keys"
    Copy-Item "${root}authorized_keys" $keys -Force
    # sshd reads the file only when SYSTEM and the administrators alone have access.
    icacls.exe $keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null
  }
  if (Test-Path "${root}setup.ps1") { & "${root}setup.ps1" }
  Restart-Service sshd
  Log "done"
} catch {
  Log "error: $_"
}
