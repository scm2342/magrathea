# The configuration of the Windows test image (plan 52 §5.1, ADR-0082). autounattend.xml runs this script once at the
# first logon of admin, with the drive of the build CD as the argument. It reports each step on COM1 (the serial log
# of the build), and it stops the VM at the end: the build then takes the disk.
param([string]$Src = "D:")
$ErrorActionPreference = "Stop"

function Log([string]$m) {
  try {
    $p = New-Object System.IO.Ports.SerialPort "COM1", 115200
    $p.Open(); $p.WriteLine("magrathea-setup: $m"); $p.Close()
  } catch { }
}

try {
  Log "start $(Get-Date -Format o) $([Environment]::OSVersion.VersionString)"

  # OpenSSH Server: the MSI of Win32-OpenSSH (the ISO has no OpenSSH payload, and the build has no network).
  $msi = Get-ChildItem "$Src\" -Filter "OpenSSH-*.msi" | Select-Object -First 1
  $r = Start-Process msiexec.exe -ArgumentList "/i", $msi.FullName, "/qn", "/norestart" -Wait -PassThru
  if ($r.ExitCode -ne 0) { throw "msiexec: exit $($r.ExitCode)" }
  Set-Service sshd -StartupType Automatic
  New-Item -Path "HKLM:\SOFTWARE\OpenSSH" -Force | Out-Null
  New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell -PropertyType String -Force `
    -Value "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Out-Null
  if (-not (Get-NetFirewallRule -Name "magrathea-test-sshd" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name "magrathea-test-sshd" -DisplayName "OpenSSH Server (test image)" -Direction Inbound `
      -Protocol TCP -LocalPort 22 -Action Allow -Profile Any | Out-Null
  }
  Log "openssh installed"

  # The seed of a test run (as the rc.local of the BSD images): at each boot a task of SYSTEM reads a CD or a disk with
  # the file magrathea-seed (authorized_keys for admin, and an optional setup.ps1). The image has no key.
  $dir = "$env:SystemDrive\Magrathea-Test"
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  Copy-Item "$Src\seed.ps1" "$dir\seed.ps1" -Force
  $action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$dir\seed.ps1`""
  $trigger = New-ScheduledTaskTrigger -AtStartup
  Register-ScheduledTask -TaskName "magrathea-test-seed" -Action $action -Trigger $trigger -User "SYSTEM" `
    -RunLevel Highest -Force | Out-Null
  Log "seed task registered"

  # No updates, no sample submission, no sleep. The real-time protection of Defender stays on (plan 52 §5.1).
  Set-Service wuauserv -StartupType Disabled
  Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
  New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Force | Out-Null
  New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name NoAutoUpdate `
    -PropertyType DWord -Value 1 -Force | Out-Null
  Set-MpPreference -SubmitSamplesConsent 2 -MAPSReporting 0
  powercfg /change standby-timeout-ac 0
  powercfg /change monitor-timeout-ac 0
  powercfg /hibernate off
  Log "updates, sample submission and sleep off"

  # The facts for the spike report.
  $tpm = Get-Tpm
  Log "tpm present=$($tpm.TpmPresent) ready=$($tpm.TpmReady)"
  Log "secureboot=$(Confirm-SecureBootUEFI)"
  Log "edition=$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID)"
  Log "done"
} catch {
  Log "error: $_"
}
Stop-Computer -Force
