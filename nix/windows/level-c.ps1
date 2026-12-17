# The test of level C on Windows (plan 52 §5.2): the steps that need the desktop of a person. windows-level-c starts
# the Windows VM in a window, copies the binary, this script and the invitation of the owner (C:\dl), and makes two
# shortcuts on the desktop. The owner starts "Magrathea level C" on the desktop; the script asks for an elevated
# PowerShell (UAC), does the commands, asks the owner with message boxes (the mouse: the keyboard of the VM is a US
# keyboard), and writes the report C:\dl\level-c-report.txt. At the end it makes C:\dl\level-c-done; windows-level-c
# copies the report to .cache/windows-test/.
#
# The VM joins the real network of the owner, and the script ends with "Forget network" (the self-revocation). The
# disk of the VM is a copy-on-write layer: it is deleted after the run.

$ErrorActionPreference = "Continue"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath
  exit
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName Microsoft.VisualBasic

$report = "C:\dl\level-c-report.txt"
$mg = "C:\Program Files\Magrathea\magrathea.exe"
$cfg = Get-Content C:\dl\level-c.txt -Raw | ConvertFrom-StringData
$script:failed = $false

function Say([string]$text) {
  $line = "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss')) $text"
  Write-Host $line
  Add-Content -Path $report -Value $line
}
function Pass([string]$text) { Say "PASS: $text" }
function Fail([string]$text) { Say "FAIL: $text"; $script:failed = $true }
function Skip([string]$text) { Say "SKIP: $text" }
function Step([string]$text) { Write-Host ""; Add-Content -Path $report -Value ""; Say "=== $text ===" }
# Ask: yes or no from the owner (a message box); a "no" asks for a note.
function Ask([string]$question) {
  $a = [System.Windows.Forms.MessageBox]::Show($question, "Magrathea level C", "YesNo", "Question")
  if ($a -eq "Yes") { Pass $question; return $true }
  $note = [Microsoft.VisualBasic.Interaction]::InputBox("What did you see?", "Magrathea level C", "")
  Fail "$question (the owner: $note)"
  return $false
}
# Wait-Owner: the owner does something, then clicks OK.
function Wait-Owner([string]$text) {
  Say $text
  [System.Windows.Forms.MessageBox]::Show("$text`n`nClick OK when done.", "Magrathea level C", "OK", "Information") | Out-Null
}
function Wait-For([int]$seconds, [scriptblock]$ok) {
  for ($i = 0; $i -lt $seconds; $i++) {
    if (& $ok) { return $true }
    Start-Sleep -Seconds 1
  }
  return $false
}
function Status { & $mg status 2>&1 | Out-String }
function Joined { (Status) -match ", state active" }
function NebulaRuns { (Status) -match "Nebula:\s+running" }
function TrayRuns {
  @(Get-CimInstance Win32_Process -Filter "Name='magrathea.exe'" | Where-Object { $_.CommandLine -match "\stray(\s|$)" }).Count -gt 0
}

try {
  Say "level C: $(& C:\dl\magrathea.exe version) on $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"

  Step "1. The installation"
  & C:\dl\magrathea.exe install
  if ($LASTEXITCODE -eq 0) { Pass "magrathea install" } else { Fail "magrathea install"; exit 1 }
  if (Wait-For 60 { (Get-Service MagratheaAgent).Status -eq "Running" -and (Test-Path \\.\pipe\magrathea-agent) }) {
    Pass "the service MagratheaAgent and its pipe"
  } else { Fail "the service MagratheaAgent or its pipe"; exit 1 }

  Step "2. The tray before the join"
  Wait-Owner "Double-click 'Magrathea tray' on the desktop (it starts the tray without elevation)."
  if (Wait-For 15 { TrayRuns }) { Pass "magrathea tray runs" } else { Fail "magrathea tray does not run" }
  if (Wait-For 10 { Test-Path "$env:LOCALAPPDATA\magrathea\tray.log" }) {
    Pass "the tray closed its console and writes tray.log"
  } else { Fail "no $env:LOCALAPPDATA\magrathea\tray.log" }
  Ask "An icon of Magrathea is in the notification area of the taskbar (maybe behind the arrow ^)?" | Out-Null
  Ask ("A right click on the icon shows 'This user may not use Magrathea on this computer: only the user who " +
    "joined and an administrator ...' and 'Quit the tray'?") | Out-Null

  Step "3. The join (in this terminal as administrator)"
  $invite = (Get-Content C:\dl\invite.txt -Raw).Trim()
  & $mg join -yes -name $cfg.name $invite
  if ($LASTEXITCODE -eq 0) { Pass "magrathea join" } else { Fail "magrathea join"; exit 1 }
  if (Wait-For 120 { Joined }) { Pass "the device is joined" } else { Fail "the device is not joined"; Status; exit 1 }
  if (Wait-For 60 { NebulaRuns }) { Pass "Nebula runs" } else { Fail "Nebula does not run"; Status }

  Step "4. The tray after the join"
  Ask "Some seconds later, the icon shows 'connected', and its tooltip names the network?" | Out-Null
  Ask ("A right click shows the state, 'Disconnect', 'Reconnect all tunnels', 'Open Magrathea', 'Log in', " +
    "'Add a device...', 'Desktop settings...', 'Forget network...' and 'Quit the tray', and no 'Exit node'?") | Out-Null
  Wait-Owner "Click the icon (a left click)."
  Ask "The web GUI of Magrathea opened in the browser?" | Out-Null

  Step "5. The keys"
  $kp = Get-ChildItem C:\ProgramData\Magrathea -Recurse -Filter key-protection -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if ($kp -and (Get-Content $kp.FullName -Raw).Trim() -eq "dpapi") { Pass "key-protection is dpapi" } else {
    Fail "key-protection: $($kp.FullName)"
  }
  $blob = Get-ChildItem C:\ProgramData\Magrathea -Recurse -Filter agent-key.dpapi -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if ($blob) {
    $acl = icacls $blob.FullName | Out-String
    if ($acl -match "BUILTIN\\Users|Everyone|Authenticated Users") { Fail "the ACL of agent-key.dpapi: $acl" } else {
      Pass "agent-key.dpapi: no access for the users"
    }
  } else { Fail "no agent-key.dpapi" }

  Step "6. Disconnect and connect"
  Wait-Owner "Click 'Disconnect' in the menu of the icon."
  if (Wait-For 30 { -not (NebulaRuns) }) { Pass "disconnect through the tray" } else { Fail "Nebula still runs after Disconnect" }
  Ask "The icon shows 'disconnected', and the menu has 'Connect' instead of 'Disconnect'?" | Out-Null
  Wait-Owner "Click 'Connect' in the menu of the icon."
  if (Wait-For 60 { NebulaRuns }) { Pass "connect through the tray" } else { Fail "Nebula does not run after Connect" }

  Step "7. The overlay network"
  if ($cfg.peer) {
    if (Wait-For 20 { Resolve-DnsName -Type A $cfg.peer -ErrorAction SilentlyContinue }) {
      Pass "$($cfg.peer) resolves (the NRPT rule)"
    } else { Fail "$($cfg.peer) does not resolve"; Say (Get-DnsClientNrptRule | Format-List | Out-String) }
    $ping = ping.exe -n 3 $cfg.peer | Out-String
    if ($ping -match "TTL=") { Pass "ping $($cfg.peer)" } else { Fail "ping $($cfg.peer): $ping" }
  } else { Skip "the ping of another device (no name given)" }

  Step "8. The notifications"
  Say "The network card of the VM goes off for 90 seconds (the tray notifies after one minute without a server node)."
  Disable-NetAdapter -Name Ethernet -Confirm:$false
  Start-Sleep -Seconds 90
  Ask "A notification 'Magrathea: connection lost' came?" | Out-Null
  Enable-NetAdapter -Name Ethernet -Confirm:$false
  Say "the network card is on again; waiting up to 90 seconds"
  Start-Sleep -Seconds 30
  Ask "A notification says that the connection is back ('connected again')?" | Out-Null
  Wait-Owner "Click a notification of Magrathea (or its entry in the notification center)."
  Ask "Its page opened in the browser?" | Out-Null

  Step "9. Forget network (through the tray)"
  Wait-Owner "Click 'Forget network...' in the menu of the icon, and confirm with the name of the network in the browser."
  if (Wait-For 120 { -not (Joined) }) { Pass "the device left the network" } else { Fail "the device is still joined"; Status }
  Ask "The menu of the icon again says that this user may not use Magrathea on this computer?" | Out-Null

  Step "10. The autostart"
  Wait-Owner "Click 'Quit the tray' in the menu of the icon."
  if (Wait-For 15 { -not (TrayRuns) }) { Pass "the tray stopped" } else { Fail "the tray still runs" }
  & $mg tray -install-autostart
  $run = (Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -ErrorAction SilentlyContinue).Magrathea
  if ($run -match "magrathea.exe`" tray") { Pass "the autostart: $run" } else { Fail "the autostart: $run" }
} finally {
  if ($script:failed) { Say "RESULT: FAIL" } else { Say "RESULT: PASS" }
  New-Item -ItemType File -Force C:\dl\level-c-done | Out-Null
  Say "Done. Go back to the terminal of windows-level-c."
}
