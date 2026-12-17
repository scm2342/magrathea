# The services of Windows (plan 52 step d, windows-run services): magrathea install (twice: an update), the services
# MagratheaAgent (NT SERVICE\MagratheaAgent) and Magrathea (LocalSystem), the rights of the folders, the agent pipe
# for an elevated admin and not for the account user before the join, a start again after a crash of the agent, the
# stop of the SCM, and magrathea uninstall -purge.
{
  writeText,
  fetchurl,
  unzip,
  magratheaWindows,
}:
let
  wintun = fetchurl {
    url = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    sha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
  };
in
writeText "windows-test-services" ''
  ${unzip}/bin/unzip -q ${wintun}
  win 'New-Item -ItemType Directory -Force C:\dl | Out-Null'
  win_copy ${magratheaWindows}/bin/windows_amd64/magrathea.exe 'C:/dl/magrathea.exe'
  win_copy wintun/bin/amd64/wintun.dll 'C:/dl/wintun.dll'
  # SSH for the account user with the key of this run (only in this test VM).
  win_copy key.pub 'C:/ProgramData/ssh/user_keys'
  win '"`r`nMatch User user`r`n  AuthorizedKeysFile __PROGRAMDATA__/ssh/user_keys`r`n" | Add-Content C:\ProgramData\ssh\sshd_config
    icacls C:\ProgramData\ssh\user_keys /inheritance:r /grant SYSTEM:F /grant Administrators:F | Out-Null
    Restart-Service sshd' < /dev/null
  as_user() { ssh -p 2222 "''${SSH_OPTS[@]}" user@127.0.0.1 "$@"; }
  exe="& 'C:\\Program Files\\Magrathea\\magrathea.exe'"

  echo "== install, then install again (an update)"
  win 'C:\dl\magrathea.exe install; if ($LASTEXITCODE) { exit $LASTEXITCODE }
    C:\dl\magrathea.exe install; exit $LASTEXITCODE' < /dev/null 2>&1 | tee $out/install.txt
  echo "== the services"
  win 'Start-Sleep 5; Get-CimInstance Win32_Service | Where-Object Name -like Magrathea* |
      Format-List Name, State, StartMode, StartName, PathName, ProcessId
    sc.exe qsidtype MagratheaAgent; sc.exe qfailure MagratheaAgent
    if ((Get-Service MagratheaAgent).Status -ne "Running" -or (Get-Service Magrathea).Status -ne "Running") { exit 1 }
    if ((Get-CimInstance Win32_Service | Where-Object Name -eq MagratheaAgent).StartName -ne "NT SERVICE\MagratheaAgent") { exit 1 }
    if ((Get-CimInstance Win32_Service | Where-Object Name -eq Magrathea).StartName -ne "LocalSystem") { exit 1 }' \
    < /dev/null 2>&1 | tee $out/services.txt
  echo "== the rights of the folders"
  win 'foreach ($d in "C:\Program Files\Magrathea", "C:\ProgramData\Magrathea", "C:\ProgramData\Magrathea\state",
      "C:\ProgramData\Magrathea\log", "C:\ProgramData\Magrathea\log\agent", "C:\ProgramData\Magrathea\run") {
      "$d"; "  " + (Get-Acl $d).Sddl }
    Get-ChildItem -Recurse C:\ProgramData\Magrathea | Format-Table -AutoSize FullName, Length
    [Environment]::GetEnvironmentVariable("Path", "Machine")
    if (-not ([Environment]::GetEnvironmentVariable("Path", "Machine") -split ";" -contains "C:\Program Files\Magrathea")) { exit 1 }' \
    < /dev/null 2>&1 | tee $out/folders.txt
  echo "== the agent pipe"
  win '[System.IO.Directory]::GetFiles("\\.\pipe\") | Select-String magrathea' < /dev/null | tee $out/pipe.txt
  grep -q 'magrathea-agent' $out/pipe.txt
  echo "== status as the elevated admin"
  win "$exe status; \"exit code: \$LASTEXITCODE\"" < /dev/null 2>&1 | tee $out/status-admin.txt
  grep -q 'not joined yet' $out/status-admin.txt
  echo "== status as the account user (before the join: only administrators)"
  as_user "$exe status; \"exit code: \$LASTEXITCODE\"" < /dev/null 2>&1 | tee $out/status-user.txt || true
  if grep -q 'not joined yet' $out/status-user.txt; then echo "the user can use the agent"; exit 1; fi
  echo "== the account user opens the pipe: the DACL refuses it"
  as_user '$c = New-Object System.IO.Pipes.NamedPipeClientStream(".", "magrathea-agent", "InOut")
    try { $c.Connect(5000); "connected" } catch { $_.Exception.Message }' < /dev/null 2>&1 | tee $out/pipe-user.txt || true
  grep -qi 'denied' $out/pipe-user.txt
  echo "== the account user can not read the state"
  as_user 'Get-ChildItem C:\ProgramData\Magrathea\state; "exit code: $?"' < /dev/null 2>&1 | tee $out/state-user.txt || true
  grep -qi 'denied' $out/state-user.txt
  echo "== a crash of the agent: the SCM starts it again"
  win '$p = (Get-CimInstance Win32_Service | Where-Object Name -eq MagratheaAgent).ProcessId; "pid $p"; Stop-Process -Id $p -Force
    for ($i = 0; $i -lt 30; $i++) {
      Start-Sleep 1
      $n = (Get-CimInstance Win32_Service | Where-Object Name -eq MagratheaAgent).ProcessId
      if ($n -and $n -ne $p -and (Get-Service MagratheaAgent).Status -eq "Running") { "again as pid $n"; exit 0 }
    }
    exit 1' < /dev/null 2>&1 | tee $out/restart.txt
  echo "== the stop of the SCM"
  win 'Stop-Service MagratheaAgent, Magrathea; Get-Service MagratheaAgent, Magrathea | Format-Table -AutoSize Name, Status
    "-- service.log"; Get-Content -Tail 20 C:\ProgramData\Magrathea\log\service.log
    "-- agent.log"; Get-Content -Tail 30 C:\ProgramData\Magrathea\log\agent\agent.log' < /dev/null 2>&1 | tee $out/stop.txt
  grep -q 'magrathea service stopped' $out/stop.txt
  echo "== uninstall -purge"
  win 'C:\dl\magrathea.exe uninstall -purge; if ($LASTEXITCODE) { exit $LASTEXITCODE }
    if (Get-Service MagratheaAgent, Magrathea -ErrorAction SilentlyContinue) { "a service stays"; exit 1 }
    if ((Test-Path "C:\Program Files\Magrathea") -or (Test-Path C:\ProgramData\Magrathea)) { "a folder stays"; exit 1 }
    if ([Environment]::GetEnvironmentVariable("Path", "Machine") -split ";" -contains "C:\Program Files\Magrathea") { exit 1 }' \
    < /dev/null 2>&1 | tee $out/uninstall.txt
  echo passed > $out/status
''
