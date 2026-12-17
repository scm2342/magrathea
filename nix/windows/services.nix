# The services of Windows (plan 52 steps d to i, windows-run services): magrathea install (twice: an update), the
# services MagratheaAgent (NT SERVICE\MagratheaAgent) and Magrathea (LocalSystem), the rights of the folders, the agent
# pipe for an elevated admin and not for the account user before the join; the DPAPI blobs of the device keys; the
# autostart of the tray; Nebula of the service with a configuration in state\current (a lighthouse on the build host,
# as the spike): the adapter Magrathea, a ping, the control pipe, the stop through the switch (the file disconnected)
# and the start again; a start again after a crash of the agent (the same blobs), the stop of the SCM, and magrathea
# uninstall -purge.
{
  writeText,
  callPackage,
  unzip,
  nebula,
  magrathea,
  magratheaWindows,
}:
let
  wintun = callPackage ./wintun.nix { };
in
writeText "windows-test-services" ''
  ${unzip}/bin/unzip -q ${wintun}
  win 'New-Item -ItemType Directory -Force C:\dl\dist\windows\wintun\bin\amd64 | Out-Null'
  win_copy ${magratheaWindows}/bin/windows_amd64/magrathea.exe 'C:/dl/magrathea.exe'
  win_copy wintun/bin/amd64/wintun.dll 'C:/dl/dist/windows/wintun/bin/amd64/wintun.dll'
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
  echo "== the device keys: the agent made two DPAPI blobs (plan 52 step g)"
  keyhashes='foreach ($f in "agent-key.dpapi", "nebula-key.dpapi") {
      $p = "C:\ProgramData\Magrathea\state\$f"
      if (-not (Test-Path $p)) { "no $f"; exit 1 }
      "$f " + (Get-FileHash $p).Hash }'
  win "$keyhashes" < /dev/null 2>&1 | tr -d '\r' | tee $out/keys.txt
  win 'foreach ($f in "agent-key.dpapi", "nebula-key.dpapi") {
      $a = (Get-Acl "C:\ProgramData\Magrathea\state\$f").Sddl; "$f $a"
      if ($a -match ";;;(BU|AU|WD|IU)\)") { "the users can read $f"; exit 1 } }
    $k = Get-Content C:\ProgramData\Magrathea\state\key-protection; "key-protection: $k"
    if ($k -ne "dpapi") { exit 1 }' < /dev/null 2>&1 | tee $out/keys-acl.txt
  echo "== the autostart of the tray: the value Magrathea of the Run key of the user (plan 52 step i)"
  as_user "$exe tray -install-autostart -browser=default
    (Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run).Magrathea" < /dev/null 2>&1 |
    tr -d '\r' | tee $out/autostart.txt
  grep -qF '"C:\Program Files\Magrathea\magrathea.exe" tray -browser=default' $out/autostart.txt
  as_user "$exe tray -remove-autostart
    if ((Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run).Magrathea) { exit 1 }
    $exe tray -remove-autostart" < /dev/null 2>&1 | tee -a $out/autostart.txt
  grep -q 'No autostart entry of the tray' $out/autostart.txt
  ${nebula}/bin/nebula-cert ca -name services -duration 24h
  ${nebula}/bin/nebula-cert sign -name lighthouse -networks 10.99.0.1/24
  ${nebula}/bin/nebula-cert sign -name win -networks 10.99.0.2/24
  fw='firewall: {outbound: [{port: any, proto: any, host: any}], inbound: [{port: any, proto: any, host: any}]}'
  # A free UDP port of the build host for the lighthouse (as the spike).
  port=$((20000 + RANDOM % 20000))
  for _ in $(seq 20); do
    cat > lh.yml <<EOF
  pki: {ca: $PWD/ca.crt, cert: $PWD/lighthouse.crt, key: $PWD/lighthouse.key}
  lighthouse: {am_lighthouse: true}
  listen: {host: 0.0.0.0, port: $port}
  tun: {disabled: true}
  logging: {level: info}
  $fw
  EOF
    ${magrathea}/bin/magrathea nebula -config lh.yml > lh.log 2>&1 &
    lh=$!
    sleep 2
    if kill -0 $lh 2>/dev/null && ! grep -q "Failed to open udp listener" lh.log; then break; fi
    kill $lh 2>/dev/null || true
    wait $lh 2>/dev/null || true
    port=$((port + 1))
  done
  cur='C:\ProgramData\Magrathea\state\current'
  agentsid=$(win '(New-Object System.Security.Principal.NTAccount("NT SERVICE\MagratheaAgent")).Translate([System.Security.Principal.SecurityIdentifier]).Value' < /dev/null | tr -d '\r')
  cat > nebula.yml <<EOF
  pki: {ca: '$cur\ca.crt', cert: '$cur\host.crt', key: '$cur\host.key'}
  static_host_map: {"10.99.0.1": ["10.0.2.2:$port"]}
  lighthouse: {hosts: ["10.99.0.1"]}
  listen: {host: 0.0.0.0, port: 0}
  tun: {dev: Magrathea}
  local_api: {control: {socket: '\\\\.\pipe\ProtectedPrefix\Administrators\magrathea-nebula', group: '$agentsid'}}
  logging: {level: info}
  $fw
  EOF
  cp win.crt host.crt; cp win.key host.key
  # The overlay DNS of the zone: without the agent on port 53 (not joined) the keeper must not set the NRPT rule.
  echo '{"mode":"split","zone":"corp.internal","addresses":["10.99.0.2"]}' > dns.json
  for f in ca.crt host.crt host.key nebula.yml dns.json; do win_copy $f "C:/dl/$f"; done
  # The configuration as a generation of the store of Windows: the folder current with .target (the agent writes it so).
  win "New-Item -ItemType Directory -Force $cur | Out-Null
    foreach (\$f in 'ca.crt', 'host.crt', 'host.key', 'nebula.yml', 'dns.json') { Copy-Item C:\\dl\\\$f $cur }
    Set-Content -NoNewline -Path $cur\\.target -Value generations/1" < /dev/null
  ping_ok() {
    for _ in $(seq 30); do
      # Windows PowerShell 5.1: ping.exe also ends with 0 on "unreachable", so check TTL=.
      if win 'if ((ping.exe -n 1 -w 2000 10.99.0.1) -match "TTL=") { exit 0 } else { exit 1 }' < /dev/null; then
        return 0
      fi
      sleep 2
    done
    return 1
  }
  ping_ok || { win 'Get-Content -Tail 40 C:\ProgramData\Magrathea\log\service.log' < /dev/null; tail -n 20 lh.log; exit 1; }
  win 'Get-NetAdapter -Name Magrathea | Format-List Name, InterfaceDescription, Status
    [System.IO.Directory]::GetFiles("\\.\pipe\") | Select-String magrathea' < /dev/null 2>&1 | tee $out/nebula.txt
  grep -q 'ProtectedPrefix\\Administrators\\magrathea-nebula' $out/nebula.txt
  echo "== the overlay DNS: no NRPT rule while the agent does not hold port 53"
  win 'Start-Sleep 6; Get-Content C:\ProgramData\Magrathea\run\dns-status.json
    if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6D616772-6174-6865-6120-4E5250540001}") { "a rule"; exit 1 }' \
    < /dev/null 2>&1 | tee $out/dns.txt
  grep -q 'does not listen' $out/dns.txt
  echo "== the account user opens the control pipe of Nebula: refused"
  as_user '$c = New-Object System.IO.Pipes.NamedPipeClientStream(".", "ProtectedPrefix\Administrators\magrathea-nebula", "InOut")
    try { $c.Connect(5000); "connected" } catch { $_.Exception.Message }' < /dev/null 2>&1 | tee $out/nebula-pipe-user.txt || true
  grep -qi 'denied' $out/nebula-pipe-user.txt
  echo "== disconnected: the service stops Nebula through its input"
  win 'New-Item -ItemType File -Force C:\ProgramData\Magrathea\state\disconnected | Out-Null
    for ($i = 0; $i -lt 30; $i++) {
      Start-Sleep 1
      if (-not (Get-NetAdapter -Name Magrathea -ErrorAction SilentlyContinue)) { "the adapter is gone"; break }
    }
    Get-Content -Tail 15 C:\ProgramData\Magrathea\log\service.log
    if (Get-NetAdapter -Name Magrathea -ErrorAction SilentlyContinue) { exit 1 }' < /dev/null 2>&1 | tee $out/disconnect.txt
  grep -q 'Goodbye' $out/disconnect.txt
  if grep -q 'did not stop: kill' $out/disconnect.txt; then echo "Nebula did not stop through its input"; exit 1; fi
  echo "== connected again"
  win 'Remove-Item C:\ProgramData\Magrathea\state\disconnected' < /dev/null
  ping_ok
  echo "== a crash of the agent: the SCM starts it again"
  win '$p = (Get-CimInstance Win32_Service | Where-Object Name -eq MagratheaAgent).ProcessId; "pid $p"; Stop-Process -Id $p -Force
    for ($i = 0; $i -lt 30; $i++) {
      Start-Sleep 1
      $n = (Get-CimInstance Win32_Service | Where-Object Name -eq MagratheaAgent).ProcessId
      if ($n -and $n -ne $p -and (Get-Service MagratheaAgent).Status -eq "Running") { "again as pid $n"; exit 0 }
    }
    exit 1' < /dev/null 2>&1 | tee $out/restart.txt
  echo "== the same wrapping keys after the start again"
  win "$keyhashes" < /dev/null 2>&1 | tr -d '\r' | tee $out/keys-again.txt
  cmp $out/keys.txt $out/keys-again.txt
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
