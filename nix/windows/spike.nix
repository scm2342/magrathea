# The spike windows-vm (plan 52 step b, plans/spikes/windows-vm.md; windows-run spike): SSH into the image, then
# Nebula with wintun. The lighthouse runs on the build host with tun.disabled (Nebula then answers pings itself);
# Windows runs `magrathea nebula` as SYSTEM (wintun needs the rights of an administrator) and pings the lighthouse
# through the tunnel. Level B (plan 52 §5.2) replaces the lighthouse with a network of NixOS VMs.
{
  writeText,
  fetchurl,
  unzip,
  nebula,
  magrathea,
  magratheaWindows,
}:
let
  wintun = fetchurl {
    url = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    sha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
  };
in
writeText "windows-test-spike" ''
  set -x
  win 'cmd /c ver; whoami; (Get-Tpm).TpmReady; Confirm-SecureBootUEFI; (Get-NetAdapter).Name' | tee $out/facts.txt

  # The certificates of a test network (nebula-cert of the build host).
  ${nebula}/bin/nebula-cert ca -name spike -duration 24h
  ${nebula}/bin/nebula-cert sign -name lighthouse -networks 10.99.0.1/24
  ${nebula}/bin/nebula-cert sign -name win -networks 10.99.0.2/24
  fw='firewall: {outbound: [{port: any, proto: any, host: any}], inbound: [{port: any, proto: any, host: any}]}'
  # The UDP port of the lighthouse: a free port of the host (4242 can be the Nebula of the host). A port that another
  # process holds gives "Failed to open udp listener"; then the next port.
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
  echo "the lighthouse listens on UDP $port"
  cat > win.yml <<EOF
  pki: {ca: 'C:\mg\ca.crt', cert: 'C:\mg\win.crt', key: 'C:\mg\win.key'}
  static_host_map: {"10.99.0.1": ["10.0.2.2:$port"]}
  lighthouse: {hosts: ["10.99.0.1"]}
  listen: {host: 0.0.0.0, port: 0}
  tun: {dev: Magrathea}
  logging: {level: info}
  $fw
  EOF

  ${unzip}/bin/unzip -q ${wintun}
  exe=${magratheaWindows}/bin/windows_amd64/magrathea.exe
  win 'New-Item -ItemType Directory -Force C:\mg\dist\windows\wintun\bin\amd64 | Out-Null'
  win_copy "$exe" 'C:/mg/magrathea.exe'
  win_copy wintun/bin/amd64/wintun.dll 'C:/mg/dist/windows/wintun/bin/amd64/wintun.dll'
  for f in ca.crt win.crt win.key win.yml; do win_copy $f "C:/mg/$f"; done
  win '$a = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c C:\mg\magrathea.exe nebula -config C:\mg\win.yml > C:\mg\nebula.log 2>&1";
    Register-ScheduledTask -TaskName nebula -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null;
    Start-ScheduledTask -TaskName nebula'

  ok=0
  for i in $(seq 30); do
    # Windows PowerShell 5.1: no -TargetName; ping.exe also ends with 0 on "unreachable", so check TTL=.
    if win 'if ((ping.exe -n 1 -w 2000 10.99.0.1) -match "TTL=") { exit 0 } else { exit 1 }'; then
      ok=1; break
    fi
    sleep 2
  done
  win 'Get-NetAdapter -Name Magrathea | Format-List Name,InterfaceDescription,Status; Get-NetIPAddress -InterfaceAlias Magrathea -AddressFamily IPv4 | Format-List IPAddress;
    ping.exe -n 3 10.99.0.1; Get-Content C:\mg\nebula.log -Tail 30' | tee $out/nebula.txt || true
  echo "===== lighthouse ====="; tail -n 20 lh.log
  if [ $ok = 1 ]; then echo passed > $out/status; else echo failed > $out/status; fi
  cat $out/status
''
