# The spike ca-trust on Windows (plan 60 step a, §5.1; plans/spikes/ca-trust.md; windows-run catrust): do Schannel,
# curl.exe, Edge and the chain engine for code signing enforce the limits of a root CA? The program spikes/catrust
# makes the PKI in the VM and serves the leaves; catrust.ps1 tries each case and prints the table.
{
  writeText,
  buildGoModule,
}:
let
  catrust =
    (buildGoModule {
      pname = "catrust";
      version = "0";
      src = ../../spikes/catrust;
      vendorHash = null;
      ldflags = [
        "-s"
        "-w"
      ];
      dontStrip = true;
      doCheck = false;
    }).overrideAttrs
      (old: {
        env = old.env // {
          GOOS = "windows";
          GOARCH = "amd64";
          CGO_ENABLED = "0";
        };
      });
in
writeText "windows-test-catrust" ''
  exe=$(echo ${catrust}/bin/windows_amd64/catrust.exe)
  win 'New-Item -ItemType Directory -Force C:\catrust | Out-Null' < /dev/null
  win_copy "$exe" 'C:/catrust/catrust.exe' < /dev/null
  win_copy ${./catrust.ps1} 'C:/catrust/catrust.ps1' < /dev/null
  # No added address: on the DHCP adapter of the VM it turns DHCP off, and SSH stops. The IP cases use the address of
  # the adapter (inside) and 127.0.0.1 (outside); net.ps1 keeps them for catrust.ps1.
  win '$a = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.PrefixOrigin -eq "Dhcp" } | Select-Object -First 1
    "`$env:CATRUST_OVERLAY = `"$($a.IPAddress)/32`"", "`$env:CATRUST_IN_IP = `"$($a.IPAddress)`"",
      "`$env:CATRUST_OUT_IP = `"127.0.0.1`"" | Set-Content C:\catrust\net.ps1
    . C:\catrust\net.ps1
    Get-Content C:\catrust\net.ps1
    C:\catrust\catrust.exe gen C:\catrust\pki
    Import-Certificate -FilePath C:\catrust\pki\root.der -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Add-Content C:\Windows\System32\drivers\etc\hosts "`r`n127.0.0.1 web.acme.internal evil.example.com"
    New-NetFirewallRule -DisplayName catrust -Direction Inbound -Program C:\catrust\catrust.exe -Action Allow | Out-Null
    schtasks.exe /create /tn catrust /sc once /st 23:59 /ru SYSTEM /f /tr "C:\catrust\catrust.exe serve C:\catrust\pki" | Out-Null
    schtasks.exe /run /tn catrust | Out-Null
    # The diagnosis: a root without name limits (pki-plain), the same leaves on the ports plus 100.
    $env:CATRUST_PLAIN = "1"
    C:\catrust\catrust.exe gen C:\catrust\pki-plain
    Remove-Item Env:CATRUST_PLAIN
    Import-Certificate -FilePath C:\catrust\pki-plain\root.der -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    schtasks.exe /create /tn catrust-plain /sc once /st 23:59 /ru SYSTEM /f /tr "C:\catrust\catrust.exe serve C:\catrust\pki-plain 100" | Out-Null
    schtasks.exe /run /tn catrust-plain | Out-Null
    Start-Sleep 5
    Get-NetTCPConnection -State Listen -LocalPort 8441,8448,8542 | Format-Table -AutoSize | Out-String' < /dev/null
  win 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\catrust\catrust.ps1' < /dev/null | tr -d '\r' | tee $out/table.txt
  if grep -q 'CONTROL REFUSED' $out/table.txt; then
    echo failed > $out/status
  else
    echo passed > $out/status
  fi
''
