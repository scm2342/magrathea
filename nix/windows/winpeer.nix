# The spike winpeer (plan 52 step c, plans/spikes/windows-peer.md; windows-run winpeer): a service as a virtual account
# (NT SERVICE\WinPeer, as the agent of question 417) serves AF_UNIX sockets and a named pipe; clients of an elevated
# admin and of the normal account "user" connect. The report says which way gives the user of a peer.
{
  writeText,
  buildGoModule,
}:
let
  # GOOS through overrideAttrs, as magratheaWindows: buildGoModule sets its own env.
  winpeer =
    (buildGoModule {
      pname = "winpeer";
      version = "0";
      src = ../../spikes/winpeer;
      vendorHash = "sha256-XtgS5edFa3GM7VV1WVJ9CubqU/6IMdirCQbqZKrtdbc=";
      subPackages = [ "." ];
      # The strip of the fixup (binutils) breaks a PE file with symbols: Windows refuses it.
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
writeText "windows-test-winpeer" ''
  exe=$(echo ${winpeer}/bin/windows_amd64/winpeer.exe)
  win 'New-Item -ItemType Directory -Force C:\winpeer | Out-Null'
  win_copy "$exe" 'C:/winpeer/winpeer.exe'
  # The service as a virtual account; it may write its log into C:\winpeer, and user may run the client.
  win 'sc.exe create WinPeer binPath= "C:\winpeer\winpeer.exe service" obj= "NT SERVICE\WinPeer" start= demand
    icacls C:\winpeer /grant "NT SERVICE\WinPeer:(OI)(CI)M" | Out-Null
    icacls C:\winpeer /grant "user:(OI)(CI)RX" | Out-Null
    sc.exe start WinPeer | Out-Null
    Start-Sleep 3
    Get-Content C:\winpeer\log.txt' < /dev/null | tee $out/server.txt
  # SSH for the account user with the key of this run (only in this test VM).
  win_copy key.pub 'C:/ProgramData/ssh/user_keys'
  win '"`r`nMatch User user`r`n  AuthorizedKeysFile __PROGRAMDATA__/ssh/user_keys`r`n" | Add-Content C:\ProgramData\ssh\sshd_config
    icacls C:\ProgramData\ssh\user_keys /inheritance:r /grant SYSTEM:F /grant Administrators:F | Out-Null
    Restart-Service sshd' < /dev/null
  as_user() { ssh -p 2222 "''${SSH_OPTS[@]}" user@127.0.0.1 "$@"; }
  for c in 'client unix C:\winpeer\admin.sock' 'client unix C:\winpeer\user.sock' 'client pipe'; do
    echo "== admin (elevated): $c"
    win "C:\\winpeer\\winpeer.exe $c" < /dev/null 2>&1 || true
    echo "== user: $c"
    as_user "C:\\winpeer\\winpeer.exe $c" < /dev/null 2>&1 || true
  done | tee $out/clients.txt
  echo "== the log of the service"
  win 'Get-Content C:\winpeer\log.txt' < /dev/null | tee $out/log.txt
  echo passed > $out/status
''
