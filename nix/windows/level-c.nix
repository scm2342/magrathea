# Level C of Windows (plan 52 §5.2): the guided test on the desktop of the Windows VM. windows-level-c runs it through
# run.sh outside the Nix sandbox, with a window (WIN_DISPLAY) and a tablet for the mouse. It asks the owner in this
# terminal for an invitation of the real network and the name of a peer, copies the binary, wintun.dll, level-c.ps1
# and the invitation to C:\dl, makes the shortcuts on the desktop, tries the logon of admin through the QEMU monitor,
# and waits until the owner completed level-c.ps1. Then it copies the report to $out. Not in the Nix sandbox: it needs
# a person.
{
  writeText,
  callPackage,
  unzip,
  magratheaWindows,
}:
let
  wintun = callPackage ./wintun.nix { };
in
writeText "windows-test-level-c" ''
  ask_owner() { printf '%s ' "$1" >/dev/tty; read -r REPLY </dev/tty || REPLY=; }
  echo "level C: make an invitation for the VM in your network, for example:"
  echo "  magrathea admin token create -user <you> -out win.mgjoin   (or \"Add a device\" in the web GUI)"
  ask_owner "The invitation (a file, the MGJ1 text or the join link):"
  if [ -f "$REPLY" ]; then cp "$REPLY" invite.txt; else printf '%s\n' "$REPLY" > invite.txt; fi
  ask_owner "The name of the device (empty: win-level-c):"
  name=''${REPLY:-win-level-c}
  ask_owner "The name of a peer to ping, <device>.<login>.<network>.internal or <node>.<network>.internal, for example laptop.alice.home.internal (empty: no ping):"
  printf 'name=%s\r\npeer=%s\r\n' "$name" "$REPLY" > level-c.txt

  # S-387: the VM joins the real network of the owner. Its passwords are public (the test image), and the WFP bypass of
  # Nebula lets the overlay reach each port: sshd first listens only on the address of the QEMU network (the target of
  # the port forward on 127.0.0.1) and takes no password.
  win '$c = "C:\ProgramData\ssh\sshd_config"
    $t = (Get-Content $c) -notmatch "^(ListenAddress|PasswordAuthentication|KbdInteractiveAuthentication) "
    Set-Content $c (@("ListenAddress 10.0.2.15", "PasswordAuthentication no", "KbdInteractiveAuthentication no") + $t)
    Restart-Service sshd' < /dev/null
  for _ in $(seq 30); do win 'exit 0' < /dev/null 2>/dev/null && break; sleep 2; done
  if win 'if (Get-NetTCPConnection -State Listen -LocalPort 22 | Where-Object LocalAddress -ne "10.0.2.15") { exit 1 }' \
    < /dev/null; then
    echo "level C: sshd listens only on 10.0.2.15, without passwords"
  else
    echo "level C: sshd still listens on another address: stop"; exit 1
  fi
  ${unzip}/bin/unzip -q ${wintun}
  win 'New-Item -ItemType Directory -Force C:\dl\dist\windows\wintun\bin\amd64 | Out-Null' < /dev/null
  win_copy ${magratheaWindows}/bin/windows_amd64/magrathea.exe 'C:/dl/magrathea.exe' < /dev/null
  win_copy wintun/bin/amd64/wintun.dll 'C:/dl/dist/windows/wintun/bin/amd64/wintun.dll' < /dev/null
  win_copy ${./level-c.ps1} 'C:/dl/level-c.ps1' < /dev/null
  win_copy invite.txt 'C:/dl/invite.txt' < /dev/null
  win_copy level-c.txt 'C:/dl/level-c.txt' < /dev/null
  rm -f invite.txt
  # The shortcuts: the script (it asks for the elevation), and the tray without elevation (from Explorer, with its own
  # console: the tray closes it and writes tray.log).
  win '$s = New-Object -ComObject WScript.Shell
    $l = $s.CreateShortcut("C:\Users\Public\Desktop\Magrathea level C.lnk")
    $l.TargetPath = "powershell.exe"
    $l.Arguments = "-NoExit -ExecutionPolicy Bypass -File C:\dl\level-c.ps1"
    $l.Save()
    $l = $s.CreateShortcut("C:\Users\Public\Desktop\Magrathea tray.lnk")
    $l.TargetPath = "C:\Program Files\Magrathea\magrathea.exe"
    $l.Arguments = "tray"
    $l.Save()' < /dev/null

  # The logon of admin: the keys of the password through the QEMU monitor (the VM has a US keyboard).
  keys() { for k in "$@"; do echo "sendkey $k" | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1; sleep 0.15; done; }
  keys spc; sleep 3
  keys shift-m a g r a t h e a minus shift-t e s t minus shift-a d m i n minus 1 ret

  cat <<'EOF'

  level C: the Windows VM is in the window of QEMU.
  1. If Windows shows the logon screen: select admin, and type the password Magrathea-Test-Admin-1
     (a US keyboard: on a German keyboard, type - with the key right of 0).
  2. Double-click "Magrathea level C" on the desktop, and click "Yes" for the elevation.
  3. Do the steps of the script. It asks with message boxes; answer with the mouse.
  This terminal waits until the script is complete (at most 4 hours).
EOF
  end=$(( $(date +%s) + 4 * 3600 ))
  until win 'if (Test-Path C:\dl\level-c-done) { exit 0 } else { exit 1 }' < /dev/null 2>/dev/null; do
    kill -0 "$qemu" 2>/dev/null || {
      echo "level C: the VM stopped; the device can still be in your network: remove it (magrathea admin device remove $name)"
      exit 1
    }
    [ "$(date +%s)" -lt "$end" ] || { echo "level C: no result after 4 hours"; break; }
    sleep 10
  done
  scp -P 2222 "''${SSH_OPTS[@]}" 'admin@127.0.0.1:C:/dl/level-c-report.txt' "$out/level-c-report.txt" < /dev/null ||
    echo "level C: no report"
  # S-387: a failure after the join skips "Forget network" of the script: the device leaves the network here.
  if win '$s = & "C:\Program Files\Magrathea\magrathea.exe" status 2>&1 | Out-String
    if ($s -match ", network (\S+), state ") {
      & "C:\Program Files\Magrathea\magrathea.exe" forget -network $Matches[1]; exit $LASTEXITCODE
    }
    exit 2' < /dev/null; then
    echo "FAIL: the device was still in the network; level C ran Forget network" >> "$out/level-c-report.txt"
  elif [ $? -ne 2 ]; then
    echo "level C: the device can still be in your network: remove it (magrathea admin device remove $name)"
  fi
  ask_owner "Sign out of Windows and sign in again as admin. Is the icon of Magrathea there again (the autostart)? [y/n]"
  case "$REPLY" in
  y | Y | yes) echo "PASS: the autostart after a new sign-in (the owner)" >> "$out/level-c-report.txt" ;;
  *) echo "FAIL: the autostart after a new sign-in (the owner: $REPLY)" >> "$out/level-c-report.txt" ;;
  esac
  cat "$out/level-c-report.txt" 2>/dev/null
  if grep -q 'RESULT: PASS' "$out/level-c-report.txt" 2>/dev/null && ! grep -q 'FAIL:' "$out/level-c-report.txt"; then
    echo passed > $out/status
  fi
''
