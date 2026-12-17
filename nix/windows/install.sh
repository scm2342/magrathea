# The installation of the Windows test image (plan 52 §5.1, ADR-0082): QEMU installs Windows from the ISO of the owner
# without a person and without a network. windows-image (the devshell) runs it outside the Nix sandbox;
# windowsTests.image runs it in the sandbox (there, the first stage of Setup hung; plans/spikes/windows-vm.md).
#
# Usage: install.sh <output directory>, in an empty work directory. The environment: ISO, OVMF (the FV directory of
# OVMFFull), MSI (the OpenSSH MSI), SRC (the directory with autounattend.xml, setup.ps1, seed.ps1), CPU (the -cpu of
# QEMU), PCORES (pcores.sh); optional SHOTS (a directory for a screenshot each minute) and GDB=1 (QEMU under gdb: the
# backtrace of a crash), STALL (minutes). The PATH has qemu, swtpm, genisoimage, socat (and gdb).
#
# The VM: q35 with OVMF (Secure Boot with the keys of Microsoft) and a TPM 2.0 of swtpm (CRB), an AHCI disk and the
# CDs on USB (Windows has the drivers; no virtio drivers), on the performance cores of a hybrid host. QEMU is 11.1
# (nixos-26.11): QEMU 10.2.4 crashed at random in ahci_pio_transfer and ahci_commit_buf (QEMU issue
# 437). With an NVMe disk, Setup reset at about 77 % of the first stage; with cache=unsafe, the firmware did not find
# the boot files (the spike windows-vm).
set -eu
out=$1

vars=""
for v in OVMF_VARS.ms.fd OVMF_VARS.secboot.fd; do
  if [ -f "$OVMF/$v" ]; then vars=$OVMF/$v; break; fi
done
if [ -z "$vars" ]; then echo "no OVMF variables with the keys of Microsoft in $OVMF"; exit 1; fi
cp "$vars" vars.fd
chmod u+w vars.fd

mkdir -p cd tpm
cp "$SRC/autounattend.xml" "$SRC/setup.ps1" "$SRC/seed.ps1" cd/
cp "$MSI" cd/OpenSSH-Win64.msi
chmod -R u+w cd
genisoimage -quiet -J -r -V SETUP -o setup.iso cd

# A raw disk (sparse): the end converts it to a compressed qcow2.
qemu-img create -q -f raw disk.raw 64G
rm -f serial.log stop-shots
if [ -n "${SHOTS:-}" ]; then
  mkdir -p "$SHOTS"
  (n=0; while [ ! -e stop-shots ]; do sleep 60; n=$((n+1))
     echo "screendump $SHOTS/$(printf %03d $n).png -f png" | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1 || true
   done) &
fi
gdb=()
if [ "${GDB:-}" = 1 ]; then
  gdb=(gdb -q -batch -ex "handle SIGUSR1 SIGUSR2 SIGPIPE nostop noprint pass" -ex run -ex "info registers rip"
    -ex "thread apply all bt 20" --args)
fi

# A new QEMU process (a cold boot) for each boot of Setup: with -no-reboot, a restart of the guest ends QEMU, and the
# loop starts it again with the same disk, UEFI variables and TPM. With one QEMU process for all boots, the warm reset
# at the end of the first stage of Setup hung at random ("Your PC will restart in a few moments", no new boot of the
# firmware; plans/spikes/windows-vm.md). setup.ps1 reports "done" and shuts down at the end.
# The boot loader of the CD asks "Press any key to boot from CD" for about 5 seconds: Enter through the monitor, only
# in the 6 seconds after the firmware starts the CD. A later Enter selects "Cancel" in Setup, and Setup then waits for
# an answer to "Are you sure you want to quit?". At the later boots, the question times out, and the firmware starts
# Windows from the disk.
# The firmware can need more than a minute on a busy host: wait up to 10 minutes, and no Enter without the line.
(for _ in $(seq 6000); do
   if grep -aq "BdsDxe: starting" serial.log 2>/dev/null; then
     for _ in $(seq 12); do echo "sendkey ret" | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1; sleep 0.5; done
     break
   fi
   sleep 0.1
 done) &
# On a host with performance and efficiency cores (Intel hybrid), the VM runs only on the performance cores: when the
# threads of the vCPUs moved between the two kinds, Windows Setup crashed at random (the spike windows-vm).
# shellcheck source=pcores.sh
source "$PCORES"
start=$(date +%s)
# The progress in the log (in the Nix sandbox the log is the only output): each boot of the firmware, the lines of
# setup.ps1, and each minute the size of the disk.
touch serial.log
tail -F serial.log 2>/dev/null > >(sed -u 's/\r//' | grep -a --line-buffered -E "BdsDxe: starting|magrathea-") &
follow=$!
# STALL=<minutes> (debug): QEMU stops when the disk did not grow for this time (the screenshots of a hang, without the
# timeout).
(
  last=0 same=0
  while sleep 60; do
    size=$(du -m disk.raw | cut -f1)
    echo "after $(( $(date +%s) - start )) s: $size MB on the disk"
    if [ "$size" = "$last" ]; then same=$((same + 1)); else same=0 last=$size; fi
    if [ -n "${STALL:-}" ] && [ "$same" -ge "$STALL" ]; then
      echo "no change of the disk for $STALL minutes: QEMU stops"
      touch stalled
      echo quit | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1 || true
    fi
  done
) &
beat=$!
# A monitor command each 5 seconds. Without a command on the monitor, the firmware in the Nix sandbox did not start
# (no output on the serial port for minutes); the first command (a screenshot, Enter) started it at once. The cause is
# not known (plans/spikes/windows-vm.md).
(while sleep 5; do echo "info status" | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1 || true; done) &
poke=$!
deadline=$((start + 5400))
boot=1
while :; do
  left=$((deadline - $(date +%s)))
  if [ "$left" -le 0 ]; then rc=124; break; fi
  # swtpm ends with the connection of QEMU: a new swtpm for each QEMU, with the same state.
  swtpm socket --tpm2 --tpmstate dir="$PWD/tpm" --ctrl type=unixio,path="$PWD/tpm.sock" --log file="$PWD/swtpm.log" \
    --daemon
  for _ in $(seq 50); do [ -S tpm.sock ] && break; sleep 0.1; done
  rc=0
  timeout "$left" "${pin[@]}" "${gdb[@]}" qemu-system-x86_64 -machine q35,smm=on,accel=kvm -cpu "$CPU" -m 6144 -smp 4 -display none -no-reboot \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$OVMF/OVMF_CODE.fd" \
    -drive if=pflash,format=raw,unit=1,file=vars.fd \
    -chardev socket,id=chrtpm,path="$PWD/tpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0 \
    -device ahci,id=ahci -drive id=disk,file=disk.raw,if=none,format=raw \
    -device ide-hd,drive=disk,bus=ahci.0,bootindex=1 \
    -device qemu-xhci,id=xhci -device usb-bot,id=cd0,bus=xhci.0 -device usb-bot,id=cd1,bus=xhci.0 \
    -drive id=win,file="$ISO",if=none,media=cdrom,readonly=on -device scsi-cd,drive=win,bus=cd0.0,bootindex=0 \
    -drive id=setup,file=setup.iso,if=none,media=cdrom,readonly=on -device scsi-cd,drive=setup,bus=cd1.0 \
    -nic none -chardev file,id=ser,path=serial.log,append=on -serial chardev:ser -monitor unix:"$PWD/mon.sock",server,nowait || rc=$?
  if [ "$rc" != 0 ] || [ -e stalled ] || grep -aq "magrathea-setup: done" serial.log || [ $boot -ge 10 ]; then break; fi
  boot=$((boot + 1))
  echo "the guest restarted: boot $boot (a new QEMU process)"
done
kill $beat $poke 2>/dev/null || true
kill $follow 2>/dev/null || true
[ "$rc" = 0 ] || echo "QEMU ended with $rc"
touch stop-shots
echo "the installation took $(( $(date +%s) - start )) seconds"
tr -d '\r' < serial.log | grep -a "magrathea-" || true
if ! grep -aq "magrathea-setup: done" serial.log; then
  # Windows Setup writes nothing to the serial port: SHOTS has a screenshot each minute.
  echo "===== the serial console ====="; tr -d '\r' < serial.log | tail -n 40
  echo "===== swtpm ====="; tail -n 20 swtpm.log
  exit 1
fi
mkdir -p "$out"
qemu-img convert -c -O qcow2 disk.raw "$out/windows.qcow2"
cp vars.fd "$out/OVMF_VARS.fd"
cp -r tpm "$out/tpm"
cp "$OVMF/OVMF_CODE.fd" "$out/OVMF_CODE.fd"
tr -d '\r' < serial.log | grep -a "magrathea-" > "$out/install.log"
du -sh "$out/windows.qcow2"
