# A run of the Windows test image (plan 52 §5.2): the VM starts from a new copy-on-write layer on the image, with a
# copy of the TPM state and of the UEFI variables, and with a user network of QEMU (SSH on 127.0.0.1:2222). The disk
# is AHCI and the seed CD is on USB, as at the installation. The seed CD has the file magrathea-seed and
# authorized_keys with a key of this run (seed.ps1 in the image). The VM stops at the end.
#
# Usage: run.sh <image directory> <output directory> <test script>, in an empty work directory. The environment: CPU
# (the -cpu of QEMU), PCORES (pcores.sh) and optionally WIN_QEMU_EXTRA (more arguments of QEMU, split at the spaces:
# level B adds a network card on the VDE network of a NixOS test) and WIN_DISPLAY (the -display of QEMU, default none;
# level C: gtk); the PATH has qemu, swtpm, genisoimage, ssh and
# socat. The test script
# runs in this shell with the functions win (a command through SSH as admin) and win_copy (scp to the VM), and with
# $out.
set -eu
image=$1
out=$2
script=$3
mkdir -p "$out" seed tpm

ssh-keygen -q -t ed25519 -N "" -f key
cp key.pub seed/authorized_keys
touch seed/magrathea-seed
genisoimage -quiet -J -r -V SEED -o seed.iso seed
cp -r "$image/tpm/." tpm/ && chmod -R u+w tpm
cp "$image/OVMF_VARS.fd" vars.fd && chmod u+w vars.fd
qemu-img create -q -f qcow2 -F qcow2 -b "$image/windows.qcow2" disk.qcow2

# On a host with performance and efficiency cores (Intel hybrid), the VM runs only on the performance cores: when the
# threads of the vCPUs moved between the two kinds, Windows Setup crashed at random (the spike windows-vm).
# shellcheck source=pcores.sh
source "$PCORES"
swtpm socket --tpm2 --tpmstate dir="$PWD/tpm" --ctrl type=unixio,path="$PWD/tpm.sock" --log file="$PWD/swtpm.log" \
  --terminate --daemon
for _ in $(seq 50); do [ -S tpm.sock ] && break; sleep 0.1; done
# shellcheck disable=SC2086 # WIN_QEMU_EXTRA: the arguments split at the spaces
"${pin[@]}" qemu-system-x86_64 -machine q35,smm=on,accel=kvm -cpu "$CPU" -m 6144 -smp 4 -display "${WIN_DISPLAY:-none}" \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$image/OVMF_CODE.fd" \
  -drive if=pflash,format=raw,unit=1,file=vars.fd \
  -chardev socket,id=chrtpm,path="$PWD/tpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-crb,tpmdev=tpm0 \
  -device ahci,id=ahci -drive id=disk,file=disk.qcow2,if=none,format=qcow2 \
  -device ide-hd,drive=disk,bus=ahci.0,bootindex=0 \
  -device qemu-xhci,id=xhci -device usb-bot,id=cd0,bus=xhci.0 \
  -drive id=seed,file=seed.iso,if=none,media=cdrom,readonly=on -device scsi-cd,drive=seed,bus=cd0.0 \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device e1000e,netdev=n0 \
  -serial file:serial.log -monitor unix:"$PWD/mon.sock",server,nowait ${WIN_QEMU_EXTRA:-} &
qemu=$!
# A monitor command each 5 seconds: without one, the firmware in the Nix sandbox did not start (install.sh).
(while kill -0 $qemu 2>/dev/null; do
   echo "info status" | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1 || true; sleep 5
 done) &

SSH_OPTS=(-i "$PWD/key" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
win() { ssh -p 2222 "${SSH_OPTS[@]}" admin@127.0.0.1 "$@"; }
win_copy() { scp -P 2222 "${SSH_OPTS[@]}" "$1" "admin@127.0.0.1:$2"; }
finish() {
  echo "===== serial ====="; tr -d '\r' < serial.log | grep -a "magrathea-" || true
  cp serial.log "$out/" 2>/dev/null || true
  echo "system_powerdown" | socat - UNIX-CONNECT:"$PWD/mon.sock" >/dev/null 2>&1 || true
  for _ in $(seq 120); do kill -0 $qemu 2>/dev/null || break; sleep 1; done
  kill $qemu 2>/dev/null || true
}
trap finish EXIT

start=$(date +%s)
for _ in $(seq 120); do
  if win "exit 0" 2>/dev/null; then break; fi
  kill -0 $qemu || { echo "QEMU stopped"; exit 1; }
  sleep 5
done
echo "SSH after $(( $(date +%s) - start )) seconds"
# shellcheck source=/dev/null
. "$script"
