# Level A of OpenBSD and FreeBSD (plan 57 §7, ADR-0087): the Go tests of all packages in a VM of the system. The
# test binaries are built on Linux (GOOS=<os> go test -c, the vendored modules of the package build); the VM boots
# the test image with a seed (the SSH key that this build makes, and the user tester), and each binary runs in the
# folder of its package as tester (as the build user of the check go-test on Linux). The report is in $out and in
# the log. SSH never uses an agent of the host.
{
  lib,
  runCommand,
  magrathea,
  image,
  os,
  qemu_kvm,
  openssh,
  dosfstools,
  mtools,
  cdrkit,
}:
let
  tests = magrathea.overrideAttrs (old: {
    pname = "magrathea-${os}-tests";
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      mkdir -p $TMPDIR/tests
      for p in $(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...); do
        rel=''${p#github.com/scm2342/magrathea}
        rel=''${rel#/}
        n=$(echo "''${rel:-root}" | tr / _)
        GOOS=${os} GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$TMPDIR/tests/$n.test" "$p"
      done
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p $out
      cp $TMPDIR/tests/*.test $out/
      # The sources: each test binary runs in the folder of its package (testdata).
      tar -C . --exclude=./vendor --exclude=./third_party -czf $out/src.tgz .
    '';
    postInstall = "";
  });
  openbsd = os == "openbsd";
in
runCommand "magrathea-${os}-level-a"
  {
    requiredSystemFeatures = [ "kvm" ];
    nativeBuildInputs = [
      qemu_kvm
      openssh
      dosfstools
      mtools
      cdrkit
    ];
    passthru = { inherit tests; };
  }
  ''
    ssh-keygen -q -t ed25519 -N "" -f key
    # The user tester: an unprivileged user for the tests.
    ${
      if openbsd then
        ''
          printf 'useradd -m -s /bin/ksh tester\n' > setup.sh
          mkfs.vfat -C seed.img 1440 >/dev/null
          mcopy -i seed.img key.pub ::authorized_keys
          mcopy -i seed.img setup.sh ::setup.sh
          seed="-drive file=seed.img,if=virtio,format=raw"
        ''
      else
        ''
          mkdir cidata
          printf 'instance-id: level-a\nlocal-hostname: freebsd\n' > cidata/meta-data
          {
            echo '#cloud-config'
            echo 'users:'
            echo '  - name: root'
            echo '    ssh_authorized_keys:'
            echo "      - $(cat key.pub)"
            echo 'runcmd:'
            echo "  - echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config"
            echo '  - service sshd restart'
            echo '  - pw useradd tester -m -s /bin/sh'
          } > cidata/user-data
          genisoimage -quiet -output seed.iso -volid cidata -joliet -rock cidata/user-data cidata/meta-data
          seed="-drive file=seed.iso,media=cdrom"
        ''
    }
    qemu-img create -q -f qcow2 -F qcow2 -b ${image}/${os}.qcow2 vm.qcow2 16G
    qemu-system-x86_64 -machine accel=kvm -cpu host -m 4096 -smp 4 -display none -serial file:console.log \
      -drive file=vm.qcow2,if=virtio $seed \
      -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 &
    vm=$!
    ssh_opts="-p 2222 -i key -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
    vm_ssh() { ssh $ssh_opts root@127.0.0.1 "$@"; }
    for i in $(seq 1 120); do
      if vm_ssh 'id tester' >/dev/null 2>&1; then break; fi
      if [ "$i" = 120 ]; then echo "===== the console ====="; tail -n 80 console.log; exit 1; fi
      sleep 5
    done
    echo "the VM is up: $(vm_ssh 'uname -srm')"
    scp -P 2222 ''${ssh_opts#-p 2222} ${tests}/*.test ${tests}/src.tgz root@127.0.0.1:/home/tester/ >/dev/null
    vm_ssh 'cd /home/tester && mkdir src && tar -C src -xzf src.tgz && chown -R tester /home/tester'
    mkdir -p $out
    failed=""
    for t in ${tests}/*.test; do
      n=$(basename "$t" .test)
      dir=$(echo "$n" | tr _ /)
      [ "$n" = root ] && dir=.
      start=$(date +%s)
      if vm_ssh "cd /home/tester/src/$dir 2>/dev/null || cd /home/tester/src; \
          su tester -c 'HOME=/home/tester /home/tester/$n.test -test.timeout 40m'" > "$out/$n.log" 2>&1; then
        echo "ok   $n ($(( $(date +%s) - start ))s)" | tee -a $out/report
      else
        echo "FAIL $n ($(( $(date +%s) - start ))s)" | tee -a $out/report
        # The lines of the failure and the server log of the test (the reason of a refusal is often in it).
        grep -E -A60 '^(--- FAIL|panic:)' "$out/$n.log" | grep -v '@module' | head -n 150
        failed="$failed $n"
      fi
    done
    kill $vm || true
    if [ -n "$failed" ]; then
      echo "level A of ${os}: failed:$failed"
      exit 1
    fi
  ''
