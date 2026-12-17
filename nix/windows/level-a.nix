# Level A of Windows (plan 52 §5.2): the Go tests of all packages in the Windows VM, as the test script of run.sh. The
# test binaries are built on Linux (GOOS=windows go test -c, the vendored modules of the package build) and go to the
# VM in one archive with the sources; each binary runs as admin in the folder of its package (testdata). The report
# is in $out/report, a log of each package in $out/<package>.log, and the lines of each failure in the log of the run.
{
  writeText,
  magrathea,
}:
let
  tests = magrathea.overrideAttrs (old: {
    pname = "magrathea-windows-tests";
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      mkdir -p $TMPDIR/pack/bin
      # Not mobile: the Go core of the Android app (file descriptors of Unix), as in the vet of the check go-test.
      for p in $(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./... | grep -v '/mobile$'); do
        rel=''${p#github.com/scm2342/magrathea}
        rel=''${rel#/}
        n=$(echo "''${rel:-root}" | tr / _)
        GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$TMPDIR/pack/bin/$n.test.exe" "$p"
      done
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p $out $TMPDIR/pack/src
      # The sources: each test binary runs in the folder of its package (testdata).
      tar -C . --exclude=./vendor --exclude=./third_party -cf - . | tar -C $TMPDIR/pack/src -xf -
      ls $TMPDIR/pack/bin | sed 's/\.test\.exe$//' > $out/packages
      tar -C $TMPDIR/pack -czf $out/pack.tgz bin src
    '';
    postInstall = "";
  });
in
writeText "windows-test-level-a" ''
  win_copy ${tests}/pack.tgz 'C:/Users/admin/pack.tgz'
  win 'New-Item -ItemType Directory -Force C:\t | Out-Null; tar.exe -C C:\t -xzf C:\Users\admin\pack.tgz; if ($LASTEXITCODE) { exit 1 }'
  failed=""
  while read -r n; do
    dir=$(echo "$n" | tr _ /)
    [ "$n" = root ] && dir=.
    start=$(date +%s)
    # PowerShell: the exit code of the test binary is the exit code of the command. Windows PowerShell 5.1 splits an
    # argument -a.b at the dot: the flag in quotes, with "=". stdin from /dev/null: else ssh reads the list.
    if win "Set-Location C:\\t\\src\\$dir -ErrorAction SilentlyContinue; & C:\\t\\bin\\$n.test.exe '-test.timeout=40m' 2>&1; exit \$LASTEXITCODE" \
      < /dev/null > "$out/$n.log" 2>&1; then
      echo "ok   $n ($(( $(date +%s) - start ))s)" | tee -a $out/report
    else
      echo "FAIL $n ($(( $(date +%s) - start ))s)" | tee -a $out/report
      if grep -qE '^(--- FAIL|panic:)' "$out/$n.log"; then
        grep -E -A3 '^(--- FAIL|panic:)' "$out/$n.log" | head -n 200
      else
        tail -n 20 "$out/$n.log"
      fi
      failed="$failed $n"
    fi
  done < ${tests}/packages
  if [ -z "$failed" ]; then echo passed > $out/status; else echo "level A of Windows: failed:$failed"; echo failed > $out/status; fi
''
