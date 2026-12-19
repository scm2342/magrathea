# Spike ca-trust on macOS (plan 60 step a, §5.1; plans/spikes/ca-trust.md): does the policy engine of Security.framework
# (Safari, the apps of the system) enforce the limits of a root CA? A build on the Mac (the remote builder of
# check-darwin): catrust makes the PKI, and the small program verify (spikes/catrust/darwin/verify.c) checks each leaf
# with SecTrustEvaluateWithError and the root as the only anchor, for the policy ssl with the host name and for code
# signing. The builder does not permit /usr/bin/security (allowed-impure-host-deps); Security.framework is part of the
# system paths of each build. $out/table.txt has the result; the build fails only when a control is refused.
{ pkgs }:
let
  catrust = pkgs.buildGoModule {
    pname = "spike-catrust";
    version = "0";
    src = ../../spikes/catrust;
    vendorHash = null;
    env.CGO_ENABLED = 0;
  };
  verify = pkgs.runCommandCC "spike-catrust-verify" { } ''
    mkdir -p $out/bin
    $CC -O2 -Wall -o $out/bin/verify ${../../spikes/catrust/darwin/verify.c} -framework Security -framework CoreFoundation
  '';
in
pkgs.runCommand "spike-ca-trust-darwin"
  {
    allowSubstitutes = false;
    preferLocalBuild = false;
  }
  ''
    mkdir -p $out
    ${catrust}/bin/catrust gen pki
    bad=""
    {
      echo "macOS $(cat /System/Library/CoreServices/SystemVersion.plist 2>/dev/null | tr -d '\n\t ' | sed -n 's/.*<key>ProductVersion<\/key><string>\([^<]*\)<.*/\1/p')"
      while read -r name port host want; do
        if ${verify}/bin/verify pki/root.der pki/$name.der ssl "$host" >log 2>&1; then
          got=accept
        else
          got=refuse
        fi
        mark=PASS; [ "$got" = "$want" ] || mark=FAIL
        case $name in ok | ok-ip) [ "$got" = accept ] || bad="$bad $name" ;; esac
        printf 'security  %s %-11s want=%-6s got=%-6s %s\n' "$mark" "$name" "$want" "$got" "$(tr '\n' ' ' <log | cut -c1-160)"
      done < <(${catrust}/bin/catrust cases)
      if ${verify}/bin/verify pki/root.der pki/codesign.der codesign >log 2>&1; then
        got=accept
      else
        got=refuse
      fi
      mark=PASS; [ "$got" = refuse ] || mark=FAIL
      printf 'security  %s %-11s want=%-6s got=%-6s %s\n' "$mark" codesign refuse "$got" "$(tr '\n' ' ' <log | cut -c1-160)"
    } | tee $out/table.txt
    if [ -n "$bad" ]; then echo "CONTROL REFUSED:$bad"; exit 1; fi
  ''
