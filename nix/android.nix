# The Android toolchain, the app and its emulator test (plan 28, ADR-0039). The flake accepts the Android SDK License for this
# project (question 127). Only on x86_64-linux: the emulator needs KVM and an x86_64 system image.
{ inputs, lib, ... }:
{
  perSystem =
    {
      system,
      pkgs,
      config,
      ...
    }:
    lib.mkIf (system == "x86_64-linux") (
      let
        androidPkgs = import inputs.nixpkgs {
          inherit system;
          # The SDK only; Go comes from pkgs (nix/go.nix).
          config = {
            android_sdk.accept_license = true; # question 127
            allowUnfree = true; # parts of the Android SDK
          };
        };
        apiLevel = "33"; # ADR-0039: the minimum is Android 13
        # The app (android/): AGP 9.2.1 needs Gradle 9.4.1 (gradle_9), the AndroidX libraries need compileSdk 37.
        compileSdk = "37.0";
        appBuildTools = "37.0.0";
        android = androidPkgs.androidenv.composeAndroidPackages {
          platformVersions = [
            apiLevel
            compileSdk
          ];
          buildToolsVersions = [ appBuildTools ];
          includeNDK = true;
          includeEmulator = true;
          includeSystemImages = true;
          systemImageTypes = [ "default" ];
          abiVersions = [ "x86_64" ];
        };
        sdk = "${android.androidsdk}/libexec/android-sdk";
        go = pkgs.goMagrathea;
        jdk = pkgs.jdk17_headless;

        # The environment of gomobile bind (the Go core of the app). GOSUMDB=off: no checksum database in the module
        # cache (its hash pins all).
        bindEnv = ''
          export HOME=$TMPDIR GOFLAGS=-mod=mod GOTOOLCHAIN=local GOSUMDB=off
          export ANDROID_HOME=${sdk} ANDROID_NDK_HOME=$(echo ${sdk}/ndk/*)
        '';
        nebula = config.packages.nebula;

        # The app: Gradle with the Maven dependencies of android-deps.json (gradle.fetchDeps; after a change of the
        # dependencies: nix build .#android-apk.mitmCache.updateScript && ./result). aapt2 comes from the SDK.
        gradle = pkgs.gradle_9;
        # The debug APK (the emulator test; with TestActivity) and the release APK (unsigned: `release sign` of the
        # devshell signs it with the key of the owner).
        mkApp = version: pkgs.stdenv.mkDerivation (finalAttrs: {
          pname = "magrathea-android";
          inherit version;
          src = ../android;
          nativeBuildInputs = [
            gradle
            jdk
          ];
          mitmCache = gradle.fetchDeps {
            pkg = finalAttrs.finalPackage;
            data = ./android-deps.json;
          };
          env = {
            ANDROID_HOME = sdk;
            ANDROID_SDK_ROOT = sdk;
            JAVA_HOME = jdk.home;
          };
          # preConfigure: also for the update of the lock (it runs unpack, patch and configure, then Gradle).
          preConfigure = ''
            export ANDROID_USER_HOME=$TMPDIR/.android
            export JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=$TMPDIR"
          '';
          gradleFlags = [
            "-Pmagrathea.aar=${mkAar version}/magrathea-core.aar"
            "-Pmagrathea.version=${version}"
            "-Pmagrathea.apacheLicense=${../LICENSE-APACHE}"
            "-Pandroid.aapt2FromMavenOverride=${sdk}/build-tools/${appBuildTools}/aapt2"
          ];
          gradleBuildTask = "assembleDebug assembleRelease";
          # The lock records what the build downloads (nixDownloadDeps also resolves androidTest, which AGP refuses).
          gradleUpdateTask = finalAttrs.gradleBuildTask;
          installPhase = ''
            install -D app/build/outputs/apk/debug/app-debug.apk $out/magrathea-debug.apk
            install -D app/build/outputs/apk/release/app-release-unsigned.apk $out/magrathea-${version}-unsigned.apk
          '';
        });
        androidApk = mkApp devVersion;
        androidRelease = mkApp (lib.fileContents ../VERSION);

        # The Go core of the app (mobile/, plan 28): the .aar for the phones (arm64, arm) and the emulator (x86_64).
        # golang.org/x/mobile is a tool of go.mod; thus the go mod tidy of gomobile bind gets the pinned version.
        devVersion = "${lib.fileContents ../VERSION}-dev";
        mobileSrc = lib.fileset.toSource {
          root = ../.;
          fileset = lib.fileset.unions [
            ../go.mod
            ../go.sum
            ../gen
            ../internal
            ../pkg
            ../mobile
          ];
        };
        mobileBind = version: targets: ''
          # go.mod replaces Nebula with ./third_party/nebula: upstream with the Magrathea patches (ADR-0040).
          mkdir -p third_party && ln -s ${config.packages.nebula.src} third_party/nebula
          go build -o $TMPDIR/bin/ golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
          export PATH=$TMPDIR/bin:$PATH
          gomobile bind -target=${targets} -androidapi ${apiLevel} -javapkg io.github.scm2342.magrathea \
            -ldflags "-s -w -X github.com/scm2342/magrathea/mobile.Version=${version}" -o magrathea-core.aar ./mobile
        '';
        # The module cache (a fixed-output derivation, with the network): gomobile bind runs go mod tidy on its own
        # module, and that needs more modules than go mod download gets. Thus, this derivation runs gomobile bind once
        # and keeps only the module cache.
        mobileModules = pkgs.stdenv.mkDerivation {
          name = "magrathea-mobile-gomodcache";
          src = mobileSrc;
          nativeBuildInputs = [
            go
            jdk
            pkgs.cacert
          ];
          buildPhase = bindEnv + ''
            export GOMODCACHE=$out
          '' + mobileBind devVersion "android/amd64";
          dontInstall = true;
          dontFixup = true;
          outputHashMode = "recursive";
          outputHashAlgo = "sha256";
          # The devshell command update-vendor-hash updates this hash too (after a change of go.mod or go.sum).
          outputHash = "sha256-nx8KtnihqMxhO0TtYEeLQ20NAWotL01aKZc3ihMsFJQ="; # mobile-gomodcache
        };
        mkAar = version: pkgs.stdenv.mkDerivation {
          pname = "magrathea-core-aar";
          inherit version;
          src = mobileSrc;
          nativeBuildInputs = [
            go
            jdk
          ];
          buildPhase = bindEnv + ''
            export GOMODCACHE=${mobileModules} GOPROXY=off
          '' + mobileBind version "android/arm64,android/arm,android/amd64";
          installPhase = ''
            install -D magrathea-core.aar $out/magrathea-core.aar
          '';
        };
        mobileAar = mkAar devVersion;

        # The emulator test of the app (question 128): a server node of a new network in the sandbox (its API on
        # the underlay; its Nebula as a lighthouse without a TUN, the sandbox has none), the debug APK in the
        # emulator (KVM) joins through TestActivity (debug build only) and connects. Checks: the tunnel to the node
        # (the hostmap of the core), the operational certificate (the agent loop on the underlay API), and a name of
        # the zone from the core (the DNS of the VpnService into the TUN).
        appEmulator =
          pkgs.runCommand "magrathea-android-emulator"
            {
              requiredSystemFeatures = [ "kvm" ];
              nativeBuildInputs = [
                config.packages.magrathea-nodocs # the server node (plan 14, IDEA-0056)
                jdk # avdmanager
                pkgs.yq-go
                pkgs.curl # plan 46 §5.2: the requests of another app (A7c) through adb forward
              ];
            }
            ''
              export HOME=$TMPDIR ANDROID_USER_HOME=$TMPDIR/.android ANDROID_AVD_HOME=$TMPDIR/.android/avd
              export ANDROID_HOME=${sdk} ANDROID_SDK_ROOT=${sdk} QT_QPA_PLATFORM=offscreen
              adb() { timeout 60 ${sdk}/platform-tools/adb "$@"; }
              mkdir -p $ANDROID_AVD_HOME
              srv=$TMPDIR/srv
              diagnose() {
                echo "===== server"; tail -n 40 server.log
                echo "===== lighthouse"; tail -n 30 lighthouse.log
                echo "===== app"; adb logcat -d -s Magrathea AndroidRuntime | tail -n 80 || true
              }
              fail() { echo "FAIL: $*"; diagnose; adb emu kill || true; exit 1; }

              magrathea server init -dir $srv -network home -owner alice -node-name n1 -endpoint 10.0.2.2 \
                -cidr4 10.87.0.0/16 -no-offline-root -nebula-socket $TMPDIR/neb.sock > init.log 2>&1 || { cat init.log; exit 1; }
              magrathea server run -dir $srv -metrics-listen "" -dns=false -allow-plain-keys > server.log 2>&1 &
              for i in $(seq 120); do [ -e $srv/nebula/current/nebula.yml ] && break; sleep 0.5; done
              yq '.tun.disabled = true' $srv/nebula/current/nebula.yml > lighthouse.yml
              magrathea nebula -config lighthouse.yml -resolved=false > lighthouse.log 2>&1 &

              echo no | ${android.androidsdk}/bin/avdmanager create avd -n test \
                -k "system-images;android-${apiLevel};default;x86_64" --force
              ${android.androidsdk}/bin/emulator -avd test -no-window -no-audio -no-boot-anim -no-snapshot \
                -gpu swiftshader_indirect -accel on > emulator.log 2>&1 &
              # The boot takes longer when check runs the VM tests at the same time: up to 10 minutes.
              timeout 600 ${sdk}/platform-tools/adb wait-for-device
              for i in $(seq 600); do
                [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break
                sleep 1
              done
              echo "booted after $i s"
              # sys.boot_completed can come before the network of the emulator has a route ("network is
              # unreachable"): wait until the emulator reaches the build host.
              for i in $(seq 120); do
                adb shell ping -c 1 -W 1 10.0.2.2 > /dev/null 2>&1 && break
                sleep 1
              done
              echo "network after $i s"
              adb install ${androidApk}/magrathea-debug.apk
              adb shell appops set io.github.scm2342.magrathea ACTIVATE_VPN allow
              test() { adb shell am start -W -n io.github.scm2342.magrathea/.TestActivity "$@" > /dev/null; }

              # The user-mode network of the emulator can lose a TCP connect: then the join tries again (a connect
              # that failed did not reach the server, so the token of the owner is not used).
              for try in 1 2 3; do
                adb logcat -c
                test --es mode join --es join "$(base64 -w0 $srv/owner.mgjoin)" --es name phone
                for i in $(seq 90); do
                  adb logcat -d -s Magrathea | grep -q "test: \(joined\|failed\)" && break
                  sleep 1
                done
                adb logcat -d -s Magrathea | grep -q "test: joined" && break
                adb logcat -d -s Magrathea | grep "test: failed" | grep -q "dial tcp" || break
                echo "join: a TCP connect failed (try $try)"
                sleep 5
              done
              adb logcat -d -s Magrathea | grep "test: joined" || fail "the join"

              ok=
              for i in $(seq 60); do
                test --es mode status
                sleep 2
                st=$(adb logcat -d -s Magrathea | grep "test: status" | tail -n 1)
                # The certificate of a node has its ID as the name; its overlay address is 10.87.0.1.
                if echo "$st" | grep -q '"overlayAddresses":\["10.87.0.1"' && echo "$st" | grep -q '"kind":"operational"'; then
                  ok=1
                  break
                fi
              done
              echo "$st"
              [ -n "$ok" ] || fail "no tunnel to n1 or no operational certificate"
              echo "the tunnel to n1 and the operational certificate"

              dns=$(adb shell ping -c 1 -W 2 n1.home.internal 2>&1 || true)
              echo "$dns"
              echo "$dns" | grep -q "n1.home.internal (10.87.0.1)" || fail "the zone name from the core"
              echo "the zone name from the core"
              # The field finding of 2026-12-23: the underlay is a network that is not the VPN (the app logs only the
              # interface and the transport). The default network callback gave the own VPN (tun0).
              u=$(adb logcat -d -s Magrathea | grep "the underlay: " || true)
              echo "$u"
              [ -n "$u" ] || fail "no underlay network"
              if echo "$u" | grep -q "vpn: true\|underlay: tun"; then fail "the underlay is the own VPN"; fi
              echo "the underlay is not the VPN"
              test --es mode vpn
              sleep 1
              adb logcat -d -s Magrathea | grep "test: vpn" | tail -n 1

              # The screens of the app (the tabs, release 0.26): the texts of the UI (uiautomator), and a screenshot of
              # each tab in $out (light; Home also dark). The VPN of the join runs in the process of the app.
              mkdir -p $out
              # The dump of the UI in a file: no pipe that a reader closes early (pipefail).
              ui() { adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; adb shell cat /sdcard/ui.xml > ui.xml || true; }
              has() { ui; grep -q "$1" ui.xml; }
              # The center of the node with the text (or content-desc) $1 in the dump: the tap position.
              tap() {
                ui
                b=$(tr '>' '\n' < ui.xml | grep "\(text\|content-desc\)=\"$1\"" | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p' | sed -n 1p || true)
                [ -n "$b" ] || fail "no element \"$1\" on the screen"
                set -- $b
                adb shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
                sleep 2
              }
              shot() { adb exec-out screencap -p > $out/$1.png; }
              # ANDROID-22 (plan 67 B25): doc/user/android.md says "each control has a touch area of 48dp or more". Each
              # clickable node of the app in the dump must be 48 dp wide and high (one pixel less for the rounding). A
              # node at the edge of a scroll area is skipped: the scroll area cuts its bounds.
              density=$(adb shell wm density | tr -d '\r' | sed -n 's/.*: *\([0-9]*\).*/\1/p' | tail -n 1)
              min=$(( 48 * density / 160 - 1 ))
              echo "the density: $density dpi, 48 dp: $min px or more"
              touch48() {
                ui
                tr '>' '\n' < ui.xml | grep 'package="io.github.scm2342.magrathea"' > nodes.txt || true
                awk -v min=$min '
                  function bounds(line, r,   s) {
                    if (!match(line, /bounds="[^"]*"/)) return 0
                    s = substr(line, RSTART + 8, RLENGTH - 9)
                    gsub(/[^0-9]+/, " ", s)
                    return split(s, r, " ")
                  }
                  NR == FNR { if ($0 ~ /scrollable="true"/ && bounds($0, r) == 4) { n++; top[n] = r[2]; bot[n] = r[4] }; next }
                  /clickable="true"/ && bounds($0, r) == 4 {
                    for (i = 1; i <= n; i++) if ((r[2] <= top[i] && r[4] > top[i]) || (r[2] < bot[i] && r[4] >= bot[i])) next
                    checked++
                    if (r[3] - r[1] < min || r[4] - r[2] < min) {
                      match($0, /(text|content-desc)="[^"]+"/)
                      print "too small: " substr($0, RSTART, RLENGTH) " " (r[3] - r[1]) "x" (r[4] - r[2]) " px"
                    }
                  }
                  END { print "checked: " checked + 0 }
                ' nodes.txt nodes.txt > touch.txt
                cat touch.txt
                grep -q "too small" touch.txt && fail "$1: a control is smaller than 48 dp"
                grep -q "checked: [1-9]" touch.txt || fail "$1: no control in the check of 48 dp"
                echo "$1: each control has 48 dp or more"
              }
              adb shell am start -W -n io.github.scm2342.magrathea/.MainActivity > /dev/null
              for i in $(seq 30); do
                has 'Connected' && break
                sleep 2
              done
              has 'Connected' || { tr '>' '\n' < ui.xml | grep -o 'text="[^"]*"' | sed -n 1,40p || true; fail "the Home tab: not \"Connected\""; }
              shot home
              touch48 home
              echo "the Home tab: Connected"
              tap Network
              ui
              tr '>' '\n' < ui.xml | grep -o 'content-desc="[^"]*"' | sed -n 1,20p || true
              grep -q 'content-desc="n1, [^"]*direct"' ui.xml || fail "the Network tab: no peer n1 with the path direct"
              # Plan 65 step a: the new tunnel to n1 under "New tunnels", with the time of the app and the text of the core.
              for i in $(seq 10); do
                has 'n1  [0-9.]* s  direct' && break
                sleep 2
              done
              tr '>' '\n' < ui.xml | grep -o 'text="[^"]*  n1  [^"]*"' || true
              grep -q 'text="New tunnels"' ui.xml || fail "the Network tab: no section \"New tunnels\""
              grep -q 'text="[0-9][^"]*  n1  [0-9.]* s  direct  [0-9]* tr' ui.xml || fail "the Network tab: no new tunnel to n1"
              shot network
              touch48 network
              echo "the Network tab: n1, direct; a new tunnel to n1"
              # The owner has the Admin tab (whoAmI through the underlay API of the node).
              for i in $(seq 30); do
                has 'text="Admin"' && break
                sleep 2
              done
              has 'text="Admin"' || fail "no Admin tab for the owner"
              tap Admin
              shot admin
              touch48 admin
              tap Settings
              shot settings
              touch48 settings
              # Release 0.42: a setting with a fixed set of values is a drop-down (connection.user_disconnect: allow,
              # deny), not a text field.
              tap "Client settings"
              # The swipe is from 3/4 to 1/4 of the height of the screen (wm size): a fixed position can be outside
              # the screen, and then the list does not move.
              size=$(adb shell wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\).*/\1 \2/p' | tail -n 1)
              set -- $size
              sw=$1 sh=$2
              echo "the screen: $sw x $sh"
              for i in $(seq 12); do
                has 'content-desc="Choose the value of connection.user_disconnect"' && break
                adb shell input swipe $(( sw / 2 )) $(( sh * 3 / 4 )) $(( sw / 2 )) $(( sh / 4 )) 300
                sleep 1
              done
              tap "Choose the value of connection.user_disconnect"
              has 'text="deny"' || { tr '>' '\n' < ui.xml | grep -o 'text="[^"]*"' | sed -n 1,40p || true; fail "the drop-down of connection.user_disconnect has no value deny"; }
              shot settings-choice
              adb shell input keyevent KEYCODE_BACK
              sleep 1
              adb shell input keyevent KEYCODE_BACK
              sleep 2
              echo "the client settings: the drop-down of connection.user_disconnect"
              adb shell cmd uimode night yes
              tap Home
              sleep 2
              shot home-dark
              adb shell cmd uimode night no
              echo "the Admin and Settings tabs; the screenshots in $out"

              # Plan 46 §5.2: the web GUI in the app. The credentials and the login of the owner (the test activity).
              adb logcat -c
              test --es mode login
              for i in $(seq 60); do
                adb logcat -d -s Magrathea | grep -q "test: \(logged in\|failed\)" && break
                sleep 1
              done
              adb logcat -d -s Magrathea | grep -q "test: logged in" || fail "the login of the owner"
              # The ports of 127.0.0.1 in the state LISTEN (/proc/net/tcp: 0100007F, state 0A).
              ports() { adb shell cat /proc/net/tcp | awk '$2 ~ /^0100007F:/ && $4 == "0A" { split($2, a, ":"); print strtonum("0x" a[2]) }' | sort -n; }
              ports > before.txt
              # Two swipes from 3/4 to 1/4 of the height of the screen (sw and sh: the size of the emulator).
              scroll() {
                for k in 1 2; do adb shell input swipe $(( sw / 2 )) $(( sh * 3 / 4 )) $(( sw / 2 )) $(( sh / 4 )) 300; done
                sleep 1
              }
              # The app reads the session of the user again each minute: then the tab Settings has the entry.
              for i in $(seq 40); do
                tap Settings
                scroll # the group "Advanced" is at the end of the tab
                has 'text="Open the web GUI"' && break
                tap Home
                sleep 3
              done
              if ! has 'text="Open the web GUI"'; then
                tap Settings
                scroll
                ui
                tr '>' '\n' < ui.xml | grep -o '\(text\|content-desc\)="[^"]\+"' || true
                adb logcat -d -s Magrathea | grep "test:" | tail -n 5 || true
                fail "no entry of the web GUI in the tab Settings"
              fi
              tap 'Open the web GUI'
              has 'All admin functions of the network\|has all admin functions' || fail "no warning before the web GUI"
              tap Open
              for i in $(seq 30); do
                has 'Devices' && break
                sleep 2
              done
              has 'Devices' || { tr '>' '\n' < ui.xml | grep -o 'text="[^"]*"' | sed -n 1,40p || true; fail "the web GUI: no page"; }
              tr '>' '\n' < ui.xml | grep -o 'text="[^"]*"' | sed -n 1,30p || true
              echo "the web GUI shows its pages"
              # The test on a phone (2026-12-13): the page went behind the status bar and the camera cutout (the
              # windows are edge-to-edge from targetSdk 35). The WebView must start below the status bar.
              top=$(tr '>' '\n' < ui.xml | grep 'class="android.webkit.WebView"' | sed -n 's/.*bounds="\[[0-9]*,\([0-9]*\)\].*/\1/p' | sed -n 1p || true)
              echo "the top of the WebView: $top"
              { [ -n "$top" ] && [ "$top" -gt 0 ]; } || fail "the web GUI is behind the status bar (the top of the WebView: $top)"
              shot webgui
              adb shell dumpsys window windows > win.txt
              awk '/WebGuiActivity/ { f = 1 } f && /fl=/ { print; exit }' win.txt | tee flags.txt
              grep -q SECURE flags.txt || fail "the window of the web GUI has no FLAG_SECURE"
              echo "FLAG_SECURE on the web GUI"
              ports > after.txt
              port=$(comm -13 before.txt after.txt | head -n 1)
              [ -n "$port" ] || fail "no new port of the web GUI on 127.0.0.1"
              lp=$(adb forward tcp:0 tcp:$port)
              code=$(curl -s -o body.txt -w '%{http_code}' -H "Host: 127.0.0.1:$port" -H "Origin: http://127.0.0.1:$port" \
                http://127.0.0.1:$lp/ || true)
              echo "another app: GET / gives HTTP $code, $(wc -c < body.txt) bytes"
              [ "$code" = 404 ] && [ ! -s body.txt ] || fail "another app got more than HTTP 404 without text"
              adb forward --remove tcp:$lp || true
              adb shell input keyevent KEYCODE_BACK
              sleep 3
              ports > closed.txt
              grep -qx "$port" closed.txt && fail "the port of the web GUI is open after the close"
              echo "the back key closes the web GUI and its port"
              adb emu kill || true
              echo "join, tunnel, operational certificate and DNS of the app in the emulator; the tabs; the web GUI" | tee $out/result
            '';
        # The spike ca-trust (plan 60 step a, §5.1; plans/spikes/ca-trust.md): does the trust manager of Android enforce
        # the limits of a root CA in the CA store of the user? spikes/catrust makes the PKI; CaTrust.java checks each
        # leaf in the emulator (app_process). $out/table.txt; the build fails only when a control is refused.
        spikeCaTrust =
          let
            catrust = pkgs.buildGoModule {
              pname = "spike-catrust";
              version = "0";
              src = ../spikes/catrust;
              vendorHash = null;
              env.CGO_ENABLED = 0;
            };
          in
          pkgs.runCommand "spike-ca-trust-android"
            {
              requiredSystemFeatures = [ "kvm" ];
              nativeBuildInputs = [
                jdk
                pkgs.openssl
              ];
            }
            ''
              export HOME=$TMPDIR ANDROID_USER_HOME=$TMPDIR/.android ANDROID_AVD_HOME=$TMPDIR/.android/avd
              export ANDROID_HOME=${sdk} ANDROID_SDK_ROOT=${sdk} QT_QPA_PLATFORM=offscreen
              adb() { timeout 120 ${sdk}/platform-tools/adb "$@"; }
              mkdir -p $ANDROID_AVD_HOME $out classes
              ${catrust}/bin/catrust gen pki
              ${catrust}/bin/catrust cases > pki/cases.txt
              cp ${../spikes/catrust/android/CaTrust.java} CaTrust.java
              javac --release 11 -cp ${sdk}/platforms/android-${apiLevel}/android.jar -d classes CaTrust.java
              ${sdk}/build-tools/${appBuildTools}/d8 --min-api 26 --lib ${sdk}/platforms/android-${apiLevel}/android.jar \
                --output . classes/CaTrust.class

              echo no | ${android.androidsdk}/bin/avdmanager create avd -n test \
                -k "system-images;android-${apiLevel};default;x86_64" --force
              ${android.androidsdk}/bin/emulator -avd test -no-window -no-audio -no-boot-anim -no-snapshot \
                -gpu swiftshader_indirect -accel on -no-metrics > emulator.log 2>&1 &
              timeout 600 ${sdk}/platform-tools/adb wait-for-device || { echo "no device"; tail -n 60 emulator.log; exit 1; }
              for i in $(seq 600); do
                [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break
                sleep 1
              done
              echo "booted after $i s"
              adb root
              sleep 3
              timeout 120 ${sdk}/platform-tools/adb wait-for-device
              # The root in the CA store of the user, as "Settings > Security > Install a certificate" puts it.
              h=$(openssl x509 -in pki/root.pem -noout -subject_hash_old)
              cp pki/root.pem $h.0
              adb shell mkdir -p /data/misc/user/0/cacerts-added
              adb push $h.0 /data/misc/user/0/cacerts-added/$h.0
              adb shell chown system:system /data/misc/user/0/cacerts-added /data/misc/user/0/cacerts-added/$h.0
              adb shell chmod 644 /data/misc/user/0/cacerts-added/$h.0
              adb push pki /data/local/tmp/pki
              adb push classes.dex /data/local/tmp/catrust.dex
              adb shell getprop ro.build.fingerprint | tee $out/build.txt
              adb shell CLASSPATH=/data/local/tmp/catrust.dex app_process /system/bin CaTrust /data/local/tmp/pki \
                | tr -d '\r' | tee $out/table.txt
              adb emu kill || true
              grep -E '^android +(PASS|FAIL) +(ok|ok-ip) ' $out/table.txt | grep -q 'got=refuse' && \
                { echo "CONTROL REFUSED"; exit 1; }
              grep -q '^android ' $out/table.txt
            '';
      in
      {
        legacyPackages.spikeCaTrustAndroid = spikeCaTrust;
        packages.android-sdk = android.androidsdk;
        packages.android-emulator-test = appEmulator;
        # Question 128: the emulator test of the app in check (KVM, approximately 2 GB of downloads once).
        checks.android-emulator = appEmulator;
        packages.android-aar = mobileAar;
        packages.android-apk = androidApk;
        packages.android-release = androidRelease;
      }
    );
}
