# The Android toolchain and the Android spike (plan 28, ADR-0039). The flake accepts the Android SDK License for this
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
          config = {
            android_sdk.accept_license = true; # question 127
            allowUnfree = true; # parts of the Android SDK
          };
        };
        apiLevel = "33"; # ADR-0039: the minimum is Android 13
        buildTools = "34.0.0";
        # The app (android/): AGP 9.2.1 needs Gradle 9.4.1 (gradle_9), the AndroidX libraries need compileSdk 37.
        compileSdk = "37.0";
        appBuildTools = "37.0.0";
        android = androidPkgs.androidenv.composeAndroidPackages {
          platformVersions = [
            apiLevel
            compileSdk
          ];
          buildToolsVersions = [
            buildTools
            appBuildTools
          ];
          includeNDK = true;
          includeEmulator = true;
          includeSystemImages = true;
          systemImageTypes = [ "default" ];
          abiVersions = [ "x86_64" ];
        };
        sdk = "${android.androidsdk}/libexec/android-sdk";
        go = pkgs.go_1_27;
        jdk = pkgs.jdk17_headless;

        # The modules of the spike (a fixed-output derivation, with the network): gomobile bind runs go mod tidy on its
        # own module, and that needs more modules than go mod download gets. Thus, this derivation runs gomobile bind
        # once and keeps only the module cache. GOSUMDB=off: no checksum database in the cache (the hash pins all).
        bindEnv = ''
          export HOME=$TMPDIR GOFLAGS=-mod=mod GOTOOLCHAIN=local GOSUMDB=off
          export ANDROID_HOME=${sdk} ANDROID_NDK_HOME=$(echo ${sdk}/ndk/*)
        '';
        bind = ''
          go build -o $TMPDIR/bin/ golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
          export PATH=$TMPDIR/bin:$PATH
          gomobile bind -target=android/amd64 -androidapi ${apiLevel} -javapkg "" -o core.aar ./core
        '';
        spikeModules = pkgs.stdenv.mkDerivation {
          name = "spike-android-gomodcache";
          src = ../spikes/android;
          nativeBuildInputs = [
            go
            jdk
            pkgs.cacert
          ];
          buildPhase = bindEnv + ''
            export GOMODCACHE=$out
          '' + bind;
          dontInstall = true;
          dontFixup = true;
          outputHashMode = "recursive";
          outputHashAlgo = "sha256";
          outputHash = "sha256-OplUEmxsPhzR6+wivOFeq9OHlaz7aTdgbt2RwLnCzwc=";
        };

        # The .aar of the Go core (gomobile bind), for the x86_64 emulator.
        spikeAar = pkgs.stdenv.mkDerivation {
          name = "spike-android-aar";
          src = ../spikes/android;
          nativeBuildInputs = [
            go
            jdk
          ];
          buildPhase = bindEnv + ''
            export GOMODCACHE=${spikeModules} GOPROXY=off
          '' + bind;
          installPhase = ''
            mkdir -p $out
            cp core.aar $out/
          '';
        };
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
          outputHash = "sha256-905uVWtIrEaFrKfIM6bv2OcTYdB/3v5Cwo2NgsmE+IA="; # mobile-gomodcache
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

        # The certificates and the configurations of the spike: a lighthouse on the build host (the emulator reaches it
        # at 10.0.2.2) and the phone. Overlay 10.99.0.0/24.
        spikeCerts = pkgs.runCommand "spike-android-certs" { nativeBuildInputs = [ nebula ]; } ''
          mkdir -p $out && cd $out
          nebula-cert ca -name spike
          nebula-cert sign -name lighthouse -networks 10.99.0.1/24
          nebula-cert sign -name phone -networks 10.99.0.2/24
          indent() { sed 's/^/    /' "$1"; }
          cat > lighthouse.yml <<EOF
        pki: { ca: $out/ca.crt, cert: $out/lighthouse.crt, key: $out/lighthouse.key }
        lighthouse: { am_lighthouse: true }
        listen: { host: 127.0.0.1, port: 4242 }
        tun: { disabled: true }
        firewall:
          outbound: [ { port: any, proto: any, host: any } ]
          inbound: [ { port: any, proto: any, host: any } ]
        EOF
          {
            echo "pki:"
            echo "  ca: |"; indent ca.crt
            echo "  cert: |"; indent phone.crt
            echo "  key: |"; indent phone.key
            cat <<EOF
        static_host_map: { "10.99.0.1": [ "10.0.2.2:4242" ] }
        lighthouse: { hosts: [ "10.99.0.1" ], interval: 10 }
        listen: { host: "0.0.0.0", port: 0 }
        punchy: { punch: true }
        firewall:
          outbound: [ { port: any, proto: any, host: any } ]
          inbound: [ { port: any, proto: any, host: any } ]
        EOF
          } > phone.yml
        '';

        # The APK of the spike: without Gradle, with the tools of the SDK only (javac, d8, aapt2, zipalign, apksigner).
        bt = "${sdk}/build-tools/${buildTools}";
        androidJar = "${sdk}/platforms/android-${apiLevel}/android.jar";
        spikeApk = pkgs.stdenv.mkDerivation {
          name = "spike-android-apk";
          src = ../spikes/android/app;
          nativeBuildInputs = [
            jdk
            pkgs.unzip
            pkgs.zip
          ];
          buildPhase = ''
            mkdir -p aar classes dex assets
            unzip -q ${spikeAar}/core.aar -d aar
            javac -source 17 -target 17 -classpath ${androidJar}:aar/classes.jar -d classes $(find java -name '*.java')
            ${bt}/d8 --min-api ${apiLevel} --lib ${androidJar} --output dex $(find classes -name '*.class') aar/classes.jar
            cp ${spikeCerts}/phone.yml assets/config.yml
            ${bt}/aapt2 link -o base.apk -I ${androidJar} --manifest AndroidManifest.xml --min-sdk-version ${apiLevel}               --target-sdk-version ${apiLevel} -A assets
            cp dex/classes.dex .
            mkdir -p lib && cp -r aar/jni/* lib/
            zip -q base.apk classes.dex
            zip -qr base.apk lib
            ${bt}/zipalign -p -f 4 base.apk aligned.apk
            keytool -genkeypair -keystore debug.jks -storepass android -keypass android -alias spike -keyalg RSA               -keysize 2048 -validity 1 -dname CN=spike
            ${bt}/apksigner sign --ks debug.jks --ks-pass pass:android --out spike.apk aligned.apk
          '';
          installPhase = ''
            mkdir -p $out
            cp spike.apk $out/
          '';
        };

        # The verifier of the spike keys: the signature check of internal/sign for P-256.
        spikeVerify = pkgs.stdenv.mkDerivation {
          name = "spike-android-verify";
          src = ../spikes/android;
          nativeBuildInputs = [ go ];
          buildPhase = ''
            export HOME=$TMPDIR GOMODCACHE=${spikeModules} GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local
            go build -o verify-bin ./verify
          '';
          installPhase = "install -D verify-bin $out/bin/verify";
        };

        # The emulator test of the spike: the emulator (KVM) runs the app; Nebula in the app reaches the lighthouse on
        # the build host through the VPN (the lighthouse answers pings with a disabled TUN).
        spikeEmulator = pkgs.runCommand "spike-android-emulator"
          {
            requiredSystemFeatures = [ "kvm" ];
            nativeBuildInputs = [
              nebula
              jdk # avdmanager
            ];
          }
          ''
            export HOME=$TMPDIR ANDROID_USER_HOME=$TMPDIR/.android ANDROID_AVD_HOME=$TMPDIR/.android/avd
            export ANDROID_HOME=${sdk} ANDROID_SDK_ROOT=${sdk} QT_QPA_PLATFORM=offscreen
            adb=${sdk}/platform-tools/adb
            mkdir -p $ANDROID_AVD_HOME
            nebula -config ${spikeCerts}/lighthouse.yml > lighthouse.log 2>&1 &
            echo no | ${android.androidsdk}/bin/avdmanager create avd -n spike               -k "system-images;android-${apiLevel};default;x86_64" --force
            ${android.androidsdk}/bin/emulator -avd spike -no-window -no-audio -no-boot-anim -no-snapshot               -gpu swiftshader_indirect -accel on > emulator.log 2>&1 &
            $adb wait-for-device
            for i in $(seq 600); do
              [ "$($adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break
              sleep 1
            done
            echo "booted after $i s"
            $adb install ${spikeApk}/spike.apk

            # The spike keys: a P-256 key in the Keystore signs; Go verifies it as internal/sign does.
            $adb shell am start -n io.github.scm2342.magrathea.spike/.KeysActivity
            for i in $(seq 60); do
              $adb logcat -d -s MagratheaKeys | grep -q "done" && break
              sleep 1
            done
            $adb logcat -d -s MagratheaKeys | tee keys.log
            line=$(grep -o "pub=.*" keys.log | head -n 1)
            pub=$(echo "$line" | sed 's/^pub=\([^ ]*\) sig=.*/\1/')
            sig=$(echo "$line" | sed 's/.* sig=\([^ ]*\) msg=.*/\1/')
            msg=$(echo "$line" | sed 's/.* msg=\([^ ]*\).*/\1/' | tr -d '\r')
            ${spikeVerify}/bin/verify "$pub" "$sig" "$msg"
            grep -q "exportable=false" keys.log
            grep -q "wrap=true" keys.log

            # The exit node: the default route into the tunnel, the app outside the VPN (no routing loop).
            $adb shell appops set io.github.scm2342.magrathea.spike ACTIVATE_VPN allow
            $adb shell am start -n io.github.scm2342.magrathea.spike/.MainActivity --es mode full
            ok=0
            for i in $(seq 60); do
              if $adb shell ping -c 1 -W 2 10.99.0.1; then ok=1; break; fi
              sleep 2
            done
            # The default route catches the traffic of the shell: the underlay host is not reachable now.
            underlay=0
            if timeout 30 $adb shell ping -c 2 -W 2 10.0.2.2; then underlay=1; fi
            timeout 30 $adb logcat -d -s MagratheaSpike GoLog '*:E' | tail -n 80 || true
            timeout 30 $adb logcat -d -s MagratheaSpike | grep "vpn mode" > mode.log || true
            echo "===== lighthouse ====="; tail -n 30 lighthouse.log
            timeout 30 $adb emu kill || true
            [ $ok = 1 ] || { echo "the overlay ping failed"; tail -n 40 emulator.log; exit 1; }
            [ $underlay = 0 ] || { echo "the default route is not in the tunnel"; exit 1; }
            grep "vpn mode full" mode.log
            echo "keys: the Keystore signature is valid, the X25519 key is wrapped" | tee $out
            echo "full tunnel: the overlay ping succeeds, the underlay goes into the tunnel, no routing loop" | tee -a $out
          '';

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
                config.packages.magrathea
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
              magrathea server run -dir $srv -metrics-listen "" -dns=false > server.log 2>&1 &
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
              adb shell am start -W -n io.github.scm2342.magrathea/.MainActivity > /dev/null
              for i in $(seq 30); do
                has 'Connected' && break
                sleep 2
              done
              has 'Connected' || { tr '>' '\n' < ui.xml | grep -o 'text="[^"]*"' | sed -n 1,40p || true; fail "the Home tab: not \"Connected\""; }
              shot home
              echo "the Home tab: Connected"
              tap Network
              ui
              tr '>' '\n' < ui.xml | grep -o 'content-desc="[^"]*"' | sed -n 1,20p || true
              grep -q 'content-desc="n1, [^"]*direct"' ui.xml || fail "the Network tab: no peer n1 with the path direct"
              shot network
              echo "the Network tab: n1, direct"
              # The owner has the Admin tab (whoAmI through the underlay API of the node).
              for i in $(seq 30); do
                has 'text="Admin"' && break
                sleep 2
              done
              has 'text="Admin"' || fail "no Admin tab for the owner"
              tap Admin
              shot admin
              tap Settings
              shot settings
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
              # Two swipes from 3/4 to 1/4 of the height of the screen (the size of the emulator: wm size).
              size=$(adb shell wm size | sed -n 's/.*: \([0-9]*\)x\([0-9]*\).*/\1 \2/p' | tail -n 1)
              set -- $size
              sw=$1 sh=$2
              echo "the screen: $sw x $sh"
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
      in
      {
        packages.android-sdk = android.androidsdk;
        packages.android-emulator-test = appEmulator;
        # Question 128: the emulator test of the app in check (KVM, approximately 2 GB of downloads once).
        checks.android-emulator = appEmulator;
        packages.android-aar = mobileAar;
        packages.android-apk = androidApk;
        packages.android-release = androidRelease;
        packages.spike-android-aar = spikeAar;
        packages.spike-android-apk = spikeApk;
        packages.spike-android-emulator = spikeEmulator;
        packages.spike-android-verify = spikeVerify;
      }
    );
}
