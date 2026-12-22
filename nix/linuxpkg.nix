# The Linux packages of a device (plan 42, ADR-0071): deb and rpm with nfpm; apk (Alpine, OpenRC, only the minimal
# build magrathea-agent; plan 42 §2.4) with its own files in contrib/packages/openrc. The files are the files of
# contrib/ that `magrathea install` writes for a device (contrib/packages/device-units; TestPackageUnits compares the
# list), with /usr/bin instead of /usr/local/bin, in the directories of a package: /usr/lib/systemd/system,
# /usr/lib/sysusers.d, /usr/share/polkit-1. The scripts are contrib/packages/*.sh. The package magrathea also has the
# desktop files of contrib/desktop (plan 42 step e): the entry of the web GUI, the autostart entry of the tray, the
# AppStream metadata and the icon.
{
  lib,
  runCommand,
  nfpm,
  # The static binary (as in the release tarballs): the full build or the minimal build magrathea-agent.
  bin,
  # The name of the package: magrathea or magrathea-agent.
  name,
  # The version of the package (deb and rpm: a development build has "~dev", which sorts before the release).
  version,
  format ? "deb",
  # The architecture of nfpm (amd64, arm64, arm7, riscv64).
  arch ? "amd64",
  # The release in the AppStream metadata: the date (YYYY-MM-DD) and the type (stable or development).
  date ? "2026-01-01",
  releaseType ? "development",
  # README.md of /usr/share/doc. The packages of the VM tests have a stub (plan 14, IDEA-0056): a change of README.md
  # then does not build them again.
  readme ? ../README.md,
}:
assert format == "apk" -> name == "magrathea-agent"; # Alpine: only the minimal build (question 302)
let
  # Release 0.37 (plan 42 steps h and i, questions 360, 361, 369): the packages of a server node and of the edge have no
  # binary; they need the package magrathea of the same version (one binary, one update).
  server = name == "magrathea-server";
  edge = name == "magrathea-edge";
  role = server || edge;
  other = if name == "magrathea" then "magrathea-agent" else "magrathea";
  # The name of the polkit package of the distribution: a dependency. The agent (the user magrathea) needs polkit to
  # stop and start Nebula (the switch, ADR-0066) and to set the overlay DNS in systemd-resolved (the rule of
  # contrib/polkit); also the agent socket (ADR-0069). The cloud image of Fedora 43 has no polkit (VM test pkg-fedora).
  polkit =
    {
      deb = "polkitd";
      rpm = "polkit";
    }
    .${format} or null;
  apk = format == "apk";
  desktop = name == "magrathea";
  appId = "io.github.scm2342.magrathea";
  units = lib.filter (u: u != "") (
    lib.splitString "\n" (
      lib.fileContents (
        if server then
          ../contrib/packages/server-units
        else if edge then
          builtins.toFile "edge-units" "magrathea-edge.service"
        else
          ../contrib/packages/device-units
      )
    )
  );
  # The scripts of the package (deb, rpm): contrib/packages for the device, its subdirectory for a role.
  scriptDir =
    if server then
      ../contrib/packages/server
    else if edge then
      ../contrib/packages/edge
    else
      ../contrib/packages;
  file = src: dst: mode: {
    inherit src dst;
    file_info.mode = mode;
  };
  config = {
    inherit name version;
    # The packages of a role have no binary: one package for all architectures (deb all, rpm noarch).
    arch = if role then "all" else arch;
    platform = "linux";
    maintainer = "The Magrathea project";
    description =
      if server then
        "Magrathea: a server node of a Nebula overlay network (the server, the signer and the Nebula of the server)"
      else if edge then
        "Magrathea: the edge, the public component of a network (OIDC, SCIM, access requests)"
      else if name == "magrathea" then
        "Magrathea: the agent of a Nebula overlay network, with the tray, the web GUI, the TUI and the admin commands"
      else
        "Magrathea: the minimal agent of a Nebula overlay network (the agent and the local commands)";
    homepage = "https://github.com/scm2342/magrathea";
    license = "MIT OR Apache-2.0";
    section = "net";
    conflicts = lib.optional (!role) other;
    replaces = lib.optional (!role) other;
    depends =
      if role then
        [
          "systemd"
          (if format == "deb" then "magrathea (= ${version})" else "magrathea = ${version}")
        ]
      else
        lib.optionals (!apk) [
          "systemd"
          polkit
        ];
    contents =
      if apk then
        [
          (file "files/magrathea" "/usr/bin/magrathea" 493)
          (file "files/magrathea-join" "/usr/bin/magrathea-join" 493)
          (file "files/magrathea.initd" "/etc/init.d/magrathea" 493)
          (file "files/README.md" "/usr/share/doc/${name}/README.md" 420)
          (file "files/LICENSE-MIT" "/usr/share/doc/${name}/LICENSE-MIT" 420)
          (file "files/LICENSE-APACHE" "/usr/share/doc/${name}/LICENSE-APACHE" 420)
          (file "files/THIRD_PARTY_NOTICES" "/usr/share/doc/${name}/THIRD_PARTY_NOTICES" 420)
        ]
      else if role then
        [
          (file "files/README.md" "/usr/share/doc/${name}/README.md" 420)
          (file "files/LICENSE-MIT" "/usr/share/doc/${name}/LICENSE-MIT" 420)
          (file "files/LICENSE-APACHE" "/usr/share/doc/${name}/LICENSE-APACHE" 420)
        ]
        ++ lib.optionals server [
          (file "files/magrathea-server-init" "/usr/bin/magrathea-server-init" 493)
          (file "files/magrathea-server-join" "/usr/bin/magrathea-server-join" 493)
        ]
        ++ map (u: file "files/${u}" "/usr/lib/systemd/system/${u}" 420) units
      else
        [
          (file "files/magrathea" "/usr/bin/magrathea" 493)
          (file "files/magrathea-join" "/usr/bin/magrathea-join" 493)
          (file "files/magrathea.conf" "/usr/lib/sysusers.d/magrathea.conf" 420)
          (file "files/50-magrathea.rules" "/usr/share/polkit-1/rules.d/50-magrathea.rules" 420)
          (file "files/org.magrathea.agent.policy" "/usr/share/polkit-1/actions/org.magrathea.agent.policy"
            420
          )
          (file "files/README.md" "/usr/share/doc/${name}/README.md" 420)
          (file "files/LICENSE-MIT" "/usr/share/doc/${name}/LICENSE-MIT" 420)
          (file "files/LICENSE-APACHE" "/usr/share/doc/${name}/LICENSE-APACHE" 420)
          # The licenses of the other software in the binary (magrathea licenses shows the same text).
          (file "files/THIRD_PARTY_NOTICES" "/usr/share/doc/${name}/THIRD_PARTY_NOTICES" 420)
        ]
        ++ map (u: file "files/${u}" "/usr/lib/systemd/system/${u}" 420) units
        ++ lib.optionals desktop [
          (file "files/${appId}.desktop" "/usr/share/applications/${appId}.desktop" 420)
          ((file "files/magrathea-tray.desktop" "/etc/xdg/autostart/magrathea-tray.desktop" 420) // {
            type = "config|noreplace";
          })
          (file "files/${appId}.metainfo.xml" "/usr/share/metainfo/${appId}.metainfo.xml" 420)
          (file "files/${appId}.svg" "/usr/share/icons/hicolor/scalable/apps/${appId}.svg" 420)
          # The NetworkManager VPN plugin (release 0.36, ADR-0072): the .name file, the D-Bus policy and the link that
          # NetworkManager starts (the name of the program selects `magrathea nm-plugin`).
          (file "files/nm-magrathea-service.name" "/usr/lib/NetworkManager/VPN/nm-magrathea-service.name" 420)
          (file "files/nm-magrathea-service.conf" "/usr/share/dbus-1/system.d/nm-magrathea-service.conf" 420)
          # ADR-0084: NetworkManager does not manage the Nebula interface (else a sleep removes its addresses).
          (file "files/90-magrathea.conf" "/usr/lib/NetworkManager/conf.d/90-magrathea.conf" 420)
          {
            src = "/usr/bin/magrathea";
            dst = "/usr/lib/magrathea/nm-magrathea-service";
            type = "symlink";
          }
        ];
    scripts =
      if apk then
        {
          postinstall = "scripts/postinstall.sh";
          preremove = "scripts/preremove.sh";
        }
      else
        {
          preinstall = "scripts/preinstall.sh";
          postinstall = "scripts/postinstall.sh";
          preremove = "scripts/preremove.sh";
          postremove = "scripts/postremove.sh";
        };
    apk.scripts.postupgrade = "scripts/postupgrade.sh";
  };
in
runCommand "${name}-${version}-${format}" { nativeBuildInputs = [ nfpm ]; } ''
  mkdir -p files scripts $out
  fix() { sed 's|/usr/local/bin/|/usr/bin/|g' "$1" > "$2"; }
  install -m 0755 $(find ${bin}/bin -type f -name magrathea) files/magrathea
  fix ${../contrib/bin/magrathea-join} files/magrathea-join
  fix ${../contrib/bin/magrathea-server-init} files/magrathea-server-init
  fix ${../contrib/bin/magrathea-server-join} files/magrathea-server-join
  fix ${../contrib/sysusers.d/magrathea.conf} files/magrathea.conf
  fix ${../contrib/polkit/50-magrathea.rules} files/50-magrathea.rules
  fix ${../contrib/polkit/org.magrathea.agent.policy} files/org.magrathea.agent.policy
  ${lib.concatMapStrings (u: "fix ${../contrib/systemd}/${u} files/${u}\n") units}
  cp ${readme} files/README.md
  ${lib.optionalString desktop ''
    cp ${../contrib/desktop}/${appId}.desktop ${../contrib/desktop}/magrathea-tray.desktop files/
    sed -e 's|@VERSION@|${version}|' -e 's|@DATE@|${date}|' -e 's|@TYPE@|${releaseType}|' \
      ${../contrib/desktop}/${appId}.metainfo.xml > files/${appId}.metainfo.xml
    cp ${../docs/logo/magrathea-icon.svg} files/${appId}.svg
    cp ${../contrib/networkmanager}/nm-magrathea-service.name ${../contrib/networkmanager}/nm-magrathea-service.conf files/
    cp ${../contrib/networkmanager}/90-magrathea.conf files/
  ''}
  cp ${../LICENSE-MIT} files/LICENSE-MIT
  cp ${../LICENSE-APACHE} files/LICENSE-APACHE
  cp ${../internal/notices/notices.txt} files/THIRD_PARTY_NOTICES
  ${
    if apk then
      ''
        cp ${../contrib/packages/openrc/magrathea-join} files/magrathea-join
        cp ${../contrib/packages/openrc/magrathea.initd} files/magrathea.initd
        for s in postinstall postupgrade preremove; do cp ${../contrib/packages/openrc}/$s.sh scripts/; done
      ''
    else
      ''
        for s in preinstall postinstall preremove postremove; do cp ${scriptDir}/$s.sh scripts/; done
      ''
  }
  # The files of the package: owner root; nfpm takes the time of the files (fixed: reproducible). The modes are
  # decimal numbers in the configuration (493 = 0755, 420 = 0644).
  touch -d @1 files/* scripts/*
  echo '${builtins.toJSON config}' > nfpm.yaml
  SOURCE_DATE_EPOCH=1 nfpm package -f nfpm.yaml -p ${format} -t $out/
  ls -l $out
''
