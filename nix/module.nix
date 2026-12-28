# NixOS module of Magrathea (plans/18, plans/09): services.magrathea.agent, services.magrathea.server and (release 0.22)
# services.magrathea.edge.
# Each makes two units (ADR-0009): Nebula (`magrathea nebula`, user magrathea-nebula, CAP_NET_ADMIN) and the
# Magrathea process (user magrathea). Nebula starts from the current generation without Magrathea (08 G5).
#
# Phase 1: the enrollment and the server init run as the user magrathea through the wrappers magrathea-join and
# magrathea-server-init (as root); the join of a server node through magrathea-server-join (plans/23). The users in services.magrathea.agent.users use login, credential and admin
# through the agent socket (plans/13).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.magrathea;
  bin = "${cfg.package}/bin/magrathea";
  # Release 0.36 (ADR-0072): the NetworkManager VPN plugin, the files of contrib/networkmanager with the link that
  # NetworkManager starts (the name of the program selects `magrathea nm-plugin`).
  nmPlugin =
    pkgs.runCommand "magrathea-nm-plugin"
      { passthru.networkManagerPlugin = "VPN/nm-magrathea-service.name"; }
      ''
        mkdir -p $out/lib/magrathea
        ln -s ${bin} $out/lib/magrathea/nm-magrathea-service
        install -Dm644 ${../contrib/networkmanager/nm-magrathea-service.conf} $out/share/dbus-1/system.d/nm-magrathea-service.conf
        install -d $out/lib/NetworkManager/VPN
        sed "s|^program=.*|program=$out/lib/magrathea/nm-magrathea-service|" \
          ${../contrib/networkmanager/nm-magrathea-service.name} > $out/lib/NetworkManager/VPN/nm-magrathea-service.name
      '';
  runAs = "${pkgs.util-linux}/bin/runuser -u magrathea --";

  agentFlags =
    lib.escapeShellArgs [
      "-dir"
      cfg.agent.dataDir
      "-nebula-socket"
      "/run/magrathea/nebula.sock"
      "-nebula-socket-group"
      "magrathea"
      "-tun-dev"
      cfg.agent.tunDev
    ]
    + lib.optionalString (!cfg.agent.dns) " -dns=false";

  # The sandbox of all units (F29 of the security review, ADR-0045); contrib/systemd has the same settings.
  sandbox = {
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    ProtectClock = true;
    ProtectHostname = true;
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    SystemCallArchitectures = "native";
    SystemCallFilter = [ "@system-service" ];
    SystemCallErrorNumber = "EPERM";
    RestrictAddressFamilies = [
      "AF_UNIX"
      "AF_INET"
      "AF_INET6"
      "AF_NETLINK"
    ];
  };

  # The helpers with full paths, not from PATH (F29, internal/syscmd): nft and ip for the forwarding, the NAT and the
  # site block of a gateway or an exit node and the full tunnel (routing.json, plans/24); resolvectl for the link DNS.
  helpers = {
    MAGRATHEA_IP = "${pkgs.iproute2}/bin/ip";
    MAGRATHEA_NFT = "${pkgs.nftables}/bin/nft";
    MAGRATHEA_RESOLVECTL = "${pkgs.systemd}/bin/resolvectl";
    MAGRATHEA_SYSTEMD_CREDS = "${pkgs.systemd}/bin/systemd-creds";
  };

  # The configuration file of the edge (services.magrathea.edge.settings).
  edgeConfig = (pkgs.formats.yaml { }).generate "magrathea-edge.yaml" cfg.edge.settings;

  # The signer of a server node (ADR-0049): its data directory and its socket.
  signerDir = "/var/lib/magrathea-signer";
  signerSocket = "/run/magrathea-signer/signer.sock";
  # ADR-0100: the credential of the wrapping key nebula-key of the server process (the name nebula-key in the file).
  serverNebulaKey = "${cfg.server.dataDir}/server-nebula-key.cred";

  # Nebula of a generation directory: started by a path unit when the first generation exists.
  nebulaUnit = description: base: socketDir: {
    inherit description;
    # Question 436: a restart after the switch, not a stop before it: else the path unit starts the service again
    # from the old unit, before the switch loads the new units, and the old binary keeps running.
    stopIfChanged = false;
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment = helpers;
    serviceConfig = sandbox // {
      ExecStart = "${bin} nebula -config ${base}/current/nebula.yml -firewall ${cfg.firewall.mode}${lib.optionalString cfg.firewall.forwardOther " -forward-other"}";
      ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
      # The group magrathea: Nebula reads the files of the agent and shares its control socket with the agent.
      # magrathea-nebula: the group of the files of v0.1.0 installations.
      User = "magrathea-nebula";
      Group = "magrathea";
      SupplementaryGroups = [ "magrathea-nebula" ];
      AmbientCapabilities = [ "CAP_NET_ADMIN" ];
      CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
      NoNewPrivileges = true;
      Restart = "always";
      RestartSec = 2;
      Type = "notify";
      NotifyAccess = "main";
      RuntimeDirectory = socketDir;
      RuntimeDirectoryMode = "0750";
      # S-256: the markers of the forwarding (forwarding-markers) stay when the service stops; /run goes at a reboot.
      RuntimeDirectoryPreserve = "yes";
      # The tun device only; /proc/sys stays writable: the forwarding of a gateway or an exit node (plans/24).
      PrivateDevices = false;
      DevicePolicy = "closed";
      DeviceAllow = [ "/dev/net/tun rw" ];
      ProtectKernelTunables = false;
    };
  };

  magratheaUnit = description: exec: runtimeDir: dataDir: {
    inherit description;
    # Question 436: a restart after the switch, not a stop before it: else the path unit starts the service again
    # from the old unit, before the switch loads the new units, and the old binary keeps running.
    stopIfChanged = false;
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment = helpers;
    serviceConfig = sandbox // {
      ExecStart = exec;
      # Only its data directory is writable (ProtectSystem=strict).
      ReadWritePaths = [ dataDir ];
      PrivateDevices = true;
      ProtectKernelTunables = true;
      User = "magrathea";
      Group = "magrathea";
      UMask = "0027";
      NoNewPrivileges = true;
      Restart = "always";
      RestartSec = 5;
    }
    // lib.optionalAttrs (runtimeDir != null) {
      # The agent socket: with polkit (-polkit, ADR-0069) the socket has the mode 0666 and polkit decides the calls of
      # the other users; without polkit, the mode 0660 and the group magrathea-users.
      RuntimeDirectory = runtimeDir;
      RuntimeDirectoryMode = "0755";
    };
  };

  # Plan 58: the WireGuard bridges of a host, each in its own network namespace (contrib/systemd has the same units).
  # CAP_SYS_ADMIN only for the namespaces: each bridge process drops it before it reads from the network.
  wgbridgeUnit = description: args: runtimeDir: {
    inherit description;
    stopIfChanged = false; # question 436 (refer to nebulaUnit)
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment = helpers;
    serviceConfig = sandbox // {
      ExecStart = "${bin} wgbridge supervise ${args}";
      User = "magrathea-nebula";
      Group = "magrathea";
      SupplementaryGroups = [ "magrathea-nebula" ];
      AmbientCapabilities = [
        "CAP_NET_ADMIN"
        "CAP_NET_BIND_SERVICE"
        "CAP_SYS_ADMIN"
      ];
      CapabilityBoundingSet = [
        "CAP_NET_ADMIN"
        "CAP_NET_BIND_SERVICE"
        "CAP_SYS_ADMIN"
      ];
      RestrictNamespaces = "net";
      NoNewPrivileges = true;
      Restart = "always";
      RestartSec = 2;
      RuntimeDirectory = runtimeDir;
      RuntimeDirectoryMode = "0750";
      # The tun device only; /proc/sys stays writable: the forwarding in the namespace of a bridge.
      PrivateDevices = false;
      DevicePolicy = "closed";
      DeviceAllow = [ "/dev/net/tun rw" ];
      ProtectKernelTunables = false;
    };
  };

  # Plan 61 §8: the proxies of the services of a device, in user space (contrib/systemd has the same unit): no
  # capability, no device, the network of the host (the backends are on its loopback addresses). Each proxy process
  # closes its file access with Landlock before Nebula starts.
  servicesUnit = dataDir: {
    description = "Magrathea services of this device (a proxy in user space for each service)";
    stopIfChanged = false; # question 436 (refer to nebulaUnit)
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment = helpers;
    unitConfig.ConditionPathExists = "!${dataDir}/disconnected";
    serviceConfig = sandbox // {
      ExecStart = "${bin} services supervise -dir ${dataDir}";
      User = "magrathea-services";
      Group = "magrathea";
      # S-474 (SR-2026-12-22): the group of the socket of a backend without the check of the uid (contrib too).
      SupplementaryGroups = [ "magrathea-services" ];
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      NoNewPrivileges = true;
      PrivateDevices = true;
      ProtectKernelTunables = true;
      ProtectProc = "invisible";
      # S-466 (SR-2026-12-22): no io_uring (IORING_OP_SOCKET makes a socket past the seccomp filter of the proxies).
      SystemCallFilter = [
        "@system-service"
        "@sandbox"
        "~io_uring_setup io_uring_enter io_uring_register"
      ];
      # S-437 (SR-2026-12-19): the sockets of the host are not in the view of the proxies (contrib has the same list).
      InaccessiblePaths = [
        "-/run/magrathea"
        "-/run/magrathea-agent"
        "-/run/magrathea-server"
        "-/run/magrathea-signer"
        "-/run/magrathea-wgbridge"
        "-/run/magrathea-server-wgbridge"
      ];
      Restart = "always";
      RestartSec = 2;
      # S-430: the state of each proxy (supervisor.json) for the agent (the group magrathea reads it).
      RuntimeDirectory = "magrathea-services";
      RuntimeDirectoryMode = "0750";
    };
  };

  pathUnit = file: unit: {
    wantedBy = [ "multi-user.target" ];
    pathConfig = {
      PathExists = file;
      Unit = unit;
    };
  };
in
{
  options.services.magrathea = {
    package = lib.mkOption {
      type = lib.types.package;
      description = "The magrathea package: the full build, or the minimal build magrathea-agent for a device without the server, the edge and the tray (release 0.33).";
    };
    hooks = {
      enable = lib.mkEnableOption "the local hooks (plan 54): magrathea hooks runs the files of /etc/magrathea/hooks.d as root at the events of the agent (start, connected, disconnected, addresses-changed, routes-changed, exit-changed; the event in argv[1], the JSON on stdin). Give the files with environment.etc and mode = \"0755\" (a link into the Nix store is not run)";
      path = lib.mkOption {
        type = lib.types.listOf lib.types.package;
        default = [ ];
        description = "More packages in the PATH of the hooks (coreutils, nftables, iproute2 and systemd are in it).";
      };
    };
    firewall.mode = lib.mkOption {
      type = lib.types.enum [
        "managed"
        "protect"
        "off"
      ];
      default = "managed";
      description = "The firewall mode of a gateway or an exit node (magrathea nebula -firewall): managed (the nftables table magrathea with the NAT and the forwarding), protect (only the rules that protect; you set the NAT and the forwarding), off (no rules of Magrathea; you set all, also the site block, the input limit and the kill switch).";
    };
    firewall.forwardOther = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "A gateway or an exit node: when Magrathea turns on the IP forwarding, also forward the traffic between the other interfaces of the host (magrathea nebula -forward-other; for example for Docker, libvirt or LXD that start later). Default: the forwarding of Magrathea is only for the traffic of the overlay.";
    };
    agent = {
      enable = lib.mkEnableOption "the Magrathea agent and its Nebula";
      dataDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/magrathea";
      };
      tunDev = lib.mkOption {
        type = lib.types.str;
        default = "mg0";
      };
      users = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Users that can use the agent socket (login, admin, …; plans/13). They get the group magrathea-users.";
      };
      polkit = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Polkit decides the agent socket calls of the users that are not in the groups (ADR-0069): the user of the active local session may use the agent and join without the group; a remote session needs the password of an admin. Turns on security.polkit and installs the actions of the agent. false: the groups only.";
      };
      settingsUsers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Users that can change the settings of this host through the agent socket (magrathea settings, magrathea exit; F26 of plan 30). They get the group magrathea-settings. Root can always.";
      };
      nebulaPort = lib.mkOption {
        type = lib.types.nullOr lib.types.port;
        default = null;
        description = "A fixed UDP port of Nebula on this device (release 0.28, plan 36); null: the client setting listen.port decides (default random). This local value wins over the client setting.";
      };
      openFirewall = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "192.168.178.0/24" ];
        description = "Source networks (CIDR) that can reach nebulaPort through the NixOS firewall (release 0.28, plan 36), for example the home LAN: a direct tunnel without hole punching. Empty: none (hole punching opens the firewall for a peer).";
      };
      trustInterface = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Trust the Nebula interface in the NixOS firewall: the Nebula firewall enforces the policy.";
      };
      dns = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "The overlay DNS (plans/21): the agent answers the overlay zone on its overlay addresses, and systemd-resolved sends the zone there.";
      };
      metricsListen = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:9465";
        description = "Address of /metrics, /healthz and /readyz of the agent (plans/12); empty: none.";
      };
      # ADR-0062 (release 0.31): the keys of the device encrypted with wrapping keys in systemd credentials.
      keyProtection = lib.mkOption {
        type = lib.types.enum [
          "auto"
          "off"
        ];
        default = "auto";
        description = "auto: the signing key and the Nebula key of the device are encrypted with two wrapping keys in systemd credentials (sealed with the TPM2 and the host key when the host has a TPM2, else with the host key; ADR-0062); off: plain files (mode 0600 and 0640).";
      };
      # The declarative join (plan 31, question 171).
      joinFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/secrets/magrathea-join";
        description = "A join file (MGJ1 text) as a path in a string (not a Nix path: the token must not go into the store), for example a sops secret. The unit magrathea-agent-join joins once when the device has no state; the file is read as a credential (root can own it).";
      };
      joinName = lib.mkOption {
        type = lib.types.str;
        default = config.networking.hostName;
        defaultText = lib.literalExpression "config.networking.hostName";
        description = "The name of this device for the declarative join.";
      };
      networkFingerprint = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "The fingerprint of the network (hex, magrathea status of the server or the output of server init); necessary with joinFile: the join refuses a join file of another network.";
      };
    };
    tray = {
      enable = lib.mkEnableOption "the desktop app (release 0.29, plan 37): magrathea tray in the graphical session of each user in services.magrathea.agent.users (a systemd user unit; GNOME needs the AppIndicator extension for the icon)";
      networkmanager = lib.mkOption {
        type = lib.types.bool;
        default = config.networking.networkmanager.enable;
        defaultText = lib.literalExpression "config.networking.networkmanager.enable";
        description = "The NetworkManager VPN plugin (release 0.36, ADR-0072): the switch of Magrathea in the network menu of the desktop. The tray adds the profile for its user.";
      };
    };
    server = {
      enable = lib.mkEnableOption "a Magrathea server node and its Nebula (lighthouse)";
      dataDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/magrathea-server";
      };
      # The network fingerprint (hex) for the signer (release 0.18, ADR-0052, question 179): the trust anchor of
      # the check of the manifests. null: from node.json of the node, at the first start, when the signer has none.
      networkFingerprint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
      };
      apiPort = lib.mkOption {
        type = lib.types.port;
        default = 4242;
      };
      nebulaPort = lib.mkOption {
        type = lib.types.port;
        default = 4242;
      };
      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = true;
      };
      metricsListen = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:9464";
        description = "Address of /metrics, /healthz and /readyz of the node (plans/12); empty: none.";
      };
      dns = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "The overlay DNS on the host of the node (plan 26): the node answers the overlay zone on its overlay addresses, and systemd-resolved sends the zone there.";
      };
      auditSyslog = lib.mkOption {
        type = lib.types.str;
        default = "";
        example = "tls://siem.example.org:6514";
        description = "Syslog target of the audit events of this node (RFC 5424): tls://host:port[?ca=<file>], or tcp://, udp:// to the loopback, or unix:///dev/log; empty: none.";
      };
      oidcPublicOnly = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "The node connects to an IdP only at a public address: not to the loopback, private, link-local or shared addresses, and not through a proxy (S-20).";
      };
      backupSpool = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "/var/lib/magrathea-backup";
        description = "The spool folder of the automatic backups (a spool target, plan 44): mode 2750, the group magrathea-backup (an external tool in this group takes the files); null: none.";
      };
    };
    # The edge (release 0.22, plan 32 §4 and §12.5): the public component of the networks of an organization.
    edge = {
      enable = lib.mkEnableOption "the Magrathea edge (magrathea edge, the user magrathea-edge)";
      settings = lib.mkOption {
        type = (pkgs.formats.yaml { }).type;
        default = { };
        example = lib.literalExpression ''
          {
            tls.mode = "acme";
            tls.acme = { accept_terms = true; email = "admin@example.org"; state_dir = "/var/lib/magrathea-edge/acme"; };
            hosts = [ { name = "join.example.org"; } ];
            networks = [ { host = "join.example.org"; network = "prod"; fingerprint = "5f3a…"; listed = true; } ];
          }
        '';
        description = "The configuration of the edge (doc/admin/edge.md) as Nix; it becomes the YAML file. For the TLS mode acme, the state directory /var/lib/magrathea-edge/acme.";
      };
      configFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "A configuration file outside the store (for example with a fingerprint that the host gets later); it replaces settings.";
      };
      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Open the TCP ports 443 and 80 (80: the ACME challenge HTTP-01 and the redirect to HTTPS).";
      };
      extraGroups = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "acme" ];
        description = "More groups of the user magrathea-edge, for example to read the certificate files of security.acme (the TLS mode files).";
      };
    };
  };

  config = lib.mkMerge [
    {
      # Release 0.33 (plan 41 §2.5, ADR-0067): the minimal build magrathea-agent is a package for a device only.
      assertions = [
        {
          assertion =
            (cfg.package.pname or "") != "magrathea-agent"
            || !(cfg.server.enable || cfg.edge.enable || cfg.tray.enable);
          message = "services.magrathea.package is the minimal build magrathea-agent: it has no server, edge or tray; use the full package magrathea for them";
        }
      ];
    }
    (lib.mkIf cfg.edge.enable {
      users.groups.magrathea-edge = { };
      users.users.magrathea-edge = {
        isSystemUser = true;
        group = "magrathea-edge";
        extraGroups = cfg.edge.extraGroups;
      };
      networking.firewall.allowedTCPPorts = lib.mkIf cfg.edge.openFirewall [
        443
        80
      ];
      # The same as contrib/systemd/magrathea-edge.service.
      systemd.services.magrathea-edge = {
        description = "Magrathea edge (the public component, plan 32 §4)";
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        restartTriggers = lib.optional (cfg.edge.configFile == null) edgeConfig;
        serviceConfig = sandbox // {
          ExecStart = "${bin} edge -config ${if cfg.edge.configFile != null then cfg.edge.configFile else edgeConfig}";
          ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
          User = "magrathea-edge";
          Group = "magrathea-edge";
          UMask = "0077";
          NoNewPrivileges = true;
          PrivateDevices = true;
          ProtectKernelTunables = true;
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
          StateDirectory = "magrathea-edge";
          StateDirectoryMode = "0700";
          Restart = "always";
          RestartSec = 5;
        };
      };
    })
    # ADR-0062 (release 0.31): root makes the two wrapping keys one time; the agent loads both, Nebula only nebula-key
    # (contrib/systemd has the same units).
    (lib.mkIf (cfg.agent.enable && cfg.agent.keyProtection == "auto") (
      let
        d = cfg.agent.dataDir;
        both = [
          "agent-key:${d}/agent-key.cred"
          "nebula-key:${d}/nebula-key.cred"
        ];
        keyUnit = {
          requires = [ "magrathea-agent-key.service" ];
          after = [ "magrathea-agent-key.service" ];
        };
      in
      {
        systemd.services.magrathea-agent-key = {
          stopIfChanged = false; # question 436 (refer to nebulaUnit)
          description = "Make the wrapping keys of the Magrathea device keys (once; ADR-0062)";
          # The unit runs when one credential is missing: a device of an earlier release gets services-key (plan 61).
          unitConfig.ConditionPathExists = [
            "|!${d}/nebula-key.cred"
            "|!${d}/services-key.cred"
          ];
          environment = helpers;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${bin} agent -dir ${d} -make-wrapping-keys";
            # S-55: root writes into the directory of the user magrathea (each file as a new file); the sandbox keeps
            # /usr, /boot and /etc read-only (systemd-creds may make the host key in /var/lib/systemd).
            ProtectSystem = "full";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateNetwork = true;
            NoNewPrivileges = true;
          };
        };
        systemd.services.magrathea-agent = keyUnit // {
          serviceConfig.LoadCredentialEncrypted = both ++ [ "services-key:${d}/services-key.cred" ];
        };
        # Plan 61 §5: the keys of the services have their own wrapping key (not the keys of the device keys).
        systemd.services.magrathea-services = keyUnit // {
          serviceConfig.LoadCredentialEncrypted = [ "services-key:${d}/services-key.cred" ];
        };
        systemd.services.magrathea-nebula = keyUnit // {
          serviceConfig.LoadCredentialEncrypted = [ "nebula-key:${d}/nebula-key.cred" ];
        };
        # Plan 58: the keys of the WireGuard bridges are encrypted with nebula-key.
        systemd.services.magrathea-wgbridge = keyUnit // {
          serviceConfig.LoadCredentialEncrypted = [ "nebula-key:${d}/nebula-key.cred" ];
        };
        systemd.services.magrathea-agent-join = lib.mkIf (cfg.agent.joinFile != null) (
          keyUnit
          // {
            serviceConfig.LoadCredentialEncrypted = both;
          }
        );
      }
    ))
    (lib.mkIf (cfg.agent.enable || cfg.server.enable) (
    lib.mkMerge [
      {
        users.groups.magrathea = { };
        users.groups.magrathea-nebula = { };
        users.groups.magrathea-users = { };
        users.groups.magrathea-settings = { };
        users.users.magrathea = {
          isSystemUser = true;
          group = "magrathea";
          extraGroups = [ "magrathea-users" ]; # to give the agent socket to this group
        };
        users.users.magrathea-nebula = {
          isSystemUser = true;
          group = "magrathea-nebula";
          extraGroups = [ "magrathea" ];
        };
        users.groups.magrathea-services = { };
        users.users.magrathea-services = {
          isSystemUser = true;
          group = "magrathea-services";
        };
        environment.systemPackages = [ cfg.package ];
      }

      (lib.mkIf cfg.agent.enable {
        # setgid: the files of the agent (0640) get the group of Nebula.
        # The state directory (dataDir can be outside /var/lib: no StateDirectory=). The units make the runtime
        # directories (/run/magrathea, /run/magrathea-agent).
        systemd.tmpfiles.rules = [ "d ${cfg.agent.dataDir} 0750 magrathea magrathea -" ];
        users.users = lib.mkMerge [
          (lib.genAttrs cfg.agent.users (_: {
            extraGroups = [ "magrathea-users" ];
          }))
          (lib.genAttrs cfg.agent.settingsUsers (_: {
            extraGroups = [ "magrathea-settings" ];
          }))
        ];
        # ADR-0066: the unit does not start while the user disconnected the device (its path unit would start it).
        systemd.services.magrathea-nebula = lib.recursiveUpdate (nebulaUnit "Magrathea Nebula" cfg.agent.dataDir "magrathea") {
          unitConfig.ConditionPathExists = "!${cfg.agent.dataDir}/disconnected";
        };
        # ADR-0066: off while the user disconnected the device (the agent stops and starts it with the service).
        systemd.paths.magrathea-nebula = lib.recursiveUpdate (pathUnit "${cfg.agent.dataDir}/current/nebula.yml" "magrathea-nebula.service") {
          unitConfig.ConditionPathExists = "!${cfg.agent.dataDir}/disconnected";
        };
        # Plan 58: the WireGuard bridges of this host, each in its own network namespace (contrib/systemd has the same
        # unit). CAP_SYS_ADMIN only for the namespaces: each bridge process drops it before it reads from the network.
        systemd.services.magrathea-wgbridge = lib.recursiveUpdate (wgbridgeUnit
          "Magrathea WireGuard bridges of this host (each in its own network namespace)"
          "-dir ${cfg.agent.dataDir}" "magrathea-wgbridge") {
          unitConfig.ConditionPathExists = "!${cfg.agent.dataDir}/disconnected";
        };
        systemd.paths.magrathea-wgbridge = {
          wantedBy = [ "multi-user.target" ];
          pathConfig = {
            PathExistsGlob = "${cfg.agent.dataDir}/current/wgb_*.pb";
            Unit = "magrathea-wgbridge.service";
          };
          unitConfig.ConditionPathExists = "!${cfg.agent.dataDir}/disconnected";
        };
        systemd.services.magrathea-services = servicesUnit cfg.agent.dataDir;
        systemd.paths.magrathea-services = {
          wantedBy = [ "multi-user.target" ];
          pathConfig = {
            PathExistsGlob = "${cfg.agent.dataDir}/current/dsi_*.svc";
            Unit = "magrathea-services.service";
          };
          unitConfig.ConditionPathExists = "!${cfg.agent.dataDir}/disconnected";
        };
        systemd.services.magrathea-agent =
          lib.recursiveUpdate
            (magratheaUnit "Magrathea agent"
              ("${bin} agent ${agentFlags} -socket /run/magrathea-agent/agent.sock -socket-group magrathea-users -settings-group magrathea-settings -nebula-unit magrathea-nebula.service${lib.optionalString cfg.agent.polkit " -polkit"} -metrics-listen '${cfg.agent.metricsListen}' -identity-dir /var/lib/magrathea-identity"
                + lib.optionalString (cfg.agent.nebulaPort != null) " -listen-port ${toString cfg.agent.nebulaPort}"
                # "Forget network" names the join file, so that the admin removes it (plan 41 §2.2, P-07).
                + lib.optionalString (cfg.agent.joinFile != null) " -join-file ${lib.escapeShellArg (toString cfg.agent.joinFile)}")
              "magrathea-agent"
              cfg.agent.dataDir
            )
            {
              # Only this capability: the stub resolver of the overlay DNS on the overlay addresses, port 53 (plans/21).
              serviceConfig.AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
              serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
              # Plan 40 (ADR-0065): the agent also runs before the join (the mode "not joined": the guided onboarding
              # on its socket for the members of magrathea-users).
              wantedBy = [ "multi-user.target" ];
              # Plan 71 §6: the manifest chain for the backends of services (no secret); not below /run: a container
              # would keep a mount of a deleted folder.
              serviceConfig.StateDirectory = "magrathea-identity";
              serviceConfig.StateDirectoryMode = "0755";
            };
        systemd.paths.magrathea-agent = pathUnit "${cfg.agent.dataDir}/agent.json" "magrathea-agent.service";
        # Plan 54: the local hooks of the host admin, as root (off by default).
        systemd.services.magrathea-hooks = lib.mkIf cfg.hooks.enable {
          description = "Magrathea local hooks";
          after = [ "magrathea-agent.service" ];
          wantedBy = [ "multi-user.target" ];
          path = [
            pkgs.coreutils
            pkgs.nftables
            pkgs.iproute2
            pkgs.systemd
          ]
          ++ cfg.hooks.path;
          serviceConfig = {
            ExecStart = "${bin} hooks -socket /run/magrathea-agent/agent.sock -agent-dir ${cfg.agent.dataDir}";
            Restart = "always";
            RestartSec = 5;
          };
        };
        networking.firewall.trustedInterfaces = lib.mkIf cfg.agent.trustInterface [ cfg.agent.tunDev ];
        # Release 0.29 (plan 37): the tray in the graphical session; only for the users of the agent socket.
        systemd.user.services.magrathea-tray = lib.mkIf cfg.tray.enable {
          description = "Magrathea tray";
          wantedBy = [ "graphical-session.target" ];
          partOf = [ "graphical-session.target" ];
          after = [ "graphical-session.target" ];
          unitConfig.ConditionGroup = "magrathea-users";
          # "Open Magrathea" starts xdg-open, and xdg-open the browser of the desktop: NixOS gives each unit its own PATH,
          # so the unit needs xdg-utils, the programs of the system and the programs of the user (%u: the user).
          path = [
            pkgs.xdg-utils
            "/run/current-system/sw"
            "/etc/profiles/per-user/%u"
          ];
          serviceConfig = {
            ExecStart = "${bin} tray";
            Restart = "on-failure";
            RestartSec = 10;
          };
        };
        # Release 0.36 (ADR-0072): the NetworkManager VPN plugin; the tray adds the profile.
        networking.networkmanager.plugins = lib.mkIf (cfg.tray.enable && cfg.tray.networkmanager) [ nmPlugin ];
        services.dbus.packages = lib.mkIf (cfg.tray.enable && cfg.tray.networkmanager) [ nmPlugin ];
        # Release 0.28 (plan 36): the fixed Nebula port from the listed source networks (both firewall backends).
        # S-41 (SR-2026-12-02): each backend its rules (the nftables firewall refuses extraCommands).
        networking.firewall.extraCommands = lib.mkIf (cfg.agent.openFirewall != [ ] && cfg.agent.nebulaPort != null && !config.networking.nftables.enable) (
          lib.concatMapStringsSep "\n" (
            src:
            "${if lib.hasInfix ":" src then "ip6tables" else "iptables"} -A nixos-fw -p udp --dport ${toString cfg.agent.nebulaPort} -s ${src} -j nixos-fw-accept"
          ) cfg.agent.openFirewall
        );
        networking.firewall.extraInputRules = lib.mkIf (cfg.agent.openFirewall != [ ] && cfg.agent.nebulaPort != null && config.networking.nftables.enable) (
          lib.concatMapStringsSep "\n" (
            src:
            "${if lib.hasInfix ":" src then "ip6" else "ip"} saddr ${src} udp dport ${toString cfg.agent.nebulaPort} accept"
          ) cfg.agent.openFirewall
        );
        # dhcpcd does not manage the Nebula interface: through resolvconf, it removed the link DNS (VM test dns).
        networking.dhcpcd.denyInterfaces = [ cfg.agent.tunDev ];
        # ADR-0084 (contrib/networkmanager/90-magrathea.conf): NetworkManager does not manage the Nebula interface; else it
        # deactivates it before a sleep and at "networking off" and removes its addresses.
        networking.networkmanager.unmanaged = [ "interface-name:${cfg.agent.tunDev}" ];
        # The overlay DNS (plans/21, question 86): the same rule as contrib/polkit (magrathea install). ADR-0069:
        # polkit decides the agent socket calls of the other users (the actions of the agent).
        # ADR-0066: the same file has the rule of the switch (the agent starts and stops magrathea-nebula).
        security.polkit = {
          enable = lib.mkDefault true;
          extraConfig = builtins.readFile ../contrib/polkit/50-magrathea.rules;
        };
        environment.systemPackages = lib.optional cfg.agent.polkit (
          pkgs.runCommand "magrathea-agent-polkit" { } ''
            install -Dm644 ${../contrib/polkit/org.magrathea.agent.policy} $out/share/polkit-1/actions/org.magrathea.agent.policy
          ''
        ) ++ [
          # A join file as the last argument: opened here, as the caller, and given as descriptor 3 (the user
          # magrathea can not read a file in the home directory of the admin; no copy of the token on a disk).
          # S-64 (SR-2026-12-02b): through the agent in the mode "not joined" when it runs (encrypted keys at once).
          (pkgs.writeShellScriptBin "magrathea-join" ''
            args=("$@")
            if [ ''${#args[@]} -gt 0 ] && [ -f "''${args[-1]}" ]; then
              file=''${args[-1]}
              unset 'args[-1]'
              exec 3<"$file"
              exec ${runAs} ${bin} join ${agentFlags} -agent-socket /run/magrathea-agent/agent.sock "''${args[@]}" -join-fd 3
            fi
            exec ${runAs} ${bin} join ${agentFlags} -agent-socket /run/magrathea-agent/agent.sock "$@"
          '')
        ];
        # The declarative join (plan 31, question 171); the same as contrib/systemd/magrathea-agent-join.service.
        assertions = [
          {
            assertion = cfg.agent.joinFile == null || cfg.agent.networkFingerprint != "";
            message = "services.magrathea.agent.joinFile needs services.magrathea.agent.networkFingerprint";
          }
          {
            # Release 0.28 (plan 36).
            assertion = cfg.agent.openFirewall == [ ] || cfg.agent.nebulaPort != null;
            message = "services.magrathea.agent.openFirewall needs services.magrathea.agent.nebulaPort";
          }
        ];
        systemd.services.magrathea-agent-join = lib.mkIf (cfg.agent.joinFile != null) {
          description = "Magrathea: the join of this device (once, while it has no state)";
          wantedBy = [ "multi-user.target" ];
          after = [ "network-online.target" ];
          wants = [ "network-online.target" ];
          unitConfig.ConditionPathExists = [
            "!${cfg.agent.dataDir}/agent.json"
            # "Forget network" (plan 41 §2.2, P-07): no new join of the same file after a forget.
            "!${cfg.agent.dataDir}/forgotten"
            cfg.agent.joinFile
          ];
          environment = helpers // {
            MAGRATHEA_JOIN_FINGERPRINT = cfg.agent.networkFingerprint;
          };
          serviceConfig = sandbox // {
            Type = "oneshot";
            User = "magrathea";
            Group = "magrathea";
            UMask = "0027";
            NoNewPrivileges = true;
            ReadWritePaths = [ cfg.agent.dataDir ];
            LoadCredential = [ "join:${cfg.agent.joinFile}" ];
            ExecStart = "${bin} join ${agentFlags} -name ${lib.escapeShellArg cfg.agent.joinName} -fingerprint \${MAGRATHEA_JOIN_FINGERPRINT} %d/join";
            # A server node that does not answer yet: try again.
            Restart = "on-failure";
            RestartSec = 30;
          };
        };
      })

      (lib.mkIf cfg.server.enable {
        systemd.tmpfiles.rules = [
          "d ${cfg.server.dataDir} 0750 magrathea magrathea -"
        ]
        ++ lib.optional (cfg.server.backupSpool != null) "d ${cfg.server.backupSpool} 2750 magrathea magrathea-backup -";
        users.groups.magrathea-backup = { };
        # The signer (ADR-0049): its own user; the user of the server node may use its socket.
        users.groups.magrathea-signer = { };
        users.users.magrathea-signer = {
          isSystemUser = true;
          group = "magrathea-signer";
        };
        users.users.magrathea.extraGroups = [ "magrathea-signer" ];
        # The wrapping key of the signer, once: a systemd credential (the TPM when the host has one).
        systemd.services.magrathea-signer-key = {
          stopIfChanged = false; # question 436 (refer to nebulaUnit)
          description = "Make the wrapping key of the Magrathea signer (once; ADR-0049)";
          environment = helpers;
          # Also for the file of the seal (S-366): a credential of an older release gets it.
          unitConfig.ConditionPathExists = [
            "|!${signerDir}/wrapping-key.cred"
            "|!${signerDir}/key-protection"
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${bin} signer -dir ${signerDir} -make-wrapping-key";
            ProtectSystem = "full";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateNetwork = true;
            NoNewPrivileges = true;
          };
        };
        systemd.services.magrathea-signer = {
          stopIfChanged = false; # question 436 (refer to nebulaUnit)
          description = "Magrathea signer: the keys of the server node (ADR-0049)";
          requires = [ "magrathea-signer-key.service" ];
          after = [ "magrathea-signer-key.service" ];
          serviceConfig = sandbox // {
            # The keys of server init, server join and older installations move into the signer (encrypted).
            # The network fingerprint (ADR-0052): the option, else node.json, only when the signer has none.
            ExecStartPre = "+${bin} signer -dir ${signerDir} -import ${cfg.server.dataDir}/keys -import-only -owner magrathea-signer"
              + lib.optionalString (cfg.server.networkFingerprint != null) " -fingerprint ${cfg.server.networkFingerprint}";
            ExecStart = "${bin} signer -dir ${signerDir} -socket ${signerSocket}";
            User = "magrathea-signer";
            Group = "magrathea-signer";
            UMask = "0077";
            LoadCredentialEncrypted = "wrapping-key:${signerDir}/wrapping-key.cred";
            StateDirectory = "magrathea-signer";
            StateDirectoryMode = "0700";
            # The socket: the group magrathea-signer (the user of the server node) may connect.
            RuntimeDirectory = "magrathea-signer";
            RuntimeDirectoryMode = "0750";
            NoNewPrivileges = true;
            CapabilityBoundingSet = "";
            # No network: only the Unix socket.
            PrivateNetwork = true;
            RestrictAddressFamilies = [ "AF_UNIX" ];
            PrivateDevices = true;
            ProtectKernelTunables = true;
            Restart = "always";
            RestartSec = 5;
          };
        };
        systemd.paths.magrathea-signer = pathUnit "${cfg.server.dataDir}/node.json" "magrathea-signer.service";
        # ADR-0100: the two wrapping keys of the server process, once (contrib/systemd/magrathea-server-key.service):
        # server-key (the credential key and the share key) and server-nebula-key.cred with the name nebula-key (the
        # Nebula key and the keys of the bridges; the units of the server, of its Nebula and of its bridges load it).
        systemd.services.magrathea-server-key = {
          stopIfChanged = false; # question 436 (refer to nebulaUnit)
          description = "Make the wrapping keys of the Magrathea server process (once; ADR-0100)";
          environment = helpers;
          unitConfig.ConditionPathExists = [
            "|!${cfg.server.dataDir}/server-key.cred"
            "|!${cfg.server.dataDir}/server-nebula-key.cred"
            "|!${cfg.server.dataDir}/key-protection"
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${bin} server -dir ${cfg.server.dataDir} -make-wrapping-keys";
            ProtectSystem = "full";
            ProtectHome = true;
            PrivateTmp = true;
            PrivateNetwork = true;
            NoNewPrivileges = true;
          };
        };
        systemd.services.magrathea-server-nebula = lib.recursiveUpdate
          (nebulaUnit "Magrathea server node Nebula (lighthouse)" "${cfg.server.dataDir}/nebula"
            "magrathea-server")
          {
            requires = [ "magrathea-server-key.service" ];
            after = [ "magrathea-server-key.service" ];
            serviceConfig.LoadCredentialEncrypted = [ "nebula-key:${serverNebulaKey}" ];
          };
        systemd.paths.magrathea-server-nebula = pathUnit "${cfg.server.dataDir}/nebula/current/nebula.yml" "magrathea-server-nebula.service";
        # Plan 58 §9: the WireGuard bridges of the server node (the keys encrypted with nebula-key, ADR-0100).
        systemd.services.magrathea-server-wgbridge = lib.recursiveUpdate (wgbridgeUnit
          "Magrathea WireGuard bridges of this server node (each in its own network namespace)"
          "-server -dir ${cfg.server.dataDir} -nebula-runtime-dir /run/magrathea-server" "magrathea-server-wgbridge") {
            requires = [ "magrathea-server-key.service" ];
            after = [ "magrathea-server-key.service" ];
            serviceConfig.LoadCredentialEncrypted = [ "nebula-key:${serverNebulaKey}" ];
          };
        systemd.paths.magrathea-server-wgbridge = {
          wantedBy = [ "multi-user.target" ];
          pathConfig = {
            PathExistsGlob = "${cfg.server.dataDir}/nebula/current/wgb_*.pb";
            Unit = "magrathea-server-wgbridge.service";
          };
        };
        systemd.services.magrathea-server =
          lib.recursiveUpdate
            (magratheaUnit "Magrathea server node"
              "${bin} server run -dir ${cfg.server.dataDir} -metrics-listen '${cfg.server.metricsListen}' -signer-socket ${signerSocket}${
                lib.optionalString (!cfg.server.dns) " -dns=false"
              }${lib.optionalString (cfg.server.auditSyslog != "") " -audit-syslog '${cfg.server.auditSyslog}'"}${
                lib.optionalString cfg.server.oidcPublicOnly " -oidc-public-only"
              }${lib.optionalString (cfg.server.backupSpool != null) " -backup-spool ${cfg.server.backupSpool}"}"
              null
              cfg.server.dataDir
            )
            {
              # Only this capability: the stub resolver of the overlay DNS on the overlay addresses, port 53 (plan 26).
              serviceConfig.AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
              serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
              # ADR-0063: an old voter after a recovery stops with 78 until `magrathea server rejoin`.
              serviceConfig.RestartPreventExitStatus = [ 78 ];
              # The spool folder of the automatic backups (plan 44 §3.6).
              serviceConfig.ReadWritePaths = [
                cfg.server.dataDir
              ]
              ++ lib.optional (cfg.server.backupSpool != null) cfg.server.backupSpool;
              # The path unit does not start it again while the marker exists.
              unitConfig.ConditionPathExists = "!${cfg.server.dataDir}/stale-voter";
              # The keys are in the signer process (ADR-0049); the wrapping keys of the server process (ADR-0100).
              requires = [
                "magrathea-signer.service"
                "magrathea-server-key.service"
              ];
              after = [
                "network-online.target"
                "magrathea-signer.service"
                "magrathea-server-key.service"
              ];
              serviceConfig.LoadCredentialEncrypted = [
                "server-key:${cfg.server.dataDir}/server-key.cred"
                "nebula-key:${serverNebulaKey}"
              ];
            };
        # dhcpcd does not manage the Nebula interface of the node (as for the agent; plan 26).
        networking.dhcpcd.denyInterfaces = [ "mg-server" ];
        # The overlay DNS (plan 26): the same rule as contrib/polkit (magrathea install -server).
        security.polkit = lib.mkIf cfg.server.dns {
          enable = lib.mkDefault true;
          extraConfig = builtins.readFile ../contrib/polkit/50-magrathea.rules;
        };
        systemd.paths.magrathea-server = pathUnit "${cfg.server.dataDir}/node.json" "magrathea-server.service";
        networking.firewall = lib.mkIf cfg.server.openFirewall {
          allowedTCPPorts = [ cfg.server.apiPort ];
          allowedUDPPorts = [ cfg.server.nebulaPort ];
          trustedInterfaces = [ "mg-server" ];
        };
        environment.systemPackages = [
          # The same as contrib/bin/magrathea-server-init: server init runs as magrathea; the script moves the
          # offline root key to the path of -root-key (root, 0600). The requests of a detached root (-root-pub) go
          # into the temporary directory; put the signature file there too.
          (pkgs.writeShellScriptBin "magrathea-server-init" ''
            set -e
            PATH=${lib.makeBinPath [ pkgs.coreutils ]}:$PATH
            tmp=$(mktemp -d)
            chown magrathea "$tmp"
            key="" next="" haskey=""
            for a do
              shift
              if [ -n "$next" ]; then
                key=$a next=""
                set -- "$@" "$tmp/root.key"
                continue
              fi
              case $a in
              -root-key | --root-key) next=1 haskey=1 ;;
              -root-key=* | --root-key=*) key=''${a#*=} haskey=1 a="-root-key=$tmp/root.key" ;;
              esac
              set -- "$@" "$a"
            done
            # An empty -root-key (S-375): server init would write the key, and the script removed it.
            if [ -n "$haskey" ] && [ -z "$key" ]; then
              echo "magrathea-server-init: -root-key needs a path" >&2
              rm -rf "$tmp"
              exit 2
            fi
            if [ -n "$key" ] && { [ -e "$key" ] || [ ! -d "$(dirname -- "$key")" ]; }; then
              echo "magrathea-server-init: $key exists, or its directory does not exist" >&2
              rm -rf "$tmp"
              exit 1
            fi
            rc=0
            ${runAs} ${bin} server init -dir ${cfg.server.dataDir} \
              -api-port ${toString cfg.server.apiPort} -nebula-port ${toString cfg.server.nebulaPort} \
              -nebula-socket /run/magrathea-server/nebula.sock -nebula-socket-group magrathea \
              -root-request-dir "$tmp" "$@" || rc=$?
            if [ "$rc" = 0 ] && [ -n "$key" ]; then
              if ! install -m 0600 -o root -g root "$tmp/root.key" "$key"; then
                echo "magrathea-server-init: the offline root key is in $tmp/root.key: move it now" >&2
                exit 1
              fi
            fi
            rm -rf "$tmp"
            exit "$rc"
          '')
          # The same as contrib/bin/magrathea-server-join (plans/23).
          (pkgs.writeShellScriptBin "magrathea-server-join" ''
            set -e
            dir=${cfg.server.dataDir}
            case "$1" in
            prepare)
              shift
              exec ${runAs} ${bin} server prepare-join -dir "$dir" \
                -api-port ${toString cfg.server.apiPort} -nebula-port ${toString cfg.server.nebulaPort} \
                -out "$dir/join-request.mgnode" \
                -nebula-socket /run/magrathea-server/nebula.sock -nebula-socket-group magrathea "$@"
              ;;
            complete)
              shift
              exec ${runAs} ${bin} server join -dir "$dir" "$@"
              ;;
            *)
              echo "usage: magrathea-server-join prepare -name <name> -endpoint <host> | complete -fingerprint <hex> https://<node>:<port>" >&2
              exit 2
              ;;
            esac
          '')
        ];
      })
    ]
  ))
  ];
}
