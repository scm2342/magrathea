# FROZEN: the NixOS module of v0.1.0 (git show v0.1.0:nix/module.nix), for the VM test upgrade-v0.1.0. Do not edit.
# NixOS module of Magrathea (plans/18, plans/09): services.magrathea.agent and services.magrathea.server.
# Each makes two units (ADR-0009): Nebula (`magrathea nebula`, user magrathea-nebula, CAP_NET_ADMIN) and the
# Magrathea process (user magrathea). Nebula starts from the current generation without Magrathea (08 G5).
#
# Phase 1: the enrollment and the server init run as the user magrathea through the wrappers magrathea-join and
# magrathea-server-init (as root). The users in services.magrathea.agent.users use login, credential and admin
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
  runAs = "${pkgs.util-linux}/bin/runuser -u magrathea --";

  agentFlags = lib.escapeShellArgs [
    "-dir"
    cfg.agent.dataDir
    "-nebula-socket"
    "/run/magrathea/nebula.sock"
    "-nebula-socket-group"
    "magrathea"
    "-tun-dev"
    cfg.agent.tunDev
  ];

  # Nebula of a generation directory: started by a path unit when the first generation exists.
  nebulaUnit = description: base: socketDir: {
    inherit description;
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    serviceConfig = {
      ExecStart = "${bin} nebula -config ${base}/current/nebula.yml";
      ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
      User = "magrathea-nebula";
      Group = "magrathea-nebula";
      SupplementaryGroups = [ "magrathea" ];
      AmbientCapabilities = [ "CAP_NET_ADMIN" ];
      CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
      Restart = "always";
      RestartSec = 2;
      Type = "notify";
      NotifyAccess = "main";
      ReadWritePaths = [ socketDir ];
    };
  };

  magratheaUnit = description: exec: {
    inherit description;
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    serviceConfig = {
      ExecStart = exec;
      User = "magrathea";
      Group = "magrathea";
      UMask = "0027";
      Restart = "always";
      RestartSec = 5;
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
      description = "The magrathea package.";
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
      trustInterface = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Trust the Nebula interface in the NixOS firewall: the Nebula firewall enforces the policy.";
      };
      metricsListen = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:9465";
        description = "Address of /metrics, /healthz and /readyz of the agent (plans/12); empty: none.";
      };
    };
    server = {
      enable = lib.mkEnableOption "a Magrathea server node and its Nebula (lighthouse)";
      dataDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/magrathea-server";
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
    };
  };

  config = lib.mkIf (cfg.agent.enable || cfg.server.enable) (
    lib.mkMerge [
      {
        users.groups.magrathea = { };
        users.groups.magrathea-nebula = { };
        users.groups.magrathea-users = { };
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
        environment.systemPackages = [ cfg.package ];
      }

      (lib.mkIf cfg.agent.enable {
        # setgid: the files of the agent (0640) get the group of Nebula.
        systemd.tmpfiles.rules = [
          "d ${cfg.agent.dataDir} 2750 magrathea magrathea-nebula -"
          "d /run/magrathea 0750 magrathea-nebula magrathea -"
          # The agent socket: a separate directory, so that its users can not reach the Nebula control socket.
          "d /run/magrathea-agent 0750 magrathea magrathea-users -"
        ];
        users.users = lib.genAttrs cfg.agent.users (_: {
          extraGroups = [ "magrathea-users" ];
        });
        systemd.services.magrathea-nebula = nebulaUnit "Magrathea Nebula" cfg.agent.dataDir "/run/magrathea";
        systemd.paths.magrathea-nebula = pathUnit "${cfg.agent.dataDir}/current/nebula.yml" "magrathea-nebula.service";
        systemd.services.magrathea-agent =
          magratheaUnit "Magrathea agent"
            "${bin} agent ${agentFlags} -socket /run/magrathea-agent/agent.sock -socket-group magrathea-users -metrics-listen '${cfg.agent.metricsListen}'";
        systemd.paths.magrathea-agent = pathUnit "${cfg.agent.dataDir}/agent.json" "magrathea-agent.service";
        networking.firewall.trustedInterfaces = lib.mkIf cfg.agent.trustInterface [ cfg.agent.tunDev ];
        environment.systemPackages = [
          (pkgs.writeShellScriptBin "magrathea-join" ''exec ${runAs} ${bin} join ${agentFlags} "$@"'')
        ];
      })

      (lib.mkIf cfg.server.enable {
        systemd.tmpfiles.rules = [
          "d ${cfg.server.dataDir} 2750 magrathea magrathea-nebula -"
          "d /run/magrathea-server 0750 magrathea-nebula magrathea -"
        ];
        systemd.services.magrathea-server-nebula =
          nebulaUnit "Magrathea server node Nebula (lighthouse)" "${cfg.server.dataDir}/nebula"
            "/run/magrathea-server";
        systemd.paths.magrathea-server-nebula =
          pathUnit "${cfg.server.dataDir}/nebula/current/nebula.yml"
            "magrathea-server-nebula.service";
        systemd.services.magrathea-server = magratheaUnit "Magrathea server node" "${bin} server run -dir ${cfg.server.dataDir} -metrics-listen '${cfg.server.metricsListen}'";
        systemd.paths.magrathea-server = pathUnit "${cfg.server.dataDir}/node.json" "magrathea-server.service";
        networking.firewall = lib.mkIf cfg.server.openFirewall {
          allowedTCPPorts = [ cfg.server.apiPort ];
          allowedUDPPorts = [ cfg.server.nebulaPort ];
          trustedInterfaces = [ "mg-server" ];
        };
        environment.systemPackages = [
          (pkgs.writeShellScriptBin "magrathea-server-init" ''
            exec ${runAs} ${bin} server init -dir ${cfg.server.dataDir} \
              -api-port ${toString cfg.server.apiPort} -nebula-port ${toString cfg.server.nebulaPort} \
              -nebula-socket /run/magrathea-server/nebula.sock -nebula-socket-group magrathea "$@"
          '')
        ];
      })
    ]
  );
}
