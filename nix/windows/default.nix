# The Windows tests (plan 52 §5, ADR-0082): the test image from the ISO of the owner (image), the tests, and each test
# as a derivation on the image (runs.<test>), all in the Nix sandbox. The devshell commands windows-image and
# windows-run (installer, runner) run the same scripts outside the sandbox: a fallback with the QEMU monitor.
{
  lib,
  pkgs,
  testers,
  callPackage,
  requireFile,
  fetchurl,
  linkFarm,
  OVMFFull,
  magrathea,
  magratheaWindows,
}:
let
  isoName = "Windows11_Client_x64_en-us_26300_9457.iso";
  common = rec {
    iso = requireFile {
      name = isoName;
      sha256 = "0l56bsskckksdjwa528gcf356d7b98bv3v6c74xz72mw6bghfhxx";
      message = ''
        The Windows test image needs the Windows 11 ISO of the owner (plan 52 §5.1). Add it to the store once:
          nix-store --add-fixed sha256 ${isoName}
      '';
    };
    msi = fetchurl {
      url = "https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64-v10.4.0.0.msi";
      sha256 = "788d8643464a01eb63640a2fd746f9ed23d106b5a901a35f88dc8cd40e446ac9";
    };
    ovmf = "${OVMFFull.fd}/FV";
    cpu = import ./cpu.nix;
    # The files of the setup CD.
    src = linkFarm "windows-setup-files" {
      "autounattend.xml" = ./autounattend.xml;
      "setup.ps1" = ./setup.ps1;
      "seed.ps1" = ./seed.ps1;
    };
    # The environment of install.sh.
    installEnv = ''
      export ISO=${iso} OVMF=${ovmf} MSI=${msi} SRC=${src} CPU=${lib.escapeShellArg cpu} PCORES=${./pcores.sh}
    '';
  };
  # The tests (runs.<test> and windows-run): shell scripts that run.sh sources (with win, win_copy and $out).
  tests = {
    spike = callPackage ./spike.nix { inherit magrathea magratheaWindows; };
    level-a = callPackage ./level-a.nix { inherit magrathea; };
    winpeer = callPackage ./winpeer.nix { };
    # Plan 60 step a: the spike ca-trust (plans/spikes/ca-trust.md).
    catrust = callPackage ./catrust.nix { };
    services = callPackage ./services.nix { inherit magrathea magratheaWindows; };
  };
  # Level C (step k) needs a person: only windows-run has it (no derivation in runs).
  tools = callPackage ./run.nix {
    inherit common;
    tests = tests // {
      level-c = callPackage ./level-c.nix { inherit magratheaWindows; };
    };
  };
  image = callPackage ./image.nix { inherit common; };
in
{
  inherit (common) iso cpu;
  inherit tests image;
  inherit (tools) installer runner;
  # Each test as a derivation on the image of the store (ADR-0082), for example runs.spike.
  runs = lib.mapAttrs (
    name: script:
    callPackage ./test.nix {
      inherit
        common
        image
        name
        script
        ;
    }
  ) tests;
  # Level B (plan 52 §5.2, step k): a NixOS test with a server node, the laptop of the owner and the Windows VM on
  # its VDE network. Local only, as the runs.
  levelB =
    (testers.runNixOSTest (
      import ./level-b.nix {
        inherit
          lib
          pkgs
          magrathea
          magratheaWindows
          image
          common
          ;
        magratheaModule = ../module.nix;
        wintun = callPackage ./wintun.nix { };
      }
    )).overrideTestDerivation
      (_: {
        allowSubstitutes = false;
        preferLocalBuild = true;
      });
  imageDebug = callPackage ./image.nix {
    inherit common;
    debug = true;
  };
}
