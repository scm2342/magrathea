# The gallery of the web GUI: screenshots of all pages with example data, and automatic checks of the layout. Not part
# of check: `nix build .#gui-gallery` (light) or `.#gui-gallery-dark`; the output has <width>/<nn>-<page>.png,
# index.txt and findings.txt. The test TestGallery (internal/gui/gallery_test.go, build tag gallery) serves the GUI
# with the fake backend of the unit tests; nix/gallery/gallery.py drives headless Chromium. The Nix daemon runs it,
# because Chromium does not start in the sandbox of an agent session.
{ ... }:
{
  perSystem =
    { pkgs, config, ... }:
    let
      gallery =
        {
          dark ? false,
          widths ? "1440,1024,390",
        }:
        config.packages.magrathea.overrideAttrs (old: {
          pname = "magrathea-gui-gallery${if dark then "-dark" else ""}";
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
            (pkgs.python3.withPackages (p: [ p.selenium ]))
          ];
          buildPhase = ''
            runHook preBuild
            go test -c -tags gallery -o gallery.test ./internal/gui
            runHook postBuild
          '';
          doCheck = false;
          installPhase = ''
            runHook preInstall
            export HOME=$TMPDIR
            export FONTCONFIG_FILE=${
              pkgs.makeFontsConf {
                fontDirectories = [
                  pkgs.dejavu_fonts
                  pkgs.liberation_ttf
                ];
              }
            }
            mkdir -p $out
            MAGRATHEA_GALLERY_URL=$TMPDIR/url MAGRATHEA_GALLERY_SECONDS=3600 \
              ./gallery.test -test.run '^TestGallery$' -test.timeout 0 > $TMPDIR/server.log 2>&1 &
            srv=$!
            for i in $(seq 1 300); do [ -s $TMPDIR/url ] && break; sleep 0.2; done
            CHROMIUM=${pkgs.chromium}/bin/chromium CHROMEDRIVER=${pkgs.chromedriver}/bin/chromedriver \
              GALLERY_DARK=${if dark then "1" else "0"} \
              python3 -I ${./gallery/gallery.py} "$(cat $TMPDIR/url)" $out ${widths}
            kill $srv || true
            cp $TMPDIR/server.log $out/server.log
            runHook postInstall
          '';
          postInstall = "";
        });
    in
    {
      legacyPackages.gui-gallery = gallery { };
      legacyPackages.gui-gallery-dark = gallery {
        dark = true;
        widths = "1440,390";
      };
    };
}
