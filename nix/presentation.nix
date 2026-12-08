# The presentation (docs/presentation, AGENTS.md): build.py makes the pptx with python-pptx, LibreOffice converts it to
# docs/magrathea.odp and docs/magrathea.pdf. In the Nix sandbox (not with nix-shell: an agent session can not run
# nix-shell, its sandbox does not permit Nix to read /). The fonts of build.py (Liberation Sans and Mono) are in the
# build, so that the PDF does not depend on the fonts of the host. Not in `check` (legacyPackages: LibreOffice is
# large); docs/presentation/build.sh builds it and copies the files.
{
  runCommand,
  python3,
  libreoffice,
  liberation_ttf,
  makeFontsConf,
  poppler-utils,
}:
runCommand "magrathea-presentation"
  {
    nativeBuildInputs = [
      (python3.withPackages (p: [ p.python-pptx ]))
      libreoffice
      poppler-utils
    ];
    FONTCONFIG_FILE = makeFontsConf { fontDirectories = [ liberation_ttf ]; };
  }
  ''
    export HOME=$TMPDIR
    mkdir -p $out
    python3 ${../docs/presentation/build.py} magrathea.pptx
    lo=(soffice "-env:UserInstallation=file://$TMPDIR/lo-profile" --headless)
    "''${lo[@]}" --convert-to odp --outdir $out magrathea.pptx
    "''${lo[@]}" --convert-to pdf --outdir $out $out/magrathea.odp
    test -s $out/magrathea.odp && test -s $out/magrathea.pdf
    # The pages as small images, for the check of the layout (text that does not fit); build.sh does not copy them.
    mkdir -p $out/pages
    pdftoppm -r 40 -png $out/magrathea.pdf $out/pages/slide
  ''
