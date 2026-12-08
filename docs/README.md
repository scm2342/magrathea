# Documentation

| File | Content |
|------|---------|
| `magrathea.odp` | concept presentation (LibreOffice Impress) |
| `magrathea.pdf` | PDF of the presentation |
| `presentation/build.py` | source of the presentation |
| `presentation/build.sh` | builds the `.odp` and the `.pdf` |
| `logo/` | the logo and the source of the Android launcher icon (`logo/README.md`) |

## Change the presentation

1. Edit `presentation/build.py`. Do not edit `magrathea.odp` by hand, because the next build overwrites it.
2. Run `presentation/build.sh`. This needs only Nix: it builds `legacyPackages.<system>.presentation` (python-pptx,
   LibreOffice and the fonts of the slides, in the Nix sandbox) and copies the files here. The build also has the pages
   as images (`pages/` of the store path), for a check of the layout.
3. Commit `build.py`, `magrathea.odp` and `magrathea.pdf` together.

The presentation always contains these slides: current state, security, and ease of use. The text uses
ASD-STE100 (ADR-0003).
