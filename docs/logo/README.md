# Logo

The logo shows a planet under construction, as on the factory floor of Magrathea. The left side of the planet is
built: plates of the surface. One plate floats above its empty slot: the planet is not complete. The right side is
still a wireframe. Its vertices are the hosts of the overlay network, and the gold arcs are the tunnels between
them. A tilted orbit goes around the planet, with a gold lighthouse node on it.

| File | Content |
|------|---------|
| `build.py` | Source of all logo files. Do not edit the outputs by hand. |
| `magrathea.svg` | The logo on a dark disc (for the `README.md` and for light and dark pages). |
| `magrathea-mark.svg` | The logo without the disc (for dark backgrounds only). |
| `magrathea-icon.svg` | A preview of the launcher icon: the bold variant, with thicker lines and less detail. |

`build.py` also writes the Android launcher icon (an adaptive icon with a monochrome layer for themed icons):
`android/app/src/main/res/drawable/ic_launcher_{foreground,background,monochrome}.xml` and
`android/app/src/main/res/mipmap-anydpi/ic_launcher{,_round}.xml`. It writes the F-Droid icon
`fastlane/metadata/android/en-US/images/icon.png` when `inkscape` is available.

## Change the logo

1. Edit `build.py` (the palette, the orientation, the built tiles `BUILT_TO`, the nodes `NODES` and `LINKS`).
2. Run `python3 docs/logo/build.py`.
3. Commit `build.py` and all outputs together.

The foreground of the adaptive icon must stay in the safe zone: a circle with a diameter of 66 dp in the
108 dp canvas. The orbit has a radius of 1.42 planet radii; with a planet radius of 22 dp, the orbit is 31 dp.

## Palette

| Use | Colour |
|-----|--------|
| Space (background) | `#0B1026` to `#1A2150` |
| Built plates | `#231F6B` (shade) to `#6E8BFF` (light) |
| Wireframe | `#4DABF7` |
| Nodes, tunnels, orbit, lighthouse | `#FFC94D` |

## Prompt for other image generators

```text
Design a flat vector logo for "Magrathea", an open-source management system for Nebula mesh VPN / overlay
networks. The name comes from Magrathea, the planet-building world in "The Hitchhiker's Guide to the Galaxy",
whose factory floor builds custom planets to order.

Concept: a planet under construction. One half of the sphere is finished surface, assembled from curved
rectangular plates (latitude/longitude tiles) with thin gaps between them, lit from the upper left. The
construction edge is a staircase, not a straight line. One plate floats just above its empty slot, about to be
placed. The other half of the sphere is still an open wireframe globe (meridians and parallels). On the
wireframe side, a few vertices are glowing gold nodes connected by gold great-circle arcs, forming a small mesh
network (the VPN tunnels). A thin tilted gold orbit ring circles the planet, passing behind it and in front of
it, with one brighter gold node on it (a "lighthouse" that helps the nodes find each other).

Style: clean geometric flat vector, no text, no photorealism, no gradients except very subtle ones, crisp
lines, works at 48x48 px as an app icon and at 256 px in a README. Centered on a deep navy circular background
(#0B1026). Palette: indigo to periwinkle plates (#231F6B to #6E8BFF), sky-blue wireframe (#4DABF7), warm gold
nodes and orbit (#FFC94D). Mood: precise, trustworthy, a little playful. Avoid: padlocks, shields, keys, the
number 42, towels, dolphins, rockets, any characters or imagery from the book or films.

Deliver: (1) the full logo on the navy disc, (2) a simplified app-icon version with thicker lines and fewer
grid lines that is still legible at 48 px, (3) a single-color silhouette version for monochrome/themed icons.
```

Variants of the prompt that can give different ideas:

- Replace the planet with a sphere made only of a triangulated mesh (a geodesic network), where some triangles
  are filled and some are still empty.
- Make the letter "M" from two mountain peaks of a planet horizon, with network nodes on the peaks and a tunnel
  arc between them.
- Show a small planet in the hands of a construction crane in orbit, with network links from the crane to the
  planet. Keep it flat and icon-like.
