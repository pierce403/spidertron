# Spidertron branding

The primary mark is the friendly orange spider: a rounded abdomen above and
behind the lower face, with eight cleanly separated legs. The detailed robotic
mascot carries the same character into the homepage and social preview.

## Palette

| Role | Color |
| --- | --- |
| Background | `#0B0E13` |
| Surface | `#121820` |
| Graphite | `#2B3442` |
| Primary orange | `#F47735` |
| Cyan light / informational accent | `#55DDEA` |
| Primary text | `#EDF1F7` |

Keep the overall palette dark. Orange is the primary action and identity color;
cyan is a restrained accent. The robot has graphite metal, orange armor and feet,
and cyan lights. Do not add cream panels or a segmented cap to the flat mark.

## Assets and source of truth

- `site/assets/spidertron.svg`: editable master icon, solid orange with real
  transparent negative space. The UI copy and PNG sizes are generated from it.
- `src-tauri/icons/`: native application icon exports at 32, 128, and 512 px.
- `ui/public/spidertron.svg`: the same mark in the app header and browser favicon.
- `site/assets/favicon-{16,32}.png` and `apple-touch-icon.png`: browser icons;
  the Apple icon has an opaque graphite background.
- `site/assets/spidertron-robot.png`: 1254 × 1254 transparent robot master.
- `site/assets/spidertron-robot-{480,960}.webp`: responsive homepage derivatives.
- `site/assets/og-card.svg`: standalone, editable social card with the primary
  icon and full robot embedded.
- `site/assets/og-card.png`: 1200 × 630 crawler-facing card. Both Open Graph and
  Twitter metadata use this PNG; keep the robot visible and the headline legible.

## Rebuilding exports

Inkscape is needed for the native vector exports. It is a development tool, not
a website or application runtime dependency. The social card uses DejaVu Sans.

```bash
python3 tools/build-brand-icons.py
node tools/build-social-card.mjs
python3 tools/check-site.py
```

When the robot master changes, regenerate the responsive derivatives with
ImageMagick, preserving alpha:

```bash
magick site/assets/spidertron-robot.png -resize 960x960 -quality 88 site/assets/spidertron-robot-960.webp
magick site/assets/spidertron-robot.png -resize 480x480 -quality 86 site/assets/spidertron-robot-480.webp
node tools/build-social-card.mjs
```

The website remains buildless HTML/CSS/JavaScript in `site/`. Cloudflare serves
that directory directly through `wrangler.jsonc`; no frontend dependency install
is needed to publish the website. Keep script and style code in external files
to preserve the strict Content Security Policy.

## Mascot production brief

The robot was isolated with the built-in image generator from the approved
graphite/orange branding concept. Its production prompt specified:

> Isolate the same cute orange-and-gunmetal robotic spider as a high-resolution
> transparent cutout. Preserve its compact front three-quarter pose: rounded
> orange rear abdomen above and behind the lower graphite face, two large glossy
> black eyes with cyan reflections, small side sensors, articulated gunmetal
> legs, orange feet, and cyan joint lights. Keep eight coherent attached legs,
> soft industrial 3D materials, and the complete body inside the frame. Remove
> the branding-board layout, text, swatches, circuitry, floor and reflections.
> Use no cream or white shell. Output only the robot with transparent alpha.

Reuse the checked-in master instead of regenerating it for each page. The flat
icon is a native SVG tracing of the approved logo, so it remains editable and
consistent across all export sizes.

## Website content boundaries

The hero is **“Open-source attack proxy.”** Keep homepage copy short and factual:
one product description, current capabilities, Linux installation, and links to
source and documentation. Avoid slogans, quips, repeated pitches, and roadmap
narratives. The robot and palette carry the visual identity.

Agents use the CLI or local API; Spidertron does not currently ship an autonomous
agent or fleet orchestrator. Preserve the real installer, release, checksum,
and automatic-update documentation links. The homepage has no interactive demo.
