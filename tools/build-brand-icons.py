#!/usr/bin/env python3
"""Export the shared Spidertron SVG with Inkscape (a development-only dependency).

Run `python3 tools/build-brand-icons.py` after changing site/assets/spidertron.svg.
The SVG is the source of truth; PNGs and the UI copy are generated derivatives.
"""

from io import BytesIO
from pathlib import Path
import shutil
import struct
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "site/assets/spidertron.svg"
EXPORTS = (
    ("src-tauri/icons/32x32.png", 32, False),
    ("src-tauri/icons/128x128.png", 128, False),
    ("src-tauri/icons/icon.png", 512, False),
    ("site/assets/favicon-16.png", 16, False),
    ("site/assets/favicon-32.png", 32, False),
    ("site/assets/apple-touch-icon.png", 180, True),
)


def build_platform_icons_from_png(master_png: Path) -> None:
    """Build Windows icon.ico and macOS icon.icns deterministically from the 512x512 PNG."""
    from PIL import Image

    img = Image.open(master_png).convert("RGBA")

    # 1. Windows multi-size PNG-in-ICO (supported natively by Windows Vista+ and tauri-build)
    ico_sizes = [16, 24, 32, 48, 64, 128, 256]
    ico_blobs: list[tuple[int, bytes]] = []
    for sz in ico_sizes:
        buf = BytesIO()
        img.resize((sz, sz), Image.Resampling.LANCZOS).save(buf, format="PNG", optimize=True)
        ico_blobs.append((sz, buf.getvalue()))

    ico_header = struct.pack("<HHH", 0, 1, len(ico_blobs))
    ico_entries = bytearray()
    ico_data = bytearray()
    offset = 6 + 16 * len(ico_blobs)
    for sz, blob in ico_blobs:
        dim = 0 if sz >= 256 else sz
        ico_entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset))
        ico_data.extend(blob)
        offset += len(blob)

    ico_path = ROOT / "src-tauri/icons/icon.ico"
    ico_path.write_bytes(ico_header + bytes(ico_entries) + bytes(ico_data))
    print(f"Built src-tauri/icons/icon.ico ({len(ico_blobs)} sizes)")

    # 2. macOS PNG-chunk ICNS (ic07=128, ic08=256, ic09=512)
    icns_specs = [(b"ic07", 128), (b"ic08", 256), (b"ic09", 512)]
    icns_body = bytearray()
    for chunk_type, sz in icns_specs:
        buf = BytesIO()
        resized = img if img.size == (sz, sz) else img.resize((sz, sz), Image.Resampling.LANCZOS)
        resized.save(buf, format="PNG", optimize=True)
        blob = buf.getvalue()
        icns_body.extend(chunk_type)
        icns_body.extend(struct.pack(">I", 8 + len(blob)))
        icns_body.extend(blob)

    icns_path = ROOT / "src-tauri/icons/icon.icns"
    icns_path.write_bytes(b"icns" + struct.pack(">I", 8 + len(icns_body)) + bytes(icns_body))
    print(f"Built src-tauri/icons/icon.icns ({len(icns_specs)} PNG chunks)")


def main() -> int:
    if "--platform-only" in sys.argv[1:]:
        build_platform_icons_from_png(ROOT / "src-tauri/icons/icon.png")
        return 0

    inkscape = shutil.which("inkscape")
    if inkscape is None:
        print("Install Inkscape to export the brand icons.", file=sys.stderr)
        return 1

    for relative_path, size, opaque in EXPORTS:
        destination = ROOT / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        command = [
            inkscape,
            str(SOURCE),
            "--export-area-page",
            "--export-type=png",
            f"--export-width={size}",
            f"--export-height={size}",
            "--export-background=#0B0E13",
            f"--export-background-opacity={1 if opaque else 0}",
            f"--export-filename={destination}",
        ]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stderr or result.stdout, file=sys.stderr)
            return result.returncode
        print(f"Exported {relative_path} ({size}×{size})")

    ui_logo = ROOT / "ui/public/spidertron.svg"
    ui_logo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SOURCE, ui_logo)
    print("Synced ui/public/spidertron.svg")
    build_platform_icons_from_png(ROOT / "src-tauri/icons/icon.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
