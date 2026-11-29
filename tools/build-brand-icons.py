#!/usr/bin/env python3
"""Export the shared Spidertron SVG with Inkscape (a development-only dependency).

Run `python3 tools/build-brand-icons.py` after changing site/assets/spidertron.svg.
The SVG is the source of truth; PNGs and the UI copy are generated derivatives.
"""

from pathlib import Path
import shutil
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


def main() -> int:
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
