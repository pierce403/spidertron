#!/usr/bin/env python3
"""Atomically bump Spidertron's version across Cargo, Tauri, lockfiles, and UI.

Usage:
  python3 tools/bump-version.py patch
  python3 tools/bump-version.py minor
  python3 tools/bump-version.py major
  python3 tools/bump-version.py 0.1.4
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)$")

ROOT_LOCK_PKGS = {
    "spidertron-cli",
    "spidertron-core",
    "spidertron-node",
    "spidertron-proxy",
    "spidertron-store",
}
TAURI_LOCK_PKGS = {
    "spidertron-core",
    "spidertron-desktop",
    "spidertron-node",
    "spidertron-proxy",
    "spidertron-store",
}


def read_current_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"$', text, re.M)
    if not m:
        raise SystemExit("bump-version: cannot find workspace version in Cargo.toml")
    return m.group(1)


def compute_next_version(current: str, spec: str) -> str:
    m = SEMVER_RE.match(current)
    if not m:
        raise SystemExit(f"bump-version: invalid current version {current!r}")
    major, minor, patch = (int(m.group(1)), int(m.group(2)), int(m.group(3)))

    if spec == "patch":
        return f"{major}.{minor}.{patch + 1}"
    if spec == "minor":
        return f"{major}.{minor + 1}.0"
    if spec == "major":
        return f"{major + 1}.0.0"

    clean = spec.lstrip("v")
    if not SEMVER_RE.match(clean):
        raise SystemExit(
            f"bump-version: expected patch|minor|major|MAJOR.MINOR.PATCH, got {spec!r}"
        )
    return clean


def update_toml_version(path: Path, new_version: str) -> None:
    text = path.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'^(version = ")[0-9]+\.[0-9]+\.[0-9]+(")$',
        rf"\g<1>{new_version}\g<2>",
        text,
        count=1,
        flags=re.M,
    )
    if count != 1:
        raise SystemExit(f"bump-version: expected 1 version line in {path}, matched {count}")
    path.write_text(updated, encoding="utf-8")


def update_lockfile(path: Path, packages: set[str], new_version: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    updated_pkgs: set[str] = set()
    i = 0
    while i < len(lines):
        m = re.match(r'^name = "([^"]+)"\r?\n?$', lines[i])
        if m and m.group(1) in packages:
            pkg = m.group(1)
            if i + 1 >= len(lines) or not lines[i + 1].startswith('version = "'):
                raise SystemExit(f"bump-version: missing version line after {pkg} in {path}")
            newline = "\r\n" if lines[i + 1].endswith("\r\n") else "\n"
            lines[i + 1] = f'version = "{new_version}"{newline}'
            updated_pkgs.add(pkg)
            i += 2
            continue
        i += 1

    missing = packages - updated_pkgs
    if missing:
        raise SystemExit(f"bump-version: missing packages in {path}: {sorted(missing)}")
    path.write_text("".join(lines), encoding="utf-8")


def update_json_version(path: Path, new_version: str) -> None:
    text = path.read_text(encoding="utf-8")
    # Preserve exact formatting while verifying valid JSON
    parsed = json.loads(text)
    if "version" not in parsed:
        raise SystemExit(f"bump-version: missing top-level version in {path}")
    updated, count = re.subn(
        r'^(\s*"version":\s*")[0-9]+\.[0-9]+\.[0-9]+(",?)$',
        rf"\g<1>{new_version}\g<2>",
        text,
        count=1,
        flags=re.M,
    )
    if count != 1:
        raise SystemExit(f"bump-version: expected 1 version field in {path}, matched {count}")
    json.loads(updated)  # sanity check
    path.write_text(updated, encoding="utf-8")


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: bump-version.py <patch|minor|major|X.Y.Z>")

    current = read_current_version()
    target = compute_next_version(current, sys.argv[1])

    update_toml_version(ROOT / "Cargo.toml", target)
    update_toml_version(ROOT / "src-tauri/Cargo.toml", target)
    update_json_version(ROOT / "src-tauri/tauri.conf.json", target)
    update_json_version(ROOT / "ui/package.json", target)
    update_lockfile(ROOT / "Cargo.lock", ROOT_LOCK_PKGS, target)
    update_lockfile(ROOT / "src-tauri/Cargo.lock", TAURI_LOCK_PKGS, target)

    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
