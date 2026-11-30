#!/usr/bin/env python3
"""Deterministic cross-platform release packager for Spidertron.

Builds verifiable release archives + `.sha256` files for:
  - linux-x86_64    (.tar.gz, strict POSIX ustar)
  - linux-aarch64   (.tar.gz, strict POSIX ustar)
  - macos-aarch64   (.tar.gz, strict POSIX ustar)
  - macos-x86_64    (.tar.gz, strict POSIX ustar)
  - windows-x86_64  (.zip, deterministic deflate)
  - windows-aarch64 (.zip, deterministic deflate)
"""
import argparse
import datetime
import hashlib
import io
import os
import platform
import re
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_UNPACKED_BYTES = 256 * 1024 * 1024

TARGETS = {
    "linux-x86_64": {"os": "linux", "ext": "tar.gz", "exe": ""},
    "linux-aarch64": {"os": "linux", "ext": "tar.gz", "exe": ""},
    "macos-aarch64": {"os": "macos", "ext": "tar.gz", "exe": ""},
    "macos-x86_64": {"os": "macos", "ext": "tar.gz", "exe": ""},
    "windows-x86_64": {"os": "windows", "ext": "zip", "exe": ".exe"},
    "windows-aarch64": {"os": "windows", "ext": "zip", "exe": ".exe"},
}


def detect_host_target() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64"):
        arch = "x86_64"
    elif mach in ("aarch64", "arm64"):
        arch = "aarch64"
    else:
        raise SystemExit(f"package-release: unsupported host architecture: {mach}")

    if sys_name == "linux":
        os_id = "linux"
    elif sys_name == "darwin":
        os_id = "macos"
    elif sys_name == "windows":
        os_id = "windows"
    else:
        raise SystemExit(f"package-release: unsupported host OS: {sys_name}")
    return f"{os_id}-{arch}"


def verify_binary_architecture(path: Path, target_id: str) -> None:
    """Ensure the packaged executable's binary header matches target_id."""
    with path.open("rb") as fh:
        head = fh.read(4096)

    if target_id in ("linux-x86_64", "linux-aarch64"):
        if len(head) < 20 or head[:4] != b"\x7fELF":
            raise SystemExit(f"package-release: {path} is not a valid ELF binary")
        e_machine = struct.unpack_from("<H", head, 18)[0]
        want = 0x3E if target_id == "linux-x86_64" else 0xB7
        if e_machine != want:
            raise SystemExit(
                f"package-release: {path} ELF e_machine=0x{e_machine:x}, expected 0x{want:x} for {target_id}"
            )
    elif target_id in ("macos-aarch64", "macos-x86_64"):
        if len(head) < 8 or head[:4] != b"\xcf\xfa\xed\xfe":
            raise SystemExit(f"package-release: {path} is not a valid 64-bit Mach-O binary")
        cputype = struct.unpack_from("<I", head, 4)[0]
        want = 0x0100000C if target_id == "macos-aarch64" else 0x01000007
        if cputype != want:
            raise SystemExit(
                f"package-release: {path} Mach-O cputype=0x{cputype:x}, expected 0x{want:x} for {target_id}"
            )
    elif target_id in ("windows-x86_64", "windows-aarch64"):
        if len(head) < 0x40 or head[:2] != b"MZ":
            raise SystemExit(f"package-release: {path} is not a valid PE binary")
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        if pe_off + 6 > len(head) or head[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise SystemExit(f"package-release: {path} has invalid PE header offset {pe_off}")
        machine = struct.unpack_from("<H", head, pe_off + 4)[0]
        want = 0x8664 if target_id == "windows-x86_64" else 0xAA64
        if machine != want:
            raise SystemExit(
                f"package-release: {path} PE machine=0x{machine:x}, expected 0x{want:x} for {target_id}"
            )


def read_cargo_version() -> str:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version = "([^"]+)"', text, re.M)
    if not m:
        raise SystemExit("package-release: failed to read workspace version from Cargo.toml")
    return m.group(1)


def write_deterministic_targz(
    archive_path: Path, payload_dir: str, files: list[tuple[str, bytes, int]], mtime: int
) -> None:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        dir_info = tarfile.TarInfo(name=f"{payload_dir}/")
        dir_info.type = tarfile.DIRTYPE
        dir_info.mode = 0o755
        dir_info.uid = 0
        dir_info.gid = 0
        dir_info.uname = ""
        dir_info.gname = ""
        dir_info.mtime = mtime
        tf.addfile(dir_info)

        for rel_name, data, mode in sorted(files, key=lambda x: x[0]):
            info = tarfile.TarInfo(name=f"{payload_dir}/{rel_name}")
            info.type = tarfile.REGTYPE
            info.size = len(data)
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = mtime
            tf.addfile(info, io.BytesIO(data))

    raw_tar = tar_buf.getvalue()
    if len(raw_tar) > MAX_UNPACKED_BYTES:
        raise SystemExit(
            f"package-release: unpacked tar is {len(raw_tar)} bytes (limit {MAX_UNPACKED_BYTES})"
        )

    compressor = zlib.compressobj(9, zlib.DEFLATED, 31, 8, zlib.Z_DEFAULT_STRATEGY)
    compressed = compressor.compress(raw_tar) + compressor.flush()
    archive_path.write_bytes(compressed)


def write_deterministic_zip(
    archive_path: Path, payload_dir: str, files: list[tuple[str, bytes, int]], mtime: int
) -> None:
    # ZIP timestamps cannot precede 1980-01-01 00:00:00
    clamped = max(mtime, 315532800)
    dt = datetime.datetime.fromtimestamp(clamped, tz=datetime.timezone.utc)
    zip_dt = (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second - (dt.second % 2))

    total_unpacked = sum(len(data) for _, data, _ in files)
    if total_unpacked > MAX_UNPACKED_BYTES:
        raise SystemExit(
            f"package-release: unpacked ZIP content is {total_unpacked} bytes (limit {MAX_UNPACKED_BYTES})"
        )

    with zipfile.ZipFile(archive_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel_name, data, mode in sorted(files, key=lambda x: x[0]):
            zi = zipfile.ZipInfo(filename=f"{payload_dir}/{rel_name}", date_time=zip_dt)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3  # Unix external_attr encoding for regular file mode
            zi.external_attr = (0o100000 | mode) << 16
            zf.writestr(zi, data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Package deterministic Spidertron release archive.")
    parser.add_argument("out_dir", nargs="?", default="tmp/release", help="Output directory")
    parser.add_argument("--target", default=None, choices=sorted(TARGETS.keys()), help="Release target ID")
    parser.add_argument("--rust-target", default=None, help="Cargo --target triple if cross-compiled")
    parser.add_argument(
        "--skip-exec-check",
        action="store_true",
        help="Skip running `--version` on packaged binaries (only for non-runnable cross-builds)",
    )
    args = parser.parse_args()

    target_id = args.target or detect_host_target()
    spec = TARGETS[target_id]
    exe_ext = spec["exe"]
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.rust_target:
        bins_root = ROOT / "target" / args.rust_target / "release"
        tauri_root = ROOT / "src-tauri" / "target" / args.rust_target / "release"
    else:
        bins_root = ROOT / "target" / "release"
        tauri_root = ROOT / "src-tauri" / "target" / "release"

    cli_bin = bins_root / f"spidertron{exe_ext}"
    daemon_bin = bins_root / f"spidertrond{exe_ext}"
    desktop_bin = tauri_root / f"spidertron-desktop{exe_ext}"

    for p in (cli_bin, daemon_bin, desktop_bin):
        if not p.is_file():
            raise SystemExit(f"package-release: missing executable {p}")
        verify_binary_architecture(p, target_id)

    expected_version = read_cargo_version()
    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", expected_version):
        raise SystemExit(f"package-release: invalid Cargo.toml version: {expected_version}")

    if not args.skip_exec_check:
        for base_name, path in (
            ("spidertron", cli_bin),
            ("spidertrond", daemon_bin),
            ("spidertron-desktop", desktop_bin),
        ):
            reported = subprocess.check_output([str(path), "--version"], text=True).strip()
            want = f"{base_name} {expected_version}"
            if reported != want:
                raise SystemExit(
                    f"package-release: {path} reported {reported!r}, expected {want!r}"
                )

    release_notes = ROOT / f"docs/RELEASE-v{expected_version}.md"
    readme_src = release_notes if release_notes.is_file() else (ROOT / "README.md")

    files: list[tuple[str, bytes, int]] = [
        (f"spidertron{exe_ext}", cli_bin.read_bytes(), 0o755),
        (f"spidertrond{exe_ext}", daemon_bin.read_bytes(), 0o755),
        (f"spidertron-desktop{exe_ext}", desktop_bin.read_bytes(), 0o755),
        ("spidertron.svg", (ROOT / "site/assets/spidertron.svg").read_bytes(), 0o644),
        ("spidertron-128.png", (ROOT / "src-tauri/icons/128x128.png").read_bytes(), 0o644),
        ("LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644),
        ("README.md", readme_src.read_bytes(), 0o644),
    ]
    if spec["os"] == "macos":
        files.append(("icon.icns", (ROOT / "src-tauri/icons/icon.icns").read_bytes(), 0o644))
    elif spec["os"] == "windows":
        files.append(("icon.ico", (ROOT / "src-tauri/icons/icon.ico").read_bytes(), 0o644))

    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "0") or "0")
    payload_dir = f"spidertron-{target_id}"
    asset_name = f"{payload_dir}.{spec['ext']}"
    archive_path = out_dir / asset_name

    if spec["ext"] == "zip":
        write_deterministic_zip(archive_path, payload_dir, files, mtime)
    else:
        write_deterministic_targz(archive_path, payload_dir, files, mtime)

    size = archive_path.stat().st_size
    if size > MAX_ARCHIVE_BYTES:
        archive_path.unlink(missing_ok=True)
        raise SystemExit(
            f"package-release: archive is {size} bytes; built-in updater limit is {MAX_ARCHIVE_BYTES} bytes"
        )

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    checksum_path = out_dir / f"{asset_name}.sha256"
    checksum_path.write_text(f"{digest}  {asset_name}\n", encoding="utf-8")

    print(f"package-release: built {archive_path} ({size} bytes) for v{expected_version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
