#!/usr/bin/env python3
"""Install the packaged Spidertron release payload into isolated prefixes and verify every invariant
across Linux (x86_64/ARM64), macOS (ARM64/x86_64), and Windows (x86_64/ARM64)."""
import argparse
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024


def detect_host_target() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    arch = "aarch64" if mach in ("aarch64", "arm64") else "x86_64"
    if sys_name == "linux":
        return f"linux-{arch}"
    if sys_name == "darwin":
        return f"macos-{arch}"
    if sys_name == "windows":
        return f"windows-{arch}"
    raise AssertionError(f"Unsupported host OS: {sys_name}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_health(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"spidertrond failed to become healthy at {url}")


def verify_unix_target(assets: Path, target_id: str, expected_version: str) -> None:
    is_linux = target_id.startswith("linux-")
    is_macos = target_id.startswith("macos-")
    asset_name = f"spidertron-{target_id}.tar.gz"
    archive = assets / asset_name
    checksum = assets / f"{asset_name}.sha256"
    assert archive.is_file() and checksum.is_file(), f"missing release assets in {assets} ({asset_name})"
    assert archive.stat().st_size <= MAX_ARCHIVE_BYTES, (
        f"release archive {archive.stat().st_size} exceeds {MAX_ARCHIVE_BYTES} bytes"
    )

    tmp_root = ROOT / "tmp"
    tmp_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="spidertron-release-", dir=tmp_root) as temporary:
        root = Path(temporary).resolve()
        transport = root / "transport"
        transport.mkdir()
        shutil.copy(ROOT / "tools/fixtures/release-curl", transport / "curl")
        (transport / "curl").chmod(0o755)

        base_env = dict(
            os.environ,
            PATH=f"{transport}:{os.environ['PATH']}",
            SPIDERTRON_TEST_ASSETS=str(assets),
        )
        base_env.pop("SPIDERTRON_INSTALL_DIR", None)
        base_env.pop("SPIDERTRON_NO_AUTO_UPDATE", None)

        for label, custom_space, no_auto in [
            ("default", False, False),
            ("space prefix", True, False),
            ("no-auto-update", False, True),
        ]:
            home = root / label
            env = dict(base_env, HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"))
            bin_dir = home / ("custom bin" if custom_space else ".local/bin")
            if custom_space:
                env["SPIDERTRON_INSTALL_DIR"] = str(bin_dir)
            if no_auto:
                env["SPIDERTRON_NO_AUTO_UPDATE"] = "1"

            if is_linux:
                legacy_desktop = home / ".local/share/applications/spidertron.desktop"
                legacy_desktop.parent.mkdir(parents=True, exist_ok=True)
                legacy_desktop.write_text("[Desktop Entry]\nName=Old\n")

            subprocess.run(["bash", str(ROOT / "site/install.sh")], env=env, check=True)

            cli = bin_dir / "spidertron"
            daemon = bin_dir / "spidertrond"
            desktop = bin_dir / "spidertron-desktop"
            for name, path in [
                ("spidertron", cli),
                ("spidertrond", daemon),
                ("spidertron-desktop", desktop),
            ]:
                ver = subprocess.check_output([path, "--version"], env=env, text=True).strip()
                assert ver == f"{name} {expected_version}", f"{label} {name}: got {ver!r}"
                about = subprocess.check_output([path, "--about"], env=env, text=True)
                assert f"{name} {expected_version}" in about, about
                assert "commit:" in about and "compiled:" in about and "Z\n" in about, about
                assert "Apache-2.0" in about and "https://spidertron.org" in about, about

            marker = bin_dir / ".spidertron-auto-update"
            if no_auto:
                assert not marker.exists(), "marker must not exist when SPIDERTRON_NO_AUTO_UPDATE=1"
            else:
                assert marker.read_text() == "enabled\n"

            data = home / ".local/share"
            assert (data / "spidertron/LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
            assert (data / "spidertron/README.md").stat().st_size > 0

            if is_linux:
                assert (data / "icons/hicolor/scalable/apps/org.spidertron.Spidertron.svg").stat().st_size > 0
                assert (data / "icons/hicolor/128x128/apps/org.spidertron.Spidertron.png").stat().st_size > 0
                assert not (data / "applications/spidertron.desktop").exists()
                desktop_file = data / "applications/org.spidertron.Spidertron.desktop"
                desktop_text = desktop_file.read_text()
                assert f'Exec="{desktop}"' in desktop_text
                assert "StartupWMClass=org.spidertron.Spidertron" in desktop_text
                assert "StartupNotify=true" in desktop_text
                assert "Icon=org.spidertron.Spidertron" in desktop_text
                if shutil.which("desktop-file-validate"):
                    subprocess.run(["desktop-file-validate", str(desktop_file)], check=True)
            elif is_macos:
                app_bundle = home / "Applications/Spidertron.app"
                assert (app_bundle / "Contents/Info.plist").is_file()
                assert "org.spidertron.Spidertron" in (app_bundle / "Contents/Info.plist").read_text()
                assert (app_bundle / "Contents/Resources/Spidertron.icns").stat().st_size > 0
                launcher = app_bundle / "Contents/MacOS/Spidertron"
                assert launcher.is_file() and os.access(launcher, os.X_OK)

            if label == "default":
                api_port = free_port()
                proxy_port = free_port()
                db_path = home / "smoke.db"
                old_inodes = {
                    "cli": cli.stat().st_ino,
                    "daemon": daemon.stat().st_ino,
                    "desktop": desktop.stat().st_ino,
                }
                proc = subprocess.Popen(
                    [
                        str(daemon),
                        "--api-addr",
                        f"127.0.0.1:{api_port}",
                        "--proxy-addr",
                        f"127.0.0.1:{proxy_port}",
                        "--db",
                        str(db_path),
                        "--token",
                        "smoke-token",
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    wait_for_health(api_port)
                    assert proc.poll() is None
                    status_out = subprocess.check_output(
                        [
                            str(cli),
                            "--api-url",
                            f"http://127.0.0.1:{api_port}",
                            "--token",
                            "smoke-token",
                            "--json",
                            "status",
                        ],
                        env=env,
                        text=True,
                    )
                    assert expected_version in status_out
                    subprocess.run(["bash", str(ROOT / "site/install.sh")], env=env, check=True)
                    assert cli.stat().st_ino != old_inodes["cli"]
                    assert daemon.stat().st_ino != old_inodes["daemon"]
                    assert desktop.stat().st_ino != old_inodes["desktop"]
                    assert proc.poll() is None, "live spidertrond must remain running during upgrade"
                    wait_for_health(api_port)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

                if is_linux and shutil.which("xvfb-run"):
                    desk_log = home / "desktop-smoke.log"
                    desk_env = dict(
                        env,
                        RUST_LOG="info,spidertron_node::api=debug",
                        SPIDERTRON_DB=str(home / "desktop-smoke.db"),
                        SPIDERTRON_NO_AUTO_UPDATE="1",
                        GDK_BACKEND="x11",
                    )
                    desk_env.pop("WAYLAND_DISPLAY", None)
                    desk_env.pop("DBUS_SESSION_BUS_ADDRESS", None)
                    with open(desk_log, "wb") as lf:
                        dproc = subprocess.Popen(
                            ["xvfb-run", "-a", str(desktop)],
                            env=desk_env,
                            stdout=lf,
                            stderr=subprocess.STDOUT,
                            start_new_session=True,
                        )
                        try:
                            # CI can spend most of the old 15-second window
                            # starting WebKitGTK under Xvfb before IPC begins.
                            deadline = time.monotonic() + 45.0
                            ok = False
                            while time.monotonic() < deadline:
                                text = desk_log.read_text(errors="replace")
                                if (
                                    "spidertrond ready" in text
                                    and "desktop webview connected via IPC" in text
                                    and "GET /api/status authenticated" in text
                                    and "control API WebSocket client connected" in text
                                ):
                                    ok = True
                                    break
                                if dproc.poll() is not None:
                                    break
                                time.sleep(0.25)
                            if not ok:
                                raise AssertionError(
                                    "spidertron-desktop Xvfb smoke failed:\n"
                                    + desk_log.read_text(errors="replace")
                                )
                        finally:
                            try:
                                os.killpg(dproc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            dproc.wait(timeout=5)

        # Tampered checksum must fail closed
        bad_assets = root / "bad-assets"
        bad_assets.mkdir()
        shutil.copy(archive, bad_assets / archive.name)
        (bad_assets / checksum.name).write_text("0" * 64 + f"  {archive.name}\n")
        rejected = root / "must-not-install"
        bad_env = dict(
            base_env,
            HOME=str(root / "bad-home"),
            XDG_DATA_HOME=str(root / "bad-home/.local/share"),
            SPIDERTRON_TEST_ASSETS=str(bad_assets),
            SPIDERTRON_INSTALL_DIR=str(rejected),
        )
        res = subprocess.run(
            ["bash", str(ROOT / "site/install.sh")],
            env=bad_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert res.returncode != 0 and not rejected.exists(), (
            f"tampered checksum should have been rejected: rc={res.returncode} stderr={res.stderr}"
        )

        # Unsafe path metacharacters must be rejected before download
        meta_env = dict(
            base_env,
            HOME=str(root / "meta-home"),
            XDG_DATA_HOME=str(root / "meta-home/.local/share"),
            SPIDERTRON_INSTALL_DIR=str(root / "bad$path"),
        )
        res_meta = subprocess.run(
            ["bash", str(ROOT / "site/install.sh")],
            env=meta_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert res_meta.returncode != 0 and "cannot contain" in res_meta.stderr, (
            f"metacharacter path should have been rejected: rc={res_meta.returncode} stderr={res_meta.stderr}"
        )


def verify_windows_target(assets: Path, target_id: str, expected_version: str) -> None:
    asset_name = f"spidertron-{target_id}.zip"
    archive = assets / asset_name
    checksum = assets / f"{asset_name}.sha256"
    assert archive.is_file() and checksum.is_file(), f"missing release assets in {assets} ({asset_name})"
    assert archive.stat().st_size <= MAX_ARCHIVE_BYTES

    pwsh = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
    tmp_root = ROOT / "tmp"
    tmp_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="spidertron-win-smoke-", dir=tmp_root) as temporary:
        root = Path(temporary).resolve()
        harness = root / "run-install.ps1"
        # Shadow Invoke-WebRequest ONLY inside this test harness so site/install.ps1 stays 100% pure!
        harness.write_text(
            f"""
$ErrorActionPreference = 'Stop'
function Invoke-WebRequest {{
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    if ($Uri -notmatch '^https://github\\.com/pierce403/spidertron/releases/latest/download/(spidertron-windows-(?:x86_64|aarch64)\\.zip(?:\\.sha256)?)$') {{
        throw "Unexpected installer URL: $Uri"
    }}
    $name = $Matches[1]
    Copy-Item -LiteralPath (Join-Path $env:SPIDERTRON_TEST_ASSETS $name) -Destination $OutFile -Force
}}
& '{str(ROOT / "site/install.ps1").replace("'", "''")}'
""",
            encoding="utf-8",
        )

        for label, no_auto in [("default", False), ("no-auto-update", True)]:
            home = root / label
            bin_dir = home / "bin"
            start_menu = home / "StartMenu"
            env = dict(
                os.environ,
                SPIDERTRON_TEST_ASSETS=str(assets),
                SPIDERTRON_INSTALL_DIR=str(bin_dir),
                SPIDERTRON_SKIP_PATH_UPDATE="1",
                SPIDERTRON_START_MENU_DIR=str(start_menu),
            )
            if no_auto:
                env["SPIDERTRON_NO_AUTO_UPDATE"] = "1"
            else:
                env.pop("SPIDERTRON_NO_AUTO_UPDATE", None)

            subprocess.run(
                [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
                env=env,
                check=True,
            )

            cli = bin_dir / "spidertron.exe"
            daemon = bin_dir / "spidertrond.exe"
            desktop = bin_dir / "spidertron-desktop.exe"
            for name, path in [
                ("spidertron", cli),
                ("spidertrond", daemon),
                ("spidertron-desktop", desktop),
            ]:
                ver = subprocess.check_output([str(path), "--version"], env=env, text=True).strip()
                assert ver == f"{name} {expected_version}", f"{label} {name}: got {ver!r}"
                about = subprocess.check_output([str(path), "--about"], env=env, text=True)
                assert f"{name} {expected_version}" in about and "Apache-2.0" in about, about

            marker = bin_dir / ".spidertron-auto-update"
            if no_auto:
                assert not marker.exists()
            else:
                assert marker.read_text(encoding="utf-8").strip() == "enabled"

            if label == "default":
                assert (start_menu / "Spidertron.lnk").is_file(), "missing Windows Start Menu shortcut"
                api_port = free_port()
                proxy_port = free_port()
                db_path = home / "smoke.db"
                proc = subprocess.Popen(
                    [
                        str(daemon),
                        "--api-addr",
                        f"127.0.0.1:{api_port}",
                        "--proxy-addr",
                        f"127.0.0.1:{proxy_port}",
                        "--db",
                        str(db_path),
                        "--token",
                        "smoke-token",
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    wait_for_health(api_port)
                    # Hot-upgrade while spidertrond.exe is live (rename-aside replacement)
                    subprocess.run(
                        [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
                        env=env,
                        check=True,
                    )
                    status_out = subprocess.check_output(
                        [
                            str(cli),
                            "--api-url",
                            f"http://127.0.0.1:{api_port}",
                            "--token",
                            "smoke-token",
                            "--json",
                            "status",
                        ],
                        env=env,
                        text=True,
                    )
                    assert expected_version in status_out
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

        # Tampered checksum must fail closed
        bad_assets = root / "bad-assets"
        bad_assets.mkdir()
        shutil.copy(archive, bad_assets / archive.name)
        (bad_assets / checksum.name).write_text("0" * 64 + f"  {archive.name}\n", encoding="utf-8")
        rejected = root / "must-not-install"
        bad_env = dict(
            os.environ,
            SPIDERTRON_TEST_ASSETS=str(bad_assets),
            SPIDERTRON_INSTALL_DIR=str(rejected),
            SPIDERTRON_SKIP_PATH_UPDATE="1",
            SPIDERTRON_START_MENU_DIR=str(root / "bad-menu"),
        )
        res = subprocess.run(
            [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
            env=bad_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert res.returncode != 0 and not rejected.exists(), (
            f"Windows tampered checksum should fail closed: rc={res.returncode} stderr={res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test packaged Spidertron release installers.")
    parser.add_argument("release_dir", help="Directory containing packaged archive and .sha256")
    parser.add_argument("--target", default=None, help="Release target ID (defaults to host target)")
    args = parser.parse_args()

    target_id = args.target or detect_host_target()
    assets = Path(args.release_dir).resolve()
    expected_version = re.search(
        r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(encoding="utf-8"), re.M
    ).group(1)

    if target_id.startswith("windows-"):
        verify_windows_target(assets, target_id, expected_version)
    else:
        verify_unix_target(assets, target_id, expected_version)

    print(f"RELEASE_INSTALL_SMOKE_OK ({target_id}, v{expected_version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
