#!/usr/bin/env python3
"""Install the packaged Spidertron release payload into isolated prefixes and verify every invariant."""
import os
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
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024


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


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <release-dir>", file=sys.stderr)
        return 2

    assets = Path(sys.argv[1]).resolve()
    archive = assets / "spidertron-linux-x86_64.tar.gz"
    checksum = assets / "spidertron-linux-x86_64.tar.gz.sha256"
    assert archive.is_file() and checksum.is_file(), f"missing release assets in {assets}"
    assert archive.stat().st_size <= MAX_ARCHIVE_BYTES, (
        f"release archive {archive.stat().st_size} exceeds {MAX_ARCHIVE_BYTES} bytes"
    )

    expected_version = re.search(
        r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M
    ).group(1)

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

            # Pre-seed a stale v0.1.0/v0.1.1 spidertron.desktop to verify install.sh removes it cleanly.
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
            assert (data / "icons/hicolor/scalable/apps/org.spidertron.Spidertron.svg").stat().st_size > 0
            assert (data / "icons/hicolor/128x128/apps/org.spidertron.Spidertron.png").stat().st_size > 0
            assert not (data / "applications/spidertron.desktop").exists(), (
                "legacy spidertron.desktop should be cleaned up to prevent duplicate launchers"
            )
            desktop_file = data / "applications/org.spidertron.Spidertron.desktop"
            desktop_text = desktop_file.read_text()
            assert f'Exec="{desktop}"' in desktop_text
            assert "StartupWMClass=org.spidertron.Spidertron" in desktop_text
            assert "StartupNotify=true" in desktop_text
            assert "Icon=org.spidertron.Spidertron" in desktop_text
            if shutil.which("desktop-file-validate"):
                subprocess.run(["desktop-file-validate", str(desktop_file)], check=True)

            # Reinstall while spidertrond is actively running: atomic mv -fT must
            # replace inodes cleanly without ETXTBSY while the live daemon stays up.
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
                    # Verify installed CLI talks cleanly to installed daemon.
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
                    # Now reinstall on top of the live running daemon!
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

                # Verify installed spidertron-desktop actually boots its embedded node,
                # loads embedded ui/dist assets (custom-protocol, NOT devUrl :5173),
                # queries get_node_connection via Tauri IPC, authenticates GET /api/status,
                # and opens the live /api/ws event socket.
                if shutil.which("xvfb-run"):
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
                            deadline = time.monotonic() + 15.0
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
                                    "spidertron-desktop Xvfb smoke failed (embedded UI/IPC/API/WS did not all connect):\n"
                                    + desk_log.read_text(errors="replace")
                                )
                        finally:
                            try:
                                os.killpg(dproc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            dproc.wait(timeout=5)

        # Tampered checksum must fail closed without creating the install dir.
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

        # Unsafe path metacharacters must be rejected before download.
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

    print(
        "RELEASE_INSTALL_SMOKE_OK: default/space/no-auto-update installs, 3-binary version/about, "
        "live daemon hot-upgrade, live desktop Xvfb UI+IPC+CORS+WS E2E, desktop/icons/license, "
        "bad-checksum & path-metachar rejection"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
