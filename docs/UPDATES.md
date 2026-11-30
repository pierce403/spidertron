# Updates and Build Identity

Spidertron ships checksum-verified, user-level releases (no `sudo` or Administrator privileges required) across Linux, macOS, and Windows, pairing the website installers (`https://spidertron.org/install.sh` and `https://spidertron.org/install.ps1`) with a hardened, zero-shell built-in self-updater.

## Supported Release Targets

| Target ID | Rust Triple | Archive | Installer |
|---|---|---|---|
| `linux-x86_64` | `x86_64-unknown-linux-gnu` | `spidertron-linux-x86_64.tar.gz` | `install.sh` |
| `linux-aarch64` | `aarch64-unknown-linux-gnu` | `spidertron-linux-aarch64.tar.gz` | `install.sh` |
| `macos-aarch64` | `aarch64-apple-darwin` | `spidertron-macos-aarch64.tar.gz` | `install.sh` |
| `macos-x86_64` | `x86_64-apple-darwin` | `spidertron-macos-x86_64.tar.gz` | `install.sh` |
| `windows-x86_64` | `x86_64-pc-windows-msvc` | `spidertron-windows-x86_64.zip` | `install.ps1` |
| `windows-aarch64` | `aarch64-pc-windows-msvc` | `spidertron-windows-aarch64.zip` | `install.ps1` |

Every release asset is paired with a `.sha256` checksum file verified before extraction.

## Installing from spidertron.org

### Linux (x86_64, ARM64) & macOS (Apple Silicon, Intel)

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

The installer:
- Detects `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, or `macos-x86_64` using standard user tools (`curl`, `sha256sum` or `shasum`, `tar`, `install`, `mktemp`) — **zero `sudo`**.
- Downloads `spidertron-<target>.tar.gz` and `.sha256` strictly over HTTPS TLS 1.2+ (`curl -fsSL --proto '=https' --tlsv1.2`) from GitHub Releases.
- Validates the 64-hex digest and exact asset filename before unpacking with `--no-same-owner --no-same-permissions`.
- Verifies `--version` consistency across all three binaries (`spidertron`, `spidertrond`, `spidertron-desktop`).
- Installs all three binaries atomically via sibling temporary files (`mktemp` + `mv`) into `$HOME/.local/bin` (override with `SPIDERTRON_INSTALL_DIR`), making upgrades safe even while `spidertrond` or `spidertron-desktop` is running.
- On **Linux**: installs `org.spidertron.Spidertron.desktop`, SVG/PNG icons, `LICENSE`, and release `README.md` under `$XDG_DATA_HOME` (`~/.local/share`).
- On **macOS**: creates `~/Applications/Spidertron.app` (`Info.plist`, `Spidertron.icns`, and launcher pointing at `$install_dir/spidertron-desktop`).
- Enables automatic update checks by creating `$install_dir/.spidertron-auto-update` unless `SPIDERTRON_NO_AUTO_UPDATE=1` is set.

### Windows (x86_64, ARM64)

```powershell
irm https://spidertron.org/install.ps1 | iex
```

The PowerShell installer:
- Detects `windows-x86_64` or `windows-aarch64` without Administrator privileges.
- Enforces TLS 1.2+ when downloading `spidertron-<target>.zip` and `.sha256` from GitHub Releases.
- Verifies the exact SHA-256 digest and `--version` output across `spidertron.exe`, `spidertrond.exe`, and `spidertron-desktop.exe`.
- Installs into `%LOCALAPPDATA%\Spidertron\bin` (override with `SPIDERTRON_INSTALL_DIR`) using Windows-safe rename-aside replacement so active daemons or desktop windows can be upgraded cleanly.
- Adds the install directory to the user `PATH` (skip with `SPIDERTRON_SKIP_PATH_UPDATE=1`), installs `icon.ico`, `LICENSE`, `README.md`, and creates a per-user Start Menu shortcut (`Spidertron.lnk`).
- Enables automatic update checks via `.spidertron-auto-update` unless `SPIDERTRON_NO_AUTO_UPDATE=1` is set.

## Automatic Feature Releases

Pushes to `main` automatically cut and publish a verified 6-target GitHub Release whenever either:
- A new `feat:` / `feat(scope):` commit lands since the previous release tag (`.github/workflows/release.yml` automatically bumps the patch version via `tools/bump-version.py`, builds and smoke-tests all 6 targets, tags the bumped commit, and publishes with `docs/RELEASE-vX.Y.Z.md` or auto-generated notes), or
- `Cargo.toml` is bumped to a version whose `vX.Y.Z` tag does not yet exist (e.g., via `python3 tools/bump-version.py patch|minor|X.Y.Z`).

Docs, test, CI, and maintenance pushes without a version bump or `feat:` commit skip release packaging cleanly. Explicit `v*` tag pushes and manual `workflow_dispatch` dry-runs/releases are also supported.

## Automatic and Manual Updates

When `.spidertron-auto-update` exists beside the installed executable, `spidertrond` and `spidertron-desktop` check GitHub's latest published stable release shortly after launch (~5 seconds) and every 24 hours while running.

- **Manual CLI check/update:**
  - `spidertron update --check` — check installed on-disk version and GitHub latest release without modifying files
  - `spidertron update` — download, verify SHA-256, selftest all three binaries, and install
- **Manual UI / Control API:**
  - Click the sidebar version pill (`v0.1.4 · <commit>`) in the desktop workbench to open **About Spidertron & Updates** and run **Check for Updates**, **Install Update**, or **Restart Now** once an update is installed.
  - When an update is installed and waiting for restart, clicking the sidebar `↻ RESTART · vX.Y.Z` button (or **Restart Now** in the modal) cleanly shuts down the local node, launches the updated binary, and exits the old instance without requiring manual relaunch.
  - Headless API: `GET /api/update`, `POST /api/update/check`, `POST /api/update/apply`, `POST /api/update/restart` (Admin only).
- **Opting out of automatic checks:**
  - Per launch: pass `--no-auto-update` to `spidertrond` or `spidertron-desktop`, or set `SPIDERTRON_NO_AUTO_UPDATE=1`.
  - Persistently: delete `.spidertron-auto-update` beside the installed binaries (or install with `SPIDERTRON_NO_AUTO_UPDATE=1`).
  - Source builds (`target/debug/`, `target/release/`) have no marker and never perform unsolicited network checks.
- **Explicit restarts:** Installing an update replaces binaries cleanly on disk without killing active proxy listeners, intercept queues, or desktop windows. Spidertron never force-restarts mid-session; click `↻ RESTART` in the sidebar or **Restart Now** in the About & Updates modal (or relaunch `spidertrond` / `spidertron-desktop`) when you are ready to run the new build.

## Build Identity

Every binary reports consistent reproducible build metadata:
- `spidertron --version`, `spidertrond --version`, `spidertron-desktop --version`
- `spidertron --about`, `spidertrond --about`, `spidertron-desktop --about` (version, short commit hash, UTC compile timestamp honoring `SOURCE_DATE_EPOCH`)
- Control API `GET /api/status` and the sidebar version pill display the currently running build's version, revision, and compile time.

## Trust Model and Failure Behavior

- **Strict TLS verification:** Update checks and downloads use a dedicated certificate-verifying `rustls` + `webpki-roots` HTTPS client — completely separate from the MITM proxy's target-inspection TLS configuration. HTTPS is enforced on the initial request and on every HTTP redirect (max 8 hops).
- **Strict stable tag gating:** Queries only `https://api.github.com/repos/pierce403/spidertron/releases/latest`. Drafts, prereleases, non-numeric semver tags, equal versions, and downgrades are refused. Download URLs are constructed strictly from the validated `vMAJOR.MINOR.PATCH` tag, never from JSON-provided download URLs.
- **Bounded & verified archive extraction:** Compressed downloads are capped at `64 MiB` and decompressed archives at `256 MiB`. Exact SHA-256 verification runs before decompressing. Pure-Rust POSIX ustar (Linux/macOS `.tar.gz`) and ZIP (Windows `.zip`) extractors extract only the three target executables and reject encryption, symlinks, hardlinks, devices, GNU/PAX extensions, path traversal, and duplicate/empty executables.
- **Locking, selftest & safe swap:**
  - **Linux & macOS:** Serialized via Unix `flock` on `.spidertron-update.lock` opened with `O_NOFOLLOW`; verifies user ownership (`uid == geteuid()`), stages sibling files, checks `--version` on all three candidates, rechecks `(dev, ino)`, and atomically renames into place.
  - **Windows:** Serialized via exclusive lockfile creation (with stale lock cleanup after 10 minutes), stages `.exe`-suffixed sibling candidates, checks `--version` on all three, and performs rename-aside replacement (`current -> .spidertron-old-*`, `staged -> current`) with rollback on failure.
  - Any error leaves the existing installation untouched. No shell, `sudo`, or UAC elevation is ever invoked.
- **GitHub API rate limits:** Unauthenticated checks against GitHub's public API may encounter HTTP 403 on shared IPs. Failed checks never affect proxy or desktop operation; the website installers (`install.sh` / `install.ps1`) use GitHub's public release download URLs and remain available even when API quota is exhausted.
- **Honest scope of checksums:** Release `.sha256` files guard against transport corruption and truncation; they rely on GitHub, the repository release workflow, and TLS rather than independent hardware/OS code-signing certificates (macOS Developer ID notarization / Windows Authenticode).
