# Updates and Build Identity

Spidertron ships checksum-verified Linux x86_64 user-level releases (no `sudo` required) pairing the website installer (`https://spidertron.org/install.sh`) with a hardened, zero-shell built-in self-updater.

## Installing from spidertron.org

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

The installer:
- Requires `Linux x86_64` and standard user tools (`curl`, `sha256sum`, `tar`, `install`, `mktemp`) — **zero `sudo`**.
- Downloads `spidertron-linux-x86_64.tar.gz` and `.sha256` strictly over HTTPS TLS 1.2+ (`curl -fsSL --proto '=https' --tlsv1.2`) from GitHub Releases.
- Validates the 64-hex digest and exact asset filename with `sha256sum --check --strict` before unpacking with `--no-same-owner --no-same-permissions`.
- Verifies `--version` consistency across all three binaries (`spidertron`, `spidertrond`, `spidertron-desktop`).
- Installs all three binaries atomically via sibling temporary files (`mktemp` + `mv -fT`) into `$HOME/.local/bin` (override with `SPIDERTRON_INSTALL_DIR`), making upgrades safe even while `spidertrond` or `spidertron-desktop` is running.
- Installs desktop launcher (`spidertron.desktop`), SVG/PNG icons, `LICENSE`, and release `README.md` under `$XDG_DATA_HOME` (`~/.local/share`).
- Enables automatic update checks by creating `$install_dir/.spidertron-auto-update` unless `SPIDERTRON_NO_AUTO_UPDATE=1` is set.

## Automatic and Manual Updates

When `.spidertron-auto-update` exists beside the installed executable, `spidertrond` and `spidertron-desktop` check GitHub's latest published stable release shortly after launch (~5 seconds) and every 24 hours while running.

- **Manual CLI check/update:**
  - `spidertron update --check` — check installed on-disk version and GitHub latest release without modifying files
  - `spidertron update` — download, verify SHA-256, selftest all three binaries, and atomically install
- **Manual UI / Control API:**
  - Click the sidebar version pill (`v0.1.0 · <commit>`) in the desktop workbench to open **About Spidertron & Updates** and run **Check for Updates** or **Install Update**.
  - Headless API: `GET /api/update`, `POST /api/update/check`, `POST /api/update/apply`.
- **Opting out of automatic checks:**
  - Per launch: pass `--no-auto-update` to `spidertrond` or `spidertron-desktop`, or set `SPIDERTRON_NO_AUTO_UPDATE=1`.
  - Persistently: delete `~/.local/bin/.spidertron-auto-update` (or install with `SPIDERTRON_NO_AUTO_UPDATE=1`).
  - Source builds (`target/debug/`, `target/release/`) have no marker and never perform unsolicited network checks.
- **Explicit restarts:** Installing an update replaces binaries atomically on disk while keeping already-running inodes intact. Spidertron never force-kills an active proxy, intercept queue, or desktop session; restart `spidertrond` and `spidertron-desktop` when you are ready to run the new build.

## Build Identity

Every binary reports consistent reproducible build metadata:
- `spidertron --version`, `spidertrond --version`, `spidertron-desktop --version`
- `spidertron --about`, `spidertrond --about`, `spidertron-desktop --about` (version, short commit hash, UTC compile timestamp honoring `SOURCE_DATE_EPOCH`)
- Control API `GET /api/status` and the sidebar version pill display the currently running build's version, revision, and compile time.

## Trust Model and Failure Behavior

- **Strict TLS verification:** Update checks and downloads use a dedicated certificate-verifying `rustls` + `webpki-roots` HTTPS client — completely separate from the MITM proxy's target-inspection TLS configuration. HTTPS is enforced on the initial request and on every HTTP redirect (max 8 hops).
- **Strict stable tag gating:** Queries only `https://api.github.com/repos/pierce403/spidertron/releases/latest`. Drafts, prereleases, non-numeric semver tags, equal versions, and downgrades are refused. Download URLs are constructed strictly from the validated `vMAJOR.MINOR.PATCH` tag, never from JSON-provided download URLs.
- **Bounded & verified archive extraction:** Compressed downloads are capped at `32 MiB` and decompressed archives at `128 MiB`. Exact SHA-256 verification runs before decompressing. The pure-Rust POSIX ustar reader extracts only `spidertron-linux-x86_64/{spidertron,spidertrond,spidertron-desktop}` and rejects symlinks, hardlinks, devices, GNU/PAX extensions, path traversal, and duplicate/empty executables.
- **Locking, ownership, selftest & atomic swap:** Serialized via Unix `flock` on `.spidertron-update.lock` opened with `O_NOFOLLOW`. Requires user-owned regular executables (`uid == geteuid()`). All three candidates are staged as sibling temp files and must pass `--version` matching the release tag before pre-existing `(dev, ino)` pairs are rechecked and atomically renamed into place. Any error leaves the existing installation untouched. No shell or `sudo` is ever invoked.
- **GitHub API rate limits:** Unauthenticated checks against GitHub's public API may encounter HTTP 403 on shared IPs. Failed checks never affect proxy or desktop operation; the curl installer (`https://spidertron.org/install.sh`) uses GitHub's public release download URLs and remains available even when API quota is exhausted.
- **Honest scope of checksums:** Release `.sha256` files guard against transport corruption and truncation; they rely on GitHub, the repository release workflow, and TLS rather than independent hardware code-signing infrastructure.
