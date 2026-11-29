#!/usr/bin/env bash
set -euo pipefail
# Run from the repository root after:
#   pnpm --dir ui build
#   cargo build --locked --release --bins
#   cargo build --locked --release --manifest-path src-tauri/Cargo.toml
out=${1:-tmp/release}

cli_bin="target/release/spidertron"
daemon_bin="target/release/spidertrond"
desktop_bin="src-tauri/target/release/spidertron-desktop"

for bin in "$cli_bin" "$daemon_bin" "$desktop_bin"; do
    [[ -x "$bin" ]] || { printf 'package-release: missing executable %s\n' "$bin" >&2; exit 1; }
done

ver_cli=$("$cli_bin" --version)
ver_daemon=$("$daemon_bin" --version)
ver_desktop=$("$desktop_bin" --version)

version=${ver_cli#spidertron }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { printf 'package-release: invalid CLI version: %s\n' "$ver_cli" >&2; exit 1; }
[[ $ver_daemon == "spidertrond $version" ]] || { printf 'package-release: daemon version mismatch: %s\n' "$ver_daemon" >&2; exit 1; }
[[ $ver_desktop == "spidertron-desktop $version" ]] || { printf 'package-release: desktop version mismatch: %s\n' "$ver_desktop" >&2; exit 1; }

payload="$out/spidertron-linux-x86_64"
rm -rf -- "$payload"
mkdir -p "$payload"

install -m 755 "$cli_bin" "$payload/spidertron"
install -m 755 "$daemon_bin" "$payload/spidertrond"
install -m 755 "$desktop_bin" "$payload/spidertron-desktop"
install -m 644 site/assets/spidertron.svg "$payload/spidertron.svg"
install -m 644 src-tauri/icons/128x128.png "$payload/spidertron-128.png"
install -m 644 LICENSE "$payload/LICENSE"

if [[ -f "docs/RELEASE-v$version.md" ]]; then
    install -m 644 "docs/RELEASE-v$version.md" "$payload/README.md"
else
    install -m 644 README.md "$payload/README.md"
fi

# Emit strict POSIX ustar with deterministic ordering/ownership so the
# built-in Rust updater's minimal ustar extractor validates every member cleanly.
tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" \
    -cf - -C "$out" spidertron-linux-x86_64 \
    | python3 tools/gzip-release.py > "$out/spidertron-linux-x86_64.tar.gz"

# Match the built-in self-updater's compressed download ceiling (32 MiB).
max_archive_bytes=$((32 * 1024 * 1024))
archive_bytes=$(stat -c %s "$out/spidertron-linux-x86_64.tar.gz")
if (( archive_bytes > max_archive_bytes )); then
    printf 'package-release: archive is %s bytes; built-in updater requires at most %s bytes.\n' \
        "$archive_bytes" "$max_archive_bytes" >&2
    rm -f -- "$out/spidertron-linux-x86_64.tar.gz"
    exit 1
fi

(cd "$out" && sha256sum spidertron-linux-x86_64.tar.gz > spidertron-linux-x86_64.tar.gz.sha256)
printf 'package-release: built %s/spidertron-linux-x86_64.tar.gz (%s bytes) for v%s\n' \
    "$out" "$archive_bytes" "$version"
