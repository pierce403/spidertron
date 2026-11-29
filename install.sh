#!/usr/bin/env bash
# Downloads only the published Spidertron release archive, verifies its SHA-256
# checksum, validates the binaries, and installs without sudo.
# Maintained with feature releases; GitHub latest selects the current version.
set -euo pipefail

die() { printf 'spidertron: %s\n' "$*" >&2; exit 1; }

[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die 'Supported target: Linux x86_64.'
for tool in curl sha256sum tar install mktemp; do
    command -v "$tool" >/dev/null || die "Required command not found: $tool"
done

install_dir=${SPIDERTRON_INSTALL_DIR:-"$HOME/.local/bin"}
data_dir=${XDG_DATA_HOME:-"$HOME/.local/share"}
[[ $install_dir == /* && $data_dir == /* ]] || die 'Install and data directories must be absolute paths.'
# Desktop Exec has its own escaping rules. Reject uncommon path metacharacters
# rather than letting a user-selected directory become a launcher command.
case "$install_dir$data_dir" in
    *[\"\`\$\\%]*|*$'\n'*|*$'\r'*)
        die 'Install paths cannot contain quotes, backticks, $, backslash, %, or newlines.'
        ;;
esac

asset=spidertron-linux-x86_64.tar.gz
base=https://github.com/pierce403/spidertron/releases/latest/download
scratch=$(mktemp -d)
pending=()
cleanup() {
    rm -rf -- "$scratch"
    for path in "${pending[@]}"; do
        if [[ -n $path ]]; then
            rm -f -- "$path"
        fi
    done
}
trap cleanup EXIT

curl -fsSL --proto '=https' --tlsv1.2 "$base/$asset" -o "$scratch/$asset"
curl -fsSL --proto '=https' --tlsv1.2 "$base/$asset.sha256" -o "$scratch/$asset.sha256"

read -r digest filename extra < "$scratch/$asset.sha256"
[[ $digest =~ ^[[:xdigit:]]{64}$ && $filename == "$asset" && -z $extra ]] || die 'Invalid release checksum file.'
(cd "$scratch" && sha256sum --check --strict "$asset.sha256")

tar -xzf "$scratch/$asset" -C "$scratch" --no-same-owner --no-same-permissions
payload="$scratch/spidertron-linux-x86_64"

ver_cli=$("$payload/spidertron" --version) || die 'Downloaded spidertron CLI cannot run. Requires Linux x86_64 with glibc 2.39 or newer.'
ver_daemon=$("$payload/spidertrond" --version) || die 'Downloaded spidertrond daemon cannot run.'
ver_desktop=$("$payload/spidertron-desktop" --version) || die 'Downloaded spidertron-desktop binary cannot run (ensure WebKitGTK 4.1 / GTK3 runtime libraries are installed).'

version=${ver_cli#spidertron }
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Unexpected spidertron version string: $ver_cli"
[[ $ver_daemon == "spidertrond $version" ]] || die "Mismatched daemon version: $ver_daemon"
[[ $ver_desktop == "spidertron-desktop $version" ]] || die "Mismatched desktop version: $ver_desktop"

install -d \
    "$install_dir" \
    "$data_dir/applications" \
    "$data_dir/icons/hicolor/scalable/apps" \
    "$data_dir/icons/hicolor/128x128/apps" \
    "$data_dir/spidertron"

bins=(spidertron spidertrond spidertron-desktop)
staged=()
for bin in "${bins[@]}"; do
    tmp=$(mktemp "$install_dir/.$bin.XXXXXX")
    pending+=("$tmp")
    install -m 755 "$payload/$bin" "$tmp"
    staged+=("$tmp")
done

for i in "${!bins[@]}"; do
    mv -fT -- "${staged[$i]}" "$install_dir/${bins[$i]}"
    pending[$i]=
done

if [[ ${SPIDERTRON_NO_AUTO_UPDATE:-0} == 0 ]]; then
    printf 'enabled\n' > "$install_dir/.spidertron-auto-update"
else
    rm -f -- "$install_dir/.spidertron-auto-update"
fi

install -m 644 "$payload/spidertron.svg" "$data_dir/icons/hicolor/scalable/apps/org.spidertron.Spidertron.svg"
install -m 644 "$payload/spidertron.svg" "$data_dir/icons/hicolor/scalable/apps/spidertron.svg"
install -m 644 "$payload/spidertron-128.png" "$data_dir/icons/hicolor/128x128/apps/org.spidertron.Spidertron.png"
install -m 644 "$payload/spidertron-128.png" "$data_dir/icons/hicolor/128x128/apps/spidertron.png"
install -m 644 "$payload/LICENSE" "$payload/README.md" "$data_dir/spidertron/"

# Remove legacy v0.1.0/v0.1.1 desktop file name so GNOME/Wayland never shows duplicate entries.
rm -f -- "$data_dir/applications/spidertron.desktop"

printf '%s\n' \
    '[Desktop Entry]' \
    'Type=Application' \
    'Name=Spidertron' \
    'Comment=Open-source raw-byte attack proxy harness and local node' \
    "Exec=\"$install_dir/spidertron-desktop\"" \
    'Icon=org.spidertron.Spidertron' \
    'Terminal=false' \
    'Categories=Network;Monitor;' \
    'StartupWMClass=org.spidertron.Spidertron' \
    'StartupNotify=true' \
    > "$data_dir/applications/org.spidertron.Spidertron.desktop"

if command -v update-desktop-database >/dev/null; then
    update-desktop-database "$data_dir/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null; then
    gtk-update-icon-cache -f -t "$data_dir/icons/hicolor" >/dev/null 2>&1 || true
fi

printf 'Installed spidertron %s (spidertron, spidertrond, spidertron-desktop)\n' "$version"
printf 'Restart any running spidertrond daemon or spidertron-desktop window after updating.\n'
if [[ -f "$install_dir/.spidertron-auto-update" ]]; then
    printf 'Automatic update checks enabled. Use --no-auto-update or SPIDERTRON_NO_AUTO_UPDATE=1 to opt out.\n'
else
    printf 'Automatic update checks disabled. Use spidertron update to check manually.\n'
fi
printf 'Run spidertron --about or check the sidebar version badge for compile time and commit.\n'
case ":$PATH:" in
    *":$install_dir:"*) ;;
    *)
        printf 'Add this directory to your PATH: %s\nFor this shell: export PATH="%s:$PATH"\n' "$install_dir" "$install_dir"
        ;;
esac
printf 'Launch desktop: spidertron-desktop\n'
printf 'Or headless:    spidertrond & spidertron status\n'
