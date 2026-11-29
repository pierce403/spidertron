# Spidertron v0.1.2 — Linux GNOME / Wayland Dock Matching & Pinning Fix

Fixes Linux desktop integration so Spidertron appears with its proper icon on the GNOME / Ubuntu Dock sidebar and supports **Pin to Dock** across Wayland and X11 sessions.

## Fixes

- **Reverse-DNS GTK Application ID (`org.spidertron.Spidertron`):** Enabled `app.enableGTKAppId: true` in `src-tauri/tauri.conf.json` and set `g_set_prgname("org.spidertron.Spidertron")` before GTK initialization in `src-tauri/src/lib.rs`, so Wayland `xdg_toplevel.set_app_id`, GNOME `gtk_surface1.set_dbus_properties`, X11 `_GTK_APPLICATION_ID`, and X11 `WM_CLASS` all advertise `org.spidertron.Spidertron` instead of an anonymous GTK app.
- **Aligned `.desktop` launcher & icon naming (`install.sh`):** Installs `$XDG_DATA_HOME/applications/org.spidertron.Spidertron.desktop` (`Icon=org.spidertron.Spidertron`, `StartupWMClass=org.spidertron.Spidertron`, `StartupNotify=true`) along with matching `org.spidertron.Spidertron.{svg,png}` hicolor icons, and cleans up legacy `spidertron.desktop` entries to avoid duplicate search results.
- **Isolated headless smoke tests:** `tools/release-smoke.py` and `.github/workflows/ci.yml` verify `org.spidertron.Spidertron.desktop` creation, legacy launcher cleanup, and live Xvfb desktop boot isolated from host Wayland/D-Bus sessions.

## Upgrading from v0.1.0 / v0.1.1

Because this release updates the `.desktop` launcher filename (`spidertron.desktop` → `org.spidertron.Spidertron.desktop`) and icon naming—which binary-only `spidertron update` does not modify—re-run the checksum-verifying website installer once:

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

Then close and relaunch Spidertron: it will show on your dock sidebar with the Spidertron icon and **Pin to Dock** enabled.
