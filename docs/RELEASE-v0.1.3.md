# Spidertron v0.1.3 — Site Map, Quickscan & Updated Branding

This release brings Site Map and Quickscan to the Linux desktop app, daemon, and CLI, along with the new Spidertron icon and graphite/orange app theme.

## Added

- **Site Map:** Browse captured traffic as a host, directory, and endpoint tree with request counts, scope status, and finding severity. Inspect raw exchanges, send requests to Replay or Automate, and export an endpoint graph. Available in the desktop client (`Alt+0`), Control API, and `spidertron sitemap`.
- **Quickscan:** Start from a domain or URL, add the target to project scope while respecting existing exclusions, and crawl in-scope links with configurable page, depth, concurrency, and delay limits. Progress appears live in Site Map; requests and responses are recorded with actor/task attribution. Available through the desktop client, Control API, and `spidertron quickscan <target>`.
- **Expanded passive checks:** Report missing clickjacking and MIME-sniffing protections, cleartext HTTP/password forms, active mixed content, server version disclosures, and directory listings. Quickscan deduplicates site-wide header and transport findings per origin.

## Updated

- New Spidertron icons across the app header, native desktop assets, website favicons, and social preview.
- Graphite backgrounds with orange primary controls and cyan informational accents, retaining the dense desktop layout and distinct success/error colors.
- A simpler website focused on the product, Linux installation, and source code.

## Install or upgrade

Re-run the website installer to update all three binaries **and refresh the installed desktop icons**:

```bash
curl -fsSL https://spidertron.org/install.sh | bash
```

The built-in `spidertron update` command updates binaries only; it does not replace launcher icon files. Close and relaunch Spidertron after updating to load the new build.

The packaged release targets Linux x86_64 with glibc 2.39 or newer. The desktop app also requires WebKitGTK 4.1 and GTK3 runtime libraries. See [Updates and Build Identity](https://github.com/pierce403/spidertron/blob/main/docs/UPDATES.md) for automatic-update controls and the checksum trust model.
