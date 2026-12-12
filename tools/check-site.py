#!/usr/bin/env python3
"""Verify spidertron.org static site assets, wrangler.jsonc, XML/SVGs, and strict CSP compliance."""
import base64
import json
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"


class AuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.headings: list[int] = []
        self.ids: set[str] = set()
        self.hrefs: list[str] = []
        self.srcs: list[str] = []
        self.inline_styles = 0
        self.inline_scripts = 0
        self.inline_attrs = 0
        self.landmarks: list[str] = []
        self.first_link: str | None = None
        self.main_target: str | None = None
        self.metadata: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.headings.append(int(tag[1]))
        if tag in ("header", "nav", "main", "footer"):
            self.landmarks.append(tag)
        if tag == "a" and "href" in d and self.first_link is None:
            self.first_link = d["href"] or ""
        if tag == "main" and d.get("id") and d.get("tabindex") == "-1":
            self.main_target = "#" + d["id"]
        if tag == "style":
            self.inline_styles += 1
        if tag == "script" and "src" not in d:
            self.inline_scripts += 1
        if "id" in d and d["id"]:
            assert d["id"] not in self.ids, f"duplicate id: {d['id']}"
            self.ids.add(d["id"])
        if "href" in d and d["href"]:
            self.hrefs.append(d["href"])
        if "src" in d and d["src"]:
            self.srcs.append(d["src"])
        if d.get("srcset"):
            self.srcs.extend(candidate.strip().split()[0] for candidate in d["srcset"].split(","))
        if tag == "meta" and (d.get("property") or d.get("name")):
            self.metadata[d.get("property") or d["name"]] = d.get("content", "")
        if "style" in d or any(k.lower().startswith("on") for k in d):
            self.inline_attrs += 1


def check_llms_txt() -> None:
    """The agent guide must keep naming commands and options that exist.

    It is prose, so this cannot prove it is right; it catches the common way it goes
    wrong, which is a command or flag being renamed or removed without the guide changing.
    """
    text = (SITE / "llms.txt").read_text()
    lines = text.splitlines()
    assert lines[0] == "# Spidertron" and any(line.startswith("> ") for line in lines[:4]), (
        "llms.txt must open with the '# Spidertron' title and a '> ' summary"
    )
    index = (SITE / "index.html").read_text()
    for needle in ("curl -fsSL https://spidertron.org/install.sh | bash", "irm https://spidertron.org/install.ps1 | iex"):
        assert needle in text and needle in index, f"llms.txt and index.html must both give: {needle}"
    assert 'href="/llms.txt"' in index, "index.html must link to /llms.txt"

    cli = (ROOT / "crates/spidertron-cli/src/main.rs").read_text()
    node = (ROOT / "crates/spidertron-node/src/main.rs").read_text()
    block = cli[cli.index("enum Commands {"):]
    block = block[: block.index("\n}\n")]
    commands = {
        re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()
        for name in re.findall(r"^    ([A-Z][A-Za-z]+)\b", block, flags=re.M)
    }
    assert {"pair", "pairing", "agents", "quickscan"} <= commands, f"could not read the CLI command list: {sorted(commands)}"
    used = set(re.findall(r"spidertron(?: --[a-z-]+(?: <[^>]+>)?)* ([a-z][a-z-]+)", text))
    unknown = used - commands
    assert not unknown, f"llms.txt names CLI commands that do not exist: {sorted(unknown)}"
    assert len(used) >= 12, f"llms.txt should show the main commands, found only {sorted(used)}"

    # Commands that live in their own modules define their flags there.
    cli_modules = "".join(
        path.read_text() for path in sorted((ROOT / "crates/spidertron-cli/src").glob("*.rs")) if path.name != "main.rs"
    )
    sources = cli + cli_modules + node + (SITE / "install.sh").read_text()
    for flag in sorted(set(re.findall(r"(?<![\w-])--([a-z][a-z-]+)", text))):
        if flag in ("help", "version"):
            continue
        field = flag.replace("-", "_")
        assert re.search(rf'\b{field}\b|long = "{flag}"', sources), f"llms.txt names --{flag}, which no command defines"
    for env in sorted(set(re.findall(r"\bSPIDERTRON_[A-Z_]+\b", text))):
        assert re.search(rf"\b{env}\b", sources), f"llms.txt names {env}, which nothing reads"
    for port in ("127.0.0.1:8080", "127.0.0.1:8443"):
        assert port in text and port in node, f"llms.txt and spidertrond must agree on the default address {port}"
    assert '"/api/health"' in (ROOT / "crates/spidertron-node/src/api.rs").read_text()


def main() -> int:
    cfg = json.loads((ROOT / "wrangler.jsonc").read_text())
    assert cfg["name"] == "spidertron-org", f"unexpected worker name: {cfg}"
    assert cfg["assets"]["directory"] == "./site"

    for xml_rel in ("sitemap.xml", "assets/spidertron.svg", "assets/og-card.svg"):
        ET.parse(SITE / xml_rel)

    check_llms_txt()

    for req in ("_headers", "robots.txt", "llms.txt", "install.sh", "install.ps1", "assets/site.css", "assets/site.js"):
        assert (SITE / req).is_file(), f"missing required site file: {req}"

    root_install = ROOT / "install.sh"
    site_install = SITE / "install.sh"
    assert root_install.is_file(), "missing root install.sh"
    assert root_install.read_bytes() == site_install.read_bytes(), (
        "root install.sh and site/install.sh must remain byte-identical"
    )
    subprocess.run(["bash", "-n", str(site_install)], check=True)

    root_ps1 = ROOT / "install.ps1"
    site_ps1 = SITE / "install.ps1"
    assert root_ps1.is_file(), "missing root install.ps1"
    assert root_ps1.read_bytes() == site_ps1.read_bytes(), (
        "root install.ps1 and site/install.ps1 must remain byte-identical"
    )

    ico = (ROOT / "src-tauri/icons/icon.ico").read_bytes()
    assert ico[:4] == b"\x00\x00\x01\x00", "src-tauri/icons/icon.ico must be a valid Windows ICO"
    icns = (ROOT / "src-tauri/icons/icon.icns").read_bytes()
    assert icns[:4] == b"icns", "src-tauri/icons/icon.icns must be a valid macOS ICNS"

    # Social crawlers need the raster card, including the same robot as the site.
    card = (SITE / "assets/og-card.png").read_bytes()
    assert card[:8] == b"\x89PNG\r\n\x1a\n", "Open Graph image must be a PNG"
    assert struct.unpack(">II", card[16:24]) == (1200, 630), "Open Graph PNG must be 1200x630"
    robot = base64.b64encode((SITE / "assets/spidertron-robot.png").read_bytes()).decode()
    assert f"data:image/png;base64,{robot}" in (SITE / "assets/og-card.svg").read_text(), (
        "Open Graph source must embed the current robotic mascot"
    )
    assert (SITE / "assets/spidertron.svg").read_bytes() == (ROOT / "ui/public/spidertron.svg").read_bytes(), (
        "Website and desktop UI must use the same primary icon; run tools/build-brand-icons.py"
    )

    for page_name in ("index.html", "404.html"):
        page = SITE / page_name
        p = AuditParser()
        p.feed(page.read_text())
        assert p.headings.count(1) == 1, f"{page_name}: expected 1 h1, got {p.headings}"
        for prev, curr in zip(p.headings, p.headings[1:]):
            assert curr <= prev + 1, f"{page_name}: skipped heading level {prev} -> {curr}"
        assert p.landmarks.count("main") == 1, f"{page_name}: expected 1 main landmark"
        assert p.inline_styles == 0, f"{page_name}: inline <style> breaks strict CSP"
        assert p.inline_scripts == 0, f"{page_name}: inline <script> breaks strict CSP"
        assert p.inline_attrs == 0, f"{page_name}: inline style/on* attribute breaks strict CSP"
        if page_name == "index.html":
            assert p.main_target and p.first_link == p.main_target, (
                "The first homepage link must skip to <main> with tabindex=-1"
            )
            card_url = "https://spidertron.org/assets/og-card.png"
            assert p.metadata.get("og:image") == card_url
            assert p.metadata.get("twitter:image") == card_url
            assert p.metadata.get("og:image:type") == "image/png"
            assert p.metadata.get("og:image:width") == "1200"
            assert p.metadata.get("og:image:height") == "630"
            assert p.metadata.get("og:image:alt") and p.metadata.get("twitter:image:alt")
        for href in p.hrefs:
            if href.startswith("#"):
                assert href[1:] in p.ids, f"{page_name}: broken anchor {href}"
            elif href.startswith("/") and href != "/":
                assert (SITE / href.lstrip("/")).is_file(), f"{page_name}: missing local target {href}"
        for src in p.srcs:
            if src.startswith("/"):
                assert (SITE / src.lstrip("/")).is_file(), f"{page_name}: missing src {src}"

    print("check-site: OK (deployment config, installer, SVG/icon sync, robot social card, metadata, semantics, strict CSP)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
