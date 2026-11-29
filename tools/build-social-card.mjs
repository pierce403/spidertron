#!/usr/bin/env node
/**
 * Rebuild the self-contained Open Graph SVG and its 1200×630 PNG.
 * Usage: node tools/build-social-card.mjs [--svg-only]
 * PNG export needs Inkscape and DejaVu Sans; neither is a website dependency.
 * The approved icon and robot are read from site/assets, never from a remote URL.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const assets = resolve(root, "site/assets");
const icon = readFileSync(resolve(assets, "spidertron.svg"), "utf8");
const iconViewBox = icon.match(/viewBox="([^"]+)"/)?.[1];
const iconBody = icon.match(/<svg\b[^>]*>([\s\S]*?)<\/svg>/)?.[1];
if (!iconViewBox || !iconBody) throw new Error("The primary icon must be a valid SVG with a viewBox.");
const robot = readFileSync(resolve(assets, "spidertron-robot.png")).toString("base64");

const svg = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="card-title card-description">
  <title id="card-title">Spidertron — An attack proxy for you and your agents.</title>
  <desc id="card-description">The orange Spidertron icon and a friendly graphite-and-orange robotic spider with cyan eyes on a dark background. Open source. Local first.</desc>
  <defs>
    <radialGradient id="robot-halo" cx="50%" cy="44%" r="62%">
      <stop offset="0" stop-color="#29313c" stop-opacity="0.8"/>
      <stop offset="0.65" stop-color="#15202a" stop-opacity="0.35"/>
      <stop offset="1" stop-color="#0b0e13" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="floor-glow">
      <stop offset="0" stop-color="#f47735" stop-opacity="0.18"/>
      <stop offset="1" stop-color="#f47735" stop-opacity="0"/>
    </radialGradient>
  </defs>

  <rect width="1200" height="630" fill="#0b0e13"/>
  <ellipse cx="930" cy="308" rx="305" ry="290" fill="url(#robot-halo)"/>
  <ellipse cx="920" cy="515" rx="260" ry="44" fill="url(#floor-glow)"/>

  <!-- Primary mark, embedded from the same SVG used by the website and app. -->
  <svg x="56" y="44" width="60" height="60" viewBox="${iconViewBox}">${iconBody}</svg>
  <text x="130" y="88" fill="#edf1f7" font-family="DejaVu Sans, sans-serif" font-size="34" font-weight="700" letter-spacing="-1.3">spidertron</text>
  <path d="M1102 63l12-15m9 15 12-15m9 15 12-15" fill="none" stroke="#f47735" stroke-width="5" stroke-linecap="round"/>

  <text x="60" y="170" fill="#9ca9b9" font-family="DejaVu Sans, sans-serif" font-size="14" font-weight="700" letter-spacing="2">OPEN SOURCE · LOCAL FIRST</text>
  <g font-family="DejaVu Sans, sans-serif" font-size="62" font-weight="700" letter-spacing="-2.5">
    <text x="56" y="257" fill="#edf1f7">An attack proxy</text>
    <text x="56" y="332" fill="#edf1f7">for you and</text>
    <text x="56" y="407" fill="#f47735">your agents.</text>
  </g>
  <text x="60" y="462" fill="#a8b5c6" font-family="DejaVu Sans, sans-serif" font-size="18">Capture. Intercept. Replay. Automate.</text>

  <!-- The same robotic mascot used by the homepage, embedded for portability. -->
  <image x="628" y="28" width="568" height="568" preserveAspectRatio="xMidYMid meet" xlink:href="data:image/png;base64,${robot}"/>

  <path d="M60 545H1140" fill="none" stroke="#2b3442"/>
  <path d="M60 545H142" fill="none" stroke="#f47735" stroke-width="3"/>
  <text x="60" y="590" fill="#e1e7ef" font-family="DejaVu Sans Mono, monospace" font-size="18">spidertron.org</text>
  <text x="1140" y="590" text-anchor="end" fill="#9ca9b9" font-family="DejaVu Sans, sans-serif" font-size="14" font-weight="700" letter-spacing="1.5">APACHE 2.0</text>
</svg>
`;

const svgPath = resolve(assets, "og-card.svg");
const pngPath = resolve(assets, "og-card.png");
writeFileSync(svgPath, svg);
if (!process.argv.includes("--svg-only")) {
  const rendered = spawnSync("inkscape", [
    svgPath,
    "--export-type=png",
    "--export-width=1200",
    "--export-height=630",
    `--export-filename=${pngPath}`,
  ], { encoding: "utf8" });
  if (rendered.error || rendered.status !== 0) {
    throw new Error(`SVG saved. Install Inkscape to export the PNG. ${rendered.error?.message || rendered.stderr}`);
  }
  const png = readFileSync(pngPath);
  if (png.subarray(1, 4).toString() !== "PNG" || png.readUInt32BE(16) !== 1200 || png.readUInt32BE(20) !== 630) {
    throw new Error("Unexpected social-card PNG format or dimensions.");
  }
  console.log("Built site/assets/og-card.svg and site/assets/og-card.png (1200×630).");
} else {
  console.log("Built site/assets/og-card.svg.");
}
