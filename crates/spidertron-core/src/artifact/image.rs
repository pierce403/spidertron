//! Structure and metadata of PNG, JPEG, GIF, WebP, TIFF and BMP images. Pixel data is never
//! decoded; the parser walks the container and reads metadata blocks only.

use super::exif::{parse_tiff, ExifReport};
use super::{bounded_text, trailing, u16_be, u16_le, u32_be, u32_le, TrailingData};
use flate2::read::ZlibDecoder;
use regex::Regex;
use serde::Serialize;
use std::io::Read;
use std::sync::OnceLock;

const MAX_BLOCKS_LISTED: usize = 512;
const MAX_TEXT_ITEMS: usize = 256;
const MAX_TEXT_CHARS: usize = 16 * 1024;
const MAX_INFLATED_TEXT: u64 = 1 << 20;
const MAX_XMP_PREVIEW: usize = 8 * 1024;
const MAX_XMP_PROPERTIES: usize = 128;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ImageBlock {
    pub offset: u64,
    /// Chunk type, marker or block name, for example `IHDR`, `APP1` or `comment extension`.
    pub kind: String,
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ImageText {
    /// Where the text came from, such as `tEXt`, `iTXt`, `COM` or `GIF comment`.
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub value: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct XmpReport {
    pub source: String,
    pub length: u64,
    /// Simple properties as `prefix:name` and value, in document order.
    pub properties: Vec<(String, String)>,
    /// The start of the packet text.
    pub preview: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Thumbnail {
    pub source: String,
    /// Offset in the inspected bytes when the thumbnail lies there unchanged; extract it with
    /// the `@thumbnail` entry name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ImageReport {
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_depth: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interlaced: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frames: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    pub structure: Vec<ImageBlock>,
    pub structure_truncated: bool,
    pub text: Vec<ImageText>,
    pub exif: Vec<ExifReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xmp: Option<XmpReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icc_profile_bytes: Option<u64>,
    pub thumbnails: Vec<Thumbnail>,
    /// Where the image structure ends (after IEND, EOI, the GIF trailer or the RIFF size).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_offset: Option<u64>,
    /// Bytes after the end of the image; extract them with the `@trailing` entry name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing_data: Option<TrailingData>,
    pub warnings: Vec<String>,
}

impl ImageReport {
    fn block(&mut self, offset: usize, kind: impl Into<String>, length: usize, note: Option<String>) {
        if self.structure.len() < MAX_BLOCKS_LISTED {
            self.structure.push(ImageBlock { offset: offset as u64, kind: kind.into(), length: length as u64, note });
        } else {
            self.structure_truncated = true;
        }
    }

    fn text(&mut self, source: &str, key: Option<String>, bytes: &[u8]) {
        if self.text.len() >= MAX_TEXT_ITEMS {
            return;
        }
        let (value, truncated) = bounded_text(bytes, MAX_TEXT_CHARS);
        self.text.push(ImageText { source: source.into(), key, value, truncated });
    }

    fn add_exif(&mut self, exif: ExifReport) {
        if let Some(t) = &exif.thumbnail {
            self.thumbnails.push(Thumbnail {
                source: format!("Exif thumbnail ({})", exif.source),
                offset: t.offset,
                length: t.length,
                detected: None,
            });
        }
        if self.width.is_none() {
            self.width = exif.width;
            self.height = exif.height;
        }
        self.exif.push(exif);
    }
}

pub fn inspect_image(bytes: &[u8], kind: &str) -> ImageReport {
    let mut r = ImageReport { format: kind.to_string(), ..Default::default() };
    let end = match kind {
        "png" => png(bytes, &mut r),
        "jpeg" => jpeg(bytes, &mut r),
        "gif" => gif(bytes, &mut r),
        "webp" => webp(bytes, &mut r),
        "tiff" => {
            r.add_exif(parse_tiff(bytes, Some(0), "TIFF file"));
            None
        }
        "bmp" => bmp(bytes, &mut r),
        _ => None,
    };
    if let Some(end) = end {
        r.end_offset = Some(end as u64);
        r.trailing_data = trailing(bytes, end);
        if let Some(t) = &r.trailing_data {
            r.warnings.push(format!(
                "{} bytes follow the end of the image at offset {} ({})",
                t.length, t.offset, t.detected.description
            ));
        }
    }
    for t in &mut r.thumbnails {
        if let Some(off) = t.offset {
            let s = off as usize;
            if let Some(slice) = bytes.get(s..s.saturating_add(t.length as usize).min(bytes.len())) {
                t.detected = Some(super::sniff(slice).kind);
            }
        }
    }
    r
}

fn inflate_bounded(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    ZlibDecoder::new(data).take(MAX_INFLATED_TEXT + 1).read_to_end(&mut out).ok()?;
    let cut = out.len() as u64 > MAX_INFLATED_TEXT;
    out.truncate(MAX_INFLATED_TEXT as usize);
    Some((out, cut))
}

fn split_nul(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = b.iter().position(|&c| c == 0)?;
    Some((&b[..i], &b[i + 1..]))
}

const PNG_KNOWN: &[&[u8; 4]] = &[
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP", b"mDCv",
    b"cLLi", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"eXIf", b"tIME", b"acTL", b"fcTL",
    b"fdAT", b"oFFs", b"pCAL", b"sCAL", b"gIFg", b"gIFx", b"sTER", b"dSIG",
];

fn png(b: &[u8], r: &mut ImageReport) -> Option<usize> {
    let mut pos = 8;
    let mut idat = (0usize, 0usize);
    let mut chunks = 0usize;
    loop {
        if pos + 8 > b.len() {
            r.warnings.push(format!("the PNG ends at offset {pos} without an IEND chunk"));
            return None;
        }
        let len = u32_be(b, pos)? as usize;
        let ty: [u8; 4] = b[pos + 4..pos + 8].try_into().ok()?;
        let name = String::from_utf8_lossy(&ty).into_owned();
        if len > 0x7fff_ffff || pos + 12 + len > b.len() {
            r.warnings.push(format!("chunk {name} at offset {pos} claims {len} bytes, past the end of the file (truncated)"));
            return None;
        }
        chunks += 1;
        let data = &b[pos + 8..pos + 8 + len];
        let stored_crc = u32_be(b, pos + 8 + len)?;
        let mut crc = flate2::Crc::new();
        crc.update(&ty);
        crc.update(data);
        let mut note = None;
        if crc.sum() != stored_crc {
            r.warnings.push(format!("chunk {name} at offset {pos} has a bad CRC (stored {stored_crc:08x}, computed {:08x})", crc.sum()));
            note = Some("bad CRC".to_string());
        }
        if !PNG_KNOWN.contains(&&ty) {
            r.warnings.push(format!("non-standard chunk {name} ({len} bytes) at offset {pos}"));
        }
        match &ty {
            b"IHDR" if len >= 13 => {
                r.width = u32_be(data, 0);
                r.height = u32_be(data, 4);
                r.bit_depth = Some(data[8]);
                r.color = Some(
                    match data[9] {
                        0 => "grayscale",
                        2 => "RGB",
                        3 => "palette",
                        4 => "grayscale+alpha",
                        6 => "RGBA",
                        _ => "unknown",
                    }
                    .into(),
                );
                r.interlaced = Some(data[12] == 1);
            }
            b"IDAT" => {
                idat.0 += 1;
                idat.1 += len;
            }
            b"tEXt" => {
                if let Some((k, v)) = split_nul(data) {
                    let key = String::from_utf8_lossy(k).into_owned();
                    png_text(r, "tEXt", key, v.to_vec(), false);
                }
            }
            b"zTXt" => {
                if let Some((k, rest)) = split_nul(data) {
                    let key = String::from_utf8_lossy(k).into_owned();
                    match rest.get(1..).and_then(inflate_bounded) {
                        Some((v, cut)) => png_text(r, "zTXt", key, v, cut),
                        None => r.warnings.push(format!("zTXt {key:?} at offset {pos} does not inflate")),
                    }
                }
            }
            b"iTXt" => {
                if let Some((k, rest)) = split_nul(data) {
                    let key = String::from_utf8_lossy(k).into_owned();
                    let compressed = rest.first() == Some(&1);
                    let after_flags = rest.get(2..).unwrap_or(&[]);
                    let text = split_nul(after_flags).and_then(|(_lang, rest)| split_nul(rest)).map(|(_translated, text)| text);
                    match text {
                        Some(t) if compressed => match inflate_bounded(t) {
                            Some((v, cut)) => png_text(r, "iTXt", key, v, cut),
                            None => r.warnings.push(format!("iTXt {key:?} at offset {pos} does not inflate")),
                        },
                        Some(t) => png_text(r, "iTXt", key, t.to_vec(), false),
                        None => r.warnings.push(format!("iTXt at offset {pos} is malformed")),
                    }
                }
            }
            b"eXIf" => {
                let exif = parse_tiff(data, Some((pos + 8) as u64), "PNG eXIf");
                r.add_exif(exif);
            }
            b"iCCP" => r.icc_profile_bytes = Some(len as u64),
            b"tIME" if len >= 7 => {
                r.modified = Some(format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                    u16_be(data, 0)?,
                    data[2],
                    data[3],
                    data[4],
                    data[5],
                    data[6]
                ));
            }
            b"acTL" if len >= 8 => r.frames = u32_be(data, 0),
            b"IEND" => {
                r.block(pos, name, len, note);
                if idat.0 > 0 {
                    r.block(0, "IDAT (total)", idat.1, Some(format!("{} IDAT chunks", idat.0)));
                }
                return Some(pos + 12 + len);
            }
            _ => {}
        }
        if &ty != b"IDAT" {
            r.block(pos, name, len, note);
        }
        pos += 12 + len;
        if chunks > 1_000_000 {
            r.warnings.push("more than a million chunks; stopped".into());
            return None;
        }
    }
}

fn png_text(r: &mut ImageReport, source: &str, key: String, value: Vec<u8>, cut: bool) {
    if key == "XML:com.adobe.xmp" {
        r.xmp = Some(xmp(&value, &format!("PNG {source}")));
        return;
    }
    if key.starts_with("Raw profile type ") {
        // ImageMagick stores Exif and other profiles as hex text: "\nexif\n   1234\n4578..."
        let text = String::from_utf8_lossy(&value);
        let mut lines = text.trim_start().lines();
        let _name = lines.next();
        let _len = lines.next();
        let hex: String = lines.flat_map(|l| l.chars()).filter(|c| c.is_ascii_hexdigit()).collect();
        if let Ok(raw) = hex::decode(&hex) {
            let body = raw.strip_prefix(b"Exif\0\0".as_slice()).unwrap_or(&raw);
            if key.ends_with("exif") || key.ends_with("APP1") {
                if body.starts_with(b"II") || body.starts_with(b"MM") {
                    r.add_exif(parse_tiff(body, None, &format!("PNG {source} {key}")));
                    return;
                }
            } else if key.ends_with("xmp") {
                r.xmp = Some(xmp(body, &format!("PNG {source} {key}")));
                return;
            }
        }
    }
    if r.text.len() < MAX_TEXT_ITEMS {
        let (value, truncated) = bounded_text(&value, MAX_TEXT_CHARS);
        r.text.push(ImageText { source: source.into(), key: Some(key), value, truncated: truncated || cut });
    }
}

fn jpeg(b: &[u8], r: &mut ImageReport) -> Option<usize> {
    let mut pos = 2;
    let mut mpf = false;
    let mut sof_seen = false;
    let mut segments = 0usize;
    loop {
        if pos >= b.len() {
            r.warnings.push("the JPEG ends without an end-of-image marker (truncated)".into());
            return None;
        }
        if b[pos] != 0xff {
            r.warnings.push(format!("expected a marker at offset {pos}, found 0x{:02x}; stopped", b[pos]));
            return None;
        }
        let mut m = pos + 1;
        while m < b.len() && b[m] == 0xff {
            m += 1;
        }
        let Some(&marker) = b.get(m) else {
            r.warnings.push("the JPEG ends inside a marker (truncated)".into());
            return None;
        };
        let start = m - 1;
        segments += 1;
        if segments > 100_000 {
            r.warnings.push("more than 100000 segments; stopped".into());
            return None;
        }
        match marker {
            0xd9 => {
                r.block(start, "EOI", 0, None);
                if mpf {
                    r.warnings.push("this JPEG has an MPF (multi-picture) segment; data after EOI may be its secondary images".into());
                }
                return Some(start + 2);
            }
            0xd0..=0xd7 | 0x01 | 0xd8 => {
                pos = m + 1;
                continue;
            }
            _ => {}
        }
        let Some(len) = u16_be(b, m + 1).map(usize::from) else {
            r.warnings.push(format!("segment at offset {start} is truncated"));
            return None;
        };
        if len < 2 || m + 1 + len > b.len() {
            r.warnings.push(format!("segment 0x{marker:02x} at offset {start} claims {len} bytes, past the end of the file (truncated)"));
            return None;
        }
        let data = &b[m + 3..m + 1 + len];
        let data_offset = m + 3;
        let name = match marker {
            0xe0..=0xef => format!("APP{}", marker - 0xe0),
            0xc0..=0xcf if !matches!(marker, 0xc4 | 0xc8 | 0xcc) => format!("SOF{}", marker - 0xc0),
            0xc4 => "DHT".into(),
            0xdb => "DQT".into(),
            0xdd => "DRI".into(),
            0xda => "SOS".into(),
            0xfe => "COM".into(),
            other => format!("0x{other:02x}"),
        };
        let mut note = None;
        match marker {
            0xe0 if data.starts_with(b"JFIF\0") && data.len() >= 14 => {
                let (tw, th) = (data[12] as u64, data[13] as u64);
                note = Some(format!("JFIF {}.{:02}", data[5], data[6]));
                if tw > 0 && th > 0 {
                    r.thumbnails.push(Thumbnail { source: format!("JFIF RGB thumbnail {tw}x{th}"), offset: None, length: tw * th * 3, detected: None });
                }
            }
            0xe0 if data.starts_with(b"JFXX\0") => note = Some("JFIF extension (thumbnail)".into()),
            0xe1 if data.starts_with(b"Exif\0\0") => {
                note = Some("Exif".into());
                r.add_exif(parse_tiff(&data[6..], Some((data_offset + 6) as u64), "JPEG APP1"));
            }
            0xe1 if data.starts_with(b"http://ns.adobe.com/xap/1.0/\0") => {
                note = Some("XMP".into());
                r.xmp = Some(xmp(&data[29..], "JPEG APP1"));
            }
            0xe1 if data.starts_with(b"http://ns.adobe.com/xmp/extension/\0") => note = Some("extended XMP".into()),
            0xe2 if data.starts_with(b"ICC_PROFILE\0") => {
                note = Some("ICC profile".into());
                *r.icc_profile_bytes.get_or_insert(0) += data.len().saturating_sub(14) as u64;
            }
            0xe2 if data.starts_with(b"MPF\0") => {
                mpf = true;
                note = Some("MPF (multi-picture format)".into());
            }
            0xed if data.starts_with(b"Photoshop 3.0\0") => note = Some("Photoshop/IPTC".into()),
            0xee if data.starts_with(b"Adobe") => note = Some("Adobe".into()),
            0xfe => r.text("COM", None, data),
            0xc0..=0xcf if !matches!(marker, 0xc4 | 0xc8 | 0xcc) && data.len() >= 6 => {
                if !sof_seen {
                    sof_seen = true;
                    r.bit_depth = Some(data[0]);
                    r.height = u16_be(data, 1).map(u32::from);
                    r.width = u16_be(data, 3).map(u32::from);
                    r.color = Some(match data[5] {
                        1 => "grayscale".into(),
                        3 => "YCbCr".into(),
                        4 => "CMYK".into(),
                        n => format!("{n} components"),
                    });
                }
                r.interlaced = Some(matches!(marker, 0xc2 | 0xc6 | 0xca | 0xce));
                note = Some(if r.interlaced == Some(true) { "progressive".into() } else { "baseline/sequential".into() });
            }
            _ => {}
        }
        r.block(start, name, len, note);
        pos = m + 1 + len;
        if marker == 0xda {
            // Entropy-coded data runs to the next marker that is not a stuffed 0xFF00 or a
            // restart marker.
            let mut i = pos;
            loop {
                if i + 1 >= b.len() {
                    r.warnings.push("the JPEG ends inside image data without an end-of-image marker (truncated)".into());
                    return None;
                }
                if b[i] == 0xff {
                    let n = b[i + 1];
                    if n == 0x00 || (0xd0..=0xd7).contains(&n) {
                        i += 2;
                        continue;
                    }
                    if n == 0xff {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            pos = i;
        }
    }
}

fn gif(b: &[u8], r: &mut ImageReport) -> Option<usize> {
    if b.len() < 13 {
        r.warnings.push("the GIF header is truncated".into());
        return None;
    }
    r.width = u16_le(b, 6).map(u32::from);
    r.height = u16_le(b, 8).map(u32::from);
    let packed = b[10];
    r.bit_depth = Some((packed & 7) + 1);
    r.color = Some("palette".into());
    let mut pos = 13;
    if packed & 0x80 != 0 {
        pos += 3 << ((packed & 7) + 1);
    }
    let mut frames = 0u32;
    // Read data sub-blocks from `at`; returns (end, gathered data up to `keep` bytes).
    let sub_blocks = |at: usize, keep: usize| -> Option<(usize, Vec<u8>)> {
        let mut i = at;
        let mut out = Vec::new();
        loop {
            let size = *b.get(i)? as usize;
            i += 1;
            if size == 0 {
                return Some((i, out));
            }
            let chunk = b.get(i..i + size)?;
            if out.len() < keep {
                out.extend_from_slice(&chunk[..chunk.len().min(keep - out.len())]);
            }
            i += size;
        }
    };
    loop {
        let Some(&kind) = b.get(pos) else {
            r.warnings.push("the GIF ends without a trailer (truncated)".into());
            r.frames = Some(frames);
            return None;
        };
        match kind {
            0x3b => {
                r.block(pos, "trailer", 1, None);
                r.frames = Some(frames);
                return Some(pos + 1);
            }
            0x21 => {
                let label = *b.get(pos + 1)?;
                let Some((end, data)) = sub_blocks(pos + 2, MAX_TEXT_CHARS) else {
                    r.warnings.push(format!("extension at offset {pos} is truncated"));
                    r.frames = Some(frames);
                    return None;
                };
                let name = match label {
                    0xf9 => "graphic control extension".to_string(),
                    0xfe => {
                        r.text("GIF comment", None, &data);
                        "comment extension".into()
                    }
                    0x01 => {
                        if data.len() > 12 {
                            r.text("GIF plain text", None, &data[12..]);
                        }
                        "plain text extension".into()
                    }
                    0xff => {
                        let app = String::from_utf8_lossy(&data[..data.len().min(11)]).into_owned();
                        if app.starts_with("XMP DataXMP") {
                            r.xmp = Some(xmp(&b[pos + 14..end.min(b.len())], "GIF application extension"));
                        }
                        format!("application extension {app}")
                    }
                    other => format!("extension 0x{other:02x}"),
                };
                r.block(pos, name, end - pos, None);
                pos = end;
            }
            0x2c => {
                let flags = *b.get(pos + 9)?;
                let mut i = pos + 10;
                if flags & 0x80 != 0 {
                    i += 3 << ((flags & 7) + 1);
                }
                i += 1; // LZW minimum code size
                let Some((end, _)) = sub_blocks(i, 0) else {
                    r.warnings.push(format!("image at offset {pos} is truncated"));
                    r.frames = Some(frames);
                    return None;
                };
                frames += 1;
                r.block(pos, "image", end - pos, Some(format!("{}x{}", u16_le(b, pos + 5)?, u16_le(b, pos + 7)?)));
                pos = end;
            }
            other => {
                r.warnings.push(format!("unexpected block 0x{other:02x} at offset {pos}; stopped"));
                r.frames = Some(frames);
                return None;
            }
        }
    }
}

fn webp(b: &[u8], r: &mut ImageReport) -> Option<usize> {
    let size = u32_le(b, 4)? as usize;
    let mut riff_end = size.saturating_add(8);
    if riff_end > b.len() {
        r.warnings.push(format!("the RIFF header claims {riff_end} bytes but the file has {} (truncated)", b.len()));
        riff_end = b.len();
    }
    let mut pos = 12;
    let mut frames = 0u32;
    while pos + 8 <= riff_end {
        let fourcc: [u8; 4] = b[pos..pos + 4].try_into().ok()?;
        let name = String::from_utf8_lossy(&fourcc).into_owned();
        let len = u32_le(b, pos + 4)? as usize;
        let data_start = pos + 8;
        if data_start.saturating_add(len) > riff_end {
            r.warnings.push(format!("chunk {name} at offset {pos} claims {len} bytes, past the end of the RIFF data"));
            break;
        }
        let data = &b[data_start..data_start + len];
        let mut note = None;
        match &fourcc {
            b"VP8 " if len >= 10 && data[3..6] == [0x9d, 0x01, 0x2a] => {
                r.width = u16_le(data, 6).map(|v| u32::from(v & 0x3fff));
                r.height = u16_le(data, 8).map(|v| u32::from(v & 0x3fff));
                note = Some("lossy".into());
            }
            b"VP8L" if len >= 5 && data[0] == 0x2f => {
                let bits = u32_le(data, 1)?;
                r.width = Some((bits & 0x3fff) + 1);
                r.height = Some(((bits >> 14) & 0x3fff) + 1);
                note = Some("lossless".into());
            }
            b"VP8X" if len >= 10 => {
                let w = u32::from_le_bytes([data[4], data[5], data[6], 0]) + 1;
                let h = u32::from_le_bytes([data[7], data[8], data[9], 0]) + 1;
                r.width = Some(w);
                r.height = Some(h);
                note = Some(format!("flags 0x{:02x}", data[0]));
            }
            b"EXIF" => {
                let skip = if data.starts_with(b"Exif\0\0") { 6 } else { 0 };
                r.add_exif(parse_tiff(&data[skip..], Some((data_start + skip) as u64), "WebP EXIF"));
            }
            b"XMP " => r.xmp = Some(xmp(data, "WebP XMP")),
            b"ICCP" => r.icc_profile_bytes = Some(len as u64),
            b"ANMF" => frames += 1,
            _ => {}
        }
        r.block(pos, name, len, note);
        pos = data_start + len + (len & 1);
    }
    if frames > 0 {
        r.frames = Some(frames);
    }
    Some(riff_end)
}

fn bmp(b: &[u8], r: &mut ImageReport) -> Option<usize> {
    let declared = u32_le(b, 2)? as usize;
    r.width = u32_le(b, 18).map(|v| (v as i32).unsigned_abs());
    r.height = u32_le(b, 22).map(|v| (v as i32).unsigned_abs());
    r.bit_depth = u16_le(b, 28).map(|v| v.min(255) as u8);
    if declared > b.len() {
        r.warnings.push(format!("the header claims {declared} bytes but the file has {} (truncated)", b.len()));
        return None;
    }
    if declared < 26 {
        return None;
    }
    Some(declared)
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    super::xml::decode_entities(s).unwrap_or_else(|_| s.to_string())
}

fn xmp(data: &[u8], source: &str) -> XmpReport {
    static ATTR: OnceLock<Regex> = OnceLock::new();
    static ELEM: OnceLock<Regex> = OnceLock::new();
    static LIST: OnceLock<Regex> = OnceLock::new();
    static LI: OnceLock<Regex> = OnceLock::new();
    let attr = ATTR.get_or_init(|| Regex::new(r#"\s([A-Za-z][\w.-]*:[A-Za-z][\w.-]*)\s*=\s*"([^"]{0,4096})""#).unwrap());
    let elem = ELEM.get_or_init(|| Regex::new(r"<([A-Za-z][\w.-]*:[A-Za-z][\w.-]*)(?:\s[^<>]*)?>([^<]{1,4096})</([A-Za-z][\w.-]*:[A-Za-z][\w.-]*)>").unwrap());
    let list = LIST.get_or_init(|| Regex::new(r"<([A-Za-z][\w.-]*:[A-Za-z][\w.-]*)(?:\s[^<>]*)?>\s*<rdf:(Alt|Seq|Bag)(?:\s[^<>]*)?>").unwrap());
    let li = LI.get_or_init(|| Regex::new(r"<rdf:li(?:\s[^<>]*)?>([^<]{0,4096})</rdf:li>").unwrap());
    let text = String::from_utf8_lossy(&data[..data.len().min(1 << 20)]).into_owned();
    let mut properties: Vec<(usize, String, String)> = Vec::new();
    for c in attr.captures_iter(&text) {
        let key = &c[1];
        if key.starts_with("xmlns:") || key.starts_with("xml:") || key == "rdf:about" || key.starts_with("x:xmp") {
            continue;
        }
        properties.push((c.get(0).map(|m| m.start()).unwrap_or(0), key.to_string(), decode_entities(&c[2])));
    }
    for c in elem.captures_iter(&text) {
        if c[1] == c[3] && !c[1].starts_with("rdf:") && !c[2].trim().is_empty() {
            properties.push((c.get(0).map(|m| m.start()).unwrap_or(0), c[1].to_string(), decode_entities(c[2].trim())));
        }
    }
    for c in list.captures_iter(&text) {
        let Some(open) = c.get(0) else { continue };
        let window = &text[open.end()..text.len().min(open.end() + 16 * 1024)];
        let window = match window.find(&format!("</rdf:{}>", &c[2])) {
            Some(end) => &window[..end],
            None => continue,
        };
        let values: Vec<String> = li.captures_iter(window).map(|v| decode_entities(v[1].trim())).filter(|v| !v.is_empty()).collect();
        if !values.is_empty() {
            properties.push((c.get(0).map(|m| m.start()).unwrap_or(0), c[1].to_string(), values.join("; ")));
        }
    }
    properties.sort_by_key(|p| p.0);
    let truncated = properties.len() > MAX_XMP_PROPERTIES || text.len() > MAX_XMP_PREVIEW;
    let preview: String = text.chars().take(MAX_XMP_PREVIEW).collect();
    XmpReport {
        source: source.into(),
        length: data.len() as u64,
        properties: properties.into_iter().take(MAX_XMP_PROPERTIES).map(|(_, k, v)| (k, v)).collect(),
        preview,
        truncated,
    }
}
