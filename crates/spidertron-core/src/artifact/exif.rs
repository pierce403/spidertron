//! TIFF image file directories, as used by Exif metadata in JPEG, PNG and WebP files and by
//! TIFF files themselves.
//!
//! Offsets in the block are untrusted: each is checked against the block, each directory is
//! read at most once (so offset loops end), and directories, entries, tags and value sizes are
//! capped.

use super::bounded_text;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

const MAX_IFDS: usize = 32;
const MAX_ENTRIES_PER_IFD: usize = 512;
const MAX_TAGS: usize = 1_024;
const MAX_VALUE_BYTES: usize = 1 << 20;
const MAX_SHOWN_NUMBERS: usize = 16;
const MAX_TEXT_CHARS: usize = 2_048;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExifTag {
    /// `IFD0`, `IFD1`, `Exif`, `GPS`, `Interop` or a later page such as `IFD2`.
    pub ifd: String,
    /// The tag number as `0x010f`.
    pub tag: String,
    pub name: String,
    /// The TIFF field type, for example `ASCII` or `RATIONAL`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub count: u32,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct GpsInfo {
    /// Decimal degrees; negative is south.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latitude: Option<f64>,
    /// Decimal degrees; negative is west.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longitude: Option<f64>,
    /// Metres; negative is below sea level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude_m: Option<f64>,
    /// `latitude, longitude` with six decimals, ready for a map search.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coordinates: Option<String>,
    /// The GPS date and time stamps combined (UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_datum: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExifThumbnail {
    /// Offset in the inspected bytes, when the Exif block lies in them unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExifReport {
    /// Where the block was found, for example `JPEG APP1`.
    pub source: String,
    /// Offset of the TIFF header in the inspected bytes, when the block lies in them unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    pub byte_order: &'static str,
    /// Well-known text and date fields by tag name (Make, Model, Software, DateTimeOriginal,
    /// ImageDescription, UserComment, Artist, ...).
    pub summary: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gps: Option<GpsInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<ExifThumbnail>,
    /// Image size recorded in the directories.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    pub tags: Vec<ExifTag>,
    pub tags_truncated: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy)]
struct Order {
    little: bool,
}

impl Order {
    fn u16(&self, b: &[u8], at: usize) -> Option<u16> {
        let s: [u8; 2] = b.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.little { u16::from_le_bytes(s) } else { u16::from_be_bytes(s) })
    }
    fn u32(&self, b: &[u8], at: usize) -> Option<u32> {
        let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(s) } else { u32::from_be_bytes(s) })
    }
    fn u64(&self, b: &[u8], at: usize) -> Option<u64> {
        let s: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(s) } else { u64::from_be_bytes(s) })
    }
}

fn type_info(t: u16) -> Option<(&'static str, usize)> {
    Some(match t {
        1 => ("BYTE", 1),
        2 => ("ASCII", 1),
        3 => ("SHORT", 2),
        4 => ("LONG", 4),
        5 => ("RATIONAL", 8),
        6 => ("SBYTE", 1),
        7 => ("UNDEFINED", 1),
        8 => ("SSHORT", 2),
        9 => ("SLONG", 4),
        10 => ("SRATIONAL", 8),
        11 => ("FLOAT", 4),
        12 => ("DOUBLE", 8),
        13 => ("IFD", 4),
        _ => return None,
    })
}

fn tag_name(ifd: &str, tag: u16) -> Option<&'static str> {
    if ifd == "GPS" {
        return Some(match tag {
            0x0000 => "GPSVersionID",
            0x0001 => "GPSLatitudeRef",
            0x0002 => "GPSLatitude",
            0x0003 => "GPSLongitudeRef",
            0x0004 => "GPSLongitude",
            0x0005 => "GPSAltitudeRef",
            0x0006 => "GPSAltitude",
            0x0007 => "GPSTimeStamp",
            0x0008 => "GPSSatellites",
            0x0009 => "GPSStatus",
            0x000a => "GPSMeasureMode",
            0x000c => "GPSSpeedRef",
            0x000d => "GPSSpeed",
            0x0010 => "GPSImgDirectionRef",
            0x0011 => "GPSImgDirection",
            0x0012 => "GPSMapDatum",
            0x001b => "GPSProcessingMethod",
            0x001c => "GPSAreaInformation",
            0x001d => "GPSDateStamp",
            _ => return None,
        });
    }
    if ifd == "Interop" {
        return Some(match tag {
            0x0001 => "InteroperabilityIndex",
            0x0002 => "InteroperabilityVersion",
            _ => return None,
        });
    }
    Some(match tag {
        0x00fe => "NewSubfileType",
        0x0100 => "ImageWidth",
        0x0101 => "ImageLength",
        0x0102 => "BitsPerSample",
        0x0103 => "Compression",
        0x0106 => "PhotometricInterpretation",
        0x010d => "DocumentName",
        0x010e => "ImageDescription",
        0x010f => "Make",
        0x0110 => "Model",
        0x0111 => "StripOffsets",
        0x0112 => "Orientation",
        0x0115 => "SamplesPerPixel",
        0x0116 => "RowsPerStrip",
        0x0117 => "StripByteCounts",
        0x011a => "XResolution",
        0x011b => "YResolution",
        0x0128 => "ResolutionUnit",
        0x0131 => "Software",
        0x0132 => "DateTime",
        0x013b => "Artist",
        0x013c => "HostComputer",
        0x0201 => "JPEGInterchangeFormat",
        0x0202 => "JPEGInterchangeFormatLength",
        0x0213 => "YCbCrPositioning",
        0x8298 => "Copyright",
        0x829a => "ExposureTime",
        0x829d => "FNumber",
        0x83bb => "IPTC-NAA",
        0x8769 => "ExifIFDPointer",
        0x8822 => "ExposureProgram",
        0x8825 => "GPSInfoIFDPointer",
        0x8827 => "ISOSpeedRatings",
        0x9000 => "ExifVersion",
        0x9003 => "DateTimeOriginal",
        0x9004 => "DateTimeDigitized",
        0x9010 => "OffsetTime",
        0x9011 => "OffsetTimeOriginal",
        0x9012 => "OffsetTimeDigitized",
        0x9101 => "ComponentsConfiguration",
        0x9201 => "ShutterSpeedValue",
        0x9202 => "ApertureValue",
        0x9204 => "ExposureBiasValue",
        0x9207 => "MeteringMode",
        0x9209 => "Flash",
        0x920a => "FocalLength",
        0x927c => "MakerNote",
        0x9286 => "UserComment",
        0x9290 => "SubSecTime",
        0x9291 => "SubSecTimeOriginal",
        0x9292 => "SubSecTimeDigitized",
        0x9c9b => "XPTitle",
        0x9c9c => "XPComment",
        0x9c9d => "XPAuthor",
        0x9c9e => "XPKeywords",
        0x9c9f => "XPSubject",
        0xa000 => "FlashpixVersion",
        0xa001 => "ColorSpace",
        0xa002 => "PixelXDimension",
        0xa003 => "PixelYDimension",
        0xa005 => "InteroperabilityIFDPointer",
        0xa402 => "ExposureMode",
        0xa403 => "WhiteBalance",
        0xa405 => "FocalLengthIn35mmFilm",
        0xa406 => "SceneCaptureType",
        0xa420 => "ImageUniqueID",
        0xa430 => "CameraOwnerName",
        0xa431 => "BodySerialNumber",
        0xa432 => "LensSpecification",
        0xa433 => "LensMake",
        0xa434 => "LensModel",
        0xa435 => "LensSerialNumber",
        0xc4a5 => "PrintImageMatching",
        _ => return None,
    })
}

/// Tags copied into the summary when present.
const SUMMARY_TAGS: &[&str] = &[
    "Make", "Model", "Software", "DateTime", "DateTimeOriginal", "DateTimeDigitized", "OffsetTimeOriginal",
    "ImageDescription", "UserComment", "Artist", "Copyright", "HostComputer", "DocumentName", "CameraOwnerName",
    "BodySerialNumber", "LensMake", "LensModel", "LensSerialNumber", "ImageUniqueID", "XPTitle", "XPComment",
    "XPAuthor", "XPKeywords", "XPSubject", "Orientation",
];

struct Entry {
    tag: u16,
    kind: u16,
    count: u32,
    data: Vec<u8>,
}

/// Parse a TIFF block (starting with `II*\0` or `MM\0*`). `offset` is where it begins in the
/// inspected bytes, when it lies there unchanged.
pub fn parse_tiff(block: &[u8], offset: Option<u64>, source: &str) -> ExifReport {
    let mut report = ExifReport {
        source: source.to_string(),
        offset,
        byte_order: "unknown",
        summary: BTreeMap::new(),
        gps: None,
        thumbnail: None,
        width: None,
        height: None,
        tags: Vec::new(),
        tags_truncated: false,
        warnings: Vec::new(),
    };
    let order = match block.get(0..2) {
        Some(b"II") => Order { little: true },
        Some(b"MM") => Order { little: false },
        _ => {
            report.warnings.push("not a TIFF block (no II/MM byte-order mark)".into());
            return report;
        }
    };
    report.byte_order = if order.little { "little-endian" } else { "big-endian" };
    if order.u16(block, 2) != Some(42) {
        report.warnings.push("the TIFF magic number is not 42".into());
        return report;
    }
    let Some(first) = order.u32(block, 4) else {
        report.warnings.push("the TIFF header is truncated".into());
        return report;
    };

    let mut visited = HashSet::new();
    let mut queue: Vec<(String, u32)> = vec![("IFD0".into(), first)];
    let mut gps_entries: Vec<Entry> = Vec::new();
    let mut thumb_offset = None;
    let mut thumb_length = None;
    let mut page = 0usize;
    while let Some((ifd, at)) = queue.pop() {
        if visited.len() >= MAX_IFDS {
            report.warnings.push(format!("more than {MAX_IFDS} directories; the rest were not read"));
            break;
        }
        if at == 0 {
            continue;
        }
        if !visited.insert(at) {
            report.warnings.push(format!("{ifd} points back to an already read directory at offset {at} (loop)"));
            continue;
        }
        let at = at as usize;
        let Some(count) = order.u16(block, at) else {
            report.warnings.push(format!("{ifd} offset {at} lies outside the block"));
            continue;
        };
        let mut count = count as usize;
        if count > MAX_ENTRIES_PER_IFD {
            report.warnings.push(format!("{ifd} claims {count} entries; reading the first {MAX_ENTRIES_PER_IFD}"));
            count = MAX_ENTRIES_PER_IFD;
        }
        let mut entries = Vec::new();
        for i in 0..count {
            let e = at + 2 + i * 12;
            let (Some(tag), Some(kind), Some(n)) = (order.u16(block, e), order.u16(block, e + 2), order.u32(block, e + 4)) else {
                report.warnings.push(format!("{ifd} is truncated after {i} entries"));
                break;
            };
            let Some((_, size)) = type_info(kind) else {
                report.warnings.push(format!("{ifd} tag 0x{tag:04x} has unknown type {kind}"));
                continue;
            };
            let Some(total) = (n as usize).checked_mul(size).filter(|t| *t <= MAX_VALUE_BYTES) else {
                report.warnings.push(format!("{ifd} tag 0x{tag:04x} claims a {n}-item value; skipped"));
                continue;
            };
            let data = if total <= 4 {
                block.get(e + 8..e + 8 + total).map(<[u8]>::to_vec)
            } else {
                order.u32(block, e + 8).and_then(|off| block.get(off as usize..(off as usize).checked_add(total)?)).map(<[u8]>::to_vec)
            };
            let Some(data) = data else {
                report.warnings.push(format!("{ifd} tag 0x{tag:04x} points outside the block"));
                continue;
            };
            entries.push(Entry { tag, kind, count: n, data });
        }
        let next = order.u32(block, at + 2 + count * 12).unwrap_or(0);
        if ifd.starts_with("IFD") && next != 0 {
            page += 1;
            queue.push((format!("IFD{page}"), next));
        }
        for entry in entries {
            let name = tag_name(&ifd, entry.tag);
            let pointer = || order.u32(&entry.data, 0);
            match (ifd.as_str(), entry.tag) {
                (_, 0x8769) if !ifd.starts_with("GPS") => {
                    if let Some(p) = pointer() {
                        queue.push(("Exif".into(), p));
                    }
                }
                (_, 0x8825) if !ifd.starts_with("GPS") => {
                    if let Some(p) = pointer() {
                        queue.push(("GPS".into(), p));
                    }
                }
                ("Exif", 0xa005) => {
                    if let Some(p) = pointer() {
                        queue.push(("Interop".into(), p));
                    }
                }
                _ => {}
            }
            let value = format_value(order, &entry, name);
            if ifd != "GPS" {
                if let Some(n) = name {
                    match n {
                        "ImageWidth" | "PixelXDimension" if ifd == "IFD0" || ifd == "Exif" => {
                            report.width = report.width.or(first_number(order, &entry).map(|v| v as u32));
                        }
                        "ImageLength" | "PixelYDimension" if ifd == "IFD0" || ifd == "Exif" => {
                            report.height = report.height.or(first_number(order, &entry).map(|v| v as u32));
                        }
                        "JPEGInterchangeFormat" if ifd != "IFD0" => thumb_offset = first_number(order, &entry),
                        "JPEGInterchangeFormatLength" if ifd != "IFD0" => thumb_length = first_number(order, &entry),
                        _ => {}
                    }
                    if SUMMARY_TAGS.contains(&n) && (ifd == "IFD0" || ifd == "Exif") && !value.is_empty() {
                        report.summary.entry(n.to_string()).or_insert_with(|| value.clone());
                    }
                }
            }
            if report.tags.len() < MAX_TAGS {
                report.tags.push(ExifTag {
                    ifd: ifd.clone(),
                    tag: format!("0x{:04x}", entry.tag),
                    name: name.map(str::to_string).unwrap_or_else(|| format!("Unknown(0x{:04x})", entry.tag)),
                    kind: type_info(entry.kind).map(|t| t.0).unwrap_or("?"),
                    count: entry.count,
                    value,
                });
            } else {
                report.tags_truncated = true;
            }
            if ifd == "GPS" {
                gps_entries.push(entry);
            }
        }
    }
    if !gps_entries.is_empty() {
        report.gps = Some(gps_info(order, &gps_entries));
    }
    if let (Some(off), Some(len)) = (thumb_offset, thumb_length) {
        let within = (off as usize).checked_add(len as usize).is_some_and(|end| end <= block.len());
        if within && len > 0 {
            report.thumbnail = Some(ExifThumbnail { offset: offset.map(|o| o + off), length: len });
        } else {
            report.warnings.push(format!("the thumbnail ({len} bytes at {off}) lies outside the block"));
        }
    }
    report
}

fn numbers(order: Order, entry: &Entry) -> Vec<f64> {
    let d = &entry.data;
    let size = type_info(entry.kind).map(|t| t.1).unwrap_or(1);
    let n = d.len() / size.max(1);
    let mut out = Vec::with_capacity(n.min(4096));
    for i in 0..n {
        let at = i * size;
        let v = match entry.kind {
            1 | 7 => d[at] as f64,
            6 => d[at] as i8 as f64,
            3 => order.u16(d, at).map(f64::from).unwrap_or(f64::NAN),
            8 => order.u16(d, at).map(|v| v as i16 as f64).unwrap_or(f64::NAN),
            4 | 13 => order.u32(d, at).map(f64::from).unwrap_or(f64::NAN),
            9 => order.u32(d, at).map(|v| v as i32 as f64).unwrap_or(f64::NAN),
            5 => match (order.u32(d, at), order.u32(d, at + 4)) {
                (Some(n), Some(den)) if den != 0 => n as f64 / den as f64,
                _ => f64::NAN,
            },
            10 => match (order.u32(d, at), order.u32(d, at + 4)) {
                (Some(n), Some(den)) if den != 0 => n as i32 as f64 / den as i32 as f64,
                _ => f64::NAN,
            },
            11 => order.u32(d, at).map(|v| f32::from_bits(v) as f64).unwrap_or(f64::NAN),
            12 => order.u64(d, at).map(f64::from_bits).unwrap_or(f64::NAN),
            _ => f64::NAN,
        };
        out.push(v);
    }
    out
}

fn first_number(order: Order, entry: &Entry) -> Option<u64> {
    numbers(order, entry).first().copied().filter(|v| v.is_finite() && *v >= 0.0).map(|v| v as u64)
}

fn ascii(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    bounded_text(&data[..end], MAX_TEXT_CHARS).0.trim_end().to_string()
}

fn utf16le(data: &[u8]) -> String {
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units).chars().take(MAX_TEXT_CHARS).collect()
}

fn format_value(order: Order, entry: &Entry, name: Option<&str>) -> String {
    let d = &entry.data;
    match (entry.kind, name) {
        (2, _) => ascii(d),
        (1 | 7, Some(n)) if n.starts_with("XP") => utf16le(d),
        (7, Some("UserComment")) => {
            let (code, text) = d.split_at(d.len().min(8));
            if code.starts_with(b"UNICODE") {
                // Byte order follows the TIFF block in practice; try that first.
                let units: Vec<u16> = text
                    .chunks_exact(2)
                    .map(|c| if order.little { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
                    .take_while(|&u| u != 0)
                    .collect();
                String::from_utf16_lossy(&units).chars().take(MAX_TEXT_CHARS).collect()
            } else {
                ascii(text)
            }
        }
        (7, Some("ExifVersion" | "FlashpixVersion" | "InteroperabilityVersion")) => ascii(d),
        (1 | 7 | 6, _) => {
            let printable = !d.is_empty() && d.iter().all(|&b| (0x20..0x7f).contains(&b) || b == 0 || b == b'\n');
            if printable && d.len() > 4 {
                ascii(d)
            } else if d.len() <= MAX_SHOWN_NUMBERS {
                d.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(" ")
            } else {
                format!("{} bytes: {}…", d.len(), hex::encode(&d[..32.min(d.len())]))
            }
        }
        (5 | 10, _) => {
            let mut parts = Vec::new();
            let step = 8;
            for (i, chunk) in d.chunks_exact(step).enumerate() {
                if i >= MAX_SHOWN_NUMBERS {
                    parts.push("…".into());
                    break;
                }
                let (n, den) = (order.u32(chunk, 0).unwrap_or(0), order.u32(chunk, 4).unwrap_or(0));
                let (n, den) = if entry.kind == 10 { (n as i32 as i64, den as i32 as i64) } else { (n as i64, den as i64) };
                if den == 0 {
                    parts.push(format!("{n}/0"));
                } else if n % den == 0 {
                    parts.push(format!("{}", n / den));
                } else {
                    parts.push(format!("{n}/{den} ({:.6})", n as f64 / den as f64));
                }
            }
            parts.join(" ")
        }
        _ => {
            let nums = numbers(order, entry);
            let mut parts: Vec<String> = nums.iter().take(MAX_SHOWN_NUMBERS).map(|v| format!("{v}")).collect();
            if nums.len() > MAX_SHOWN_NUMBERS {
                parts.push(format!("… ({} values)", nums.len()));
            }
            let text = parts.join(" ");
            match (name, nums.first()) {
                (Some("Orientation"), Some(v)) => format!("{text} ({})", orientation(*v as u16)),
                _ => text,
            }
        }
    }
}

fn orientation(v: u16) -> &'static str {
    match v {
        1 => "normal",
        2 => "mirrored horizontally",
        3 => "rotated 180°",
        4 => "mirrored vertically",
        5 => "mirrored horizontally, rotated 270° clockwise",
        6 => "rotated 90° clockwise",
        7 => "mirrored horizontally, rotated 90° clockwise",
        8 => "rotated 270° clockwise",
        _ => "unknown",
    }
}

fn gps_info(order: Order, entries: &[Entry]) -> GpsInfo {
    let mut info = GpsInfo::default();
    let get = |tag: u16| entries.iter().find(|e| e.tag == tag);
    let reference = |tag: u16| get(tag).map(|e| ascii(&e.data).trim().to_ascii_uppercase());
    let dms = |tag: u16| -> Option<f64> {
        let e = get(tag)?;
        let v = numbers(order, e);
        if v.len() < 3 || v.iter().take(3).any(|x| !x.is_finite() || *x < 0.0) {
            return None;
        }
        Some(v[0] + v[1] / 60.0 + v[2] / 3600.0)
    };
    let round6 = |v: f64| (v * 1e6).round() / 1e6;
    if let Some(lat) = dms(0x0002) {
        let sign = if reference(0x0001).as_deref() == Some("S") { -1.0 } else { 1.0 };
        if lat <= 90.0 {
            info.latitude = Some(round6(sign * lat));
        } else {
            info.warnings.push(format!("latitude {lat} is out of range"));
        }
    } else if get(0x0002).is_some() {
        info.warnings.push("GPSLatitude is not three valid rationals".into());
    }
    if let Some(lon) = dms(0x0004) {
        let sign = if reference(0x0003).as_deref() == Some("W") { -1.0 } else { 1.0 };
        if lon <= 180.0 {
            info.longitude = Some(round6(sign * lon));
        } else {
            info.warnings.push(format!("longitude {lon} is out of range"));
        }
    } else if get(0x0004).is_some() {
        info.warnings.push("GPSLongitude is not three valid rationals".into());
    }
    if let Some(alt) = get(0x0006).and_then(|e| numbers(order, e).first().copied()).filter(|v| v.is_finite()) {
        let below = get(0x0005).and_then(|e| e.data.first().copied()) == Some(1);
        info.altitude_m = Some((if below { -alt } else { alt } * 100.0).round() / 100.0);
    }
    if let (Some(lat), Some(lon)) = (info.latitude, info.longitude) {
        info.coordinates = Some(format!("{lat:.6}, {lon:.6}"));
    }
    let date = get(0x001d).map(|e| ascii(&e.data));
    let time = get(0x0007).map(|e| numbers(order, e)).filter(|v| v.len() >= 3 && v.iter().take(3).all(|x| x.is_finite() && *x >= 0.0));
    match (date, time) {
        (Some(d), Some(t)) if d.len() == 10 => {
            let secs = t[2];
            info.timestamp_utc = Some(format!("{}T{:02}:{:02}:{:02}Z", d.replace(':', "-"), t[0] as u32, t[1] as u32, secs as u32));
        }
        (Some(d), None) if !d.is_empty() => info.timestamp_utc = Some(d.replace(':', "-")),
        _ => {}
    }
    info.map_datum = get(0x0012).map(|e| ascii(&e.data)).filter(|s| !s.is_empty());
    info
}

#[cfg(test)]
pub(crate) mod build {
    //! A small TIFF writer for tests.

    pub enum Val {
        Ascii(&'static str),
        #[allow(dead_code)]
        Short(u16),
        Long(u32),
        Rationals(Vec<(u32, u32)>),
        Bytes(Vec<u8>),
        Undefined(Vec<u8>),
    }

    /// Build a little-endian TIFF block with IFD0 and optional Exif, GPS and IFD1 directories.
    /// Pointer tags are added automatically.
    pub fn tiff(ifd0: Vec<(u16, Val)>, exif: Vec<(u16, Val)>, gps: Vec<(u16, Val)>, thumbnail: Option<&[u8]>) -> Vec<u8> {
        let mut out = b"II\x2a\x00\x08\x00\x00\x00".to_vec();
        // Lay out directories one after another; each directory's values follow it.
        let mut dirs: Vec<(Vec<(u16, Val)>, &'static str)> = vec![(ifd0, "IFD0")];
        if !exif.is_empty() {
            dirs.push((exif, "Exif"));
        }
        if !gps.is_empty() {
            dirs.push((gps, "GPS"));
        }
        if thumbnail.is_some() {
            dirs.push((vec![(0x0201, Val::Long(0)), (0x0202, Val::Long(0))], "IFD1"));
        }
        // First pass: sizes, to know offsets.
        let size_of = |entries: &Vec<(u16, Val)>, extra_pointers: usize| -> usize {
            let n = entries.len() + extra_pointers;
            let mut s = 2 + n * 12 + 4;
            for (_, v) in entries {
                let len = val_bytes(v).len();
                if len > 4 {
                    s += len + (len & 1);
                }
            }
            s
        };
        let has = |name: &str| dirs.iter().any(|d| d.1 == name);
        let pointers0 = has("Exif") as usize + has("GPS") as usize;
        let mut offsets = Vec::new();
        let mut at = 8usize;
        for (entries, name) in &dirs {
            offsets.push(at);
            at += size_of(entries, if *name == "IFD0" { pointers0 } else { 0 });
        }
        let thumb_at = at;
        let offset_of = |name: &str| dirs.iter().position(|d| d.1 == name).map(|i| offsets[i] as u32);
        for (i, (entries, name)) in dirs.iter().enumerate() {
            let mut list: Vec<(u16, Val)> = entries.iter().map(|(t, v)| (*t, clone_val(v))).collect();
            if *name == "IFD0" {
                if let Some(o) = offset_of("Exif") {
                    list.push((0x8769, Val::Long(o)));
                }
                if let Some(o) = offset_of("GPS") {
                    list.push((0x8825, Val::Long(o)));
                }
            }
            if *name == "IFD1" {
                list = vec![(0x0201, Val::Long(thumb_at as u32)), (0x0202, Val::Long(thumbnail.unwrap().len() as u32))];
            }
            list.sort_by_key(|(t, _)| *t);
            let start = offsets[i];
            assert_eq!(out.len(), start);
            out.extend_from_slice(&(list.len() as u16).to_le_bytes());
            let mut values_at = start + 2 + list.len() * 12 + 4;
            let mut values = Vec::new();
            for (tag, v) in &list {
                let (kind, count) = kind_count(v);
                let bytes = val_bytes(v);
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&kind.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                if bytes.len() <= 4 {
                    let mut inline = bytes.clone();
                    inline.resize(4, 0);
                    out.extend_from_slice(&inline);
                } else {
                    out.extend_from_slice(&(values_at as u32).to_le_bytes());
                    values.extend_from_slice(&bytes);
                    if bytes.len() & 1 == 1 {
                        values.push(0);
                    }
                    values_at += bytes.len() + (bytes.len() & 1);
                }
            }
            let next = if *name == "IFD0" { offset_of("IFD1").unwrap_or(0) } else { 0 };
            out.extend_from_slice(&next.to_le_bytes());
            out.extend_from_slice(&values);
        }
        if let Some(t) = thumbnail {
            out.extend_from_slice(t);
        }
        out
    }

    fn clone_val(v: &Val) -> Val {
        match v {
            Val::Ascii(s) => Val::Ascii(s),
            Val::Short(s) => Val::Short(*s),
            Val::Long(s) => Val::Long(*s),
            Val::Rationals(r) => Val::Rationals(r.clone()),
            Val::Bytes(b) => Val::Bytes(b.clone()),
            Val::Undefined(b) => Val::Undefined(b.clone()),
        }
    }

    fn kind_count(v: &Val) -> (u16, u32) {
        match v {
            Val::Ascii(s) => (2, s.len() as u32 + 1),
            Val::Short(_) => (3, 1),
            Val::Long(_) => (4, 1),
            Val::Rationals(r) => (5, r.len() as u32),
            Val::Bytes(b) => (1, b.len() as u32),
            Val::Undefined(b) => (7, b.len() as u32),
        }
    }

    fn val_bytes(v: &Val) -> Vec<u8> {
        match v {
            Val::Ascii(s) => {
                let mut b = s.as_bytes().to_vec();
                b.push(0);
                b
            }
            Val::Short(s) => s.to_le_bytes().to_vec(),
            Val::Long(s) => s.to_le_bytes().to_vec(),
            Val::Rationals(r) => r.iter().flat_map(|(n, d)| n.to_le_bytes().into_iter().chain(d.to_le_bytes())).collect(),
            Val::Bytes(b) | Val::Undefined(b) => b.clone(),
        }
    }
}
