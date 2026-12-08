//! Artifact analysis tests. Every fixture is built here from scratch except one KeePass
//! database written by pykeepass (see tests/fixtures/artifact/README.md).

use super::exif::build::{tiff, Val};
use super::kdbx::build as kdbx_build;
use super::*;
use flate2::write::{DeflateEncoder, ZlibEncoder};
use flate2::Compression;
use std::io::Write;

// ----- builders --------------------------------------------------------------------------------

fn png_chunk(out: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(data);
    let mut crc = flate2::Crc::new();
    crc.update(ty);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn gzip(data: &[u8], name: Option<&str>) -> Vec<u8> {
    let mut b = flate2::GzBuilder::new().mtime(1_700_000_000);
    if let Some(n) = name {
        b = b.filename(n);
    }
    let mut e = b.write(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn gps_exif() -> Vec<u8> {
    tiff(
        vec![(0x010f, Val::Ascii("SyntheticCam")), (0x0110, Val::Ascii("Model 7")), (0x0131, Val::Ascii("spidertron-test")), (0x010e, Val::Ascii("a test description"))],
        vec![(0x9003, Val::Ascii("2021:02:03 04:05:06")), (0x9286, Val::Undefined(b"ASCII\0\0\0hello comment".to_vec()))],
        vec![
            (0x0001, Val::Ascii("N")),
            (0x0002, Val::Rationals(vec![(51, 1), (30, 1), (2628, 100)])),
            (0x0003, Val::Ascii("W")),
            (0x0004, Val::Rationals(vec![(0, 1), (7, 1), (3960, 100)])),
            (0x0005, Val::Bytes(vec![0])),
            (0x0006, Val::Rationals(vec![(1234, 10)])),
            (0x0007, Val::Rationals(vec![(13, 1), (14, 1), (15, 1)])),
            (0x001d, Val::Ascii("2021:02:03")),
        ],
        None,
    )
}

fn png(extra: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&3u32.to_be_bytes());
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);
    extra(&mut out);
    png_chunk(&mut out, b"IDAT", &zlib(&[0u8; 20]));
    png_chunk(&mut out, b"IEND", &[]);
    out
}

fn jpeg_segment(out: &mut Vec<u8>, marker: u8, data: &[u8]) {
    out.extend_from_slice(&[0xff, marker]);
    out.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// A structurally valid baseline JPEG (not decodable pixels: the scan data is filler).
fn jpeg(exif: Option<&[u8]>, comment: Option<&[u8]>, w: u16, h: u16) -> Vec<u8> {
    let mut out = vec![0xff, 0xd8];
    jpeg_segment(&mut out, 0xe0, b"JFIF\0\x01\x02\0\0\x01\0\x01\0\0");
    if let Some(t) = exif {
        let mut d = b"Exif\0\0".to_vec();
        d.extend_from_slice(t);
        jpeg_segment(&mut out, 0xe1, &d);
    }
    if let Some(c) = comment {
        jpeg_segment(&mut out, 0xfe, c);
    }
    jpeg_segment(&mut out, 0xdb, &[0u8; 65]);
    let mut sof = vec![8];
    sof.extend_from_slice(&h.to_be_bytes());
    sof.extend_from_slice(&w.to_be_bytes());
    sof.extend_from_slice(&[1, 1, 0x11, 0]);
    jpeg_segment(&mut out, 0xc0, &sof);
    jpeg_segment(&mut out, 0xda, &[1, 1, 0, 0, 0x3f, 0]);
    // Entropy-coded data with a stuffed 0xFF00 and a restart marker.
    out.extend_from_slice(&[0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56]);
    out.extend_from_slice(&[0xff, 0xd9]);
    out
}

struct ZipItem<'a> {
    name: &'a str,
    data: &'a [u8],
    deflated: bool,
    /// Override the declared uncompressed size (to model lying headers).
    declared_size: Option<u32>,
    encrypted: bool,
    symlink: bool,
}

fn item<'a>(name: &'a str, data: &'a [u8]) -> ZipItem<'a> {
    ZipItem { name, data, deflated: true, declared_size: None, encrypted: false, symlink: false }
}

fn zip(items: &[ZipItem], comment: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for it in items {
        let stored = if it.deflated { deflate(it.data) } else { it.data.to_vec() };
        let mut crc = flate2::Crc::new();
        crc.update(it.data);
        let method: u16 = if it.deflated { 8 } else { 0 };
        let flags: u16 = if it.encrypted { 1 } else { 0 };
        let size = it.declared_size.unwrap_or(it.data.len() as u32);
        let offset = out.len() as u32;
        let mut common = Vec::new();
        common.extend_from_slice(&20u16.to_le_bytes());
        common.extend_from_slice(&flags.to_le_bytes());
        common.extend_from_slice(&method.to_le_bytes());
        common.extend_from_slice(&0x6000u16.to_le_bytes()); // time
        common.extend_from_slice(&0x5221u16.to_le_bytes()); // date 2021-01-01
        common.extend_from_slice(&crc.sum().to_le_bytes());
        common.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        common.extend_from_slice(&size.to_le_bytes());
        common.extend_from_slice(&(it.name.len() as u16).to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&common);
        out.extend_from_slice(it.name.as_bytes());
        out.extend_from_slice(&stored);
        central.extend_from_slice(b"PK\x01\x02");
        let made_by: u16 = if it.symlink { 0x0314 } else { 20 };
        central.extend_from_slice(&made_by.to_le_bytes());
        central.extend_from_slice(&common);
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        let ext: u32 = if it.symlink { 0o120777 << 16 } else { 0 };
        central.extend_from_slice(&ext.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(it.name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    eocd(&mut out, items.len() as u16, central.len() as u32, cd_offset, comment);
    out
}

fn eocd(out: &mut Vec<u8>, entries: u16, cd_size: u32, cd_offset: u32, comment: &str) {
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment.as_bytes());
}

fn tar_header(name: &str, size: usize, typeflag: u8, link: &str) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0001750");
    h[116..123].copy_from_slice(b"0001750");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(format!("{:011o}", 1_600_000_000u64).as_bytes());
    h[156] = typeflag;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h
}

fn tar(items: &[(&str, &[u8], u8, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data, ty, link) in items {
        out.extend_from_slice(&tar_header(name, data.len(), *ty, link));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn opts() -> InspectOptions {
    InspectOptions::default()
}

// ----- generic ---------------------------------------------------------------------------------

#[test]
fn sniffs_hashes_entropy_and_strings() {
    assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest").kind, "png");
    assert_eq!(sniff(b"GIF89a....").kind, "gif");
    assert_eq!(sniff(b"PK\x03\x04....").kind, "zip");
    assert_eq!(sniff(b"plain words\n").kind, "text");
    assert_eq!(sniff(b"{\"a\":1}").kind, "json");
    assert_eq!(sniff(&[0u8, 1, 2, 3, 0xfe]).kind, "binary");
    assert_eq!(sniff(b"").kind, "empty");
    let h = hashes(b"abc");
    assert_eq!(h.md5, "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(h.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(entropy(&[7u8; 100]), 0.0);
    assert!((entropy(&(0..=255u8).collect::<Vec<_>>()) - 8.0).abs() < 1e-9);

    let mut data = b"\x00\x01hello world\x00ab\x00\x00".to_vec();
    data.extend("wide text".encode_utf16().flat_map(|u| u.to_le_bytes()));
    data.push(0xff);
    let ascii = extract_strings(&data, &StringsOptions::default());
    assert_eq!(ascii.strings.iter().map(|s| s.text.as_str()).collect::<Vec<_>>(), vec!["hello world"]);
    assert_eq!(ascii.strings[0].offset, 2);
    let both = extract_strings(&data, &StringsOptions { utf16le: true, ..Default::default() });
    assert!(both.strings.iter().any(|s| s.encoding == "utf16le" && s.text == "wide text"));
    let capped = extract_strings(b"aaaa bbbb\x00cccc\x00dddd\x00", &StringsOptions { max_strings: 2, ..Default::default() });
    assert_eq!(capped.strings.len(), 2);
    assert!(capped.truncated);
    let long = extract_strings(&[b'x'; 5000], &StringsOptions { max_string_len: 10, ..Default::default() });
    assert_eq!(long.strings[0].text.len(), 10);
    assert!(long.strings[0].truncated);
}

#[test]
fn entry_names_that_escape_are_flagged_and_refused() {
    for bad in ["../x", "a/../../x", "/etc/passwd", "\\win", "C:\\x", "C:x", "a\0b", "", "..\\x"] {
        assert!(unsafe_entry_name(bad).is_some(), "{bad:?}");
        assert!(safe_relative_components(bad).is_err(), "{bad:?}");
    }
    assert_eq!(unsafe_entry_name("dir/file.txt"), None);
    assert_eq!(safe_relative_components("./dir//file.txt").unwrap(), vec!["dir", "file.txt"]);
    assert!(safe_relative_components("./").is_err());
}

// ----- images ----------------------------------------------------------------------------------

#[test]
fn png_metadata_text_exif_gps_and_appended_zip() {
    let exif = gps_exif();
    let xmp = br#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmp:CreatorTool="TestTool &amp; Co"><dc:title><rdf:Alt><rdf:li xml:lang="x-default">Hidden Title</rdf:li></rdf:Alt></dc:title></rdf:Description></rdf:RDF></x:xmpmeta>"#;
    let mut file = png(|out| {
        png_chunk(out, b"tEXt", b"Comment\0plain text comment");
        let mut z = b"Secret\0\0".to_vec();
        z.extend_from_slice(&zlib(b"compressed text"));
        png_chunk(out, b"zTXt", &z);
        let mut i = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
        i.extend_from_slice(xmp);
        png_chunk(out, b"iTXt", &i);
        png_chunk(out, b"eXIf", &exif);
        png_chunk(out, b"tIME", &[0x07, 0xe5, 2, 3, 4, 5, 6]);
        png_chunk(out, b"stEg", b"private chunk payload");
    });
    let image_len = file.len();
    let appended = zip(&[item("flag.txt", b"appended secret")], "");
    file.extend_from_slice(&appended);

    let report = inspect(&file, &InspectOptions { filename: Some("5.png".into()), content_type: Some("image/png".into()), ..opts() });
    assert_eq!(report.detected.kind, "png");
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let img = report.image.as_ref().unwrap();
    assert_eq!((img.width, img.height, img.bit_depth), (Some(3), Some(2), Some(8)));
    assert_eq!(img.color.as_deref(), Some("RGB"));
    assert_eq!(img.modified.as_deref(), Some("2021-02-03T04:05:06Z"));
    let texts: Vec<(&str, &str)> = img.text.iter().map(|t| (t.key.as_deref().unwrap_or(""), t.value.as_str())).collect();
    assert!(texts.contains(&("Comment", "plain text comment")));
    assert!(texts.contains(&("Secret", "compressed text")));
    let xmp = img.xmp.as_ref().unwrap();
    assert!(xmp.properties.contains(&("xmp:CreatorTool".into(), "TestTool & Co".into())), "{:?}", xmp.properties);
    assert!(xmp.properties.contains(&("dc:title".into(), "Hidden Title".into())));
    assert!(img.warnings.iter().any(|w| w.contains("non-standard chunk stEg")));

    let exif = &img.exif[0];
    assert_eq!(exif.source, "PNG eXIf");
    assert_eq!(exif.summary.get("Make").map(String::as_str), Some("SyntheticCam"));
    assert_eq!(exif.summary.get("UserComment").map(String::as_str), Some("hello comment"));
    assert_eq!(exif.summary.get("DateTimeOriginal").map(String::as_str), Some("2021:02:03 04:05:06"));
    let gps = exif.gps.as_ref().unwrap();
    // 51°30'26.28"N 0°7'39.6"W
    assert_eq!(gps.latitude, Some(51.5073));
    assert_eq!(gps.longitude, Some(-0.127667));
    assert_eq!(gps.altitude_m, Some(123.4));
    assert_eq!(gps.coordinates.as_deref(), Some("51.507300, -0.127667"));
    assert_eq!(gps.timestamp_utc.as_deref(), Some("2021-02-03T13:14:15Z"));

    let trailing = img.trailing_data.as_ref().unwrap();
    assert_eq!(trailing.offset, image_len as u64);
    assert_eq!(trailing.detected.kind, "zip");
    assert!(report.embedded_signatures.iter().any(|s| s.kind == "zip" && s.offset == image_len as u64));
    assert!(report.extractable.contains(&"@trailing".to_string()));
    let tail = extract_entry(&file, "@trailing", &ArtifactLimits::default()).unwrap();
    assert_eq!(tail.bytes, appended);
    // The appended archive is itself inspectable and its entry extractable.
    let inner = extract_entry(&tail.bytes, "flag.txt", &ArtifactLimits::default()).unwrap();
    assert_eq!(inner.bytes, b"appended secret");
    // The whole file also reads as a ZIP with a prefix.
    let as_zip = archive::inspect_archive(&file, "zip", &ArtifactLimits::default()).unwrap();
    assert_eq!(as_zip.entries.len(), 1);
}

#[test]
fn png_bad_crc_truncation_and_extension_mismatch_are_reported() {
    let mut file = png(|out| png_chunk(out, b"tEXt", b"k\0v"));
    let at = file.iter().position(|&b| b == b'k').unwrap();
    file[at + 2] = b'X'; // corrupt the text without fixing the CRC
    let report = inspect(&file, &InspectOptions { filename: Some("photo.jpg".into()), ..opts() });
    assert!(report.image.as_ref().unwrap().warnings.iter().any(|w| w.contains("bad CRC")));
    assert!(report.warnings.iter().any(|w| w.contains(".jpg") && w.contains("png")));
    let cut = &file[..file.len() - 6];
    let r = inspect(cut, &opts());
    assert!(r.image.unwrap().warnings.iter().any(|w| w.contains("truncated") || w.contains("without an IEND")));
}

#[test]
fn jpeg_exif_comment_dimensions_thumbnail_and_trailing() {
    let thumb = jpeg(None, Some(b"thumb"), 4, 4);
    let exif = tiff(vec![(0x010f, Val::Ascii("ThumbCam"))], vec![], vec![], Some(&thumb));
    let mut file = jpeg(Some(&exif), Some(b"a JPEG comment"), 640, 480);
    file.extend_from_slice(b"TRAILER-DATA-AFTER-EOI");
    let report = inspect(&file, &opts());
    assert_eq!(report.detected.kind, "jpeg");
    let img = report.image.unwrap();
    assert_eq!((img.width, img.height), (Some(640), Some(480)));
    assert_eq!(img.text.iter().map(|t| t.value.as_str()).collect::<Vec<_>>(), vec!["a JPEG comment"]);
    assert_eq!(img.exif[0].summary["Make"], "ThumbCam");
    let t = img.thumbnails.iter().find(|t| t.offset.is_some()).unwrap();
    assert_eq!(t.length, thumb.len() as u64);
    assert_eq!(t.detected, Some("jpeg"));
    assert_eq!(img.trailing_data.as_ref().unwrap().preview_text, "TRAILER-DATA-AFTER-EOI");
    let extracted = extract_entry(&file, "@thumbnail", &ArtifactLimits::default()).unwrap();
    assert_eq!(extracted.bytes, thumb);
    assert_eq!(extract_entry(&file, "@trailing", &ArtifactLimits::default()).unwrap().bytes, b"TRAILER-DATA-AFTER-EOI");
    let small = ArtifactLimits { max_extract_bytes: 4, ..Default::default() };
    assert!(matches!(extract_entry(&file, "@thumbnail", &small), Err(ArtifactError::Limit(_))));
}

#[test]
fn malformed_exif_offsets_loops_and_counts_do_not_hang_or_panic() {
    // IFD0 whose next pointer is itself, an entry pointing far outside, and an absurd count.
    let mut t = b"II\x2a\x00\x08\x00\x00\x00".to_vec();
    t.extend_from_slice(&2u16.to_le_bytes());
    t.extend_from_slice(&0x010fu16.to_le_bytes());
    t.extend_from_slice(&2u16.to_le_bytes());
    t.extend_from_slice(&100u32.to_le_bytes());
    t.extend_from_slice(&0xffff_fff0u32.to_le_bytes());
    t.extend_from_slice(&0x8769u16.to_le_bytes()); // Exif pointer back to IFD0
    t.extend_from_slice(&4u16.to_le_bytes());
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&8u32.to_le_bytes());
    t.extend_from_slice(&8u32.to_le_bytes()); // next IFD = itself
    let r = exif::parse_tiff(&t, None, "test");
    assert!(r.warnings.iter().any(|w| w.contains("outside the block")), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| w.contains("loop")), "{:?}", r.warnings);

    let mut huge = b"MM\x00\x2a\x00\x00\x00\x08".to_vec();
    huge.extend_from_slice(&0xffffu16.to_be_bytes());
    huge.extend_from_slice(&0x010fu16.to_be_bytes());
    huge.extend_from_slice(&5u16.to_be_bytes()); // RATIONAL
    huge.extend_from_slice(&0x4000_0000u32.to_be_bytes()); // count * 8 overflows the cap
    huge.extend_from_slice(&0u32.to_be_bytes());
    let r = exif::parse_tiff(&huge, None, "test");
    assert!(r.warnings.iter().any(|w| w.contains("claims 65535 entries")));
    assert!(r.warnings.iter().any(|w| w.contains("item value")));

    // A chain of directories each pointing to the next; the cap stops it.
    let mut chain = b"II\x2a\x00\x08\x00\x00\x00".to_vec();
    for i in 0..100u32 {
        chain.extend_from_slice(&0u16.to_le_bytes());
        chain.extend_from_slice(&(8 + (i + 1) * 6).to_le_bytes());
    }
    let r = exif::parse_tiff(&chain, None, "test");
    assert!(r.warnings.iter().any(|w| w.contains("more than 32 directories")), "{:?}", r.warnings);

    // GPS with zero denominators and out-of-range values.
    let bad_gps = tiff(vec![], vec![], vec![(0x0002, Val::Rationals(vec![(1, 0), (0, 0), (0, 0)])), (0x0004, Val::Rationals(vec![(500, 1), (0, 1), (0, 1)]))], None);
    let g = exif::parse_tiff(&bad_gps, None, "t").gps.unwrap();
    assert_eq!((g.latitude, g.longitude), (None, None));
    assert_eq!(g.warnings.len(), 2, "{:?}", g.warnings);
    assert!(exif::parse_tiff(b"II\x2a", None, "t").warnings.iter().any(|w| w.contains("magic") || w.contains("truncated")));
}

#[test]
fn gif_and_webp_dimensions_comments_and_metadata() {
    let mut g = b"GIF89a".to_vec();
    g.extend_from_slice(&5u16.to_le_bytes());
    g.extend_from_slice(&7u16.to_le_bytes());
    g.extend_from_slice(&[0x80, 0, 0]); // global table of 2 colours
    g.extend_from_slice(&[0u8; 6]);
    g.extend_from_slice(&[0x21, 0xfe, 5]);
    g.extend_from_slice(b"hello");
    g.extend_from_slice(&[3]);
    g.extend_from_slice(b"!!!");
    g.push(0);
    g.extend_from_slice(&[0x2c, 0, 0, 0, 0, 5, 0, 7, 0, 0, 2, 2, 0x4c, 0x01, 0]);
    g.push(0x3b);
    g.extend_from_slice(b"after");
    let img = inspect(&g, &opts()).image.unwrap();
    assert_eq!((img.width, img.height, img.frames), (Some(5), Some(7), Some(1)));
    assert_eq!(img.text[0].value, "hello!!!");
    assert_eq!(img.trailing_data.unwrap().length, 5);
    // Truncated inside a sub-block.
    assert!(inspect(&g[..30], &opts()).image.unwrap().warnings.iter().any(|w| w.contains("truncated")));

    let exif = gps_exif();
    let mut chunks = Vec::new();
    chunks.extend_from_slice(b"VP8L");
    chunks.extend_from_slice(&5u32.to_le_bytes());
    let bits: u32 = (99 - 1) | ((49 - 1) << 14);
    chunks.push(0x2f);
    chunks.extend_from_slice(&bits.to_le_bytes());
    chunks.push(0);
    chunks.extend_from_slice(b"EXIF");
    chunks.extend_from_slice(&(exif.len() as u32).to_le_bytes());
    chunks.extend_from_slice(&exif);
    if exif.len() % 2 == 1 {
        chunks.push(0);
    }
    let mut w = b"RIFF".to_vec();
    w.extend_from_slice(&((chunks.len() + 4) as u32).to_le_bytes());
    w.extend_from_slice(b"WEBP");
    w.extend_from_slice(&chunks);
    let report = inspect(&w, &opts());
    assert_eq!(report.detected.kind, "webp");
    let img = report.image.unwrap();
    assert_eq!((img.width, img.height), (Some(99), Some(49)));
    assert_eq!(img.exif[0].gps.as_ref().unwrap().latitude, Some(51.5073));
    assert!(img.trailing_data.is_none());
}

#[test]
fn every_truncation_of_every_fixture_is_handled_without_panicking() {
    let thumb = jpeg(None, None, 2, 2);
    let fixtures: Vec<Vec<u8>> = vec![
        png(|out| png_chunk(out, b"eXIf", &gps_exif())),
        jpeg(Some(&tiff(vec![(0x010f, Val::Ascii("X"))], vec![], vec![], Some(&thumb))), Some(b"c"), 9, 9),
        zip(&[item("a.txt", b"aaaa"), item("b/c.bin", &[1, 2, 3])], "comment"),
        gzip(&tar(&[("x.txt", b"hello", b'0', "")]), Some("x.tar")),
        tar(&[("x.txt", b"hello", b'0', "")]),
        kdbx_build::write(&kdbx_spec(4, false, None), b"pw"),
        kdbx_build::write(&kdbx_spec(3, false, None), b"pw"),
    ];
    let creds = KdbxCredentials { password: Some(b"pw".to_vec()), key_file: None };
    for f in &fixtures {
        for cut in 0..f.len() {
            let piece = &f[..cut];
            let r = inspect(piece, &InspectOptions { kdbx: Some(creds.clone()), ..opts() });
            assert_eq!(r.size, cut as u64);
            let _ = extract_entry(piece, "a.txt", &ArtifactLimits::default());
            let _ = extract_entry(piece, "@trailing", &ArtifactLimits::default());
        }
    }
}

// ----- archives --------------------------------------------------------------------------------

#[test]
fn zip_listing_flags_unsafe_names_nested_archives_encryption_and_symlinks() {
    let nested = zip(&[item("inner.txt", b"inner")], "");
    let png_bytes = png(|_| {});
    let file = zip(
        &[
            item("docs/readme.txt", b"hello zip"),
            item("../../etc/evil.sh", b"#!/bin/sh"),
            item("/abs/path", b"x"),
            item("C:\\windows\\x.dll", b"MZ"),
            ZipItem { deflated: false, ..item("nested.bin", &nested) },
            item("pic.png", &png_bytes),
            ZipItem { encrypted: true, ..item("locked.txt", b"secret") },
            ZipItem { symlink: true, deflated: false, ..item("link", b"/etc/passwd") },
        ],
        "archive comment",
    );
    let report = inspect(&file, &opts());
    let a = report.archive.unwrap();
    assert_eq!(a.format, "zip");
    assert_eq!(a.entry_count, 8);
    assert_eq!(a.comment.as_deref(), Some("archive comment"));
    let by = |n: &str| a.entries.iter().find(|e| e.name == n).unwrap();
    assert_eq!(by("docs/readme.txt").unsafe_name, None);
    assert_eq!(by("docs/readme.txt").method.as_deref(), Some("deflate"));
    assert_eq!(by("docs/readme.txt").modified.as_deref(), Some("2021-01-01T12:00:00"));
    assert!(by("../../etc/evil.sh").unsafe_name.unwrap().contains(".."));
    assert_eq!(by("/abs/path").unsafe_name, Some("absolute path"));
    assert_eq!(by("C:\\windows\\x.dll").unsafe_name, Some("drive-letter path"));
    assert!(by("nested.bin").nested_archive);
    assert_eq!(by("nested.bin").detected, Some("zip"));
    assert_eq!(by("pic.png").detected, Some("png"));
    assert!(by("locked.txt").encrypted);
    assert_eq!(by("locked.txt").detected, None);
    assert!(by("link").is_symlink);
    assert_eq!(by("link").link_target.as_deref(), Some("/etc/passwd"));
    assert!(by("link").unsafe_name.is_some());
    assert_eq!(a.unsafe_entries, 4);
    assert_eq!(a.encrypted_entries, 1);
    assert!(!a.bomb_suspected);

    let e = extract_entry(&file, "docs/readme.txt", &ArtifactLimits::default()).unwrap();
    assert_eq!(e.bytes, b"hello zip");
    assert_eq!(e.crc_ok, Some(true));
    assert!(matches!(extract_entry(&file, "locked.txt", &ArtifactLimits::default()), Err(ArtifactError::Unsupported(_))));
    assert!(matches!(extract_entry(&file, "missing", &ArtifactLimits::default()), Err(ArtifactError::NotFound(_))));
    // An unsafe entry can be extracted to an explicit path, but not used as a path itself.
    assert!(extract_entry(&file, "../../etc/evil.sh", &ArtifactLimits::default()).is_ok());
    assert!(safe_relative_components("../../etc/evil.sh").is_err());
}

#[test]
fn zip_bombs_lying_sizes_absurd_counts_and_overlaps_are_bounded() {
    let zeros = vec![0u8; 4 << 20];
    let file = zip(&[item("zeros.bin", &zeros)], "");
    let a = archive::inspect_archive(&file, "zip", &ArtifactLimits::default()).unwrap();
    assert!(a.bomb_suspected, "{:?}", a.warnings);
    assert!(a.compression_ratio.unwrap() > 200.0);
    let limits = ArtifactLimits { max_extract_bytes: 1 << 20, ..Default::default() };
    assert!(matches!(extract_entry(&file, "zeros.bin", &limits), Err(ArtifactError::Limit(_))));

    // The header claims 10 bytes but the stream inflates to 4 MiB: the cap, not the claim, wins.
    let liar = zip(&[ZipItem { declared_size: Some(10), ..item("small.txt", &zeros) }], "");
    assert!(matches!(extract_entry(&liar, "small.txt", &limits), Err(ArtifactError::Limit(_))));
    // A declared 4 GiB entry is reported without allocating anything.
    let big = zip(&[ZipItem { declared_size: Some(u32::MAX), ..item("big", b"tiny") }], "");
    let a = archive::inspect_archive(&big, "zip", &ArtifactLimits::default()).unwrap();
    assert!(a.bomb_suspected);
    assert!(a.warnings.iter().any(|w| w.contains("exceeds")));

    // Many entries with a small listing cap.
    let names: Vec<String> = (0..20).map(|i| format!("f{i}")).collect();
    let items: Vec<ZipItem> = names.iter().map(|n| item(n, b"x")).collect();
    let many = zip(&items, "");
    let a = archive::inspect_archive(&many, "zip", &ArtifactLimits { max_entries: 5, ..Default::default() }).unwrap();
    assert_eq!(a.entries.len(), 5);
    assert!(a.entries_truncated);
    assert_eq!(a.entry_count, 20);

    // An end record that claims 65535 entries over a two-entry directory.
    let mut lying = zip(&[item("a", b"1"), item("b", b"2")], "");
    let at = lying.len() - 22;
    lying[at + 8..at + 12].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    let a = archive::inspect_archive(&lying, "zip", &ArtifactLimits::default()).unwrap();
    assert_eq!(a.entries.len(), 2);
    assert!(a.warnings.iter().any(|w| w.contains("missing or damaged") || w.contains("declares")), "{:?}", a.warnings);

    // Two central records pointing at one local header (overlapping entries).
    let base = zip(&[item("one", b"payload payload payload")], "");
    let cd_start = base.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd_at = base.len() - 22;
    let record = base[cd_start..eocd_at].to_vec();
    let mut dup = base[..cd_start].to_vec();
    dup.extend_from_slice(&record);
    dup.extend_from_slice(&record);
    eocd(&mut dup, 2, (record.len() * 2) as u32, cd_start as u32, "");
    let a = archive::inspect_archive(&dup, "zip", &ArtifactLimits::default()).unwrap();
    assert!(a.bomb_suspected);
    assert!(a.warnings.iter().any(|w| w.contains("overlap")), "{:?}", a.warnings);

    // No end record at all: local headers are listed instead.
    let cut = &file[..file.len() - 22];
    let a = archive::inspect_archive(cut, "zip", &ArtifactLimits::default()).unwrap();
    assert!(a.warnings.iter().any(|w| w.contains("end-of-central-directory")));
    assert_eq!(a.entries[0].name, "zeros.bin");
}

#[test]
fn gzip_and_tar_listings_extraction_and_limits() {
    let t = tar(&[
        ("dir/", b"", b'5', ""),
        ("dir/hello.txt", b"hello tar", b'0', ""),
        ("../escape.txt", b"no", b'0', ""),
        ("link", b"", b'2', "../../etc/passwd"),
        ("img.png", &png(|_| {}), b'0', ""),
    ]);
    let r = inspect(&t, &opts());
    assert_eq!(r.detected.kind, "tar");
    let a = r.archive.unwrap();
    assert_eq!(a.entry_count, 5);
    let by = |n: &str| a.entries.iter().find(|e| e.name == n).unwrap();
    assert!(by("dir/").is_dir);
    assert_eq!(by("dir/hello.txt").size, 9);
    assert_eq!(by("dir/hello.txt").modified.as_deref(), Some("2020-09-13T12:26:40Z"));
    assert!(by("../escape.txt").unsafe_name.is_some());
    assert!(by("link").unsafe_name.is_some());
    assert_eq!(by("img.png").detected, Some("png"));
    assert_eq!(a.unsafe_entries, 2);
    assert_eq!(extract_entry(&t, "dir/hello.txt", &ArtifactLimits::default()).unwrap().bytes, b"hello tar");

    let tgz = gzip(&t, Some("bundle.tar"));
    let r = inspect(&tgz, &opts());
    let a = r.archive.unwrap();
    assert_eq!(a.format, "tar.gz");
    assert_eq!(a.entry_count, 5);
    let g = a.gzip.unwrap();
    assert_eq!(g.original_name.as_deref(), Some("bundle.tar"));
    assert_eq!(g.modified.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(g.decompressed_bytes, t.len() as u64);
    assert_eq!(extract_entry(&tgz, "dir/hello.txt", &ArtifactLimits::default()).unwrap().bytes, b"hello tar");

    let gz = gzip(b"just some text", Some("note.txt"));
    let a = inspect(&gz, &opts()).archive.unwrap();
    assert_eq!(a.gzip.as_ref().unwrap().inner_kind, "text");
    assert_eq!(a.entries[0].name, "note.txt");
    assert_eq!(extract_entry(&gz, "-", &ArtifactLimits::default()).unwrap().bytes, b"just some text");
    assert_eq!(extract_entry(&gz, "note.txt", &ArtifactLimits::default()).unwrap().bytes, b"just some text");

    // A gzip bomb: the decompression limit stops the work and the ratio is flagged.
    let bomb = gzip(&vec![0u8; 4 << 20], None);
    let limits = ArtifactLimits { max_decompressed_bytes: 1 << 20, max_extract_bytes: 1 << 20, ..Default::default() };
    let a = archive::inspect_archive(&bomb, "gzip", &limits).unwrap();
    assert!(a.bomb_suspected);
    assert!(a.gzip.as_ref().unwrap().decompression_limit_reached);
    assert_eq!(a.gzip.as_ref().unwrap().decompressed_bytes, 1 << 20);
    assert!(matches!(extract_entry(&bomb, "-", &limits), Err(ArtifactError::Limit(_))));
    // A huge tar size field in a tiny archive.
    let mut liar = tar(&[("a", b"x", b'0', "")]);
    let mut h = tar_header("a", 0, b'0', "");
    h[124..135].copy_from_slice(b"77777777777");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    liar[..512].copy_from_slice(&h);
    let a = archive::inspect_archive(&liar, "tar", &ArtifactLimits::default()).unwrap();
    assert!(a.warnings.iter().any(|w| w.contains("truncated")), "{:?}", a.warnings);
    assert!(matches!(extract_entry(&liar, "a", &ArtifactLimits { max_extract_bytes: 1024, ..Default::default() }), Err(ArtifactError::Limit(_))));
}

// ----- KeePass ---------------------------------------------------------------------------------

fn kdbx_spec(major: u16, chacha: bool, argon2: Option<(u64, u64, u64)>) -> kdbx_build::Spec {
    kdbx_build::Spec {
        major,
        chacha_outer: chacha,
        argon2,
        aes_rounds: 1000,
        compressed: true,
        entries: vec![("Servers", "db1", "admin", "pa55-word", "multi\nline notes"), ("Mail", "smtp", "relay", "", "")],
    }
}

fn unlock_with(bytes: &[u8], password: &[u8], reveal: bool) -> kdbx::KdbxReport {
    let o = InspectOptions { kdbx: Some(KdbxCredentials { password: Some(password.to_vec()), key_file: None }), reveal_secrets: reveal, ..opts() };
    inspect(bytes, &o).kdbx.unwrap()
}

#[test]
fn kdbx_variants_unlock_list_entries_and_mask_secrets() {
    let variants = [
        ("KDBX 3.1", kdbx_spec(3, false, None), "AES-KDF", "Salsa20"),
        ("KDBX 4.0", kdbx_spec(4, false, None), "AES-KDF", "ChaCha20"),
        ("KDBX 4.0", kdbx_spec(4, true, Some((64 * 1024, 2, 2))), "Argon2d", "ChaCha20"),
        ("KDBX 4.0", kdbx_build::Spec { compressed: false, ..kdbx_spec(4, true, None) }, "AES-KDF", "ChaCha20"),
    ];
    for (format, spec, kdf, stream) in variants {
        let bytes = kdbx_build::write(&spec, b"correct horse");
        let header_only = inspect(&bytes, &opts()).kdbx.unwrap();
        assert_eq!(header_only.format, format);
        assert_eq!(header_only.kdf.as_ref().unwrap().name, kdf);
        assert!(!header_only.unlock_attempted && header_only.database.is_none());

        let r = unlock_with(&bytes, b"correct horse", false);
        assert!(r.unlocked, "{format} {kdf}: {:?}", r.error);
        assert_eq!(r.inner_stream.as_deref(), Some(stream));
        assert_eq!(r.cipher.as_deref(), Some(if spec.chacha_outer { "ChaCha20" } else { "AES-256-CBC" }));
        let db = r.database.as_ref().unwrap();
        assert_eq!(db.name.as_deref(), Some("Synthetic & Test"));
        assert_eq!(db.generator.as_deref(), Some("spidertron-test"));
        assert_eq!(db.groups.iter().map(|g| g.path.as_str()).collect::<Vec<_>>(), vec!["Root", "Root/Servers", "Root/Mail"]);
        let e = &db.entries[0];
        assert_eq!((e.group.as_str(), e.title.as_str(), e.username.as_str()), ("Root/Servers", "db1", "admin"));
        assert!(e.password_present && e.password.is_none());
        assert!(e.notes_present && e.notes.is_none());
        assert_eq!(e.custom_fields, vec![kdbx::KdbxField { name: "PIN".into(), protected: true, value: None }]);
        assert_eq!(e.history_entries, 1);
        assert!(!db.entries[1].password_present);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("pa55-word") && !json.contains("4242") && !json.contains("old-password") && !json.contains("multi"));

        let revealed = unlock_with(&bytes, b"correct horse", true);
        let db = revealed.database.unwrap();
        assert!(db.secrets_revealed);
        // The PIN follows the password in keystream order, so a correct PIN proves the
        // stream stayed aligned.
        assert_eq!(db.entries[0].password.as_deref(), Some("pa55-word"));
        assert_eq!(db.entries[0].notes.as_deref(), Some("multi\nline notes"));
        assert_eq!(db.entries[0].custom_fields[0].value.as_deref(), Some("4242"));
        assert_eq!(db.entries[1].title, "smtp");

        let wrong = unlock_with(&bytes, b"wrong", true);
        assert!(!wrong.unlocked && wrong.database.is_none());
        assert!(wrong.error.as_deref().unwrap().contains("wrong password"), "{:?}", wrong.error);
    }
}

#[test]
fn kdbx_key_files_and_absurd_kdf_parameters() {
    // Composite keys: a 32-byte raw key file, a 64-hex key file, an XML v2 key file, and the
    // SHA-256 fallback all give stable 32-byte keys.
    let raw = [0x42u8; 32];
    let hexed = hex::encode(raw);
    let xml_v2 = format!("<?xml version=\"1.0\"?><KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{}\">{}</Data></Key></KeyFile>", &hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(raw)[..4]), hexed.to_uppercase());
    let xml_bad_hash = xml_v2.replace("Hash=\"", "Hash=\"00");
    let for_kf = |kf: &[u8]| inspect(
        &kdbx_build::write(&kdbx_spec(4, false, None), b"pw"),
        &InspectOptions { kdbx: Some(KdbxCredentials { password: Some(b"pw".to_vec()), key_file: Some(kf.to_vec()) }), ..opts() },
    )
    .kdbx
    .unwrap();
    // The writer used the password alone, so adding any key file is a wrong credential, but
    // a malformed XML key file is reported as such.
    assert!(for_kf(&raw).error.unwrap().contains("wrong password"));
    assert!(for_kf(hexed.as_bytes()).error.unwrap().contains("wrong password"));
    assert!(for_kf(xml_v2.as_bytes()).error.unwrap().contains("wrong password"));
    assert!(for_kf(xml_bad_hash.as_bytes()).error.unwrap().contains("hash"));

    // Absurd Argon2 memory, iterations and parallelism, and AES-KDF rounds, are refused
    // before any derivation work.
    let base = kdbx_build::write(&kdbx_spec(4, false, Some((64 * 1024, 2, 2))), b"pw");
    let replace_dict = |bytes: &[u8], dict: Vec<u8>| -> Vec<u8> {
        let old = kdbx_build::kdf_dictionary(Some((64 * 1024, 2, 2)), 1000);
        let at = bytes.windows(old.len()).position(|w| w == old.as_slice()).unwrap();
        let mut out = bytes[..at - 4].to_vec();
        out.extend_from_slice(&(dict.len() as u32).to_le_bytes());
        out.extend_from_slice(&dict);
        out.extend_from_slice(&bytes[at + old.len()..]);
        out
    };
    let started = std::time::Instant::now();
    for (dict, needle) in [
        (kdbx_build::kdf_dictionary(Some((1 << 50, 2, 2)), 0), "MiB of Argon2 memory"),
        (kdbx_build::kdf_dictionary(Some((64 * 1024, u64::MAX, 2)), 0), "Argon2 iterations"),
        (kdbx_build::kdf_dictionary(Some((64 * 1024, 2, 100_000)), 0), "parallelism"),
        (kdbx_build::kdf_dictionary(None, u64::MAX), "AES-KDF rounds"),
    ] {
        let hostile = replace_dict(&base, dict);
        let header = inspect(&hostile, &opts()).kdbx.unwrap();
        assert!(header.kdf.is_some(), "header still parses");
        let r = unlock_with(&hostile, b"pw", false);
        assert!(!r.unlocked);
        assert!(r.error.as_deref().unwrap().contains(needle), "{:?}", r.error);
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // Tightened limits refuse even the normal database.
    let strict = ArtifactLimits { max_argon2_memory_kib: 16, ..Default::default() };
    let o = InspectOptions { kdbx: Some(KdbxCredentials { password: Some(b"pw".to_vec()), key_file: None }), limits: strict, ..opts() };
    assert!(inspect(&base, &o).kdbx.unwrap().error.unwrap().contains("limit"));
    // A header claiming a field longer than the file.
    let mut broken = base.clone();
    broken[13..17].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(inspect(&broken, &opts()).kdbx.unwrap().error.is_some());
}

#[test]
fn kdbx_written_by_pykeepass_unlocks() {
    // See tests/fixtures/artifact/README.md: KDBX 4, Argon2d (1 MiB, 2 iterations), AES-256,
    // throwaway password.
    let bytes = include_bytes!("../../tests/fixtures/artifact/synthetic-kdbx4-argon2.kdbx");
    let header = inspect(bytes, &InspectOptions { filename: Some("x.kdbx".into()), ..opts() });
    assert_eq!(header.detected.kind, "kdbx");
    assert!(header.warnings.is_empty());
    let k = header.kdbx.unwrap();
    assert_eq!(k.format, "KDBX 4.0");
    let kdf = k.kdf.unwrap();
    assert_eq!((kdf.name.as_str(), kdf.memory_kib, kdf.iterations, kdf.parallelism), ("Argon2d", Some(1024), Some(2), Some(2)));

    let r = unlock_with(bytes, b"fixture-password-not-secret", false);
    assert!(r.unlocked, "{:?}", r.error);
    let db = r.database.as_ref().unwrap();
    let e = db.entries.iter().find(|e| e.title == "Synthetic database").unwrap();
    assert_eq!(e.group, "Root/Servers");
    assert_eq!(e.username, "svc-fixture");
    assert_eq!(e.url, "https://db.example.invalid/");
    assert!(e.password_present && e.notes_present && e.password.is_none());
    assert_eq!(e.custom_fields, vec![kdbx::KdbxField { name: "API token".into(), protected: true, value: None }]);
    assert!(!serde_json::to_string(&r).unwrap().contains("fixture-entry-password"));

    let revealed = unlock_with(bytes, b"fixture-password-not-secret", true);
    let db = revealed.database.unwrap();
    let e = db.entries.iter().find(|e| e.title == "Synthetic database").unwrap();
    assert_eq!(e.password.as_deref(), Some("fixture-entry-password"));
    assert_eq!(e.notes.as_deref(), Some("synthetic notes line"));
    assert_eq!(e.custom_fields[0].value.as_deref(), Some("fixture-token-value"));
    let mail = db.entries.iter().find(|e| e.title == "Mail").unwrap();
    assert_eq!(mail.password.as_deref(), Some("second-fixture-password"));
    assert!(unlock_with(bytes, b"not it", false).error.unwrap().contains("wrong password"));
}

/// Writes the test writer's databases for an external cross-check with pykeepass:
/// `SPIDERTRON_KDBX_OUT=/some/dir cargo test -p spidertron-core write_kdbx_for_cross_check -- --ignored`
#[test]
#[ignore]
fn write_kdbx_for_cross_check() {
    let dir = std::env::var("SPIDERTRON_KDBX_OUT").expect("set SPIDERTRON_KDBX_OUT");
    for (name, spec) in [
        ("writer-kdbx3.kdbx", kdbx_spec(3, false, None)),
        ("writer-kdbx4-aeskdf.kdbx", kdbx_spec(4, false, None)),
        ("writer-kdbx4-argon2-chacha.kdbx", kdbx_spec(4, true, Some((64 * 1024, 2, 2)))),
    ] {
        std::fs::write(format!("{dir}/{name}"), kdbx_build::write(&spec, b"correct horse")).unwrap();
    }
}
