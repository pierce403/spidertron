//! Random access to the lines of a local wordlist file.
//!
//! A fuzz job asks for one payload at a time, by index. Reading the whole file for each
//! request makes a job quadratic in the size of its wordlist, so the first access scans
//! the file once and records where every `STRIDE`th line starts. Later accesses seek to
//! the nearest recorded line and read forward.
//!
//! Lines are raw bytes, so a wordlist does not have to be UTF-8. Line boundaries follow
//! `str::lines`: a line ends at a line feed, a carriage return directly before that line
//! feed belongs to the line ending, and a last line without a line feed is kept as it is.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

/// Lines between recorded offsets: eight bytes of index for every 256 lines.
const STRIDE: u64 = 256;

/// Where the lines of one wordlist file start.
#[derive(Debug)]
struct LineIndex {
    /// Byte offset of line `n * STRIDE`.
    offsets: Vec<u64>,
    lines: u64,
    /// Size and modification time of the file when it was scanned.
    stamp: Stamp,
}

type Stamp = (u64, Option<SystemTime>);

/// The line index of one wordlist payload source.
///
/// It is built on first use, shared by clones of the source, and rebuilt when the size or
/// modification time of the file changes. It is never serialized.
#[derive(Clone, Default)]
pub struct WordlistIndex(Arc<Mutex<Option<Arc<LineIndex>>>>);

impl std::fmt::Debug for WordlistIndex {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WordlistIndex")
    }
}

impl WordlistIndex {
    /// Number of lines in the file at `path`.
    pub fn line_count(&self, path: &str) -> Result<u64, String> {
        Ok(self.current(path)?.lines)
    }

    /// The bytes of line `index`, without its line ending.
    pub fn line(&self, path: &str, index: u64) -> Result<Option<Vec<u8>>, String> {
        let lines = self.current(path)?;
        if index >= lines.lines {
            return Ok(None);
        }
        let Some(&start) = lines.offsets.get((index / STRIDE) as usize) else {
            return Ok(None);
        };
        let mut file = File::open(path).map_err(|error| describe(path, error))?;
        file.seek(SeekFrom::Start(start)).map_err(|error| describe(path, error))?;
        let mut skip = index % STRIDE;
        let mut line = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            let read = read_some(&mut file, &mut buffer).map_err(|error| describe(path, error))?;
            if read == 0 {
                // The last line has no line feed. A file that shrank after its scan has none.
                return Ok((skip == 0 && !line.is_empty()).then_some(line));
            }
            let mut rest = &buffer[..read];
            while skip > 0 {
                let Some(feed) = rest.iter().position(|&byte| byte == b'\n') else {
                    break;
                };
                rest = &rest[feed + 1..];
                skip -= 1;
            }
            if skip > 0 {
                continue;
            }
            let Some(feed) = rest.iter().position(|&byte| byte == b'\n') else {
                line.extend_from_slice(rest);
                continue;
            };
            line.extend_from_slice(&rest[..feed]);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }

    /// The index of the file as it is now, scanning it if it is new or has changed.
    fn current(&self, path: &str) -> Result<Arc<LineIndex>, String> {
        let now = stamp(&std::fs::metadata(path).map_err(|error| describe(path, error))?);
        // Held across the scan: concurrent workers of one job wait for a single pass.
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lines) = slot.as_ref().filter(|lines| lines.stamp == now) {
            return Ok(Arc::clone(lines));
        }
        let lines = Arc::new(scan(path)?);
        *slot = Some(Arc::clone(&lines));
        Ok(lines)
    }
}

fn scan(path: &str) -> Result<LineIndex, String> {
    let mut file = File::open(path).map_err(|error| describe(path, error))?;
    // Taken before reading, so a write during the scan shows up as a changed file.
    let stamp = stamp(&file.metadata().map_err(|error| describe(path, error))?);
    let mut offsets = vec![0];
    let (mut feeds, mut position, mut last) = (0u64, 0u64, b'\n');
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = read_some(&mut file, &mut buffer).map_err(|error| describe(path, error))?;
        if read == 0 {
            break;
        }
        for (at, &byte) in buffer[..read].iter().enumerate() {
            if byte == b'\n' {
                feeds += 1;
                if feeds % STRIDE == 0 {
                    offsets.push(position + at as u64 + 1);
                }
            }
        }
        last = buffer[read - 1];
        position += read as u64;
    }
    // Bytes after the final line feed are one more line.
    let lines = feeds + u64::from(last != b'\n');
    Ok(LineIndex { offsets, lines, stamp })
}

fn describe(path: &str, error: std::io::Error) -> String {
    format!("wordlist file '{path}': {error}")
}

fn stamp(metadata: &std::fs::Metadata) -> Stamp {
    (metadata.len(), metadata.modified().ok())
}

/// `Read::read`, retried when a signal interrupts it.
fn read_some(file: &mut File, buffer: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match file.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

/// A wordlist in its own temporary directory, removed with the value.
#[cfg(test)]
pub(crate) struct TempWordlist(std::path::PathBuf);

#[cfg(test)]
impl TempWordlist {
    pub(crate) fn new(contents: &[u8]) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("spidertron-wordlist-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let list = Self(dir);
        list.write(contents);
        list
    }

    pub(crate) fn write(&self, contents: &[u8]) {
        std::fs::write(self.0.join("words.txt"), contents).unwrap();
    }

    pub(crate) fn path(&self) -> String {
        self.0.join("words.txt").to_str().unwrap().to_string()
    }
}

#[cfg(test)]
impl Drop for TempWordlist {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines_of(contents: &[u8]) -> Vec<Vec<u8>> {
        let (list, index) = (TempWordlist::new(contents), WordlistIndex::default());
        let path = list.path();
        let total = index.line_count(&path).unwrap();
        assert_eq!(index.line(&path, total).unwrap(), None);
        (0..total).map(|line| index.line(&path, line).unwrap().unwrap()).collect()
    }

    #[test]
    fn lines_are_raw_bytes_between_line_feeds() {
        let cases: [(&[u8], &[&[u8]]); 7] = [
            (
                b"alpha\r\nbeta\n\n\xff\xfe raw\x00\n  spaced\t \n\r\r\nbare\rreturn\nlast\r",
                &[b"alpha", b"beta", b"", b"\xff\xfe raw\x00", b"  spaced\t ", b"\r", b"bare\rreturn", b"last\r"],
            ),
            (b"", &[]),
            (b"\n", &[b""]),
            (b"one", &[b"one"]),
            (b"one\n", &[b"one"]),
            (b"one\n\n", &[b"one", b""]),
            (b"\r\n\r", &[b"", b"\r"]),
        ];
        for (contents, expected) in cases {
            assert_eq!(lines_of(contents), expected, "{contents:?}");
        }
    }

    #[test]
    fn generated_text_matches_str_lines_across_recorded_offsets_and_read_buffers() {
        // A fixed linear congruential sequence: the same texts on every run.
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |bound: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        // One piece is longer than a read buffer.
        let long = "x".repeat(9_000);
        let pieces = ["a", "word", " ", "\t", "\r", "\n", "\n", "\r\n", "\u{e9}", "\u{4e16}\u{754c}"];
        let (mut longest, mut most) = (0, 0);
        for round in 0..60 {
            let length = [0, 1, 7, 300, 1_500, 4_000][round % 6] + next(40) as usize;
            let mut text = String::new();
            for _ in 0..length {
                let pick = next(400) as usize;
                text.push_str(if pick == 0 { long.as_str() } else { pieces[pick % pieces.len()] });
            }
            let expected: Vec<&[u8]> = text.lines().map(str::as_bytes).collect();
            longest = longest.max(expected.iter().map(|line| line.len()).max().unwrap_or(0));
            most = most.max(expected.len());
            assert!(lines_of(text.as_bytes()) == expected, "round {round}: {} lines differ", expected.len());
        }
        // The texts did cross several recorded offsets and one read buffer.
        assert!(most as u64 > 3 * STRIDE && longest > 8192, "{most} lines, longest {longest}");
    }

    #[test]
    fn an_unchanged_file_is_scanned_once_and_a_changed_file_again() {
        let words: String = (0..1_000).map(|n| format!("word-{n}\n")).collect();
        let (list, index) = (TempWordlist::new(words.as_bytes()), WordlistIndex::default());
        let path = list.path();
        let scanned = index.current(&path).unwrap();
        // A clone, as a job's copy of its payload specs has, reads through the same index.
        let copy = index.clone();
        for line in (0..1_000u64).rev() {
            assert_eq!(copy.line_count(&path).unwrap(), 1_000);
            assert_eq!(copy.line(&path, line).unwrap().unwrap(), format!("word-{line}").into_bytes());
        }
        assert!(Arc::ptr_eq(&scanned, &index.current(&path).unwrap()));

        // A different size is a different file, whatever the resolution of its clock.
        list.write(b"replaced\nwith two\n");
        assert_eq!((index.line_count(&path).unwrap(), index.line(&path, 1).unwrap().unwrap()), (2, b"with two".to_vec()));
        assert!(!Arc::ptr_eq(&scanned, &copy.current(&path).unwrap()));

        let missing = index.line_count(&format!("{path}.missing")).unwrap_err();
        assert!(missing.contains("words.txt.missing"), "{missing}");
    }
}
