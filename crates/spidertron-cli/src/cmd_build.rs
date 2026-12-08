//! `spidertron build`: byte-exact multipart bodies, raw upload requests and archives.
//!
//! Runs locally and sends nothing. Every value is a value spec (`text:`, `hex:`, `base64:`,
//! `@FILE`, `file:FILE`, `env:NAME`, or literal text), so file names with `../`, NUL or CR/LF
//! and binary file content can be given exactly. The result goes to `--output-file` or raw to
//! standard output; `--json` describes it instead (with the bytes as base64 unless written to
//! a file).

use crate::input::{read_file_bounded, read_value, write_output_bytes, MAX_INPUT_BYTES};
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
use spidertron_core::builders::archive::{parse_mode, parse_time};
use spidertron_core::builders::{
    build_archive, build_multipart, build_raw_request, ArchiveEntry, ArchiveFormat, ArchiveOptions, ArchiveSpec, EntryKind, LineEnding,
    MultipartOptions, MultipartPart, MultipartSpec, RequestSpec, ZipMethod,
};
use std::path::PathBuf;

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct BuildArgs {
    #[command(subcommand)]
    cmd: BuildCmd,
}

#[derive(clap::Args, Debug, Clone)]
struct OutputArgs {
    /// Write the bytes to this file instead of standard output
    #[arg(long, value_name = "PATH")]
    output_file: Option<PathBuf>,
    /// Refuse to build more than this many bytes
    #[arg(long, default_value_t = MAX_INPUT_BYTES as usize)]
    max_bytes: usize,
}

#[derive(clap::Args, Debug, Clone)]
struct ArchiveCliArgs {
    /// A JSON spec ({"entries":[{"name":..,"kind":"file|dir|symlink","data":..,"target":..,
    /// "mode":"0644","mtime":"2024-01-01T00:00:00Z","method":"stored|deflate"}],..}); entries
    /// from --entry are added after it
    #[arg(long, value_name = "PATH")]
    spec: Option<PathBuf>,
    /// One entry: comma-separated key=value with keys name, data, kind (file, dir, symlink),
    /// target (symlink only), mode (octal), mtime (seconds or RFC 3339) and method (zip:
    /// stored or deflate). name, data and target are value specs. Example:
    /// --entry 'name=../../app/x.txt,data=file:payload.txt,method=stored'
    #[arg(long = "entry", value_name = "SPEC")]
    entries: Vec<String>,
    /// Modification time of entries that do not give one (default 1980-01-01T00:00:00Z)
    #[arg(long)]
    mtime: Option<String>,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(clap::Subcommand, Debug, Clone)]
enum BuildCmd {
    /// Build a multipart/form-data body, or a whole raw upload request with --request-url.
    ///
    /// Example, a file part whose name climbs out of the upload directory, sent as a request:
    ///   spidertron build multipart --part name=user,body=alice \
    ///     --part 'name=avatar,filename=../../x.php,type=image/png,body=file:avatar.png' \
    ///     --request-url http://127.0.0.1:3000/upload --output-file up.http
    ///   spidertron replay --host 127.0.0.1 --port 3000 --raw-file up.http
    Multipart {
        /// A JSON spec in the form the Control API takes ({"parts":[{"name":..,"filename":..,
        /// "content_type":..,"headers":[..],"body":..}],"boundary":..,..}); --part entries are
        /// added after its parts
        #[arg(long, value_name = "PATH")]
        spec: Option<PathBuf>,
        /// One part: comma-separated key=value with keys name, filename, type, header
        /// (repeatable), disposition (replaces the whole Content-Disposition value) and body.
        /// Each value is a value spec; use hex: or base64: for commas, quotes or control
        /// bytes. A part is a file part when it has a filename
        #[arg(long = "part", value_name = "SPEC")]
        parts: Vec<String>,
        /// The boundary (default: random and absent from every part)
        #[arg(long)]
        boundary: Option<String>,
        /// Line ending inside the body: crlf (correct), lf or cr
        #[arg(long, default_value = "crlf")]
        line_ending: String,
        /// Leave out the closing --boundary-- line
        #[arg(long, default_value_t = false)]
        no_final_boundary: bool,
        /// Write part N (from 1) twice in a row; repeatable
        #[arg(long = "duplicate-part", value_name = "N")]
        duplicate_parts: Vec<usize>,
        /// Bytes before the first boundary (value spec)
        #[arg(long, value_name = "SPEC")]
        preamble: Option<String>,
        /// Bytes after the closing boundary (value spec)
        #[arg(long, value_name = "SPEC")]
        epilogue: Option<String>,
        /// Emit a raw HTTP/1.1 request to this http(s) URL instead of the bare body, ready for
        /// `spidertron replay --raw-file`
        #[arg(long, value_name = "URL")]
        request_url: Option<String>,
        /// Request method with --request-url
        #[arg(long, default_value = "POST")]
        method: String,
        /// Extra request header "Name: value" with --request-url; repeatable. A Host,
        /// Content-Type or Content-Length given here replaces the built one
        #[arg(long = "header", value_name = "LINE")]
        headers: Vec<String>,
        /// Leave Content-Length out of the request
        #[arg(long, default_value_t = false)]
        no_content_length: bool,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Build a ZIP file. Entry names are written exactly as given ("../", absolute, NUL);
    /// symlink entries only with kind=symlink.
    ///
    /// Example:
    ///   spidertron build zip --entry 'name=../../../tmp/x.txt,data=text:hi' \
    ///     --entry 'name=link,kind=symlink,target=/etc/hostname' --output-file evil.zip
    Zip {
        #[command(flatten)]
        archive: ArchiveCliArgs,
        /// Default method for file entries: deflate or stored
        #[arg(long, default_value = "deflate")]
        method: String,
        /// Bytes written before the archive, such as another format's magic bytes (value spec)
        #[arg(long, value_name = "SPEC")]
        prefix: Option<String>,
        /// The archive comment (value spec)
        #[arg(long, value_name = "SPEC")]
        comment: Option<String>,
    },
    /// Build a tar file (GNU long names and link targets), optionally gzip-compressed
    Tar {
        #[command(flatten)]
        archive: ArchiveCliArgs,
        /// Compress the tar with gzip (.tar.gz)
        #[arg(long, default_value_t = false)]
        gzip: bool,
    },
    /// Compress one file with gzip; the entry name goes in the gzip header
    Gzip {
        #[command(flatten)]
        archive: ArchiveCliArgs,
    },
}

/// Split `key=value,key=value` where a comma ends a value only when what follows is one of
/// `keys` and `=`, so values may contain commas that are not followed by a key.
fn split_kv<'a>(spec: &'a str, keys: &[&str]) -> Result<Vec<(&'a str, &'a str)>> {
    let mut starts = vec![0usize];
    for (i, c) in spec.char_indices() {
        if c == ',' {
            let rest = &spec[i + 1..];
            if keys.iter().any(|k| rest.starts_with(k) && rest[k.len()..].starts_with('=')) {
                starts.push(i + 1);
            }
        }
    }
    let mut out = Vec::new();
    for (n, &s) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map(|e| e - 1).unwrap_or(spec.len());
        let piece = &spec[s..end];
        let (k, v) = piece.split_once('=').ok_or_else(|| anyhow!("expected key=value in {piece:?}"))?;
        if !keys.contains(&k) {
            return Err(anyhow!("unknown key {k:?}; expected one of {}", keys.join(", ")));
        }
        out.push((k, v));
    }
    Ok(out)
}

fn read_json_spec<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T> {
    let bytes = read_file_bounded(path)?;
    serde_json::from_slice(&bytes).with_context(|| format!("{} is not a valid spec", path.display()))
}

fn parse_part(spec: &str) -> Result<MultipartPart> {
    let mut part = MultipartPart::default();
    let mut have_name = false;
    for (k, v) in split_kv(spec, &["name", "filename", "type", "header", "disposition", "body"])? {
        let bytes = read_value(v).with_context(|| format!("--part {k}"))?;
        match k {
            "name" => {
                part.name = bytes;
                have_name = true;
            }
            "filename" => part.filename = Some(bytes),
            "type" => part.content_type = Some(bytes),
            "header" => part.headers.push(bytes),
            "disposition" => part.disposition = Some(bytes),
            _ => part.body = bytes,
        }
    }
    if !have_name && part.disposition.is_none() {
        return Err(anyhow!("--part {spec:?} needs name= (or disposition=)"));
    }
    Ok(part)
}

fn parse_entry(spec: &str) -> Result<ArchiveEntry> {
    let mut entry = ArchiveEntry::default();
    let mut target = None;
    let mut have_data = false;
    for (k, v) in split_kv(spec, &["name", "data", "kind", "target", "mode", "mtime", "method"])? {
        match k {
            "name" => entry.name = read_value(v).context("--entry name")?,
            "data" => {
                entry.data = read_value(v).context("--entry data")?;
                have_data = true;
            }
            "target" => target = Some(read_value(v).context("--entry target")?),
            "kind" => {
                entry.kind = match v {
                    "file" => EntryKind::File,
                    "dir" => EntryKind::Dir,
                    "symlink" => EntryKind::Symlink,
                    other => return Err(anyhow!("--entry kind must be file, dir or symlink, not {other:?}")),
                }
            }
            "mode" => entry.mode = Some(parse_mode(v)?),
            "mtime" => entry.mtime = Some(parse_time(v)?),
            _ => entry.method = Some(parse_method(v)?),
        }
    }
    if entry.name.is_empty() {
        return Err(anyhow!("--entry {spec:?} needs name="));
    }
    match (entry.kind, target) {
        (EntryKind::Symlink, Some(t)) if !have_data => entry.data = t,
        (EntryKind::Symlink, _) => return Err(anyhow!("--entry {spec:?}: a symlink needs target= and no data=")),
        (_, Some(_)) => return Err(anyhow!("--entry {spec:?}: target= is only for kind=symlink")),
        (EntryKind::Dir, None) if have_data => return Err(anyhow!("--entry {spec:?}: a directory has no data")),
        _ => {}
    }
    Ok(entry)
}

fn parse_method(v: &str) -> Result<ZipMethod> {
    match v.trim().to_ascii_lowercase().as_str() {
        "deflate" => Ok(ZipMethod::Deflate),
        "stored" | "store" => Ok(ZipMethod::Stored),
        other => Err(anyhow!("method must be stored or deflate, not {other:?}")),
    }
}

/// Print a summary of what was built to stderr (standard output may be carrying the bytes).
fn print_summary(to_stdout: bool, lines: &[String]) {
    for l in lines {
        if to_stdout {
            println!("{l}");
        } else {
            eprintln!("{l}");
        }
    }
}

fn emit(cli: &crate::Cli, output: &OutputArgs, bytes: &[u8], mut description: Value, summary: Vec<String>) -> Result<()> {
    if let Some(path) = &output.output_file {
        write_output_bytes(Some(path), bytes)?;
        description["written_to"] = json!(path.display().to_string());
    }
    if cli.json {
        if output.output_file.is_none() {
            description["data_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(bytes));
        }
        println!("{}", serde_json::to_string_pretty(&description)?);
        return Ok(());
    }
    if output.output_file.is_none() {
        write_output_bytes(None, bytes)?;
    }
    print_summary(output.output_file.is_some(), &summary);
    Ok(())
}

pub(crate) async fn run_build(cli: &crate::Cli, args: BuildArgs) -> Result<()> {
    match args.cmd {
        BuildCmd::Multipart {
            spec,
            parts,
            boundary,
            line_ending,
            no_final_boundary,
            duplicate_parts,
            preamble,
            epilogue,
            request_url,
            method,
            headers,
            no_content_length,
            output,
        } => {
            let (mut all_parts, mut options, spec_request) = match &spec {
                Some(path) => {
                    let spec: MultipartSpec = read_json_spec(path)?;
                    let (p, o) = spec.resolve(output.max_bytes).map_err(|e| anyhow!(e))?;
                    (p, o, spec.request.clone())
                }
                None => (Vec::new(), MultipartOptions { max_bytes: output.max_bytes, ..Default::default() }, None),
            };
            for p in &parts {
                all_parts.push(parse_part(p)?);
            }
            if boundary.is_some() {
                options.boundary = boundary;
            }
            let le = LineEnding::parse(&line_ending).ok_or_else(|| anyhow!("--line-ending must be crlf, lf or cr"))?;
            if spec.is_none() || le != LineEnding::Crlf {
                options.line_ending = le;
            }
            options.omit_final_boundary |= no_final_boundary;
            for d in duplicate_parts {
                if d == 0 {
                    return Err(anyhow!("--duplicate-part counts from 1"));
                }
                options.duplicate_parts.push(d - 1);
            }
            if let Some(p) = preamble {
                options.preamble = read_value(&p).context("--preamble")?;
            }
            if let Some(e) = epilogue {
                options.epilogue = read_value(&e).context("--epilogue")?;
            }
            if all_parts.is_empty() {
                return Err(anyhow!("no parts: give --part (or --spec)"));
            }
            let built = build_multipart(&all_parts, &options).map_err(|e| anyhow!(e))?;
            let request = match request_url {
                Some(url) => Some(RequestSpec {
                    method: Some(method),
                    url,
                    headers,
                    http_version: None,
                    omit_content_length: no_content_length,
                }),
                None => spec_request,
            };
            let mut description = serde_json::to_value(&built)?;
            let mut summary = vec![format!("Content-Type: {}", built.content_type), format!("body: {} bytes, sha256 {}", built.body_length, built.body_sha256)];
            for p in &built.parts {
                let file = p.filename.as_ref().map(|f| format!(" filename={:?}", f.text)).unwrap_or_default();
                summary.push(format!("  part {}: name={:?}{file} {} bytes at offset {}", p.index + 1, p.name.text, p.body_length, p.body_offset));
            }
            summary.extend(built.variants.iter().map(|v| format!("variant: {v}")));
            summary.extend(built.warnings.iter().map(|w| format!("warning: {w}")));
            let bytes = match request {
                Some(req) => {
                    let r = build_raw_request(&req, Some(&built.content_type), &built.body).map_err(|e| anyhow!(e))?;
                    description["request"] = serde_json::to_value(&r)?;
                    summary.push(format!(
                        "request: {} bytes; send with: spidertron replay --host {} --port {}{} --raw-file FILE",
                        r.raw.len(),
                        r.host,
                        r.port,
                        if r.use_tls { " --tls" } else { "" }
                    ));
                    r.raw
                }
                None => built.body.clone(),
            };
            emit(cli, &output, &bytes, description, summary)
        }
        BuildCmd::Zip { archive, method, prefix, comment } => {
            let mut extra = ArchiveOptions { format: ArchiveFormat::Zip, default_method: parse_method(&method)?, ..Default::default() };
            if let Some(p) = prefix {
                extra.prefix = read_value(&p).context("--prefix")?;
            }
            if let Some(c) = comment {
                extra.comment = read_value(&c).context("--comment")?;
            }
            run_archive(cli, archive, extra, method != "deflate")
        }
        BuildCmd::Tar { archive, gzip } => {
            let format = if gzip { ArchiveFormat::TarGz } else { ArchiveFormat::Tar };
            run_archive(cli, archive, ArchiveOptions { format, ..Default::default() }, false)
        }
        BuildCmd::Gzip { archive } => run_archive(cli, archive, ArchiveOptions { format: ArchiveFormat::Gzip, ..Default::default() }, false),
    }
}

fn run_archive(cli: &crate::Cli, args: ArchiveCliArgs, flags: ArchiveOptions, method_given: bool) -> Result<()> {
    let (mut entries, mut options) = match &args.spec {
        Some(path) => {
            let spec: ArchiveSpec = read_json_spec(path)?;
            if spec.format.is_some_and(|f| f != flags.format) {
                return Err(anyhow!("the spec's format does not match the command (build {})", flags.format.label()));
            }
            spec.resolve(args.output.max_bytes).map_err(|e| anyhow!(e))?
        }
        None => (Vec::new(), ArchiveOptions { max_bytes: args.output.max_bytes, ..Default::default() }),
    };
    options.format = flags.format;
    if args.spec.is_none() || method_given {
        options.default_method = flags.default_method;
    }
    if !flags.prefix.is_empty() {
        options.prefix = flags.prefix;
    }
    if !flags.comment.is_empty() {
        options.comment = flags.comment;
    }
    if let Some(t) = &args.mtime {
        options.default_mtime = parse_time(t)?;
    }
    for e in &args.entries {
        entries.push(parse_entry(e)?);
    }
    if entries.is_empty() {
        return Err(anyhow!("no entries: give --entry (or --spec)"));
    }
    let built = build_archive(&entries, &options).map_err(|e| anyhow!(e))?;
    let description = serde_json::to_value(&built)?;
    let mut summary = vec![format!("{}: {} bytes, sha256 {}", built.format.label(), built.length, built.sha256)];
    for e in &built.entries {
        let link = e.link_target.as_ref().map(|t| format!(" -> {:?}", t.text)).unwrap_or_default();
        summary.push(format!("  {:?}{link} {:?} {} bytes mode {} mtime {}", e.name.text, e.kind, e.size, e.mode, e.mtime));
    }
    summary.extend(built.warnings.iter().map(|w| format!("warning: {w}")));
    emit(cli, &args.output, &built.data, description, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_value_specs_split_only_before_known_keys() {
        let keys = ["name", "body"];
        assert_eq!(split_kv("name=a,body=x,y,z", &keys).unwrap(), vec![("name", "a"), ("body", "x,y,z")]);
        assert_eq!(split_kv("body=a,name=b", &keys).unwrap(), vec![("body", "a"), ("name", "b")]);
        assert!(split_kv("bogus=1", &keys).is_err());
        assert!(split_kv("name", &keys).is_err());
    }

    #[test]
    fn parts_and_entries_take_value_specs() {
        let p = parse_part("name=f,filename=hex:2e2e2f00,type=image/png,header=X-A: 1,body=text:a,b").unwrap();
        assert_eq!(p.filename.as_deref(), Some(&b"../\x00"[..]));
        assert_eq!(p.body, b"a,b");
        assert_eq!(p.headers, vec![b"X-A: 1".to_vec()]);
        assert!(parse_part("body=x").is_err());

        let e = parse_entry("name=../x,data=hex:00,mode=0600,mtime=2020-01-01,method=stored").unwrap();
        assert_eq!((e.name.as_slice(), e.data.as_slice(), e.mode, e.method), (&b"../x"[..], &[0u8][..], Some(0o600), Some(ZipMethod::Stored)));
        assert_eq!(e.mtime, Some(1_577_836_800));
        let l = parse_entry("name=l,kind=symlink,target=/etc/passwd").unwrap();
        assert_eq!(l.data, b"/etc/passwd");
        assert!(parse_entry("name=l,kind=symlink").is_err());
        assert!(parse_entry("name=f,target=/x").is_err());
        assert!(parse_entry("name=d,kind=dir,data=x").is_err());
        assert!(parse_entry("data=x").is_err());
    }
}
