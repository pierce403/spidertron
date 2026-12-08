//! `spidertron artifact`: offline analysis of a binary file or a captured response body.
//!
//! Runs locally. Only `--input-exchange` talks to the daemon, to fetch the captured bytes.
//! Nothing is written to disk except by `extract` with an explicit output, and a KeePass
//! password is read as a value spec so it need not appear in the process arguments.

use crate::input::{is_literal_value, read_file_bounded, read_value, InputArgs, InputOrigin, LoadedInput};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use spidertron_core::artifact::{self, ArtifactLimits, ArtifactReport, InspectOptions, KdbxCredentials, StringsOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct ArtifactArgs {
    #[command(subcommand)]
    cmd: ArtifactCmd,
}

#[derive(clap::Args, Debug, Clone)]
struct LimitArgs {
    /// Most archive entries listed
    #[arg(long, default_value_t = 10_000)]
    max_entries: usize,
    /// Most bytes one extracted entry may expand to
    #[arg(long, default_value_t = 64 * 1024 * 1024)]
    max_extract_bytes: u64,
    /// Largest Argon2 memory, in MiB, a KeePass database may ask for before unlocking is refused
    #[arg(long, default_value_t = 256)]
    max_kdf_memory_mib: u64,
    /// Largest AES-KDF round count a KeePass database may ask for before unlocking is refused
    #[arg(long, default_value_t = 100_000_000)]
    max_kdf_rounds: u64,
}

impl LimitArgs {
    fn limits(&self) -> ArtifactLimits {
        ArtifactLimits {
            max_entries: self.max_entries.max(1),
            max_extract_bytes: self.max_extract_bytes,
            max_argon2_memory_kib: self.max_kdf_memory_mib.saturating_mul(1024),
            max_aes_kdf_rounds: self.max_kdf_rounds,
            ..ArtifactLimits::default()
        }
    }
}

#[derive(clap::Subcommand, Debug, Clone)]
enum ArtifactCmd {
    /// Identify a file and describe it: image metadata (Exif, GPS, XMP, text chunks, trailing
    /// data), archive listings, KeePass headers and entries, hashes and entropy.
    ///
    /// Example, a captured vault with the password in an environment variable:
    ///   spidertron artifact inspect --input-exchange EXCHANGE_ID --kdbx-password env:VAULT_PW
    Inspect {
        #[command(flatten)]
        inputs: InputArgs,
        /// The file name to compare the content with (default: the input file's or the
        /// captured request path's last segment)
        #[arg(long)]
        filename: Option<String>,
        /// KeePass password as a value spec: env:NAME, @FILE, file:FILE (or a literal, which
        /// is then visible in the process list)
        #[arg(long, value_name = "SPEC")]
        kdbx_password: Option<String>,
        /// KeePass key file
        #[arg(long, value_name = "PATH")]
        kdbx_key_file: Option<PathBuf>,
        /// Include KeePass password values, notes and other protected fields in the output
        #[arg(long, default_value_t = false)]
        reveal_secrets: bool,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Print printable strings (like the strings tool)
    Strings {
        #[command(flatten)]
        inputs: InputArgs,
        /// Shortest string reported
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        /// Most strings printed
        #[arg(long, default_value_t = 2_000)]
        max_strings: usize,
        /// Also find UTF-16LE strings
        #[arg(long, default_value_t = false)]
        utf16: bool,
    },
    /// Take one entry out of a ZIP, tar or gzip file, or `@trailing` (bytes after an image or
    /// archive ends) or `@thumbnail` (an embedded Exif thumbnail). Nothing is written unless
    /// an output is named.
    Extract {
        #[command(flatten)]
        inputs: InputArgs,
        /// The entry name as listed by `artifact inspect`, or @trailing / @thumbnail
        #[arg(long)]
        entry: String,
        /// Write the entry to this file
        #[arg(long, value_name = "PATH", conflicts_with_all = ["output_dir", "stdout"])]
        output: Option<PathBuf>,
        /// Write the entry under this existing directory, at its own relative name; names that
        /// are absolute or contain `..` are refused
        #[arg(long, value_name = "DIR", conflicts_with = "stdout")]
        output_dir: Option<PathBuf>,
        /// Write the raw entry bytes to standard output
        #[arg(long, default_value_t = false)]
        stdout: bool,
        /// Replace an existing output file
        #[arg(long, default_value_t = false)]
        force: bool,
        #[command(flatten)]
        limits: LimitArgs,
    },
}

fn source_json(loaded: &LoadedInput) -> Value {
    match &loaded.origin {
        InputOrigin::Argument => json!({ "kind": "argument" }),
        InputOrigin::File(p) => json!({ "kind": "file", "path": p.display().to_string() }),
        InputOrigin::Stdin => json!({ "kind": "stdin" }),
        InputOrigin::Exchange { project_id, exchange_id, part, .. } => {
            json!({ "kind": "exchange", "project_id": project_id, "exchange_id": exchange_id, "part": part })
        }
    }
}

/// The file name and media type the input came with, when known.
fn hints(loaded: &LoadedInput) -> (Option<String>, Option<String>) {
    match &loaded.origin {
        InputOrigin::File(p) => (p.file_name().map(|n| n.to_string_lossy().into_owned()), None),
        InputOrigin::Exchange { part, path, content_type, .. } if part.starts_with("response") => {
            let name = path.rsplit('/').next().filter(|n| !n.is_empty()).map(str::to_string);
            let ct = (part == "response-body" && !content_type.is_empty()).then(|| content_type.clone());
            (name, ct)
        }
        _ => (None, None),
    }
}

pub(crate) async fn run_artifact(cli: &crate::Cli, args: ArtifactArgs) -> Result<()> {
    match args.cmd {
        ArtifactCmd::Inspect { inputs, filename, kdbx_password, kdbx_key_file, reveal_secrets, limits } => {
            let loaded = inputs.read(cli, None).await?;
            if kdbx_password.as_deref().is_some_and(is_literal_value) {
                eprintln!("note: the KeePass password was given literally and is visible in the process list; prefer env:NAME or @FILE");
            }
            let password = kdbx_password.as_deref().map(read_value).transpose()?;
            let key_file = kdbx_key_file.as_deref().map(read_file_bounded).transpose()?;
            let kdbx = (password.is_some() || key_file.is_some()).then_some(KdbxCredentials { password, key_file });
            let (hint_name, hint_type) = hints(&loaded);
            let options = InspectOptions {
                filename: filename.or(hint_name),
                content_type: hint_type,
                kdbx,
                reveal_secrets,
                limits: limits.limits(),
            };
            let bytes = loaded.bytes.clone();
            let report = tokio::task::spawn_blocking(move || artifact::inspect(&bytes, &options)).await?;
            let unlock_failed = report.kdbx.as_ref().is_some_and(|k| k.unlock_attempted && !k.unlocked);
            if cli.json {
                let mut value = serde_json::to_value(&report)?;
                value["source"] = source_json(&loaded);
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                print_report(&report, &source_json(&loaded));
            }
            if unlock_failed {
                std::process::exit(1);
            }
        }
        ArtifactCmd::Strings { inputs, min_len, max_strings, utf16 } => {
            let loaded = inputs.read(cli, None).await?;
            let report = artifact::extract_strings(
                &loaded.bytes,
                &StringsOptions { min_len, max_strings, utf16le: utf16, ..Default::default() },
            );
            if cli.json {
                let mut value = serde_json::to_value(&report)?;
                value["source"] = source_json(&loaded);
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                let mut out = std::io::stdout().lock();
                for s in &report.strings {
                    let tag = if s.encoding == "utf16le" { " (utf16le)" } else { "" };
                    writeln!(out, "{:>8x}{tag}: {}", s.offset, s.text.escape_debug())?;
                }
                if report.truncated {
                    eprintln!("(stopped after {} strings; raise --max-strings for more)", report.strings.len());
                }
            }
        }
        ArtifactCmd::Extract { inputs, entry, output, output_dir, stdout, force, limits } => {
            if output.is_none() && output_dir.is_none() && !stdout {
                return Err(anyhow!("name where the entry goes: --output PATH, --output-dir DIR or --stdout"));
            }
            let loaded = inputs.read(cli, None).await?;
            let limits = limits.limits();
            let bytes = loaded.bytes.clone();
            let name = entry.clone();
            let extracted = tokio::task::spawn_blocking(move || artifact::extract_entry(&bytes, &name, &limits))
                .await?
                .map_err(|e| anyhow!(e))?;
            if extracted.crc_ok == Some(false) {
                eprintln!("warning: the entry's CRC-32 does not match the archive's record");
            }
            let written = if stdout {
                let mut out = std::io::stdout().lock();
                out.write_all(&extracted.bytes)?;
                out.flush()?;
                None
            } else {
                let path = match (&output, &output_dir) {
                    (Some(p), _) => p.clone(),
                    (None, Some(dir)) => output_path_in_dir(dir, &entry)?,
                    _ => unreachable!(),
                };
                write_new_file(&path, &extracted.bytes, force)?;
                Some(path)
            };
            if !stdout {
                let summary = json!({
                    "entry": extracted.name,
                    "size": extracted.size,
                    "detected": extracted.detected,
                    "crc_ok": extracted.crc_ok,
                    "written_to": written.as_ref().map(|p| p.display().to_string()),
                    "source": source_json(&loaded),
                });
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "wrote {} bytes ({}) to {}",
                        extracted.size,
                        extracted.detected.description,
                        written.map(|p| p.display().to_string()).unwrap_or_default()
                    );
                }
            }
        }
    }
    Ok(())
}

/// The path for `entry` under `dir`. The entry name must be a plain relative path, and the
/// result must stay inside `dir` even through symbolic links already in it.
fn output_path_in_dir(dir: &Path, entry: &str) -> Result<PathBuf> {
    let parts: Vec<String> = match entry {
        "@trailing" => vec!["trailing.bin".into()],
        "@thumbnail" => vec!["thumbnail.bin".into()],
        name => artifact::safe_relative_components(name).map_err(|e| anyhow!(e))?,
    };
    let base = std::fs::canonicalize(dir).with_context(|| format!("output directory {} does not exist", dir.display()))?;
    let mut path = base.clone();
    for p in &parts {
        path.push(p);
    }
    let parent = path.parent().ok_or_else(|| anyhow!("bad output path"))?.to_path_buf();
    std::fs::create_dir_all(&parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let real_parent = std::fs::canonicalize(&parent)?;
    if !real_parent.starts_with(&base) {
        return Err(anyhow!("refusing to write outside {}: {} resolves elsewhere", base.display(), parent.display()));
    }
    Ok(real_parent.join(path.file_name().ok_or_else(|| anyhow!("bad output path"))?))
}

fn write_new_file(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow!("{} already exists; pass --force to replace it", path.display())
        } else {
            anyhow!("cannot write {}: {e}", path.display())
        }
    })?;
    file.write_all(bytes)?;
    Ok(())
}

fn print_report(r: &ArtifactReport, source: &Value) {
    println!("type:     {} ({}, {})", r.detected.kind, r.detected.description, r.detected.mime);
    println!("size:     {} bytes  entropy {:.3} bits/byte", r.size, r.entropy_bits_per_byte);
    if let Some(id) = source.get("exchange_id").and_then(Value::as_str) {
        println!("source:   exchange {id} ({})", source.get("part").and_then(Value::as_str).unwrap_or(""));
    }
    println!("sha256:   {}", r.hashes.sha256);
    println!("sha1:     {}", r.hashes.sha1);
    println!("md5:      {}", r.hashes.md5);
    if let Some(img) = &r.image {
        let dims = match (img.width, img.height) {
            (Some(w), Some(h)) => format!("{w}x{h}"),
            _ => "unknown size".into(),
        };
        println!("image:    {} {dims}{}", img.format, img.color.as_deref().map(|c| format!(" {c}")).unwrap_or_default());
        if let Some(m) = &img.modified {
            println!("  modified: {m}");
        }
        for t in &img.text {
            println!("  text [{}{}]: {}", t.source, t.key.as_deref().map(|k| format!(" {k}")).unwrap_or_default(), t.value.escape_debug());
        }
        for e in &img.exif {
            println!("  exif ({}): {} tags", e.source, e.tags.len());
            for (k, v) in &e.summary {
                println!("    {k}: {}", v.escape_debug());
            }
            if let Some(g) = &e.gps {
                if let Some(c) = &g.coordinates {
                    println!("    GPS: {c}{}", g.altitude_m.map(|a| format!("  altitude {a} m")).unwrap_or_default());
                }
                if let Some(t) = &g.timestamp_utc {
                    println!("    GPS time: {t}");
                }
            }
        }
        if let Some(x) = &img.xmp {
            println!("  xmp ({}, {} bytes)", x.source, x.length);
            for (k, v) in &x.properties {
                println!("    {k}: {}", v.escape_debug());
            }
        }
        for t in &img.thumbnails {
            println!("  thumbnail: {} ({} bytes{})", t.source, t.length, t.offset.map(|o| format!(" at {o}; extract with --entry @thumbnail")).unwrap_or_default());
        }
        if let Some(t) = &img.trailing_data {
            println!("  trailing data: {} bytes at offset {} ({}); extract with --entry @trailing", t.length, t.offset, t.detected.description);
            println!("    starts: {}", t.preview_text);
        }
        for w in &img.warnings {
            println!("  ! {w}");
        }
    }
    if let Some(a) = &r.archive {
        println!(
            "archive:  {}{} with {} entries, {} bytes uncompressed{}",
            a.format,
            a.subtype.map(|s| format!(" ({s})")).unwrap_or_default(),
            a.entry_count,
            a.total_uncompressed,
            a.compression_ratio.map(|c| format!(", ratio {c}:1")).unwrap_or_default()
        );
        if let Some(c) = &a.comment {
            println!("  comment: {}", c.escape_debug());
        }
        if let Some(g) = &a.gzip {
            println!(
                "  gzip: name {} modified {} os {} inner {}",
                g.original_name.as_deref().unwrap_or("(none)"),
                g.modified.as_deref().unwrap_or("(none)"),
                g.os,
                g.inner_description
            );
        }
        for e in &a.entries {
            let mut flags = Vec::new();
            if e.is_dir {
                flags.push("dir".to_string());
            }
            if e.encrypted {
                flags.push("encrypted".into());
            }
            if let Some(t) = &e.link_target {
                flags.push(format!("link -> {t}"));
            }
            if let Some(d) = e.detected {
                flags.push(d.to_string());
            }
            if e.nested_archive {
                flags.push("nested archive".into());
            }
            if let Some(u) = e.unsafe_name {
                flags.push(format!("UNSAFE: {u}"));
            }
            println!("  {:>10}  {}  {}", e.size, e.name.escape_debug(), flags.join(", "));
        }
        if a.entries_truncated {
            println!("  ... ({} more)", a.entry_count.saturating_sub(a.entries.len() as u64));
        }
        if let Some(t) = &a.trailing_data {
            println!("  trailing data: {} bytes at offset {}; extract with --entry @trailing", t.length, t.offset);
        }
        for w in &a.warnings {
            println!("  ! {w}");
        }
    }
    if let Some(k) = &r.kdbx {
        println!("keepass:  {}{}", k.format, k.cipher.as_deref().map(|c| format!(", cipher {c}")).unwrap_or_default());
        if let Some(kdf) = &k.kdf {
            let mut parts = vec![kdf.name.clone()];
            if let Some(r) = kdf.rounds {
                parts.push(format!("{r} rounds"));
            }
            if let Some(m) = kdf.memory_kib {
                parts.push(format!("{} KiB memory", m));
            }
            if let Some(i) = kdf.iterations {
                parts.push(format!("{i} iterations"));
            }
            if let Some(p) = kdf.parallelism {
                parts.push(format!("parallelism {p}"));
            }
            println!("  kdf: {}", parts.join(", "));
        }
        if let Some(c) = &k.compression {
            println!("  compression: {c}");
        }
        if let Some(db) = &k.database {
            println!("  unlocked: {} groups, {} entries{}", db.groups.len(), db.entries.len(), if db.secrets_revealed { " (secrets revealed)" } else { "" });
            for e in &db.entries {
                println!("  - [{}] {}", e.group, e.title);
                if !e.username.is_empty() {
                    println!("      username: {}", e.username);
                }
                if !e.url.is_empty() {
                    println!("      url:      {}", e.url);
                }
                match (&e.password, e.password_present) {
                    (Some(p), _) => println!("      password: {p}"),
                    (None, true) => println!("      password: ******** (use --reveal-secrets)"),
                    _ => {}
                }
                match (&e.notes, e.notes_present) {
                    (Some(n), _) => println!("      notes:    {}", n.escape_debug()),
                    (None, true) => println!("      notes:    (present)"),
                    _ => {}
                }
                for f in &e.custom_fields {
                    println!("      {}: {}", f.name, f.value.as_deref().unwrap_or("********"));
                }
                if !e.attachments.is_empty() {
                    println!("      attachments: {}", e.attachments.join(", "));
                }
            }
        } else if !k.unlock_attempted {
            println!("  locked (pass --kdbx-password and/or --kdbx-key-file to list entries)");
        }
        if let Some(e) = &k.error {
            println!("  ! {e}");
        }
    }
    if !r.embedded_signatures.is_empty() {
        println!("embedded signatures:");
        for s in &r.embedded_signatures {
            println!("  {:>10}  {}", s.offset, s.description);
        }
    }
    for w in &r.warnings {
        println!("! {w}");
    }
}
