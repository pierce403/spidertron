//! How commands read their bytes (an argument, a file, standard input or a captured exchange)
//! and how they take values that may be secret without putting them on the command line.

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_request, parse_raw_response};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The largest input a local tool command reads into memory.
pub(crate) const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Input flags shared by the tool commands. Flatten it into a command's arguments with
/// `#[command(flatten)]` and call [`InputArgs::read`].
#[derive(clap::Args, Debug, Clone, Default)]
pub(crate) struct InputArgs {
    /// Read the input bytes from this file (binary safe)
    #[arg(long, value_name = "PATH")]
    pub input_file: Option<PathBuf>,

    /// Read the input bytes from standard input (binary safe)
    #[arg(long, default_value_t = false)]
    pub stdin: bool,

    /// Use a captured exchange as the input; this asks the daemon for it
    #[arg(long, value_name = "EXCHANGE_ID")]
    pub input_exchange: Option<String>,

    /// With --input-exchange: response-body, request-body, response or request. The body
    /// parts have transfer and content codings removed; the others are the raw message
    #[arg(long, value_name = "PART", default_value = "response-body")]
    pub exchange_part: String,
}

/// Where a command's input came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InputOrigin {
    Argument,
    File(PathBuf),
    Stdin,
    /// `path` and `content_type` come from the exchange summary (the request path and the
    /// response media type).
    Exchange { project_id: String, exchange_id: String, part: String, path: String, content_type: String },
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedInput {
    pub bytes: Vec<u8>,
    pub origin: InputOrigin,
}

impl InputArgs {
    /// Read the input. `argument` is the command's positional input, if it has one. Exactly
    /// one source must be given.
    pub(crate) async fn read(&self, cli: &crate::Cli, argument: Option<&str>) -> Result<LoadedInput> {
        let sources = [
            argument.is_some(),
            self.input_file.is_some(),
            self.stdin,
            self.input_exchange.is_some(),
        ]
        .iter()
        .filter(|set| **set)
        .count();
        if sources == 0 {
            return Err(anyhow!(
                "no input: pass the input itself, or use --input-file, --stdin or --input-exchange"
            ));
        }
        if sources > 1 {
            return Err(anyhow!(
                "more than one input: use only one of the argument, --input-file, --stdin and --input-exchange"
            ));
        }
        if let Some(text) = argument {
            return Ok(LoadedInput { bytes: text.as_bytes().to_vec(), origin: InputOrigin::Argument });
        }
        if let Some(path) = &self.input_file {
            return Ok(LoadedInput { bytes: read_file_bounded(path)?, origin: InputOrigin::File(path.clone()) });
        }
        if self.stdin {
            return Ok(LoadedInput { bytes: read_stdin_bounded()?, origin: InputOrigin::Stdin });
        }
        let exchange_id = self.input_exchange.clone().unwrap_or_default();
        let part = normalize_exchange_part(&self.exchange_part)?;
        let client = crate::ApiClient::new(cli)?;
        let project_id = client.resolve_project_id(&cli.project).await?;
        let detail = client
            .request_json(
                "GET",
                &format!("/api/projects/{project_id}/exchanges/{}", crate::urlencode(&exchange_id)),
                None,
            )
            .await?;
        let bytes = exchange_part_bytes(&detail, part)?;
        let summary_text = |key: &str| {
            detail.pointer(&format!("/summary/{key}")).and_then(|v| v.as_str()).unwrap_or_default().to_string()
        };
        Ok(LoadedInput {
            bytes,
            origin: InputOrigin::Exchange {
                project_id,
                exchange_id,
                part: part.to_string(),
                path: summary_text("path"),
                content_type: summary_text("content_type"),
            },
        })
    }
}

fn normalize_exchange_part(part: &str) -> Result<&'static str> {
    match part.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "response-body" => Ok("response-body"),
        "request-body" => Ok("request-body"),
        "response" => Ok("response"),
        "request" => Ok("request"),
        other => Err(anyhow!(
            "unknown --exchange-part '{other}'; expected response-body, request-body, response or request"
        )),
    }
}

/// Take one part out of the JSON the daemon returns for an exchange.
pub(crate) fn exchange_part_bytes(detail: &serde_json::Value, part: &str) -> Result<Vec<u8>> {
    let field = if part.starts_with("response") { "resp_raw_base64" } else { "req_raw_base64" };
    let encoded = detail
        .get(field)
        .and_then(|value| value.as_str())
        .ok_or_else(|| anyhow!("the daemon's answer has no {field}"))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .with_context(|| format!("{field} is not base64"))?;
    if part == "response" || part == "request" {
        return Ok(raw);
    }
    let offset = find_header_end(&raw).map(|(_, offset, _)| offset).unwrap_or(raw.len());
    let headers = if part == "response-body" {
        parse_raw_response(&raw).map(|parsed| parsed.headers).ok()
    } else {
        parse_raw_request(&raw).map(|parsed| parsed.headers).ok()
    };
    Ok(match headers {
        Some(headers) => decoded_body_view(&raw, &headers, offset),
        None => raw[offset..].to_vec(),
    })
}

pub(crate) fn read_file_bounded(path: &Path) -> Result<Vec<u8>> {
    let size = std::fs::metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .len();
    if size > MAX_INPUT_BYTES {
        return Err(anyhow!(
            "{} is {size} bytes; the limit is {MAX_INPUT_BYTES}",
            path.display()
        ));
    }
    std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))
}

fn read_stdin_bounded() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read standard input")?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(anyhow!("standard input is larger than {MAX_INPUT_BYTES} bytes"));
    }
    Ok(bytes)
}

/// Read a value that may be secret (a key, a seed, a password) so that it need not appear in
/// the process arguments, where other local users and shell history can see it.
///
/// - `@PATH` reads the file and drops one trailing line ending
/// - `file:PATH` reads the file exactly
/// - `env:NAME` reads the environment variable
/// - `hex:...` and `base64:...` decode the rest (base64 may be standard or URL-safe, padded or not)
/// - `text:...` is the rest, literally
/// - anything else is the literal text, which then is visible in the process arguments
pub(crate) fn read_value(spec: &str) -> Result<Vec<u8>> {
    if let Some(path) = spec.strip_prefix('@') {
        let mut bytes = read_file_bounded(Path::new(path))?;
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        return Ok(bytes);
    }
    if let Some(path) = spec.strip_prefix("file:") {
        return read_file_bounded(Path::new(path));
    }
    if let Some(name) = spec.strip_prefix("env:") {
        return std::env::var_os(name)
            .map(|value| value.into_encoded_bytes())
            .ok_or_else(|| anyhow!("environment variable {name} is not set"));
    }
    if let Some(digits) = spec.strip_prefix("hex:") {
        let compact: String = digits.chars().filter(|c| !c.is_ascii_whitespace() && *c != ':').collect();
        return hex::decode(&compact).map_err(|e| anyhow!("hex: value is not hexadecimal: {e}"));
    }
    if let Some(encoded) = spec.strip_prefix("base64:") {
        return decode_base64_any(encoded).ok_or_else(|| anyhow!("base64: value is not base64"));
    }
    if let Some(text) = spec.strip_prefix("text:") {
        return Ok(text.as_bytes().to_vec());
    }
    Ok(spec.as_bytes().to_vec())
}

/// [`read_value`] for a value that must be text.
pub(crate) fn read_value_text(spec: &str) -> Result<String> {
    String::from_utf8(read_value(spec)?).map_err(|_| anyhow!("the value is not UTF-8 text"))
}

/// True when [`read_value`] would take `spec` literally, so the value sits in the process
/// arguments. Commands use this to warn before using a literal as a key or a password.
pub(crate) fn is_literal_value(spec: &str) -> bool {
    !(spec.starts_with('@')
        || spec.starts_with("file:")
        || spec.starts_with("env:")
        || spec.starts_with("hex:")
        || spec.starts_with("base64:"))
}

/// Decode standard or URL-safe base64, with or without padding.
pub(crate) fn decode_base64_any(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let trimmed = compact.trim_end_matches('=');
    let normalized: String = trimmed
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    base64::engine::general_purpose::STANDARD_NO_PAD.decode(normalized).ok()
}

/// Write a command's result: to `output_file` when given, otherwise to standard output as is.
pub(crate) fn write_output_bytes(output_file: Option<&Path>, bytes: &[u8]) -> Result<()> {
    match output_file {
        Some(path) => std::fs::write(path, bytes).with_context(|| format!("cannot write {}", path.display())),
        None => {
            let mut out = std::io::stdout().lock();
            out.write_all(bytes)?;
            out.flush()?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_come_from_files_environment_and_encodings() {
        let dir = std::env::temp_dir().join(format!("spidertron-input-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.txt");
        std::fs::write(&path, b"s3cret\r\n").unwrap();
        let at = format!("@{}", path.display());
        let exact = format!("file:{}", path.display());
        assert_eq!(read_value(&at).unwrap(), b"s3cret");
        assert_eq!(read_value(&exact).unwrap(), b"s3cret\r\n");
        std::fs::write(&path, b"two\n\n").unwrap();
        assert_eq!(read_value(&at).unwrap(), b"two\n", "only one line ending is dropped");
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(read_value("hex:00 ff:10").unwrap(), vec![0x00, 0xff, 0x10]);
        assert!(read_value("hex:0g").is_err());
        assert_eq!(read_value("base64:AP8Q").unwrap(), vec![0x00, 0xff, 0x10]);
        assert_eq!(read_value("base64:_-8=").unwrap(), vec![0xff, 0xef]);
        assert_eq!(read_value("base64:/+8").unwrap(), vec![0xff, 0xef]);
        assert!(read_value("base64:!!").is_err());
        assert_eq!(read_value("text:@not-a-file").unwrap(), b"@not-a-file");
        assert_eq!(read_value("plain").unwrap(), b"plain");
        assert!(read_value("env:SPIDERTRON_TEST_SURELY_UNSET_VARIABLE").is_err());
        assert!(read_value("@/nonexistent/spidertron/secret").is_err());

        assert!(is_literal_value("plain"));
        assert!(is_literal_value("text:abc"));
        assert!(!is_literal_value("env:NAME"));
        assert!(!is_literal_value("@file"));
    }

    #[test]
    fn exchange_parts_separate_raw_messages_from_decoded_bodies() {
        let request = b"POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\n\x00\xff\x01";
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\n\xfe\xff\r\n0\r\n\r\n";
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let detail = serde_json::json!({
            "req_raw_base64": encode(request),
            "resp_raw_base64": encode(response),
        });
        assert_eq!(exchange_part_bytes(&detail, "request").unwrap(), request);
        assert_eq!(exchange_part_bytes(&detail, "response").unwrap(), response);
        assert_eq!(exchange_part_bytes(&detail, "request-body").unwrap(), b"\x00\xff\x01");
        assert_eq!(exchange_part_bytes(&detail, "response-body").unwrap(), b"abc\xfe\xff");
        assert!(exchange_part_bytes(&serde_json::json!({}), "response").is_err());
        assert!(normalize_exchange_part("response_body").is_ok());
        assert!(normalize_exchange_part("headers").is_err());
    }
}
