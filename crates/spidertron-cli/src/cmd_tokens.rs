//! `spidertron jwt` and `spidertron totp`. Both run locally and need no daemon.
//!
//! Tokens, keys and seeds are given as value specs (`@FILE`, `file:FILE`, `env:NAME`, `hex:..`,
//! `base64:..`, `text:..` or a literal), so a secret never has to appear in process arguments.

use crate::input::{read_value, read_value_text};
use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use spidertron_core::jwt_forge::{self, ForgeRequest, JwtEdit, JwtPart, SignMode};
use spidertron_core::totp;

const VALUE_HELP: &str = "A value spec: @FILE (one trailing line ending dropped), file:FILE (exact bytes), env:NAME, hex:.., base64:.., text:.. or a literal";

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct JwtArgs {
    #[command(subcommand)]
    cmd: JwtCmd,
}

#[derive(clap::Subcommand, Debug, Clone)]
enum JwtCmd {
    /// Show a token's header and payload
    Decode {
        #[arg(help = VALUE_HELP)]
        token: String,
    },
    /// Edit claims and re-sign. Prints only the new token on stdout (notes go to stderr).
    ///
    /// Example, the key-confusion test with the exact bytes of a public key file:
    ///   spidertron jwt forge env:TOKEN --alg HS256 --key file:public.pem --set role=admin
    Forge {
        #[arg(help = VALUE_HELP)]
        token: String,
        /// none (spell it as the target should see it, e.g. NoNe), HS256/384/512, RS256/384/512,
        /// PS256/384/512, ES256, ES384, EdDSA, or keep (keep the old signature bytes)
        #[arg(long)]
        alg: String,
        /// Signing key: HMAC secret bytes, or a private key (PKCS#8 or PKCS#1, PEM or DER).
        /// file: keeps the exact bytes; @ drops one trailing line ending, which changes an HMAC key.
        #[arg(long)]
        key: Option<String>,
        /// Set a payload value: path=value, value parsed as JSON when it is JSON (role=admin, n=1, roles[1]="x", user.id=7)
        #[arg(long = "set", value_name = "PATH=VALUE")]
        set: Vec<String>,
        /// Remove a payload member
        #[arg(long = "unset", value_name = "PATH")]
        unset: Vec<String>,
        /// Set a header value (kid=..., jku=...)
        #[arg(long = "header-set", value_name = "PATH=VALUE")]
        header_set: Vec<String>,
        /// Replace the whole header with this JSON (value spec)
        #[arg(long)]
        header_json: Option<String>,
        /// Replace the whole payload with this text (value spec)
        #[arg(long)]
        payload_json: Option<String>,
        /// Keep the header's alg instead of setting it to --alg
        #[arg(long, default_value_t = false)]
        keep_alg: bool,
    },
    /// Forge the Bearer JWT in a captured request and send it to Replay in the same project.
    /// Prints only source/replay exchange IDs and status; the token and key stay out of output.
    ForgeReplay(Box<JwtForgeReplayArgs>),
    /// Save one RSA private key from a captured response as a redacted project secret.
    ImportKey {
        source_exchange_id: String,
        #[arg(long)]
        name: String,
    },
    /// Check a token's signature with a secret or a public or private key
    Verify {
        #[arg(help = VALUE_HELP)]
        token: String,
        #[arg(long, help = VALUE_HELP)]
        key: String,
    },
}

#[derive(clap::Args, Debug, Clone)]
struct JwtForgeReplayArgs {
    /// ID of a complete captured HTTP/1.1 request with one Authorization: Bearer JWT header
    source_exchange_id: String,
    /// Signing mode: none, HS256/384/512, RS/PS 256/384/512, ES256/384, EdDSA, or keep
    #[arg(long)]
    alg: String,
    /// Signing key value spec. file: keeps exact bytes; @ drops one final line ending.
    #[arg(long, help = VALUE_HELP)]
    key: Option<String>,
    /// Name of a captured RSA private key saved in this project.
    #[arg(long, conflicts_with = "key")]
    key_name: Option<String>,
    /// Set a payload value (path=value)
    #[arg(long = "set", value_name = "PATH=VALUE")]
    set: Vec<String>,
    /// Remove a payload member
    #[arg(long = "unset", value_name = "PATH")]
    unset: Vec<String>,
    /// Set a header value (path=value)
    #[arg(long = "header-set", value_name = "PATH=VALUE")]
    header_set: Vec<String>,
    /// Replace the entire header with JSON from a value spec
    #[arg(long)]
    header_json: Option<String>,
    /// Replace the entire payload with text from a value spec
    #[arg(long)]
    payload_json: Option<String>,
    /// Preserve the captured alg header when selecting a signing mode
    #[arg(long, default_value_t = false)]
    keep_alg: bool,
}

async fn forge_replay(cli: &crate::Cli, args: JwtForgeReplayArgs) -> Result<()> {
    if args.key.as_deref().is_some_and(crate::input::is_literal_value) {
        eprintln!("note: the key was given literally and is visible in the process list; prefer env:NAME or file:PATH");
    }
    let key_base64 = args.key.as_deref().map(read_value).transpose()?.map(|key| STANDARD.encode(key));
    let client = crate::ApiClient::new(cli)?;
    let pid = client.resolve_project_id(&cli.project).await?;
    let result = client.request_json(
        "POST",
        &format!("/api/projects/{pid}/replay/jwt"),
        Some(serde_json::json!({
            "source_exchange_id": args.source_exchange_id,
            "alg": args.alg,
            "key_base64": key_base64,
            "key_name": args.key_name,
            "set": args.set,
            "unset": args.unset,
            "header_set": args.header_set,
            "header_json": args.header_json.as_deref().map(read_value_text).transpose()?,
            "payload_json": args.payload_json.as_deref().map(read_value_text).transpose()?,
            "keep_alg": args.keep_alg,
        })),
    ).await?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "source {} -> replay {} (status {})",
            result["source_exchange_id"].as_str().unwrap_or("?"),
            result["replay_exchange_id"].as_str().unwrap_or("?"),
            result["status_code"].as_u64().map(|n| n.to_string()).unwrap_or_else(|| "no response".into()),
        );
    }
    Ok(())
}

pub(crate) async fn run_jwt(cli: &crate::Cli, args: JwtArgs) -> Result<()> {
    match args.cmd {
        JwtCmd::Decode { token } => {
            let decoded = jwt_forge::decode(read_value_text(&token)?.trim()).map_err(|e| anyhow!(e))?;
            println!("{}", serde_json::to_string_pretty(&decoded)?);
        }
        JwtCmd::Forge { token, alg, key, set, unset, header_set, header_json, payload_json, keep_alg } => {
            if key.as_deref().is_some_and(crate::input::is_literal_value) {
                eprintln!("note: the key was given literally and is visible in the process list; prefer env:NAME or file:PATH");
            }
            let key = key.as_deref().map(read_value).transpose()?;
            let mode = SignMode::from_alg(&alg, key).map_err(|e| anyhow!(e))?;
            let mut edits = Vec::new();
            for spec in &header_set {
                edits.push(JwtEdit::parse_set(JwtPart::Header, spec).map_err(|e| anyhow!(e))?);
            }
            for spec in &set {
                edits.push(JwtEdit::parse_set(JwtPart::Payload, spec).map_err(|e| anyhow!(e))?);
            }
            for path in unset {
                edits.push(JwtEdit::Delete { part: JwtPart::Payload, path });
            }
            let request = ForgeRequest {
                token: read_value_text(&token)?.trim().to_string(),
                header_json: header_json.as_deref().map(read_value_text).transpose()?,
                payload_json: payload_json.as_deref().map(read_value_text).transpose()?,
                edits,
                keep_alg,
            };
            let result = jwt_forge::forge(&request, &mode).map_err(|e| anyhow!(e))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                eprintln!(
                    "alg {}; header {}; payload {}",
                    result.alg.as_deref().unwrap_or("kept"),
                    if result.header_changed { "rebuilt" } else { "unchanged" },
                    if result.payload_changed { "rebuilt" } else { "unchanged" }
                );
                println!("{}", result.token);
            }
        }
        JwtCmd::ForgeReplay(args) => forge_replay(cli, *args).await?,
        JwtCmd::ImportKey { source_exchange_id, name } => {
            let client = crate::ApiClient::new(cli)?;
            let pid = client.resolve_project_id(&cli.project).await?;
            let result = client.request_json("POST", &format!("/api/projects/{pid}/replay/jwt/keys/import"),
                Some(serde_json::json!({ "source_exchange_id": source_exchange_id, "name": name }))).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("saved RSA signing key {} from exchange {}", result["name"].as_str().unwrap_or("?"), result["source_exchange_id"].as_str().unwrap_or("?"));
            }
        }
        JwtCmd::Verify { token, key } => {
            let result = jwt_forge::verify(read_value_text(&token)?.trim(), &read_value(&key)?).map_err(|e| anyhow!(e))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("{}: {}", if result.valid { "valid" } else { "INVALID" }, result.reason);
            }
            if !result.valid {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct TotpArgs {
    /// The seed: Base32 or an otpauth://totp/ URI, as a value spec (env:NAME, @FILE, ...)
    seed: String,
    /// Digits (6 to 10); overrides the URI
    #[arg(long)]
    digits: Option<u32>,
    /// Time step in seconds; overrides the URI
    #[arg(long)]
    period: Option<u64>,
    /// sha1, sha256 or sha512; overrides the URI
    #[arg(long)]
    algorithm: Option<String>,
    /// Unix time to compute the code for (default: now)
    #[arg(long)]
    time: Option<u64>,
    /// Shift by whole time steps (-1 for the previous code)
    #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
    step_offset: i64,
}

pub(crate) async fn run_totp(cli: &crate::Cli, args: TotpArgs) -> Result<()> {
    let mut config = totp::config_from_seed(&read_value_text(&args.seed)?).map_err(|e| anyhow!(e))?;
    if let Some(digits) = args.digits {
        config.digits = digits;
    }
    if let Some(period) = args.period {
        config.period = period;
    }
    if let Some(alg) = &args.algorithm {
        config.algorithm = totp::OtpAlgorithm::parse(alg).map_err(|e| anyhow!(e))?;
    }
    let time = args.time.unwrap_or_else(totp::unix_now);
    let code = config.totp_at(time, args.step_offset).map_err(|e| anyhow!(e))?;
    let remaining = config.seconds_remaining(time);
    if cli.json {
        println!("{}", serde_json::json!({ "code": code, "valid_for_secs": remaining, "digits": config.digits, "period": config.period, "algorithm": config.algorithm }));
    } else {
        println!("{code}");
        eprintln!("valid for {remaining} more seconds");
    }
    Ok(())
}
