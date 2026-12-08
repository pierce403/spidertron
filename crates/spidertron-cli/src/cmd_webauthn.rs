//! `spidertron webauthn`: build or decode WebAuthn registration and assertion responses
//! offline, for testing a relying party's verification.
//!
//! `register` always generates a new random credential ID, and uses a newly generated P-256
//! key unless `--key-file` supplies one; `assert` signs with a key you hold. Output is the
//! `PublicKeyCredential.toJSON()` shape with base64url fields. Nothing here contacts the
//! daemon or any server.

use crate::input::read_file_bounded;
use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use spidertron_core::webauthn::{
    b64url, build_assertion, build_registration, decode_b64_any, parse_attestation_object, parse_authenticator_data,
    random_bytes, AssertionInput, P256Key, RegistrationInput,
};
use std::path::PathBuf;

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct WebauthnArgs {
    #[command(subcommand)]
    command: WebauthnCommand,
}

#[derive(clap::Args, Debug, Clone)]
struct Common {
    /// Relying party ID (a registrable domain such as example.test)
    #[arg(long)]
    rp_id: String,
    /// Origin placed in clientDataJSON, such as https://example.test
    #[arg(long)]
    origin: String,
    /// Challenge from the relying party (base64url or base64); random when omitted
    #[arg(long)]
    challenge: Option<String>,
    /// Signature counter placed in authenticatorData
    #[arg(long, default_value_t = 0)]
    sign_count: u32,
    /// Leave the user-verified (UV) flag clear
    #[arg(long, default_value_t = false)]
    user_not_verified: bool,
    /// Leave the user-present (UP) flag clear
    #[arg(long, default_value_t = false)]
    user_not_present: bool,
    /// Mark clientDataJSON crossOrigin true
    #[arg(long, default_value_t = false)]
    cross_origin: bool,
    /// topOrigin for a cross-origin ceremony
    #[arg(long)]
    top_origin: Option<String>,
}

#[derive(clap::Subcommand, Debug, Clone)]
enum WebauthnCommand {
    /// Build a registration ("none" attestation) for a new credential
    Register {
        #[command(flatten)]
        common: Common,
        /// PKCS#8 P-256 private key (PEM, DER or base64); a new key is generated when omitted
        #[arg(long, value_name = "PATH")]
        key_file: Option<PathBuf>,
        /// Write the credential's private key here as PEM (otherwise it is printed in the output)
        #[arg(long, value_name = "PATH")]
        key_out: Option<PathBuf>,
        /// AAGUID as 32 hex digits (default all zero)
        #[arg(long)]
        aaguid: Option<String>,
    },
    /// Build an assertion for a credential whose private key you hold
    Assert {
        #[command(flatten)]
        common: Common,
        /// PKCS#8 P-256 private key (PEM, DER or base64)
        #[arg(long, value_name = "PATH")]
        key_file: PathBuf,
        /// Credential ID (base64url) from your registration
        #[arg(long)]
        credential_id: String,
        /// User handle (base64url) to include
        #[arg(long)]
        user_handle: Option<String>,
        /// Emit a DER-shaped ECDSA signature that does not verify, to test that the relying
        /// party rejects it
        #[arg(long, default_value_t = false)]
        malformed_signature: bool,
    },
    /// Decode an attestationObject, authenticatorData or clientDataJSON (base64url or base64)
    Decode {
        #[arg(long, conflicts_with_all = ["authenticator_data", "client_data_json"])]
        attestation_object: Option<String>,
        #[arg(long, conflicts_with = "client_data_json")]
        authenticator_data: Option<String>,
        #[arg(long)]
        client_data_json: Option<String>,
    },
}

fn challenge(text: &Option<String>) -> Result<Vec<u8>> {
    match text {
        Some(t) => decode_b64_any(t.trim()).map_err(|_| anyhow!("--challenge is not base64url or base64")),
        None => random_bytes(32).map_err(|e| anyhow!(e)),
    }
}

fn load_key(path: &PathBuf) -> Result<P256Key> {
    P256Key::from_any(&read_file_bounded(path)?).map_err(|e| anyhow!("{}: {e}", path.display()))
}

fn pem(pkcs8: &[u8]) -> String {
    let body = STANDARD.encode(pkcs8);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
    format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"))
}

fn write_private(path: &PathBuf, text: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| anyhow!("cannot create {} (it must not exist yet): {e}", path.display()))?;
    file.write_all(text.as_bytes())?;
    Ok(())
}

pub(crate) async fn run_webauthn(cli: &crate::Cli, args: WebauthnArgs) -> Result<()> {
    let value: Value = match args.command {
        WebauthnCommand::Register { common, key_file, key_out, aaguid } => {
            let generated = key_file.is_none();
            let key = match &key_file {
                Some(path) => load_key(path)?,
                None => P256Key::generate().map_err(|e| anyhow!(e))?,
            };
            let mut aaguid_bytes = [0u8; 16];
            if let Some(hex_text) = aaguid {
                let raw = hex::decode(hex_text.replace('-', "")).map_err(|_| anyhow!("--aaguid must be 32 hex digits"))?;
                aaguid_bytes = raw.try_into().map_err(|_| anyhow!("--aaguid must be 32 hex digits"))?;
            }
            let challenge = challenge(&common.challenge)?;
            let credential = build_registration(&key, &RegistrationInput {
                rp_id: &common.rp_id, origin: &common.origin, challenge: &challenge,
                user_verified: !common.user_not_verified, user_present: !common.user_not_present,
                sign_count: common.sign_count, aaguid: aaguid_bytes,
                cross_origin: common.cross_origin, top_origin: common.top_origin.as_deref(),
            }).map_err(|e| anyhow!(e))?;
            let mut out = json!({"credential": credential, "challenge": b64url(&challenge), "rp_id": common.rp_id});
            match &key_out {
                Some(path) => {
                    write_private(path, &pem(key.pkcs8()))?;
                    out["key_file"] = json!(path.display().to_string());
                }
                None if generated => out["private_key_pkcs8"] = json!(b64url(key.pkcs8())),
                None => {}
            }
            out
        }
        WebauthnCommand::Assert { common, key_file, credential_id, user_handle, malformed_signature } => {
            let key = load_key(&key_file)?;
            let credential_id = decode_b64_any(credential_id.trim()).map_err(|_| anyhow!("--credential-id is not base64url"))?;
            let user_handle = user_handle.map(|h| decode_b64_any(h.trim())).transpose().map_err(|_| anyhow!("--user-handle is not base64url"))?;
            let challenge = challenge(&common.challenge)?;
            let assertion = build_assertion(&key, &AssertionInput {
                rp_id: &common.rp_id, origin: &common.origin, challenge: &challenge, credential_id: &credential_id,
                user_handle: user_handle.as_deref(), user_verified: !common.user_not_verified, user_present: !common.user_not_present,
                sign_count: common.sign_count, cross_origin: common.cross_origin, top_origin: common.top_origin.as_deref(),
                malformed_signature,
            }).map_err(|e| anyhow!(e))?;
            json!({"credential": assertion, "challenge": b64url(&challenge), "malformed_signature": malformed_signature})
        }
        WebauthnCommand::Decode { attestation_object, authenticator_data, client_data_json } => {
            let decode = |t: &str, what: &str| decode_b64_any(t.trim()).map_err(|_| anyhow!("{what} is not base64url or base64"));
            if let Some(text) = attestation_object {
                let (fmt, auth, _) = parse_attestation_object(&decode(&text, "--attestation-object")?).map_err(|e| anyhow!(e))?;
                json!({"fmt": fmt, "authenticator_data": auth})
            } else if let Some(text) = authenticator_data {
                json!({"authenticator_data": parse_authenticator_data(&decode(&text, "--authenticator-data")?).map_err(|e| anyhow!(e))?})
            } else if let Some(text) = client_data_json {
                let raw = decode(&text, "--client-data-json")?;
                let parsed: Value = serde_json::from_slice(&raw).map_err(|e| anyhow!("clientDataJSON is not JSON: {e}"))?;
                json!({"client_data": parsed, "raw": String::from_utf8_lossy(&raw)})
            } else {
                return Err(anyhow!("give --attestation-object, --authenticator-data or --client-data-json"));
            }
        }
    };
    crate::print_output(cli.json, &value);
    Ok(())
}
