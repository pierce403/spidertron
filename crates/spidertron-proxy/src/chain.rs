use crate::wire::read_raw_http_response;
use anyhow::{anyhow, bail, Context, Result};
use k256::ecdsa::SigningKey;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use spidertron_core::http::{
    decoded_body_view, find_header_end, parse_raw_response, split_host_port,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const LOCAL_CHAINS: &[u64] = &[1337, 31337];
const RECOGNIZED_TESTNETS: &[u64] = &[11155111, 560048]; // Sepolia, Hoodi
const MAX_RPC_WIRE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TRANSACTION_BYTES: usize = 128 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(test))]
const IO_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const IO_TIMEOUT: Duration = Duration::from_millis(250);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_CHAIN_OPERATIONS: usize = 8;
static CHAIN_OPERATION_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct ChainRequest {
    /// Exact JSON-RPC endpoint in the approved chain scope (http or https)
    pub rpc_url: String,
    /// Expected numeric chain ID; the RPC is rejected if eth_chainId differs
    pub chain_id: u64,
    /// Permit a recognized public testnet. Mainnet chain IDs remain forbidden.
    pub allow_testnet: bool,
    pub command: ChainCommand,
}

#[derive(Debug, Clone)]
pub enum ChainCommand {
    /// Read native balance, transaction count, and deployed code for an address
    State { address: String, block: String },
    /// Read contract bytecode and optionally one storage slot
    Contract {
        address: String,
        storage_slot: Option<String>,
        block: String,
    },
    /// Make a read-only eth_call with exact calldata
    Call {
        to: String,
        data: String,
        from: Option<String>,
        block: String,
    },
    /// Submit an already-signed raw transaction to a local chain or recognized testnet
    SendRaw {
        /// Hex-encoded signed transaction. Spidertron never reads or stores a private key.
        signed_tx: String,
        /// Confirm this transaction uses only a disposable wallet and disposable test funds
        disposable_wallet: bool,
    },
    /// Construct and sign a legacy EIP-155 transaction, optionally broadcasting it
    SignLegacy {
        nonce: u64,
        gas_price: u64,
        gas_limit: u64,
        /// Recipient address, or omit for contract creation
        to: Option<String>,
        value: u64,
        data: String,
        /// File containing exactly one 32-byte hexadecimal disposable private key
        key_file: Option<std::path::PathBuf>,
        /// Environment variable containing the hexadecimal disposable private key
        key_env: Option<String>,
        /// Submit the signed transaction after constructing it
        broadcast: bool,
        /// Confirm this key controls only a disposable wallet and disposable test funds
        disposable_wallet: bool,
    },
}

#[derive(Debug, Clone)]
struct RpcUrl {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

#[derive(Debug, Clone)]
struct ResolvedRpc {
    url: RpcUrl,
    address: SocketAddr,
}

impl RpcUrl {
    fn parse(input: &str) -> Result<Self> {
        if input.bytes().any(|b| b <= 0x20 || b == 0x7f) || input.contains(['\\', '#']) {
            bail!("RPC URL contains whitespace, a control byte, backslash, or fragment")
        }
        let (tls, rest, default_port) = if let Some(v) = input.strip_prefix("https://") {
            (true, v, 443)
        } else if let Some(v) = input.strip_prefix("http://") {
            (false, v, 80)
        } else {
            bail!("RPC URL must begin with http:// or https://")
        };
        if rest.contains('@') {
            bail!("RPC URL userinfo is not supported; do not put credentials in command history")
        }
        let (authority, tail) = rest.split_once('/').unwrap_or((rest, ""));
        if authority.is_empty() {
            bail!("RPC URL has no host")
        }
        let (host, port) = split_host_port(authority, default_port);
        let path = format!("/{}", tail);
        Ok(Self {
            tls,
            host,
            port,
            path,
        })
    }
}

fn validate_hex(label: &str, value: &str, bytes: Option<usize>) -> Result<()> {
    let hex = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("{label} must start with 0x"))?;
    if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{label} must contain whole hexadecimal bytes")
    }
    if let Some(n) = bytes {
        if hex.len() != n * 2 {
            bail!("{label} must be exactly {n} bytes")
        }
    }
    Ok(())
}

fn allowed_chain(chain_id: u64, allow_testnet: bool) -> Result<()> {
    if chain_id == 1 {
        bail!("Ethereum mainnet is forbidden by the chain safety contract")
    }
    if LOCAL_CHAINS.contains(&chain_id) {
        return Ok(());
    }
    if RECOGNIZED_TESTNETS.contains(&chain_id) && allow_testnet {
        return Ok(());
    }
    if RECOGNIZED_TESTNETS.contains(&chain_id) {
        bail!("public testnet chain {chain_id} requires --allow-testnet")
    }
    bail!("chain {chain_id} is not an allowed local chain or recognized testnet")
}

fn enforce_local_rpc_host(chain_id: u64, host: &str) -> Result<()> {
    if !LOCAL_CHAINS.contains(&chain_id) {
        return Ok(());
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !loopback {
        bail!("local chain IDs require a loopback RPC host")
    }
    Ok(())
}

fn is_forbidden_public_rpc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || o[0] == 0
                || o[0] >= 224
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || ip == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(ip) => {
            ip.to_ipv4_mapped()
                .is_some_and(|v4| is_forbidden_public_rpc_ip(IpAddr::V4(v4)))
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.segments()[0] == 0x2001 && ip.segments()[1] == 0x0db8
        }
    }
}

async fn resolve_rpc(url: RpcUrl, chain_id: u64) -> Result<ResolvedRpc> {
    let answers: Vec<SocketAddr> =
        timeout(CONNECT_TIMEOUT, lookup_host((url.host.as_str(), url.port)))
            .await
            .map_err(|_| anyhow!("RPC DNS resolution timed out"))?
            .with_context(|| format!("resolve approved RPC host {}", url.host))?
            .collect();
    if answers.is_empty() {
        bail!("approved RPC host resolved to no addresses")
    }
    if LOCAL_CHAINS.contains(&chain_id) {
        if answers.iter().any(|a| !a.ip().is_loopback()) {
            bail!("local chain RPC host must resolve only to loopback addresses")
        }
    } else if answers.iter().any(|a| is_forbidden_public_rpc_ip(a.ip())) {
        bail!("public testnet RPC host resolved to a private, loopback, link-local, reserved, or metadata address")
    }
    Ok(ResolvedRpc {
        url,
        address: answers[0],
    })
}

pub fn validate_rpc_url(rpc_url: &str) -> Result<()> {
    if rpc_url.len() > 2048 {
        bail!("RPC URL exceeds the 2048-byte limit")
    }
    RpcUrl::parse(rpc_url)?;
    Ok(())
}

fn require_disposable(confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!("sending requires --disposable-wallet confirmation")
    }
    Ok(())
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    if bytes.len() < 56 {
        let mut out = vec![0x80 + bytes.len() as u8];
        out.extend_from_slice(bytes);
        return out;
    }
    let len = usize_bytes(bytes.len());
    let mut out = vec![0xb7 + len.len() as u8];
    out.extend_from_slice(&len);
    out.extend_from_slice(bytes);
    out
}

fn usize_bytes(value: usize) -> Vec<u8> {
    integer_bytes(value as u64)
}
fn integer_bytes(value: u64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let bytes = value.to_be_bytes();
    bytes[bytes.iter().position(|b| *b != 0).unwrap_or(8)..].to_vec()
}
fn rlp_u64(value: u64) -> Vec<u8> {
    rlp_bytes(&integer_bytes(value))
}
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.iter().flatten().copied().collect();
    if payload.len() < 56 {
        let mut out = vec![0xc0 + payload.len() as u8];
        out.extend(payload);
        out
    } else {
        let len = usize_bytes(payload.len());
        let mut out = vec![0xf7 + len.len() as u8];
        out.extend(len);
        out.extend(payload);
        out
    }
}

fn decode_hex_bytes(label: &str, value: &str, exact: Option<usize>) -> Result<Vec<u8>> {
    validate_hex(label, value, exact)?;
    Ok(hex::decode(&value[2..]).map_err(|_| anyhow!("invalid {label}"))?)
}

fn validate_transaction_hex(label: &str, value: &str) -> Result<()> {
    validate_hex(label, value, None)?;
    if value.len().saturating_sub(2) / 2 > MAX_TRANSACTION_BYTES {
        bail!("{label} exceeds the 128 KiB bound")
    }
    Ok(())
}

fn read_disposable_key(
    file: Option<&std::path::Path>,
    env_name: Option<&str>,
) -> Result<SigningKey> {
    let text = match (file, env_name) {
        (Some(path), None) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                    bail!("key file permissions must not grant group or other access")
                }
                std::fs::read_to_string(path).context("read disposable key file")?
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                bail!("--key-file is unavailable without permission checks; use --key-env")
            }
        }
        (None, Some(name)) => std::env::var(name)
            .with_context(|| format!("read key from environment variable {name}"))?,
        _ => bail!("exactly one of --key-file or --key-env is required"),
    };
    let normalized = text.trim();
    let prefixed = if normalized.starts_with("0x") {
        normalized.to_string()
    } else {
        format!("0x{normalized}")
    };
    let bytes = decode_hex_bytes("private key", &prefixed, Some(32))?;
    SigningKey::from_slice(&bytes)
        .map_err(|_| anyhow!("private key is not a valid secp256k1 scalar"))
}

fn sign_legacy(
    chain_id: u64,
    nonce: u64,
    gas_price: u64,
    gas_limit: u64,
    to: &[u8],
    value: u64,
    data: &[u8],
    key: &SigningKey,
) -> Result<Vec<u8>> {
    if !to.is_empty() && to.len() != 20 {
        bail!("recipient must be exactly 20 bytes")
    }
    if data.len() > MAX_TRANSACTION_BYTES {
        bail!("transaction data exceeds the 128 KiB bound")
    }
    let base = vec![
        rlp_u64(nonce),
        rlp_u64(gas_price),
        rlp_u64(gas_limit),
        rlp_bytes(to),
        rlp_u64(value),
        rlp_bytes(data),
    ];
    let mut signing = base.clone();
    signing.extend([rlp_u64(chain_id), rlp_u64(0), rlp_u64(0)]);
    let (signature, recovery) = key
        .sign_digest_recoverable(Keccak256::new_with_prefix(rlp_list(&signing)))
        .map_err(|_| anyhow!("secp256k1 signing failed"))?;
    let sig = signature.to_bytes();
    let r = sig[..32]
        .iter()
        .position(|b| *b != 0)
        .map(|i| &sig[i..32])
        .unwrap_or(&[]);
    let s = sig[32..]
        .iter()
        .position(|b| *b != 0)
        .map(|i| &sig[32 + i..])
        .unwrap_or(&[]);
    let v = chain_id
        .checked_mul(2)
        .and_then(|v| v.checked_add(35 + u64::from(recovery.to_byte())))
        .ok_or_else(|| anyhow!("chain ID is too large for EIP-155 v"))?;
    let mut signed = base;
    signed.extend([rlp_u64(v), rlp_bytes(r), rlp_bytes(s)]);
    Ok(rlp_list(&signed))
}

async fn rpc_on<S>(stream: &mut S, url: &RpcUrl, method: &str, params: Value) -> Result<Value>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body =
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))?;
    let host_header = rpc_host_header(url);
    let mut req = format!("POST {} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", url.path, body.len()).into_bytes();
    req.extend_from_slice(&body);
    timeout(IO_TIMEOUT, stream.write_all(&req))
        .await
        .map_err(|_| anyhow!("RPC write timed out"))??;
    timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| anyhow!("RPC flush timed out"))??;
    let mut leftover = Vec::new();
    let mut bounded = (&mut *stream).take(MAX_RPC_WIRE_BYTES);
    let raw = timeout(
        IO_TIMEOUT,
        read_raw_http_response(&mut bounded, &mut leftover, "POST"),
    )
    .await
    .map_err(|_| anyhow!("RPC response read timed out"))??;
    if raw.len() as u64 >= MAX_RPC_WIRE_BYTES {
        bail!("RPC response exceeds the 2 MiB wire bound")
    }
    let parsed = parse_raw_response(&raw).map_err(|e| anyhow!("invalid RPC HTTP response: {e}"))?;
    let offset = find_header_end(&raw)
        .map(|(_, o, _)| o)
        .unwrap_or(raw.len());
    let bytes = decoded_body_view(&raw, &parsed.headers, offset);
    if !(200..300).contains(&parsed.status_code) {
        bail!(
            "RPC HTTP status {}: {}",
            parsed.status_code,
            String::from_utf8_lossy(&bytes)
        )
    }
    let value: Value = serde_json::from_slice(&bytes).context("RPC response was not JSON")?;
    if value.get("jsonrpc") != Some(&Value::String("2.0".into()))
        || value.get("id") != Some(&json!(1))
    {
        bail!("RPC response has the wrong JSON-RPC version or request id")
    }
    if let Some(error) = value.get("error") {
        bail!("RPC {method} failed: {error}")
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| anyhow!("RPC {method} response has no result"))
}

fn rpc_host_header(url: &RpcUrl) -> String {
    let host = if url.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    if (url.tls && url.port == 443) || (!url.tls && url.port == 80) {
        host
    } else {
        format!("{host}:{}", url.port)
    }
}

async fn rpc(target: &ResolvedRpc, method: &str, params: Value) -> Result<Value> {
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(target.address))
        .await
        .map_err(|_| anyhow!("RPC connect timed out"))?
        .with_context(|| format!("connect to pinned RPC address {}", target.address))?;
    if !target.url.tls {
        let mut tcp = tcp;
        return rpc_on(&mut tcp, &target.url, method, params).await;
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(target.url.host.clone())
        .map_err(|_| anyhow!("invalid TLS RPC host"))?;
    let mut tls = timeout(
        CONNECT_TIMEOUT,
        TlsConnector::from(Arc::new(config)).connect(name, tcp),
    )
    .await
    .map_err(|_| anyhow!("RPC TLS handshake timed out"))??;
    rpc_on(&mut tls, &target.url, method, params).await
}

fn quantity(value: &Value) -> Result<u64> {
    let text = value
        .as_str()
        .ok_or_else(|| anyhow!("chain ID result was not a string"))?;
    u64::from_str_radix(
        text.strip_prefix("0x")
            .ok_or_else(|| anyhow!("chain ID was not a hex quantity"))?,
        16,
    )
    .context("invalid chain ID quantity")
}

fn rpc_hex_data(method: &str, value: Value, exact: Option<usize>) -> Result<Value> {
    let text = value
        .as_str()
        .ok_or_else(|| anyhow!("RPC {method} result was not a hex string"))?;
    validate_hex(&format!("RPC {method} result"), text, exact)?;
    Ok(value)
}

fn rpc_quantity(method: &str, value: Value) -> Result<Value> {
    let text = value
        .as_str()
        .ok_or_else(|| anyhow!("RPC {method} result was not a hex quantity"))?;
    let hex = text
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("RPC {method} result was not a hex quantity"))?;
    if hex.is_empty()
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        || (hex.len() > 1 && hex.starts_with('0'))
    {
        bail!("RPC {method} result was not a canonical hex quantity")
    }
    Ok(value)
}

pub async fn execute_chain(args: ChainRequest) -> Result<Value> {
    let slots = CHAIN_OPERATION_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_CHAIN_OPERATIONS)))
        .clone();
    timeout(OPERATION_TIMEOUT, async move {
        let _permit = slots
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("chain operation limiter closed"))?;
        execute_chain_inner(args).await
    })
    .await
    .map_err(|_| anyhow!("chain operation exceeded the 30 second bound"))?
}

async fn execute_chain_inner(args: ChainRequest) -> Result<Value> {
    allowed_chain(args.chain_id, args.allow_testnet)?;
    let url = RpcUrl::parse(&args.rpc_url)?;
    enforce_local_rpc_host(args.chain_id, &url.host)?;
    if !LOCAL_CHAINS.contains(&args.chain_id) && !url.tls {
        bail!("public testnet RPC requires HTTPS")
    }
    let target = resolve_rpc(url, args.chain_id).await?;
    let actual = quantity(&rpc(&target, "eth_chainId", json!([])).await?)?;
    if actual != args.chain_id {
        bail!(
            "RPC chain ID {actual} does not match approved --chain-id {}",
            args.chain_id
        )
    }
    let output = match args.command {
        ChainCommand::State { address, block } => {
            validate_hex("address", &address, Some(20))?;
            let balance = rpc_quantity(
                "eth_getBalance",
                rpc(&target, "eth_getBalance", json!([address, block])).await?,
            )?;
            let transaction_count = rpc_quantity(
                "eth_getTransactionCount",
                rpc(&target, "eth_getTransactionCount", json!([address, block])).await?,
            )?;
            let code = rpc_hex_data(
                "eth_getCode",
                rpc(&target, "eth_getCode", json!([address, block])).await?,
                None,
            )?;
            json!({"chain_id":actual,"address":address,"block":block,"balance":balance,"transaction_count":transaction_count,"code":code})
        }
        ChainCommand::Contract {
            address,
            storage_slot,
            block,
        } => {
            validate_hex("address", &address, Some(20))?;
            let code = rpc_hex_data(
                "eth_getCode",
                rpc(&target, "eth_getCode", json!([address, block])).await?,
                None,
            )?;
            let storage = if let Some(slot) = storage_slot {
                validate_hex("storage slot", &slot, None)?;
                Some(rpc_hex_data(
                    "eth_getStorageAt",
                    rpc(&target, "eth_getStorageAt", json!([address, slot, block])).await?,
                    Some(32),
                )?)
            } else {
                None
            };
            json!({"chain_id":actual,"address":address,"block":block,"code":code,"storage":storage})
        }
        ChainCommand::Call {
            to,
            data,
            from,
            block,
        } => {
            validate_hex("to", &to, Some(20))?;
            validate_transaction_hex("calldata", &data)?;
            if let Some(v) = &from {
                validate_hex("from", v, Some(20))?;
            }
            let mut call = json!({"to":to,"data":data});
            if let Some(v) = from {
                call["from"] = json!(v);
            }
            let result = rpc_hex_data(
                "eth_call",
                rpc(&target, "eth_call", json!([call, block])).await?,
                None,
            )?;
            json!({"chain_id":actual,"to":to,"block":block,"result":result})
        }
        ChainCommand::SendRaw {
            signed_tx,
            disposable_wallet,
        } => {
            require_disposable(disposable_wallet)?;
            validate_transaction_hex("signed transaction", &signed_tx)?;
            if signed_tx.len() <= 4 {
                bail!("signed transaction is empty")
            }
            let before_send = quantity(&rpc(&target, "eth_chainId", json!([])).await?)?;
            if before_send != args.chain_id {
                bail!("RPC chain ID changed before broadcast")
            }
            let transaction_hash = rpc_hex_data(
                "eth_sendRawTransaction",
                rpc(&target, "eth_sendRawTransaction", json!([signed_tx])).await?,
                Some(32),
            )?;
            json!({"chain_id":actual,"transaction_hash":transaction_hash})
        }
        ChainCommand::SignLegacy {
            nonce,
            gas_price,
            gas_limit,
            to,
            value,
            data,
            key_file,
            key_env,
            broadcast,
            disposable_wallet,
        } => {
            require_disposable(disposable_wallet)?;
            let to_bytes = match to {
                Some(ref v) => decode_hex_bytes("to", v, Some(20))?,
                None => Vec::new(),
            };
            validate_transaction_hex("data", &data)?;
            let data_bytes = decode_hex_bytes("data", &data, None)?;
            let key = read_disposable_key(key_file.as_deref(), key_env.as_deref())?;
            let signed = format!(
                "0x{}",
                hex::encode(sign_legacy(
                    actual,
                    nonce,
                    gas_price,
                    gas_limit,
                    &to_bytes,
                    value,
                    &data_bytes,
                    &key
                )?)
            );
            let transaction_hash = if broadcast {
                let before_send = quantity(&rpc(&target, "eth_chainId", json!([])).await?)?;
                if before_send != args.chain_id {
                    bail!("RPC chain ID changed before broadcast")
                }
                Some(rpc_hex_data(
                    "eth_sendRawTransaction",
                    rpc(&target, "eth_sendRawTransaction", json!([signed])).await?,
                    Some(32),
                )?)
            } else {
                None
            };
            json!({"chain_id":actual,"transaction_type":"legacy-eip155","signed_transaction":signed,"transaction_hash":transaction_hash})
        }
    };
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    #[cfg(not(unix))]
    #[test]
    fn key_file_is_rejected_without_permission_checks() {
        let error = read_disposable_key(Some(std::path::Path::new("missing-key")), None)
            .err()
            .expect("unsupported key-file mode must fail before a file read");
        assert!(error.to_string().contains("use --key-env"));
    }
    #[test]
    fn safety_rejects_mainnet_and_unconfirmed_testnet() {
        assert!(allowed_chain(1, true).is_err());
        assert!(allowed_chain(11155111, false).is_err());
        assert!(allowed_chain(11155111, true).is_ok());
        assert!(allowed_chain(31337, false).is_ok());
        assert!(allowed_chain(999999, true).is_err());
        assert!(require_disposable(false).is_err());
        assert!(require_disposable(true).is_ok());
        assert!(enforce_local_rpc_host(31337, "example.com").is_err());
        assert!(enforce_local_rpc_host(31337, "127.0.0.1").is_ok());
    }
    #[test]
    fn validates_exact_addresses_and_rpc_urls() {
        assert!(validate_hex(
            "address",
            "0x0000000000000000000000000000000000000000",
            Some(20)
        )
        .is_ok());
        assert!(validate_hex("address", "0x00", Some(20)).is_err());
        assert!(validate_hex("calldata", "0x123", None).is_err());
        assert!(RpcUrl::parse("http://127.0.0.1:8545/rpc").is_ok());
        assert!(RpcUrl::parse("http://key@example/rpc").is_err());
        assert!(RpcUrl::parse("http://127.0.0.1:8545/rpc\r\nX-Evil: yes").is_err());
        assert!(RpcUrl::parse("http://127.0.0.1:8545/a b").is_err());
        let too_large = format!("0x{}", "00".repeat(MAX_TRANSACTION_BYTES + 1));
        assert!(validate_transaction_hex("transaction", &too_large).is_err());
        assert!(validate_rpc_url(&format!("http://localhost/{}", "a".repeat(2048))).is_err());
        assert!(is_forbidden_public_rpc_ip(
            "169.254.169.254".parse().unwrap()
        ));
        assert!(is_forbidden_public_rpc_ip(
            "100.100.100.200".parse().unwrap()
        ));
        assert!(!is_forbidden_public_rpc_ip("8.8.8.8".parse().unwrap()));
        let ipv6 = RpcUrl::parse("http://[::1]:8545/rpc").unwrap();
        assert_eq!(rpc_host_header(&ipv6), "[::1]:8545");
    }

    #[tokio::test]
    async fn public_testnet_requires_https_before_network() {
        let result = execute_chain(ChainRequest {
            rpc_url: "http://example.com/rpc".into(),
            chain_id: 11155111,
            allow_testnet: true,
            command: ChainCommand::State {
                address: "0x0000000000000000000000000000000000000000".into(),
                block: "latest".into(),
            },
        })
        .await;
        assert!(result.unwrap_err().to_string().contains("requires HTTPS"));
    }

    #[test]
    fn signs_the_official_eip_155_example() {
        // EIP-155's published example is a cryptographic encoding fixture only. Runtime
        // policy rejects its chain ID (1), so this never authorizes mainnet traffic.
        let key = SigningKey::from_slice(
            &hex::decode("4646464646464646464646464646464646464646464646464646464646464646")
                .unwrap(),
        )
        .unwrap();
        let to = hex::decode("3535353535353535353535353535353535353535").unwrap();
        let raw = sign_legacy(
            1,
            9,
            20_000_000_000,
            21_000,
            &to,
            1_000_000_000_000_000_000,
            &[],
            &key,
        )
        .unwrap();
        assert_eq!(hex::encode(raw), "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83");
    }

    #[tokio::test]
    async fn synthetic_rpc_fixture_exposes_chain_and_state_without_external_traffic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let expected = [
                ("eth_chainId", "0x7a69"),
                ("eth_getBalance", "0x2a"),
                ("eth_getTransactionCount", "0x3"),
                ("eth_getCode", "0x6000"),
            ];
            for (method, result) in expected {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut wire = Vec::new();
                let mut buf = [0u8; 2048];
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    wire.extend_from_slice(&buf[..n]);
                    let Some(head) = find_header_end(&wire).map(|(_, offset, _)| offset) else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&wire[..head]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    if wire.len() >= head + length {
                        break;
                    }
                }
                let request: Value =
                    serde_json::from_slice(&wire[find_header_end(&wire).unwrap().1..]).unwrap();
                assert_eq!(request["method"], method);
                let body =
                    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":result})).unwrap();
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        let url = resolve_rpc(
            RpcUrl::parse(&format!("http://{address}/rpc")).unwrap(),
            31337,
        )
        .await
        .unwrap();
        assert_eq!(
            quantity(&rpc(&url, "eth_chainId", json!([])).await.unwrap()).unwrap(),
            31337
        );
        assert_eq!(
            rpc(
                &url,
                "eth_getBalance",
                json!(["0x0000000000000000000000000000000000000000", "latest"])
            )
            .await
            .unwrap(),
            "0x2a"
        );
        assert_eq!(
            rpc(
                &url,
                "eth_getTransactionCount",
                json!(["0x0000000000000000000000000000000000000000", "latest"])
            )
            .await
            .unwrap(),
            "0x3"
        );
        assert_eq!(
            rpc(
                &url,
                "eth_getCode",
                json!(["0x0000000000000000000000000000000000000000", "latest"])
            )
            .await
            .unwrap(),
            "0x6000"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn slow_rpc_response_is_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let err = execute_chain(ChainRequest {
            rpc_url: format!("http://{address}/rpc"),
            chain_id: 31337,
            allow_testnet: false,
            command: ChainCommand::Call {
                to: "0x0000000000000000000000000000000000000000".into(),
                data: "0x".into(),
                from: None,
                block: "latest".into(),
            },
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("timed out"), "{err}");
        server.abort();
    }
}
