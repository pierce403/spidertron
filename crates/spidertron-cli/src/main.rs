use anyhow::{anyhow, Result};
use base64::Engine;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use spidertron_core::codec::{
    apply_pipeline, smart_decode, CodecOp, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES,
};
use spidertron_core::comparer::{compare_messages, DiffMode, MaskConfig};
use spidertron_core::http::{decoded_body_view, find_header_end, parse_raw_response};
use spidertron_proxy::wire::read_raw_http_response;
use std::io::Read;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

mod cmd_artifact;
mod cmd_browser;
mod cmd_build;
mod cmd_chain;
mod cmd_sse;
mod cmd_tokens;
mod cmd_webauthn;
mod input;
mod nodes;

#[derive(Parser, Debug)]
#[command(
    name = "spidertron",
    version = spidertron_core::build_info::VERSION,
    about = "Headless CLI controller for spidertrond"
)]
pub(crate) struct Cli {
    /// Print build version, compile timestamp (UTC), and source commit then exit
    #[arg(long, default_value_t = false)]
    about: bool,

    /// Control API base URL. When neither this nor SPIDERTRON_API_URL is given, the CLI
    /// uses the one running local node it finds (see `spidertron nodes`), else
    /// http://127.0.0.1:8443
    #[arg(long, env = "SPIDERTRON_API_URL")]
    api_url: Option<String>,

    /// Control API bearer token
    #[arg(long, env = "SPIDERTRON_TOKEN")]
    token: Option<String>,

    /// Explicit project ID (defaults to daemon's active project)
    #[arg(long, env = "SPIDERTRON_PROJECT")]
    project: Option<String>,

    /// Named actor attribution stamped onto actions and requests
    #[arg(long, env = "SPIDERTRON_ACTOR", default_value = "cli-operator")]
    actor: String,

    /// Actor kind: human, agent, browser, engine
    #[arg(long, env = "SPIDERTRON_ACTOR_KIND", default_value = "human")]
    actor_kind: String,

    /// Task ID linking actions/requests to project task management
    #[arg(long, env = "SPIDERTRON_TASK")]
    task: Option<String>,

    /// Optional Control API version header (`X-Spidertron-API-Version`)
    #[arg(long, default_value = spidertron_core::auth::CONTROL_API_VERSION)]
    api_version: String,

    /// Optional Idempotency-Key header for deduplicating retried job starts
    #[arg(long)]
    idempotency_key: Option<String>,

    /// Emit raw JSON output for shell pipelines
    #[arg(long, default_value_t = false)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
enum Commands {
    /// Inspect a deliberately scoped local/test chain, or submit an already-signed test transaction
    Chain(cmd_chain::ChainArgs),
    /// Inspect local node daemon status
    Status,
    /// Export Spidertron's local Root CA certificate (PEM or DER)
    CaExport {
        #[arg(long, default_value = "pem")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Manage isolated Spidertron projects
    Projects {
        #[command(subcommand)]
        cmd: ProjectCmd,
    },
    /// Manage project tasks linked to agent/human actions
    Tasks {
        #[command(subcommand)]
        cmd: TaskCmd,
    },
    /// Inspect named attribution audit ledger
    Actions {
        #[arg(long)]
        filter_actor: Option<String>,
        #[arg(long)]
        filter_task: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Query captured HTTP/HTTPS/WS exchange history
    History {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        search: Option<String>,
        /// HTTPQL predicate expression (e.g. 'req.method.eq:"POST" AND resp.code.gte:400')
        #[arg(long)]
        httpql: Option<String>,
        #[arg(long)]
        filter_actor: Option<String>,
        /// Only exchanges whose actor was established this way: unknown, unauthenticated,
        /// proxy_claim, operator_claim, agent_token, proxy_credential, rejected_credential
        #[arg(long)]
        filter_basis: Option<String>,
        #[arg(long)]
        filter_task: Option<String>,
        #[arg(long, default_value_t = false)]
        in_scope: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Manage saved HTTPQL query presets and validate expressions (PAR-04)
    Queries {
        #[command(subcommand)]
        cmd: QueryCmd,
    },
    /// Manage project capture rules, ordered intercept rules, and queue bounds (PAR-04)
    Capture {
        #[command(subcommand)]
        cmd: CaptureCmd,
    },
    /// Display hierarchical target Site Map built from project exchanges and findings
    Sitemap {
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = false)]
        in_scope: bool,
    },
    /// Crawl a selected Site Map host, directory, or endpoint and its recorded GET descendants
    SitemapCrawl {
        /// Exact node ID from `spidertron --json sitemap`
        node_id: String,
        #[arg(long, default_value = "crawl", value_parser = ["crawl", "crawl-and-audit"])]
        mode: String,
        #[arg(long, default_value = "passive", value_parser = ["passive", "basic-active", "extended-active"])]
        audit_level: String,
        /// Maximum number of pages to fetch (0 = no limit)
        #[arg(long, default_value_t = 0)]
        max_pages: u32,
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(0..=i64::from(spidertron_proxy::quickscan::MAX_CRAWL_DEPTH)))]
        max_depth: u32,
        #[arg(long, default_value = "static", value_parser = ["static", "browser"])]
        engine: String,
        #[arg(long, default_value_t = 5000)]
        max_audit_requests: u32,
        #[arg(long)]
        requests_per_second: Option<f64>,
        #[arg(long, default_value_t = false)]
        no_wait: bool,
    },
    /// Audit recorded exchanges under a selected Site Map node without crawling
    SitemapAudit {
        /// Exact node ID from `spidertron --json sitemap`
        node_id: String,
        #[arg(long, default_value = "passive", value_parser = ["passive", "basic-active", "extended-active"])]
        audit_level: String,
        #[arg(long, default_value_t = 5000)]
        max_audit_items: u32,
        #[arg(long, default_value_t = 5000)]
        max_audit_requests: u32,
        #[arg(long)]
        requests_per_second: Option<f64>,
        /// Permit active probes of recorded POST form and JSON string inputs
        #[arg(long, default_value_t = false)]
        allow_state_changing: bool,
        #[arg(long, default_value_t = false)]
        no_wait: bool,
    },
    /// List saved project scans, or read one crawl or Site Map audit report
    ScanReport {
        /// Job ID from Quickscan, Site Map, or the list of reports
        job_id: Option<String>,
        /// List saved navigation requests at this depth of a finished crawl
        #[arg(long, requires = "job_id")]
        depth: Option<u32>,
        /// Continue after this exchange sequence number
        #[arg(long, requires = "depth", value_parser = clap::value_parser!(i64).range(0..))]
        after: Option<i64>,
        /// Number of saved requests per page (default 50)
        #[arg(long, requires = "depth", value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: Option<u16>,
    },
    /// Show full raw request & response for an exchange ID
    Show { exchange_id: String },
    /// Replay a raw HTTP request file or stdin through spidertrond
    Replay {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value_t = false)]
        tls: bool,
        #[arg(long)]
        raw_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        no_auto_cl: bool,
        /// Optional explicit connect IP (distinct from Host header and TLS SNI)
        #[arg(long)]
        connect_ip: Option<String>,
        /// Optional explicit TLS SNI (distinct from Host header and connect IP)
        #[arg(long)]
        sni: Option<String>,
        /// HTTP protocol mode: auto, http1, http2, h2c, http2_no_alpn
        #[arg(long, default_value = "auto")]
        protocol: String,
        /// Optional named session/identity ID to attach cookies, env vars, and auth macros
        #[arg(long)]
        session: Option<String>,
    },
    /// Manage scoped revocable Control API credentials (PAR-28)
    Tokens {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Running local Spidertron nodes (daemon and desktop) with their Control API and proxy
    /// addresses, and which one this CLI uses without --api-url. Needs no token.
    Nodes,
    /// Ask the operator for access as a new agent: prints a pairing code to show the
    /// operator, waits for their decision, then prints the scoped token. Needs no token.
    Pair {
        /// Name the operator will see next to the pairing code
        #[arg(long)]
        name: Option<String>,
        /// Role to ask for: request_gen or read_only
        #[arg(long, default_value = "request_gen")]
        role: String,
        /// Projects to ask for, by name or id, comma separated; the node's active project when absent
        #[arg(long = "projects", value_delimiter = ',')]
        projects: Vec<String>,
        /// Ask for more projects on the credential given with --token instead of a new one
        #[arg(long)]
        add_to_token: bool,
        /// Seconds to wait for the decision; 0 prints the request and returns at once
        #[arg(long, default_value_t = 600)]
        wait_secs: u64,
        /// Collect an earlier request instead of starting one (with --secret)
        #[arg(long)]
        request_id: Option<String>,
        /// Secret of the earlier request; SPIDERTRON_PAIRING_SECRET is read when absent
        #[arg(long)]
        secret: Option<String>,
    },
    /// Operator side of agent pairing: list requests, approve or reject one, set the policy
    Pairing {
        #[command(subcommand)]
        cmd: PairingCmd,
    },
    /// Operator view of paired agents: who they are, what they are doing, and whether a
    /// project confines them to its scope
    Agents {
        #[command(subcommand)]
        cmd: AgentsCmd,
    },
    /// Fetch sequenced node events using a monotonic cursor (PAR-28)
    Events {
        #[arg(long, default_value_t = 0)]
        since: u64,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Manage persistent Replay sessions and send/inspect session entries
    ReplaySessions {
        #[command(subcommand)]
        cmd: ReplaySessionCmd,
    },
    /// Manage persisted Replay collections, sequences, and synchronized parallel race groups (PAR-07)
    ReplayGroups {
        #[command(subcommand)]
        cmd: ReplayGroupCmd,
    },
    /// Convert between cURL commands and raw HTTP wire requests (offline-capable, PAR-07)
    Curl {
        #[command(subcommand)]
        cmd: CurlCmd,
    },
    /// Start, monitor, pause, resume, reassign, or cancel Automate fuzz jobs
    Fuzz {
        #[command(subcommand)]
        cmd: FuzzCmd,
    },
    /// Export project findings & evidence snapshots as HTML, SARIF 2.1.0, JSON, or CSV (PAR-22)
    Report {
        /// Output format: html, sarif, json, csv
        #[arg(long, default_value = "sarif")]
        format: String,
        /// Redact auth headers, cookies, and JWTs in exported evidence without modifying originals
        #[arg(long, default_value_t = false)]
        redact: bool,
        #[arg(long)]
        collection_id: Option<String>,
        /// Export only findings created by this saved Quickscan or Site Map job
        #[arg(long, conflicts_with = "collection_id")]
        job_id: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List and triage passive/active scanner findings
    Findings {
        #[command(subcommand)]
        cmd: FindingCmd,
    },
    /// Inspect captured WebSocket frames and inject live frames onto active tunnels
    Ws {
        #[command(subcommand)]
        cmd: WsCmd,
    },
    /// Manage project Match/Replace rewrite rules
    Rewrites {
        #[command(subcommand)]
        cmd: RewriteCmd,
    },
    /// Manage isolated project sessions, cookie jars, environments, and auth macros
    Sessions {
        #[command(subcommand)]
        cmd: SessionCmd,
    },
    /// Manage shared resource pools, concurrency/RPS limits, and request budgets (PAR-10)
    Pools {
        #[command(subcommand)]
        cmd: PoolCmd,
    },
    /// Manage shared project routing, DNS overrides, TLS pass-through, and trust policy
    Route {
        #[command(subcommand)]
        cmd: RouteCmd,
    },
    /// Manage proxy and invisible/redirect listeners
    Listeners {
        #[command(subcommand)]
        cmd: ListenerCmd,
    },
    /// Inspect or rotate Spidertron's local Root CA
    Ca {
        #[command(subcommand)]
        cmd: CaCmd,
    },
    /// Control live traffic interception
    Intercept {
        #[command(subcommand)]
        cmd: InterceptCmd,
    },
    /// Manage project target scope rules
    Scope {
        #[command(subcommand)]
        cmd: ScopeCmd,
    },
    /// Run active scanner checks against an in-scope exchange
    Scan {
        exchange_id: String,
        /// Permit bounded active probes of recorded URL-encoded POST forms or JSON string values
        #[arg(long, default_value_t = false)]
        allow_state_changing: bool,
    },
    /// Quickscan a domain or URL: auto-add to scope, crawl in-scope pages, and optionally audit
    Quickscan {
        /// Target domain or URL (e.g. example.com, https://app.example.com, 127.0.0.1:8080)
        target: String,
        /// Crawl only, or crawl and run the selected audit checks
        #[arg(long, default_value = "crawl-and-audit", value_parser = ["crawl", "crawl-and-audit"])]
        mode: String,
        /// Static HTTP discovery or an isolated Chrome session that renders JavaScript
        #[arg(long, default_value = "static", value_parser = ["static", "browser"])]
        engine: String,
        /// Allow browser state-changing traffic and bounded rendered POST form submit handlers
        #[arg(long, default_value_t = false)]
        allow_state_changing: bool,
        /// Audit checks available during crawl-and-audit
        #[arg(long, default_value = "passive", value_parser = ["passive", "basic-active", "extended-active"])]
        audit_level: String,
        /// Maximum requests per second across this job's crawl and audit requests
        #[arg(long)]
        requests_per_second: Option<f64>,
        /// Also add *.domain to project include scope
        #[arg(long, default_value_t = false)]
        include_subdomains: bool,
        /// Maximum number of pages to fetch (0 = no limit)
        #[arg(long, default_value_t = 0)]
        max_pages: u32,
        /// Maximum active audit requests for this job (1..=5000)
        #[arg(long, default_value_t = 5000)]
        max_audit_requests: u32,
        /// Maximum link crawl depth (0..=8)
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(0..=i64::from(spidertron_proxy::quickscan::MAX_CRAWL_DEPTH)))]
        max_depth: u32,
        /// Concurrent crawl workers (1..=16)
        #[arg(long, default_value_t = 4)]
        concurrency: u32,
        /// Optional delay in ms between requests per worker
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        /// Optional named session/identity ID
        #[arg(long)]
        session: Option<String>,
        /// Optional resource pool ID
        #[arg(long)]
        pool: Option<String>,
        /// Return immediately after starting the job without waiting for completion
        #[arg(long, default_value_t = false)]
        no_wait: bool,
    },
    /// Inspect structured fields, byte spans, and decoded body of an exchange or raw file
    Inspect {
        /// Exchange ID (fetches from spidertrond)
        exchange_id: Option<String>,
        /// Offline raw HTTP file path instead of an exchange ID
        #[arg(long)]
        raw_file: Option<PathBuf>,
        /// Which part of the exchange to inspect: request, response, request_original, response_original
        #[arg(long, default_value = "request")]
        part: String,
    },
    /// Compare two exchanges or raw files using insertion/deletion-aware line, word, byte, or structured diffs
    Compare {
        #[arg(long)]
        left_exchange: Option<String>,
        #[arg(long)]
        right_exchange: Option<String>,
        #[arg(long)]
        left_file: Option<PathBuf>,
        #[arg(long)]
        right_file: Option<PathBuf>,
        /// Part to compare when using exchange IDs: request or response
        #[arg(long, default_value = "response")]
        part: String,
        /// Diff mode: line, word, byte, structured
        #[arg(long, default_value = "line")]
        mode: String,
        /// Mask common volatile headers (Date, ETag, Set-Cookie, X-Request-Id, etc.) without mutating originals
        #[arg(long, default_value_t = false)]
        mask_volatile: bool,
        /// Additional header name(s) to mask during comparison
        #[arg(long = "mask-header")]
        mask_headers: Vec<String>,
        /// Custom regex pattern(s) to mask during comparison
        #[arg(long = "mask-regex")]
        mask_regexes: Vec<String>,
    },
    /// Analyze token randomness (Sequencer) and inspect JWT / SAML auth artifacts offline (PAR-21)
    Sequencer {
        #[command(subcommand)]
        cmd: SequencerCmd,
    },
    /// Run Decoder/Codec transformations locally (offline-capable)
    Decode {
        #[arg(long)]
        /// The text to decode (or give --input-file, --stdin or --input-exchange instead)
        input: Option<String>,
        /// Auto-detect and recursively peel nested encodings instead of specifying explicit ops
        #[arg(long, default_value_t = false)]
        smart: bool,
        /// Operations in order, e.g. base64_decode rot13. Parameterised operations take
        /// name=value pairs after a colon, where each value may be @FILE, env:NAME, hex:.. or
        /// base64:.. so keys stay out of the command line:
        /// aes_cbc_decrypt:key=env:AES_KEY,iv=hex:000102..,padding=pkcs7 and
        /// hashids_decode:salt=@salt.txt,min_length=8,alphabet=abc...
        ops: Vec<String>,
        #[command(flatten)]
        inputs: input::InputArgs,
        /// Write the final output bytes to this file instead of printing them
        #[arg(long, value_name = "PATH")]
        output_file: Option<PathBuf>,
    },
    /// Read, edit and sign JSON Web Tokens
    Jwt(cmd_tokens::JwtArgs),
    /// Analyze a binary file or captured body offline: images (Exif, GPS, text, trailing
    /// data), archives (listing, bounded extraction), KeePass databases, strings and hashes
    Artifact(cmd_artifact::ArtifactArgs),
    /// Build upload payloads byte for byte: multipart/form-data bodies or whole raw requests,
    /// and ZIP, tar and gzip files with arbitrary entry names
    Build(cmd_build::BuildArgs),
    /// List the server-sent events in a captured text/event-stream response
    Sse(cmd_sse::SseArgs),
    /// Drive a project-bound headless browser session: navigate, snapshot with element refs,
    /// click, fill, type, screenshots, console, dialogs, cookies, storage and WebAuthn
    /// virtual authenticators; every request goes through the project and is recorded
    Browser(cmd_browser::BrowserArgs),
    /// Build or decode WebAuthn registration and assertion responses offline (P-256,
    /// "none" attestation), including a deliberately invalid DER signature for RP testing
    Webauthn(cmd_webauthn::WebauthnArgs),
    /// Compute a time-based one-time password (RFC 6238) from a Base32 seed or otpauth:// URI
    Totp(cmd_tokens::TotpArgs),
    /// Check for or apply a checksum-verified self-update from GitHub Releases
    Update {
        /// Check for a newer stable release without downloading or modifying binaries
        #[arg(long, default_value_t = false)]
        check: bool,
    },
    /// Export or restore versioned Spidertron project archives (PAR-26)
    Archive {
        #[command(subcommand)]
        cmd: ArchiveCmd,
    },
    /// Export or import HAR 1.2 and documented Burp XML traffic (PAR-26)
    Interchange {
        #[command(subcommand)]
        cmd: InterchangeCmd,
    },
    /// Passive attack-surface extraction, reference locator, and soft-404 active discovery (PAR-20)
    Discover {
        #[command(subcommand)]
        cmd: DiscoverCmd,
    },
    /// Run or inspect bounded, credential-free public-source research (C1)
    Research {
        #[command(subcommand)]
        cmd: ResearchCmd,
    },
    /// Import OpenAPI/Swagger, Postman v2.1, or GraphQL introspection definitions (PAR-12)
    Specs {
        #[command(subcommand)]
        cmd: SpecsCmd,
    },
    /// Manage and run multi-identity authorization matrices (PAR-16)
    Authz {
        #[command(subcommand)]
        cmd: AuthzCmd,
    },
    /// Self-hostable local HTTP OAST callback receiver & token correlator (PAR-18)
    Oast {
        #[command(subcommand)]
        cmd: OastCmd,
    },
    /// Manage declarative workflows and testable response-rewrite presets (PAR-24)
    Workflows {
        #[command(subcommand)]
        cmd: WorkflowCmd,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum WorkflowCmd {
    List,
    SaveJson { file: PathBuf },
    Run {
        workflow_id: String,
        #[arg(long)]
        input: Option<String>,
        #[arg(long)]
        exchange_id: Option<String>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        persist_findings: bool,
    },
    Delete { workflow_id: String },
    Presets,
    PresetPreview {
        preset_id: String,
        sample_html: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum OastCmd {
    Status,
    Start {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen_addr: String,
        #[arg(long)]
        public_base_url: Option<String>,
    },
    Stop,
    NewToken {
        #[arg(long, default_value = "cli-callback")]
        label: String,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: i64,
        #[arg(long)]
        exchange_id: Option<String>,
    },
    Tokens,
    Interactions {
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum AuthzCmd {
    List,
    SaveJson { file: PathBuf },
    Run { matrix_id: String },
    Delete { matrix_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum SpecsCmd {
    Matrix,
    Import {
        /// openapi, postman, or graphql_introspection
        #[arg(long)]
        format: String,
        file: PathBuf,
        #[arg(long)]
        server_url: Option<String>,
        #[arg(long, default_value_t = false)]
        save_to_replay: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum DiscoverCmd {
    Summary {
        #[arg(long, default_value_t = 2000)]
        limit: usize,
    },
    References {
        needle: String,
        #[arg(long, default_value_t = 2000)]
        limit: usize,
    },
    Probe {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value_t = false)]
        tls: bool,
        #[arg(long, default_value = "/")]
        base_path: String,
        #[arg(long = "path")]
        paths: Vec<String>,
        #[arg(long = "param")]
        params: Vec<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        pool: Option<String>,
        #[arg(long, default_value_t = 100)]
        max_probes: usize,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum ArchiveCmd {
    Export {
        #[arg(long, default_value_t = false)]
        redact: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Import {
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "new_project")]
        conflict_policy: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum InterchangeCmd {
    ExportHar {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    ImportHar { file: PathBuf },
    ExportBurpXml {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    ImportBurpXml { file: PathBuf },
}

#[derive(Subcommand, Debug, Clone)]
enum ProjectCmd {
    List,
    Create {
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value_t = true)]
        activate: bool,
    },
    Use { project_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum TaskCmd {
    List,
    Create {
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "")]
        assignee: String,
        #[arg(long, default_value = "")]
        external_ref: String,
        #[arg(long, default_value_t = false)]
        activate: bool,
    },
    Use { task_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum InterceptCmd {
    Status,
    On {
        #[arg(long, default_value_t = false)]
        responses: bool,
        #[arg(long, default_value_t = false)]
        scope_only: bool,
    },
    Off,
    List,
    Forward { id: String },
    Drop { id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum ScopeCmd {
    List,
    Add {
        #[arg(long, default_value = "include")]
        rule_type: String,
        host_pattern: String,
        #[arg(long)]
        scheme: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long, default_value_t = false)]
        regex: bool,
    },
    Delete { rule_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum RouteCmd {
    Show,
    SetJson {
        /// Path to a RoutingConfig JSON file
        file: PathBuf,
    },
    Clear,
}

#[derive(Subcommand, Debug, Clone)]
enum ListenerCmd {
    List,
    Add {
        listen_addr: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long, default_value_t = false)]
        invisible: bool,
        #[arg(long)]
        redirect_host: Option<String>,
        #[arg(long)]
        redirect_port: Option<u16>,
        #[arg(long)]
        redirect_tls: Option<bool>,
    },
    Delete { listener_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum CaCmd {
    Info,
    Rotate,
}

#[derive(Subcommand, Debug, Clone)]
enum SessionCmd {
    Show,
    SetJson { file: PathBuf },
    Clear,
}

#[derive(Subcommand, Debug, Clone)]
enum PoolCmd {
    Show,
    Stats,
    SetJson { file: PathBuf },
    Clear,
}

#[derive(Subcommand, Debug, Clone)]
enum QueryCmd {
    List,
    Catalog,
    Validate { query: String },
    Save {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "http")]
        target: String,
        query: String,
    },
    Delete { preset_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum CaptureCmd {
    Show,
    SetJson { file: PathBuf },
    Clear,
}

#[derive(Subcommand, Debug, Clone)]
enum TokenCmd {
    List,
    Create {
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "")]
        name: String,
        /// Role: read_only, request_gen, admin
        #[arg(long, default_value = "read_only")]
        role: String,
        /// Optional project ID allowlist (repeatable; empty = all projects)
        #[arg(long = "project-id")]
        project_ids: Vec<String>,
        /// Optional credential TTL in seconds
        #[arg(long)]
        expires_in_secs: Option<i64>,
    },
    Revoke { token_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum PairingCmd {
    /// Show the policy and every request with its agent name and pairing code
    List,
    /// Approve a pending request, named by the pairing code the agent showed or by its id
    Approve {
        code_or_id: String,
        /// Grant less than the policy allows: read_only or request_gen
        #[arg(long)]
        role: Option<String>,
        /// Token lifetime for this approval, overriding the policy
        #[arg(long, conflicts_with = "no_expiry")]
        expires_in_secs: Option<i64>,
        /// Give this approval a token that does not expire, overriding the policy
        #[arg(long)]
        no_expiry: bool,
    },
    Reject { code_or_id: String },
    /// Show the policy, or change it when an option is given
    Policy {
        /// ask, auto-approve or auto-reject
        #[arg(long)]
        mode: Option<String>,
        /// Most a paired agent can get: read_only or request_gen
        #[arg(long)]
        role: Option<String>,
        /// Lifetime of tokens granted from now on, 60 seconds to 90 days
        #[arg(long, conflicts_with = "no_expiry")]
        token_lifetime_secs: Option<i64>,
        /// Granted tokens do not expire (the default)
        #[arg(long)]
        no_expiry: bool,
        /// Projects whose requests are approved without asking, by name or id, comma
        /// separated; replaces the list
        #[arg(long = "auto-approve-projects", value_delimiter = ',', conflicts_with = "ask_for_every_project")]
        auto_approve_projects: Vec<String>,
        /// Empty the list of projects approved without asking
        #[arg(long)]
        ask_for_every_project: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum AgentsCmd {
    /// Paired agents with role, projects, state and where each was last seen
    List,
    /// What one agent has done: ledger entries, tasks, scans and recent requests per project
    Activity {
        name: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Confine agents to a project's Include scope, or lift that (project by name or id)
    Scope {
        project: String,
        /// Lift the confinement instead of setting it
        #[arg(long)]
        off: bool,
    },
    /// Take a project away from an agent; taking its last project revokes the credential
    RemoveProject { agent: String, project: String },
    /// Make an agent credential without a pairing request. It behaves exactly like a paired
    /// one. Prints only the token on stdout (the whole result with --json); revoke it with
    /// `spidertron tokens revoke <token id>`
    Create {
        /// Name the agent is attributed as
        name: String,
        /// Projects by name or id, comma separated; the node's active project when absent
        #[arg(long = "projects", value_delimiter = ',')]
        projects: Vec<String>,
        /// request_gen or read_only
        #[arg(long, default_value = "request_gen")]
        role: String,
        /// Lifetime such as 1h, 8h, 24h, 7d, a number of seconds, or never
        #[arg(long, default_value = "24h")]
        expires_in: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum ReplaySessionCmd {
    List,
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value_t = false)]
        tls: bool,
        #[arg(long)]
        raw_file: PathBuf,
    },
    Send {
        session_id: String,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = "auto")]
        protocol: String,
    },
    Entries { session_id: String },
    Delete { session_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum ReplayGroupCmd {
    List,
    SaveJson { file: PathBuf },
    Run {
        group_id: String,
        #[arg(long)]
        session: Option<String>,
    },
    Delete { group_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum SequencerCmd {
    Analyze {
        /// Newline-delimited file of token samples
        #[arg(long)]
        file: PathBuf,
        /// raw, hex, base64, base64_url, url_decode
        #[arg(long, default_value = "raw")]
        decode_mode: String,
    },
    Jwt {
        token: String,
        #[arg(long)]
        secret: Option<String>,
    },
    Saml {
        input: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum CurlCmd {
    Import { command: String },
    Export {
        #[arg(long, default_value = "http")]
        scheme: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long)]
        raw_file: PathBuf,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum FuzzCmd {
    List,
    Start {
        #[arg(long, default_value = "CLI Fuzz")]
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value_t = false)]
        tls: bool,
        /// Attack mode: sniper, battering_ram, pitchfork, cluster_bomb
        #[arg(long, default_value = "sniper")]
        mode: String,
        #[arg(long)]
        template_file: PathBuf,
        /// Comma-separated payload list (repeat --payload-set for multiple sets)
        #[arg(long = "payload-set")]
        payload_sets: Vec<String>,
        #[arg(long, default_value = "")]
        grep: String,
        #[arg(long, default_value_t = 4)]
        concurrency: u32,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long)]
        pool: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = false)]
        require_in_scope: bool,
    },
    Results { job_id: String },
    Checkpoint { job_id: String },
    Pause { job_id: String },
    Resume { job_id: String },
    ResumeInterrupted {
        job_id: String,
        #[arg(long, default_value_t = false)]
        allow_non_idempotent: bool,
    },
    ReassignPool {
        job_id: String,
        #[arg(long)]
        pool_id: Option<String>,
    },
    Cancel { job_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum FindingCmd {
    List,
    Create {
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "medium")]
        severity: String,
        #[arg(long, default_value = "manual")]
        category: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = "")]
        evidence: String,
        #[arg(long, default_value = "")]
        remediation: String,
        #[arg(long)]
        exchange_id: Option<String>,
    },
    SetStatus {
        finding_id: String,
        /// open, confirmed, false_positive, fixed
        status: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum ResearchCmd {
    /// Fetch explicitly listed sources and record provenance in the separate research ledger
    Run {
        /// Required acknowledgement; research never runs implicitly
        #[arg(long, default_value_t = false)]
        enable: bool,
        /// Exact domain for this run; must also be in the node operator's research allowlist
        #[arg(long = "allow-domain", required = true)]
        allowed_domains: Vec<String>,
        /// Exact HTTP(S) source URL; repeat for multiple sources
        #[arg(long = "source", required = true)]
        sources: Vec<String>,
        #[arg(long, default_value_t = 262_144)]
        max_bytes_per_source: usize,
        #[arg(long, default_value_t = 1_048_576)]
        max_total_bytes: usize,
        #[arg(long, default_value_t = 10_000)]
        timeout_ms: u64,
        /// Second opt-in for private/local sources; the node operator must also opt in
        #[arg(long, default_value_t = false)]
        allow_private_networks: bool,
    },
    /// List persisted citations and run limits; target exchange history is not included
    List,
}

#[derive(Subcommand, Debug, Clone)]
enum WsCmd {
    Frames { exchange_id: String },
    /// View RFC 6455 reassembled messages (fragments, control frames, deflate, diagnostics)
    Messages { exchange_id: String },
    Inject {
        exchange_id: String,
        #[arg(long, default_value = "client_to_server")]
        direction: String,
        #[arg(long, default_value_t = 1)]
        opcode: u8,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        base64: Option<String>,
    },
    /// List saved reconnectable WebSocket conversations
    Conversations,
    /// Save a WebSocket conversation JSON definition
    SaveConversation { file: PathBuf },
    /// Reconnect and independently replay a saved WebSocket conversation
    Replay { conversation_id: String },
}

#[derive(Subcommand, Debug, Clone)]
enum RewriteCmd {
    List,
    Add {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "request")]
        direction: String,
        #[arg(long, default_value = "header")]
        target: String,
        #[arg(long)]
        pattern: String,
        #[arg(long)]
        replacement: String,
        #[arg(long, default_value_t = false)]
        regex: bool,
    },
    Delete { rule_id: String },
}

pub(crate) struct ApiClient {
    host: String,
    port: u16,
    token: Option<String>,
    actor: String,
    actor_kind: String,
    task: Option<String>,
    api_version: String,
    idempotency_key: Option<String>,
    /// Sent as `X-Spidertron-Pairing-Secret` while an agent collects its pairing result.
    pairing_secret: Option<String>,
}

/// Pairing codes compare without dashes, spaces or case.
fn normalize_pairing_code(text: &str) -> String {
    text.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

/// The pending request an operator means by a pairing code or a request id.
async fn resolve_pairing_request(client: &ApiClient, code_or_id: &str) -> Result<String> {
    let overview = client.request_json("GET", "/api/pairing", None).await?;
    let wanted = normalize_pairing_code(code_or_id);
    let requests = overview["requests"].as_array().cloned().unwrap_or_default();
    let matches: Vec<&Value> = requests.iter().filter(|request| {
        request["id"].as_str() == Some(code_or_id.trim())
            || (!wanted.is_empty() && normalize_pairing_code(request["pairing_code"].as_str().unwrap_or("")) == wanted)
    }).collect();
    match matches.as_slice() {
        [one] if one["status"] == "pending" => Ok(one["id"].as_str().unwrap_or_default().to_string()),
        [one] => Err(anyhow!("pairing request for agent '{}' is already {}", one["agent_name"].as_str().unwrap_or("?"), one["status"].as_str().unwrap_or("decided"))),
        [] => Err(anyhow!("no pairing request has that code or id; the whole code must match (run `spidertron pairing list`)")),
        _ => Err(anyhow!("more than one pairing request matches; use the request id")),
    }
}

impl ApiClient {
    pub(crate) fn new(cli: &Cli) -> Result<Self> {
        let api_url = nodes::resolve_api(cli)?.url;
        let stripped = api_url
            .trim()
            .strip_prefix("http://")
            .unwrap_or(api_url.trim());
        let authority = stripped.split('/').next().unwrap_or("127.0.0.1:8443");
        let (host, port) = spidertron_core::http::split_host_port(authority, 8443);
        Ok(Self {
            host,
            port,
            token: cli.token.clone(),
            actor: cli.actor.clone(),
            actor_kind: cli.actor_kind.clone(),
            task: cli.task.clone(),
            api_version: cli.api_version.clone(),
            idempotency_key: cli.idempotency_key.clone(),
            pairing_secret: None,
        })
    }

    pub(crate) async fn request_bytes(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>)> {
        let mut stream = TcpStream::connect(format!("{}:{}", self.host, self.port)).await?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nX-Spidertron-API-Version: {}\r\nX-Spidertron-Actor: {}\r\nX-Spidertron-Actor-Kind: {}\r\n",
            self.host, self.port, self.api_version, self.actor, self.actor_kind
        );
        if let Some(ref tok) = self.token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(ref tid) = self.task {
            req.push_str(&format!("X-Spidertron-Task: {tid}\r\n"));
        }
        if let Some(ref idem) = self.idempotency_key {
            req.push_str(&format!("Idempotency-Key: {idem}\r\n"));
        }
        if let Some(ref secret) = self.pairing_secret {
            req.push_str(&format!("X-Spidertron-Pairing-Secret: {secret}\r\n"));
        }
        let mut wire = req.into_bytes();
        match body {
            Some(b) => {
                wire.extend_from_slice(format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n", b.len()).as_bytes());
                wire.extend_from_slice(b);
            }
            None => wire.extend_from_slice(b"\r\n"),
        }
        // The node may answer (for example 401 or 403) and close before it has read the whole
        // request body. Writing the rest then fails with a reset or abort (Windows: os error
        // 10053), but the answer is already waiting to be read, so read it before giving up.
        let write_result = async {
            stream.write_all(&wire).await?;
            stream.flush().await
        }
        .await;

        let mut leftover = Vec::new();
        let raw = match read_raw_http_response(&mut stream, &mut leftover, method).await {
            Ok(raw) => raw,
            Err(read_err) => return Err(match write_result {
                Err(write_err) => anyhow::Error::from(write_err),
                Ok(()) => anyhow::Error::from(read_err),
            }),
        };
        let parsed = parse_raw_response(&raw).map_err(|e| anyhow!("{e}"))?;
        let offset = find_header_end(&raw).map(|(_, o, _)| o).unwrap_or(raw.len());
        let body_bytes = decoded_body_view(&raw, &parsed.headers, offset);
        Ok((parsed.status_code, body_bytes))
    }

    pub(crate) async fn request_json(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let payload = body.map(|v| serde_json::to_vec(&v).unwrap_or_default());
        let (status, bytes) = self.request_bytes(method, path, payload.as_deref()).await?;
        let val: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
        if status >= 400 {
            return Err(anyhow!("API error ({status}): {val}"));
        }
        Ok(val)
    }

    pub(crate) async fn resolve_project_id(&self, explicit: &Option<String>) -> Result<String> {
        if let Some(p) = explicit {
            return Ok(p.clone());
        }
        let st = self.request_json("GET", "/api/status", None).await?;
        st.get("active_project_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("could not determine active project id"))
    }
}

/// Which node an agent just paired with and the addresses it should use from now on.
/// Never carries a token. With an explicit `--api-url` no other node is contacted: what is
/// known comes from that node's `/api/status`, read with the agent's new token.
async fn paired_node_summary(cli: &Cli, token: Option<&str>) -> Value {
    let Ok(resolved) = nodes::resolve_api(cli) else { return Value::Null };
    let record = resolved.record.clone();
    let mut proxy = record.as_ref().and_then(|r| r.primary_proxy().map(str::to_string));
    let mut node = record.as_ref().map(|r| json!({ "kind": r.kind, "version": r.version, "instance_id": r.instance_id, "pid": r.pid }));
    if proxy.is_none() || node.is_none() {
        if let (Some(token), Ok(mut probe)) = (token, ApiClient::new(cli)) {
            probe.token = Some(token.to_string());
            probe.pairing_secret = None;
            if let Ok(status) = probe.request_json("GET", "/api/status", None).await {
                proxy = proxy.or_else(|| status["proxy_addr"].as_str().map(str::to_string));
                node = node.or_else(|| status["version"].as_str().map(|version| json!({ "version": version, "node_id": status["node_id"] })));
            }
        }
    }
    json!({
        "api_url": resolved.url,
        "api_url_is_default": spidertron_core::node_discovery::same_api_address(&resolved.url, spidertron_core::node_discovery::DEFAULT_API_URL),
        "api_url_chosen_by": if resolved.explicit { "api_url_option" } else if resolved.record.is_some() { "discovery" } else { "default" },
        "proxy_addr": proxy,
        "node": node,
    })
}

fn merge_node_summary(out: &mut Value, node: &Value) {
    if let (Some(obj), Some(extra)) = (out.as_object_mut(), node.as_object()) {
        for (key, value) in extra {
            obj.insert(key.clone(), value.clone());
        }
    }
}

fn print_node_summary(node: &Value) {
    let api_url = node["api_url"].as_str().unwrap_or_default();
    let text = |n: &serde_json::Map<String, Value>, key: &str| n.get(key).and_then(Value::as_str).unwrap_or("?").to_string();
    match node["node"].as_object() {
        Some(n) if n.contains_key("instance_id") => println!("Paired with: {} node v{} (instance {}) at {api_url}",
            text(n, "kind"), text(n, "version"), text(n, "instance_id")),
        Some(n) => println!("Paired with: node {} v{} at {api_url}", text(n, "node_id"), text(n, "version")),
        None => println!("Paired with: the node at {api_url}"),
    }
    if node["api_url_is_default"] != true {
        println!("Control API: {api_url} (pass --api-url {api_url} or set SPIDERTRON_API_URL={api_url})");
    }
    if let Some(proxy) = node["proxy_addr"].as_str() {
        println!("Proxy: {proxy} (send HTTP traffic through it to have it recorded in the same project)");
    }
}

fn pairing_project_list(view: &Value) -> String {
    let ids: Vec<&str> = view["project_ids"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
    if ids.is_empty() { "-".into() } else { ids.join(", ") }
}

/// A project id from a name or an id, as the operator typed it.
async fn resolve_project_ref(client: &ApiClient, wanted: &str) -> Result<String> {
    let projects = client.request_json("GET", "/api/projects", None).await?;
    let list = projects["projects"].as_array().cloned().unwrap_or_default();
    list.iter().find(|p| p["id"] == wanted)
        .or_else(|| list.iter().find(|p| p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(wanted))))
        .and_then(|p| p["id"].as_str().map(str::to_string))
        .ok_or_else(|| anyhow!("unknown project '{wanted}'"))
}

pub(crate) fn urlencode(s: &str) -> String {
    let bytes = spidertron_core::codec::apply_single(s.as_bytes(), &CodecOp::UrlEncode)
        .unwrap_or_else(|_| s.as_bytes().to_vec());
    String::from_utf8_lossy(&bytes).to_string()
}

pub(crate) fn print_output(json_mode: bool, val: &Value) {
    if json_mode {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
    } else {
        println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
    }
}

fn crawl_depth_summary(job: &Value) -> String {
    let limit = job["max_depth"].as_u64().map(|n| n.to_string()).unwrap_or_else(|| "unknown".into());
    let reached = job["pages_by_depth"].as_array().and_then(|counts|
        counts.iter().rposition(|n| n.as_u64().is_some_and(|n| n > 0)));
    if let Some(depth) = reached {
        format!("depth={depth}/{limit}")
    } else if job["metadata_responses"].is_object() {
        format!("observed_depth=none depth_limit={limit}")
    } else {
        format!("observed_depth=unrecorded depth_limit={limit}")
    }
}

fn crawl_http_status_row(depth: usize, counts: &Value) -> Option<String> {
    let mut rows = Vec::new();
    for (status, value) in counts.as_object()? {
        if let Some(count) = value.as_u64().filter(|n| *n > 0) {
            let label = if status == "unavailable" { "no parsed status" } else { status };
            rows.push(format!("{label}={count}"));
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(format!("HTTP responses at depth {depth} ({})", rows.join(", ")))
}

fn print_crawl_response_counts(job: &Value) {
    if let Some(count) = job["branch_start_url_count"].as_u64() {
        println!("Branch starting URLs supplied: {count}. Starting URLs are at depth 0, including previously recorded pages.");
    }
    if let Some(counts) = job["pages_by_depth"].as_array().filter(|counts| !counts.is_empty()) {
        let rows: Vec<_> = counts.iter().enumerate()
            .filter_map(|(depth, value)| value.as_u64().map(|count| format!("{depth}={count}")))
            .collect();
        println!("Navigation pages by depth: {}", rows.join(", "));
    }
    if let Some(depths) = job["http_status_counts_by_depth"].as_array() {
        for (depth, counts) in depths.iter().enumerate() {
            if let Some(row) = crawl_http_status_row(depth, counts) {
                println!("{row}");
            }
        }
    }
    if let (Some(discovery), Some(other), Some(depths)) = (
        job["metadata_responses"]["discovery"].as_u64(), job["metadata_responses"]["other"].as_u64(),
        job["pages_by_depth"].as_array(),
    ) {
        let navigation: u64 = depths.iter().filter_map(Value::as_u64).sum();
        println!("Captured responses: navigation_pages={navigation} discovery_metadata={discovery} other_metadata={other}");
    }
    if let (Some(samples), Some(total)) = (
        job["security_metadata_samples"].as_array().filter(|rows| !rows.is_empty()),
        job["metadata_responses"]["other"].as_u64(),
    ) {
        println!("Security metadata responses ({} of {total} captured)", samples.len());
        for sample in samples {
            if let (Some(path), Some(id)) = (sample["path"].as_str(), sample["exchange_id"].as_str()) {
                let status = sample["status_code"].as_u64().map(|code| format!("HTTP {code}"))
                    .unwrap_or_else(|| "No parsed status".into());
                println!("  {} · {status} · exchange {}", path.escape_debug(), id.escape_debug());
            }
        }
    }
    if let Some(missing) = job["metadata_responses_missing"].as_u64() {
        println!("Metadata attempts without a captured response: {missing}");
    }
    if let Some(missing) = job["navigation_responses_missing"].as_u64() {
        println!("Navigation attempts without a captured response: {missing}");
    }
}

fn scan_report_label(job: &Value) -> &'static str {
    if job["operation"] == "selected_audit" {
        "Site Map audit"
    } else if job["branch_path_prefix"].is_string() {
        "Site Map crawl"
    } else {
        "Quickscan"
    }
}

fn sampled_header_outcomes(samples: &[Value], group: &str, rule: &str) -> Option<(usize, usize, usize)> {
    let (mut signals, mut clear, mut inapplicable) = (0, 0, 0);
    for sample in samples {
        match sample[group].get(rule) {
            Some(Value::Bool(true)) => signals += 1,
            Some(Value::Bool(false)) => clear += 1,
            Some(Value::Null) => inapplicable += 1,
            _ => {}
        }
    }
    (signals + clear + inapplicable > 0).then_some((signals, clear, inapplicable))
}

fn print_passive_evidence(job: &Value) {
    if job["operation"] == "selected_audit" {
        for (key, label) in [
            ("selected_records_without_status", "without an HTTP status"),
            ("selected_records_without_response_bytes", "with a status but no response bytes"),
        ] {
            if let Some(count) = job[key].as_u64().filter(|n| *n > 0) {
                println!("Excluded capture records {label} ({count})");
            }
        }
    }
    if let Some(rows) = job["passive_check_coverage"].as_array() {
        for row in rows {
            print!("{} responses={} findings_created={}", row["check_id"].as_str().unwrap_or(""),
                row["responses_inspected"], row["findings_created"]);
            for key in ["signals_detected", "findings_suppressed", "storage_errors", "bodies_incomplete"] {
                if let Some(value) = row[key].as_u64() {
                    print!(" {key}={value}");
                }
            }
            println!();
            if row["check_id"] == "passive.security_headers" {
                let samples = row["recent_responses"].as_array().map(Vec::as_slice).unwrap_or_default();
                for sample in samples {
                    let reason = match sample["body_inspection"].as_str() {
                        Some("prefix_only") => "only the saved body prefix was inspected",
                        Some("decode_failed") => "body skipped because decoding failed",
                        Some("unsupported_encoding") => "body skipped because the encoding is unsupported",
                        _ => continue,
                    };
                    println!("  {}: {reason}", sample["exchange_id"].as_str().unwrap_or(""));
                }
                for (group, rule) in [
                    ("page_header_checks", "missing_csp"),
                    ("page_header_checks", "missing_clickjacking_protection"),
                    ("page_header_checks", "missing_x_content_type_options"),
                    ("enforced_csp_checks", "empty_csp"),
                    ("enforced_csp_checks", "csp_allows_unsafe_inline_script"),
                ] {
                    let total = &row["header_check_totals"][rule];
                    if let (Some(signals), Some(clear), Some(inapplicable)) =
                        (total["signal"].as_u64(), total["no_signal"].as_u64(), total["not_applicable"].as_u64())
                    {
                        println!("  {rule} across all responses (signal={signals}, no_signal={clear}, not_applicable={inapplicable})");
                    } else if let Some((signals, clear, inapplicable)) = sampled_header_outcomes(samples, group, rule) {
                        println!("  {rule} in retained samples (signal={signals}, no_signal={clear}, not_applicable={inapplicable})");
                    }
                }
                if let Some(count) = row["responses_omitted"].as_u64().filter(|n| *n > 0) {
                    println!("  Older response samples omitted ({count})");
                }
            }
        }
    }
}

fn print_depth_pages(id: &str, depth: u32, data: Value) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct SavedRequest {
        sequence_num: i64,
        exchange_id: String,
        status_code: Option<u16>,
        method: String,
        #[serde(flatten)]
        url: spidertron_core::crawl::CrawlUrl,
    }

    #[derive(serde::Deserialize)]
    struct Page {
        captured: u32,
        pages: Vec<SavedRequest>,
        next_after: Option<i64>,
    }

    let page: Page = serde_json::from_value(data)?;
    println!("Scan {} · depth {} · {} captured · {} on this page", id.escape_debug(), depth, page.captured, page.pages.len());
    for row in page.pages {
        let status = row.status_code.map(|s| s.to_string()).unwrap_or_else(|| "no status".into());
        println!("#{} [{}] {} {} · exchange {}", row.sequence_num, status, row.method.escape_debug(),
            row.url.display_url().escape_debug(), row.exchange_id.escape_debug());
    }
    if let Some(cursor) = page.next_after {
        println!("Next page with --after {cursor}");
    }
    Ok(())
}

fn print_saved_scan_report(job: &Value) {
    println!("{} {} [{}] {}", scan_report_label(job), job["id"].as_str().unwrap_or(""),
        job["status"].as_str().unwrap_or(""), job["seed_url"].as_str().unwrap_or(""));
    let selected = job["operation"] == "selected_audit";
    if !selected {
        if let Some(mode) = job["mode"].as_str() {
            println!("Crawl mode {mode}");
        }
    }
    if selected || job["mode"] == "crawl_and_audit" {
        if let Some(level) = job["audit_level"].as_str() {
            println!("Audit level {level}");
        }
    }
    if let Some(count) = job["audit_requests_sent"].as_u64() {
        println!("Active audit requests sent {count}");
    }
    if selected && job["audit_level"] == "passive" {
        println!("Stored responses only");
    } else if let Some(rate) = job["requests_per_second"].as_f64() {
        println!("Job rate limit {rate} req/s");
    }
    if selected {
        println!("Items processed {}/{}", job["audit_items_done"], job["audit_items_total"]);
    } else {
        println!("Pages {}/{} {}", job["pages_crawled"], job["max_pages"], crawl_depth_summary(job));
        print_crawl_response_counts(job);
    }
    println!("New findings {}", job["findings_count"]);
    print_passive_evidence(job);
    if let Some(reason) = job["error_text"].as_str().filter(|s| !s.is_empty()) {
        println!("Stop reason: {reason}");
    }
}

fn print_sitemap_node(node: &Value, depth: usize) {
    let indent = "  ".repeat(depth);
    let kind = node["kind"].as_str().unwrap_or("");
    let label = node["label"].as_str().unwrap_or("");
    let prefix = match kind {
        "host" => "●",
        "directory" => "▸",
        _ => "·",
    };
    let scope_tag = if kind == "host" && node["in_scope"].as_bool().unwrap_or(false) {
        " [IN SCOPE]"
    } else {
        ""
    };
    let reqs = node["request_count"].as_u64().unwrap_or(0);
    let status = node["latest_status_code"]
        .as_u64()
        .map(|s| format!(" {s}"))
        .unwrap_or_default();
    let methods: Vec<&str> = node["methods"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let method_str = if methods.is_empty() {
        String::new()
    } else {
        format!(" [{}]", methods.join(","))
    };
    let fcount = node["subtree_finding_count"].as_u64().unwrap_or(0);
    let ftag = if fcount > 0 {
        let sev = node["subtree_max_severity"].as_str().unwrap_or("info");
        format!(" !{fcount} ({sev})")
    } else {
        String::new()
    };
    println!("{indent}{prefix} {label}{scope_tag}{method_str}{status} ({reqs} req){ftag}");
    if let Some(children) = node["children"].as_array() {
        for ch in children {
            print_sitemap_node(ch, depth + 1);
        }
    }
}

/// Parse one decoder operation: a plain name (`base64_decode`), a JSON object, or a name with
/// `key=value` parameters after a colon whose values go through `input::read_value`.
fn parse_codec_op(spec: &str) -> Result<CodecOp> {
    let spec = spec.trim();
    if spec.starts_with('{') {
        return serde_json::from_str(spec).map_err(|e| anyhow!("invalid codec op JSON: {e}"));
    }
    let Some((name, params)) = spec.split_once(':') else {
        return serde_json::from_value(Value::String(spec.to_string()))
            .map_err(|_| anyhow!("unknown codec op '{spec}'"));
    };
    let mut fields = serde_json::Map::new();
    for pair in params.split(',').filter(|p| !p.trim().is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| anyhow!("parameter '{pair}' of {name} needs the form name=value"))?;
        let key = key.trim();
        let value = match key {
            "key" | "iv" => {
                let bytes = input::read_value(value)?;
                fields.insert(format!("{key}_hex"), Value::String(hex::encode(bytes)));
                continue;
            }
            "min_length" => Value::from(value.trim().parse::<u64>().map_err(|_| anyhow!("min_length must be a number"))?),
            _ => Value::String(input::read_value_text(value)?),
        };
        fields.insert(key.to_string(), value);
    }
    serde_json::from_value(json!({ name: Value::Object(fields) }))
        .map_err(|e| anyhow!("invalid parameters for {name}: {e}"))
}

fn main() -> Result<()> {
    // Run on an 8 MiB stack so Windows (1 MiB default main-thread stack) matches Linux/macOS
    // even in unoptimized debug builds of the large CLI subcommand state machine.
    std::thread::Builder::new()
        .name("spidertron-cli".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()?;
            rt.block_on(async_main())
        })?
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
}

async fn async_main() -> Result<()> {
    let cli = Cli::parse();

    if cli.about {
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&spidertron_core::build_info::build_info())?
            );
        } else {
            println!("{}", spidertron_core::build_info::format_about_block("spidertron"));
        }
        return Ok(());
    }

    let Some(command) = cli.command.clone() else {
        return Err(anyhow!("a subcommand is required (run `spidertron --help`)"));
    };

    if let Commands::Decode {
        ref input,
        smart,
        ref ops,
        ref inputs,
        ref output_file,
    } = command
    {
        let loaded = inputs.read(&cli, input.as_deref()).await?;
        if let input::InputOrigin::Exchange { exchange_id, part, .. } = &loaded.origin {
            eprintln!("input: {part} of exchange {exchange_id} ({} bytes)", loaded.bytes.len());
        }
        let input_bytes = loaded.bytes;
        if smart {
            let res = smart_decode(&input_bytes, 8, DEFAULT_MAX_CODEC_DECOMPRESSED_BYTES);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                for l in &res.layers {
                    println!(
                        "Layer {} [{}] ({} bytes): {}",
                        l.depth, l.detected_encoding, l.byte_len, l.output_text
                    );
                }
                if res.layers.is_empty() {
                    println!("(no nested encodings detected)");
                }
                if let Some(ref reason) = res.stopped_reason {
                    eprintln!("Stopped: {reason}");
                }
            }
            return Ok(());
        }
        if ops.is_empty() {
            return Err(anyhow!(
                "provide one or more codec ops or pass --smart for automatic detection"
            ));
        }
        let parsed_ops: Vec<CodecOp> = ops.iter().map(|s| parse_codec_op(s)).collect::<Result<_>>()?;
        let steps = apply_pipeline(&input_bytes, &parsed_ops)?;
        let last_bytes = match steps.last() {
            Some(last) => base64::engine::general_purpose::STANDARD.decode(&last.output_base64)?,
            None => Vec::new(),
        };
        if let Some(path) = output_file {
            input::write_output_bytes(Some(path), &last_bytes)?;
            eprintln!("wrote {} bytes to {}", last_bytes.len(), path.display());
        }
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&steps)?);
        } else if output_file.is_none() {
            match std::str::from_utf8(&last_bytes) {
                Ok(text) => println!("{text}"),
                Err(_) => {
                    eprintln!("(the output is binary, {} bytes; shown as a hexdump; use --output-file for the raw bytes)", last_bytes.len());
                    print!("{}", spidertron_core::codec::format_hexdump(&last_bytes));
                }
            }
        }
        return Ok(());
    }

    if let Commands::Compare {
        left_exchange: None,
        right_exchange: None,
        left_file: Some(ref lf),
        right_file: Some(ref rf),
        ref mode,
        mask_volatile,
        ref mask_headers,
        ref mask_regexes,
        ..
    } = command
    {
        let left = std::fs::read(lf)?;
        let right = std::fs::read(rf)?;
        let diff_mode = match mode.to_ascii_lowercase().as_str() {
            "word" => DiffMode::Word,
            "byte" => DiffMode::Byte,
            "structured" => DiffMode::Structured,
            _ => DiffMode::Line,
        };
        let mask = MaskConfig {
            mask_volatile_headers: mask_volatile,
            mask_headers: mask_headers.clone(),
            mask_regexes: mask_regexes.clone(),
        };
        let res = compare_messages(&left, &right, diff_mode, &mask);
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    if let Commands::Inspect {
        exchange_id: None,
        raw_file: Some(ref path),
        ..
    } = command
    {
        let raw = std::fs::read(path)?;
        let res = spidertron_core::inspector::inspect_http_message(
            &raw,
            spidertron_core::http::DEFAULT_MAX_DECODED_BYTES,
        );
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    if let Commands::Update { check } = command {
        let exe = std::env::current_exe()?;
        let json_mode = cli.json;
        if check {
            let outcome = tokio::task::spawn_blocking(move || {
                spidertron_core::updater::check_for_updates(&exe)
            })
            .await?
            .map_err(|e| anyhow!("{e}"))?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                match outcome {
                    spidertron_core::updater::CheckOutcome::UpToDate { current_version } => {
                        println!("spidertron {current_version}: up to date");
                    }
                    spidertron_core::updater::CheckOutcome::UpdateAvailable {
                        current_version,
                        latest_version,
                        ..
                    } => {
                        println!(
                            "spidertron {current_version}: update available -> v{latest_version} (run `spidertron update` to install)"
                        );
                    }
                    spidertron_core::updater::CheckOutcome::AlreadyInstalledPendingRestart {
                        running_version,
                        installed_version,
                    } => {
                        println!(
                            "Installed v{installed_version} on disk (this binary is v{running_version}). Restart any running daemon/desktop processes."
                        );
                    }
                }
            }
        } else {
            let outcome = tokio::task::spawn_blocking(move || {
                spidertron_core::updater::apply_update_with_progress(&exe, &mut |ev| {
                    if !json_mode {
                        match ev {
                            spidertron_core::updater::UpdateEvent::Status(msg) => {
                                eprintln!("spidertron update: {msg}");
                            }
                            spidertron_core::updater::UpdateEvent::Download { received, total } => {
                                if let Some(tot) = total {
                                    let pct = (received as f64 / tot.max(1) as f64) * 100.0;
                                    eprintln!("spidertron update: downloaded {received}/{tot} bytes ({pct:.0}%)");
                                } else {
                                    eprintln!("spidertron update: downloaded {received} bytes");
                                }
                            }
                        }
                    }
                })
            })
            .await?
            .map_err(|e| anyhow!("{e}"))?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                match outcome {
                    spidertron_core::updater::ApplyOutcome::UpToDate { current_version } => {
                        println!("spidertron {current_version}: no newer stable release");
                    }
                    spidertron_core::updater::ApplyOutcome::Installed {
                        previous_version,
                        installed_version,
                    } => {
                        println!(
                            "Installed spidertron v{installed_version} (was v{previous_version}). Restart any running spidertrond or spidertron-desktop instances."
                        );
                    }
                    spidertron_core::updater::ApplyOutcome::AlreadyInstalledPendingRestart {
                        running_version,
                        installed_version,
                    } => {
                        println!(
                            "Installed v{installed_version} on disk (running v{running_version}). Restart any running spidertrond or spidertron-desktop instances."
                        );
                    }
                }
            }
        }
        return Ok(());
    }

    // Commands that live in their own modules. Each decides whether it needs the daemon, so
    // local tools such as `jwt` and `totp` work without one.
    match &command {
        Commands::Jwt(args) => return Box::pin(cmd_tokens::run_jwt(&cli, args.clone())).await,
        Commands::Artifact(args) => return Box::pin(cmd_artifact::run_artifact(&cli, args.clone())).await,
        Commands::Build(args) => return Box::pin(cmd_build::run_build(&cli, args.clone())).await,
        Commands::Sse(args) => return Box::pin(cmd_sse::run_sse(&cli, args.clone())).await,
        Commands::Browser(args) => return Box::pin(cmd_browser::run_browser(&cli, args.clone())).await,
        Commands::Chain(args) => return Box::pin(cmd_chain::run_chain(&cli, args.clone())).await,
        Commands::Webauthn(args) => return Box::pin(cmd_webauthn::run_webauthn(&cli, args.clone())).await,
        Commands::Totp(args) => return Box::pin(cmd_tokens::run_totp(&cli, args.clone())).await,
        _ => {}
    }

    if let Commands::Nodes = command {
        return nodes::run_nodes(&cli);
    }

    let mut client = ApiClient::new(&cli)?;

    match command {
        Commands::Pair { name, role, projects, add_to_token, wait_secs, request_id, secret } => {
            let (request_id, secret) = match request_id {
                Some(id) => {
                    let secret = secret.or_else(|| std::env::var("SPIDERTRON_PAIRING_SECRET").ok())
                        .ok_or_else(|| anyhow!("--request-id needs --secret or SPIDERTRON_PAIRING_SECRET"))?;
                    (id, secret)
                }
                None => {
                    let name = if add_to_token {
                        if client.token.is_none() {
                            return Err(anyhow!("--add-to-token needs the agent's own token (--token or SPIDERTRON_TOKEN)"));
                        }
                        if projects.is_empty() {
                            return Err(anyhow!("--add-to-token needs --projects"));
                        }
                        name.unwrap_or_default()
                    } else {
                        // A first request is anonymous; a stale token must not make it fail.
                        client.token = None;
                        name.ok_or_else(|| anyhow!("--name is required to ask for pairing"))?
                    };
                    let asked = client.request_json("POST", "/api/pair/request",
                        Some(json!({ "name": name, "role": role, "projects": projects }))).await?;
                    let code = asked["pairing_code"].as_str().unwrap_or_default().to_string();
                    if cli.json {
                        // One compact line first, so a caller can show the code while this waits.
                        println!("{}", serde_json::to_string(&asked).unwrap_or_default());
                    } else {
                        println!("Pairing code: {code}");
                        println!("Agent name:   {}", asked["agent_name"].as_str().unwrap_or(&name));
                        println!("Projects:     {}", pairing_project_list(&asked));
                        println!("Show this code to the operator and ask them to approve the pairing request with the same code in Spidertron (Agents view, or `spidertron pairing approve {code}`).");
                        if wait_secs == 0 {
                            println!("Request id:   {}", asked["request_id"].as_str().unwrap_or_default());
                            println!("Secret:       {}", asked["secret"].as_str().unwrap_or_default());
                            println!("Collect later with: spidertron pair --request-id <id> --secret <secret>");
                        }
                    }
                    use std::io::Write as _;
                    let _ = std::io::stdout().flush();
                    if wait_secs == 0 && asked["status"] == "pending" {
                        return Ok(());
                    }
                    (asked["request_id"].as_str().unwrap_or_default().to_string(), asked["secret"].as_str().unwrap_or_default().to_string())
                }
            };
            client.token = None;
            client.pairing_secret = Some(secret);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
            let path = format!("/api/pair/request/{request_id}");
            loop {
                let state = client.request_json("GET", &path, None).await?;
                match state["status"].as_str().unwrap_or("") {
                    "approved" if state["adds_to_existing_credential"] == true => {
                        let node = paired_node_summary(&cli, cli.token.as_deref()).await;
                        if cli.json {
                            let mut out = state.clone();
                            merge_node_summary(&mut out, &node);
                            print_output(true, &out);
                        } else {
                            println!("Approved. Your existing token now also covers: {}", pairing_project_list(&state));
                            print_node_summary(&node);
                        }
                        return Ok(());
                    }
                    "approved" => {
                        if state["token"].is_null() {
                            return Err(anyhow!("pairing was approved but the token has already been collected; ask to pair again"));
                        }
                        let node = paired_node_summary(&cli, state["token"].as_str()).await;
                        if cli.json {
                            let mut out = state.clone();
                            merge_node_summary(&mut out, &node);
                            print_output(true, &out);
                        } else {
                            println!("Approved as {}.", state["granted_role"].as_str().unwrap_or("?"));
                            println!("Token: {}", state["token"].as_str().unwrap_or_default());
                            println!("Projects: {}", pairing_project_list(&state));
                            println!("Use it with --token or SPIDERTRON_TOKEN, and name the project with --project <id>. It is shown once.");
                            print_node_summary(&node);
                        }
                        return Ok(());
                    }
                    "pending" => {
                        if std::time::Instant::now() >= deadline {
                            return Err(anyhow!("still waiting for the operator; collect later with: spidertron pair --request-id {request_id} --secret <secret>"));
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    other => return Err(anyhow!("pairing request was {other}")),
                }
            }
        }
        Commands::Pairing { cmd } => match cmd {
            PairingCmd::List => {
                let val = client.request_json("GET", "/api/pairing", None).await?;
                print_output(cli.json, &val);
            }
            PairingCmd::Approve { code_or_id, role, expires_in_secs, no_expiry } => {
                let expires_in_secs = if no_expiry { Some(0) } else { expires_in_secs };
                let id = resolve_pairing_request(&client, &code_or_id).await?;
                let val = client.request_json("POST", &format!("/api/pairing/requests/{id}/approve"),
                    Some(json!({ "role": role, "expires_in_secs": expires_in_secs }))).await?;
                print_output(cli.json, &val);
            }
            PairingCmd::Reject { code_or_id } => {
                let id = resolve_pairing_request(&client, &code_or_id).await?;
                let val = client.request_json("POST", &format!("/api/pairing/requests/{id}/reject"), Some(json!({}))).await?;
                print_output(cli.json, &val);
            }
            PairingCmd::Policy { mode, role, token_lifetime_secs, no_expiry, auto_approve_projects, ask_for_every_project } => {
                let overview = client.request_json("GET", "/api/pairing", None).await?;
                let mut policy = overview["policy"].clone();
                let unchanged = mode.is_none() && role.is_none() && token_lifetime_secs.is_none() && !no_expiry
                    && auto_approve_projects.is_empty() && !ask_for_every_project;
                if unchanged {
                    print_output(cli.json, &policy);
                } else {
                    if let Some(mode) = mode {
                        policy["mode"] = json!(mode.trim().to_ascii_lowercase().replace('-', "_"));
                    }
                    if let Some(role) = role {
                        policy["role"] = json!(role);
                    }
                    if let Some(secs) = token_lifetime_secs {
                        policy["token_lifetime_secs"] = json!(secs);
                    }
                    if no_expiry {
                        policy["token_lifetime_secs"] = Value::Null;
                    }
                    if ask_for_every_project {
                        policy["auto_approve_project_ids"] = json!([]);
                    }
                    if !auto_approve_projects.is_empty() {
                        let mut ids = Vec::new();
                        for wanted in &auto_approve_projects {
                            ids.push(resolve_project_ref(&client, wanted).await?);
                        }
                        policy["auto_approve_project_ids"] = json!(ids);
                    }
                    let val = client.request_json("PUT", "/api/pairing/policy", Some(policy)).await?;
                    print_output(cli.json, &val);
                }
            }
        },
        Commands::Agents { cmd } => match cmd {
            AgentsCmd::List => {
                let val = client.request_json("GET", "/api/agents", None).await?;
                print_output(cli.json, &val);
            }
            AgentsCmd::Activity { name, limit } => {
                let val = client.request_json("GET", &format!("/api/agents/{}/activity?limit={limit}", urlencode(&name)), None).await?;
                print_output(cli.json, &val);
            }
            AgentsCmd::Scope { project, off } => {
                let val = client.request_json("PUT", "/api/agents/scope",
                    Some(json!({ "project_id": project, "enforced": !off }))).await?;
                print_output(cli.json, &val);
            }
            AgentsCmd::Create { name, projects, role, expires_in } => {
                let lifetime = nodes::parse_lifetime(&expires_in)?;
                let val = client.request_json("POST", "/api/agents", Some(json!({
                    "name": name, "role": role, "projects": projects, "expires_in_secs": lifetime.unwrap_or(0),
                }))).await?;
                if cli.json {
                    let mut out = val.clone();
                    let api_url = nodes::resolve_api(&cli)?.url;
                    out["api_url"] = json!(api_url);
                    print_output(true, &out);
                } else {
                    // stdout carries the token alone so `TOKEN=$(spidertron agents create x)` works.
                    println!("{}", val["token"].as_str().unwrap_or_default());
                    let api_url = nodes::resolve_api(&cli)?.url;
                    let project = val["project_ids"][0].as_str().unwrap_or_default();
                    let expires = if lifetime.is_some() { format!("valid for {}", expires_in.trim()) } else { "does not expire".to_string() };
                    eprintln!("Created a {} credential for agent '{}' ({expires}); the token above is shown once.",
                        val["role"].as_str().unwrap_or("?"), val["name"].as_str().unwrap_or(&name));
                    eprintln!("Give the agent: SPIDERTRON_API_URL={api_url} SPIDERTRON_PROJECT={project} SPIDERTRON_TOKEN=<the token above>");
                    if let Some(proxy) = val["proxy_addr"].as_str() {
                        eprintln!("Proxy for its HTTP traffic: {proxy}");
                    }
                    eprintln!("Revoke with: spidertron tokens revoke {}", val["token_id"].as_str().unwrap_or_default());
                }
            }
            AgentsCmd::RemoveProject { agent, project } => {
                let overview = client.request_json("GET", "/api/agents", None).await?;
                let pid = resolve_project_ref(&client, &project).await?;
                let token_id = overview["agents"].as_array().into_iter().flatten()
                    .find(|a| (a["name"] == agent.as_str() || a["token_id"] == agent.as_str()) && a["state"] == "active")
                    .and_then(|a| a["token_id"].as_str())
                    .ok_or_else(|| anyhow!("no active paired agent named '{agent}'"))?
                    .to_string();
                let val = client.request_json("POST", &format!("/api/agents/{token_id}/projects/{pid}/remove"), Some(json!({}))).await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Status => {
            let val = client.request_json("GET", "/api/status", None).await?;
            print_output(cli.json, &val);
        }
        Commands::CaExport { format, out } => {
            let path = if format.eq_ignore_ascii_case("der") {
                "/api/ca.der"
            } else {
                "/api/ca.pem"
            };
            let (status, bytes) = client.request_bytes("GET", path, None).await?;
            if status >= 400 {
                return Err(anyhow!("CA export failed ({status})"));
            }
            if let Some(p) = out {
                std::fs::write(&p, &bytes)?;
                println!("Wrote {} bytes to {}", bytes.len(), p.display());
            } else {
                print!("{}", String::from_utf8_lossy(&bytes));
            }
        }
        Commands::Projects { cmd } => match cmd {
            ProjectCmd::List => {
                let val = client.request_json("GET", "/api/projects", None).await?;
                print_output(cli.json, &val);
            }
            ProjectCmd::Create {
                name,
                description,
                activate,
            } => {
                let val = client
                    .request_json(
                        "POST",
                        "/api/projects",
                        Some(json!({ "name": name, "description": description, "activate": activate })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            ProjectCmd::Use { project_id } => {
                let val = client
                    .request_json(
                        "POST",
                        "/api/projects/active",
                        Some(json!({ "project_id": project_id })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Tasks { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                TaskCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/tasks"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                TaskCmd::Create {
                    title,
                    description,
                    assignee,
                    external_ref,
                    activate,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/tasks"),
                            Some(json!({
                                "title": title,
                                "description": description,
                                "assignee": assignee,
                                "external_ref": external_ref,
                                "activate": activate
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                TaskCmd::Use { task_id } => {
                    let val = client
                        .request_json("POST", "/api/tasks/active", Some(json!({ "task_id": task_id })))
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Actions {
            filter_actor,
            filter_task,
            limit,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut qs = vec![format!("limit={limit}")];
            if let Some(a) = filter_actor {
                qs.push(format!("actor_name={}", urlencode(&a)));
            }
            if let Some(t) = filter_task {
                qs.push(format!("task_id={}", urlencode(&t)));
            }
            let val = client
                .request_json(
                    "GET",
                    &format!("/api/projects/{pid}/actions?{}", qs.join("&")),
                    None,
                )
                .await?;
            print_output(cli.json, &val);
        }
        Commands::History {
            host,
            method,
            search,
            httpql,
            filter_actor,
            filter_basis,
            filter_task,
            in_scope,
            limit,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut qs = vec![format!("limit={limit}")];
            if let Some(h) = host {
                qs.push(format!("host={}", urlencode(&h)));
            }
            if let Some(m) = method {
                qs.push(format!("method={}", urlencode(&m)));
            }
            if let Some(s) = search {
                qs.push(format!("search={}", urlencode(&s)));
            }
            if let Some(hq) = httpql {
                qs.push(format!("httpql={}", urlencode(&hq)));
            }
            if let Some(a) = filter_actor {
                qs.push(format!("actor_name={}", urlencode(&a)));
            }
            if let Some(b) = filter_basis {
                qs.push(format!("attribution_basis={}", urlencode(&b)));
            }
            if let Some(t) = filter_task {
                qs.push(format!("task_id={}", urlencode(&t)));
            }
            if in_scope {
                qs.push("in_scope_only=true".into());
            }
            let val = client
                .request_json(
                    "GET",
                    &format!("/api/projects/{pid}/exchanges?{}", qs.join("&")),
                    None,
                )
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else if let Some(arr) = val.as_array() {
                for row in arr {
                    println!(
                        "#{:<4} {:<6} {:<4} {:<24} {:<30} actor={:<12} src={:<8} basis={}",
                        row["sequence_num"].as_i64().unwrap_or(0),
                        row["method"].as_str().unwrap_or(""),
                        row["status_code"].as_u64().map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
                        row["host"].as_str().unwrap_or(""),
                        row["path"].as_str().unwrap_or(""),
                        row["actor_name"].as_str().unwrap_or(""),
                        row["source"].as_str().unwrap_or(""),
                        // Rows from a daemon that predates the field have none.
                        row["attribution_basis"].as_str().unwrap_or("unknown"),
                    );
                }
            }
        }
        Commands::Queries { cmd } => match cmd {
            QueryCmd::Catalog => {
                let val = client.request_json("GET", "/api/query/catalog", None).await?;
                print_output(cli.json, &val);
            }
            QueryCmd::Validate { query } => {
                let val = client
                    .request_json("POST", "/api/query/validate", Some(json!({ "query": query })))
                    .await?;
                print_output(cli.json, &val);
            }
            QueryCmd::List => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json("GET", &format!("/api/projects/{pid}/queries"), None)
                    .await?;
                print_output(cli.json, &val);
            }
            QueryCmd::Save {
                name,
                description,
                target,
                query,
            } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "POST",
                        &format!("/api/projects/{pid}/queries"),
                        Some(json!({
                            "name": name,
                            "description": description,
                            "target": target,
                            "query": query,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            QueryCmd::Delete { preset_id } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "DELETE",
                        &format!("/api/projects/{pid}/queries/{preset_id}"),
                        None,
                    )
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Capture { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                CaptureCmd::Show => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/capture"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                CaptureCmd::SetJson { file } => {
                    let txt = std::fs::read_to_string(file)?;
                    let body: Value = serde_json::from_str(&txt)?;
                    let val = client
                        .request_json("PUT", &format!("/api/projects/{pid}/capture"), Some(body))
                        .await?;
                    print_output(cli.json, &val);
                }
                CaptureCmd::Clear => {
                    let body =
                        serde_json::to_value(spidertron_core::httpql::CapturePolicy::default())?;
                    let val = client
                        .request_json("PUT", &format!("/api/projects/{pid}/capture"), Some(body))
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Sitemap { host, in_scope } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut qs = Vec::new();
            if let Some(h) = host {
                qs.push(format!("host={}", urlencode(&h)));
            }
            if in_scope {
                qs.push("in_scope_only=true".into());
            }
            let suffix = if qs.is_empty() {
                String::new()
            } else {
                format!("?{}", qs.join("&"))
            };
            let val = client
                .request_json("GET", &format!("/api/projects/{pid}/sitemap{suffix}"), None)
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "Site Map: {} host(s), {} node(s), {} exchange(s), {} active finding(s)",
                    val["total_hosts"].as_u64().unwrap_or(0),
                    val["total_nodes"].as_u64().unwrap_or(0),
                    val["total_exchanges"].as_u64().unwrap_or(0),
                    val["total_findings"].as_u64().unwrap_or(0),
                );
                if let Some(roots) = val["roots"].as_array() {
                    for root in roots {
                        print_sitemap_node(root, 0);
                    }
                }
            }
        }
        Commands::SitemapCrawl {
            node_id, mode, audit_level, max_pages, max_depth,
            engine, max_audit_requests, requests_per_second, no_wait,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut job = client.request_json(
                "POST", &format!("/api/projects/{pid}/sitemap/crawl"),
                Some(json!({
                    "node_id": node_id,
                    "mode": mode.replace('-', "_"),
                    "audit_level": audit_level.replace('-', "_"),
                    "max_pages": max_pages,
                    "max_depth": max_depth,
                    "engine": engine,
                    "max_audit_requests": max_audit_requests,
                    "requests_per_second": requests_per_second,
                })),
            ).await?;
            let jid = job["id"].as_str()
                .ok_or_else(|| anyhow!("missing Site Map crawl job id"))?.to_string();
            if !no_wait {
                while job["status"].as_str() == Some("running") {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    job = client.request_json(
                        "GET", &format!("/api/projects/{pid}/quickscan/{jid}"), None,
                    ).await?;
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&job)?);
            } else {
                println!(
                    "Site Map crawl {} [{}] {} | pages={}/{} {} findings={} passive_submissions={}",
                    jid, job["status"].as_str().unwrap_or(""),
                    job["seed_url"].as_str().unwrap_or(""),
                    job["pages_crawled"].as_u64().unwrap_or(0),
                    job["max_pages"].as_u64().unwrap_or(0),
                    crawl_depth_summary(&job),
                    job["findings_count"].as_u64().unwrap_or(0),
                    job["passive_responses_submitted"].as_u64().unwrap_or(0),
                );
                print_crawl_response_counts(&job);
                if let Some(err) = job["error_text"].as_str().filter(|s| !s.is_empty()) {
                    eprintln!("Error: {err}");
                }
            }
        }
        Commands::SitemapAudit {
            node_id, audit_level, max_audit_items, max_audit_requests,
            requests_per_second, allow_state_changing, no_wait,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut job = client.request_json(
                "POST", &format!("/api/projects/{pid}/sitemap/audit"),
                Some(json!({
                    "node_id": node_id,
                    "audit_level": audit_level.replace('-', "_"),
                    "max_audit_items": max_audit_items,
                    "max_audit_requests": max_audit_requests,
                    "requests_per_second": requests_per_second,
                    "allow_state_changing": allow_state_changing,
                })),
            ).await?;
            let jid = job["id"].as_str()
                .ok_or_else(|| anyhow!("missing Site Map audit job id"))?.to_string();
            if !no_wait {
                while job["status"].as_str() == Some("running") {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    job = client.request_json(
                        "GET", &format!("/api/projects/{pid}/quickscan/{jid}"), None,
                    ).await?;
                }
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&job)?);
            } else {
                println!(
                    "Site Map audit {} [{}] {} | items={}/{} probes={} findings={} passive_submissions={}",
                    jid, job["status"].as_str().unwrap_or(""),
                    job["selected_node_id"].as_str().unwrap_or(""),
                    job["audit_items_done"].as_u64().unwrap_or(0),
                    job["audit_items_total"].as_u64().unwrap_or(0),
                    job["audit_requests_sent"].as_u64().unwrap_or(0),
                    job["findings_count"].as_u64().unwrap_or(0),
                    job["passive_responses_submitted"].as_u64().unwrap_or(0),
                );
                if job["audit_level"] == "passive" {
                    print_passive_evidence(&job);
                }
                if let Some(err) = job["error_text"].as_str().filter(|s| !s.is_empty()) {
                    eprintln!("Error: {err}");
                }
            }
        }
        Commands::ScanReport { job_id, depth, after, limit } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let base = format!("/api/projects/{pid}/quickscan");
            if let Some(id) = job_id {
                if matches!(id.as_str(), "" | "." | "..") {
                    return Err(anyhow!("expected a scan job ID"));
                }
                let job_url = format!("{base}/{}", urlencode(&id));
                if let Some(depth) = depth {
                    let path = format!("{job_url}/pages/{depth}?after={}&limit={}", after.unwrap_or(0), limit.unwrap_or(50));
                    let page = client.request_json("GET", &path, None).await?;
                    if cli.json {
                        print_output(true, &page);
                    } else {
                        print_depth_pages(&id, depth, page)?;
                    }
                    return Ok(());
                }
                let job = client.request_json("GET", &job_url, None).await?;
                if cli.json {
                    print_output(true, &job);
                } else {
                    print_saved_scan_report(&job);
                }
            } else {
                let data = client.request_json("GET", &base, None).await?;
                if cli.json {
                    print_output(true, &data);
                } else {
                    let jobs = data.as_array().ok_or_else(|| anyhow!("expected a list of scan jobs"))?;
                    if jobs.is_empty() {
                        println!("No saved scan reports for this project.");
                    }
                    for job in jobs {
                        println!("{} [{}] {} {}", job["id"].as_str().unwrap_or(""), job["status"].as_str().unwrap_or(""),
                            scan_report_label(job), job["seed_url"].as_str().unwrap_or(""));
                    }
                }
            }
        }
        Commands::Show { exchange_id } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let val = client
                .request_json("GET", &format!("/api/projects/{pid}/exchanges/{exchange_id}"), None)
                .await?;
            print_output(cli.json, &val);
        }
        Commands::Replay {
            host,
            port,
            tls,
            raw_file,
            no_auto_cl,
            connect_ip,
            sni,
            protocol,
            session,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let raw_bytes = if let Some(path) = raw_file {
                std::fs::read(path)?
            } else {
                let mut buf = Vec::new();
                std::io::stdin().read_to_end(&mut buf)?;
                buf
            };
            let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
            let val = client
                .request_json(
                    "POST",
                    &format!("/api/projects/{pid}/replay/oneshot"),
                    Some(json!({
                        "target_host": host,
                        "target_port": port,
                        "use_tls": tls,
                        "raw_request_base64": b64,
                        "auto_content_length": !no_auto_cl,
                        "connect_ip": connect_ip,
                        "sni_override": sni,
                        "protocol": protocol,
                        "session_id": session,
                        "source": "cli"
                    })),
                )
                .await?;
            print_output(cli.json, &val);
        }
        Commands::Tokens { cmd } => match cmd {
            TokenCmd::List => {
                let val = client.request_json("GET", "/api/tokens", None).await?;
                print_output(cli.json, &val);
            }
            TokenCmd::Create {
                principal,
                name,
                role,
                project_ids,
                expires_in_secs,
            } => {
                let val = client
                    .request_json(
                        "POST",
                        "/api/tokens",
                        Some(json!({
                            "name": name,
                            "principal": principal,
                            "role": role,
                            "project_ids": project_ids,
                            "expires_in_secs": expires_in_secs,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            TokenCmd::Revoke { token_id } => {
                let val = client
                    .request_json("POST", &format!("/api/tokens/{token_id}/revoke"), Some(json!({})))
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Events { since, limit } => {
            let val = client
                .request_json("GET", &format!("/api/events?since={since}&limit={limit}"), None)
                .await?;
            print_output(cli.json, &val);
        }
        Commands::ReplaySessions { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                ReplaySessionCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/replay"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplaySessionCmd::Create {
                    name,
                    host,
                    port,
                    tls,
                    raw_file,
                } => {
                    let bytes = std::fs::read(raw_file)?;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/replay"),
                            Some(json!({
                                "name": name,
                                "target_host": host,
                                "target_port": port,
                                "use_tls": tls,
                                "raw_request_base64": b64,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplaySessionCmd::Send {
                    session_id,
                    session,
                    protocol,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/replay/{session_id}/send"),
                            Some(json!({
                                "session_id": session,
                                "protocol": protocol,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplaySessionCmd::Entries { session_id } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/replay/{session_id}/entries"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplaySessionCmd::Delete { session_id } => {
                    let val = client
                        .request_json(
                            "DELETE",
                            &format!("/api/projects/{pid}/replay/{session_id}"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::ReplayGroups { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                ReplayGroupCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/replay-groups"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplayGroupCmd::SaveJson { file } => {
                    let txt = std::fs::read_to_string(file)?;
                    let body: Value = serde_json::from_str(&txt)?;
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/replay-groups"),
                            Some(body),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplayGroupCmd::Run { group_id, session } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/replay-groups/{group_id}/run"),
                            Some(json!({ "session_id": session })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                ReplayGroupCmd::Delete { group_id } => {
                    let val = client
                        .request_json(
                            "DELETE",
                            &format!("/api/projects/{pid}/replay-groups/{group_id}"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Sequencer { cmd } => match cmd {
            SequencerCmd::Analyze { file, decode_mode } => {
                let txt = std::fs::read_to_string(file)?;
                let samples: Vec<String> = txt.lines().map(str::to_string).collect();
                let mode = match decode_mode.to_ascii_lowercase().as_str() {
                    "hex" => spidertron_core::sequencer::TokenDecodeMode::Hex,
                    "base64" => spidertron_core::sequencer::TokenDecodeMode::Base64,
                    "base64_url" | "base64url" => {
                        spidertron_core::sequencer::TokenDecodeMode::Base64Url
                    }
                    "url_decode" | "url" => spidertron_core::sequencer::TokenDecodeMode::UrlDecode,
                    _ => spidertron_core::sequencer::TokenDecodeMode::Raw,
                };
                let rep = spidertron_core::sequencer::analyze_tokens(&samples, mode);
                print_output(cli.json, &serde_json::to_value(rep)?);
            }
            SequencerCmd::Jwt { token, secret } => {
                let rep = spidertron_core::sequencer::inspect_jwt(&token, secret.as_deref());
                print_output(cli.json, &serde_json::to_value(rep)?);
            }
            SequencerCmd::Saml { input } => {
                let rep = spidertron_core::sequencer::inspect_saml(&input);
                print_output(cli.json, &serde_json::to_value(rep)?);
            }
        },
        Commands::Curl { cmd } => match cmd {
            CurlCmd::Import { command } => {
                let parsed = spidertron_core::curl::parse_curl_command(&command)
                    .map_err(|e| anyhow!("{e}"))?;
                let val = serde_json::to_value(parsed)?;
                print_output(cli.json, &val);
            }
            CurlCmd::Export {
                scheme,
                host,
                port,
                raw_file,
            } => {
                let bytes = std::fs::read(raw_file)?;
                let cmd_str = spidertron_core::curl::to_curl_command(&scheme, &host, port, &bytes)
                    .map_err(|e| anyhow!("{e}"))?;
                print_output(cli.json, &json!({ "command": cmd_str }));
            }
        },
        Commands::Fuzz { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                FuzzCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/fuzz"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::Start {
                    name,
                    host,
                    port,
                    tls,
                    mode,
                    template_file,
                    payload_sets,
                    grep,
                    concurrency,
                    delay_ms,
                    pool,
                    session,
                    require_in_scope,
                } => {
                    let tpl_bytes = std::fs::read(template_file)?;
                    let tpl_b64 = base64::engine::general_purpose::STANDARD.encode(&tpl_bytes);
                    let sets: Vec<Vec<String>> = payload_sets
                        .into_iter()
                        .map(|s| {
                            s.split(',')
                                .map(|item| item.trim().to_string())
                                .filter(|item| !item.is_empty())
                                .collect()
                        })
                        .collect();
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/fuzz"),
                            Some(json!({
                                "name": name,
                                "target_host": host,
                                "target_port": port,
                                "use_tls": tls,
                                "attack_mode": mode,
                                "template_base64": tpl_b64,
                                "payload_sets": sets,
                                "grep_pattern": grep,
                                "concurrency": concurrency,
                                "delay_ms": delay_ms,
                                "pool_id": pool,
                                "session_id": session,
                                "require_in_scope": require_in_scope,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::Results { job_id } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/results"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::Checkpoint { job_id } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/checkpoint"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::Pause { job_id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/pause"),
                            Some(json!({})),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::Resume { job_id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/resume"),
                            Some(json!({})),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::ResumeInterrupted {
                    job_id,
                    allow_non_idempotent,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/resume-interrupted"),
                            Some(json!({ "allow_non_idempotent": allow_non_idempotent })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::ReassignPool { job_id, pool_id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/pool"),
                            Some(json!({ "pool_id": pool_id })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FuzzCmd::Cancel { job_id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/fuzz/{job_id}/cancel"),
                            Some(json!({})),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Report {
            format,
            redact,
            collection_id,
            job_id,
            out,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let route = match job_id.as_deref() {
                Some("" | "." | "..") => return Err(anyhow!("expected a scan job ID")),
                Some(id) => format!("/api/projects/{pid}/quickscan/{}/reports/export", urlencode(id)),
                None => format!("/api/projects/{pid}/reports/export"),
            };
            let val = client
                .request_json(
                    "POST",
                    &route,
                    Some(json!({
                        "format": format,
                        "redact": redact,
                        "collection_id": collection_id,
                    })),
                )
                .await?;
            if !cli.json && format.eq_ignore_ascii_case("csv") {
                if let Some(status) = val["scan_coverage"]["status"].as_str() {
                    eprintln!("Scan status {status}");
                }
            }
            if let Some(path) = out {
                let content = val["content"].as_str().unwrap_or("");
                std::fs::write(&path, content)?;
                if cli.json {
                    print_output(true, &val);
                } else {
                    println!(
                        "Wrote {} report ({} finding(s), redacted={}) -> {}",
                        format,
                        val["findings_count"],
                        val["redacted"],
                        path.display()
                    );
                }
            } else if cli.json {
                print_output(true, &val);
            } else {
                println!("{}", val["content"].as_str().unwrap_or(""));
            }
        }
        Commands::Findings { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                FindingCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/findings"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                FindingCmd::Create {
                    title,
                    severity,
                    category,
                    description,
                    evidence,
                    remediation,
                    exchange_id,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/findings"),
                            Some(json!({
                                "title": title,
                                "severity": severity,
                                "category": category,
                                "description": description,
                                "evidence": evidence,
                                "remediation": remediation,
                                "exchange_id": exchange_id,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                FindingCmd::SetStatus { finding_id, status } => {
                    let val = client
                        .request_json(
                            "PATCH",
                            &format!("/api/projects/{pid}/findings/{finding_id}"),
                            Some(json!({ "status": status })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Ws { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                WsCmd::Frames { exchange_id } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/exchanges/{exchange_id}/ws-frames"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                WsCmd::Inject {
                    exchange_id,
                    direction,
                    opcode,
                    text,
                    base64,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/exchanges/{exchange_id}/ws-inject"),
                            Some(json!({
                                "direction": direction,
                                "opcode": opcode,
                                "payload_text": text,
                                "payload_base64": base64,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                WsCmd::Messages { exchange_id } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/exchanges/{exchange_id}/ws-messages"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                WsCmd::Conversations => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/ws-conversations"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                WsCmd::SaveConversation { file } => {
                    let body: Value = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/ws-conversations"),
                            Some(body),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                WsCmd::Replay { conversation_id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!(
                                "/api/projects/{pid}/ws-conversations/{conversation_id}/replay"
                            ),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Rewrites { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                RewriteCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/rewrites"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                RewriteCmd::Add {
                    name,
                    direction,
                    target,
                    pattern,
                    replacement,
                    regex,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/rewrites"),
                            Some(json!({
                                "name": name,
                                "direction": direction,
                                "target": target,
                                "pattern": pattern,
                                "replacement": replacement,
                                "is_regex": regex,
                                "enabled": true,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                RewriteCmd::Delete { rule_id } => {
                    let val = client
                        .request_json(
                            "DELETE",
                            &format!("/api/projects/{pid}/rewrites/{rule_id}"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Sessions { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                SessionCmd::Show => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/sessions/workspace"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                SessionCmd::SetJson { file } => {
                    let txt = std::fs::read_to_string(file)?;
                    let body: Value = serde_json::from_str(&txt)?;
                    let val = client
                        .request_json(
                            "PUT",
                            &format!("/api/projects/{pid}/sessions/workspace"),
                            Some(body),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                SessionCmd::Clear => {
                    let body = serde_json::to_value(
                        spidertron_core::sessions::SessionWorkspace::default(),
                    )?;
                    let val = client
                        .request_json(
                            "PUT",
                            &format!("/api/projects/{pid}/sessions/workspace"),
                            Some(body),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Pools { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                PoolCmd::Show => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/pools"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                PoolCmd::Stats => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/pools/stats"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                PoolCmd::SetJson { file } => {
                    let txt = std::fs::read_to_string(file)?;
                    let body: Value = serde_json::from_str(&txt)?;
                    let val = client
                        .request_json("PUT", &format!("/api/projects/{pid}/pools"), Some(body))
                        .await?;
                    print_output(cli.json, &val);
                }
                PoolCmd::Clear => {
                    let val = client
                        .request_json("PUT", &format!("/api/projects/{pid}/pools"), Some(json!([])))
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Route { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                RouteCmd::Show => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/routing"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                RouteCmd::SetJson { file } => {
                    let txt = std::fs::read_to_string(file)?;
                    let body: Value = serde_json::from_str(&txt)?;
                    let val = client
                        .request_json("PUT", &format!("/api/projects/{pid}/routing"), Some(body))
                        .await?;
                    print_output(cli.json, &val);
                }
                RouteCmd::Clear => {
                    let body =
                        serde_json::to_value(spidertron_core::routing::RoutingConfig::default())?;
                    let val = client
                        .request_json("PUT", &format!("/api/projects/{pid}/routing"), Some(body))
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Listeners { cmd } => match cmd {
            ListenerCmd::List => {
                let val = client.request_json("GET", "/api/listeners", None).await?;
                print_output(cli.json, &val);
            }
            ListenerCmd::Add {
                listen_addr,
                name,
                invisible,
                redirect_host,
                redirect_port,
                redirect_tls,
            } => {
                let val = client
                    .request_json(
                        "POST",
                        "/api/listeners",
                        Some(json!({
                            "name": name,
                            "listen_addr": listen_addr,
                            "invisible_mode": invisible,
                            "redirect_host": redirect_host,
                            "redirect_port": redirect_port,
                            "redirect_tls": redirect_tls,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            ListenerCmd::Delete { listener_id } => {
                let val = client
                    .request_json("DELETE", &format!("/api/listeners/{listener_id}"), None)
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Ca { cmd } => match cmd {
            CaCmd::Info => {
                let val = client.request_json("GET", "/api/ca/info", None).await?;
                print_output(cli.json, &val);
            }
            CaCmd::Rotate => {
                let val = client
                    .request_json("POST", "/api/ca/rotate", Some(json!({})))
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Intercept { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                InterceptCmd::Status => {
                    let val = client.request_json("GET", "/api/intercept", None).await?;
                    print_output(cli.json, &val);
                }
                InterceptCmd::On {
                    responses,
                    scope_only,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            "/api/intercept/config",
                            Some(json!({ "enabled": true, "intercept_responses": responses, "scope_only": scope_only })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                InterceptCmd::Off => {
                    let val = client
                        .request_json("POST", "/api/intercept/config", Some(json!({ "enabled": false })))
                        .await?;
                    print_output(cli.json, &val);
                }
                InterceptCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/intercept"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                InterceptCmd::Forward { id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/intercept/{id}/forward"),
                            Some(json!({})),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                InterceptCmd::Drop { id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/intercept/{id}/drop"),
                            Some(json!({})),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Scope { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                ScopeCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/scope"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                ScopeCmd::Add {
                    rule_type,
                    host_pattern,
                    scheme,
                    port,
                    path,
                    regex,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/scope"),
                            Some(json!({
                                "rule_type": rule_type,
                                "host_pattern": host_pattern,
                                "scheme": scheme,
                                "port": port,
                                "path_pattern": path,
                                "is_regex": regex,
                                "enabled": true
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                ScopeCmd::Delete { rule_id } => {
                    let val = client
                        .request_json("DELETE", &format!("/api/projects/{pid}/scope/{rule_id}"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Scan { exchange_id, allow_state_changing } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let val = client
                .request_json(
                    "POST",
                    &format!("/api/projects/{pid}/scan/active"),
                    Some(json!({ "exchange_id": exchange_id, "allow_state_changing": allow_state_changing })),
                )
                .await?;
            print_output(cli.json, &val);
        }
        Commands::Quickscan {
            target,
            mode,
            engine,
            allow_state_changing,
            audit_level,
            requests_per_second,
            include_subdomains,
            max_pages,
            max_audit_requests,
            max_depth,
            concurrency,
            delay_ms,
            session,
            pool,
            no_wait,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut job = client
                .request_json(
                    "POST",
                    &format!("/api/projects/{pid}/quickscan"),
                    Some(json!({
                        "target": target,
                        "mode": mode.replace('-', "_"),
                        "engine": engine,
                        "allow_state_changing": allow_state_changing,
                        "audit_level": audit_level.replace('-', "_"),
                        "requests_per_second": requests_per_second,
                        "include_subdomains": include_subdomains,
                        "max_pages": max_pages,
                        "max_audit_requests": max_audit_requests,
                        "max_depth": max_depth,
                        "concurrency": concurrency,
                        "delay_ms": delay_ms,
                        "session_id": session,
                        "pool_id": pool
                    })),
                )
                .await?;
            let jid = job["id"]
                .as_str()
                .ok_or_else(|| anyhow!("missing quickscan job id"))?
                .to_string();

            if !no_wait {
                while job["status"].as_str() == Some("running") {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    job = client
                        .request_json("GET", &format!("/api/projects/{pid}/quickscan/{jid}"), None)
                        .await?;
                }
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&job)?);
            } else {
                let host = job["host"].as_str().unwrap_or("");
                println!(
                    "Quickscan {} [{}] -> {} | pages={}/{} {} discovered={} findings={} passive_submissions={} scope_added={}",
                    jid,
                    job["status"].as_str().unwrap_or(""),
                    job["seed_url"].as_str().unwrap_or(""),
                    job["pages_crawled"].as_u64().unwrap_or(0),
                    job["max_pages"].as_u64().unwrap_or(0),
                    crawl_depth_summary(&job),
                    job["urls_discovered"].as_u64().unwrap_or(0),
                    job["findings_count"].as_u64().unwrap_or(0),
                    job["passive_responses_submitted"].as_u64().unwrap_or(0),
                    job["scope_added"].as_bool().unwrap_or(false),
                );
                print_crawl_response_counts(&job);
                if let Some(err) = job["error_text"].as_str().filter(|s| !s.is_empty()) {
                    eprintln!("Error: {err}");
                }
                if !no_wait && !host.is_empty() {
                    if let Ok(sm) = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/sitemap?host={}", urlencode(host)),
                            None,
                        )
                        .await
                    {
                        println!(
                            "\nSite Map ({} host, {} nodes, {} reqs, {} active findings):",
                            sm["total_hosts"].as_u64().unwrap_or(0),
                            sm["total_nodes"].as_u64().unwrap_or(0),
                            sm["total_exchanges"].as_u64().unwrap_or(0),
                            sm["total_findings"].as_u64().unwrap_or(0),
                        );
                        if let Some(roots) = sm["roots"].as_array() {
                            for root in roots {
                                print_sitemap_node(root, 0);
                            }
                        }
                    }
                }
            }
        }
        Commands::Inspect {
            exchange_id,
            raw_file: _,
            part,
        } => {
            let eid = exchange_id
                .ok_or_else(|| anyhow!("provide an <exchange_id> or --raw-file <PATH>"))?;
            let pid = client.resolve_project_id(&cli.project).await?;
            let val = client
                .request_json(
                    "POST",
                    "/api/inspector/parse",
                    Some(json!({
                        "project_id": pid,
                        "exchange_id": eid,
                        "part": part
                    })),
                )
                .await?;
            print_output(cli.json, &val);
        }
        Commands::Compare {
            left_exchange,
            right_exchange,
            left_file,
            right_file,
            part,
            mode,
            mask_volatile,
            mask_headers,
            mask_regexes,
        } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let mut payload = json!({
                "project_id": pid,
                "part": part,
                "mode": mode,
                "mask": {
                    "mask_volatile_headers": mask_volatile,
                    "mask_headers": mask_headers,
                    "mask_regexes": mask_regexes
                }
            });
            if let Some(le) = left_exchange {
                payload["left_exchange_id"] = json!(le);
            } else if let Some(lf) = left_file {
                let b = std::fs::read(lf)?;
                payload["left_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(b));
            } else {
                return Err(anyhow!("provide --left-exchange or --left-file"));
            }
            if let Some(re) = right_exchange {
                payload["right_exchange_id"] = json!(re);
            } else if let Some(rf) = right_file {
                let b = std::fs::read(rf)?;
                payload["right_base64"] =
                    json!(base64::engine::general_purpose::STANDARD.encode(b));
            } else {
                return Err(anyhow!("provide --right-exchange or --right-file"));
            }
            let val = client
                .request_json("POST", "/api/compare", Some(payload))
                .await?;
            print_output(cli.json, &val);
        }
        Commands::Archive { cmd } => match cmd {
            ArchiveCmd::Export { redact, out } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "POST",
                        &format!("/api/projects/{pid}/archive/export"),
                        Some(json!({ "redact": redact })),
                    )
                    .await?;
                if let Some(p) = out {
                    let archive_json = serde_json::to_string_pretty(&val["archive"])?;
                    std::fs::write(&p, archive_json.as_bytes())?;
                    println!(
                        "Wrote project archive to {} (sha256={}, redacted={})",
                        p.display(),
                        val["content_sha256"].as_str().unwrap_or(""),
                        val["redacted"].as_bool().unwrap_or(false)
                    );
                } else {
                    print_output(cli.json, &val);
                }
            }
            ArchiveCmd::Import {
                file,
                name,
                conflict_policy,
            } => {
                let raw_json = std::fs::read_to_string(&file)?;
                let val = client
                    .request_json(
                        "POST",
                        "/api/archive/import",
                        Some(json!({
                            "archive_json": raw_json,
                            "target_project_name": name,
                            "conflict_policy": conflict_policy,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Interchange { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                InterchangeCmd::ExportHar { out } => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/export/har"), None)
                        .await?;
                    if let Some(p) = out {
                        std::fs::write(&p, val["content"].as_str().unwrap_or(""))?;
                        println!("Wrote HAR 1.2 to {}", p.display());
                    } else {
                        print_output(cli.json, &val);
                    }
                }
                InterchangeCmd::ImportHar { file } => {
                    let content = std::fs::read_to_string(&file)?;
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/import/har"),
                            Some(json!({ "content": content })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                InterchangeCmd::ExportBurpXml { out } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/export/burp-xml"),
                            None,
                        )
                        .await?;
                    if let Some(p) = out {
                        std::fs::write(&p, val["content"].as_str().unwrap_or(""))?;
                        println!("Wrote Burp XML to {}", p.display());
                    } else {
                        print_output(cli.json, &val);
                    }
                }
                InterchangeCmd::ImportBurpXml { file } => {
                    let content = std::fs::read_to_string(&file)?;
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/import/burp-xml"),
                            Some(json!({ "content": content })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Discover { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                DiscoverCmd::Summary { limit } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!("/api/projects/{pid}/discovery/summary?limit={limit}"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                DiscoverCmd::References { needle, limit } => {
                    let val = client
                        .request_json(
                            "GET",
                            &format!(
                                "/api/projects/{pid}/discovery/references?q={}&limit={limit}",
                                urlencode(&needle)
                            ),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                DiscoverCmd::Probe {
                    host,
                    port,
                    tls,
                    base_path,
                    paths,
                    params,
                    session,
                    pool,
                    max_probes,
                } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/discovery/probe"),
                            Some(json!({
                                "target_host": host,
                                "target_port": port,
                                "use_tls": tls,
                                "base_path": base_path,
                                "candidate_paths": paths,
                                "candidate_params": params,
                                "session_id": session,
                                "pool_id": pool,
                                "max_probes": max_probes,
                            })),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Research { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            let val = match cmd {
                ResearchCmd::List => client.request_json("GET", &format!("/api/projects/{pid}/research/runs"), None).await?,
                ResearchCmd::Run { enable, allowed_domains, sources, max_bytes_per_source, max_total_bytes, timeout_ms, allow_private_networks } => {
                    client.request_json("POST", &format!("/api/projects/{pid}/research/runs"), Some(json!({
                        "enabled": enable,
                        "allowed_domains": allowed_domains,
                        "sources": sources,
                        "max_bytes_per_source": max_bytes_per_source,
                        "max_total_bytes": max_total_bytes,
                        "timeout_ms": timeout_ms,
                        "allow_private_networks": allow_private_networks,
                    }))).await?
                }
            };
            print_output(cli.json, &val);
        }
        Commands::Specs { cmd } => match cmd {
            SpecsCmd::Matrix => {
                let val = client.request_json("GET", "/api/specs/matrix", None).await?;
                print_output(cli.json, &val);
            }
            SpecsCmd::Import {
                format,
                file,
                server_url,
                save_to_replay,
            } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let content = std::fs::read_to_string(&file)?;
                let val = client
                    .request_json(
                        "POST",
                        &format!("/api/projects/{pid}/specs/import"),
                        Some(json!({
                            "format": format,
                            "content": content,
                            "server_url": server_url,
                            "save_to_replay": save_to_replay,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Authz { cmd } => {
            let pid = client.resolve_project_id(&cli.project).await?;
            match cmd {
                AuthzCmd::List => {
                    let val = client
                        .request_json("GET", &format!("/api/projects/{pid}/authz-matrices"), None)
                        .await?;
                    print_output(cli.json, &val);
                }
                AuthzCmd::SaveJson { file } => {
                    let body: Value = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/authz-matrices"),
                            Some(body),
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                AuthzCmd::Run { matrix_id } => {
                    let val = client
                        .request_json(
                            "POST",
                            &format!("/api/projects/{pid}/authz-matrices/{matrix_id}/run"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
                AuthzCmd::Delete { matrix_id } => {
                    let val = client
                        .request_json(
                            "DELETE",
                            &format!("/api/projects/{pid}/authz-matrices/{matrix_id}"),
                            None,
                        )
                        .await?;
                    print_output(cli.json, &val);
                }
            }
        }
        Commands::Oast { cmd } => match cmd {
            OastCmd::Status => {
                let val = client.request_json("GET", "/api/oast/status", None).await?;
                print_output(cli.json, &val);
            }
            OastCmd::Start {
                listen_addr,
                public_base_url,
            } => {
                let val = client
                    .request_json(
                        "POST",
                        "/api/oast/start",
                        Some(json!({
                            "listen_addr": listen_addr,
                            "public_base_url": public_base_url,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            OastCmd::Stop => {
                let val = client.request_json("POST", "/api/oast/stop", None).await?;
                print_output(cli.json, &val);
            }
            OastCmd::NewToken {
                label,
                ttl_secs,
                exchange_id,
            } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "POST",
                        &format!("/api/projects/{pid}/oast/tokens"),
                        Some(json!({
                            "label": label,
                            "ttl_secs": ttl_secs,
                            "source_exchange_id": exchange_id,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            OastCmd::Tokens => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json("GET", &format!("/api/projects/{pid}/oast/tokens"), None)
                    .await?;
                print_output(cli.json, &val);
            }
            OastCmd::Interactions { token } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let mut path = format!("/api/projects/{pid}/oast/interactions");
                if let Some(t) = token {
                    path.push_str(&format!("?token={}", urlencode(&t)));
                }
                let val = client.request_json("GET", &path, None).await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Workflows { cmd } => match cmd {
            WorkflowCmd::List => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json("GET", &format!("/api/projects/{pid}/workflows"), None)
                    .await?;
                print_output(cli.json, &val);
            }
            WorkflowCmd::SaveJson { file } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let body: Value = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                let val = client
                    .request_json("POST", &format!("/api/projects/{pid}/workflows"), Some(body))
                    .await?;
                print_output(cli.json, &val);
            }
            WorkflowCmd::Run {
                workflow_id,
                input,
                exchange_id,
                dry_run,
                persist_findings,
            } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "POST",
                        &format!("/api/projects/{pid}/workflows/{workflow_id}/run"),
                        Some(json!({
                            "input_text": input,
                            "exchange_id": exchange_id,
                            "dry_run": dry_run,
                            "persist_findings": persist_findings,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            WorkflowCmd::Delete { workflow_id } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "DELETE",
                        &format!("/api/projects/{pid}/workflows/{workflow_id}"),
                        None,
                    )
                    .await?;
                print_output(cli.json, &val);
            }
            WorkflowCmd::Presets => {
                let val = client
                    .request_json("GET", "/api/rewrite-presets", None)
                    .await?;
                print_output(cli.json, &val);
            }
            WorkflowCmd::PresetPreview {
                preset_id,
                sample_html,
            } => {
                let pid = client.resolve_project_id(&cli.project).await?;
                let val = client
                    .request_json(
                        "POST",
                        "/api/rewrite-presets/preview",
                        Some(json!({
                            "preset_id": preset_id,
                            "project_id": pid,
                            "sample_html": sample_html,
                        })),
                    )
                    .await?;
                print_output(cli.json, &val);
            }
        },
        Commands::Decode { .. }
        | Commands::Update { .. }
        | Commands::Jwt(_)
        | Commands::Artifact(_)
        | Commands::Build(_)
        | Commands::Sse(_)
        | Commands::Browser(_)
        | Commands::Chain(_)
        | Commands::Webauthn(_)
        | Commands::Nodes
        | Commands::Totp(_) => unreachable!(),
    }

    Ok(())
}

#[cfg(test)]
mod crawl_report_tests {
    use super::*;

    #[test]
    fn crawl_depth_arguments_accept_only_supported_levels() {
        for command in ["quickscan", "sitemap-crawl"] {
            for depth in ["0", "8"] {
                assert!(Cli::try_parse_from(["spidertron", command, "http://example.invalid", "--max-depth", depth]).is_ok());
            }
            let err = Cli::try_parse_from(["spidertron", command, "http://example.invalid", "--max-depth", "9"]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn header_outcomes_count_only_recorded_observations() {
        let samples = [
            json!({"page_header_checks": {"missing_csp": true}}),
            json!({"page_header_checks": {"missing_csp": false}}),
            json!({"page_header_checks": {"missing_csp": null}}),
            json!({"page_header_checks": {}}),
            json!({}),
        ];
        assert_eq!(sampled_header_outcomes(&samples, "page_header_checks", "missing_csp"), Some((1, 1, 1)));
        assert_eq!(sampled_header_outcomes(&samples, "page_header_checks", "missing_x_content_type_options"), None);
        assert_eq!(sampled_header_outcomes(&samples, "enforced_csp_checks", "empty_csp"), None);
    }

    #[test]
    fn reports_recorded_statuses_and_skips_empty_depths() {
        let counts = json!({"200": 2, "403": 1, "500": 0, "unavailable": 1});
        assert_eq!(crawl_http_status_row(3, &counts).as_deref(),
            Some("HTTP responses at depth 3 (200=2, 403=1, no parsed status=1)"));
        assert_eq!(crawl_http_status_row(0, &json!({})), None);
        assert_eq!(crawl_http_status_row(0, &Value::Null), None);
    }

    #[test]
    fn observed_depth_requires_a_captured_navigation_page() {
        assert_eq!(crawl_depth_summary(&json!({"max_depth": 3, "depth_reached": 0})),
            "observed_depth=unrecorded depth_limit=3");
        assert_eq!(crawl_depth_summary(&json!({"max_depth": 3, "pages_by_depth": [],
            "metadata_responses": {"discovery": 1, "other": 0}})), "observed_depth=none depth_limit=3");
        assert_eq!(crawl_depth_summary(&json!({"max_depth": 3, "pages_by_depth": [1]})), "depth=0/3");
        assert_eq!(crawl_depth_summary(&json!({"max_depth": 3, "pages_by_depth": [1, 0, 2]})), "depth=2/3");
    }
}
