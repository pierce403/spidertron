export type ActorKind = "human" | "agent" | "browser" | "engine" | "external";

/** How an exchange's actor was established (see `src/attribution.ts`). */
export type AttributionBasis =
  | "unknown"
  | "unauthenticated"
  | "proxy_claim"
  | "operator_claim"
  | "agent_token"
  | "proxy_credential"
  | "rejected_credential";

export interface NodeStatus {
  version: string;
  build_revision: string;
  build_compiled_utc: string;
  node_id: string;
  public_key_hex: string;
  storage_backend: string;
  proxy_addr: string;
  upstream_proxy: string | null;
  active_project_id: string;
  active_task_id: string | null;
  default_actor_name: string;
  intercept_enabled: boolean;
  intercept_responses: boolean;
  intercept_scope_only: boolean;
  auth_enabled: boolean;
  peer_layer: {
    mode: string;
    libp2p_enabled: boolean;
    manual_peers_count: number;
    scantoken_enabled: boolean;
  };
}

export interface Project {
  id: string;
  name: string;
  description: string;
  created_by: string;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface TaskRecord {
  id: string;
  project_id: string;
  title: string;
  description: string;
  status: string;
  assignee: string;
  external_ref: string;
  created_by: string;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface RawHeader {
  name: string;
  value: string;
}

export interface ExchangeSummary {
  id: string;
  project_id: string;
  sequence_num: number;
  scheme: string;
  host: string;
  port: number;
  method: string;
  path: string;
  query: string;
  http_version: string;
  status_code: number | null;
  content_type: string;
  req_len: number;
  resp_len: number;
  duration_ms: number;
  source: string;
  actor_name: string;
  actor_kind: ActorKind;
  /** Absent from daemons that predate it; treat as "unknown". */
  attribution_basis?: AttributionBasis;
  task_id: string | null;
  parent_exchange_id: string | null;
  in_scope: boolean;
  intercepted: boolean;
  modified: boolean;
  is_websocket: boolean;
  tags: string[];
  notes: string;
  error_text: string;
  attempt_state: string;
  failure_stage: string;
  transforms: string[];
  truncated: boolean;
  created_at_ms: number;
}

export interface ExchangeDetail {
  summary: ExchangeSummary;
  req_raw_base64: string;
  resp_raw_base64: string;
  req_original_raw_base64: string;
  resp_original_raw_base64: string;
  interim_responses_base64: string[];
  req_text: string;
  resp_text: string;
  req_original_text: string;
  resp_original_text: string;
  interim_responses_text: string[];
  req_headers: RawHeader[];
  resp_headers: RawHeader[];
}

export interface WsFrameRecord {
  id: string;
  project_id: string;
  exchange_id: string;
  frame_index: number;
  direction: "client_to_server" | "server_to_client";
  opcode: number;
  fin: boolean;
  payload_base64: string;
  payload_text: string;
  modified: boolean;
  dropped: boolean;
  actor_name: string;
  actor_kind: ActorKind;
  task_id: string | null;
  created_at_ms: number;
}

export interface PendingInterceptView {
  id: string;
  project_id: string;
  kind: "http_request" | "http_response" | "ws_frame";
  host: string;
  port: number;
  scheme: string;
  method: string;
  path: string;
  raw_text: string;
  raw_base64: string;
  actor_name: string;
  task_id: string | null;
  created_at_ms: number;
}

export interface ReplaySession {
  id: string;
  project_id: string;
  name: string;
  target_host: string;
  target_port: number;
  use_tls: boolean;
  raw_request_base64: string;
  raw_request_text: string;
  auto_content_length: boolean;
  source_exchange_id: string | null;
  actor_name: string;
  actor_kind: ActorKind;
  task_id: string | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface ReplayEntry {
  id: string;
  project_id: string;
  session_id: string;
  exchange_id: string;
  raw_request_text: string;
  raw_response_text: string;
  raw_request_base64: string;
  raw_response_base64: string;
  status_code: number | null;
  duration_ms: number;
  actor_name: string;
  actor_kind: ActorKind;
  task_id: string | null;
  created_at_ms: number;
}

export interface ScopeRule {
  id: string;
  project_id: string;
  rule_type: "include" | "exclude";
  scheme: string | null;
  host_pattern: string;
  port: number | null;
  path_pattern: string | null;
  is_regex: boolean;
  enabled: boolean;
  priority: number;
}

export interface RewriteRule {
  id: string;
  project_id: string;
  name: string;
  direction: "request" | "response";
  target: "first_line" | "header" | "body" | "raw";
  match_pattern: string;
  replace_value: string;
  is_regex: boolean;
  enabled: boolean;
  priority: number;
}

export type AttackMode = "sniper" | "battering_ram" | "pitchfork" | "cluster_bomb";

export interface FuzzJobRecord {
  id: string;
  project_id: string;
  name: string;
  target_host: string;
  target_port: number;
  use_tls: boolean;
  attack_mode: AttackMode;
  template_text: string;
  payload_sets: string[][];
  grep_pattern: string;
  concurrency: number;
  delay_ms: number;
  auto_content_length: boolean;
  status: string;
  total_requests: number;
  completed_requests: number;
  actor_name: string;
  actor_kind: ActorKind;
  task_id: string | null;
  created_at_ms: number;
  finished_at_ms: number | null;
}

export interface FuzzResultRecord {
  id: string;
  project_id: string;
  job_id: string;
  exchange_id: string | null;
  iteration: number;
  payloads: string[];
  status_code: number | null;
  resp_len: number;
  word_count: number;
  line_count: number;
  duration_ms: number;
  grep_matched: boolean;
  error_text: string;
  created_at_ms: number;
}

export interface FindingRecord {
  id: string;
  project_id: string;
  exchange_id: string | null;
  rule_id: string;
  title: string;
  severity: string;
  category: string;
  confidence: string;
  description: string;
  evidence: string;
  remediation: string;
  status: string;
  actor_name: string;
  actor_kind: ActorKind;
  task_id: string | null;
  created_at_ms: number;
}

export type SiteMapNodeKind = "host" | "directory" | "endpoint";

export interface SiteMapNode {
  id: string;
  kind: SiteMapNodeKind;
  label: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  in_scope: boolean;
  request_count: number;
  methods: string[];
  status_codes: number[];
  content_types: string[];
  latest_exchange_id: string | null;
  latest_status_code: number | null;
  latest_seen_ms: number;
  finding_count: number;
  max_severity: string | null;
  subtree_exchange_count: number;
  subtree_finding_count: number;
  subtree_max_severity: string | null;
  has_params: boolean;
  has_websockets: boolean;
  children: SiteMapNode[];
}

export interface SiteMapTree {
  total_hosts: number;
  total_nodes: number;
  total_exchanges: number;
  total_findings: number;
  roots: SiteMapNode[];
}

export interface EnforcedCspChecks {
  empty_csp: boolean | null;
  csp_allows_unsafe_inline_script: boolean | null;
}

export interface QuickScanJobRecord {
  id: string;
  project_id: string;
  target_input: string;
  seed_url: string;
  branch_path_prefix: string | null;
  branch_start_url_count?: number;
  host: string;
  scope_rule_ids: string[];
  scope_added: boolean;
  status: "running" | "completed" | "cancelled" | "failed" | string;
  phase: string;
  max_pages: number;
  max_audit_requests: number;
  max_audit_items: number;
  max_depth: number;
  engine: "static" | "browser";
  allow_state_changing: boolean;
  browser_requests_sent: number;
  browser_requests_blocked: number;
  browser_tabs_activated: number;
  browser_get_forms_submitted: number;
  browser_forms_attempted: number;
  browser_coverage: {
    states: Array<{
      id: string;
      canonical_url: string;
      url_samples: string[];
      dom_sha256_samples: string[];
      title: string;
      selected_tabs: string[];
      depth: number;
      observations: number;
      first_seen_at_ms: number;
    }>;
    transitions: Array<{
      from_state_id: string;
      to_state_id: string;
      action: string;
      observations: number;
      url_samples: string[];
    }>;
    truncated: boolean;
  };
  operation: "crawl" | "selected_audit";
  selected_node_id: string | null;
  audit_items_total: number;
  selected_records_without_status?: number;
  selected_records_without_response_bytes?: number;
  audit_items_done: number;
  audit_items_skipped: number;
  mode: "crawl" | "crawl_and_audit";
  audit_level: "passive" | "basic_active" | "extended_active" | "intrusive_active";
  requests_per_second: number | null;
  audit_requests_sent: number;
  audit_checks_skipped: number;
  audit_check_coverage: Array<{
    check_id: string;
    baseline_exchange_id: string;
    insertion_point: string;
    status: "completed" | "skipped" | "incomplete" | "error";
    reason: string | null;
    probe_exchange_ids: string[];
    finding_ids: string[];
  }>;
  audit_skip_reasons: string[];
  pages_crawled: number;
  navigation_responses_missing?: number;
  metadata_responses_missing?: number;
  metadata_responses?: { discovery: number; other: number };
  security_metadata_samples?: Array<{ exchange_id: string; path: string; status_code: number | null }>;
  depth_reached: number;
  pages_by_depth: number[];
  indexed_pages_by_depth?: number[];
  page_samples_by_depth?: Array<Array<{ exchange_id: string; sequence_num: number }>>;
  http_status_counts_by_depth?: Array<Record<string, number>>;
  urls_discovered: number;
  findings_count: number;
  passive_responses_submitted: number;
  passive_check_coverage: Array<{
    check_id: string;
    responses_inspected: number;
    bodies_incomplete?: number;
    findings_created: number;
    finding_ids?: string[];
    signals_detected?: number;
    findings_suppressed?: number;
    storage_errors?: number;
    responses_omitted?: number;
    header_check_totals?: Record<string, { signal: number; no_signal: number; not_applicable: number }>;
    recent_responses?: Array<{
      exchange_id: string;
      body_inspection?: "complete" | "empty" | "prefix_only" | "decode_failed" | "unsupported_encoding";
      signals_detected: number;
      findings_created: number;
      findings_suppressed: number;
      storage_errors: number;
      report_only_csp_present?: boolean;
      enforced_csp_checks?: EnforcedCspChecks;
      page_header_checks?: {
        missing_csp: boolean | null;
        missing_clickjacking_protection: boolean | null;
        missing_x_content_type_options: boolean | null;
      };
    }>;
  }>;
  current_url: string;
  error_text: string;
  actor_name: string;
  actor_kind: ActorKind;
  task_id: string | null;
  created_at_ms: number;
  finished_at_ms: number | null;
}

export interface ActionRecord {
  id: string;
  project_id: string;
  actor_name: string;
  actor_kind: ActorKind;
  action_type: string;
  task_id: string | null;
  target_type: string;
  target_id: string;
  summary: string;
  details: Record<string, unknown>;
  created_at_ms: number;
}

/** A decoder operation: a plain name, or an object such as {"hashids_decode": {"salt": "..."}}. */
export type CodecOpSpec = string | Record<string, Record<string, unknown>>;

export interface CodecStepResult {
  op: CodecOpSpec;
  output_text: string;
  output_base64: string;
  byte_len: number;
}

export interface SmartDecodeLayer {
  depth: number;
  detected_encoding: string;
  decode_op: string;
  encode_op: string | null;
  output_text: string;
  output_base64: string;
  byte_len: number;
  is_valid_utf8: boolean;
}

export interface SmartDecodeResult {
  original_base64: string;
  layers: SmartDecodeLayer[];
  final_text: string;
  final_base64: string;
  reverse_ops: string[];
  stopped_reason: string | null;
}

export interface ByteSpan {
  start: number;
  end: number;
}

export interface InspectedField {
  id: string;
  section: string;
  name: string;
  raw_value: string;
  raw_value_base64: string;
  decoded_value: string;
  encoding: string | null;
  span: ByteSpan | null;
  editable: boolean;
  edit_note: string | null;
  is_binary: boolean;
}

export interface InspectedMessage {
  kind: string;
  byte_len: number;
  has_binary_bytes: boolean;
  line_ending: string;
  header_end: number | null;
  body_offset: number | null;
  content_type: string;
  content_encoding: string;
  transfer_encoding: string;
  charset: string | null;
  html_text_encoding?: string;
  is_graphql: boolean;
  renderable_html: boolean;
  headers: InspectedField[];
  query_params: InspectedField[];
  cookies: InspectedField[];
  form_params: InspectedField[];
  json_fields: InspectedField[];
  xml_fields: InspectedField[];
  multipart_parts: InspectedField[];
  decoded_body_text: string;
  decoded_body_base64: string;
  decoded_body_byte_len: number;
  decoded_body_truncated: boolean;
  decoded_body_failed?: boolean;
  decoded_body_error: string | null;
  decoded_body_pretty: string | null;
  warnings: string[];
}

export interface SpanEditResponse {
  raw_base64: string;
  raw_text: string;
  byte_len: number;
  edited_span: ByteSpan;
  transforms: string[];
}

export type DiffMode = "line" | "word" | "byte" | "structured";
export type DiffKind = "equal" | "delete" | "insert" | "replace";

export interface DiffHunk {
  index: number;
  kind: DiffKind;
  left_text: string;
  right_text: string;
  left_hex: string | null;
  right_hex: string | null;
  left_start: number;
  left_count: number;
  right_start: number;
  right_count: number;
}

export interface StructuredDiffRow {
  section: string;
  name: string;
  kind: DiffKind;
  left_value: string | null;
  right_value: string | null;
}

export interface CompareResult {
  mode: DiffMode;
  left_byte_len: number;
  right_byte_len: number;
  left_sha256: string;
  right_sha256: string;
  identical: boolean;
  identical_after_masking: boolean;
  masks_applied: string[];
  mask_warnings: string[];
  truncated: boolean;
  stats: {
    equal_units: number;
    deleted_units: number;
    inserted_units: number;
    changed_hunks: number;
  };
  hunks: DiffHunk[];
  structured: StructuredDiffRow[];
}

export interface ComparerSeed {
  label: string;
  rawBase64: string;
  rawText: string;
}

export interface RouteRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  host_pattern: string;
  port: number | null;
  kind: "direct" | "http_proxy" | "https_proxy" | "socks5";
  proxy_host: string | null;
  proxy_port: number | null;
  proxy_auth_mode: "none" | "basic";
  proxy_username: string | null;
  proxy_password: string | null;
  proxy_verify_tls: boolean;
  remote_dns: boolean;
}

export interface DnsOverride {
  host_pattern: string;
  connect_ip: string;
  enabled: boolean;
}

export interface TlsPassThroughRule {
  host_pattern: string;
  port: number | null;
  enabled: boolean;
}

export interface MtlsClientProfile {
  id: string;
  name: string;
  host_pattern: string;
  port: number | null;
  enabled: boolean;
  cert_pem: string;
  key_pem: string;
}

export interface RoutingConfig {
  routes: RouteRule[];
  dns_overrides: DnsOverride[];
  tls_passthrough: TlsPassThroughRule[];
  mtls_profiles: MtlsClientProfile[];
  tls_trust: {
    verify_upstream_certs: boolean;
    custom_ca_pems: string[];
  };
  http_protocol?: {
    enable_h2_client: boolean;
    enable_h2_upstream: boolean;
    allow_downgrade: boolean;
  };
  ip_preference: "auto" | "ipv4_only" | "ipv6_only";
  connect_timeout_ms: number;
  io_timeout_ms: number;
}

export interface ListenerSpec {
  id: string;
  name: string;
  listen_addr: string;
  invisible_mode: boolean;
  redirect_host: string | null;
  redirect_port: number | null;
  redirect_tls: boolean | null;
}

export interface CaInfo {
  sha256_fingerprint: string;
  cert_der_len: number;
  cached_leaf_count: number;
  cert_pem: string;
}

export interface EnvVar {
  key: string;
  value: string;
  is_secret: boolean;
}

export interface EnvironmentProfile {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  vars: EnvVar[];
}

export interface CookieEntry {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure: boolean;
  http_only: boolean;
  expires_at_ms: number | null;
}

export interface SessionProfile {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  cookie_jar: { cookies: CookieEntry[] };
  vars: EnvVar[];
  auth_headers: { name: string; value_template: string; is_secret: boolean }[];
}

export interface SessionWorkspace {
  sessions: SessionProfile[];
  environments: EnvironmentProfile[];
  rules: Record<string, unknown>[];
}

export interface ResourcePoolConfig {
  id: string;
  name: string;
  enabled: boolean;
  host_pattern: string;
  max_concurrency: number;
  max_requests_per_second: number | null;
  max_total_requests: number | null;
  delay_strategy:
    | { kind: "fixed"; ms: number }
    | { kind: "random"; min_ms: number; max_ms: number }
    | { kind: "increasing"; base_ms: number; step_ms: number; max_ms: number }
    | { kind: "adaptive"; base_ms: number; backoff_multiplier: number; max_ms: number };
  pause_on_status_codes: number[];
  enforce_live_scope: boolean;
}

export interface PoolStats {
  pool_id: string;
  max_concurrency: number;
  requests_dispatched: number;
  current_in_flight: number;
  peak_in_flight: number;
  adaptive_delay_ms: number;
  max_total_requests: number | null;
}

export interface FuzzCheckpoint {
  job_id: string;
  project_id: string;
  next_iteration: number;
  completed_requests: number;
  pool_id: string | null;
  session_id: string | null;
  require_in_scope: boolean;
  pause_reason: string | null;
  updated_at_ms: number;
}

export type PairingMode = "ask" | "auto_approve" | "auto_reject";

export interface PairingPolicy {
  mode: PairingMode;
  role: "read_only" | "request_gen";
  /** Absent or null: granted tokens do not expire. */
  token_lifetime_secs?: number | null;
  /** While the mode is "ask", requests for only these projects are approved without asking. */
  auto_approve_project_ids?: string[];
}

export interface PairedAgent {
  name: string;
  token_id: string;
  token_prefix: string;
  role: string;
  project_ids: string[];
  state: "active" | "revoked" | "expired";
  created_at_ms: number;
  expires_at_ms?: number | null;
  last_seen_ms?: number | null;
  last_project_id?: string | null;
  last_request?: string | null;
}

export interface AgentsOverview {
  agents: PairedAgent[];
  projects: { id: string; name: string }[];
  scope_enforced_project_ids: string[];
  active_project_id: string;
}

export interface AgentProjectActivity {
  project_id: string;
  project_name: string;
  granted: boolean;
  scope_enforced: boolean;
  actions: { id: string; action_type: string; summary: string; task_id?: string | null; created_at_ms: number }[];
  tasks: { id: string; title: string; status: string; assignee: string; created_by: string; updated_at_ms: number }[];
  scans: { id: string; target: string; status: string; phase: string; pages_crawled: number; findings: number; created_at_ms: number }[];
  recent_exchanges: {
    id: string;
    sequence_num: number;
    method: string;
    host: string;
    path: string;
    status_code?: number | null;
    failure_stage: string;
    created_at_ms: number;
    attribution_basis?: AttributionBasis;
    verified?: boolean;
  }[];
  recent_requests_refused_by_scope: number;
  recent_requests_claimed_not_verified?: number;
}

export interface AgentActivity {
  name: string;
  known: boolean;
  last_seen?: { at_ms: number; project_id?: string | null; request: string } | null;
  projects: AgentProjectActivity[];
}

export interface PairingRequestView {
  id: string;
  agent_name: string;
  pairing_code: string;
  requested_role: string;
  project_ids?: string[];
  /** Set when a paired agent asks for more projects on the credential it already holds. */
  existing_token_id?: string | null;
  status: "pending" | "approved" | "rejected" | "expired";
  created_at_ms: number;
  expires_at_ms: number;
  remote_addr?: string | null;
  decided_by?: string | null;
  decided_at_ms?: number | null;
  granted_role?: string | null;
  token_id?: string | null;
  collected?: boolean;
}

/** `POST /api/agents`: an operator-made agent credential. `token` is in this response only. */
export interface MintedAgentCredential {
  name: string;
  token_id: string;
  token_prefix: string;
  role: string;
  project_ids: string[];
  expires_at_ms: number | null;
  token: string;
  proxy_addr: string;
}

export interface ApiTokenView {
  id: string;
  name: string;
  principal: string;
  role: string;
  project_ids: string[];
  token_prefix: string;
  revoked: boolean;
  created_at_ms: number;
  expires_at_ms: number | null;
  revoked_at_ms: number | null;
}

export interface NodeEvent {
  seq?: number;
  timestamp_ms?: number;
  type: string;
  data: unknown;
}

export type UpdatePhase =
  | "idle"
  | "checking"
  | "downloading"
  | "verifying"
  | "up_to_date"
  | "update_available"
  | "installed_restart_required"
  | "error";

export interface UpdateStatusSnapshot {
  running_version: string;
  running_revision: string;
  running_compiled_utc: string;
  auto_update_enabled: boolean;
  phase: UpdatePhase;
  latest_version: string | null;
  installed_version: string | null;
  received_bytes: number;
  total_bytes: number | null;
  message: string;
  last_checked_ms: number | null;
}

// --- Offline artifact analysis (POST /api/projects/{pid}/artifacts/inspect) ---

export interface ArtifactSeed {
  exchangeId: string;
  label: string;
}

/** A raw request to open in a new Replay session. */
export interface RawReplaySeed {
  name: string;
  host: string;
  port: number;
  useTls: boolean;
  rawBase64: string;
}

/** `GET /api/projects/{pid}/exchanges/{eid}/sse` */
export interface SseEvent {
  index: number;
  event: string;
  data: string;
  data_lines: number;
  id: string;
  id_in_block: boolean;
  retry_ms: number | null;
  comments: string[];
  data_is_json: boolean;
  start: number;
  end: number;
}

export interface SseReport {
  exchange_id: string;
  status_code: number | null;
  content_type: string;
  is_event_stream: boolean;
  body_decoding_failed: boolean;
  capture_truncated: boolean;
  events: SseEvent[];
  event_types: Record<string, number>;
  bytes: number;
  truncated: boolean;
  bom: boolean;
  invalid_utf8: boolean;
  line_endings: { lf: number; crlf: number; cr: number };
  comment_count: number;
  empty_blocks: number;
  reconnection_time_ms: number | null;
  last_event_id: string;
  discarded_tail: { start: number; length: number; had_data: boolean; partial_line: boolean } | null;
  warnings: string[];
}

export interface BytesInfo {
  text: string;
  hex?: string;
}

/** `POST /api/tools/build/multipart` */
export interface BuiltMultipart {
  content_type: string;
  boundary: string;
  body_length: number;
  body_sha256: string;
  body_base64: string;
  parts: {
    index: number;
    source_index: number;
    name: BytesInfo;
    filename?: BytesInfo;
    content_type?: string;
    headers_offset: number;
    body_offset: number;
    body_length: number;
    body_sha256: string;
  }[];
  variants: string[];
  warnings: string[];
  request?: { host: string; port: number; use_tls: boolean; target: string; head_length: number };
  raw_request_base64?: string;
}

/** `POST /api/tools/build/archive` */
export interface BuiltArchive {
  format: string;
  length: number;
  sha256: string;
  data_base64: string;
  entries: {
    index: number;
    name: BytesInfo;
    kind: "file" | "dir" | "symlink";
    size: number;
    compressed_size?: number;
    method?: string;
    link_target?: BytesInfo;
    mode: string;
    mtime: string;
    crc32?: string;
    offset: number;
    unsafe_name?: string;
  }[];
  warnings: string[];
}

export interface ArtifactDetection {
  kind: string;
  mime: string;
  family: string;
  description: string;
}

export interface ArtifactTrailingData {
  offset: number;
  length: number;
  detected: ArtifactDetection;
  preview_hex: string;
  preview_text: string;
}

export interface ArtifactExif {
  source: string;
  summary: Record<string, string>;
  gps?: { latitude?: number; longitude?: number; altitude_m?: number; coordinates?: string; timestamp_utc?: string };
  tags: { ifd: string; tag: string; name: string; value: string }[];
  warnings: string[];
}

export interface ArtifactImage {
  format: string;
  width?: number;
  height?: number;
  color?: string;
  modified?: string;
  text: { source: string; key?: string; value: string }[];
  exif: ArtifactExif[];
  xmp?: { source: string; length: number; properties: [string, string][] };
  thumbnails: { source: string; offset?: number; length: number }[];
  trailing_data?: ArtifactTrailingData;
  warnings: string[];
}

export interface ArtifactArchiveEntry {
  name: string;
  size: number;
  compressed_size?: number;
  method?: string;
  encrypted: boolean;
  is_dir: boolean;
  link_target?: string;
  modified?: string;
  unsafe_name?: string;
  detected?: string;
  nested_archive: boolean;
}

export interface ArtifactArchive {
  format: string;
  subtype?: string;
  entry_count: number;
  entries: ArtifactArchiveEntry[];
  entries_truncated: boolean;
  total_uncompressed: number;
  compression_ratio?: number;
  comment?: string;
  trailing_data?: ArtifactTrailingData;
  bomb_suspected: boolean;
  warnings: string[];
}

export interface ArtifactKdbxEntry {
  group: string;
  title: string;
  username: string;
  url: string;
  password_present: boolean;
  password?: string;
  notes_present: boolean;
  notes?: string;
  custom_fields: { name: string; protected: boolean; value?: string }[];
  attachments: string[];
}

export interface ArtifactKdbx {
  format: string;
  cipher?: string;
  compression?: string;
  kdf?: { name: string; rounds?: number; memory_kib?: number; iterations?: number; parallelism?: number };
  unlock_attempted: boolean;
  unlocked: boolean;
  error?: string;
  database?: {
    name?: string;
    groups: { path: string; entries: number }[];
    entries: ArtifactKdbxEntry[];
    entries_truncated: boolean;
    secrets_revealed: boolean;
  };
  warnings: string[];
}

export interface ArtifactReport {
  size: number;
  filename?: string;
  declared_content_type?: string;
  detected: ArtifactDetection;
  hashes: { md5: string; sha1: string; sha256: string };
  entropy_bits_per_byte: number;
  embedded_signatures: { offset: number; kind: string; description: string }[];
  image?: ArtifactImage;
  archive?: ArtifactArchive;
  kdbx?: ArtifactKdbx;
  extractable: string[];
  warnings: string[];
  source: { kind: string; exchange_id?: string; part?: string };
  strings?: { strings: { offset: number; encoding: string; text: string }[]; truncated: boolean };
  extracted?: { name: string; size: number; crc_ok?: boolean; data_base64?: string; error?: string };
  preview_image?: { mime?: string; data_base64?: string; error?: string };
}

// --- Interactive browser sessions (R2) ---

export interface BrowserDialog {
  seq: number;
  kind: string;
  message: string;
  url: string;
  opened_at_ms: number;
  outcome: string;
}

export interface BrowserSessionSummary {
  id: string;
  project_id: string;
  name: string;
  state: "live" | "crashed" | "closed";
  owner: { principal: string; token_id: string | null; actor_name: string; actor_kind: string };
  created_at_ms: number;
  last_activity_ms: number;
  idle_timeout_secs: number;
  url: string;
  title: string;
  viewport: { width: number; height: number };
  allow_script: boolean;
  identity_session_id: string | null;
  max_requests: number;
  requests_used: number;
  requests_sent: number;
  requests_blocked: number;
  requests_failed: number;
  blocked_by_reason: Record<string, number>;
  pending_dialog: BrowserDialog | null;
  has_screenshot: boolean;
  screenshot_at_ms: number | null;
  authenticators: { authenticator_id: string; protocol: string; transport: string }[];
  crashed: string | null;
  close_reason: string | null;
}

export interface BrowserNetworkEntry {
  seq: number;
  action_id: string;
  method: string;
  url: string;
  resource_type: string;
  status: "sent" | "blocked" | "failed";
  reason?: string;
  exchange_id?: string;
  status_code?: number;
  started_at_ms: number;
  duration_ms: number;
}

export interface BrowserActionEntry {
  action_id: string;
  op: string;
  summary: string;
  actor_name: string;
  actor_kind: string;
  attribution_basis: string;
  task_id?: string;
  started_at_ms: number;
  finished_at_ms?: number;
  ok?: boolean;
  error?: string;
}
