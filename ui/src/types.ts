export type ActorKind = "human" | "agent" | "browser" | "engine";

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

export interface QuickScanJobRecord {
  id: string;
  project_id: string;
  target_input: string;
  seed_url: string;
  host: string;
  scope_rule_ids: string[];
  scope_added: boolean;
  status: "running" | "completed" | "cancelled" | "failed" | string;
  phase: string;
  max_pages: number;
  max_depth: number;
  pages_crawled: number;
  urls_discovered: number;
  findings_count: number;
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

export interface CodecStepResult {
  op: string;
  output_text: string;
  output_base64: string;
  byte_len: number;
}

export interface NodeEvent {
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
