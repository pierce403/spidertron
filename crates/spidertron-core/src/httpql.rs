use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const HTTPQL_GRAMMAR_VERSION: &str = "1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HttpqlErrorKind {
    SyntaxError,
    UnknownField,
    UnsupportedOperator,
    TypeMismatch,
    InvalidRegex,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpqlError {
    pub kind: HttpqlErrorKind,
    pub position: usize,
    pub message: String,
}

impl fmt::Display for HttpqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HTTPQL {:?} at byte {}: {}",
            self.kind, self.position, self.message
        )
    }
}

impl std::error::Error for HttpqlError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    String,
    Int,
    Bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldTarget {
    Http,
    Ws,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpqlFieldSpec {
    pub name: &'static str,
    pub field_type: FieldType,
    pub target: FieldTarget,
    pub description: &'static str,
    pub needs_raw: bool,
}

pub const HTTPQL_FIELDS: &[HttpqlFieldSpec] = &[
    HttpqlFieldSpec { name: "req.method", field_type: FieldType::String, target: FieldTarget::Http, description: "HTTP request method (e.g. GET, POST)", needs_raw: false },
    HttpqlFieldSpec { name: "req.host", field_type: FieldType::String, target: FieldTarget::Http, description: "Target hostname or IP", needs_raw: false },
    HttpqlFieldSpec { name: "req.scheme", field_type: FieldType::String, target: FieldTarget::Http, description: "URL scheme (http or https)", needs_raw: false },
    HttpqlFieldSpec { name: "req.port", field_type: FieldType::Int, target: FieldTarget::Http, description: "Target TCP port", needs_raw: false },
    HttpqlFieldSpec { name: "req.path", field_type: FieldType::String, target: FieldTarget::Http, description: "Request path component", needs_raw: false },
    HttpqlFieldSpec { name: "req.query", field_type: FieldType::String, target: FieldTarget::Http, description: "Request query string without leading ?", needs_raw: false },
    HttpqlFieldSpec { name: "req.ext", field_type: FieldType::String, target: FieldTarget::Http, description: "Lowercase file extension of request path (e.g. .js, .json)", needs_raw: false },
    HttpqlFieldSpec { name: "req.len", field_type: FieldType::Int, target: FieldTarget::Http, description: "Raw request byte length", needs_raw: false },
    HttpqlFieldSpec { name: "req.tls", field_type: FieldType::Bool, target: FieldTarget::Http, description: "Whether target transport used TLS (https)", needs_raw: false },
    HttpqlFieldSpec { name: "req.raw", field_type: FieldType::String, target: FieldTarget::Http, description: "Raw HTTP request text (lossy UTF-8 view)", needs_raw: true },
    HttpqlFieldSpec { name: "req.header", field_type: FieldType::String, target: FieldTarget::Http, description: "Request header lines (`Name: value`)", needs_raw: true },
    HttpqlFieldSpec { name: "resp.code", field_type: FieldType::Int, target: FieldTarget::Http, description: "HTTP response status code (absent on transport failures)", needs_raw: false },
    HttpqlFieldSpec { name: "resp.len", field_type: FieldType::Int, target: FieldTarget::Http, description: "Raw response byte length", needs_raw: false },
    HttpqlFieldSpec { name: "resp.time", field_type: FieldType::Int, target: FieldTarget::Http, description: "Exchange round-trip duration in milliseconds", needs_raw: false },
    HttpqlFieldSpec { name: "resp.content_type", field_type: FieldType::String, target: FieldTarget::Http, description: "Response Content-Type header value", needs_raw: false },
    HttpqlFieldSpec { name: "resp.raw", field_type: FieldType::String, target: FieldTarget::Http, description: "Raw HTTP response text (lossy UTF-8 view)", needs_raw: true },
    HttpqlFieldSpec { name: "resp.header", field_type: FieldType::String, target: FieldTarget::Http, description: "Response header lines (`Name: value`)", needs_raw: true },
    HttpqlFieldSpec { name: "protocol", field_type: FieldType::String, target: FieldTarget::Http, description: "Wire protocol (HTTP/1.1, HTTP/2, etc.)", needs_raw: false },
    HttpqlFieldSpec { name: "source", field_type: FieldType::String, target: FieldTarget::Http, description: "Generating tool (proxy, intercept, replay, automate, scanner, crawler, cli)", needs_raw: false },
    HttpqlFieldSpec { name: "actor", field_type: FieldType::String, target: FieldTarget::Http, description: "Named actor attribution", needs_raw: false },
    HttpqlFieldSpec { name: "actor_kind", field_type: FieldType::String, target: FieldTarget::Http, description: "Actor kind (human, agent, browser, engine, external)", needs_raw: false },
    HttpqlFieldSpec { name: "actor_basis", field_type: FieldType::String, target: FieldTarget::Http, description: "How the actor was established (unknown, unauthenticated, proxy_claim, operator_claim, agent_token, proxy_credential, rejected_credential)", needs_raw: false },
    HttpqlFieldSpec { name: "task", field_type: FieldType::String, target: FieldTarget::Http, description: "Associated task ID", needs_raw: false },
    HttpqlFieldSpec { name: "tag", field_type: FieldType::String, target: FieldTarget::Http, description: "Exchange tags", needs_raw: false },
    HttpqlFieldSpec { name: "note", field_type: FieldType::String, target: FieldTarget::Http, description: "Operator note text", needs_raw: false },
    HttpqlFieldSpec { name: "state", field_type: FieldType::String, target: FieldTarget::Http, description: "Attempt state (completed, failed, incomplete, truncated, dropped, passthrough)", needs_raw: false },
    HttpqlFieldSpec { name: "failure_stage", field_type: FieldType::String, target: FieldTarget::Http, description: "Failure stage if attempt failed or incomplete", needs_raw: false },
    HttpqlFieldSpec { name: "in_scope", field_type: FieldType::Bool, target: FieldTarget::Http, description: "Whether exchange matched active project scope", needs_raw: false },
    HttpqlFieldSpec { name: "has_error", field_type: FieldType::Bool, target: FieldTarget::Http, description: "Whether exchange recorded a transport/protocol error", needs_raw: false },
    HttpqlFieldSpec { name: "is_ws", field_type: FieldType::Bool, target: FieldTarget::Http, description: "Whether exchange upgraded to WebSocket (101)", needs_raw: false },
    HttpqlFieldSpec { name: "seq", field_type: FieldType::Int, target: FieldTarget::Http, description: "Monotonic project exchange sequence number", needs_raw: false },
    // WebSocket frame fields
    HttpqlFieldSpec { name: "ws.direction", field_type: FieldType::String, target: FieldTarget::Ws, description: "Frame direction (client_to_server or server_to_client)", needs_raw: false },
    HttpqlFieldSpec { name: "ws.opcode", field_type: FieldType::Int, target: FieldTarget::Ws, description: "RFC 6455 opcode (1=text, 2=binary, 8=close, 9=ping, 10=pong)", needs_raw: false },
    HttpqlFieldSpec { name: "ws.len", field_type: FieldType::Int, target: FieldTarget::Ws, description: "Frame payload byte length", needs_raw: false },
    HttpqlFieldSpec { name: "ws.raw", field_type: FieldType::String, target: FieldTarget::Ws, description: "Frame payload text (lossy UTF-8 view)", needs_raw: false },
    HttpqlFieldSpec { name: "ws.masked", field_type: FieldType::Bool, target: FieldTarget::Ws, description: "Whether frame was masked on wire", needs_raw: false },
    HttpqlFieldSpec { name: "ws.actor", field_type: FieldType::String, target: FieldTarget::Ws, description: "Frame actor attribution", needs_raw: false },
    HttpqlFieldSpec { name: "ws.task", field_type: FieldType::String, target: FieldTarget::Ws, description: "Frame associated task ID", needs_raw: false },
];

pub fn lookup_field(name: &str) -> Option<&'static HttpqlFieldSpec> {
    let lower = name.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "req.protocol" => "protocol",
        "resp.status" => "resp.code",
        "resp.roundtrip" => "resp.time",
        "attribution_basis" => "actor_basis",
        other => other,
    };
    HTTPQL_FIELDS.iter().find(|f| f.name == canonical)
}

#[derive(Debug, Clone)]
pub enum StringOp {
    Eq(String),
    Ne(String),
    Cont(String),
    Ncont(String),
    Like(Regex),
    Nlike(Regex),
    Regex(Regex),
    Nregex(Regex),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntOp {
    Eq(i64),
    Ne(i64),
    Gt(i64),
    Gte(i64),
    Lt(i64),
    Lte(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoolOp {
    Eq(bool),
    Ne(bool),
}

#[derive(Debug, Clone)]
pub enum Predicate {
    StringMatch {
        field: &'static str,
        op: StringOp,
        needs_raw: bool,
    },
    IntMatch {
        field: &'static str,
        op: IntOp,
    },
    BoolMatch {
        field: &'static str,
        op: BoolOp,
    },
    /// Bare search shorthand (`"term"`): case-insensitive substring across host, path, query, raw req/resp, note, tags.
    FullText(String),
}

#[derive(Debug, Clone)]
pub enum HttpqlExpr {
    MatchAll,
    Pred(Predicate),
    Not(Box<HttpqlExpr>),
    And(Box<HttpqlExpr>, Box<HttpqlExpr>),
    Or(Box<HttpqlExpr>, Box<HttpqlExpr>),
}

#[derive(Debug, Clone)]
pub struct HttpqlQuery {
    pub raw: String,
    pub expr: HttpqlExpr,
}

impl HttpqlQuery {
    /// Returns true if any predicate references full raw message bodies/headers (`req.raw`, `resp.raw`,
    /// `req.header`, `resp.header`, or bare full-text shorthand).
    pub fn needs_raw_bodies(&self) -> bool {
        fn walk(e: &HttpqlExpr) -> bool {
            match e {
                HttpqlExpr::MatchAll => false,
                HttpqlExpr::Pred(Predicate::StringMatch { needs_raw, .. }) => *needs_raw,
                HttpqlExpr::Pred(Predicate::FullText(_)) => true,
                HttpqlExpr::Pred(_) => false,
                HttpqlExpr::Not(inner) => walk(inner),
                HttpqlExpr::And(a, b) | HttpqlExpr::Or(a, b) => walk(a) || walk(b),
            }
        }
        walk(&self.expr)
    }

    /// An equality that every matching HTTP exchange must satisfy. Keep OR
    /// and NOT subtrees opaque; the normal evaluator still decides every match.
    pub fn required_http_status(&self) -> Option<u16> {
        fn required(expr: &HttpqlExpr) -> Option<u16> {
            match expr {
                HttpqlExpr::Pred(Predicate::IntMatch { field: "resp.code", op: IntOp::Eq(code) }) => u16::try_from(*code).ok(),
                HttpqlExpr::And(left, right) => required(left).or_else(|| required(right)),
                _ => None,
            }
        }
        required(&self.expr)
    }

    pub fn matches_http(&self, view: &HttpExchangeView<'_>) -> bool {
        eval_http(&self.expr, view)
    }

    pub fn matches_ws(&self, view: &WsFrameView<'_>) -> bool {
        eval_ws(&self.expr, view)
    }
}

/// Borrowed view over an HTTP exchange for identical live & stored predicate evaluation.
pub struct HttpExchangeView<'a> {
    pub sequence_num: i64,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub protocol: &'a str,
    pub status_code: Option<u16>,
    pub content_type: &'a str,
    pub req_len: i64,
    pub resp_len: i64,
    pub duration_ms: i64,
    pub source: &'a str,
    pub actor_name: &'a str,
    pub actor_kind: &'a str,
    /// `AttributionBasis::as_str()` of the exchange (`unknown` for legacy rows).
    pub actor_basis: &'a str,
    pub task_id: Option<&'a str>,
    pub tags: &'a [String],
    pub note: &'a str,
    pub in_scope: bool,
    pub is_websocket: bool,
    pub attempt_state: &'a str,
    pub failure_stage: &'a str,
    pub error_text: &'a str,
    pub req_text: &'a str,
    pub resp_text: &'a str,
    pub req_headers_text: &'a str,
    pub resp_headers_text: &'a str,
}

pub struct WsFrameView<'a> {
    pub direction: &'a str,
    pub opcode: u8,
    pub payload_len: i64,
    pub payload_text: &'a str,
    pub masked: bool,
    pub actor_name: &'a str,
    pub task_id: Option<&'a str>,
}

fn path_extension(path: &str) -> String {
    let last_seg = path.rsplit('/').next().unwrap_or("");
    if let Some((_, ext)) = last_seg.rsplit_once('.') {
        if !ext.is_empty() && ext.len() <= 16 {
            return format!(".{}", ext.to_ascii_lowercase());
        }
    }
    String::new()
}

fn eval_string_op(op: &StringOp, candidate: &str) -> bool {
    match op {
        StringOp::Eq(v) => candidate.eq_ignore_ascii_case(v),
        StringOp::Ne(v) => !candidate.eq_ignore_ascii_case(v),
        StringOp::Cont(v) => candidate.to_ascii_lowercase().contains(&v.to_ascii_lowercase()),
        StringOp::Ncont(v) => !candidate.to_ascii_lowercase().contains(&v.to_ascii_lowercase()),
        StringOp::Like(re) => re.is_match(candidate),
        StringOp::Nlike(re) => !re.is_match(candidate),
        StringOp::Regex(re) => re.is_match(candidate),
        StringOp::Nregex(re) => !re.is_match(candidate),
    }
}

fn eval_int_op(op: IntOp, candidate: Option<i64>) -> bool {
    let Some(val) = candidate else {
        // Absent numeric fields (e.g. `resp.code` on a failed/dropped attempt) never satisfy
        // numeric comparisons except explicit `ne`? Standard HTTPQL treats absent values as false.
        return false;
    };
    match op {
        IntOp::Eq(v) => val == v,
        IntOp::Ne(v) => val != v,
        IntOp::Gt(v) => val > v,
        IntOp::Gte(v) => val >= v,
        IntOp::Lt(v) => val < v,
        IntOp::Lte(v) => val <= v,
    }
}

fn eval_bool_op(op: BoolOp, candidate: bool) -> bool {
    match op {
        BoolOp::Eq(v) => candidate == v,
        BoolOp::Ne(v) => candidate != v,
    }
}

fn eval_http(expr: &HttpqlExpr, v: &HttpExchangeView<'_>) -> bool {
    match expr {
        HttpqlExpr::MatchAll => true,
        HttpqlExpr::Not(inner) => !eval_http(inner, v),
        HttpqlExpr::And(a, b) => eval_http(a, v) && eval_http(b, v),
        HttpqlExpr::Or(a, b) => eval_http(a, v) || eval_http(b, v),
        HttpqlExpr::Pred(pred) => match pred {
            Predicate::FullText(term) => {
                let needle = term.to_ascii_lowercase();
                v.host.to_ascii_lowercase().contains(&needle)
                    || v.path.to_ascii_lowercase().contains(&needle)
                    || v.query.to_ascii_lowercase().contains(&needle)
                    || v.note.to_ascii_lowercase().contains(&needle)
                    || v.tags.iter().any(|t| t.to_ascii_lowercase().contains(&needle))
                    || v.req_text.to_ascii_lowercase().contains(&needle)
                    || v.resp_text.to_ascii_lowercase().contains(&needle)
            }
            Predicate::StringMatch { field, op, .. } => match *field {
                "req.method" => eval_string_op(op, v.method),
                "req.host" => eval_string_op(op, v.host),
                "req.scheme" => eval_string_op(op, v.scheme),
                "req.path" => eval_string_op(op, v.path),
                "req.query" => eval_string_op(op, v.query),
                "req.ext" => eval_string_op(op, &path_extension(v.path)),
                "req.raw" => eval_string_op(op, v.req_text),
                "req.header" => eval_string_op(op, v.req_headers_text),
                "resp.content_type" => eval_string_op(op, v.content_type),
                "resp.raw" => eval_string_op(op, v.resp_text),
                "resp.header" => eval_string_op(op, v.resp_headers_text),
                "protocol" => eval_string_op(op, v.protocol),
                "source" => eval_string_op(op, v.source),
                "actor" => eval_string_op(op, v.actor_name),
                "actor_kind" => eval_string_op(op, v.actor_kind),
                "actor_basis" => eval_string_op(op, v.actor_basis),
                "task" => eval_string_op(op, v.task_id.unwrap_or("")),
                "note" => eval_string_op(op, v.note),
                "state" => eval_string_op(op, v.attempt_state),
                "failure_stage" => eval_string_op(op, v.failure_stage),
                "tag" => {
                    let joined = v.tags.join(",");
                    match op {
                        StringOp::Ne(_) | StringOp::Ncont(_) | StringOp::Nlike(_) | StringOp::Nregex(_) => {
                            v.tags.iter().all(|t| eval_string_op(op, t))
                        }
                        _ => v.tags.iter().any(|t| eval_string_op(op, t)) || eval_string_op(op, &joined),
                    }
                }
                _ => false,
            },
            Predicate::IntMatch { field, op } => {
                let candidate = match *field {
                    "req.port" => Some(v.port as i64),
                    "req.len" => Some(v.req_len),
                    "resp.code" => v.status_code.map(|c| c as i64),
                    "resp.len" => Some(v.resp_len),
                    "resp.time" => Some(v.duration_ms),
                    "seq" => Some(v.sequence_num),
                    _ => None,
                };
                eval_int_op(*op, candidate)
            }
            Predicate::BoolMatch { field, op } => {
                let candidate = match *field {
                    "req.tls" => v.scheme.eq_ignore_ascii_case("https"),
                    "in_scope" => v.in_scope,
                    "has_error" => !v.error_text.is_empty() || v.attempt_state != "completed",
                    "is_ws" => v.is_websocket,
                    _ => return false,
                };
                eval_bool_op(*op, candidate)
            }
        },
    }
}

fn eval_ws(expr: &HttpqlExpr, v: &WsFrameView<'_>) -> bool {
    match expr {
        HttpqlExpr::MatchAll => true,
        HttpqlExpr::Not(inner) => !eval_ws(inner, v),
        HttpqlExpr::And(a, b) => eval_ws(a, v) && eval_ws(b, v),
        HttpqlExpr::Or(a, b) => eval_ws(a, v) || eval_ws(b, v),
        HttpqlExpr::Pred(pred) => match pred {
            Predicate::FullText(term) => v
                .payload_text
                .to_ascii_lowercase()
                .contains(&term.to_ascii_lowercase()),
            Predicate::StringMatch { field, op, .. } => match *field {
                "ws.direction" => eval_string_op(op, v.direction),
                "ws.raw" => eval_string_op(op, v.payload_text),
                "ws.actor" => eval_string_op(op, v.actor_name),
                "ws.task" => eval_string_op(op, v.task_id.unwrap_or("")),
                _ => false,
            },
            Predicate::IntMatch { field, op } => {
                let candidate = match *field {
                    "ws.opcode" => Some(v.opcode as i64),
                    "ws.len" => Some(v.payload_len),
                    _ => None,
                };
                eval_int_op(*op, candidate)
            }
            Predicate::BoolMatch { field, op } => match *field {
                "ws.masked" => eval_bool_op(*op, v.masked),
                _ => false,
            },
        },
    }
}

// --- Tokenizer & Recursive-Descent Parser ---

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Colon,
    Cmp(String), // ==, !=, >=, <=, >, <
    Quoted(String),
    Word(String),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    pos: usize,
}

fn tokenize(input: &str) -> Result<Vec<Token>, HttpqlError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        match b {
            b'(' => {
                out.push(Token { kind: TokKind::LParen, pos: start });
                i += 1;
            }
            b')' => {
                out.push(Token { kind: TokKind::RParen, pos: start });
                i += 1;
            }
            b':' => {
                out.push(Token { kind: TokKind::Colon, pos: start });
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                out.push(Token { kind: TokKind::And, pos: start });
                i += 2;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                out.push(Token { kind: TokKind::Or, pos: start });
                i += 2;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token { kind: TokKind::Cmp("!=".into()), pos: start });
                i += 2;
            }
            b'!' => {
                out.push(Token { kind: TokKind::Not, pos: start });
                i += 1;
            }
            b'=' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token { kind: TokKind::Cmp("==".into()), pos: start });
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token { kind: TokKind::Cmp(">=".into()), pos: start });
                i += 2;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token { kind: TokKind::Cmp("<=".into()), pos: start });
                i += 2;
            }
            b'>' => {
                out.push(Token { kind: TokKind::Cmp(">".into()), pos: start });
                i += 1;
            }
            b'<' => {
                out.push(Token { kind: TokKind::Cmp("<".into()), pos: start });
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\\' {
                        i += 1;
                        if i >= bytes.len() {
                            return Err(HttpqlError {
                                kind: HttpqlErrorKind::SyntaxError,
                                position: start,
                                message: "unterminated escape sequence in string literal".into(),
                            });
                        }
                        match bytes[i] {
                            b'n' => val.push('\n'),
                            b'r' => val.push('\r'),
                            b't' => val.push('\t'),
                            b'\\' => val.push('\\'),
                            b'"' => val.push('"'),
                            b'\'' => val.push('\''),
                            other => {
                                val.push('\\');
                                val.push(other as char);
                            }
                        }
                        i += 1;
                    } else if c == quote {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        // Advance by UTF-8 char
                        let ch = input[i..].chars().next().unwrap();
                        val.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::SyntaxError,
                        position: start,
                        message: "unterminated string literal".into(),
                    });
                }
                out.push(Token { kind: TokKind::Quoted(val), pos: start });
            }
            _ => {
                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_whitespace()
                        || matches!(c, b'(' | b')' | b':' | b'"' | b'\'' | b'!' | b'=' | b'<' | b'>' | b'&' | b'|')
                    {
                        break;
                    }
                    let ch = input[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                }
                let word = &input[start..i];
                let kind = match word.to_ascii_uppercase().as_str() {
                    "AND" => TokKind::And,
                    "OR" => TokKind::Or,
                    "NOT" => TokKind::Not,
                    _ => TokKind::Word(word.to_string()),
                };
                out.push(Token { kind, pos: start });
            }
        }
    }

    Ok(out)
}

fn compile_sql_like(pattern: &str) -> Result<Regex, HttpqlError> {
    let mut re = String::from("(?is)^");
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => re.push_str(".*"),
            '_' => re.push('.'),
            '\\' => {
                if let Some(next) = chars.next() {
                    re.push_str(&regex::escape(&next.to_string()));
                } else {
                    re.push_str("\\\\");
                }
            }
            other => re.push_str(&regex::escape(&other.to_string())),
        }
    }
    re.push('$');
    Regex::new(&re).map_err(|e| HttpqlError {
        kind: HttpqlErrorKind::InvalidRegex,
        position: 0,
        message: format!("invalid LIKE pattern: {e}"),
    })
}

fn build_predicate(
    field_name: &str,
    op_name: &str,
    raw_value: &str,
    pos: usize,
) -> Result<Predicate, HttpqlError> {
    let spec = lookup_field(field_name).ok_or_else(|| HttpqlError {
        kind: HttpqlErrorKind::UnknownField,
        position: pos,
        message: format!("unknown HTTPQL field '{field_name}'"),
    })?;
    let op_lower = op_name.to_ascii_lowercase();

    match spec.field_type {
        FieldType::String => {
            let op = match op_lower.as_str() {
                "eq" | "==" => StringOp::Eq(raw_value.to_string()),
                "ne" | "!=" => StringOp::Ne(raw_value.to_string()),
                "cont" | "contains" => StringOp::Cont(raw_value.to_string()),
                "ncont" | "ncontains" => StringOp::Ncont(raw_value.to_string()),
                "like" => StringOp::Like(compile_sql_like(raw_value)?),
                "nlike" => StringOp::Nlike(compile_sql_like(raw_value)?),
                "regex" | "re" => {
                    let compiled = Regex::new(raw_value).map_err(|e| HttpqlError {
                        kind: HttpqlErrorKind::InvalidRegex,
                        position: pos,
                        message: format!("invalid regex '{raw_value}': {e}"),
                    })?;
                    StringOp::Regex(compiled)
                }
                "nregex" | "nre" => {
                    let compiled = Regex::new(raw_value).map_err(|e| HttpqlError {
                        kind: HttpqlErrorKind::InvalidRegex,
                        position: pos,
                        message: format!("invalid regex '{raw_value}': {e}"),
                    })?;
                    StringOp::Nregex(compiled)
                }
                "gt" | "gte" | "lt" | "lte" | ">" | ">=" | "<" | "<=" => {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::TypeMismatch,
                        position: pos,
                        message: format!(
                            "numeric operator '{op_name}' cannot be applied to string field '{}'",
                            spec.name
                        ),
                    });
                }
                _ => {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::UnsupportedOperator,
                        position: pos,
                        message: format!(
                            "unsupported operator '{op_name}' for string field '{}'",
                            spec.name
                        ),
                    });
                }
            };
            Ok(Predicate::StringMatch {
                field: spec.name,
                op,
                needs_raw: spec.needs_raw,
            })
        }
        FieldType::Int => {
            let parsed_num = raw_value.trim().parse::<i64>().map_err(|_| HttpqlError {
                kind: HttpqlErrorKind::TypeMismatch,
                position: pos,
                message: format!(
                    "expected integer value for field '{}', got '{raw_value}'",
                    spec.name
                ),
            })?;
            let op = match op_lower.as_str() {
                "eq" | "==" => IntOp::Eq(parsed_num),
                "ne" | "!=" => IntOp::Ne(parsed_num),
                "gt" | ">" => IntOp::Gt(parsed_num),
                "gte" | ">=" => IntOp::Gte(parsed_num),
                "lt" | "<" => IntOp::Lt(parsed_num),
                "lte" | "<=" => IntOp::Lte(parsed_num),
                "cont" | "ncont" | "like" | "nlike" | "regex" | "nregex" => {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::TypeMismatch,
                        position: pos,
                        message: format!(
                            "string operator '{op_name}' cannot be applied to integer field '{}'",
                            spec.name
                        ),
                    });
                }
                _ => {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::UnsupportedOperator,
                        position: pos,
                        message: format!(
                            "unsupported operator '{op_name}' for integer field '{}'",
                            spec.name
                        ),
                    });
                }
            };
            Ok(Predicate::IntMatch {
                field: spec.name,
                op,
            })
        }
        FieldType::Bool => {
            let parsed_bool = match raw_value.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::TypeMismatch,
                        position: pos,
                        message: format!(
                            "expected boolean (true/false) for field '{}', got '{raw_value}'",
                            spec.name
                        ),
                    });
                }
            };
            let op = match op_lower.as_str() {
                "eq" | "==" => BoolOp::Eq(parsed_bool),
                "ne" | "!=" => BoolOp::Ne(parsed_bool),
                _ => {
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::TypeMismatch,
                        position: pos,
                        message: format!(
                            "operator '{op_name}' cannot be applied to boolean field '{}'",
                            spec.name
                        ),
                    });
                }
            };
            Ok(Predicate::BoolMatch {
                field: spec.name,
                op,
            })
        }
    }
}

struct Parser {
    tokens: Vec<Token>,
    idx: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.idx)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.idx)?.clone();
        self.idx += 1;
        Some(tok)
    }

    fn parse_or(&mut self) -> Result<HttpqlExpr, HttpqlError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = HttpqlExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<HttpqlExpr, HttpqlError> {
        let mut left = self.parse_not()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::And)) {
            self.next();
            let right = self.parse_not()?;
            left = HttpqlExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<HttpqlExpr, HttpqlError> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokKind::Not)) {
            self.next();
            let inner = self.parse_not()?;
            return Ok(HttpqlExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn expect_value(&mut self, pos: usize) -> Result<String, HttpqlError> {
        let tok = self.next().ok_or_else(|| HttpqlError {
            kind: HttpqlErrorKind::SyntaxError,
            position: pos,
            message: "expected comparison value".into(),
        })?;
        match tok.kind {
            TokKind::Quoted(s) | TokKind::Word(s) => Ok(s),
            other => Err(HttpqlError {
                kind: HttpqlErrorKind::SyntaxError,
                position: tok.pos,
                message: format!("expected string, number, or boolean literal; got {other:?}"),
            }),
        }
    }

    fn parse_primary(&mut self) -> Result<HttpqlExpr, HttpqlError> {
        let tok = self.next().ok_or_else(|| HttpqlError {
            kind: HttpqlErrorKind::SyntaxError,
            position: 0,
            message: "unexpected end of HTTPQL expression".into(),
        })?;

        match tok.kind {
            TokKind::LParen => {
                let expr = self.parse_or()?;
                match self.next() {
                    Some(Token { kind: TokKind::RParen, .. }) => Ok(expr),
                    Some(other) => Err(HttpqlError {
                        kind: HttpqlErrorKind::SyntaxError,
                        position: other.pos,
                        message: format!("expected closing ')' but found {:?}", other.kind),
                    }),
                    None => Err(HttpqlError {
                        kind: HttpqlErrorKind::SyntaxError,
                        position: tok.pos,
                        message: "unclosed '(' in HTTPQL expression".into(),
                    }),
                }
            }
            TokKind::Quoted(term) => Ok(HttpqlExpr::Pred(Predicate::FullText(term))),
            TokKind::Word(word) => {
                // Case 1: Symbolic comparator (`resp.code >= 400`, `req.method == "POST"`)
                if let Some(Token { kind: TokKind::Cmp(cmp_op), .. }) = self.peek().cloned() {
                    self.next();
                    let val = self.expect_value(tok.pos)?;
                    return Ok(HttpqlExpr::Pred(build_predicate(&word, &cmp_op, &val, tok.pos)?));
                }

                // Case 2: Caido HTTPQL `field.op:value` or `field.op value`
                if let Some((field_part, op_part)) = word.rsplit_once('.') {
                    let has_colon = matches!(self.peek().map(|t| &t.kind), Some(TokKind::Colon));
                    let has_adjacent_val = matches!(
                        self.peek().map(|t| &t.kind),
                        Some(TokKind::Quoted(_)) | Some(TokKind::Word(_))
                    );
                    if has_colon || has_adjacent_val {
                        if has_colon {
                            self.next();
                        }
                        let val = self.expect_value(tok.pos)?;
                        return Ok(HttpqlExpr::Pred(build_predicate(
                            field_part,
                            op_part,
                            &val,
                            tok.pos,
                        )?));
                    }
                    // If it looks like a dotted field with no operator/value, fail loudly!
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::SyntaxError,
                        position: tok.pos,
                        message: format!(
                            "incomplete predicate '{word}': expected ':value' or comparison operator"
                        ),
                    });
                }

                // Case 3: `field:value` shorthand (default eq for bool/int, cont for string)
                if matches!(self.peek().map(|t| &t.kind), Some(TokKind::Colon)) {
                    self.next();
                    let val = self.expect_value(tok.pos)?;
                    let spec = lookup_field(&word).ok_or_else(|| HttpqlError {
                        kind: HttpqlErrorKind::UnknownField,
                        position: tok.pos,
                        message: format!("unknown HTTPQL field '{word}'"),
                    })?;
                    let default_op = match spec.field_type {
                        FieldType::String => "eq",
                        FieldType::Int | FieldType::Bool => "eq",
                    };
                    return Ok(HttpqlExpr::Pred(build_predicate(
                        &word,
                        default_op,
                        &val,
                        tok.pos,
                    )?));
                }

                // Case 4: Bare boolean field shorthand (`in_scope`, `has_error`, `is_ws`, `req.tls`)
                if let Some(spec) = lookup_field(&word) {
                    if spec.field_type == FieldType::Bool {
                        return Ok(HttpqlExpr::Pred(Predicate::BoolMatch {
                            field: spec.name,
                            op: BoolOp::Eq(true),
                        }));
                    }
                    return Err(HttpqlError {
                        kind: HttpqlErrorKind::SyntaxError,
                        position: tok.pos,
                        message: format!(
                            "field '{}' requires an operator and value (e.g. {}.eq:\"...\")",
                            spec.name, spec.name
                        ),
                    });
                }

                // Case 5: Bare unquoted full-text search word ONLY if it contains no unexpected syntax
                // Wait: reject stray unknown dotted identifiers (already handled above) and accept simple bare search terms.
                Ok(HttpqlExpr::Pred(Predicate::FullText(word)))
            }
            other => Err(HttpqlError {
                kind: HttpqlErrorKind::SyntaxError,
                position: tok.pos,
                message: format!("unexpected token {other:?} in HTTPQL expression"),
            }),
        }
    }
}

pub fn parse_httpql(input: &str) -> Result<HttpqlQuery, HttpqlError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(HttpqlQuery {
            raw: String::new(),
            expr: HttpqlExpr::MatchAll,
        });
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser { tokens, idx: 0 };
    let expr = parser.parse_or()?;
    if let Some(extra) = parser.peek() {
        return Err(HttpqlError {
            kind: HttpqlErrorKind::SyntaxError,
            position: extra.pos,
            message: format!("unexpected trailing token {:?}; did you forget AND/OR?", extra.kind),
        });
    }
    Ok(HttpqlQuery {
        raw: trimmed.to_string(),
        expr,
    })
}

// --- Saved Query Presets & Ordered Capture / Intercept Policy (PAR-04) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedQueryPreset {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub query: String,
    #[serde(default = "default_target_http")]
    pub target: String,
    pub created_at_ms: i64,
}

fn default_target_http() -> String {
    "http".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaptureRuleAction {
    Capture,
    Exclude,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    pub action: CaptureRuleAction,
    pub httpql: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InterceptRuleAction {
    Intercept,
    Bypass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    pub action: InterceptRuleAction,
    pub httpql: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QueueOverflowAction {
    AutoForward,
    AutoDrop,
}

impl Default for QueueOverflowAction {
    fn default() -> Self {
        QueueOverflowAction::AutoForward
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturePolicy {
    #[serde(default = "default_max_intercept_queue")]
    pub max_intercept_queue: usize,
    /// Optional auto-resolution timeout in seconds (`0` = hold until operator decides).
    #[serde(default)]
    pub intercept_timeout_secs: u64,
    #[serde(default)]
    pub queue_overflow_action: QueueOverflowAction,
    #[serde(default)]
    pub capture_rules: Vec<CaptureRule>,
    #[serde(default)]
    pub intercept_rules: Vec<InterceptRule>,
}

fn default_true() -> bool {
    true
}

fn default_max_intercept_queue() -> usize {
    128
}

impl Default for CapturePolicy {
    fn default() -> Self {
        Self {
            max_intercept_queue: default_max_intercept_queue(),
            intercept_timeout_secs: 0,
            queue_overflow_action: QueueOverflowAction::AutoForward,
            capture_rules: Vec::new(),
            intercept_rules: Vec::new(),
        }
    }
}

impl CapturePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_intercept_queue == 0 || self.max_intercept_queue > 4096 {
            return Err("max_intercept_queue must be between 1 and 4096".into());
        }
        for r in &self.capture_rules {
            parse_httpql(&r.httpql)
                .map_err(|e| format!("capture rule '{}' invalid HTTPQL: {e}", r.name))?;
        }
        for r in &self.intercept_rules {
            parse_httpql(&r.httpql)
                .map_err(|e| format!("intercept rule '{}' invalid HTTPQL: {e}", r.name))?;
        }
        Ok(())
    }

    /// Evaluate ordered capture rules (highest priority first). Default if no rule matches is Capture (`true`).
    pub fn should_capture(&self, view: &HttpExchangeView<'_>) -> (bool, Option<String>) {
        let mut active: Vec<&CaptureRule> =
            self.capture_rules.iter().filter(|r| r.enabled).collect();
        active.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
        for r in active {
            if let Ok(q) = parse_httpql(&r.httpql) {
                if q.matches_http(view) {
                    return (r.action == CaptureRuleAction::Capture, Some(r.name.clone()));
                }
            }
        }
        (true, None)
    }

    /// Evaluate ordered intercept rules (highest priority first). Returns `None` if no rule matched.
    pub fn evaluate_intercept_rules(&self, view: &HttpExchangeView<'_>) -> Option<InterceptRuleAction> {
        let mut active: Vec<&InterceptRule> =
            self.intercept_rules.iter().filter(|r| r.enabled).collect();
        active.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
        for r in active {
            if let Ok(q) = parse_httpql(&r.httpql) {
                if q.matches_http(view) {
                    return Some(r.action.clone());
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_view<'a>() -> HttpExchangeView<'a> {
        static TAGS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        let tags = TAGS.get_or_init(|| vec!["auth".into(), "sqli-lead".into()]);
        HttpExchangeView {
            sequence_num: 42,
            scheme: "https",
            host: "api.example.test",
            port: 443,
            method: "POST",
            path: "/v1/users/profile.json",
            query: "id=7&debug=1",
            protocol: "HTTP/2",
            status_code: Some(403),
            content_type: "application/json; charset=utf-8",
            req_len: 512,
            resp_len: 1024,
            duration_ms: 145,
            source: "replay",
            actor_name: "fabian",
            actor_kind: "agent",
            actor_basis: "agent_token",
            task_id: Some("task-99"),
            tags,
            note: "Investigate \"quoted\" token",
            in_scope: true,
            is_websocket: false,
            attempt_state: "completed",
            failure_stage: "",
            error_text: "",
            req_text: "POST /v1/users/profile.json?id=7&debug=1 HTTP/2\r\nX-Role: admin\r\n\r\n{\"user\":\"bob\"}",
            resp_text: "HTTP/2 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"forbidden\"}",
            req_headers_text: "X-Role: admin",
            resp_headers_text: "Content-Type: application/json",
        }
    }

    #[test]
    fn only_required_status_equalities_can_narrow_history_candidates() {
        for (expr, code) in [
            ("resp.status.eq:418", Some(418)),
            ("in_scope AND (resp.code.eq:418 AND req.method.eq:\"GET\")", Some(418)),
            ("(resp.code.eq:403 OR resp.code.eq:418) AND resp.code.eq:200", Some(200)),
            ("resp.code.eq:418 OR resp.code.eq:200", None),
            ("NOT resp.code.eq:418", None),
            ("resp.code.gte:400", None),
            ("resp.code.eq:65536", None),
        ] {
            assert_eq!(parse_httpql(expr).unwrap().required_http_status(), code, "{expr}");
        }
    }

    #[test]
    fn httpql_conformance_corpus_precedence_escaping_types_and_diagnostics() {
        let v = sample_view();

        // 1. Precedence: NOT > AND > OR, plus parentheses override
        let q1 = parse_httpql(r#"req.method.eq:"GET" OR req.method.eq:"POST" AND resp.code.gte:400"#).unwrap();
        assert!(q1.matches_http(&v));
        assert!(!q1.needs_raw_bodies(), "metadata-only query should not force raw body load");

        let q2 = parse_httpql(r#"(req.method.eq:"GET" OR req.host.eq:"other.test") AND resp.code.gte:400"#).unwrap();
        assert!(!q2.matches_http(&v));

        let q3 = parse_httpql(r#"NOT req.method.eq:"GET" AND in_scope AND req.tls.eq:true"#).unwrap();
        assert!(q3.matches_http(&v));

        // 2. Escaped quotes inside string literals
        let q_esc = parse_httpql(r#"note.cont:"\"quoted\"""#).unwrap();
        assert!(q_esc.matches_http(&v));

        // 3. LIKE, regex, ext, tags, headers, raw bodies, and symbolic comparators
        assert!(parse_httpql(r#"req.host.like:"%.example.%" AND req.ext.eq:".json""#).unwrap().matches_http(&v));
        assert!(parse_httpql(r#"req.path.regex:"^/v[0-9]+/users/""#).unwrap().matches_http(&v));
        assert!(parse_httpql(r#"tag.eq:"sqli-lead" AND source.eq:"replay" AND actor.eq:"fabian""#).unwrap().matches_http(&v));
        assert!(parse_httpql(r#"actor_basis.eq:"agent_token""#).unwrap().matches_http(&v));
        assert!(parse_httpql(r#"attribution_basis.eq:"agent_token""#).unwrap().matches_http(&v));
        assert!(!parse_httpql(r#"actor_basis.cont:"claim""#).unwrap().matches_http(&v));
        assert!(parse_httpql(r#"resp.code >= 400 && resp.code < 500 && resp.time > 100"#).unwrap().matches_http(&v));
        let q_raw = parse_httpql(r#"req.header.cont:"x-role: admin" AND resp.raw.cont:"forbidden""#).unwrap();
        assert!(q_raw.needs_raw_bodies());
        assert!(q_raw.matches_http(&v));

        // 4. Absent numeric field (`resp.code` on a failed attempt) NEVER matches numeric comparison
        let mut failed = sample_view();
        failed.status_code = None;
        failed.attempt_state = "failed";
        failed.error_text = "connection refused";
        assert!(!parse_httpql("resp.code.gte:200").unwrap().matches_http(&failed));
        assert!(!parse_httpql("resp.code.lt:500").unwrap().matches_http(&failed));
        assert!(parse_httpql(r#"has_error AND state.eq:"failed""#).unwrap().matches_http(&failed));

        // 5. Negative diagnostic corpus: unknown field, type mismatch, invalid regex, unclosed quote/paren, trailing tokens
        assert_eq!(parse_httpql(r#"req.nonexistent.eq:"x""#).unwrap_err().kind, HttpqlErrorKind::UnknownField);
        assert_eq!(parse_httpql(r#"req.host.gt:10"#).unwrap_err().kind, HttpqlErrorKind::TypeMismatch);
        assert_eq!(parse_httpql(r#"resp.code.cont:"200""#).unwrap_err().kind, HttpqlErrorKind::TypeMismatch);
        assert_eq!(parse_httpql(r#"resp.code.eq:"notanumber""#).unwrap_err().kind, HttpqlErrorKind::TypeMismatch);
        assert_eq!(parse_httpql(r#"req.path.regex:"[unclosed""#).unwrap_err().kind, HttpqlErrorKind::InvalidRegex);
        assert_eq!(parse_httpql(r#"(req.method.eq:"GET""#).unwrap_err().kind, HttpqlErrorKind::SyntaxError);
        assert_eq!(parse_httpql(r#"req.method.eq:"GET" req.host.eq:"a""#).unwrap_err().kind, HttpqlErrorKind::SyntaxError);

        // 6. WebSocket frame predicates
        let ws = WsFrameView {
            direction: "client_to_server",
            opcode: 1,
            payload_len: 18,
            payload_text: r#"{"op":"subscribe"}"#,
            masked: true,
            actor_name: "browser",
            task_id: None,
        };
        assert!(parse_httpql(r#"ws.direction.eq:"client_to_server" AND ws.opcode.eq:1 AND ws.raw.cont:"subscribe" AND ws.masked.eq:true"#)
            .unwrap()
            .matches_ws(&ws));

        // 7. Ordered capture rules (priority ordering: higher priority wins)
        let policy = CapturePolicy {
            max_intercept_queue: 64,
            intercept_timeout_secs: 30,
            queue_overflow_action: QueueOverflowAction::AutoForward,
            capture_rules: vec![
                CaptureRule {
                    id: "r-low".into(),
                    name: "Exclude static json".into(),
                    enabled: true,
                    priority: 1,
                    action: CaptureRuleAction::Exclude,
                    httpql: r#"req.ext.eq:".json""#.into(),
                },
                CaptureRule {
                    id: "r-high".into(),
                    name: "Always capture API errors".into(),
                    enabled: true,
                    priority: 10,
                    action: CaptureRuleAction::Capture,
                    httpql: r#"resp.code.gte:400"#.into(),
                },
            ],
            intercept_rules: Vec::new(),
        };
        assert!(policy.validate().is_ok());
        assert_eq!(policy.should_capture(&v), (true, Some("Always capture API errors".into())));
        let mut ok_json = sample_view();
        ok_json.status_code = Some(200);
        assert_eq!(policy.should_capture(&ok_json), (false, Some("Exclude static json".into())));
    }
}
