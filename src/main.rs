use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
const DEFAULT_AUDIT_LOG_PATH: &str = "/app/audit.jsonl";
const DEFAULT_POLICY_PATH: &str = "/app/policy.yaml";

#[derive(Debug, Clone, Deserialize)]
struct Policy {
    #[serde(default = "default_listen_addr")]
    listen_addr: String,
    #[serde(default = "default_audit_log_path")]
    audit_log_path: String,
    routes: Vec<RouteRule>,
}

fn default_listen_addr() -> String {
    DEFAULT_LISTEN_ADDR.to_string()
}

fn default_audit_log_path() -> String {
    DEFAULT_AUDIT_LOG_PATH.to_string()
}

#[derive(Debug, Clone, Deserialize)]
struct RouteRule {
    prefix: String,
    upstream: String,
    allowed_methods: Vec<String>,
    inject_header: Option<HeaderInjection>,
}

#[derive(Debug, Clone, Deserialize)]
struct HeaderInjection {
    name: String,
    env_var: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AuditEntry {
    timestamp: String,
    method: String,
    path: String,
    decision: String,
    reason: String,
    prev_hash: String,
    curr_hash: String,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    reason: String,
    policy: &'static str,
}

struct AuditState {
    last_hash: String,
    file: File,
}

struct AuditLogger {
    path: PathBuf,
    state: Mutex<AuditState>,
}

#[derive(Clone)]
struct AppState {
    policy: Arc<Policy>,
    client: reqwest::Client,
    audit: Arc<AuditLogger>,
}

fn compute_entry_hash(
    timestamp: &str,
    method: &str,
    path: &str,
    decision: &str,
    reason: &str,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{}|{}|{}|{}|{}|{}",
        timestamp, method, path, decision, reason, prev_hash
    );
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

impl AuditLogger {
    fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create audit log directory {}: {}",
                        parent.display(),
                        e
                    )
                })?;
            }
        }

        // Continue existing hash chain across restarts when the file already contains entries.
        let last_hash = if path.exists() {
            let summary = verify_ledger_file(&path)?;
            summary.head_hash
        } else {
            GENESIS_HASH.to_string()
        };

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("failed to open audit log {}: {}", path.display(), e))?;

        Ok(Self {
            path,
            state: Mutex::new(AuditState { last_hash, file }),
        })
    }

    fn record(
        &self,
        method: &str,
        path: &str,
        decision: &str,
        reason: &str,
    ) -> Result<AuditEntry, String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "audit logger mutex poisoned".to_string())?;

        let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let prev_hash = guard.last_hash.clone();
        let curr_hash = compute_entry_hash(&timestamp, method, path, decision, reason, &prev_hash);

        let entry = AuditEntry {
            timestamp,
            method: method.to_string(),
            path: path.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
            prev_hash,
            curr_hash: curr_hash.clone(),
        };

        let line = serde_json::to_string(&entry)
            .map_err(|e| format!("failed to serialize audit entry: {}", e))?;
        writeln!(guard.file, "{}", line)
            .map_err(|e| format!("failed to write audit log {}: {}", self.path.display(), e))?;
        guard
            .file
            .flush()
            .map_err(|e| format!("failed to flush audit log {}: {}", self.path.display(), e))?;

        guard.last_hash = curr_hash;
        Ok(entry)
    }
}

#[derive(Debug)]
struct LedgerVerification {
    entries: usize,
    head_hash: String,
}

fn verify_ledger_file(path: &Path) -> Result<LedgerVerification, String> {
    let file = File::open(path)
        .map_err(|e| format!("cannot open ledger {}: {}", path.display(), e))?;
    let reader = BufReader::new(file);

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut entries = 0usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res
            .map_err(|e| format!("read error at line {} in {}: {}", line_no, path.display(), e))?;
        if line.trim().is_empty() {
            continue;
        }

        let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
            format!(
                "corrupted JSON at line {} in {}: {}",
                line_no,
                path.display(),
                e
            )
        })?;

        if entry.prev_hash != expected_prev {
            return Err(format!(
                "hash-chain break at line {} (entry {}): expected prev_hash {}, found {}",
                line_no,
                entries + 1,
                expected_prev,
                entry.prev_hash
            ));
        }

        let recomputed = compute_entry_hash(
            &entry.timestamp,
            &entry.method,
            &entry.path,
            &entry.decision,
            &entry.reason,
            &entry.prev_hash,
        );

        if entry.curr_hash != recomputed {
            return Err(format!(
                "digest mismatch at line {} (entry {}): expected curr_hash {}, found {}",
                line_no,
                entries + 1,
                recomputed,
                entry.curr_hash
            ));
        }

        expected_prev = entry.curr_hash;
        entries += 1;
    }

    Ok(LedgerVerification {
        entries,
        head_hash: expected_prev,
    })
}

fn load_policy() -> Result<(Policy, PathBuf), String> {
    let path = if let Ok(explicit) = env::var("POLICY_PATH") {
        PathBuf::from(explicit)
    } else if Path::new(DEFAULT_POLICY_PATH).exists() {
        PathBuf::from(DEFAULT_POLICY_PATH)
    } else {
        PathBuf::from("./policy.yaml")
    };

    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read policy {}: {}", path.display(), e))?;
    let policy: Policy = serde_yaml::from_str(&raw)
        .map_err(|e| format!("failed to parse policy {}: {}", path.display(), e))?;

    if policy.routes.is_empty() {
        return Err("policy.yaml defines zero routes".to_string());
    }
    Ok((policy, path))
}

fn resolve_audit_log_path(policy: &Policy) -> PathBuf {
    if let Ok(explicit) = env::var("AUDIT_LOG_PATH") {
        PathBuf::from(explicit)
    } else {
        PathBuf::from(&policy.audit_log_path)
    }
}

fn resolve_verify_path(arg_path: Option<String>) -> PathBuf {
    if let Some(p) = arg_path {
        PathBuf::from(p)
    } else if let Ok(explicit) = env::var("AUDIT_LOG_PATH") {
        PathBuf::from(explicit)
    } else if Path::new(DEFAULT_AUDIT_LOG_PATH).exists() {
        PathBuf::from(DEFAULT_AUDIT_LOG_PATH)
    } else {
        PathBuf::from("./audit.jsonl")
    }
}

fn has_path_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains('\\')
        || lower.contains('\0')
        || lower.contains("%00")
        || lower.contains("%5c")
        || lower.contains("%2e%2e")
        || lower.contains("..%2f")
        || lower.contains("%2f..")
    {
        return true;
    }

    path.split('/').any(|segment| segment == "..")
}

fn find_route<'a>(policy: &'a Policy, path: &str) -> Option<&'a RouteRule> {
    policy.routes.iter().find(|r| path.starts_with(&r.prefix))
}

fn is_method_allowed(route: &RouteRule, method: &Method) -> bool {
    route
        .allowed_methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method.as_str()))
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

fn build_upstream_url(route: &RouteRule, path_and_query: &str) -> String {
    let stripped = path_and_query
        .strip_prefix(&route.prefix)
        .unwrap_or(path_and_query);
    format!(
        "{}/{}",
        route.upstream.trim_end_matches('/'),
        stripped.trim_start_matches('/')
    )
}

fn error_response(status: StatusCode, error: &str, reason: &str) -> Response {
    (
        status,
        Json(ErrorBody {
            error: error.to_string(),
            reason: reason.to_string(),
            policy: "sandguard-proxy",
        }),
    )
        .into_response()
}

fn record_audit(audit: &AuditLogger, method: &str, path: &str, decision: &str, reason: &str) {
    match audit.record(method, path, decision, reason) {
        Ok(entry) => {
            if decision == "ALLOW" {
                info!(
                    method = %entry.method,
                    path = %entry.path,
                    decision = %entry.decision,
                    reason = %entry.reason,
                    hash = %&entry.curr_hash[..12],
                    "audit recorded"
                );
            } else {
                warn!(
                    method = %entry.method,
                    path = %entry.path,
                    decision = %entry.decision,
                    reason = %entry.reason,
                    hash = %&entry.curr_hash[..12],
                    "audit recorded"
                );
            }
        }
        Err(e) => {
            error!(error = %e, "failed to append audit ledger entry");
        }
    }
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "service": "sandguard-proxy"
        })),
    )
}

async fn proxy_handler(State(state): State<AppState>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let raw_path = uri.path().to_string();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| raw_path.clone());

    if has_path_traversal(&raw_path) || has_path_traversal(&path_and_query) {
        let reason = "Path traversal or forbidden control sequence blocked";
        record_audit(&state.audit, method.as_str(), &path_and_query, "DENY", reason);
        return error_response(StatusCode::FORBIDDEN, "forbidden", reason);
    }

    let Some(route) = find_route(&state.policy, &raw_path) else {
        let reason = format!("No allowlist policy route matches path {}", raw_path);
        record_audit(&state.audit, method.as_str(), &path_and_query, "DENY", &reason);
        return error_response(StatusCode::FORBIDDEN, "forbidden", &reason);
    };

    if !is_method_allowed(route, &method) {
        let allowed = route
            .allowed_methods
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(", ");
        let reason = format!(
            "Method {} not allowed for prefix {} (allowed: {})",
            method, route.prefix, allowed
        );
        record_audit(&state.audit, method.as_str(), &path_and_query, "DENY", &reason);

        let mut resp = error_response(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", &reason);
        if let Ok(hv) = HeaderValue::from_str(&allowed) {
            resp.headers_mut().insert(header::ALLOW, hv);
        }
        return resp;
    }

    let upstream_url = build_upstream_url(route, &path_and_query);
    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(e) => {
            let reason = format!("Unsupported HTTP method {}: {}", method, e);
            record_audit(&state.audit, method.as_str(), &path_and_query, "DENY", &reason);
            return error_response(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", &reason);
        }
    };

    let incoming_headers = req.headers().clone();
    let body_bytes = if method == Method::GET || method == Method::HEAD {
        None
    } else {
        match to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES).await {
            Ok(b) if !b.is_empty() => Some(b),
            Ok(_) => None,
            Err(e) => {
                let reason = format!("Request body rejected or exceeded limit: {}", e);
                record_audit(&state.audit, method.as_str(), &path_and_query, "DENY", &reason);
                return error_response(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", &reason);
            }
        }
    };

    let mut outgoing = state.client.request(reqwest_method, &upstream_url);
    let injected_name = route
        .inject_header
        .as_ref()
        .map(|h| h.name.to_ascii_lowercase());

    // Forward safe client headers while preventing header spoofing of injected credentials.
    for (name, value) in incoming_headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower) {
            continue;
        }
        if injected_name.as_deref() == Some(lower.as_str()) {
            continue;
        }
        outgoing = outgoing.header(name.clone(), value.clone());
    }

    let cred_note = if let Some(inject) = &route.inject_header {
        match env::var(&inject.env_var) {
            Ok(secret) if !secret.is_empty() => {
                outgoing = outgoing.header(&inject.name, secret);
                format!("credential header '{}' injected in memory", inject.name)
            }
            _ => format!(
                "env var '{}' not set; header '{}' omitted",
                inject.env_var, inject.name
            ),
        }
    } else {
        "no credential injection configured".to_string()
    };

    if let Some(b) = body_bytes {
        outgoing = outgoing.body(b);
    }

    match outgoing.send().await {
        Ok(upstream_resp) => {
            let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let upstream_headers = upstream_resp.headers().clone();
            let reason = format!(
                "Matched prefix {}; {}; upstream status {}",
                route.prefix,
                cred_note,
                status.as_u16()
            );
            record_audit(&state.audit, method.as_str(), &path_and_query, "ALLOW", &reason);

            let resp_bytes = match upstream_resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_read_error",
                        &format!("Failed reading upstream response: {}", e),
                    );
                }
            };

            let mut response = Response::builder().status(status);
            if let Some(headers_mut) = response.headers_mut() {
                copy_safe_response_headers(&upstream_headers, headers_mut);
                headers_mut.insert(
                    HeaderName::from_static("x-sandguard-proxy-decision"),
                    HeaderValue::from_static("ALLOW"),
                );
            }

            response
                .body(Body::from(resp_bytes))
                .unwrap_or_else(|e| {
                    error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "response_build_error",
                        &e.to_string(),
                    )
                })
        }
        Err(e) => {
            let reason = format!(
                "Matched prefix {}; {}; upstream unreachable: {}",
                route.prefix, cred_note, e
            );
            record_audit(&state.audit, method.as_str(), &path_and_query, "ALLOW", &reason);

            let mut resp = error_response(StatusCode::BAD_GATEWAY, "upstream_unreachable", &reason);
            resp.headers_mut().insert(
                HeaderName::from_static("x-sandguard-proxy-decision"),
                HeaderValue::from_static("ALLOW"),
            );
            resp
        }
    }
}

fn copy_safe_response_headers(src: &HeaderMap, dst: &mut HeaderMap) {
    for (name, value) in src.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower) || lower == "content-encoding" {
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
}

fn run_healthcheck() -> i32 {
    let port = load_policy()
        .ok()
        .and_then(|(p, _)| p.listen_addr.rsplit(':').next().map(|s| s.to_string()))
        .unwrap_or_else(|| "8080".to_string());
    let addr = format!("127.0.0.1:{}", port);

    let mut stream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("healthcheck connect failed ({}): {}", addr, e);
            return 1;
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return 1;
    }

    let mut buf = [0u8; 256];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => {
            let text = String::from_utf8_lossy(&buf[..n]);
            if text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200") {
                0
            } else {
                1
            }
        }
        _ => 1,
    }
}

fn use_ansi_color() -> bool {
    env::var("NO_COLOR").map(|v| v.is_empty()).unwrap_or(true)
}

fn run_verify_ledger(arg_path: Option<String>) -> i32 {
    let path = resolve_verify_path(arg_path);
    let color = use_ansi_color();
    let (reset, bold_green, bold_red, dim, bold_white) = if color {
        ("\x1b[0m", "\x1b[1;32m", "\x1b[1;31m", "\x1b[2m", "\x1b[1;37m")
    } else {
        ("", "", "", "", "")
    };

    match verify_ledger_file(&path) {
        Ok(summary) => {
            println!("{}========================================================================{}", bold_green, reset);
            println!(
                "{}[VERIFIED]{} SHA-256 hash chain intact ({}{}{} entries verified)",
                bold_green, reset, bold_white, summary.entries, reset
            );
            println!("  {}Ledger file :{} {}", dim, reset, path.display());
            println!("  {}Entries     :{} {}{}{}", dim, reset, bold_white, summary.entries, reset);
            println!("  {}Genesis     :{} {}", dim, reset, GENESIS_HASH);
            println!("  {}Chain head  :{} {}{}{}", dim, reset, bold_white, summary.head_hash, reset);
            println!("{}========================================================================{}", bold_green, reset);
            0
        }
        Err(err) => {
            eprintln!("{}========================================================================{}", bold_red, reset);
            eprintln!("{}[TAMPER DETECTED]{} {}", bold_red, reset, err);
            eprintln!("  {}Ledger file :{} {}", dim, reset, path.display());
            eprintln!("  {}Action      :{} Reject audit artifact and escalate incident response", dim, reset);
            eprintln!("{}========================================================================{}", bold_red, reset);
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let mut args = env::args().skip(1);
    if let Some(first) = args.next() {
        match first.as_str() {
            "--verify-ledger" => {
                let code = run_verify_ledger(args.next());
                std::process::exit(code);
            }
            "--healthcheck" => {
                std::process::exit(run_healthcheck());
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                eprintln!("Usage: sandguard-proxy [--verify-ledger [PATH] | --healthcheck]");
                std::process::exit(2);
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let (policy, policy_path) = match load_policy() {
        Ok(p) => p,
        Err(e) => {
            error!(error = %e, "failed to load policy");
            std::process::exit(1);
        }
    };

    let audit_path = resolve_audit_log_path(&policy);
    let audit = match AuditLogger::open(&audit_path) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            error!(error = %e, "failed to initialize audit ledger");
            std::process::exit(1);
        }
    };

    // Disable automatic redirects so injected credentials can never follow an open redirect.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .user_agent("sandguard-proxy/0.1.0")
        .build()
        .expect("failed to build reqwest client");

    let listen_addr = policy.listen_addr.clone();
    info!(
        policy = %policy_path.display(),
        audit_log = %audit_path.display(),
        routes = policy.routes.len(),
        listen_addr = %listen_addr,
        "starting sandguard-proxy zero-trust egress gateway"
    );

    let state = AppState {
        policy: Arc::new(policy),
        client,
        audit,
    };

    let app = Router::new()
        .route("/healthz", get(healthz))
        .fallback(proxy_handler)
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind(&listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(listen_addr = %listen_addr, error = %e, "failed to bind listener");
            std::process::exit(1);
        }
    };

    if let Err(e) = axum::serve(listener, app).await {
        error!(error = %e, "server terminated with error");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_policy() -> Policy {
        Policy {
            listen_addr: "127.0.0.1:8080".to_string(),
            audit_log_path: "/tmp/test.jsonl".to_string(),
            routes: vec![
                RouteRule {
                    prefix: "/vt/".to_string(),
                    upstream: "https://virustotal.com".to_string(),
                    allowed_methods: vec!["GET".to_string()],
                    inject_header: Some(HeaderInjection {
                        name: "x-apikey".to_string(),
                        env_var: "VT_API_KEY".to_string(),
                    }),
                },
                RouteRule {
                    prefix: "/abuseipdb/".to_string(),
                    upstream: "https://abuseipdb.com".to_string(),
                    allowed_methods: vec!["GET".to_string()],
                    inject_header: Some(HeaderInjection {
                        name: "Key".to_string(),
                        env_var: "ABUSEIPDB_API_KEY".to_string(),
                    }),
                },
            ],
        }
    }

    fn temp_ledger_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        env::temp_dir().join(format!("sandguard-proxy-test-{}-{}.jsonl", label, nanos))
    }

    #[test]
    fn route_matching_and_methods() {
        let policy = sample_policy();
        let vt = find_route(&policy, "/vt/files/abc123").expect("should match /vt/");
        assert!(is_method_allowed(vt, &Method::GET));
        assert!(!is_method_allowed(vt, &Method::POST));
        assert_eq!(
            build_upstream_url(vt, "/vt/files/abc123?foo=bar"),
            "https://virustotal.com/files/abc123?foo=bar"
        );
        assert!(find_route(&policy, "/exfil/drop").is_none());
        assert!(find_route(&policy, "/vt-evil/steal").is_none());
    }

    #[test]
    fn traversal_detection() {
        assert!(has_path_traversal("/vt/../admin"));
        assert!(has_path_traversal("/vt/%2e%2e/secret"));
        assert!(has_path_traversal("/vt/foo\\bar"));
        assert!(!has_path_traversal("/vt/files/0123456789abcdef"));
    }

    #[test]
    fn ledger_chain_verifies_and_detects_tampering() {
        let path = temp_ledger_path("tamper");
        {
            let logger = AuditLogger::open(&path).unwrap();
            logger
                .record("GET", "/vt/files/deadbeef", "ALLOW", "ok")
                .unwrap();
            logger
                .record("POST", "/exfil/drop", "DENY", "no route")
                .unwrap();
        }

        // Reopen to ensure chain continuity across restarts.
        {
            let logger = AuditLogger::open(&path).unwrap();
            logger
                .record("POST", "/vt/files/deadbeef", "DENY", "method blocked")
                .unwrap();
        }

        let summary = verify_ledger_file(&path).expect("valid ledger should pass");
        assert_eq!(summary.entries, 3);

        // Tamper with the second entry and verify failure.
        let original = fs::read_to_string(&path).unwrap();
        let tampered = original.replace("no route", "tampered reason");
        fs::write(&path, tampered).unwrap();
        assert!(verify_ledger_file(&path).is_err());

        let _ = fs::remove_file(&path);
    }
}
