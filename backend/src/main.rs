use axum::{
    Json, Router,
    extract::State,
    http::{Method, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    env,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
    sync::Mutex,
};
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

const MAX_CONCURRENT_SCANS: usize = 2;
static SCAN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct AppState {
    started_at: SystemTime,
    scans: Arc<Mutex<HashMap<String, ScanRecord>>>,
    history_dir: PathBuf,
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    uptime_seconds: u64,
}

#[derive(Serialize)]
struct ToolInfo {
    id: &'static str,
    name: &'static str,
    binary: &'static str,
    category: &'static str,
    installed: bool,
    path: Option<String>,
}

#[derive(Serialize)]
struct ToolsResponse {
    tools: Vec<ToolInfo>,
    installed: usize,
    total: usize,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NmapProfile {
    Quick,
    Standard,
    Service,
}

#[derive(Deserialize)]
struct NmapConfig {
    target: String,
    ports: Option<String>,
    profile: NmapProfile,
    os_detection: bool,
    timing: u8,
}

#[derive(Deserialize)]
struct RustScanConfig {
    target: String,
    ports: Option<String>,
    batch_size: u32,
    timeout_ms: u32,
    tries: u8,
}

#[derive(Deserialize)]
struct MtrConfig {
    target: String,
    cycles: u8,
    interval_seconds: u8,
}

#[derive(Deserialize)]
struct WhatWebConfig {
    target: String,
}

#[derive(Deserialize)]
struct NucleiConfig {
    target: String,
}

#[derive(Deserialize)]
struct WebDiscoveryConfig {
    target: String,
}

#[derive(Deserialize)]
struct ReconRequest {
    url: String,
}

#[derive(Deserialize)]
struct IpIntelRequest {
    target: String,
}

#[derive(Serialize)]
struct IpIntelAddress {
    ip: String,
    rdap: serde_json::Value,
    network: serde_json::Value,
    reverse_dns: Vec<String>,
    geolocation: serde_json::Value,
    asns: Vec<String>,
    prefixes: Vec<String>,
    bgp_paths: Vec<Vec<String>>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct IpIntelResult {
    target: String,
    hostname: Option<String>,
    addresses: Vec<IpIntelAddress>,
    related_domains: Vec<String>,
    certificates: Vec<serde_json::Value>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct DnsRecordSet {
    record_type: String,
    answers: Vec<String>,
}

#[derive(Serialize)]
struct ReconResult {
    input_url: String,
    hostname: String,
    records: Vec<DnsRecordSet>,
    whois: String,
    warnings: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct CommandPreview {
    executable: String,
    args: Vec<String>,
    display: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct ScanRecord {
    id: String,
    #[serde(default = "default_nmap_tool")]
    tool: String,
    target: String,
    command: CommandPreview,
    status: String,
    output: Vec<String>,
    started_at: u64,
    finished_at: Option<u64>,
    exit_code: Option<i32>,
    error: Option<String>,
    raw_xml: Option<String>,
    hosts: Vec<HostFinding>,
    #[serde(default)]
    discovered_ports: Vec<u16>,
}

fn default_nmap_tool() -> String {
    "nmap".into()
}

#[derive(Clone, Serialize, Deserialize)]
struct HostFinding {
    status: Option<String>,
    addresses: Vec<String>,
    hostname: Option<String>,
    os_guess: Option<String>,
    ports: Vec<PortFinding>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PortFinding {
    port: u16,
    protocol: String,
    state: String,
    service: Option<String>,
    product: Option<String>,
    version: Option<String>,
}

#[derive(Serialize)]
struct ScanList {
    scans: Vec<ScanRecord>,
    active: usize,
}

#[derive(Deserialize)]
struct ExecuteRequest<T> {
    config: T,
    confirmed: bool,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

async fn health(State(state): State<Arc<AppState>>) -> Json<Health> {
    Json(Health {
        status: "operational",
        service: "netscope-backend",
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: state.started_at.elapsed().unwrap_or_default().as_secs(),
    })
}

fn locate(binary: &'static str) -> Option<String> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(binary))
        .find(|candidate| candidate.is_file())
        .map(|candidate| candidate.to_string_lossy().to_string())
}

async fn tools() -> Json<ToolsResponse> {
    let definitions: [(&'static str, &'static str, &'static str, &'static str); 9] = [
        ("nmap", "Nmap", "nmap", "Discovery"),
        ("mtr", "MTR", "mtr", "Network"),
        ("rustscan", "RustScan", "rustscan", "Discovery"),
        ("ffuf", "ffuf", "ffuf", "Web"),
        ("feroxbuster", "Feroxbuster", "feroxbuster", "Web"),
        ("gobuster", "Gobuster", "gobuster", "Web"),
        ("nuclei", "Nuclei", "nuclei", "Vulnerability"),
        ("whatweb", "WhatWeb", "whatweb", "Fingerprinting"),
        ("nikto", "Nikto", "nikto", "Web"),
    ];
    let entries: Vec<ToolInfo> = definitions
        .iter()
        .map(|(id, name, binary, category)| {
            let path = locate(binary);
            ToolInfo {
                id,
                name,
                binary,
                category,
                installed: path.is_some(),
                path,
            }
        })
        .collect();
    let installed = entries.iter().filter(|tool| tool.installed).count();
    Json(ToolsResponse {
        total: entries.len(),
        installed,
        tools: entries,
    })
}

fn validate_target(input: &str) -> Result<String, String> {
    let target = input.trim();
    if target.is_empty() || target.len() > 253 {
        return Err("Target must contain between 1 and 253 characters.".into());
    }
    if target.starts_with('-') || target.chars().any(char::is_whitespace) {
        return Err("Target must be a single host or IP address and cannot start with '-'.".into());
    }
    if target.contains('/') && target.parse::<std::net::IpAddr>().is_err() {
        let (ip, prefix) = target.split_once('/').ok_or("Invalid CIDR target.")?;
        ip.parse::<std::net::IpAddr>()
            .map_err(|_| "CIDR must use an IP address.")?;
        let prefix: u8 = prefix.parse().map_err(|_| "Invalid CIDR prefix.")?;
        let max = if ip.contains(':') { 128 } else { 32 };
        if prefix > max {
            return Err("CIDR prefix is out of range.".into());
        }
    } else if target.parse::<std::net::IpAddr>().is_err()
        && !target.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !part.starts_with('-')
                && !part.ends_with('-')
        })
    {
        return Err("Target must be a valid hostname or IP address.".into());
    }
    Ok(target.to_string())
}

fn validate_ports(input: &str) -> Result<String, String> {
    let ports = input.trim();
    if ports.is_empty() || ports.len() > 128 {
        return Err("Provide a valid port list or range.".into());
    }
    if ports.starts_with('-')
        || ports.chars().any(char::is_whitespace)
        || !ports
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-'))
    {
        return Err("Ports may contain only digits, commas and range hyphens.".into());
    }
    for item in ports.split(',') {
        if item.is_empty() {
            return Err("Port list contains an empty entry.".into());
        }
        let parts: Vec<&str> = item.split('-').collect();
        if parts.len() > 2 {
            return Err("Invalid port range.".into());
        }
        let start: u16 = parts[0]
            .parse()
            .map_err(|_| "Ports must be between 1 and 65535.")?;
        if start == 0 {
            return Err("Port zero is not valid for this scan.".into());
        }
        if parts.len() == 2 {
            let end: u16 = parts[1]
                .parse()
                .map_err(|_| "Ports must be between 1 and 65535.")?;
            if end < start || end == 0 {
                return Err("Port range end must be >= start.".into());
            }
        }
    }
    Ok(ports.to_string())
}

fn shell_quote(value: &str) -> String {
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._,:/".contains(c))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn make_preview(executable: &str, args: Vec<String>) -> CommandPreview {
    let display = std::iter::once(executable.to_string())
        .chain(args.iter().map(|arg| shell_quote(arg)))
        .collect::<Vec<_>>()
        .join(" ");
    CommandPreview {
        executable: executable.into(),
        args,
        display,
    }
}

fn build_nmap(config: &NmapConfig) -> Result<CommandPreview, String> {
    let target = validate_target(&config.target)?;
    let ports = config.ports.as_deref().map(validate_ports).transpose()?;
    if config.timing > 4 {
        return Err("Timing template must be between 0 and 4.".into());
    }
    let mut args = vec!["-n".into(), format!("-T{}", config.timing)];
    if let Some(ports) = ports.filter(|value| !value.is_empty()) {
        args.extend(["-p".into(), ports]);
    }
    match config.profile {
        NmapProfile::Quick => args.push("-sT".into()),
        NmapProfile::Standard => args.extend(["-sV".into(), "--version-light".into()]),
        NmapProfile::Service => args.extend(["-sV".into(), "-sC".into()]),
    }
    if config.os_detection {
        args.push("-O".into());
    }
    args.extend(["-oX".into(), "-".into(), target]);
    Ok(make_preview("nmap", args))
}

fn build_rustscan(config: &RustScanConfig) -> Result<CommandPreview, String> {
    let target = validate_target(&config.target)?;
    let ports = config.ports.as_deref().map(validate_ports).transpose()?;
    if config.batch_size == 0 || config.batch_size > 65535 {
        return Err("Batch size must be between 1 and 65535.".into());
    }
    if !(100..=60000).contains(&config.timeout_ms) {
        return Err("Timeout must be between 100 and 60000 milliseconds.".into());
    }
    if config.tries > 5 {
        return Err("Retries must be between 0 and 5.".into());
    }

    let mut args = vec![
        "--no-config".into(),
        "--no-banner".into(),
        "--greppable".into(),
        "--batch-size".into(),
        config.batch_size.to_string(),
        "--timeout".into(),
        config.timeout_ms.to_string(),
        "--tries".into(),
        config.tries.to_string(),
        "--addresses".into(),
        target,
    ];
    if let Some(ports) = ports.filter(|value| !value.is_empty()) {
        if ports.contains('-') && !ports.contains(',') {
            args.extend(["--range".into(), ports]);
        } else if !ports.contains('-') {
            args.extend(["--ports".into(), ports]);
        } else {
            return Err("Mixed port lists and ranges are not accepted by this RustScan profile; use a comma list or one range.".into());
        }
    } else {
        args.push("--top".into());
    }
    Ok(make_preview("rustscan", args))
}

async fn preview(
    Json(request): Json<NmapConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    build_nmap(&request)
        .map(Json)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))
}

async fn rustscan_preview(
    Json(request): Json<RustScanConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    build_rustscan(&request)
        .map(Json)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))
}

fn build_mtr(config: &MtrConfig) -> Result<CommandPreview, String> {
    let target = validate_target(&config.target)?;
    if !(1..=20).contains(&config.cycles) {
        return Err("MTR report cycles must be between 1 and 20.".into());
    }
    if !(1..=10).contains(&config.interval_seconds) {
        return Err("MTR interval must be between 1 and 10 seconds.".into());
    }
    Ok(make_preview(
        "mtr",
        vec![
            "--report".into(),
            "--report-cycles".into(),
            config.cycles.to_string(),
            "--interval".into(),
            config.interval_seconds.to_string(),
            "--show-ips".into(),
            "--no-dns".into(),
            target,
        ],
    ))
}

fn build_whatweb(config: &WhatWebConfig) -> Result<CommandPreview, String> {
    let raw = config.target.trim();
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(char::is_whitespace)
        || raw.contains('@')
        || raw.starts_with('-')
    {
        return Err("Provide a valid HTTP(S) URL or hostname without credentials.".into());
    }
    let target = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let (scheme, _) = target
        .split_once("://")
        .ok_or("Target must be an HTTP(S) URL.")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err("Only HTTP and HTTPS targets are accepted.".into());
    }
    normalize_url_host(&target)?;
    Ok(make_preview(
        "whatweb",
        vec![
            "--color=never".into(),
            "--no-errors".into(),
            "-a".into(),
            "1".into(),
            target,
        ],
    ))
}

fn build_nuclei(config: &NucleiConfig) -> Result<CommandPreview, String> {
    let raw = config.target.trim();
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(char::is_whitespace)
        || raw.contains('@')
        || raw.starts_with('-')
    {
        return Err("Provide a valid HTTP(S) URL or hostname without credentials.".into());
    }
    let target = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let (scheme, _) = target
        .split_once("://")
        .ok_or("Target must be an HTTP(S) URL.")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err("Only HTTP and HTTPS targets are accepted.".into());
    }
    normalize_url_host(&target)?;

    // Deliberately small, low-impact allowlist: HTTP security-header/cookie posture only.
    // Explicit files keep template loading predictable and avoid broad vulnerability sweeps.
    let templates_dir = env::var("NUCLEI_TEMPLATES_DIR")
        .unwrap_or_else(|_| format!("{}/nuclei-templates", env::var("HOME").unwrap_or_default()));
    let templates = [
        "http-missing-security-headers.yaml",
        "weak-csp-detect.yaml",
        "weak-hsts-detect.yaml",
        "missing-cookie-samesite-strict.yaml",
        "cookies-without-httponly.yaml",
        "cookies-without-secure.yaml",
    ];
    let mut args = vec![
        "-u".into(),
        target,
        "-severity".into(),
        "info,low,medium".into(),
        "-rl".into(),
        "5".into(),
        "-c".into(),
        "2".into(),
        "-silent".into(),
        "-duc".into(),
        "-no-stdin".into(),
        "-timeout".into(),
        "5".into(),
        "-retries".into(),
        "0".into(),
    ];
    for template in templates {
        args.extend([
            "-t".into(),
            format!("{templates_dir}/http/misconfiguration/{template}"),
        ]);
    }
    Ok(make_preview("nuclei", args))
}

async fn nuclei_preview(
    Json(request): Json<NucleiConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    build_nuclei(&request)
        .map(Json)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))
}

async fn execute_nuclei(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<NucleiConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_nuclei(&request.config)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let binary = locate("nuclei").ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "Nuclei is not installed or not available in PATH.".into(),
            }),
        )
    })?;
    let id = reserve_scan(
        &state,
        "nuclei",
        &request.config.target,
        &preview,
        "Nuclei started with HTTP misconfiguration/exposure templates and a bounded request rate.",
    )
    .await?;
    tokio::spawn(run_managed_process(
        state.clone(),
        id.clone(),
        binary,
        preview,
        "plain",
    ));
    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("scan reserved").clone()))
}

async fn whatweb_preview(
    Json(request): Json<WhatWebConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    build_whatweb(&request)
        .map(Json)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))
}

async fn execute_whatweb(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<WhatWebConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_whatweb(&request.config)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let binary = locate("whatweb").ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "WhatWeb is not installed or not available in PATH.".into(),
            }),
        )
    })?;
    let id = reserve_scan(
        &state,
        "whatweb",
        &request.config.target,
        &preview,
        "WhatWeb fingerprinting started with aggression level 1.",
    )
    .await?;
    tokio::spawn(run_managed_process(
        state.clone(),
        id.clone(),
        binary,
        preview,
        "plain",
    ));
    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("scan reserved").clone()))
}

fn build_web_discovery(tool: &str, config: &WebDiscoveryConfig) -> Result<CommandPreview, String> {
    let raw = config.target.trim();
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(char::is_whitespace)
        || raw.contains('@')
        || raw.starts_with('-')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(
            "Provide an HTTP(S) URL or hostname without credentials, query strings or fragments."
                .into(),
        );
    }
    let target = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let (scheme, _) = target
        .split_once("://")
        .ok_or("Target must be an HTTP(S) URL.")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err("Only HTTP and HTTPS targets are accepted.".into());
    }
    normalize_url_host(&target)?;
    let base = target.trim_end_matches('/');
    let wordlist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/web-small.txt");
    let metadata = std::fs::metadata(&wordlist)
        .map_err(|_| "NetScope bundled web wordlist is missing.".to_string())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 1_000_000 {
        return Err("Bundled wordlist failed its size or file-type check.".into());
    }
    let wordlist = wordlist.to_string_lossy().to_string();

    let args = match tool {
        "ffuf" => vec![
            "-w".into(),
            wordlist,
            "-u".into(),
            format!("{base}/FUZZ"),
            "-rate".into(),
            "15".into(),
            "-t".into(),
            "10".into(),
            "-maxtime".into(),
            "180".into(),
            "-noninteractive".into(),
            "-s".into(),
        ],
        "feroxbuster" => vec![
            "-u".into(),
            base.into(),
            "-w".into(),
            wordlist,
            "--rate-limit".into(),
            "15".into(),
            "--threads".into(),
            "5".into(),
            "--time-limit".into(),
            "180s".into(),
            "--no-state".into(),
            "--silent".into(),
        ],
        "gobuster" => vec![
            "dir".into(),
            "-u".into(),
            base.into(),
            "-w".into(),
            wordlist,
            "-t".into(),
            "5".into(),
            "--delay".into(),
            "100ms".into(),
            "--timeout".into(),
            "10s".into(),
            "--no-error".into(),
            "-q".into(),
            "--no-color".into(),
        ],
        "nikto" => vec![
            "-host".into(),
            base.into(),
            "-maxtime".into(),
            "180s".into(),
            "-nointeractive".into(),
            "-ask".into(),
            "no".into(),
            "-Tuning".into(),
            "123b".into(),
        ],
        _ => return Err("Unsupported web scanner.".into()),
    };
    Ok(make_preview(tool, args))
}

async fn web_discovery_preview(
    tool: &'static str,
    request: WebDiscoveryConfig,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    build_web_discovery(tool, &request)
        .map(Json)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))
}

async fn web_discovery_execute(
    state: Arc<AppState>,
    tool: &'static str,
    request: ExecuteRequest<WebDiscoveryConfig>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_web_discovery(tool, &request.config)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let binary_name = match tool {
        "ffuf" => "ffuf",
        "feroxbuster" => "feroxbuster",
        "gobuster" => "gobuster",
        "nikto" => "nikto",
        _ => unreachable!(),
    };
    let binary = locate(binary_name).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: format!("{binary_name} is not installed or not available in PATH."),
            }),
        )
    })?;
    let message = match tool {
        "nikto" => "Nikto started with a bounded three-minute assessment profile.",
        _ => {
            "Content discovery started with NetScope's small bundled wordlist and a bounded request rate."
        }
    };
    let id = reserve_scan(&state, tool, &request.config.target, &preview, message).await?;
    tokio::spawn(run_managed_process(
        state.clone(),
        id.clone(),
        binary,
        preview,
        "plain",
    ));
    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("scan reserved").clone()))
}

async fn ffuf_preview(
    Json(request): Json<WebDiscoveryConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_preview("ffuf", request).await
}
async fn feroxbuster_preview(
    Json(request): Json<WebDiscoveryConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_preview("feroxbuster", request).await
}
async fn gobuster_preview(
    Json(request): Json<WebDiscoveryConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_preview("gobuster", request).await
}
async fn nikto_preview(
    Json(request): Json<WebDiscoveryConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_preview("nikto", request).await
}
async fn ffuf_execute(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<WebDiscoveryConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_execute(state, "ffuf", request).await
}
async fn feroxbuster_execute(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<WebDiscoveryConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_execute(state, "feroxbuster", request).await
}
async fn gobuster_execute(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<WebDiscoveryConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_execute(state, "gobuster", request).await
}
async fn nikto_execute(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<WebDiscoveryConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    web_discovery_execute(state, "nikto", request).await
}

async fn mtr_preview(
    Json(request): Json<MtrConfig>,
) -> Result<Json<CommandPreview>, (StatusCode, Json<ErrorBody>)> {
    build_mtr(&request)
        .map(Json)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))
}

async fn execute_mtr(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<MtrConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_mtr(&request.config)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let binary = locate("mtr").ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "MTR is not installed or not available in PATH.".into(),
            }),
        )
    })?;
    let id = reserve_scan(
        &state,
        "mtr",
        &request.config.target,
        &preview,
        "MTR report started; route, latency and packet-loss output will be captured.",
    )
    .await?;
    tokio::spawn(run_managed_process(
        state.clone(),
        id.clone(),
        binary,
        preview,
        "plain",
    ));
    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("scan reserved").clone()))
}

fn normalize_url_host(input: &str) -> Result<String, String> {
    let value = input.trim();
    if value.is_empty() || value.len() > 2048 || value.chars().any(char::is_whitespace) {
        return Err("Enter a valid URL or hostname.".into());
    }
    if let Some((scheme, _)) = value.split_once("://") {
        if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
            return Err("Only HTTP and HTTPS URLs, or bare hostnames, are accepted.".into());
        }
    }
    let without_scheme = value
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(value);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or("")
    } else {
        host_port
    }
    .trim_end_matches('.');
    validate_target(host)
}

async fn fetch_json(url: &str) -> Result<serde_json::Value, String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(9),
        tokio::process::Command::new("curl")
            .args([
                "-fsSL",
                "--max-time",
                "8",
                "-H",
                "Accept: application/json",
                url,
            ])
            .output(),
    )
    .await
    .map_err(|_| "request timed out".to_string())?
    .map_err(|error| format!("curl unavailable: {error}"))?;
    if !output.status.success() {
        return Err(format!("HTTP request failed ({})", output.status));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("invalid JSON response: {error}"))
}

async fn ip_intel_lookup(
    Json(request): Json<IpIntelRequest>,
) -> Result<Json<IpIntelResult>, (StatusCode, Json<ErrorBody>)> {
    let raw = request.target.trim();
    if raw.is_empty()
        || raw.len() > 253
        || raw.starts_with('-')
        || raw.contains(['/', '?', '#', '@', ' '])
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "Enter a valid hostname or IP address.".into(),
            }),
        ));
    }
    let (hostname, ips) = if let Ok(ip) = raw.parse::<IpAddr>() {
        (None, vec![ip])
    } else {
        let host = validate_target(raw)
            .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
        let mut resolved = Vec::new();
        for rr in ["A", "AAAA"] {
            if let Ok(output) = tokio::process::Command::new("dig")
                .args(["+short", "+time=3", "+tries=1", &host, rr])
                .output()
                .await
            {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    if let Ok(ip) = line.trim().parse::<IpAddr>() {
                        if !resolved.contains(&ip) {
                            resolved.push(ip);
                        }
                    }
                }
            }
        }
        (Some(host), resolved)
    };
    if ips.is_empty() {
        return Ok(Json(IpIntelResult {
            target: raw.into(),
            hostname,
            addresses: vec![],
            related_domains: vec![],
            certificates: vec![],
            warnings: vec!["No A/AAAA addresses resolved for this target.".into()],
        }));
    }
    let mut addresses = Vec::new();
    let mut warnings = Vec::new();
    for ip in ips.into_iter().take(16) {
        let non_public = match ip {
            IpAddr::V4(value) => {
                value.is_private()
                    || value.is_loopback()
                    || value.is_link_local()
                    || value.is_unspecified()
                    || value.is_multicast()
            }
            IpAddr::V6(value) => {
                value.is_loopback()
                    || value.is_unique_local()
                    || value.is_unicast_link_local()
                    || value.is_unspecified()
                    || value.is_multicast()
            }
        };
        if non_public {
            addresses.push(IpIntelAddress { ip: ip.to_string(), rdap: serde_json::Value::Null, network: serde_json::Value::Null, reverse_dns: vec![], geolocation: serde_json::Value::Null, asns: vec![], prefixes: vec![], bgp_paths: vec![], warnings: vec!["Private, loopback, link-local, multicast, or unspecified address: public enrichment skipped.".into()] });
            continue;
        }
        let mut ip_warnings = Vec::new();
        let rdap_url = format!("https://rdap.org/ip/{ip}");
        let rdap = match fetch_json(&rdap_url).await {
            Ok(value) => value,
            Err(error) => {
                ip_warnings.push(format!("RDAP: {error}"));
                serde_json::Value::Null
            }
        };
        let ripe_url = format!("https://stat.ripe.net/data/network-info/data.json?resource={ip}");
        let network = match fetch_json(&ripe_url).await {
            Ok(value) => value.get("data").cloned().unwrap_or(value),
            Err(error) => {
                ip_warnings.push(format!("RIPEstat: {error}"));
                serde_json::Value::Null
            }
        };
        let geo_url = format!(
            "http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,query,lat,lon,timezone"
        );
        let geolocation = match fetch_json(&geo_url).await {
            Ok(value) => value,
            Err(error) => {
                ip_warnings.push(format!("Approximate geolocation: {error}"));
                serde_json::Value::Null
            }
        };
        let reverse_dns = match tokio::process::Command::new("dig")
            .args(["+short", "+time=3", "+tries=1", "-x", &ip.to_string()])
            .output()
            .await
        {
            Ok(output) => String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(|line| line.trim().trim_end_matches('.').to_string())
                .filter(|line| !line.is_empty())
                .take(20)
                .collect(),
            Err(error) => {
                ip_warnings.push(format!("Reverse DNS: {error}"));
                vec![]
            }
        };
        let asns: Vec<String> = network
            .get("asns")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.as_str()
                            .map(str::to_string)
                            .or_else(|| item.as_u64().map(|number| number.to_string()))
                    })
                    .take(8)
                    .collect()
            })
            .unwrap_or_default();
        let mut prefixes = Vec::new();
        let mut bgp_paths: Vec<Vec<String>> = Vec::new();
        for asn in asns.iter().take(3) {
            let announced_url = format!(
                "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&lod=1"
            );
            match fetch_json(&announced_url).await {
                Ok(value) => {
                    if let Some(items) = value.pointer("/data/prefixes").and_then(|v| v.as_array())
                    {
                        for item in items.iter().take(40) {
                            if let Some(prefix) = item.get("prefix").and_then(|v| v.as_str()) {
                                if !prefixes.iter().any(|existing| existing == prefix) {
                                    prefixes.push(prefix.to_string());
                                }
                            }
                        }
                    }
                }
                Err(error) => {
                    ip_warnings.push(format!("ASN {asn} announced-prefix expansion: {error}"))
                }
            }
        }
        // Query a bounded sample of BGP RIB entries for the IP's covering prefix.
        if let Some(prefix) = network.get("prefix").and_then(|v| v.as_str()) {
            let bgp_url =
                format!("https://stat.ripe.net/data/bgp-state/data.json?resource={prefix}");
            match fetch_json(&bgp_url).await {
                Ok(value) => {
                    if let Some(items) = value.pointer("/data/bgp_state").and_then(|v| v.as_array())
                    {
                        for item in items.iter().take(12) {
                            let path: Vec<String> = item
                                .get("path")
                                .and_then(|v| v.as_array())
                                .map(|parts| {
                                    parts
                                        .iter()
                                        .filter_map(|part| {
                                            part.as_str()
                                                .map(str::to_string)
                                                .or_else(|| part.as_u64().map(|n| n.to_string()))
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            if path.len() > 1 && !bgp_paths.contains(&path) {
                                bgp_paths.push(path);
                            }
                        }
                    }
                }
                Err(error) => ip_warnings.push(format!("BGP path correlation: {error}")),
            }
        }
        addresses.push(IpIntelAddress {
            ip: ip.to_string(),
            rdap,
            network,
            reverse_dns,
            geolocation,
            asns,
            prefixes,
            bgp_paths,
            warnings: ip_warnings,
        });
    }
    let mut certificates = Vec::new();
    let mut related_domains = Vec::new();
    if let Some(host) = hostname.as_deref() {
        let url = format!("https://crt.sh/?q=%25.{}&output=json", host);
        match fetch_json(&url).await {
            Ok(value) => {
                if let Some(rows) = value.as_array() {
                    for row in rows.iter().take(100) {
                        if let Some(name) = row.get("name_value").and_then(|v| v.as_str()) {
                            for name in name.lines().map(str::trim).filter(|name| !name.is_empty())
                            {
                                let name = name.trim_start_matches("*.").to_ascii_lowercase();
                                if name.len() <= 253 && !related_domains.contains(&name) {
                                    related_domains.push(name);
                                }
                            }
                        }
                        if certificates.len() < 25 {
                            certificates.push(serde_json::json!({"id":row.get("id"),"issuer":row.get("issuer_name"),"not_before":row.get("not_before"),"not_after":row.get("not_after"),"common_name":row.get("common_name")}));
                        }
                    }
                }
            }
            Err(error) => warnings.push(format!("Certificate Transparency lookup: {error}")),
        }
    }
    Ok(Json(IpIntelResult {
        target: raw.into(),
        hostname,
        addresses,
        related_domains,
        certificates,
        warnings,
    }))
}

async fn recon_resolve(
    Json(request): Json<ReconRequest>,
) -> Result<Json<ReconResult>, (StatusCode, Json<ErrorBody>)> {
    let hostname = normalize_url_host(&request.url)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let mut records = Vec::new();
    let mut warnings = Vec::new();
    for record_type in ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"] {
        let result = tokio::process::Command::new("dig")
            .args([
                "+time=3",
                "+tries=1",
                "+noall",
                "+answer",
                &hostname,
                record_type,
            ])
            .output()
            .await;
        match result {
            Ok(output) if output.status.success() => {
                let answers = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(str::to_string)
                    .collect::<Vec<_>>();
                records.push(DnsRecordSet {
                    record_type: record_type.into(),
                    answers,
                });
            }
            Ok(_) => warnings.push(format!(
                "dig query for {record_type} returned a non-zero status."
            )),
            Err(error) => warnings.push(format!("Unable to execute dig: {error}")),
        }
    }
    let whois = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new("whois")
            .arg(&hostname)
            .output(),
    )
    .await
    {
        Ok(Ok(output)) => String::from_utf8_lossy(&output.stdout)
            .lines()
            .take(100)
            .collect::<Vec<_>>()
            .join("\n"),
        Ok(Err(error)) => {
            warnings.push(format!("WHOIS lookup unavailable: {error}"));
            String::new()
        }
        Err(_) => {
            warnings.push("WHOIS lookup timed out after 10 seconds.".into());
            String::new()
        }
    };
    Ok(Json(ReconResult {
        input_url: request.url,
        hostname,
        records,
        whois,
        warnings,
    }))
}

fn has_effective_capability(capability: u8) -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let Some(effective) = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:").map(str::trim))
    else {
        return false;
    };
    let Ok(mask) = u64::from_str_radix(effective.trim(), 16) else {
        return false;
    };
    mask & (1u64 << capability) != 0
}

fn nmap_has_file_capability(binary: &str, capability: &str) -> bool {
    std::process::Command::new("getcap")
        .arg(binary)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .is_some_and(|output| output.contains(capability))
}

fn parse_nmap_xml(xml: &str) -> Result<Vec<HostFinding>, String> {
    let safe_xml = xml
        .lines()
        .filter(|line| !line.trim_start().starts_with("<!DOCTYPE"))
        .collect::<Vec<_>>()
        .join("\n");
    let document = roxmltree::Document::parse(&safe_xml)
        .map_err(|error| format!("Invalid Nmap XML: {error}"))?;
    let mut hosts = Vec::new();
    for host in document
        .descendants()
        .filter(|node| node.has_tag_name("host"))
    {
        let status = host
            .children()
            .find(|node| node.has_tag_name("status"))
            .and_then(|node| node.attribute("state"))
            .map(str::to_string);
        let addresses = host
            .children()
            .filter(|node| node.has_tag_name("address"))
            .filter_map(|node| node.attribute("addr").map(str::to_string))
            .collect();
        let hostname = host
            .descendants()
            .find(|node| node.has_tag_name("hostname"))
            .and_then(|node| node.attribute("name"))
            .map(str::to_string);
        let os_guess = host
            .descendants()
            .find(|node| node.has_tag_name("osmatch"))
            .and_then(|node| node.attribute("name"))
            .map(str::to_string);
        let mut ports = Vec::new();
        for node in host.descendants().filter(|node| node.has_tag_name("port")) {
            let Some(port) = node
                .attribute("portid")
                .and_then(|value| value.parse::<u16>().ok())
            else {
                continue;
            };
            let service = node.children().find(|child| child.has_tag_name("service"));
            ports.push(PortFinding {
                port,
                protocol: node.attribute("protocol").unwrap_or("unknown").into(),
                state: node
                    .children()
                    .find(|child| child.has_tag_name("state"))
                    .and_then(|child| child.attribute("state"))
                    .unwrap_or("unknown")
                    .into(),
                service: service
                    .and_then(|item| item.attribute("name"))
                    .map(str::to_string),
                product: service
                    .and_then(|item| item.attribute("product"))
                    .map(str::to_string),
                version: service
                    .and_then(|item| item.attribute("version"))
                    .map(str::to_string),
            });
        }
        hosts.push(HostFinding {
            status,
            addresses,
            hostname,
            os_guess,
            ports,
        });
    }
    Ok(hosts)
}

fn parse_rustscan_ports(output: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in output.lines() {
        // Current RustScan greppable output: "127.0.0.1 -> [22,80,443]".
        // Parse only the right-hand list so octets from the host IP are never mistaken for ports.
        if let Some((_, values)) = line.split_once("->") {
            for token in values.split(|c: char| !c.is_ascii_digit()) {
                if let Ok(port) = token.parse::<u16>() {
                    if port > 0 {
                        ports.push(port);
                    }
                }
            }
            continue;
        }
        // Compatibility with older greppable versions that emit "Open <port>".
        if line.contains("open ") {
            for token in line.split_whitespace() {
                let value = token.trim_matches(|c: char| !c.is_ascii_digit());
                if let Ok(port) = value.parse::<u16>() {
                    if port > 0 {
                        ports.push(port);
                    }
                }
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

async fn persist_scan(history_dir: &PathBuf, record: &ScanRecord) -> Result<(), String> {
    tokio::fs::create_dir_all(history_dir)
        .await
        .map_err(|error| error.to_string())?;
    let path = history_dir.join(format!("{}.json", record.id));
    let data = serde_json::to_vec_pretty(record).map_err(|error| error.to_string())?;
    tokio::fs::write(path, data)
        .await
        .map_err(|error| error.to_string())
}

fn load_history(history_dir: &PathBuf) -> HashMap<String, ScanRecord> {
    let mut records = HashMap::new();
    let Ok(entries) = std::fs::read_dir(history_dir) else {
        return records;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            if let Ok(data) = std::fs::read(&path) {
                if let Ok(record) = serde_json::from_slice::<ScanRecord>(&data) {
                    records.insert(record.id.clone(), record);
                }
            }
        }
    }
    records
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn list_scans(State(state): State<Arc<AppState>>) -> Json<ScanList> {
    let scans = state.scans.lock().await;
    let mut values: Vec<ScanRecord> = scans.values().cloned().collect();
    values.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    let active = values
        .iter()
        .filter(|scan| scan.status == "running")
        .count();
    Json(ScanList {
        scans: values,
        active,
    })
}

async fn reserve_scan(
    state: &Arc<AppState>,
    tool: &str,
    target: &str,
    preview: &CommandPreview,
    status_message: &str,
) -> Result<String, (StatusCode, Json<ErrorBody>)> {
    let mut scans = state.scans.lock().await;
    if scans
        .values()
        .filter(|scan| scan.status == "running")
        .count()
        >= MAX_CONCURRENT_SCANS
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorBody {
                error: "Maximum concurrent scan limit reached.".into(),
            }),
        ));
    }
    let id = format!(
        "{tool}-{}-{}",
        timestamp(),
        SCAN_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let record = ScanRecord {
        id: id.clone(),
        tool: tool.into(),
        target: target.into(),
        command: preview.clone(),
        status: "running".into(),
        output: vec![status_message.into()],
        started_at: timestamp(),
        finished_at: None,
        exit_code: None,
        error: None,
        raw_xml: None,
        hosts: Vec::new(),
        discovered_ports: Vec::new(),
    };
    scans.insert(id.clone(), record);
    Ok(id)
}

async fn run_managed_process(
    state: Arc<AppState>,
    id: String,
    binary: String,
    preview: CommandPreview,
    parser: &'static str,
) {
    let result = async {
        let mut command = Command::new(PathBuf::from(binary));
        command
            .args(&preview.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|e| e.to_string())?;
        let stdout = child.stdout.take().ok_or("Unable to capture stdout")?;
        let stderr = child.stderr.take().ok_or("Unable to capture stderr")?;
        let stdout_task = tokio::spawn(async move {
            let mut bytes = Vec::new();
            let mut reader = BufReader::new(stdout);
            reader.read_to_end(&mut bytes).await.map(|_| bytes)
        });
        let error_state = state.clone();
        let error_id = id.clone();
        let stderr_task = tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut scans = error_state.scans.lock().await;
                if let Some(record) = scans.get_mut(&error_id) {
                    if record.output.len() < 5000 {
                        record.output.push(line);
                    }
                }
            }
        });
        let status = child.wait().await.map_err(|e| e.to_string())?;
        let stdout_bytes = stdout_task
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let _ = stderr_task.await;
        let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
        Ok::<_, String>((status.code(), stdout))
    }
    .await;

    let mut completed = None;
    {
        let mut scans = state.scans.lock().await;
        if let Some(record) = scans.get_mut(&id) {
            record.finished_at = Some(timestamp());
            match result {
                Ok((code, stdout)) => {
                    record.exit_code = code;
                    record.status = if code == Some(0) {
                        "completed"
                    } else {
                        "failed"
                    }
                    .into();
                    match parser {
                        "nmap_xml" => match parse_nmap_xml(&stdout) {
                            Ok(hosts) => record.hosts = hosts,
                            Err(error) => record.error = Some(error),
                        },
                        "rustscan" => {
                            record.discovered_ports = parse_rustscan_ports(&stdout);
                            if record.output.len() < 5000 {
                                record.output.push(format!(
                                    "Parsed {} open port(s).",
                                    record.discovered_ports.len()
                                ));
                            }
                            record.raw_xml = None;
                        }
                        _ => {}
                    }
                    if parser == "nmap_xml" {
                        record.raw_xml = Some(stdout);
                    } else if !stdout.trim().is_empty() {
                        if record.output.len() < 5000 {
                            record.output.extend(
                                stdout
                                    .lines()
                                    .take(5000 - record.output.len())
                                    .map(str::to_string),
                            );
                        }
                    }
                }
                Err(error) => {
                    record.status = "failed".into();
                    record.error = Some(error);
                }
            }
            completed = Some(record.clone());
        }
    }
    if let Some(record) = completed {
        if let Err(error) = persist_scan(&state.history_dir, &record).await {
            tracing::error!(scan_id = %id, %error, "failed to persist scan history");
        }
    }
}

async fn execute_nmap(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<NmapConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_nmap(&request.config)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let binary = locate("nmap").ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "Nmap is not installed or not available in PATH.".into(),
            }),
        )
    })?;
    if request.config.os_detection
        && !has_effective_capability(13)
        && !nmap_has_file_capability(&binary, "cap_net_raw")
    {
        return Err((StatusCode::PRECONDITION_FAILED, Json(ErrorBody {
            error: "OS detection (-O) needs CAP_NET_RAW. Neither the NetScope process nor the Nmap executable has that capability, so the scan was not started. NetScope itself does not invoke sudo or run as root.".into()
        })));
    }
    let id = reserve_scan(
        &state,
        "nmap",
        &request.config.target,
        &preview,
        "Nmap process started; structured XML is captured separately.",
    )
    .await?;
    tokio::spawn(run_managed_process(
        state.clone(),
        id.clone(),
        binary,
        preview,
        "nmap_xml",
    ));
    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("scan reserved").clone()))
}

async fn execute_rustscan(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest<RustScanConfig>>,
) -> Result<Json<ScanRecord>, (StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_rustscan(&request.config)
        .map_err(|error| (StatusCode::BAD_REQUEST, Json(ErrorBody { error })))?;
    let binary = locate("rustscan").ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "RustScan is not installed or not available in PATH.".into(),
            }),
        )
    })?;
    let id = reserve_scan(
        &state,
        "rustscan",
        &request.config.target,
        &preview,
        "RustScan process started; output is parsed for discovered TCP ports.",
    )
    .await?;
    tokio::spawn(run_managed_process(
        state.clone(),
        id.clone(),
        binary,
        preview,
        "rustscan",
    ));
    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("scan reserved").clone()))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "netscope_backend=info,tower_http=info".into()),
        )
        .init();
    let history_dir = PathBuf::from(
        env::var("NETSCOPE_HISTORY_DIR").unwrap_or_else(|_| "../data/history".into()),
    );
    let restored_scans = load_history(&history_dir);
    let state = Arc::new(AppState {
        started_at: SystemTime::now(),
        scans: Arc::new(Mutex::new(restored_scans)),
        history_dir,
    });
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers(Any);
    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/tools", get(tools))
        .route("/api/nmap/preview", post(preview))
        .route("/api/nmap/execute", post(execute_nmap))
        .route("/api/rustscan/preview", post(rustscan_preview))
        .route("/api/rustscan/execute", post(execute_rustscan))
        .route("/api/mtr/preview", post(mtr_preview))
        .route("/api/mtr/execute", post(execute_mtr))
        .route("/api/whatweb/preview", post(whatweb_preview))
        .route("/api/whatweb/execute", post(execute_whatweb))
        .route("/api/nuclei/preview", post(nuclei_preview))
        .route("/api/nuclei/execute", post(execute_nuclei))
        .route("/api/ffuf/preview", post(ffuf_preview))
        .route("/api/ffuf/execute", post(ffuf_execute))
        .route("/api/feroxbuster/preview", post(feroxbuster_preview))
        .route("/api/feroxbuster/execute", post(feroxbuster_execute))
        .route("/api/gobuster/preview", post(gobuster_preview))
        .route("/api/gobuster/execute", post(gobuster_execute))
        .route("/api/nikto/preview", post(nikto_preview))
        .route("/api/nikto/execute", post(nikto_execute))
        .route("/api/recon/resolve", post(recon_resolve))
        .route("/api/ip-intel/lookup", post(ip_intel_lookup))
        .route("/api/scans", get(list_scans))
        .with_state(state)
        .layer(cors)
        .layer(TraceLayer::new_for_http());
    let addr = SocketAddr::from(([127, 0, 0, 1], 8787));
    tracing::info!("NetScope Rust backend listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind backend listener");
    axum::serve(listener, app).await.expect("serve backend");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nmap_config(target: &str, ports: &str) -> NmapConfig {
        NmapConfig {
            target: target.into(),
            ports: if ports.is_empty() {
                None
            } else {
                Some(ports.into())
            },
            profile: NmapProfile::Standard,
            os_detection: false,
            timing: 3,
        }
    }

    #[test]
    fn accepts_loopback_ipv4_target() {
        assert_eq!(validate_target("127.0.0.1").unwrap(), "127.0.0.1");
    }

    #[test]
    fn accepts_hostname_target() {
        assert_eq!(
            validate_target("scanme.nmap.org").unwrap(),
            "scanme.nmap.org"
        );
    }

    #[test]
    fn rejects_option_injection_target() {
        assert!(validate_target("-oX/tmp/pwned").is_err());
    }

    #[test]
    fn accepts_port_list_and_ranges() {
        assert!(validate_ports("22,80,443,8000-8010").is_ok());
    }

    #[test]
    fn rejects_zero_and_reversed_port_ranges() {
        assert!(validate_ports("0").is_err());
        assert!(validate_ports("90-80").is_err());
    }

    #[test]
    fn generates_nmap_preview_as_argument_vector() {
        let preview = build_nmap(&nmap_config("127.0.0.1", "22,80")).unwrap();
        assert_eq!(preview.executable, "nmap");
        assert_eq!(
            preview.args,
            vec![
                "-n",
                "-T3",
                "-p",
                "22,80",
                "-sV",
                "--version-light",
                "-oX",
                "-",
                "127.0.0.1"
            ]
        );
    }

    #[test]
    fn rustscan_preview_uses_only_approved_arguments_and_no_nmap_chain() {
        let config = RustScanConfig {
            target: "127.0.0.1".into(),
            ports: Some("22,80".into()),
            batch_size: 512,
            timeout_ms: 1200,
            tries: 1,
        };
        let preview = build_rustscan(&config).unwrap();
        assert_eq!(preview.executable, "rustscan");
        assert!(preview.args.contains(&"--no-config".into()));
        assert!(preview.args.contains(&"--greppable".into()));
        assert!(preview.args.contains(&"127.0.0.1".into()));
        assert!(!preview.args.iter().any(|arg| arg == "--"));
    }

    #[test]
    fn rejects_invalid_rustscan_limits() {
        let config = RustScanConfig {
            target: "127.0.0.1".into(),
            ports: None,
            batch_size: 0,
            timeout_ms: 1200,
            tries: 1,
        };
        assert!(build_rustscan(&config).is_err());
    }

    #[test]
    fn parses_rustscan_greppable_output() {
        let ports = parse_rustscan_ports("192.0.2.5 -> [ open 22, open 443 ]\n");
        assert_eq!(ports, vec![22, 443]);
    }

    #[test]
    fn restores_legacy_scan_records_without_tool_metadata() {
        let legacy = r#"{
            "id":"nmap-old",
            "target":"127.0.0.1",
            "command":{"executable":"nmap","args":["127.0.0.1"],"display":"nmap 127.0.0.1"},
            "status":"completed",
            "output":[],
            "started_at":1,
            "finished_at":2,
            "exit_code":0,
            "error":null,
            "raw_xml":null,
            "hosts":[]
        }"#;
        let record: ScanRecord = serde_json::from_str(legacy).unwrap();
        assert_eq!(record.tool, "nmap");
        assert!(record.discovered_ports.is_empty());
    }

    #[test]
    fn parses_nmap_xml_hosts_ports_and_services() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun><host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="lab.local" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx" version="1.24"/></port></ports>
<os><osmatch name="Linux 6.x" accuracy="98"/></os></host></nmaprun>"#;
        let hosts = parse_nmap_xml(xml).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].addresses, vec!["192.0.2.10"]);
        assert_eq!(hosts[0].hostname.as_deref(), Some("lab.local"));
        assert_eq!(hosts[0].os_guess.as_deref(), Some("Linux 6.x"));
        assert_eq!(hosts[0].ports[0].port, 443);
        assert_eq!(hosts[0].ports[0].product.as_deref(), Some("nginx"));
    }

    #[test]
    fn parses_current_rustscan_arrow_port_list_without_ip_octets() {
        let ports = parse_rustscan_ports("127.0.0.1 -> [631,1716,5173,8787]");
        assert_eq!(ports, vec![631, 1716, 5173, 8787]);
    }

    #[test]
    fn rejects_malformed_nmap_xml() {
        assert!(parse_nmap_xml("<nmaprun><host>").is_err());
    }

    #[test]
    fn builds_mtr_report_preview_with_bounded_options() {
        let config = MtrConfig {
            target: "127.0.0.1".into(),
            cycles: 5,
            interval_seconds: 1,
        };
        let preview = build_mtr(&config).unwrap();
        assert_eq!(preview.executable, "mtr");
        assert!(preview.args.contains(&"--report".into()));
        assert!(preview.args.contains(&"--report-cycles".into()));
        assert!(preview.args.contains(&"127.0.0.1".into()));
        assert!(preview.args.contains(&"--no-dns".into()));
    }

    #[test]
    fn rejects_invalid_mtr_limits() {
        let config = MtrConfig {
            target: "127.0.0.1".into(),
            cycles: 0,
            interval_seconds: 1,
        };
        assert!(build_mtr(&config).is_err());
    }

    #[test]
    fn builds_bounded_nuclei_misconfiguration_preview() {
        let preview = build_nuclei(&NucleiConfig {
            target: "https://example.com".into(),
        })
        .unwrap();
        assert_eq!(preview.executable, "nuclei");
        assert!(preview.args.windows(2).any(|pair| pair == ["-rl", "5"]));
        assert!(
            preview
                .args
                .iter()
                .any(|arg| arg.ends_with("http-missing-security-headers.yaml"))
        );
        assert_eq!(
            preview
                .args
                .iter()
                .filter(|arg| arg.ends_with(".yaml"))
                .count(),
            6
        );
        assert!(
            !preview
                .args
                .iter()
                .any(|arg| arg.contains("/http/exposures"))
        );
        assert!(
            build_nuclei(&NucleiConfig {
                target: "javascript://example.com".into()
            })
            .is_err()
        );
    }

    #[test]
    fn builds_safe_whatweb_preview_for_http_target() {
        let preview = build_whatweb(&WhatWebConfig {
            target: "http://example.com/path".into(),
        })
        .unwrap();
        assert_eq!(preview.executable, "whatweb");
        assert!(preview.args.contains(&"--no-errors".into()));
        assert!(preview.args.contains(&"http://example.com/path".into()));
        assert!(
            build_whatweb(&WhatWebConfig {
                target: "javascript://example.com".into()
            })
            .is_err()
        );
    }

    #[test]
    fn builds_bounded_web_discovery_commands() {
        for tool in ["ffuf", "feroxbuster", "gobuster", "nikto"] {
            let preview = build_web_discovery(
                tool,
                &WebDiscoveryConfig {
                    target: "https://127.0.0.1:8443/app/".into(),
                },
            )
            .unwrap();
            assert_eq!(preview.executable, tool);
            assert!(
                preview.args.iter().any(|arg| arg.contains("web-small.txt")) || tool == "nikto"
            );
            assert!(
                !preview
                    .args
                    .iter()
                    .any(|arg| arg.starts_with(';') || arg.contains("&&"))
            );
        }
        let ffuf = build_web_discovery(
            "ffuf",
            &WebDiscoveryConfig {
                target: "example.com".into(),
            },
        )
        .unwrap();
        assert!(ffuf.args.windows(2).any(|pair| pair == ["-rate", "15"]));
        let nikto = build_web_discovery(
            "nikto",
            &WebDiscoveryConfig {
                target: "example.com".into(),
            },
        )
        .unwrap();
        assert!(
            nikto
                .args
                .windows(2)
                .any(|pair| pair == ["-maxtime", "180s"])
        );
    }

    #[test]
    fn rejects_invalid_web_discovery_targets() {
        for target in [
            "-u",
            "javascript://example.com",
            "https://user:pass@example.com",
            "https://example.com/?x=1",
        ] {
            assert!(
                build_web_discovery(
                    "ffuf",
                    &WebDiscoveryConfig {
                        target: target.into()
                    }
                )
                .is_err()
            );
        }
    }

    #[test]
    fn normalizes_url_to_hostname_and_rejects_unsupported_schemes() {
        assert_eq!(
            normalize_url_host("https://example.com:8443/path?q=1").unwrap(),
            "example.com"
        );
        assert_eq!(normalize_url_host("example.com").unwrap(), "example.com");
        assert!(normalize_url_host("javascript://example.com").is_err());
    }

    #[test]
    fn rejects_timing_above_four() {
        let mut config = nmap_config("127.0.0.1", "80");
        config.timing = 5;
        assert!(build_nmap(&config).is_err());
    }

    #[test]
    fn rejects_invalid_target_before_building_command() {
        assert!(build_nmap(&nmap_config("-oN/tmp/out", "80")).is_err());
    }
}
