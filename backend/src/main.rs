use axum::{
    Json, Router,
    extract::State,
    http::Method,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::Mutex,
};
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

const MAX_CONCURRENT_SCANS: usize = 2;
const MAX_RUNTIME: Duration = Duration::from_secs(300);
static SCAN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct AppState {
    started_at: SystemTime,
    scans: Arc<Mutex<HashMap<String, ScanRecord>>>,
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

#[derive(Clone, Serialize)]
struct CommandPreview {
    executable: String,
    args: Vec<String>,
    display: String,
}

#[derive(Clone, Serialize)]
struct ScanRecord {
    id: String,
    target: String,
    command: CommandPreview,
    status: String,
    output: Vec<String>,
    started_at: u64,
    finished_at: Option<u64>,
    exit_code: Option<i32>,
    error: Option<String>,
}

#[derive(Serialize)]
struct ScanList {
    scans: Vec<ScanRecord>,
    active: usize,
}

#[derive(Deserialize)]
struct ExecuteRequest {
    config: NmapConfig,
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
    } else if target.parse::<std::net::IpAddr>().is_err() {
        if !target.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !part.starts_with('-')
                && !part.ends_with('-')
        }) {
            return Err("Target must be a valid hostname or IP address.".into());
        }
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

fn build_nmap(config: &NmapConfig) -> Result<CommandPreview, String> {
    let target = validate_target(&config.target)?;
    let ports = config.ports.as_deref().map(validate_ports).transpose()?;
    if config.timing > 4 {
        return Err("Timing template must be between 0 and 4.".into());
    }
    let mut args = vec!["-n".into(), format!("-T{}", config.timing)];
    if let Some(ports) = ports.filter(|value| !value.is_empty()) {
        args.push("-p".into());
        args.push(ports);
    }
    match config.profile {
        NmapProfile::Quick => args.push("-sT".into()),
        NmapProfile::Standard => args.extend(["-sV".into(), "--version-light".into()]),
        NmapProfile::Service => args.extend(["-sV".into(), "-sC".into()]),
    }
    if config.os_detection {
        args.push("-O".into());
    }
    args.push(target);
    let display = std::iter::once("nmap".to_string())
        .chain(args.iter().map(|arg| shell_quote(arg)))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(CommandPreview {
        executable: "nmap".into(),
        args,
        display,
    })
}

async fn preview(
    Json(request): Json<NmapConfig>,
) -> Result<Json<CommandPreview>, (axum::http::StatusCode, Json<ErrorBody>)> {
    build_nmap(&request).map(Json).map_err(|error| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            Json(ErrorBody { error }),
        )
    })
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

async fn execute_scan(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ExecuteRequest>,
) -> Result<Json<ScanRecord>, (axum::http::StatusCode, Json<ErrorBody>)> {
    if !request.confirmed {
        return Err((
            axum::http::StatusCode::PRECONDITION_REQUIRED,
            Json(ErrorBody {
                error: "Explicit operator confirmation is required.".into(),
            }),
        ));
    }
    let preview = build_nmap(&request.config).map_err(|error| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            Json(ErrorBody { error }),
        )
    })?;
    let binary = locate("nmap").ok_or_else(|| {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "Nmap is not installed or not available in PATH.".into(),
            }),
        )
    })?;
    if request.config.os_detection
        && !has_effective_capability(13)
        && !nmap_has_file_capability(&binary, "cap_net_raw")
    {
        return Err((
            axum::http::StatusCode::PRECONDITION_FAILED,
            Json(ErrorBody {
                error: "OS detection (-O) needs CAP_NET_RAW. Neither the NetScope process nor the Nmap executable has that capability, so the scan was not started. An administrator can configure a narrowly scoped Nmap file capability (for example, cap_net_raw+ep) after reviewing the security implications. NetScope itself does not invoke sudo or run as root.".into(),
            }),
        ));
    }
    let id = format!(
        "nmap-{}-{}",
        timestamp(),
        SCAN_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    {
        let mut scans = state.scans.lock().await;
        if scans
            .values()
            .filter(|scan| scan.status == "running")
            .count()
            >= MAX_CONCURRENT_SCANS
        {
            return Err((
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorBody {
                    error: "Maximum concurrent scan limit reached.".into(),
                }),
            ));
        }
        if scans.contains_key(&id) {
            return Err((
                axum::http::StatusCode::CONFLICT,
                Json(ErrorBody {
                    error: "Scan identifier collision; retry.".into(),
                }),
            ));
        }
        scans.insert(
            id.clone(),
            ScanRecord {
                id: id.clone(),
                target: request.config.target.clone(),
                command: preview.clone(),
                status: "running".into(),
                output: Vec::new(),
                started_at: timestamp(),
                finished_at: None,
                exit_code: None,
                error: None,
            },
        );
    }

    let state_clone = state.clone();
    let scan_id = id.clone();
    tokio::spawn(async move {
        let result = tokio::time::timeout(MAX_RUNTIME, async {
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
            let output_state = state_clone.clone();
            let output_id = scan_id.clone();
            let stdout_task = tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut scans = output_state.scans.lock().await;
                    if let Some(record) = scans.get_mut(&output_id) {
                        if record.output.len() < 5000 {
                            record.output.push(line);
                        }
                    }
                }
            });
            let error_state = state_clone.clone();
            let error_id = scan_id.clone();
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
            let _ = stdout_task.await;
            let _ = stderr_task.await;
            Ok::<_, String>(status.code())
        })
        .await;

        let mut scans = state_clone.scans.lock().await;
        if let Some(record) = scans.get_mut(&scan_id) {
            record.finished_at = Some(timestamp());
            match result {
                Ok(Ok(code)) => {
                    record.exit_code = code;
                    record.status = if code == Some(0) {
                        "completed"
                    } else {
                        "failed"
                    }
                    .into();
                }
                Ok(Err(error)) => {
                    record.status = "failed".into();
                    record.error = Some(error);
                }
                Err(_) => {
                    record.status = "timed_out".into();
                    record.error = Some("Scan exceeded the 300-second execution limit.".into());
                }
            }
        }
    });

    let scans = state.scans.lock().await;
    Ok(Json(scans.get(&id).expect("record inserted").clone()))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "netscope_backend=info,tower_http=info".into()),
        )
        .init();
    let state = Arc::new(AppState {
        started_at: SystemTime::now(),
        scans: Arc::new(Mutex::new(HashMap::new())),
    });
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers(Any);
    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/tools", get(tools))
        .route("/api/nmap/preview", post(preview))
        .route("/api/nmap/execute", post(execute_scan))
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

    fn config(target: &str, ports: &str) -> NmapConfig {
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
    fn generates_preview_with_separate_arguments() {
        let preview = build_nmap(&config("127.0.0.1", "22,80")).unwrap();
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
                "127.0.0.1"
            ]
        );
    }

    #[test]
    fn omits_port_flag_when_ports_are_unspecified() {
        let preview = build_nmap(&config("127.0.0.1", "")).unwrap();
        assert!(!preview.args.iter().any(|arg| arg == "-p"));
        assert!(preview.args.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn includes_os_detection_flag_when_enabled() {
        let mut cfg = config("127.0.0.1", "80");
        cfg.os_detection = true;
        let preview = build_nmap(&cfg).unwrap();
        assert!(preview.args.contains(&"-O".to_string()));
    }

    #[test]
    fn rejects_timing_above_four() {
        let mut cfg = config("127.0.0.1", "80");
        cfg.timing = 5;
        assert!(build_nmap(&cfg).is_err());
    }

    #[test]
    fn rejects_invalid_target_before_building_command() {
        assert!(build_nmap(&config("-oN/tmp/out", "80")).is_err());
    }
}
