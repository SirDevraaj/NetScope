use axum::{extract::State, http::Method, routing::get, Json, Router};
use serde::Serialize;
use std::{net::SocketAddr, process::Command, sync::Arc, time::SystemTime};
use tower_http::{cors::{Any, CorsLayer}, trace::TraceLayer};

#[derive(Clone)]
struct AppState {
    started_at: SystemTime,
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

async fn health(State(state): State<Arc<AppState>>) -> Json<Health> {
    let uptime_seconds = state.started_at.elapsed().unwrap_or_default().as_secs();
    Json(Health {
        status: "operational",
        service: "netscope-backend",
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds,
    })
}

fn locate(binary: &'static str) -> Option<String> {
    let output = Command::new("which").arg(binary).output().ok()?;
    if !output.status.success() { return None; }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

async fn tools() -> Json<ToolsResponse> {
    // Static allow-list: inventory only. Scanner execution is added in a later milestone.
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
    let entries: Vec<ToolInfo> = definitions.iter().map(|(id, name, binary, category)| {
        let path = locate(binary);
        ToolInfo { id, name, binary, category, installed: path.is_some(), path }
    }).collect();
    let installed = entries.iter().filter(|tool| tool.installed).count();
    Json(ToolsResponse { total: entries.len(), installed, tools: entries })
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "netscope_backend=info,tower_http=info".into()))
        .init();

    let state = Arc::new(AppState { started_at: SystemTime::now() });
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET])
        .allow_headers(Any);

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/tools", get(tools))
        .with_state(state)
        .layer(cors)
        .layer(TraceLayer::new_for_http());

    let addr = SocketAddr::from(([127, 0, 0, 1], 8787));
    tracing::info!("NetScope Rust backend listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind backend listener");
    axum::serve(listener, app).await.expect("serve backend");
}
