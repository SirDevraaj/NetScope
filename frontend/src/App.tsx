import { useEffect, useMemo, useState } from "react";
import {
  Activity, ArrowUpRight, Bell, Boxes, Check, ChevronDown, CircleDot,
  Crosshair, Gauge, Globe2, Layers3, Network, Radar, RefreshCw, Search,
  Shield, ShieldCheck, TerminalSquare, Wifi, Zap, Play, Copy,
} from "lucide-react";

type Health = { status: string; service: string; version: string; uptime_seconds: number };
type Tool = { id: string; name: string; binary: string; category: string; installed: boolean; path: string | null };
type ToolResponse = { tools: Tool[]; installed: number; total: number };
type NmapConfig = { target: string; ports?: string; profile: "quick" | "standard" | "service"; os_detection: boolean; timing: number };
type RustScanConfig = { target: string; ports?: string; batch_size: number; timeout_ms: number; tries: number };
type Preview = { executable: string; args: string[]; display: string };
type PortFinding = { port: number; protocol: string; state: string; service: string | null; product: string | null; version: string | null };
type HostFinding = { status: string | null; addresses: string[]; hostname: string | null; os_guess: string | null; ports: PortFinding[] };
type Scan = { id: string; tool: string; target: string; command: Preview; status: string; output: string[]; started_at: number; finished_at: number | null; exit_code: number | null; error: string | null; raw_xml: string | null; hosts: HostFinding[]; discovered_ports: number[] };

const navItems = [
  { label: "Overview", icon: Gauge }, { label: "Reconnaissance", icon: Radar },
  { label: "Network", icon: Network }, { label: "Web testing", icon: Globe2 },
  { label: "Vulnerabilities", icon: ShieldCheck }, { label: "Terminal", icon: TerminalSquare },
];
const toolDescriptions: Record<string, string> = {
  nmap: "Network discovery & port scanning", mtr: "Route diagnostics & packet loss",
  rustscan: "High-speed port discovery", ffuf: "Web content & parameter discovery",
  feroxbuster: "Recursive content discovery", gobuster: "Directory & DNS enumeration",
  nuclei: "Template-based vulnerability checks", whatweb: "Web technology fingerprinting",
  nikto: "Web server security assessment",
};

export default function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [inventory, setInventory] = useState<ToolResponse | null>(null);
  const [error, setError] = useState("");
  const [active, setActive] = useState("Overview");
  const [query, setQuery] = useState("");
  const [clock, setClock] = useState(new Date());
  const [target, setTarget] = useState("scanme.nmap.org");
  const [ports, setPorts] = useState("");
  const [osDetection, setOsDetection] = useState(false);
  const [profile, setProfile] = useState<NmapConfig["profile"]>("standard");
  const [timing, setTiming] = useState(3);
  const [batchSize, setBatchSize] = useState(512);
  const [timeoutMs, setTimeoutMs] = useState(1200);
  const [tries, setTries] = useState(1);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [copied, setCopied] = useState(false);
  const scannerTool = active === "Network" ? "rustscan" : "nmap";

  async function refresh() {
    try {
      const [h, t] = await Promise.all([
        fetch("/api/health").then((r) => { if (!r.ok) throw new Error("Backend unavailable"); return r.json() as Promise<Health>; }),
        fetch("/api/tools").then((r) => { if (!r.ok) throw new Error("Tool inventory unavailable"); return r.json() as Promise<ToolResponse>; }),
      ]);
      setHealth(h); setInventory(t); setError("");
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to reach NetScope backend"); setHealth(null); }
  }

  async function loadScans() {
    try {
      const response = await fetch("/api/scans");
      if (!response.ok) return;
      const data = await response.json() as { scans: Scan[]; active: number };
      setScan((current) => {
        if (!data.scans.length) return current;
        if (current) return data.scans.find((item) => item.id === current.id) ?? current;
        return data.scans[0];
      });
    } catch { /* Health polling reports backend connectivity. */ }
  }

  useEffect(() => {
    void refresh();
    const inventoryPoll = window.setInterval(() => void refresh(), 10000);
    const scanPoll = window.setInterval(() => void loadScans(), 1200);
    const tick = window.setInterval(() => setClock(new Date()), 1000);
    return () => {
      window.clearInterval(inventoryPoll);
      window.clearInterval(scanPoll);
      window.clearInterval(tick);
    };
  }, []);

  const filtered = useMemo(() => (inventory?.tools ?? []).filter((t) =>
    (t.name + t.category + t.binary).toLowerCase().includes(query.toLowerCase())), [inventory, query]);
  const installed = inventory?.installed ?? 0;
  const uptime = health ? new Date(health.uptime_seconds * 1000).toISOString().slice(11, 19) : "—";

  function configFor(tool: string) {
    return tool === "rustscan"
      ? ({ target, ...(ports.trim() ? { ports: ports.trim() } : {}), batch_size: batchSize, timeout_ms: timeoutMs, tries } satisfies RustScanConfig)
      : ({ target, ...(ports.trim() ? { ports: ports.trim() } : {}), profile, os_detection: osDetection, timing } satisfies NmapConfig);
  }

  async function requestPreview() {
    setPreviewError(""); setPreview(null); setConfirmed(false);
    try {
      const response = await fetch(`/api/${scannerTool}/preview`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(configFor(scannerTool)),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error ?? "Unable to build command preview");
      setPreview(data as Preview);
    } catch (e) { setPreviewError(e instanceof Error ? e.message : "Preview failed"); }
  }

  async function executeScan() {
    if (!preview || !confirmed || scanBusy) return;
    setScanBusy(true); setPreviewError("");
    try {
      const response = await fetch(`/api/${scannerTool}/execute`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ config: configFor(scannerTool), confirmed: true }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error ?? "Scan could not be started");
      setScan(data as Scan);
      setActive("Terminal");
      void loadScans();
    } catch (e) { setPreviewError(e instanceof Error ? e.message : "Execution failed"); }
    finally { setScanBusy(false); setConfirmed(false); }
  }

  async function copyCommand() {
    if (!preview) return;
    await navigator.clipboard.writeText(preview.display);
    setCopied(true); window.setTimeout(() => setCopied(false), 1400);
  }

  function openScanner(tool: string) {
    setActive(tool === "nmap" ? "Reconnaissance" : tool === "rustscan" ? "Network" : "Overview");
    setTarget("scanme.nmap.org"); setPorts(""); setPreview(null); setPreviewError(""); setConfirmed(false);
  }

  const activeScan = scan?.status === "running";
  const sensorStatus = activeScan ? "SCANNING" : scan?.status === "completed" ? "COMPLETE" :
    scan?.status === "failed" || scan?.status === "timed_out" ? "ATTENTION" : health ? "READY" : "OFFLINE";

  const renderScannerWorkspace = (tool: "nmap" | "rustscan") => {
    const isRustScan = tool === "rustscan";
    return <section className="workbench">
      <div className="eyebrow"><span className="eyebrow-line"/> {isRustScan ? "NETWORK DISCOVERY WORKSPACE" : "RECONNAISSANCE WORKSPACE"} <span className="eyebrow-tag">{isRustScan ? "RUSTSCAN ADAPTER" : "NMAP ADAPTER"}</span></div>
      <h1 className="page-title">{isRustScan ? <>RustScan <em>discovery</em></> : <>Nmap <em>scanner</em></>}</h1>
      <p className="hero-copy">{isRustScan ? "Fast TCP port discovery with bounded concurrency. RustScan runs independently; Nmap chaining is intentionally disabled." : "Configure a scan visually. NetScope builds the argument vector and displays the exact command before execution."}</p>
      <div className="config-grid">
        <div className="config-card"><div className="config-title"><Crosshair size={16}/> TARGET CONFIGURATION</div>
          <label>Target host / IP / CIDR</label><input className="field" value={target} onChange={e=>setTarget(e.target.value)} placeholder="192.0.2.10"/>
          <div className="field-row"><div><label>Ports <span className="optional-label">OPTIONAL</span></label><input className="field" value={ports} onChange={e=>setPorts(e.target.value)} placeholder={isRustScan ? "Top 1000 (empty) or 22,80,443" : "Default ports (leave empty)"}/></div>
            {isRustScan ? <div><label>Batch size</label><select className="field" value={batchSize} onChange={e=>setBatchSize(Number(e.target.value))}><option value={256}>256 · Conservative</option><option value={512}>512 · Balanced</option><option value={1024}>1024 · Fast</option><option value={2048}>2048 · High</option></select></div> :
              <div><label>Timing template</label><select className="field" value={timing} onChange={e=>setTiming(Number(e.target.value))}><option value={0}>T0 · Paranoid</option><option value={1}>T1 · Sneaky</option><option value={2}>T2 · Polite</option><option value={3}>T3 · Normal</option><option value={4}>T4 · Aggressive</option></select></div>}
          </div>
          {isRustScan ? <>
            <div className="field-row"><div><label>Probe timeout (ms)</label><select className="field" value={timeoutMs} onChange={e=>setTimeoutMs(Number(e.target.value))}><option value={500}>500 ms</option><option value={1000}>1000 ms</option><option value={1200}>1200 ms</option><option value={2000}>2000 ms</option><option value={5000}>5000 ms</option></select></div><div><label>Retries</label><select className="field" value={tries} onChange={e=>setTries(Number(e.target.value))}><option value={0}>0 · Single attempt</option><option value={1}>1 · Default</option><option value={2}>2 · Retry twice</option><option value={3}>3 · Retry thrice</option></select></div></div>
            <div className="scope-warning"><Shield size={15}/><span>High-concurrency port probing can stress fragile services. Keep batch size appropriate for the authorised target. NetScope does not invoke RustScan's automatic Nmap command chaining.</span></div>
          </> : <>
            <label>Scan profile</label><div className="profile-options">{([{value:"quick",title:"Quick connect",desc:"TCP connect scan"},{value:"standard",title:"Service detect",desc:"Lightweight version detection"},{value:"service",title:"Service + scripts",desc:"Version detection and default scripts"}] as const).map(p=><button key={p.value} className={profile===p.value?"profile-option selected":"profile-option"} onClick={()=>setProfile(p.value)}><b>{p.title}</b><small>{p.desc}</small></button>)}</div>
            <label className="toggle-option"><input type="checkbox" checked={osDetection} onChange={e=>setOsDetection(e.target.checked)}/><span><b>OS detection</b><small>Add -O to the generated Nmap command. Requires CAP_NET_RAW and a suitable network response; unavailable privileges are checked before execution.</small></span></label>
          </>}
          <button className="primary-button" onClick={()=>void requestPreview()}><TerminalSquare size={16}/> GENERATE COMMAND PREVIEW</button>
          {previewError && <div className="error-message">{previewError}</div>}
        </div>
        <div className="preview-card"><div className="config-title"><TerminalSquare size={16}/> COMMAND PREVIEW <span className="preview-mode">NO EXECUTION</span></div>
          {preview ? <><p className="preview-caption">The command below is generated by the Rust backend from your selected configuration.</p><pre className="command-block"><span className="prompt">$ </span>{preview.display}</pre>
            <div className="preview-actions"><button className="secondary-button" onClick={()=>void copyCommand()}><Copy size={14}/>{copied?"COPIED":"COPY COMMAND"}</button><button className="secondary-button" onClick={()=>{setPreview(null);setConfirmed(false)}}>RESET</button></div>
            <label className="confirm-check"><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/><span>I confirm this target is within my authorised testing scope.</span></label>
            <button className="execute-button" disabled={!confirmed || scanBusy} onClick={()=>void executeScan()}><Play size={15}/>{scanBusy?"STARTING…":"CONFIRM & EXECUTE SCAN"}</button>
          </> : <div className="empty-preview"><TerminalSquare size={30}/><b>Awaiting configuration</b><span>Fill the target and scan options, then generate a command preview. Nothing executes at this stage.</span></div>}
        </div>
      </div>
    </section>;
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Crosshair size={22} strokeWidth={1.8}/></div><div><div className="brand-name">NET<span>SCOPE</span></div><div className="brand-sub">SECURITY OPERATIONS</div></div></div>
        <div className="workspace"><div className="workspace-icon"><Layers3 size={16}/></div><div><b>Local workspace</b><small>Standalone environment</small></div><ChevronDown size={14} className="muted"/></div>
        <div className="nav-caption">WORKSPACE</div>
        <nav>{navItems.map(({label, icon: Icon}) => <button key={label} className={active === label ? "nav-item active" : "nav-item"} onClick={() => setActive(label)}><Icon size={17}/><span>{label}</span>{label === "Overview" && <i/>}</button>)}</nav>
        <div className="sidebar-bottom"><div className="scope-card"><div className="scope-head"><Shield size={15}/><span>ENGAGEMENT SCOPE</span><span className="scope-dot"/></div><p>Operator-confirmed targets</p><small>Only scan systems you own or are authorised to test.</small></div><div className="profile"><div className="avatar">SD</div><div><b>Operator</b><small>Local administrator</small></div><span className="online-dot"/></div></div>
      </aside>
      <main className="main">
        <header className="topbar"><div className="breadcrumbs">NETSCOPE <span>/</span> WORKSPACE <span>/</span> <b>{active.toUpperCase()}</b></div><div className="top-actions"><div className="live-clock"><span/>{clock.toLocaleTimeString("en-GB")} <small>LOCAL</small></div><button className="icon-button" title="Notifications"><Bell size={17}/></button><div className="top-avatar">SD</div></div></header>
        <div className="content">
          {active === "Overview" && <>
            <section className="hero"><div><div className="eyebrow"><span className="eyebrow-line"/> COMMAND CENTRE <span className="eyebrow-tag">BUILD 0.3.0</span></div><h1>See the network.<br/><em>Understand the surface.</em></h1><p className="hero-copy">A unified workspace for reconnaissance, network diagnostics and security testing. Your tools. One operational picture.</p></div><div className="radar-wrap"><div className="radar"><div className="radar-ring ring-a"/><div className="radar-ring ring-b"/><div className="radar-ring ring-c"/><div className="radar-cross cross-h"/><div className="radar-cross cross-v"/><div className={activeScan?"radar-sweep active":"radar-sweep"}/><div className="radar-center"><Crosshair size={19}/></div><span className="radar-point point-a"/><span className="radar-point point-b"/><span className="radar-point point-c"/></div><div className={"radar-label sensor-"+sensorStatus.toLowerCase()}>LOCAL SENSOR <b>{sensorStatus}</b></div></div></section>
            <section className="status-strip"><div className="status-main"><div className={health?"status-pulse good":"status-pulse bad"}/><div><b>{health?"SYSTEM OPERATIONAL":"BACKEND DISCONNECTED"}</b><small>{health?"Rust engine responding normally":error||"Waiting for backend response"}</small></div></div><div className="status-meta"><span>ENGINE <b>{health?"RUST / AXUM":"OFFLINE"}</b></span><span>UPTIME <b>{uptime}</b></span><span>API <b>{health?"CONNECTED":"NO LINK"}</b></span><button onClick={()=>void refresh()} title="Refresh status"><RefreshCw size={15}/></button></div></section>
            <section className="metrics"><div className="metric-card"><div className="metric-top"><span>AVAILABLE TOOLS</span><Boxes size={16}/></div><div className="metric-value">{inventory?String(installed).padStart(2,"0"):"—"}<small> / {inventory?.total??"—"}</small></div><div className="metric-foot"><span className="metric-green"><Check size={12}/> Local inventory</span><span>CLI integrations</span></div></div><div className="metric-card"><div className="metric-top"><span>ACTIVE SCANS</span><Activity size={16}/></div><div className="metric-value">{activeScan?"01":"00"}</div><div className="metric-foot"><span>Execution engine</span><span className="neutral-chip">{activeScan?"RUNNING":"IDLE"}</span></div></div><div className="metric-card"><div className="metric-top"><span>DISCOVERED HOSTS</span><Network size={16}/></div><div className="metric-value">{scan?.hosts.length??(scan?.discovered_ports.length?1:0)}</div><div className="metric-foot"><span>Hosts in latest scan</span><span className="neutral-chip">{scan?"PARSED":"NO DATA"}</span></div></div><div className="metric-card"><div className="metric-top"><span>OPEN PORTS</span><ShieldCheck size={16}/></div><div className="metric-value">{scan?.hosts.reduce((total,host)=>total+host.ports.filter(port=>port.state==="open").length,0)??scan?.discovered_ports.length??0}</div><div className="metric-foot"><span>Open TCP/UDP services</span><span className="neutral-chip">{scan?"PARSED":"NO DATA"}</span></div></div></section>
            <section className="section-heading"><div><div className="section-kicker">INTEGRATION LAYER</div><h2>Scanner inventory</h2><p>Local binaries detected by the Rust backend.</p></div><div className="inventory-count"><span className="count-dot"/>{installed} OF {inventory?.total??9} AVAILABLE</div></section>
            <section className="tool-panel"><div className="tool-toolbar"><div className="tool-tabs"><button className="selected">ALL TOOLS <span>{inventory?.total??9}</span></button><button>INSTALLED <span>{installed}</span></button></div><div className="search-box"><Search size={15}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter integrations..."/><kbd>/</kbd></div></div><div className="tool-grid">{filtered.map(tool=><button className="tool-row" key={tool.id} onClick={()=>openScanner(tool.id)}><div className={"tool-icon "+tool.category.toLowerCase()}>{tool.id==="mtr"?<Network size={18}/>:tool.id==="nmap"||tool.id==="rustscan"?<Radar size={18}/>:tool.id==="nuclei"?<ShieldCheck size={18}/>:<TerminalSquare size={18}/>}</div><div className="tool-info"><b>{tool.name}</b><small>{toolDescriptions[tool.id]??tool.category}</small></div><div className="tool-category">{tool.category}</div><div className={tool.installed?"tool-status installed":"tool-status missing"}><span/>{tool.installed?"DETECTED":"NOT FOUND"}</div><span className="tool-action"><ArrowUpRight size={15}/></span></button>)}</div><div className="panel-footer"><span><CircleDot size={12}/> INVENTORY REFRESHES EVERY 10 SECONDS</span><span>LOCAL TOOL DETECTION</span></div></section>
          </>}
          {active==="Reconnaissance" && renderScannerWorkspace("nmap")}
          {active==="Network" && renderScannerWorkspace("rustscan")}
          {active==="Terminal" && <section className="workbench"><div className="eyebrow"><span className="eyebrow-line"/> EXECUTION MONITOR</div><h1 className="page-title">Live <em>terminal</em></h1><p className="hero-copy">Output from supervised scanner processes. This panel refreshes automatically while scans run.</p><div className="terminal-card"><div className="terminal-head"><span/><span/><span/><b>{scan?`${scan.tool.toUpperCase()} · ${scan.command.display}`:"NETSCOPE :: NO ACTIVE SESSION"}</b><i>{scan?.status??"IDLE"}</i></div>{scan?<><div className="scan-summary"><span>SCAN ID <b>{scan.id}</b></span><span>TOOL <b>{scan.tool.toUpperCase()}</b></span><span>TARGET <b>{scan.target}</b></span><span>STATUS <b>{scan.status.toUpperCase()}</b></span></div><pre className="terminal-output">{scan.output.join("\n")||(scan.status==="running"?"Process started. Waiting for output…":"No output captured.")}{scan.error?"\nERROR: "+scan.error:""}</pre>
            {scan.hosts.length>0 && <div className="parsed-results"><div className="config-title">PARSED HOST & SERVICE RESULTS</div>{scan.hosts.map((host,index)=><div className="parsed-host" key={host.addresses.join("-")+index}><div className="parsed-host-head"><b>{host.hostname??host.addresses.join(", ")??"Unknown host"}</b><span>{host.status??"unknown"}{host.os_guess?" · "+host.os_guess:""}</span></div>{host.ports.length>0?<div className="parsed-ports">{host.ports.map(port=><div className="parsed-port" key={port.protocol+port.port}><b>{port.port}/{port.protocol}</b><span className={port.state==="open"?"port-open":"port-closed"}>{port.state}</span><span>{[port.service,port.product,port.version].filter(Boolean).join(" ")||"Unknown service"}</span></div>)}</div>:<small className="parsed-empty">No port records returned for this host.</small>}</div>)}</div>}
            {scan.discovered_ports.length>0 && <div className="parsed-results"><div className="config-title">RUSTSCAN · DISCOVERED TCP PORTS ({scan.discovered_ports.length})</div><div className="parsed-ports">{scan.discovered_ports.map(port=><div className="parsed-port" key={port}><b>{port}/tcp</b><span className="port-open">open</span><span>TCP listener discovered</span></div>)}</div></div>}
          </>:<div className="empty-preview"><TerminalSquare size={30}/><b>No scan session yet</b><span>Open a scanner workspace, configure a target and confirm execution to start a scan.</span><button className="secondary-button" onClick={()=>setActive("Reconnaissance")}>OPEN NMAP WORKSPACE</button></div>}</div></section>}
          {![ "Overview","Reconnaissance","Network","Terminal" ].includes(active) && <section className="workbench"><div className="eyebrow"><span className="eyebrow-line"/> WORKSPACE MODULE</div><h1 className="page-title">{active}</h1><p className="hero-copy">This scanner workspace is queued for a later integration milestone. Its binary is detected in your local inventory.</p><button className="secondary-button" onClick={()=>setActive("Overview")}>BACK TO OVERVIEW</button></section>}
          <section className="bottom-grid"><div className="bottom-card"><div className="bottom-title"><div><Zap size={16}/><b>QUICK ACCESS</b></div><span>PHASE 04</span></div><div className="quick-actions"><button onClick={()=>setActive("Reconnaissance")}><Radar size={17}/><span><b>Nmap workspace</b><small>Service discovery workflows</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("Network")}><Network size={17}/><span><b>RustScan workspace</b><small>Fast TCP port discovery</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("Terminal")}><TerminalSquare size={17}/><span><b>Command centre</b><small>Inspect process output</small></span><ArrowUpRight size={15}/></button></div></div><div className="bottom-card backend-card"><div className="bottom-title"><div><Wifi size={16}/><b>BACKEND TELEMETRY</b></div><span>{health?"LIVE":"OFFLINE"}</span></div><div className="telemetry-row"><span>Service</span><b>{health?.service??"netscope-backend"}</b></div><div className="telemetry-row"><span>Version</span><b>{health?.version??"—"}</b></div><div className="telemetry-row"><span>Process uptime</span><b>{uptime}</b></div><div className="telemetry-row"><span>Transport</span><b>HTTP · 127.0.0.1:8787</b></div></div></section>
          <footer><span>NETSCOPE <b>0.3.0</b> · LOCAL-FIRST SECURITY TOOLING</span><span><span className="footer-dot"/> ALL SYSTEMS MONITORED LOCALLY</span></footer>
        </div>
      </main>
    </div>
  );
}
