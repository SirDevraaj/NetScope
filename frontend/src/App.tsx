import { useEffect, useMemo, useState } from "react";
import { EngagementGraph } from "./EngagementGraph";
import "./unified-recon.css";
import "./web-discovery.css";
import {
  Activity, ArrowUpRight, Bell, Boxes, Check, ChevronDown, CircleDot,
  Crosshair, Gauge, Globe2, Layers3, Network, Radar, RefreshCw, Search,
  Shield, ShieldCheck, TerminalSquare, Wifi, Zap, Play, Copy, Route, SearchCode, Workflow, MapPin, Database,
} from "lucide-react";

type Health = { status: string; service: string; version: string; uptime_seconds: number };
type Tool = { id: string; name: string; binary: string; category: string; installed: boolean; path: string | null };
type ToolResponse = { tools: Tool[]; installed: number; total: number };
type NmapConfig = { target: string; ports?: string; profile: "quick" | "standard" | "service"; os_detection: boolean; timing: number };
type RustScanConfig = { target: string; ports?: string; batch_size: number; timeout_ms: number; tries: number };
type MtrConfig = { target: string; cycles: number; interval_seconds: number };
type ReconResult = { input_url: string; hostname: string; records: { record_type: string; answers: string[] }[]; whois: string; warnings: string[] };
type IpIntelResult = { target:string; hostname:string|null; addresses:{ip:string;rdap:unknown;network:Record<string,unknown>;reverse_dns:string[];geolocation:Record<string,unknown>;asns:string[];prefixes:string[];bgp_paths:string[][];warnings:string[]}[];related_domains:string[];certificates:Record<string,unknown>[];warnings:string[] };
type Preview = { executable: string; args: string[]; display: string };
type PortFinding = { port: number; protocol: string; state: string; service: string | null; product: string | null; version: string | null };
type HostFinding = { status: string | null; addresses: string[]; hostname: string | null; os_guess: string | null; ports: PortFinding[] };
type Scan = { id: string; tool: string; target: string; command: Preview; status: string; output: string[]; started_at: number; finished_at: number | null; exit_code: number | null; error: string | null; raw_xml: string | null; hosts: HostFinding[]; discovered_ports: number[] };

const navItems = [
  { label: "Overview", icon: Gauge }, { label: "Engagement", icon: Workflow }, { label: "Unified Recon", icon: SearchCode }, { label: "IP Intelligence", icon: MapPin },
  { label: "Reconnaissance", icon: Radar }, { label: "Network", icon: Network },
  { label: "MTR", icon: Route }, { label: "Web testing", icon: Globe2 },
  { label: "Vulnerabilities", icon: ShieldCheck }, { label: "Terminal", icon: TerminalSquare },
];
const toolDescriptions: Record<string, string> = {
  nmap: "Network discovery & port scanning", mtr: "Route diagnostics & packet loss",
  rustscan: "High-speed port discovery", ffuf: "Web content & parameter discovery",
  feroxbuster: "Recursive content discovery", gobuster: "Directory & DNS enumeration",
  nuclei: "Template-based vulnerability checks", whatweb: "Web technology fingerprinting",
  nikto: "Web server security assessment",
};


/* Interactive graph lives in EngagementGraph.tsx. */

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
  const [mtrCycles, setMtrCycles] = useState(5);
  const [mtrInterval, setMtrInterval] = useState(1);
  const [reconUrl, setReconUrl] = useState("https://example.com");
  const [reconData, setReconData] = useState<ReconResult | null>(null);
  const [reconBusy, setReconBusy] = useState(false);
  const [reconError, setReconError] = useState("");
  const [ipIntelTarget,setIpIntelTarget]=useState("example.com");
  const [ipIntelData,setIpIntelData]=useState<IpIntelResult|null>(null);
  const [ipIntelBusy,setIpIntelBusy]=useState(false);
  const [ipIntelError,setIpIntelError]=useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [copied, setCopied] = useState(false);
  const [engagementUrl, setEngagementUrl] = useState("https://example.com");
  const [engagementConfirmed, setEngagementConfirmed] = useState(false);
  const [selectedEngagementTools, setSelectedEngagementTools] = useState<string[]>(["ipintel", "whatweb", "rustscan", "nmap", "nuclei", "feroxbuster", "ffuf", "gobuster", "nikto", "mtr"]);
  const [engagementRunning, setEngagementRunning] = useState(false);
  const [engagementEvents, setEngagementEvents] = useState<{id:number;team:string;title:string;detail:string;status:"running"|"complete"|"error"}[]>([]);
  const [graphNodes, setGraphNodes] = useState<{id:string;kind:string;label:string}[]>([]);
  const [graphEdges, setGraphEdges] = useState<{from:string;to:string;label:string}[]>([]);
  const scannerTool = active === "Network" ? "rustscan" : active === "MTR" ? "mtr" : ({ FFUF: "ffuf", Feroxbuster: "feroxbuster", Gobuster: "gobuster", Nikto: "nikto" } as Record<string,string>)[active] ?? "nmap";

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
    if (tool === "rustscan") return ({ target, ...(ports.trim() ? { ports: ports.trim() } : {}), batch_size: batchSize, timeout_ms: timeoutMs, tries } satisfies RustScanConfig);
    if (tool === "mtr") return ({ target, cycles: mtrCycles, interval_seconds: mtrInterval } satisfies MtrConfig);
    if (["ffuf", "feroxbuster", "gobuster", "nikto"].includes(tool)) return { target };
    return ({ target, ...(ports.trim() ? { ports: ports.trim() } : {}), profile, os_detection: osDetection, timing } satisfies NmapConfig);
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

  async function runEngagement() {
    if (!engagementConfirmed || engagementRunning) return;
    setEngagementRunning(true);
    setEngagementEvents([]);
    setGraphNodes([]);
    setGraphEdges([]);
    const addEvent = (team:string,title:string,detail:string,status:"running"|"complete"|"error"="running") => {
      const id = Date.now() + Math.floor(Math.random()*10000);
      setEngagementEvents(current => [...current,{id,team,title,detail,status}]);
      return id;
    };
    const updateEvent = (id:number,detail:string,status:"running"|"complete"|"error") =>
      setEngagementEvents(current => current.map(item => item.id===id?{...item,detail,status}:item));
    const request = async (url:string,body:unknown) => {
      const response = await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
      const data = await response.json();
      if(!response.ok) throw new Error(data.error??url+" failed");
      return data;
    };
    const runAdapter = async (tool:string,config:unknown,team:string,title:string) => {
      const preview = await request("/api/"+tool+"/preview",config) as Preview;
      const eventId = addEvent(team,title,"Command prepared: "+preview.display,"running");
      const started = await request("/api/"+tool+"/execute",{config,confirmed:true}) as Scan;
      updateEvent(eventId,"Running · "+started.id+" · "+preview.display,"running");
      for(let attempt=0;attempt<900;attempt++) {
        await new Promise(resolve=>window.setTimeout(resolve,1000));
        const response = await fetch("/api/scans");
        if(!response.ok) continue;
        const data = await response.json() as {scans:Scan[]};
        const current = data.scans.find(item=>item.id===started.id);
        if(!current) continue;
        setScan(current);
        const tail = current.output.slice(-3).join(" · ");
        if(current.status==="running") {
          updateEvent(eventId,tail||("Process running · "+current.id),"running");
          continue;
        }
        if(current.status!=="completed") { const reason=current.error||current.output.slice(-6).join(" · ")||tool+" ended with status "+current.status; updateEvent(eventId,reason,"error"); throw new Error(reason); }
        const output = current.output.slice(-8).join("\n");
        updateEvent(eventId,(output||"Process completed.")+" · exit "+current.exit_code,"complete");
        return current;
      }
      throw new Error(tool+" exceeded the 15-minute engagement stage limit.");
    };

    try {
      const lookupId=addEvent("LOOKUP TEAM","Domain intelligence","Normalising target and collecting DNS + WHOIS records.");
      const recon=await request("/api/recon/resolve",{url:engagementUrl}) as ReconResult;
      const dnsAnswers=recon.records.flatMap(record=>record.answers.map(answer=>({record:record.record_type,answer})));
      const ips=[...new Set(dnsAnswers.filter(item=>item.record==="A"||item.record==="AAAA").map(item=>item.answer.trim().split(/\s+/).at(-1)??"").filter(Boolean))];
      setGraphNodes([{id:"domain:"+recon.hostname,kind:"DOMAIN",label:recon.hostname},...ips.map(ip=>({id:"ip:"+ip,kind:"IP ADDRESS",label:ip}))]);
      setGraphEdges(ips.map(ip=>({from:"domain:"+recon.hostname,to:"ip:"+ip,label:"resolves to"})));
      updateEvent(lookupId,"DNS records: "+dnsAnswers.length+" · resolved addresses: "+ips.length+" · WHOIS characters: "+recon.whois.length,"complete");

      if(selectedEngagementTools.includes("ipintel")) {
        const intelId=addEvent("IP INTELLIGENCE TEAM","Infrastructure attribution","Collecting RDAP, ASN/network, reverse DNS, approximate geolocation and certificate relationships.");
        try {
          const intel=await request("/api/ip-intel/lookup",{target:recon.hostname}) as IpIntelResult;
          const intelNodes=intel.addresses.map(item=>({id:"ip:"+item.ip,kind:"IP ADDRESS",label:item.ip}));
          const asnIds=[...new Set(intel.addresses.flatMap(item=>item.asns))];
          const prefixIds=[...new Set(intel.addresses.flatMap(item=>item.prefixes))];
          const pathIds=[...new Set(intel.addresses.flatMap(item=>item.bgp_paths.flatMap(path=>path)))];
          const asnNodes=asnIds.map(asn=>({id:"asn:"+asn,kind:"ASN",label:"AS"+asn}));
          const prefixNodes=prefixIds.map(prefix=>({id:"prefix:"+prefix,kind:"BGP PREFIX",label:prefix}));
          const pathNodes=pathIds.map(asn=>({id:"asn:"+asn,kind:"ASN",label:"AS"+asn}));
          const related=intel.related_domains.filter(name=>name!==recon.hostname).slice(0,40).map(name=>({id:"domain:"+name,kind:"RELATED DOMAIN",label:name}));
          const allNodes=[...intelNodes,...asnNodes,...prefixNodes,...pathNodes,...related];
          const allEdges=[...intel.addresses.flatMap(item=>[
            {from:"domain:"+recon.hostname,to:"ip:"+item.ip,label:"resolves to"},
            ...item.asns.map(asn=>({from:"ip:"+item.ip,to:"asn:"+asn,label:"origin ASN"})),
            ...item.prefixes.slice(0,40).map(prefix=>({from:"asn:"+(item.asns[0]??"unknown"),to:"prefix:"+prefix,label:"announces prefix"})),
            ...item.bgp_paths.flatMap(path=>path.slice(0,-1).map((asn,index)=>({from:"asn:"+asn,to:"asn:"+path[index+1],label:"observed BGP path"})))
          ]),...related.map(node=>({from:"domain:"+recon.hostname,to:node.id,label:"certificate observed"}))];
          setGraphNodes(current=>{const merged=new Map(current.map(node=>[node.id,node]));allNodes.forEach(node=>merged.set(node.id,node));return [...merged.values()]});
          setGraphEdges(current=>{const merged=new Map(current.map(edge=>[edge.from+"|"+edge.to+"|"+edge.label,edge]));allEdges.forEach(edge=>merged.set(edge.from+"|"+edge.to+"|"+edge.label,edge));return [...merged.values()]});
          updateEvent(intelId,"Enriched "+intel.addresses.length+" IPs · "+asnIds.length+" ASNs · "+prefixIds.length+" announced prefixes · "+intel.addresses.reduce((sum,item)=>sum+item.bgp_paths.length,0)+" BGP paths · "+intel.related_domains.length+" certificate hostnames.","complete");
        } catch(e) { updateEvent(intelId,e instanceof Error?e.message:"IP intelligence lookup failed.","error"); }
      }

      if(selectedEngagementTools.includes("whatweb")) try {
        const webScan=await runAdapter("whatweb",{target:engagementUrl},"WEB TEAM","Web technology fingerprinting · WhatWeb");
        const webText=webScan.output.join(" ");
        const techs=[...new Set((webText.match(/(?:HTTPServer|Country|IP|Title|WordPress|nginx|Apache|PHP|jQuery|Bootstrap|Cloudflare|nginx)\[[^\]]+\]|(?:WordPress|nginx|Apache|PHP|jQuery|Bootstrap|Cloudflare)/gi)??[]))].slice(0,20);
        if(techs.length) {
          setGraphNodes(current=>[...current,...techs.map(label=>({id:"tech:"+label,kind:"TECHNOLOGY",label}))]);
          setGraphEdges(current=>[...current,...techs.map(label=>({from:"domain:"+recon.hostname,to:"tech:"+label,label:"fingerprinted"}))]);
        }

      } catch(e) {
        addEvent("WEB TEAM","WhatWeb unavailable",e instanceof Error?e.message:"Fingerprinting module failed.","error");
      }

      let discovered:number[]=[];
      if(selectedEngagementTools.includes("rustscan")) {
      const rust=await runAdapter("rustscan",{target:recon.hostname,batch_size:512,timeout_ms:1200,tries:1},"NETWORK RECON TEAM","TCP port discovery · RustScan");
      discovered=rust.output.join(" ").match(/-> \[([^\]]*)\]/)?.[1]?.split(",").map(value=>Number(value.trim())).filter(value=>Number.isInteger(value)&&value>0&&value<=65535)??rust.discovered_ports??[];
      if(discovered.length) {
        setGraphNodes(current=>[...current,...discovered.map(port=>({id:"port:"+port,kind:"TCP PORT",label:String(port)}))]);
        setGraphEdges(current=>[...current,...discovered.map(port=>({from:"domain:"+recon.hostname,to:"port:"+port,label:"exposes"}))]);
      }

      }

      if(selectedEngagementTools.includes("nmap")) {
      const nmapConfig={target:recon.hostname,...(discovered.length?{ports:discovered.join(",")}:{ }),profile:"standard",os_detection:false,timing:3};
      const nmap=await runAdapter("nmap",nmapConfig,"SERVICE RECON TEAM","Service identification · Nmap");
      const services=nmap.hosts.flatMap(host=>host.ports.filter(port=>port.state==="open").map(port=>({port:port.port,service:port.service??"unknown",product:port.product??"",version:port.version??""})));
      if(services.length) {
        const serviceNodes=services.map(item=>({id:"service:"+item.port,kind:"SERVICE",label:item.port+"/"+item.service+(item.product?" · "+item.product:"")}));
        setGraphNodes(current=>[...current,...serviceNodes]);
        setGraphEdges(current=>[...current,...services.map(item=>({from:"port:"+item.port,to:"service:"+item.port,label:"identified as"}))]);
      }

      }

      if(selectedEngagementTools.includes("nuclei")) try {
        const nuclei=await runAdapter("nuclei",{target:engagementUrl},"VULNERABILITY TEAM","HTTP misconfiguration and exposure checks · Nuclei");
        const findings=nuclei.output.filter(line=>line.includes("[")&&line.includes("]"));
        if(findings.length) {
          const findingNodes=findings.slice(0,60).map((line,index)=>({id:"finding:nuclei:"+index,kind:"NUCLEI FINDING",label:line.slice(0,180)}));
          setGraphNodes(current=>[...current,...findingNodes]);
          setGraphEdges(current=>[...current,...findingNodes.map(node=>({from:"domain:"+recon.hostname,to:node.id,label:"observed by Nuclei"}))]);
        }
      } catch(e) {
        addEvent("VULNERABILITY TEAM","Nuclei unavailable or failed",e instanceof Error?e.message:"Nuclei checks failed.","error");
      }

      const webDiscovery=[
        ["feroxbuster","WEB CONTENT TEAM","Recursive content discovery · Feroxbuster"],
        ["ffuf","WEB FUZZING TEAM","Web path discovery · FFUF"],
        ["gobuster","WEB ENUMERATION TEAM","Directory discovery · Gobuster"],
        ["nikto","WEB ASSESSMENT TEAM","Web server checks · Nikto"],
      ] as const;
      for(const [tool,team,title] of webDiscovery) {
        if(!selectedEngagementTools.includes(tool)) continue;
        try {
          const result=await runAdapter(tool,{target:engagementUrl},team,title);
          const observations=result.output.filter(line=>line.trim()).slice(-30);
          if(observations.length) {
            const nodes=observations.map((line,index)=>({id:"web:"+tool+":"+index,kind:"WEB OBSERVATION",label:tool+" · "+line.slice(0,150)}));
            setGraphNodes(current=>[...current,...nodes]);
            setGraphEdges(current=>[...current,...nodes.map(node=>({from:"domain:"+recon.hostname,to:node.id,label:"observed by "+tool}))]);
          }
        } catch(e) { addEvent(team,title,e instanceof Error?e.message:tool+" failed.","error"); }
      }
      if(selectedEngagementTools.includes("mtr")) await runAdapter("mtr",{target:recon.hostname,cycles:3,interval_seconds:1},"NETWORK DIAGNOSTICS","Route and latency · MTR");
      addEvent("ANALYSIS TEAM","Correlation complete","Merged DNS, web fingerprint, port and service evidence into the engagement graph.","complete");
    } catch(e) {
      addEvent("ORCHESTRATOR","Investigation paused",e instanceof Error?e.message:"Unexpected engagement error.","error");
    } finally {
      setEngagementRunning(false);
      setEngagementConfirmed(false);
    }
  }

  async function runIpIntel() {
    setIpIntelBusy(true); setIpIntelError(""); setIpIntelData(null);
    try {
      const response=await fetch("/api/ip-intel/lookup",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({target:ipIntelTarget})});
      const data=await response.json();
      if(!response.ok) throw new Error(data.error??"IP intelligence lookup failed");
      setIpIntelData(data as IpIntelResult);
    } catch(e) { setIpIntelError(e instanceof Error?e.message:"IP intelligence lookup failed"); }
    finally { setIpIntelBusy(false); }
  }

  async function runUnifiedRecon() {
    setReconBusy(true); setReconError(""); setReconData(null);
    try {
      const response = await fetch("/api/recon/resolve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: reconUrl }) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error ?? "Reconnaissance lookup failed");
      setReconData(data as ReconResult);
    } catch (e) { setReconError(e instanceof Error ? e.message : "Reconnaissance lookup failed"); }
    finally { setReconBusy(false); }
  }

  function openScanner(tool: string) {
    setActive(tool === "nmap" ? "Reconnaissance" : tool === "rustscan" ? "Network" : tool === "mtr" ? "MTR" : ({ ffuf: "FFUF", feroxbuster: "Feroxbuster", gobuster: "Gobuster", nikto: "Nikto" } as Record<string,string>)[tool] ?? "Overview");
    setTarget(["ffuf", "feroxbuster", "gobuster", "nikto"].includes(tool) ? "https://example.com" : "scanme.nmap.org");
    setPorts(""); setPreview(null); setPreviewError(""); setConfirmed(false);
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


  const renderWebWorkspace = (tool: "ffuf" | "feroxbuster" | "gobuster" | "nikto") => {
    const details = {
      ffuf: { title: "FFUF", subtitle: "Fast web fuzzer", description: "Discover common web paths using a small bundled wordlist. NetScope caps the request rate and runtime.", note: "15 requests/second · 10 workers · 3-minute maximum." },
      feroxbuster: { title: "Feroxbuster", subtitle: "Recursive content discovery", description: "Discover web content with bounded recursion, a small bundled wordlist and a conservative worker profile.", note: "15 requests/second · 5 workers · 3-minute maximum." },
      gobuster: { title: "Gobuster", subtitle: "Directory enumeration", description: "Enumerate common directories and files using a small bundled wordlist and request delay.", note: "5 workers · 100 ms delay · 10-second request timeout." },
      nikto: { title: "Nikto", subtitle: "Web server assessment", description: "Run a time-bounded web server configuration and exposure assessment. Potential findings require manual validation.", note: "Three-minute hard cap · selected test families exclude DoS checks." },
    }[tool];
    return <section className="workbench">
      <div className="eyebrow"><span className="eyebrow-line"/> WEB APPLICATION TESTING <span className="eyebrow-tag">{tool.toUpperCase()} ADAPTER</span></div>
      <h1 className="page-title">{details.title} <em>{details.subtitle}</em></h1>
      <p className="hero-copy">{details.description}</p>
      <div className="config-grid">
        <div className="config-card">
          <div className="config-title"><Globe2 size={16}/> WEB TARGET</div>
          <label>HTTP(S) URL</label>
          <input className="field" value={target} onChange={e=>setTarget(e.target.value)} placeholder="https://app.example.com"/>
          <div className="scope-warning"><Shield size={15}/><span>Only test applications you own or are explicitly authorised to assess. This adapter uses fixed arguments, no shell execution, and a bounded profile.</span></div>
          <div className="web-profile-note"><b>ACTIVE PROFILE</b><span>{details.note}</span>{tool!=="nikto"&&<small>Wordlist: NetScope bundled web-small.txt (44 common paths).</small>}</div>
          <button className="primary-button" onClick={()=>void requestPreview()}><TerminalSquare size={16}/> GENERATE COMMAND PREVIEW</button>
          {previewError&&<div className="error-message">{previewError}</div>}
        </div>
        <div className="preview-card">
          <div className="config-title"><TerminalSquare size={16}/> COMMAND PREVIEW <span className="preview-mode">NO EXECUTION</span></div>
          {preview?<><p className="preview-caption">Review the exact argument vector generated by the Rust backend.</p><pre className="command-block"><span className="prompt">$ </span>{preview.display}</pre>
            <div className="preview-actions"><button className="secondary-button" onClick={()=>void copyCommand()}><Copy size={14}/>{copied?"COPIED":"COPY COMMAND"}</button><button className="secondary-button" onClick={()=>{setPreview(null);setConfirmed(false)}}>RESET</button></div>
            <label className="confirm-check"><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/><span>I confirm this application is within my authorised testing scope.</span></label>
            <button className="execute-button" disabled={!confirmed||scanBusy} onClick={()=>void executeScan()}><Play size={15}/>{scanBusy?"STARTING…":"CONFIRM & EXECUTE"}</button>
          </>:<div className="empty-preview"><Globe2 size={30}/><b>Awaiting web target</b><span>Enter an HTTP(S) URL and generate a preview. Nothing executes until you confirm.</span></div>}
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
        <nav>{navItems.map(({label, icon: Icon}) => <button key={label} className={active === label ? "nav-item active" : "nav-item"} onClick={() => setActive(label === "Web testing" ? "FFUF" : label)}><Icon size={17}/><span>{label}</span>{label === "Overview" && <i/>}</button>)}</nav>
        <div className="sidebar-bottom"><div className="scope-card"><div className="scope-head"><Shield size={15}/><span>ENGAGEMENT SCOPE</span><span className="scope-dot"/></div><p>Operator-confirmed targets</p><small>Only scan systems you own or are authorised to test.</small></div><div className="profile"><div className="avatar">SD</div><div><b>Operator</b><small>Local administrator</small></div><span className="online-dot"/></div></div>
      </aside>
      <main className="main">
        <header className="topbar"><div className="breadcrumbs">NETSCOPE <span>/</span> WORKSPACE <span>/</span> <b>{active.toUpperCase()}</b></div><div className="top-actions"><div className="live-clock"><span/>{clock.toLocaleTimeString("en-GB")} <small>LOCAL</small></div><button className="icon-button" title="Notifications"><Bell size={17}/></button><div className="top-avatar">SD</div></div></header>
        <div className="content">
          {active === "Engagement" && <section className="workbench engagement-page">
            <div className="eyebrow"><span className="eyebrow-line"/> INVESTIGATION ORCHESTRATOR <span className="eyebrow-tag">UNIFIED PIPELINE</span></div>
            <h1 className="page-title">New <em>engagement</em></h1>
            <p className="hero-copy">One target. Coordinated lookup, web fingerprinting, network discovery and service identification. Every completed stage adds evidence to the same investigation.</p>
            <div className="engagement-intake">
              <div className="config-title"><Globe2 size={16}/> PRIMARY TARGET</div>
              <div className="recon-input-row"><input className="field" value={engagementUrl} onChange={e=>setEngagementUrl(e.target.value)} placeholder="https://target.example"/><button className="primary-button" disabled={engagementRunning||!engagementConfirmed} onClick={()=>void runEngagement()}><Play size={15}/>{engagementRunning?"INVESTIGATION RUNNING":"START INVESTIGATION"}</button></div>
              <div className="engagement-consent"><label className="confirm-check"><input type="checkbox" checked={engagementConfirmed} disabled={engagementRunning} onChange={e=>setEngagementConfirmed(e.target.checked)}/><span>I own this target or have explicit authorisation for the active tests in this engagement.</span></label></div>
              <div className="engagement-stages"><span>01 · DNS + WHOIS</span>{selectedEngagementTools.map((tool,index)=><span key={tool}>{String(index+2).padStart(2,"0")} · {tool.toUpperCase()}</span>)}</div>
              <small className="recon-note">Passive lookup runs first. Active stages execute sequentially under this engagement-level authorisation. Each tool uses a fixed, bounded profile; no arbitrary shell commands or automatic exploit actions.</small>
            </div>
            <div className="engagement-layout">
              <div className="engagement-results">
                <div className="config-title"><Activity size={16}/> LIVE INVESTIGATION FEED <span className="preview-mode">{engagementRunning?"UPDATING":"LIVE"}</span></div>
                {engagementEvents.length===0?<div className="empty-preview"><Workflow size={30}/><b>Awaiting engagement</b><span>Submit one target to populate this feed as each team contributes findings.</span></div>:engagementEvents.map((event,index)=><div className="engagement-event" key={event.id}><div className={"event-marker "+event.status}>{event.status==="complete"?<Check size={13}/>:event.status==="error"?<CircleDot size={13}/>:<Activity size={13}/>}</div><div className="event-body"><div className="event-meta">{event.team} <span>STAGE {String(index+1).padStart(2,"0")}</span></div><b>{event.title}</b><pre>{event.detail}</pre></div><span className={"event-status "+event.status}>{event.status}</span></div>)}
              </div>
              <div className="engagement-graph">
                <div className="tool-selector-head"><div className="config-title"><Boxes size={16}/> AUTOMATED TOOL SELECTION <span className="preview-mode">{selectedEngagementTools.length} ENABLED</span></div><div className="tool-selector-actions"><button onClick={()=>setSelectedEngagementTools(["ipintel","whatweb","rustscan","nmap","nuclei","feroxbuster","ffuf","gobuster","nikto","mtr"])} disabled={engagementRunning}>SELECT ALL</button><button onClick={()=>setSelectedEngagementTools([])} disabled={engagementRunning}>CLEAR ALL</button></div></div>
                <div className="engagement-tool-grid">{[
                  ["ipintel","IP Intelligence","RDAP · ASN · PTR · CT correlation"],["whatweb","WhatWeb","Technology fingerprinting"],["rustscan","RustScan","TCP port discovery"],["nmap","Nmap","Service identification"],["nuclei","Nuclei","Bounded HTTP checks"],["feroxbuster","Feroxbuster","Recursive content discovery"],["ffuf","FFUF","Web path discovery"],["gobuster","Gobuster","Directory enumeration"],["nikto","Nikto","Web server assessment"],["mtr","MTR","Route and latency diagnostics"],
                ].map(([id,name,description])=><label className="engagement-tool-option" key={id}><input type="checkbox" checked={selectedEngagementTools.includes(id)} disabled={engagementRunning} onChange={event=>setSelectedEngagementTools(current=>event.target.checked?[...current,id]:current.filter(tool=>tool!==id))}/><span><b>{name}</b><small>{description}</small></span><i>{selectedEngagementTools.includes(id)?"AUTO":"OFF"}</i></label>)}</div>
                <div className="tool-selector-note">DNS + WHOIS runs as the baseline lookup. Selected tools run automatically in sequence with their bounded profiles after you confirm scope.</div>
                <div className="config-title graph-title"><Network size={16}/> CROSS-TOOL FINDINGS MAP <span className="preview-mode">{graphNodes.length} ENTITIES</span></div>
                {graphNodes.length===0?<div className="empty-preview"><Network size={28}/><b>No evidence yet</b><span>Run an engagement to build a linked entity graph. Hover to reveal relationships; click to pin an entity open.</span></div>:<EngagementGraph nodes={graphNodes} edges={graphEdges}/>}
              </div>
            </div>
          </section>}
          {active === "IP Intelligence" && <section className="workbench ip-intel-page">
            <div className="eyebrow"><span className="eyebrow-line"/> INFRASTRUCTURE ATTRIBUTION <span className="eyebrow-tag">PASSIVE INTELLIGENCE</span></div>
            <h1 className="page-title">IP <em>intelligence</em></h1>
            <p className="hero-copy">Resolve a hostname or inspect an IP. Correlate registration, ASN/network announcements, reverse DNS, approximate geolocation and public certificate records.</p>
            <div className="ip-intel-intake"><div className="config-title"><Crosshair size={16}/> HOSTNAME OR IP ADDRESS</div><div className="recon-input-row"><input className="field" value={ipIntelTarget} onChange={e=>setIpIntelTarget(e.target.value)} onKeyDown={e=>{if(e.key==="Enter")void runIpIntel()}} placeholder="example.com or 1.1.1.1"/><button className="primary-button" disabled={ipIntelBusy||!ipIntelTarget.trim()} onClick={()=>void runIpIntel()}><SearchCode size={15}/>{ipIntelBusy?"COLLECTING INTELLIGENCE…":"RUN IP INTELLIGENCE"}</button></div><small className="recon-note">Public IP enrichment contacts RDAP, RIPEstat and IP-API. Certificate Transparency queries crt.sh for hostnames. Private/local addresses are not sent to public enrichment services. Geolocation is approximate infrastructure metadata, not a person's location.</small>{ipIntelError&&<div className="error-message">{ipIntelError}</div>}</div>
            {ipIntelData&&<>
              <div className="ip-intel-summary"><div><span className="section-kicker">INVESTIGATED TARGET</span><h2>{ipIntelData.hostname??ipIntelData.target}</h2><small>{ipIntelData.addresses.length} address records · {ipIntelData.related_domains.length} certificate names · {ipIntelData.certificates.length} certificate records</small></div><span className="neutral-chip">PASSIVE LOOKUP</span></div>
              <div className="ip-intel-card"><div className="config-title"><Network size={16}/> ASN · PREFIX · BGP RELATIONSHIP MAP</div><div className="ip-intel-subgrid"><div><b>ORIGIN ASNs</b>{[...new Set(ipIntelData.addresses.flatMap(item=>item.asns))].map(asn=><code key={asn}>AS{asn}</code>)}</div><div><b>ANNOUNCED PREFIXES</b>{[...new Set(ipIntelData.addresses.flatMap(item=>item.prefixes))].slice(0,60).map(prefix=><code key={prefix}>{prefix}</code>)}</div><div><b>OBSERVED BGP AS PATHS</b>{ipIntelData.addresses.flatMap(item=>item.bgp_paths).slice(0,24).map((path,index)=><code key={index}>{path.map(asn=>"AS"+asn).join(" → ")}</code>)}</div></div></div>
              {ipIntelData.addresses.length===0?<div className="scope-warning"><Database size={15}/><span>No public IP addresses were enriched. Check DNS resolution and try again.</span></div>:ipIntelData.addresses.map(address=><article className="ip-intel-card" key={address.ip}>
                <div className="ip-intel-card-head"><div><span className="section-kicker">IP ADDRESS</span><h3>{address.ip}</h3></div><span className="neutral-chip">NETWORK PROFILE</span></div>
                <div className="ip-intel-facts">{[["COUNTRY",address.geolocation?.country],["REGION / CITY",[address.geolocation?.regionName,address.geolocation?.city].filter(Boolean).join(" · ")],["ISP",address.geolocation?.isp],["ORGANISATION",address.geolocation?.org],["ASN",address.geolocation?.as],["COORDINATES",address.geolocation?.lat!=null?[address.geolocation.lat,address.geolocation.lon].join(", "):null],["TIME ZONE",address.geolocation?.timezone]].filter(([,value])=>value!=null&&value!=="").map(([label,value])=><div key={String(label)}><small>{String(label)}</small><b>{String(value)}</b></div>)}</div>
                <div className="ip-intel-subgrid"><div><b>REVERSE DNS</b>{address.reverse_dns.length?address.reverse_dns.map(name=><code key={name}>{name}</code>):<small>No PTR records returned.</small>}</div><div><b>RIPESTAT · NETWORK / ASN</b><pre>{JSON.stringify(address.network,null,2)??"No network data"}</pre></div><div><b>RDAP · REGISTRATION</b><pre>{JSON.stringify(address.rdap,null,2)??"No RDAP data"}</pre></div></div>
                {address.warnings.map((warning,index)=><div className="ip-intel-warning" key={index}>{warning}</div>)}
              </article>)}
              <div className="ip-intel-card"><div className="config-title"><Globe2 size={16}/> CERTIFICATE TRANSPARENCY · RELATED HOSTNAMES</div><div className="related-domain-list">{ipIntelData.related_domains.length?ipIntelData.related_domains.map(name=><code key={name}>{name}</code>):<small>No certificate hostnames returned.</small>}</div><div className="config-title ip-cert-heading">CERTIFICATE RECORDS</div>{ipIntelData.certificates.map((cert,index)=><div className="ip-cert-row" key={String(cert.id??index)}><b>{String(cert.common_name??"Certificate")}</b><small>{String(cert.issuer??"Issuer unavailable")}</small><small>{String(cert.not_before??"")} → {String(cert.not_after??"")}</small></div>)}</div>
              {ipIntelData.warnings.map((warning,index)=><div className="scope-warning" key={index}><Shield size={15}/><span>{warning}</span></div>)}
            </>}
          </section>}
          {active === "Overview" && <>
            <section className="hero"><div><div className="eyebrow"><span className="eyebrow-line"/> COMMAND CENTRE <span className="eyebrow-tag">BUILD 0.3.0</span></div><h1>See the network.<br/><em>Understand the surface.</em></h1><p className="hero-copy">A unified workspace for reconnaissance, network diagnostics and security testing. Your tools. One operational picture.</p></div><div className="radar-wrap"><div className="radar"><div className="radar-ring ring-a"/><div className="radar-ring ring-b"/><div className="radar-ring ring-c"/><div className="radar-cross cross-h"/><div className="radar-cross cross-v"/><div className={activeScan?"radar-sweep active":"radar-sweep"}/><div className="radar-center"><Crosshair size={19}/></div><span className="radar-point point-a"/><span className="radar-point point-b"/><span className="radar-point point-c"/></div><div className={"radar-label sensor-"+sensorStatus.toLowerCase()}>LOCAL SENSOR <b>{sensorStatus}</b></div></div></section>
            <section className="status-strip"><div className="status-main"><div className={health?"status-pulse good":"status-pulse bad"}/><div><b>{health?"SYSTEM OPERATIONAL":"BACKEND DISCONNECTED"}</b><small>{health?"Rust engine responding normally":error||"Waiting for backend response"}</small></div></div><div className="status-meta"><span>ENGINE <b>{health?"RUST / AXUM":"OFFLINE"}</b></span><span>UPTIME <b>{uptime}</b></span><span>API <b>{health?"CONNECTED":"NO LINK"}</b></span><button onClick={()=>void refresh()} title="Refresh status"><RefreshCw size={15}/></button></div></section>
            <section className="metrics"><div className="metric-card"><div className="metric-top"><span>AVAILABLE TOOLS</span><Boxes size={16}/></div><div className="metric-value">{inventory?String(installed).padStart(2,"0"):"—"}<small> / {inventory?.total??"—"}</small></div><div className="metric-foot"><span className="metric-green"><Check size={12}/> Local inventory</span><span>CLI integrations</span></div></div><div className="metric-card"><div className="metric-top"><span>ACTIVE SCANS</span><Activity size={16}/></div><div className="metric-value">{activeScan?"01":"00"}</div><div className="metric-foot"><span>Execution engine</span><span className="neutral-chip">{activeScan?"RUNNING":"IDLE"}</span></div></div><div className="metric-card"><div className="metric-top"><span>DISCOVERED HOSTS</span><Network size={16}/></div><div className="metric-value">{scan?.hosts.length??(scan?.discovered_ports.length?1:0)}</div><div className="metric-foot"><span>Hosts in latest scan</span><span className="neutral-chip">{scan?"PARSED":"NO DATA"}</span></div></div><div className="metric-card"><div className="metric-top"><span>OPEN PORTS</span><ShieldCheck size={16}/></div><div className="metric-value">{scan?.hosts.reduce((total,host)=>total+host.ports.filter(port=>port.state==="open").length,0)??scan?.discovered_ports.length??0}</div><div className="metric-foot"><span>Open TCP/UDP services</span><span className="neutral-chip">{scan?"PARSED":"NO DATA"}</span></div></div></section>
            <section className="section-heading"><div><div className="section-kicker">INTEGRATION LAYER</div><h2>Scanner inventory</h2><p>Local binaries detected by the Rust backend.</p></div><div className="inventory-count"><span className="count-dot"/>{installed} OF {inventory?.total??9} AVAILABLE</div></section>
            <section className="tool-panel"><div className="tool-toolbar"><div className="tool-tabs"><button className="selected">ALL TOOLS <span>{inventory?.total??9}</span></button><button>INSTALLED <span>{installed}</span></button></div><div className="search-box"><Search size={15}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter integrations..."/><kbd>/</kbd></div></div><div className="tool-grid">{filtered.map(tool=><button className="tool-row" key={tool.id} onClick={()=>openScanner(tool.id)}><div className={"tool-icon "+tool.category.toLowerCase()}>{tool.id==="mtr"?<Network size={18}/>:tool.id==="nmap"||tool.id==="rustscan"?<Radar size={18}/>:tool.id==="nuclei"?<ShieldCheck size={18}/>:<TerminalSquare size={18}/>}</div><div className="tool-info"><b>{tool.name}</b><small>{toolDescriptions[tool.id]??tool.category}</small></div><div className="tool-category">{tool.category}</div><div className={tool.installed?"tool-status installed":"tool-status missing"}><span/>{tool.installed?"DETECTED":"NOT FOUND"}</div><span className="tool-action"><ArrowUpRight size={15}/></span></button>)}</div><div className="panel-footer"><span><CircleDot size={12}/> INVENTORY REFRESHES EVERY 10 SECONDS</span><span>LOCAL TOOL DETECTION</span></div></section>
          </>}
          {active === "Unified Recon" && <section className="workbench">
            <div className="eyebrow"><span className="eyebrow-line"/> ENGAGEMENT INTELLIGENCE <span className="eyebrow-tag">PASSIVE LOOKUPS</span></div>
            <h1 className="page-title">Unified <em>recon</em></h1>
            <p className="hero-copy">Start with one URL. NetScope extracts the hostname, queries DNS records and retrieves WHOIS registration data into one intelligence view.</p>
            <div className="recon-intake"><div className="config-title"><Globe2 size={16}/> TARGET INTAKE</div><div className="recon-input-row"><input className="field" value={reconUrl} onChange={e=>setReconUrl(e.target.value)} onKeyDown={e=>{if(e.key==="Enter")void runUnifiedRecon()}} placeholder="https://example.com"/><button className="primary-button" disabled={reconBusy} onClick={()=>void runUnifiedRecon()}><SearchCode size={15}/>{reconBusy?"RESOLVING…":"RESOLVE TARGET"}</button></div><small className="recon-note">Passive DNS and registration queries only. This stage does not launch port scans or web probes.</small>{reconError&&<div className="error-message">{reconError}</div>}</div>
            {reconData && <><div className="recon-target-card"><div><span className="section-kicker">NORMALISED TARGET</span><h2>{reconData.hostname}</h2><small>{reconData.input_url}</small></div><span className="neutral-chip">DNS LOOKUP COMPLETE</span></div>
              <div className="dns-grid">{reconData.records.map(record=><div className="dns-card" key={record.record_type}><div className="dns-type">{record.record_type} RECORDS</div>{record.answers.length?record.answers.map((answer,index)=><pre key={index}>{answer}</pre>):<small className="parsed-empty">No answer returned</small>}</div>)}</div>
              <div className="config-card whois-card"><div className="config-title"><Globe2 size={16}/> WHOIS REGISTRATION DATA</div><pre className="whois-output">{reconData.whois||"No WHOIS data returned."}</pre></div>
              {reconData.warnings.length>0&&<div className="scope-warning"><Shield size={15}/><span>{reconData.warnings.join(" ")}</span></div>}
              <div className="recon-next"><b>Next: Active assessment</b><span>Use the resolved hostname as the starting target for MTR, RustScan or Nmap after confirming your engagement scope.</span><button className="secondary-button" onClick={()=>{setTarget(reconData.hostname);setActive("Network")}}>OPEN RUSTSCAN WORKSPACE <ArrowUpRight size={14}/></button></div>
            </>}
          </section>}
          {active === "FFUF" && renderWebWorkspace("ffuf")}
          {active === "Feroxbuster" && renderWebWorkspace("feroxbuster")}
          {active === "Gobuster" && renderWebWorkspace("gobuster")}
          {active === "Nikto" && renderWebWorkspace("nikto")}
          {active === "MTR" && <section className="workbench">
            <div className="eyebrow"><span className="eyebrow-line"/> NETWORK DIAGNOSTICS <span className="eyebrow-tag">MTR ADAPTER</span></div>
            <h1 className="page-title">Route <em>analysis</em></h1>
            <p className="hero-copy">Measure hop-by-hop latency, packet loss and route stability with MTR's report mode.</p>
            <div className="config-grid"><div className="config-card"><div className="config-title"><Route size={16}/> ROUTE CONFIGURATION</div>
              <label>Target hostname / IP</label><input className="field" value={target} onChange={e=>setTarget(e.target.value)} placeholder="example.com"/>
              <div className="field-row"><div><label>Report cycles</label><select className="field" value={mtrCycles} onChange={e=>setMtrCycles(Number(e.target.value))}>{[3,5,10,15,20].map(n=><option key={n} value={n}>{n} cycles</option>)}</select></div><div><label>Interval</label><select className="field" value={mtrInterval} onChange={e=>setMtrInterval(Number(e.target.value))}><option value={1}>1 second</option><option value={2}>2 seconds</option><option value={5}>5 seconds</option><option value={10}>10 seconds</option></select></div></div>
              <div className="scope-warning"><Shield size={15}/><span>MTR sends network probes to the selected target. Run only against systems and networks within your authorised scope.</span></div>
              <button className="primary-button" onClick={()=>void requestPreview()}><TerminalSquare size={16}/> GENERATE COMMAND PREVIEW</button>{previewError&&<div className="error-message">{previewError}</div>}
            </div><div className="preview-card"><div className="config-title"><TerminalSquare size={16}/> COMMAND PREVIEW <span className="preview-mode">NO EXECUTION</span></div>{preview?<><pre className="command-block"><span className="prompt">$ </span>{preview.display}</pre><div className="preview-actions"><button className="secondary-button" onClick={()=>void copyCommand()}><Copy size={14}/>{copied?"COPIED":"COPY COMMAND"}</button></div><label className="confirm-check"><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/><span>I confirm this target is within my authorised testing scope.</span></label><button className="execute-button" disabled={!confirmed||scanBusy} onClick={()=>void executeScan()}><Play size={15}/>{scanBusy?"STARTING…":"CONFIRM & EXECUTE MTR"}</button></>:<div className="empty-preview"><Route size={30}/><b>Awaiting route configuration</b><span>Configure the target and report settings to preview the MTR command.</span></div>}</div></div>
          </section>}
          {active==="Reconnaissance" && renderScannerWorkspace("nmap")}
          {active==="Network" && renderScannerWorkspace("rustscan")}
          {active==="Terminal" && <section className="workbench"><div className="eyebrow"><span className="eyebrow-line"/> EXECUTION MONITOR</div><h1 className="page-title">Live <em>terminal</em></h1><p className="hero-copy">Output from supervised scanner processes. This panel refreshes automatically while scans run.</p><div className="terminal-card"><div className="terminal-head"><span/><span/><span/><b>{scan?`${scan.tool.toUpperCase()} · ${scan.command.display}`:"NETSCOPE :: NO ACTIVE SESSION"}</b><i>{scan?.status??"IDLE"}</i></div>{scan?<><div className="scan-summary"><span>SCAN ID <b>{scan.id}</b></span><span>TOOL <b>{scan.tool.toUpperCase()}</b></span><span>TARGET <b>{scan.target}</b></span><span>STATUS <b>{scan.status.toUpperCase()}</b></span></div><pre className="terminal-output">{scan.output.join("\n")||(scan.status==="running"?"Process started. Waiting for output…":"No output captured.")}{scan.error?"\nERROR: "+scan.error:""}</pre>
            {scan.hosts.length>0 && <div className="parsed-results"><div className="config-title">PARSED HOST & SERVICE RESULTS</div>{scan.hosts.map((host,index)=><div className="parsed-host" key={host.addresses.join("-")+index}><div className="parsed-host-head"><b>{host.hostname??host.addresses.join(", ")??"Unknown host"}</b><span>{host.status??"unknown"}{host.os_guess?" · "+host.os_guess:""}</span></div>{host.ports.length>0?<div className="parsed-ports">{host.ports.map(port=><div className="parsed-port" key={port.protocol+port.port}><b>{port.port}/{port.protocol}</b><span className={port.state==="open"?"port-open":"port-closed"}>{port.state}</span><span>{[port.service,port.product,port.version].filter(Boolean).join(" ")||"Unknown service"}</span></div>)}</div>:<small className="parsed-empty">No port records returned for this host.</small>}</div>)}</div>}
            {scan.discovered_ports.length>0 && <div className="parsed-results"><div className="config-title">RUSTSCAN · DISCOVERED TCP PORTS ({scan.discovered_ports.length})</div><div className="parsed-ports">{scan.discovered_ports.map(port=><div className="parsed-port" key={port}><b>{port}/tcp</b><span className="port-open">open</span><span>TCP listener discovered</span></div>)}</div></div>}
          </>:<div className="empty-preview"><TerminalSquare size={30}/><b>No scan session yet</b><span>Open a scanner workspace, configure a target and confirm execution to start a scan.</span><button className="secondary-button" onClick={()=>setActive("Reconnaissance")}>OPEN NMAP WORKSPACE</button></div>}</div></section>}
          {![ "Overview","Engagement","Unified Recon","IP Intelligence","Reconnaissance","Network","MTR","Terminal","FFUF","Feroxbuster","Gobuster","Nikto" ].includes(active) && <section className="workbench"><div className="eyebrow"><span className="eyebrow-line"/> WORKSPACE MODULE</div><h1 className="page-title">{active}</h1><p className="hero-copy">This scanner workspace is queued for a later integration milestone. Its binary is detected in your local inventory.</p><button className="secondary-button" onClick={()=>setActive("Overview")}>BACK TO OVERVIEW</button></section>}
          <section className="bottom-grid"><div className="bottom-card"><div className="bottom-title"><div><Zap size={16}/><b>QUICK ACCESS</b></div><span>PHASE 04</span></div><div className="quick-actions"><button onClick={()=>setActive("Engagement")}><Workflow size={17}/><span><b>New engagement</b><small>One target · unified result graph</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("Reconnaissance")}><Radar size={17}/><span><b>Nmap workspace</b><small>Service discovery workflows</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("Network")}><Network size={17}/><span><b>RustScan workspace</b><small>Fast TCP port discovery</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("MTR")}><Route size={17}/><span><b>MTR diagnostics</b><small>Route, latency and packet loss</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("Unified Recon")}><SearchCode size={17}/><span><b>Unified Recon</b><small>DNS and WHOIS intelligence</small></span><ArrowUpRight size={15}/></button><button onClick={()=>setActive("Terminal")}><TerminalSquare size={17}/><span><b>Command centre</b><small>Inspect process output</small></span><ArrowUpRight size={15}/></button></div></div><div className="bottom-card backend-card"><div className="bottom-title"><div><Wifi size={16}/><b>BACKEND TELEMETRY</b></div><span>{health?"LIVE":"OFFLINE"}</span></div><div className="telemetry-row"><span>Service</span><b>{health?.service??"netscope-backend"}</b></div><div className="telemetry-row"><span>Version</span><b>{health?.version??"—"}</b></div><div className="telemetry-row"><span>Process uptime</span><b>{uptime}</b></div><div className="telemetry-row"><span>Transport</span><b>HTTP · 127.0.0.1:8787</b></div></div></section>
          <footer><span>NETSCOPE <b>0.3.0</b> · LOCAL-FIRST SECURITY TOOLING</span><span><span className="footer-dot"/> ALL SYSTEMS MONITORED LOCALLY</span></footer>
        </div>
      </main>
    </div>
  );
}
