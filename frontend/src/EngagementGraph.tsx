import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./graph2.css";

type GraphNode = { id: string; kind: string; label: string };
type GraphEdge = { from: string; to: string; label: string };
type Point = { x: number; y: number };
type NodeStyle = { color: string; fill: string };
type DragState =
  | { type: "node"; id: string; pointerId: number; offset: Point }
  | { type: "pan"; pointerId: number; start: Point; origin: Point }
  | null;

const NODE_STYLE: Record<string, NodeStyle> = {
  DOMAIN: { color: "#9de477", fill: "#1b3020" },
  "IP ADDRESS": { color: "#75cddd", fill: "#12242a" },
  TECHNOLOGY: { color: "#75cddd", fill: "#12242a" },
  "TCP PORT": { color: "#dfc17a", fill: "#282112" },
  SERVICE: { color: "#b4a6ec", fill: "#1e1a30" },
  "NUCLEI FINDING": { color: "#e69a82", fill: "#2b1916" },
  ASN: { color: "#d69af0", fill: "#281b31" },
  "BGP PREFIX": { color: "#e5a86f", fill: "#302316" },
  "RELATED DOMAIN": { color: "#9de477", fill: "#1b3020" },
};

function initialLayout(nodes: GraphNode[], edges: GraphEdge[]): Record<string, Point> {
  const adjacency = new Map(nodes.map((node) => [node.id, new Set<string>()]));
  edges.forEach((edge) => {
    adjacency.get(edge.from)?.add(edge.to);
    adjacency.get(edge.to)?.add(edge.from);
  });

  const roots = nodes.filter((node) => node.kind === "DOMAIN");
  const ordered: GraphNode[] = [];
  const seen = new Set<string>();
  const queue = [...roots];
  while (queue.length) {
    const node = queue.shift()!;
    if (seen.has(node.id)) continue;
    seen.add(node.id);
    ordered.push(node);
    for (const id of adjacency.get(node.id) ?? []) {
      const next = nodes.find((candidate) => candidate.id === id);
      if (next && !seen.has(id)) queue.push(next);
    }
  }
  nodes.forEach((node) => { if (!seen.has(node.id)) ordered.push(node); });

  const positions: Record<string, Point> = {};
  const count = Math.max(ordered.length, 1);
  ordered.forEach((node, index) => {
    const degree = adjacency.get(node.id)?.size ?? 0;
    const angle = (index / count) * Math.PI * 2 - Math.PI / 2;
    const radius = node.kind === "DOMAIN" ? 0 : 145 + Math.min(degree, 5) * 12 + Math.sqrt(count) * 18;
    positions[node.id] = {
      x: 620 + Math.cos(angle) * radius,
      y: 430 + Math.sin(angle) * radius,
    };
  });

  // A small deterministic spring simulation gives the graph a stable, readable starting topology.
  const ids = ordered.map((node) => node.id);
  const area = Math.max(900, count * 21000);
  const ideal = Math.sqrt(area / Math.max(count, 1));
  for (let iteration = 0; iteration < 180; iteration++) {
    const forces = new Map(ids.map((id) => [id, { x: 0, y: 0 }]));
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const a = positions[ids[i]], b = positions[ids[j]];
        let dx = a.x - b.x, dy = a.y - b.y;
        const distance = Math.max(1, Math.hypot(dx, dy));
        const strength = (ideal * ideal) / distance;
        dx = (dx / distance) * strength;
        dy = (dy / distance) * strength;
        const fa = forces.get(ids[i])!, fb = forces.get(ids[j])!;
        fa.x += dx; fa.y += dy; fb.x -= dx; fb.y -= dy;
      }
    }
    edges.forEach((edge) => {
      const a = positions[edge.from], b = positions[edge.to];
      if (!a || !b) return;
      const dx = b.x - a.x, dy = b.y - a.y;
      const distance = Math.max(1, Math.hypot(dx, dy));
      const strength = (distance - ideal * 0.9) * 0.018;
      const fx = (dx / distance) * strength, fy = (dy / distance) * strength;
      const fa = forces.get(edge.from), fb = forces.get(edge.to);
      if (fa) { fa.x += fx; fa.y += fy; }
      if (fb) { fb.x -= fx; fb.y -= fy; }
    });
    ids.forEach((id) => {
      if (roots.some((root) => root.id === id)) return;
      const force = forces.get(id)!;
      const temperature = 0.12 * (1 - iteration / 220);
      positions[id].x += Math.max(-8, Math.min(8, force.x * temperature));
      positions[id].y += Math.max(-8, Math.min(8, force.y * temperature));
    });
  }
  return positions;
}

export function EngagementGraph({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const [hovered, setHovered] = useState<string | null>(null);
  const [pinned, setPinned] = useState<string[]>([]);
  const [positions, setPositions] = useState<Record<string, Point>>({});
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<Point>({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const viewportRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<DragState>(null);
  const positionsRef = useRef(positions);
  const panRef = useRef(pan);
  const zoomRef = useRef(zoom);
  const movedRef = useRef(false);

  useEffect(() => { positionsRef.current = positions; }, [positions]);
  useEffect(() => { panRef.current = pan; }, [pan]);
  useEffect(() => { zoomRef.current = zoom; }, [zoom]);
  useEffect(() => {
    setPositions((current) => {
      const next = initialLayout(nodes, edges);
      for (const node of nodes) if (current[node.id]) next[node.id] = current[node.id];
      const valid = new Set(nodes.map((node) => node.id));
      return Object.fromEntries(Object.entries(next).filter(([id]) => valid.has(id)));
    });
  }, [nodes, edges]);

  const connected = useMemo(() => {
    const active = new Set<string>([...(hovered ? [hovered] : []), ...pinned]);
    const related = new Set<string>();
    for (const edge of edges) if (active.has(edge.from) || active.has(edge.to)) {
      related.add(edge.from); related.add(edge.to);
    }
    return related;
  }, [edges, hovered, pinned]);
  const selected = pinned.length
    ? nodes.find((node) => node.id === pinned[pinned.length - 1])
    : hovered ? nodes.find((node) => node.id === hovered) : null;
  const selectedLinks = selected ? edges.filter((edge) => edge.from === selected.id || edge.to === selected.id) : [];
  const width = Math.max(1240, ...Object.values(positions).map((point) => point.x + 300));
  const height = Math.max(850, ...Object.values(positions).map((point) => point.y + 180));

  const togglePin = (id: string) => setPinned((current) =>
    current.includes(id) ? current.filter((value) => value !== id) : [...current, id]);

  const toWorld = useCallback((clientX: number, clientY: number): Point => {
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect) return { x: 0, y: 0 };
    const localX = ((clientX - rect.left) / rect.width) * width;
    const localY = ((clientY - rect.top) / rect.height) * height;
    return {
      x: (localX - panRef.current.x) / zoomRef.current,
      y: (localY - panRef.current.y) / zoomRef.current,
    };
  }, [height, width]);

  const startNodeDrag = (event: React.PointerEvent<SVGGElement>, id: string) => {
    if (event.button !== 0) return;
    event.stopPropagation();
    const point = toWorld(event.clientX, event.clientY);
    const current = positionsRef.current[id];
    if (!current) return;
    dragRef.current = { type: "node", id, pointerId: event.pointerId, offset: { x: current.x - point.x, y: current.y - point.y } };
    movedRef.current = false;
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const startPan = (event: React.PointerEvent<SVGSVGElement>) => {
    if (event.button !== 0 || (event.target as Element).closest(".graph-node-svg")) return;
    dragRef.current = { type: "pan", pointerId: event.pointerId, start: { x: event.clientX, y: event.clientY }, origin: panRef.current };
    movedRef.current = false;
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const movePointer = (event: React.PointerEvent<SVGSVGElement | SVGGElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const dx = event.clientX - (drag.type === "pan" ? drag.start.x : event.clientX);
    const dy = event.clientY - (drag.type === "pan" ? drag.start.y : event.clientY);
    if (drag.type === "node") {
      const point = toWorld(event.clientX, event.clientY);
      if (Math.hypot(point.x - (positionsRef.current[drag.id]?.x ?? point.x), point.y - (positionsRef.current[drag.id]?.y ?? point.y)) > 1) movedRef.current = true;
      setPositions((current) => ({ ...current, [drag.id]: { x: point.x + drag.offset.x, y: point.y + drag.offset.y } }));
    } else {
      if (Math.hypot(dx, dy) > 2) movedRef.current = true;
      setPan({ x: drag.origin.x + dx, y: drag.origin.y + dy });
    }
  };

  const endPointer = (event: React.PointerEvent<SVGSVGElement | SVGGElement>) => {
    if (dragRef.current?.pointerId !== event.pointerId) return;
    dragRef.current = null;
    setDragging(false);
  };

  const changeZoom = (factor: number, clientX?: number, clientY?: number) => {
    const next = Math.max(0.35, Math.min(2.5, zoomRef.current * factor));
    const rect = viewportRef.current?.getBoundingClientRect();
    if (rect && clientX !== undefined && clientY !== undefined) {
      const anchorX = clientX - rect.left, anchorY = clientY - rect.top;
      const ratio = next / zoomRef.current;
      setPan((current) => ({ x: anchorX - (anchorX - current.x) * ratio, y: anchorY - (anchorY - current.y) * ratio }));
    }
    setZoom(next);
  };

  const fitView = () => {
    const rect = viewportRef.current?.getBoundingClientRect();
    if (!rect || !nodes.length) { setZoom(1); setPan({ x: 0, y: 0 }); return; }
    const points = Object.values(positionsRef.current);
    if (!points.length) return;
    const minX = Math.min(...points.map((point) => point.x - 100));
    const maxX = Math.max(...points.map((point) => point.x + 100));
    const minY = Math.min(...points.map((point) => point.y - 60));
    const maxY = Math.max(...points.map((point) => point.y + 60));
    const next = Math.max(0.35, Math.min(1.8, Math.min((rect.width - 70) / (maxX - minX), (rect.height - 70) / (maxY - minY))));
    setZoom(next);
    setPan({ x: (rect.width - (maxX - minX) * next) / 2 - minX * next, y: (rect.height - (maxY - minY) * next) / 2 - minY * next });
  };

  useEffect(() => { if (nodes.length) fitView(); }, [nodes.length]);

  const resetLayout = () => {
    setPositions(initialLayout(nodes, edges));
    setPinned([]);
    setHovered(null);
    setZoom(1);
    setPan({ x: 0, y: 0 });
    window.requestAnimationFrame(() => fitView());
  };

  return <div className="interactive-graph-shell">
    <div className="graph-toolbar">
      <span><i className="graph-live-dot"/> LIVE ENTITY TOPOLOGY</span>
      <span>{nodes.length} NODES · {edges.length} LINKS</span>
      <div className="graph-controls">
        <button onClick={() => changeZoom(1.18)} title="Zoom in">+</button>
        <button onClick={() => changeZoom(1 / 1.18)} title="Zoom out">−</button>
        <button onClick={fitView}>FIT VIEW</button>
        <button onClick={resetLayout}>RESET LAYOUT</button>
        <button onClick={() => setPinned([])} disabled={!pinned.length}>CLEAR PINS</button>
      </div>
    </div>
    <div className={`graph-viewport graph-canvas ${dragging ? "is-dragging" : ""}`} ref={viewportRef}>
      <svg ref={svgRef} className="interactive-graph graph-svg-viewport" viewBox={`0 0 ${Math.max(1, viewportRef.current?.clientWidth ?? width)} ${Math.max(1, viewportRef.current?.clientHeight ?? height)}`}
        role="application" aria-label="Draggable and zoomable entity relationship graph"
        onPointerDown={startPan} onPointerMove={movePointer} onPointerUp={endPointer} onPointerCancel={endPointer}
        onWheel={(event) => { event.preventDefault(); changeZoom(event.deltaY < 0 ? 1.1 : 1 / 1.1, event.clientX, event.clientY); }}
        onDoubleClick={(event) => { event.preventDefault(); fitView(); }}>
        <defs>
          <pattern id="graph-grid" width="28" height="28" patternUnits="userSpaceOnUse"><path d="M 28 0 L 0 0 0 28" fill="none" stroke="#26372b" strokeWidth=".55" opacity=".55"/></pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#graph-grid)"/>
        <g transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}>
          <g transform="translate(0 0)">
            {edges.map((edge, index) => {
              const a = positions[edge.from], b = positions[edge.to];
              if (!a || !b) return null;
              const active = connected.has(edge.from) && connected.has(edge.to);
              const dx = b.x - a.x, dy = b.y - a.y;
              const distance = Math.hypot(dx, dy) || 1;
              const nx = -dy / distance * 22, ny = dx / distance * 22;
              const d = `M ${a.x} ${a.y} Q ${(a.x+b.x)/2+nx} ${(a.y+b.y)/2+ny} ${b.x} ${b.y}`;
              return <g key={index} className={active ? "graph-link active" : "graph-link"}>
                <path d={d}/>
                {active && <text x={(a.x+b.x)/2+nx} y={(a.y+b.y)/2+ny-6} textAnchor="middle">{edge.label}</text>}
              </g>;
            })}
            {nodes.map((node) => {
              const pos = positions[node.id], style = NODE_STYLE[node.kind] ?? NODE_STYLE.DOMAIN;
              if (!pos) return null;
              const isActive = connected.has(node.id) || hovered === node.id || pinned.includes(node.id);
              const dim = (Boolean(hovered) || pinned.length > 0) && !isActive;
              return <g key={node.id} transform={`translate(${pos.x-91} ${pos.y-29})`}
                className={`graph-node-svg ${isActive ? "revealed" : ""} ${pinned.includes(node.id) ? "pinned" : ""} ${dim ? "dimmed" : ""}`}
                onPointerDown={(event) => startNodeDrag(event, node.id)}
                onPointerMove={movePointer} onPointerUp={endPointer} onPointerCancel={endPointer}
                onMouseEnter={() => setHovered(node.id)} onMouseLeave={() => setHovered(null)}
                onClick={() => { if (!movedRef.current) togglePin(node.id); }}
                role="button" tabIndex={0}
                onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); togglePin(node.id); } }}>
                <title>{node.kind}: {node.label} · {edges.filter((edge) => edge.from === node.id || edge.to === node.id).length} relationships. Drag to move; click to pin.</title>
                <rect width="182" height="58" rx="7" fill={style.fill} stroke={pinned.includes(node.id) ? "#e8f7d7" : style.color} strokeWidth={pinned.includes(node.id) ? 2 : 1.1}/>
                <circle cx="13" cy="15" r="3.2" fill={style.color}/>
                <text className="graph-node-kind" x="23" y="18">{node.kind}</text>
                <text className="graph-node-label" x="12" y="40">{node.label.length > 25 ? node.label.slice(0,23)+"…" : node.label}</text>
                {pinned.includes(node.id) && <text className="graph-pin-label" x="170" y="15" textAnchor="end">PINNED</text>}
              </g>;
            })}
          </g>
        </g>
      </svg>
    </div>
    <div className="graph-inspector">
      {selected ? <><div className="graph-inspector-heading"><span>SELECTED ENTITY</span><b>{pinned.includes(selected.id) ? "PINNED OPEN" : "HOVER PREVIEW"}</b></div>
        <div className="graph-inspector-main"><div><small>{selected.kind}</small><strong>{selected.label}</strong></div><button onClick={() => togglePin(selected.id)}>{pinned.includes(selected.id) ? "UNPIN ENTITY" : "PIN ENTITY"}</button></div>
        <div className="graph-inspector-links">{selectedLinks.length ? selectedLinks.map((edge, index) => <div key={index}><span>{nodes.find((node) => node.id === (edge.from === selected.id ? edge.to : edge.from))?.label ?? "Related entity"}</span><i>{edge.label}</i></div>) : <small>No linked evidence recorded for this entity yet.</small>}</div>
      </> : <div className="graph-inspector-empty">HOVER OVER A NODE TO REVEAL ITS CONNECTIONS · CLICK TO PIN IT · DRAG TO REPOSITION</div>}
    </div>
    <div className="graph-legend"><span><i className="legend-domain"/> Domain / lookup</span><span><i className="legend-ip"/> Web / technology</span><span><i className="legend-service"/> Ports / services</span><span><i className="legend-vuln"/> Findings</span><span>· · · · Active relationship</span></div>
  </div>;
}
