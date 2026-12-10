import { useMemo, useState } from "react";
import { errText, LldpReport, net, SnapshotView, Switch } from "../api";
import { useTrust } from "./TrustDialog";

interface Node {
  id: string;
  sw?: Switch;
  level: number;
  x: number;
  y: number;
  parent?: string;
}

interface Edge {
  a: string;
  b: string;
  links: number;
  up: boolean;
}

const FGT = "__fgt__";
const NODE_W = 150;
const NODE_H = 56;
const GAP_X = 24;
const GAP_Y = 70;

const UNKNOWN = "?";

function buildGraph(switches: Switch[], lldp: LldpReport | null) {
  const byKey = new Map<string, Switch>();
  for (const s of switches) {
    byKey.set(s.id, s);
    byKey.set(s.serial, s);
  }
  const edges = new Map<string, Edge>();
  const addEdge = (a: string, b: string, up: boolean) => {
    const k = [a, b].sort().join("|");
    const e = edges.get(k);
    if (e) {
      e.links++;
      e.up = e.up || up;
    } else edges.set(k, { a, b, links: 1, up });
  };
  for (const s of switches) {
    let toFgt = false;
    for (const p of s.ports) {
      if (!p.peer_device) continue;
      if (p.peer_is_fortigate) {
        addEdge(FGT, s.id, p.link_up !== false);
        toFgt = true;
      } else {
        const peer = byKey.get(p.peer_device);
        if (peer && peer.id !== s.id) addEdge(s.id, peer.id, p.link_up !== false);
      }
    }
    if (!toFgt && s.uplink_to && !s.ports.some((p) => p.peer_device && !p.peer_is_fortigate)) addEdge(FGT, s.id, s.online !== false);
  }
  // Each ISL is reported from both ends: halve the link counts.
  for (const e of edges.values()) if (e.a !== FGT && e.b !== FGT) e.links = Math.max(1, Math.round(e.links / 2));

  // LLDP: add links FortiOS did not report, and draw unknown neighbours.
  const unknownIds: string[] = [];
  if (lldp) {
    const has = (a: string, b: string) => edges.has([a, b].sort().join("|"));
    for (const n of lldp.neighbors) {
      if (n.kind === "switch" && n.known_as && n.known_as !== n.switch && !has(n.switch, n.known_as)) addEdge(n.switch, n.known_as, true);
      if (n.kind === "fortigate" && !has(FGT, n.switch)) addEdge(FGT, n.switch, true);
    }
    for (const u of lldp.unknown) {
      if (!u.looks_like_switch && !/B|R/i.test(u.capability)) continue; // phones, PCs and the like are not drawn
      const id = UNKNOWN + u.name;
      unknownIds.push(id);
      for (const [sw] of u.links) addEdge(sw, id, true);
    }
  }

  // BFS levels from the FortiGate.
  const adj = new Map<string, string[]>();
  for (const e of edges.values()) {
    adj.set(e.a, [...(adj.get(e.a) ?? []), e.b]);
    adj.set(e.b, [...(adj.get(e.b) ?? []), e.a]);
  }
  const level = new Map<string, number>([[FGT, 0]]);
  const parent = new Map<string, string>();
  const order: string[] = [FGT];
  for (let i = 0; i < order.length; i++) {
    const n = order[i];
    for (const m of (adj.get(n) ?? []).sort()) {
      if (!level.has(m)) {
        level.set(m, level.get(n)! + 1);
        parent.set(m, n);
        order.push(m);
      }
    }
  }
  const unreached = switches.filter((s) => !level.has(s.id));
  return { edges: [...edges.values()], level, parent, order, unreached, adj, unknownIds };
}

export function Topology({ v, label, onEditPorts }: { v: SnapshotView; label: string; onEditPorts: (sw: string) => void }) {
  const s = v.snapshot;
  const [sel, setSel] = useState<string | null>(null);
  const [lldp, setLldp] = useState<LldpReport | null>(null);
  const [lldpBusy, setLldpBusy] = useState(false);
  const [lldpErr, setLldpErr] = useState<string | null>(null);
  const ask = useTrust();
  const g = useMemo(() => buildGraph(s.switches, lldp), [s.switches, lldp]);

  async function runLldp() {
    if (!v.device_id) return;
    setLldpBusy(true);
    setLldpErr(null);
    try {
      for (let i = 0; i < 3; i++) {
        const o = await net.lldpCheck(v.device_id);
        if (o.status === "ok") {
          setLldp(o.data);
          break;
        }
        if (o.status === "failed") {
          setLldpErr(o.message);
          break;
        }
        if (!(await ask(v.device_id, label, o))) break;
      }
    } catch (e) {
      setLldpErr(errText(e));
    } finally {
      setLldpBusy(false);
    }
  }
  const hasLinks = g.edges.length > 0;
  const apsBySwitch = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of s.aps) if (a.switch) m.set(a.switch, (m.get(a.switch) ?? 0) + 1);
    return m;
  }, [s.aps]);

  // Layout rows.
  const rows: string[][] = [];
  for (const id of g.order) {
    const l = g.level.get(id)!;
    (rows[l] ??= []).push(id);
  }
  // Order each row by parent position to limit crossings.
  for (let l = 1; l < rows.length; l++) {
    const prev = rows[l - 1];
    rows[l].sort((a, b) => prev.indexOf(g.parent.get(a)!) - prev.indexOf(g.parent.get(b)!) || a.localeCompare(b));
  }
  if (g.unreached.length) rows.push(g.unreached.map((w) => w.id));
  const perRow = 6;
  const wrapped: string[][] = rows.flatMap((r) => Array.from({ length: Math.ceil(r.length / perRow) }, (_, i) => r.slice(i * perRow, (i + 1) * perRow)));
  const width = Math.max(...wrapped.map((r) => r.length), 1) * (NODE_W + GAP_X) + GAP_X;
  const nodes = new Map<string, Node>();
  wrapped.forEach((r, ri) => {
    const rowW = r.length * (NODE_W + GAP_X) - GAP_X;
    r.forEach((id, i) => {
      nodes.set(id, {
        id,
        sw: s.switches.find((w) => w.id === id),
        level: ri,
        x: (width - rowW) / 2 + i * (NODE_W + GAP_X),
        y: 20 + ri * (NODE_H + GAP_Y),
      });
    });
  });
  const height = 40 + wrapped.length * (NODE_H + GAP_Y);

  // Suggestions.
  const sugg: { sev: string; text: string }[] = [];
  if (hasLinks) {
    const single: string[] = [];
    for (const w of s.switches) {
      const up = (g.adj.get(w.id) ?? []).filter((n) => (g.level.get(n) ?? 99) < (g.level.get(w.id) ?? 0));
      const links = g.edges.filter((e) => (e.a === w.id && up.includes(e.b)) || (e.b === w.id && up.includes(e.a))).reduce((n, e) => n + e.links, 0);
      if (g.level.has(w.id) && links === 1) single.push(w.id);
    }
    if (single.length)
      sugg.push({ sev: "medium", text: `${single.length} switch(es) have a single uplink: ${single.join(", ")}. A second link (trunk or MCLAG) avoids an outage when one cable or port fails.` });
    const maxDepth = Math.max(...[...g.level.values()]);
    if (maxDepth > 3) sugg.push({ sev: "low", text: `The deepest switch is ${maxDepth} hops from the FortiGate. Long daisy chains add latency and shared failure points.` });
    if (g.unreached.length) sugg.push({ sev: "high", text: `${g.unreached.length} switch(es) have no path to the FortiGate: ${g.unreached.map((u) => u.id).join(", ")}` });
  }
  const versions = new Set(s.switches.map((w) => w.os_version).filter(Boolean));
  if (versions.size > 1) sugg.push({ sev: "low", text: `FortiSwitch firmware differs between switches (${[...versions].join(", ")}). Keep one version per site where possible.` });
  for (const w of s.switches) {
    if (w.online === false) sugg.push({ sev: "high", text: `${w.id} is offline.` });
    if (w.poe_budget_w && w.poe_used_w && w.poe_used_w / w.poe_budget_w > 0.9) sugg.push({ sev: "medium", text: `${w.id} uses ${Math.round((w.poe_used_w / w.poe_budget_w) * 100)}% of its PoE budget.` });
  }
  for (const f of v.report.findings.filter((f) => f.category === "Switching")) sugg.push({ sev: f.severity, text: f.title });
  if (lldp) {
    for (const i of lldp.issues) sugg.unshift({ sev: i.severity, text: `LLDP: ${i.text}` });
    if (lldp.issues.length === 0) sugg.unshift({ sev: "info", text: `LLDP: all ${lldp.checked} switches are connected as FortiOS expects.` });
    for (const e of lldp.errors) sugg.push({ sev: "low", text: `LLDP check could not read ${e}` });
  }

  const selSw = s.switches.find((w) => w.id === sel);

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Switch topology</h1>
        <span className="muted">
          {s.switches.length} FortiSwitches
          {s.source.kind === "live" && ` · ${s.switches.filter((w) => w.online).length} online`}
          {lldp && ` · LLDP: ${lldp.neighbors.length} neighbours, ${lldp.unknown.length} unknown`}
        </span>
        {v.device_id && s.switches.length > 0 && (
          <button className="btn btn-small" onClick={runLldp} disabled={lldpBusy} title="Runs a read-only LLDP diagnose on every switch over SSH">
            {lldpBusy ? `Checking ${s.switches.length} switches…` : lldp ? "Run LLDP check again" : "Run LLDP check"}
          </button>
        )}
      </div>
      {lldpErr && <div className="callout callout-error">{lldpErr}</div>}
      {!hasLinks && (
        <div className="callout callout-warn">
          {s.source.kind === "live"
            ? "The FortiGate did not report inter-switch links."
            : "A config file does not contain cabling. Collect live from the FortiGate to see how the switches are connected."}
        </div>
      )}
      <div className="card topo-wrap">
          <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="topo" style={{ display: "block", margin: "0 auto" }}>
            {g.edges.map((e) => {
              const a = nodes.get(e.a);
              const b = nodes.get(e.b);
              if (!a || !b) return null;
              const [top, bot] = a.y < b.y ? [a, b] : [b, a];
              const x1 = top.x + NODE_W / 2;
              const y1 = top.y + NODE_H;
              const x2 = bot.x + NODE_W / 2;
              const y2 = bot.y;
              const my = (y1 + y2) / 2;
              return (
                <g key={`${e.a}-${e.b}`}>
                  <path d={`M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`} className={`edge ${e.up ? "" : "edge-down"}`} strokeWidth={Math.min(1 + e.links, 6)} />
                  {e.links > 1 && (
                    <text x={(x1 + x2) / 2 + 6} y={my} className="edge-label">
                      ×{e.links}
                    </text>
                  )}
                </g>
              );
            })}
            {[...nodes.values()].map((n) => {
              if (n.id === FGT) {
                return (
                  <g key={n.id} transform={`translate(${n.x},${n.y})`}>
                    <rect width={NODE_W} height={NODE_H} rx={8} className="node-fgt" />
                    <text x={10} y={22} className="node-title">
                      {s.system.hostname.slice(0, 18)}
                    </text>
                    <text x={10} y={40} className="node-sub">
                      {s.system.model ?? "FortiGate"}
                      {s.ha ? ` · HA ${s.ha.mode}` : ""}
                    </text>
                  </g>
                );
              }
              if (n.id.startsWith(UNKNOWN)) {
                const u = lldp?.unknown.find((x) => UNKNOWN + x.name === n.id);
                return (
                  <g key={n.id} transform={`translate(${n.x},${n.y})`}>
                    <title>{`Unknown LLDP neighbour ${n.id.slice(1)}\n${u?.links.map(([a, b, c]) => `${a} ${b} ↔ ${c}`).join("\n") ?? ""}`}</title>
                    <rect width={NODE_W} height={NODE_H} rx={8} className="node-unknown" />
                    <text x={10} y={20} className="node-title">
                      {n.id.slice(1, 19)}
                    </text>
                    <text x={10} y={36} className="node-sub">
                      unknown {u?.looks_like_switch ? "switch" : "device"} ({u?.capability})
                    </text>
                    <text x={10} y={50} className="node-sub">
                      via {u?.links.map(([a, b]) => `${a} ${b}`).join(", ").slice(0, 22)}
                    </text>
                  </g>
                );
              }
              const w = n.sw;
              if (!w) return null;
              const portsUp = w.ports.filter((p) => p.link_up).length;
              const st = w.online == null ? "unknown" : w.online ? "up" : "down";
              const aps = apsBySwitch.get(w.id) ?? 0;
              return (
                <g key={n.id} transform={`translate(${n.x},${n.y})`} className="clickable" onClick={() => setSel(w.id)}>
                  <rect width={NODE_W} height={NODE_H} rx={8} className={`node-sw node-${st} ${sel === w.id ? "node-sel" : ""}`} />
                  <circle cx={NODE_W - 12} cy={12} r={5} className={`st-${st}`} />
                  <text x={10} y={20} className="node-title">
                    {w.id.length > 18 ? w.id.slice(0, 17) + "…" : w.id}
                  </text>
                  <text x={10} y={36} className="node-sub">
                    {w.model}
                    {w.description ? ` · ${w.description.slice(0, 10)}` : ""}
                  </text>
                  <text x={10} y={50} className="node-sub">
                    {w.online != null ? `${portsUp}/${w.ports.length} up` : `${w.ports.length} ports`}
                    {aps > 0 ? ` · ${aps} AP` : ""}
                    {w.poe_used_w ? ` · ${Math.round(w.poe_used_w)}W` : ""}
                  </text>
                </g>
              );
            })}
          </svg>
      </div>
      <div className="grid2-cards">
          <div className="card">
            <h2>Suggestions</h2>
            {sugg.length === 0 && <p className="muted">No topology issues found.</p>}
            {sugg.map((x, i) => (
              <div key={i} className="sugg">
                <span className={`sev sev-${x.sev}`}>{x.sev}</span> {x.text}
              </div>
            ))}
          </div>
          {selSw ? (
            <SwitchPanel w={selSw} aps={s.aps.filter((a) => a.switch === selSw.id)} lldp={lldp} onEdit={() => onEditPorts(selSw.id)} />
          ) : (
            <div className="card muted">Click a switch to see its ports.</div>
          )}
      </div>
    </div>
  );
}

function SwitchPanel({ w, aps, lldp, onEdit }: { w: Switch; aps: { name: string; switch_port: string | null }[]; lldp: LldpReport | null; onEdit: () => void }) {
  const nb = lldp?.neighbors.filter((n) => n.switch === w.id) ?? [];
  return (
    <div className="card">
      <div className="row">
        <h2 className="grow">{w.id}</h2>
        <button className="btn btn-small" onClick={onEdit}>
          Ports & VLANs…
        </button>
      </div>
      <dl className="kv">
        <dt>Model</dt>
        <dd>
          {w.model} · {w.serial}
        </dd>
        {w.os_version && (
          <>
            <dt>Firmware</dt>
            <dd>{w.os_version}</dd>
          </>
        )}
        {w.ip && (
          <>
            <dt>Address</dt>
            <dd>{w.ip}</dd>
          </>
        )}
        {w.poe_used_w != null && (
          <>
            <dt>PoE</dt>
            <dd>
              {Math.round(w.poe_used_w)} W{w.poe_budget_w ? ` of ${w.poe_budget_w} W` : ""}
            </dd>
          </>
        )}
        {w.description && (
          <>
            <dt>Description</dt>
            <dd>{w.description}</dd>
          </>
        )}
      </dl>
      <div className="ports">
        {w.ports.map((p) => {
          const ap = aps.find((a) => a.switch_port === p.name);
          const cls = p.link_up == null ? (p.admin_up ? "p-unknown" : "p-admin-down") : p.link_up ? (p.peer_device ? "p-isl" : "p-up") : "p-down";
          return (
            <div
              key={p.name}
              className={`port ${cls}`}
              title={[
                p.name,
                p.description,
                p.native_vlan && `VLAN ${p.native_vlan}`,
                p.allowed_vlans.length ? `allowed ${p.allowed_vlans.join(", ")}` : "",
                p.speed,
                p.poe_watts ? `${p.poe_watts} W PoE` : "",
                p.peer_device && `→ ${p.peer_device}`,
                ap && `AP ${ap.name}`,
                p.errors ? `${p.errors} errors` : "",
              ]
                .filter(Boolean)
                .join("\n")}
            >
              {p.name.replace("port", "")}
              {p.poe_watts ? <span className="poe">⚡</span> : null}
            </div>
          );
        })}
      </div>
      {nb.length > 0 && (
        <table className="table small" style={{ marginTop: 8 }}>
          <thead>
            <tr>
              <th>Port</th>
              <th>LLDP neighbour</th>
              <th>Remote port</th>
              <th>Kind</th>
            </tr>
          </thead>
          <tbody>
            {nb.map((n) => (
              <tr key={n.port} className={n.kind === "unknown" ? "flagged" : ""}>
                <td className="mono">{n.port}</td>
                <td>{n.known_as ?? n.device}</td>
                <td className="mono">{n.remote_port}</td>
                <td>{n.kind}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="legend small muted">
        <span className="port p-up" /> up <span className="port p-isl" /> uplink/ISL <span className="port p-down" /> down <span className="port p-unknown" /> unknown
      </div>
    </div>
  );
}
