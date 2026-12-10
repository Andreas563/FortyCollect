import { useMemo, useState } from "react";
import { Client, ClientsReport, errText, net, SnapshotView } from "../api";
import { Column, DataTable } from "./DataTable";
import { useTrust } from "./TrustDialog";

const PALETTE = ["#4cc9f0", "#f72585", "#b5e48c", "#ffb703", "#9d4edd", "#06d6a0", "#ef476f", "#8ecae6", "#fb8500", "#90be6d"];

interface Hub {
  id: string;
  kind: "ap" | "switch" | "other";
  label: string;
  clients: Client[];
}

export function Clients({ v, label }: { v: SnapshotView; label: string }) {
  const s = v.snapshot;
  const [rep, setRep] = useState<ClientsReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [conn, setConn] = useState("all");
  const [hub, setHub] = useState<string | null>(null);
  const ask = useTrust();

  const vlanOf = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of s.interfaces) if (i.vlanid != null) m.set(i.name, i.vlanid);
    return m;
  }, [s.interfaces]);

  async function load() {
    if (!v.device_id) return;
    setBusy(true);
    setErr(null);
    try {
      for (let i = 0; i < 3; i++) {
        const o = await net.clientsFetch(v.device_id);
        if (o.status === "ok") {
          setRep(o.data);
          break;
        }
        if (o.status === "failed") {
          setErr(o.message);
          break;
        }
        if (!(await ask(v.device_id, label, o))) break;
      }
    } catch (e) {
      setErr(errText(e));
    } finally {
      setBusy(false);
    }
  }

  const clients = useMemo(
    () => (rep?.clients ?? []).map((c) => ({ ...c, vlan: c.vlan ?? (c.interface ? vlanOf.get(c.interface) ?? null : null) })),
    [rep, vlanOf],
  );

  // When a wired client sits on a port where an AP is plugged in, it is really behind the AP.
  const apPorts = useMemo(() => {
    const m = new Map<string, string>();
    for (const a of s.aps) if (a.switch && a.switch_port) m.set(`${a.switch}|${a.switch_port}`, a.name);
    return m;
  }, [s.aps]);

  const hubs: Hub[] = useMemo(() => {
    const m = new Map<string, Hub>();
    const add = (id: string, kind: Hub["kind"], lbl: string, c: Client) => {
      let h = m.get(id);
      if (!h) m.set(id, (h = { id, kind, label: lbl, clients: [] }));
      h.clients.push(c);
    };
    for (const c of clients) {
      if (c.connection === "wifi" && c.ap) add(`ap:${c.ap}`, "ap", c.ap, c);
      else if (c.switch) {
        const ap = c.port ? apPorts.get(`${c.switch}|${c.port}`) : undefined;
        if (ap && c.connection !== "wired") add(`ap:${ap}`, "ap", ap, c);
        else add(`sw:${c.switch}`, "switch", c.switch, c);
      } else add(`if:${c.interface ?? "?"}`, "other", c.interface ?? "unknown", c);
    }
    return [...m.values()].sort((a, b) => a.kind.localeCompare(b.kind) || b.clients.length - a.clients.length);
  }, [clients, apPorts]);

  const vlanColor = useMemo(() => {
    const vl = [...new Set(clients.map((c) => c.vlan ?? -1))].sort((a, b) => a - b);
    return new Map(vl.map((x, i) => [x, x === -1 ? "#666" : PALETTE[i % PALETTE.length]]));
  }, [clients]);

  const ql = q.toLowerCase();
  const filtered = clients.filter((c) => {
    if (conn !== "all" && c.connection !== conn) return false;
    if (hub) {
      const h = hubs.find((x) => x.id === hub);
      if (h && !h.clients.includes(c)) return false;
    }
    return !ql || [c.mac, c.ip, c.hostname, c.vendor, c.os, c.user, c.ssid, c.ap, c.switch, c.port, c.interface, c.vlan?.toString()].some((x) => x?.toLowerCase().includes(ql));
  });

  const columns: Column<Client>[] = [
    { key: "conn", label: "", width: 30, sort: (c) => c.connection, render: (c) => <span title={c.connection}>{c.connection === "wifi" ? "📶" : c.connection === "wired" ? "🔌" : "?"}</span> },
    { key: "host", label: "Host", width: 160, sort: (c) => c.hostname ?? "", render: (c) => <span>{c.hostname}{c.user && <div className="muted small">{c.user}</div>}</span> },
    { key: "ip", label: "IP", width: 120, sort: (c) => ipNum(c.ip), render: (c) => <span className="mono small">{c.ip}</span> },
    { key: "mac", label: "MAC", width: 140, sort: (c) => c.mac, render: (c) => <span className="mono small">{c.mac}</span> },
    { key: "vlan", label: "VLAN", width: 60, sort: (c) => c.vlan ?? -1, render: (c) => <span className="vlan-pill" style={{ background: vlanColor.get(c.vlan ?? -1) }}>{c.vlan ?? "?"}</span> },
    { key: "if", label: "Interface", width: 110, sort: (c) => c.interface ?? "", render: (c) => <span className="small">{c.interface}</span> },
    { key: "ssid", label: "SSID", width: 110, sort: (c) => c.ssid ?? "", render: (c) => <span className="small">{c.ssid}</span> },
    { key: "ap", label: "AP", width: 120, sort: (c) => c.ap ?? "", render: (c) => <span className="small">{c.ap}{c.band ? ` · ${c.band}` : ""}</span> },
    { key: "signal", label: "Signal", width: 70, sort: (c) => c.signal_dbm ?? -999, render: (c) => <span className={`small ${c.signal_dbm != null && c.signal_dbm < -72 ? "text-bad" : ""}`}>{c.signal_dbm != null ? `${c.signal_dbm} dBm` : ""}</span> },
    { key: "switch", label: "Switch", width: 120, sort: (c) => c.switch ?? "", render: (c) => <span className="small">{c.switch}</span> },
    { key: "port", label: "Port", width: 70, sort: (c) => c.port ?? "", render: (c) => <span className="small mono">{c.port}</span> },
    { key: "vendor", label: "Vendor / OS", width: 130, sort: (c) => c.vendor ?? c.os ?? "", render: (c) => <span className="small muted">{[c.vendor, c.os].filter(Boolean).join(" · ")}</span> },
    { key: "src", label: "Seen in", width: 120, sort: (c) => c.sources.length, render: (c) => <span className="small muted">{c.sources.join(", ")}</span>, hidden: true },
  ];

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Clients</h1>
        <div className="callout callout-warn">Clients are read live from the FortiGate. Open a FortiGate from Fleet (not a config file).</div>
      </div>
    );
  }

  // Fan: hubs on a semicircle around the FortiGate, client dots on an outer arc per hub.
  const W = 900;
  const H = 470;
  const cx = W / 2;
  const cy = H - 30;
  const R1 = 200;
  const R2 = 380;
  const shown = hubs.slice(0, 60);
  const step = Math.PI / Math.max(shown.length + 1, 2);

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Clients</h1>
        {rep && <span className="muted">{clients.length} clients · {clients.filter((c) => c.connection === "wifi").length} Wi-Fi · {clients.filter((c) => c.connection === "wired").length} wired</span>}
        <button className="btn btn-primary btn-small" onClick={load} disabled={busy}>
          {busy ? "Reading…" : rep ? "Refresh" : "Load clients"}
        </button>
      </div>
      <p className="muted small">
        Merged by MAC address from the device inventory, Wi-Fi clients, FortiSwitch MAC tables, DHCP leases and ARP. Wired clients on a port where an AP is
        plugged in are shown under that AP.
      </p>
      {err && <div className="callout callout-error">{err}</div>}
      {rep && rep.errors.length > 0 && <div className="callout callout-warn small">Some sources could not be read: {rep.errors.join("; ")}</div>}
      {rep && (
        <>
          <div className="card fan-wrap">
            <svg viewBox={`0 0 ${W} ${H}`} className="fan" style={{ width: "100%", maxWidth: W }}>
              {shown.map((h, i) => {
                const a = Math.PI - step * (i + 1);
                const hx = cx + R1 * Math.cos(a);
                const hy = cy - R1 * Math.sin(a);
                const n = h.clients.length;
                const spread = Math.min(step * 0.9, 0.02 * n + 0.02);
                return (
                  <g key={h.id} className="clickable" onClick={() => setHub(hub === h.id ? null : h.id)} opacity={hub && hub !== h.id ? 0.35 : 1}>
                    <line x1={cx} y1={cy} x2={hx} y2={hy} className="fan-spoke" />
                    {h.clients.slice(0, 40).map((c, j) => {
                      const ca = a - spread / 2 + (spread * (j + 0.5)) / Math.min(n, 40);
                      const rr = R2 - (j % 3) * 14;
                      const x = cx + rr * Math.cos(ca);
                      const y = cy - rr * Math.sin(ca);
                      return (
                        <g key={c.mac}>
                          <line x1={hx} y1={hy} x2={x} y2={y} className="fan-leaf" />
                          <circle cx={x} cy={y} r={4} fill={vlanColor.get(c.vlan ?? -1)}>
                            <title>{`${c.hostname ?? c.mac}\n${c.ip ?? ""} · VLAN ${c.vlan ?? "?"}\n${c.ssid ?? c.port ?? ""}`}</title>
                          </circle>
                        </g>
                      );
                    })}
                    <circle cx={hx} cy={hy} r={16} className={`hub hub-${h.kind}`} />
                    <text x={hx} y={hy + 4} textAnchor="middle" className="hub-n">
                      {n}
                    </text>
                    <text x={hx} y={i % 2 ? hy - 22 : hy + 30} textAnchor="middle" className="node-sub">
                      {h.label.slice(0, 16)}
                    </text>
                  </g>
                );
              })}
              <circle cx={cx} cy={cy} r={22} className="node-fgt" />
              <text x={cx} y={cy + 4} textAnchor="middle" className="node-title">
                FGT
              </text>
            </svg>
            <div className="legend small">
              {[...vlanColor.entries()].map(([vl, col]) => (
                <span key={vl} className="row-inline">
                  <span className="vlan-pill" style={{ background: col }}>{vl === -1 ? "?" : vl}</span>
                </span>
              ))}
              <span className="muted"> VLAN colours · blue = AP, green = switch, grey = other. Click a hub to filter.</span>
              {hubs.length > shown.length && <span className="muted"> Showing 60 of {hubs.length} hubs.</span>}
            </div>
          </div>
          <div className="row">
            <input placeholder="Search MAC, IP, host, SSID, switch, port…" value={q} onChange={(e) => setQ(e.target.value)} style={{ minWidth: 320 }} />
            <select value={conn} onChange={(e) => setConn(e.target.value)}>
              <option value="all">All connections</option>
              <option value="wifi">Wi-Fi</option>
              <option value="wired">Wired</option>
              <option value="unknown">Unknown</option>
            </select>
            {hub && (
              <button className="btn btn-small" onClick={() => setHub(null)}>
                Clear hub filter
              </button>
            )}
            <span className="muted small">{filtered.length} shown</span>
          </div>
          <DataTable id="clients" columns={columns} rows={filtered} rowKey={(c) => c.mac} />
        </>
      )}
    </div>
  );
}

function ipNum(ip: string | null): number {
  if (!ip) return -1;
  const p = ip.split(".").map(Number);
  return p.length === 4 && p.every((x) => x >= 0 && x < 256) ? ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3] : -1;
}
