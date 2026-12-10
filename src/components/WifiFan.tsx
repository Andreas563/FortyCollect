import { useMemo, useState } from "react";
import { AccessPoint, fmtDuration, SnapshotView } from "../api";

type Health = "good" | "warn" | "bad" | "off" | "unknown";

function health(a: AccessPoint): { h: Health; why: string[] } {
  if (!a.admin_enabled) return { h: "unknown", why: ["not authorised"] };
  if (a.online == null) return { h: "unknown", why: ["no live data"] };
  if (!a.online) return { h: "off", why: ["offline"] };
  const why: string[] = [];
  let h: Health = "good";
  for (const r of a.radios) {
    if ((r.channel_util_pct ?? 0) > 70) {
      h = "bad";
      why.push(`radio ${r.id} channel ${Math.round(r.channel_util_pct!)}% busy`);
    } else if ((r.channel_util_pct ?? 0) > 50) {
      if (h === "good") h = "warn";
      why.push(`radio ${r.id} channel ${Math.round(r.channel_util_pct!)}% busy`);
    }
    if ((r.noise_dbm ?? -95) > -80) {
      if (h === "good") h = "warn";
      why.push(`radio ${r.id} noise ${r.noise_dbm} dBm`);
    }
    if ((r.clients ?? 0) > 50) {
      if (h === "good") h = "warn";
      why.push(`radio ${r.id} ${r.clients} clients`);
    }
  }
  if ((a.cpu_pct ?? 0) > 85) {
    h = h === "bad" ? "bad" : "warn";
    why.push(`CPU ${a.cpu_pct}%`);
  }
  return { h, why };
}

function groupOf(a: AccessPoint): string {
  if (a.location) {
    const parts = a.location.split(/[-_ /]/).filter(Boolean);
    if (parts.length >= 2) return parts.slice(0, parts.length - 1).join("-");
    return a.location;
  }
  return a.switch ?? a.profile ?? "Ungrouped";
}

export function WifiFan({ v }: { v: SnapshotView }) {
  const s = v.snapshot;
  const [sel, setSel] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [sort, setSort] = useState<"name" | "clients" | "util" | "health">("health");
  const live = s.source.kind === "live";

  const groups = useMemo(() => {
    const m = new Map<string, AccessPoint[]>();
    for (const a of [...s.aps].sort((x, y) => (x.location ?? x.name).localeCompare(y.location ?? y.name))) {
      const g = groupOf(a);
      m.set(g, [...(m.get(g) ?? []), a]);
    }
    return [...m.entries()];
  }, [s.aps]);

  const W = 900;
  const H = 480;
  const cx = W / 2;
  const cy = H - 30;
  const r0 = 90;
  const rMax = 400;
  const maxClients = Math.max(1, ...s.aps.map((a) => a.clients ?? 0));
  const total = s.aps.length + groups.length; // one gap slot between groups
  const step = Math.PI / Math.max(total, 1);

  let slot = 0;
  const blades: { a: AccessPoint; ang: number; len: number; h: Health }[] = [];
  const labels: { g: string; ang: number; n: number; r: number }[] = [];
  for (const [g, aps] of groups) {
    const start = slot;
    let longest = 0;
    for (const a of aps) {
      const ang = Math.PI - (slot + 0.5) * step;
      const len = live && a.online ? 0.35 + 0.65 * ((a.clients ?? 0) / maxClients) : 0.85;
      blades.push({ a, ang, len, h: health(a).h });
      longest = Math.max(longest, len);
      slot++;
    }
    labels.push({ g, ang: Math.PI - ((start + slot) / 2) * step, n: aps.length, r: r0 + (rMax - r0) * longest + 16 });
    slot++;
  }

  const counts = blades.reduce<Record<Health, number>>((m, b) => ({ ...m, [b.h]: (m[b.h] ?? 0) + 1 }), { good: 0, warn: 0, bad: 0, off: 0, unknown: 0 });
  const clients = s.aps.reduce((n, a) => n + (a.clients ?? 0), 0);

  // Suggestions.
  const sugg: { sev: string; text: string }[] = [];
  for (const f of v.report.findings.filter((f) => f.category === "Wireless")) sugg.push({ sev: f.severity, text: f.title });
  if (live) {
    for (const [g, aps] of groups) {
      const byChan = new Map<number, string[]>();
      for (const a of aps) for (const r of a.radios) if (r.oper_channel) byChan.set(r.oper_channel, [...(byChan.get(r.oper_channel) ?? []), a.name]);
      for (const [ch, names] of byChan) {
        if (names.length >= 4 && ch > 14)
          sugg.push({ sev: "low", text: `${names.length} APs in ${g} use 5 GHz channel ${ch}. Co-channel interference likely; let DARRP spread them or narrow channel width.` });
        if (names.length >= 4 && ch <= 14)
          sugg.push({ sev: "medium", text: `${names.length} APs in ${g} share 2.4 GHz channel ${ch}. Consider disabling 2.4 GHz on some APs.` });
      }
    }
    for (const a of s.aps) for (const r of a.radios) if (r.oper_channel && r.oper_channel <= 14 && ![1, 6, 11].includes(r.oper_channel)) sugg.push({ sev: "low", text: `${a.name} uses 2.4 GHz channel ${r.oper_channel}. Stick to 1, 6 and 11 to avoid overlap.` });
    const idle = s.aps.filter((a) => a.online && (a.clients ?? 0) === 0);
    if (idle.length > s.aps.length * 0.3 && idle.length > 5) sugg.push({ sev: "info", text: `${idle.length} APs have no clients right now. Check coverage design if this persists during business hours.` });
    const fw = new Set(s.aps.map((a) => a.os_version).filter(Boolean));
    if (fw.size > 1) sugg.push({ sev: "low", text: `APs run ${fw.size} different firmware versions (${[...fw].join(", ")}).` });
  }

  const sorted = [...s.aps].sort((a, b) => {
    const rank: Record<Health, number> = { bad: 0, off: 1, warn: 2, unknown: 3, good: 4 };
    switch (sort) {
      case "clients":
        return (b.clients ?? 0) - (a.clients ?? 0);
      case "util":
        return Math.max(0, ...b.radios.map((r) => r.channel_util_pct ?? 0)) - Math.max(0, ...a.radios.map((r) => r.channel_util_pct ?? 0));
      case "health":
        return rank[health(a).h] - rank[health(b).h] || a.name.localeCompare(b.name);
      default:
        return a.name.localeCompare(b.name);
    }
  });
  const selAp = s.aps.find((a) => a.serial === sel);
  const hovAp = s.aps.find((a) => a.serial === hover);

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Wi-Fi / FortiAPs</h1>
        <span className="muted">
          {s.aps.length} APs · {s.ssids.length} SSIDs{live && ` · ${clients} clients`}
        </span>
      </div>
      {!live && <div className="callout callout-warn">Config file only: blades show configured APs. Collect live to see clients, channel load and health.</div>}
      <div className="split-r">
        <div className="card fan-wrap">
          <svg viewBox={`-110 0 ${W + 220} ${H}`} className="fan">
            {[0.25, 0.5, 0.75, 1].map((f) => (
              <path key={f} d={`M${cx - (r0 + (rMax - r0) * f)},${cy} A${r0 + (rMax - r0) * f},${r0 + (rMax - r0) * f} 0 0 1 ${cx + r0 + (rMax - r0) * f},${cy}`} className="fan-ring" />
            ))}
            {blades.map(({ a, ang, len, h }) => {
              const r1 = r0 + (rMax - r0) * len;
              const x0 = cx + Math.cos(ang) * r0;
              const y0 = cy - Math.sin(ang) * r0;
              const x1 = cx + Math.cos(ang) * r1;
              const y1 = cy - Math.sin(ang) * r1;
              const wdt = Math.max(1.5, Math.min(10, ((Math.PI * r1) / total) * 0.6));
              return (
                <line
                  key={a.serial}
                  x1={x0}
                  y1={y0}
                  x2={x1}
                  y2={y1}
                  strokeWidth={sel === a.serial || hover === a.serial ? wdt + 3 : wdt}
                  strokeLinecap="round"
                  className={`blade h-${h}`}
                  onMouseEnter={() => setHover(a.serial)}
                  onMouseLeave={() => setHover(null)}
                  onClick={() => setSel(a.serial)}
                />
              );
            })}
            {labels.map(({ g, ang, n, r }) => {
              const x = cx + Math.cos(ang) * r;
              const y = cy - Math.sin(ang) * r;
              return (
                <text key={g} x={x} y={Math.max(14, y)} className="fan-label" textAnchor={Math.cos(ang) > 0.2 ? "start" : Math.cos(ang) < -0.2 ? "end" : "middle"}>
                  {g.length > 22 ? g.slice(0, 21) + "…" : g} ({n})
                </text>
              );
            })}
            <circle cx={cx} cy={cy} r={r0 - 14} className="fan-hub" />
            <text x={cx} y={cy - 30} textAnchor="middle" className="node-title">
              {s.system.hostname.slice(0, 16)}
            </text>
            <text x={cx} y={cy - 12} textAnchor="middle" className="node-sub">
              wireless controller
            </text>
          </svg>
          <div className="row small">
            <span className="legend-dot h-good" /> healthy {counts.good}
            <span className="legend-dot h-warn" /> attention {counts.warn}
            <span className="legend-dot h-bad" /> congested {counts.bad}
            <span className="legend-dot h-off" /> offline {counts.off}
            <span className="legend-dot h-unknown" /> no data {counts.unknown}
            <span className="muted">· blade length = clients</span>
          </div>
          {hovAp && <ApTip a={hovAp} />}
        </div>
        <div className="side">
          <div className="card">
            <h2>Suggestions</h2>
            {sugg.length === 0 && <p className="muted">No Wi-Fi issues found.</p>}
            {sugg.slice(0, 30).map((x, i) => (
              <div key={i} className="sugg">
                <span className={`sev sev-${x.sev}`}>{x.sev}</span> {x.text}
              </div>
            ))}
          </div>
          {selAp && <ApPanel a={selAp} />}
        </div>
      </div>

      <div className="card">
        <div className="row">
          <h2 className="grow">Access points</h2>
          <span className="small muted">Sort</span>
          <select value={sort} onChange={(e) => setSort(e.target.value as typeof sort)}>
            <option value="health">Health</option>
            <option value="clients">Clients</option>
            <option value="util">Channel load</option>
            <option value="name">Name</option>
          </select>
        </div>
        <table className="table">
          <thead>
            <tr>
              <th />
              <th>Name</th>
              <th>Model</th>
              <th>Location</th>
              <th>Profile</th>
              {live && <th>Clients</th>}
              {live && <th>Radios (channel · load · noise)</th>}
              {live && <th>Switch port</th>}
            </tr>
          </thead>
          <tbody>
            {sorted.map((a) => {
              const { h, why } = health(a);
              return (
                <tr key={a.serial} className="clickable" onClick={() => setSel(a.serial)}>
                  <td title={why.join(", ")}>
                    <span className={`legend-dot h-${h}`} />
                  </td>
                  <td>
                    <b>{a.name}</b>
                    <div className="muted small">{a.serial}</div>
                  </td>
                  <td>{a.model}</td>
                  <td>{a.location}</td>
                  <td className="small">{a.profile}</td>
                  {live && <td>{a.clients ?? ""}</td>}
                  {live && (
                    <td className="small">
                      {a.radios.map((r) => (
                        <div key={r.id}>
                          R{r.id}: ch {r.oper_channel ?? "?"} · {r.channel_util_pct != null ? `${Math.round(r.channel_util_pct)}%` : "?"} · {r.noise_dbm ?? "?"} dBm · {r.clients ?? 0} cl
                        </div>
                      ))}
                    </td>
                  )}
                  {live && (
                    <td className="small">
                      {a.switch} {a.switch_port}
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ApTip({ a }: { a: AccessPoint }) {
  const { why } = health(a);
  return (
    <div className="fan-tip">
      <b>{a.name}</b> {a.model} · {a.location ?? ""}
      {a.online != null && <div>{a.online ? `${a.clients ?? 0} clients` : "offline"}</div>}
      {why.length > 0 && <div className="text-warn">{why.join(" · ")}</div>}
    </div>
  );
}

function ApPanel({ a }: { a: AccessPoint }) {
  return (
    <div className="card">
      <h2>{a.name}</h2>
      <dl className="kv">
        <dt>Model / serial</dt>
        <dd>
          {a.model} · {a.serial}
        </dd>
        <dt>Location</dt>
        <dd>{a.location ?? ""}</dd>
        <dt>Profile</dt>
        <dd>{a.profile ?? ""}</dd>
        {a.ip && (
          <>
            <dt>IP</dt>
            <dd>{a.ip}</dd>
          </>
        )}
        {a.os_version && (
          <>
            <dt>Firmware</dt>
            <dd>{a.os_version}</dd>
          </>
        )}
        {a.uptime_s != null && (
          <>
            <dt>Uptime</dt>
            <dd>{fmtDuration(a.uptime_s)}</dd>
          </>
        )}
        {a.cpu_pct != null && (
          <>
            <dt>CPU / mem</dt>
            <dd>
              {a.cpu_pct}% / {a.mem_pct != null ? Math.round(a.mem_pct) : "?"}%
            </dd>
          </>
        )}
        {a.switch && (
          <>
            <dt>Connected to</dt>
            <dd>
              {a.switch} {a.switch_port}
            </dd>
          </>
        )}
      </dl>
      {a.radios.map((r) => (
        <div key={r.id} className="radio">
          <b>Radio {r.id}</b> {r.band}
          <div className="bars">
            <Bar label="Channel load" v={r.channel_util_pct} max={100} unit="%" warn={50} bad={70} />
            <Bar label="Clients" v={r.clients} max={60} warn={35} bad={50} />
            <Bar label="Noise" v={r.noise_dbm != null ? r.noise_dbm + 100 : null} max={30} warn={15} bad={20} display={r.noise_dbm != null ? `${r.noise_dbm} dBm` : "?"} />
          </div>
          <div className="small muted">
            channel {r.oper_channel ?? "?"} · {r.tx_power_dbm ?? "?"} dBm tx · {r.interfering_aps ?? "?"} interfering APs
          </div>
        </div>
      ))}
    </div>
  );
}

function Bar({ label, v, max, unit, warn, bad, display }: { label: string; v: number | null; max: number; unit?: string; warn: number; bad: number; display?: string }) {
  const pct = v == null ? 0 : Math.min(100, (v / max) * 100);
  const cls = v == null ? "" : v >= bad ? "bar-bad" : v >= warn ? "bar-warn" : "bar-good";
  return (
    <div className="bar-row">
      <span className="small">{label}</span>
      <div className="bar">
        <div className={`bar-fill ${cls}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="small mono">{display ?? (v == null ? "?" : `${Math.round(v)}${unit ?? ""}`)}</span>
    </div>
  );
}
