import { useState } from "react";
import { errText, fmtBytes, fmtDuration, net, SessionFilter, SessionReport, SnapshotView } from "../api";
import { useTrust } from "./TrustDialog";

const PROTO_ICON: Record<string, string> = { tcp: "TCP", udp: "UDP", icmp: "ICMP" };

export function Sessions({ v, label }: { v: SnapshotView; label: string }) {
  const [f, setF] = useState<SessionFilter>({ count: 1000 });
  const [r, setR] = useState<SessionReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [sortKey, setSortKey] = useState<"bytes" | "duration" | "src" | "dst">("bytes");
  const ask = useTrust();

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Sessions</h1>
        <div className="callout callout-warn">The session table is live data. Open a FortiGate from the Fleet view (not a config file) to see it.</div>
      </div>
    );
  }
  const deviceId = v.device_id;

  async function load(filter: SessionFilter = f) {
    setBusy(true);
    setError(null);
    try {
      for (let i = 0; i < 3; i++) {
        const o = await net.sessionsFetch(deviceId, filter);
        if (o.status === "ok") {
          setR(o.report);
          break;
        }
        if (o.status === "failed") {
          setError(o.message);
          break;
        }
        if (!(await ask(deviceId, label, o))) break;
      }
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  const apply = (nf: SessionFilter) => {
    const merged = { count: f.count, ...nf };
    setF(merged);
    load(merged);
  };

  const ql = q.trim().toLowerCase();
  const rows = (r?.sessions ?? [])
    .filter((s) => !ql || [s.src, s.dst, String(s.dport), s.app ?? "", s.srcintf, s.dstintf, s.user ?? "", String(s.policy_id ?? "")].some((x) => x.toLowerCase().includes(ql)))
    .sort((a, b) => {
      switch (sortKey) {
        case "duration":
          return b.duration_s - a.duration_s;
        case "src":
          return a.src.localeCompare(b.src, undefined, { numeric: true });
        case "dst":
          return a.dst.localeCompare(b.dst, undefined, { numeric: true });
        default:
          return b.sent_bytes + b.rcvd_bytes - (a.sent_bytes + a.rcvd_bytes);
      }
    });

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Sessions</h1>
        {r && (
          <span className="muted">
            {r.sessions.length.toLocaleString()} shown{r.total_reported != null && ` of ${r.total_reported.toLocaleString()}`}
          </span>
        )}
      </div>
      <div className="fv-toolbar">
        <input placeholder="Source IP" value={f.srcaddr ?? ""} onChange={(e) => setF({ ...f, srcaddr: e.target.value || null })} />
        <input placeholder="Destination IP" value={f.dstaddr ?? ""} onChange={(e) => setF({ ...f, dstaddr: e.target.value || null })} />
        <input placeholder="Dst port" type="number" style={{ width: 100 }} value={f.dstport ?? ""} onChange={(e) => setF({ ...f, dstport: e.target.value ? Number(e.target.value) : null })} />
        <input placeholder="Policy ID" type="number" style={{ width: 100 }} value={f.policyid ?? ""} onChange={(e) => setF({ ...f, policyid: e.target.value ? Number(e.target.value) : null })} />
        <select value={f.count ?? 1000} onChange={(e) => setF({ ...f, count: Number(e.target.value) })}>
          {[200, 1000, 2000, 5000].map((n) => (
            <option key={n} value={n}>
              max {n}
            </option>
          ))}
        </select>
        <button className="btn btn-primary" onClick={() => load()} disabled={busy}>
          {busy ? "Loading…" : r ? "Refresh" : "Load sessions"}
        </button>
        <button className="btn btn-ghost" onClick={() => apply({})}>
          Clear filters
        </button>
        <span className="grow" />
        <input placeholder="Search in results…" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {error && <div className="callout callout-error">{error}</div>}

      <div className="split-r">
        <div className="card fv">
          <table className="table fv-table">
            <thead>
              <tr>
                <th className="clickable" onClick={() => setSortKey("src")}>Source</th>
                <th className="clickable" onClick={() => setSortKey("dst")}>Destination</th>
                <th>Application</th>
                <th>Protocol</th>
                <th>Policy</th>
                <th>Interfaces</th>
                <th className="clickable" onClick={() => setSortKey("bytes")}>Bytes ↑/↓</th>
                <th className="clickable" onClick={() => setSortKey("duration")}>Duration</th>
                <th>Expires</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, 2000).map((s, i) => (
                <tr key={i}>
                  <td>
                    <span className="mono">{s.src}</span>
                    <span className="muted">:{s.sport}</span>
                    {s.user && <div className="small">👤 {s.user}</div>}
                    {s.nat_src && <div className="small muted">NAT {s.nat_src}</div>}
                  </td>
                  <td>
                    <span className="mono">{s.dst}</span>
                    {s.country && <span className="small muted"> {s.country}</span>}
                  </td>
                  <td>{s.app ?? <span className="muted">-</span>}</td>
                  <td>
                    <span className="tag">{PROTO_ICON[s.proto] ?? s.proto}</span> {s.dport || ""}
                  </td>
                  <td>{s.policy_id != null && <button className="link" onClick={() => apply({ policyid: s.policy_id })}>{s.policy_id}</button>}</td>
                  <td className="small">
                    {s.srcintf} → {s.dstintf}
                  </td>
                  <td className="small nowrap">
                    {fmtBytes(s.sent_bytes)} / {fmtBytes(s.rcvd_bytes)}
                  </td>
                  <td className="small nowrap">{fmtDuration(s.duration_s)}</td>
                  <td className="small nowrap">{fmtDuration(s.expiry_s)}</td>
                </tr>
              ))}
              {!r && !busy && (
                <tr>
                  <td colSpan={9} className="muted">
                    Press "Load sessions" to read the session table (read-only).
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="side">
          <div className="card">
            <h2>Suggestions</h2>
            {r && r.suggestions.length === 0 && <p className="muted">Nothing unusual in these sessions.</p>}
            {r?.suggestions.map((x, i) => (
              <div key={i} className="sugg">
                <span className={`sev sev-${x.severity}`}>{x.severity}</span> <b>{x.title}</b>
                <div className="small muted">{x.detail}</div>
                {x.filter && (
                  <button className="btn btn-small btn-ghost" onClick={() => apply(x.filter!)}>
                    Show these sessions
                  </button>
                )}
              </div>
            ))}
          </div>
          {r && (
            <div className="card">
              <h2>Top sources</h2>
              {r.top_sources.map(([ip, n, b]) => (
                <div key={ip} className="toprow clickable" onClick={() => apply({ srcaddr: ip })}>
                  <span className="mono grow">{ip}</span>
                  <span className="small">{n} sess</span>
                  <span className="small muted">{fmtBytes(b)}</span>
                </div>
              ))}
              <h2 style={{ marginTop: 12 }}>Top destinations</h2>
              {r.top_destinations.map(([ip, n, b]) => (
                <div key={ip} className="toprow clickable" onClick={() => apply({ dstaddr: ip })}>
                  <span className="mono grow">{ip}</span>
                  <span className="small">{n} sess</span>
                  <span className="small muted">{fmtBytes(b)}</span>
                </div>
              ))}
              <h2 style={{ marginTop: 12 }}>Top ports</h2>
              {r.top_ports.map(([p, n]) => (
                <div key={p} className="toprow">
                  <span className="mono grow">{p}</span>
                  <span className="small">{n} sess</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
