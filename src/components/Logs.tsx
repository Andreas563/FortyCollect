import { useMemo, useState } from "react";
import { errText, LogPage, net, SnapshotView } from "../api";
import { Column, DataTable } from "./DataTable";
import { useTrust } from "./TrustDialog";

type Row = Record<string, unknown>;

const GROUPS: { label: string; items: [string, string][] }[] = [
  { label: "Traffic", items: [["traffic/forward", "Forward traffic"], ["traffic/local", "Local traffic"], ["traffic/sniffer", "Sniffer traffic"]] },
  {
    label: "Events",
    items: [
      ["event/system", "System"],
      ["event/user", "User"],
      ["event/vpn", "VPN"],
      ["event/router", "Router"],
      ["event/wireless", "Wi-Fi"],
      ["event/switch-controller", "FortiSwitch"],
      ["event/ha", "HA"],
      ["event/sdwan", "SD-WAN"],
      ["event/endpoint", "Endpoint"],
    ],
  },
  {
    label: "Security",
    items: [
      ["virus", "Antivirus"],
      ["webfilter", "Web filter"],
      ["ips", "Intrusion prevention"],
      ["app-ctrl", "Application control"],
      ["anomaly", "Anomaly (DoS)"],
      ["dns", "DNS query"],
      ["ssl", "SSL"],
      ["file-filter", "File filter"],
      ["emailfilter", "Email filter"],
      ["dlp", "Data leak prevention"],
      ["waf", "Web application firewall"],
      ["ztna", "ZTNA"],
    ],
  },
];

// Columns shown first when present, like FortiView.
const PREFERRED = ["date", "time", "eventtime", "level", "action", "srcip", "srcport", "srcintf", "dstip", "dstport", "dstintf", "service", "proto", "policyid", "app", "user", "hostname", "url", "attack", "virus", "msg", "logdesc", "sentbyte", "rcvdbyte", "duration", "devname", "vd"];

const FIELDS = ["srcip", "dstip", "dstport", "srcintf", "dstintf", "policyid", "action", "service", "user", "app", "level", "subtype", "hostname", "msg"];
const OPS: [string, string][] = [
  ["==", "is"],
  ["!=", "is not"],
  ["=@", "contains"],
  ["!@", "does not contain"],
  [">=", "≥"],
  ["<=", "≤"],
];

export function Logs({ v, label }: { v: SnapshotView; label: string }) {
  const [device, setDevice] = useState("memory");
  const [category, setCategory] = useState("traffic/forward");
  const [rows, setRows] = useState(200);
  const [filters, setFilters] = useState<string[]>([]);
  const [draft, setDraft] = useState({ field: "srcip", op: "==", value: "" });
  const [page, setPage] = useState<LogPage | null>(null);
  const [start, setStart] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<Row | null>(null);
  const [q, setQ] = useState("");
  const ask = useTrust();

  async function load(from = 0) {
    if (!v.device_id) return;
    setBusy(true);
    setErr(null);
    try {
      for (let i = 0; i < 3; i++) {
        const o = await net.logsFetch(v.device_id, { device, category, rows, start: from, filters });
        if (o.status === "ok") {
          setPage(o.data);
          setStart(from);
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

  const data = (page?.rows ?? []) as Row[];
  const columns: Column<Row>[] = useMemo(() => {
    const seen = new Set<string>();
    for (const r of data.slice(0, 300)) for (const k of Object.keys(r)) seen.add(k);
    const keys = [...PREFERRED.filter((k) => seen.has(k)), ...[...seen].filter((k) => !PREFERRED.includes(k)).sort()];
    const show = new Set(PREFERRED.filter((k) => seen.has(k)).slice(0, 14));
    return keys.map((k) => ({
      key: k,
      label: k,
      width: k === "msg" || k === "url" ? 260 : 110,
      sort: (r: Row) => {
        const x = r[k];
        return typeof x === "number" ? x : x == null ? null : String(x);
      },
      render: (r: Row) => <span className={`small ${k.endsWith("ip") ? "mono" : ""} ${k === "action" && /deny|block|drop/.test(String(r[k])) ? "text-bad" : ""}`}>{fmt(r[k])}</span>,
      hidden: !show.has(k),
    }));
  }, [data]);

  const index = useMemo(() => new Map(data.map((r, i) => [r, i])), [data]);
  const ql = q.toLowerCase();
  const shown = ql ? data.filter((r) => Object.values(r).some((x) => String(x).toLowerCase().includes(ql))) : data;

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Logs</h1>
        <div className="callout callout-warn">Logs are read live from the FortiGate. Open a FortiGate from the Dashboard (not a config file).</div>
      </div>
    );
  }

  return (
    <div className="page">
      <h1>Logs</h1>
      <div className="card">
        <div className="row">
          <label className="field">
            <span>Source</span>
            <select value={device} onChange={(e) => setDevice(e.target.value)}>
              <option value="memory">Memory</option>
              <option value="disk">Disk</option>
              <option value="fortianalyzer">FortiAnalyzer</option>
              <option value="forticloud">FortiCloud</option>
            </select>
          </label>
          <label className="field">
            <span>Log type</span>
            <select value={category} onChange={(e) => setCategory(e.target.value)}>
              {GROUPS.map((g) => (
                <optgroup key={g.label} label={g.label}>
                  {g.items.map(([k, l]) => (
                    <option key={k} value={k}>
                      {l}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Rows</span>
            <select value={rows} onChange={(e) => setRows(Number(e.target.value))}>
              {[50, 200, 500, 1000, 2000].map((n) => (
                <option key={n}>{n}</option>
              ))}
            </select>
          </label>
          <span className="grow" />
          <button className="btn btn-primary" onClick={() => load(0)} disabled={busy}>
            {busy ? "Reading…" : "Load logs"}
          </button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <select value={draft.field} onChange={(e) => setDraft({ ...draft, field: e.target.value })}>
            {FIELDS.map((f) => (
              <option key={f}>{f}</option>
            ))}
          </select>
          <select value={draft.op} onChange={(e) => setDraft({ ...draft, op: e.target.value })}>
            {OPS.map(([o, l]) => (
              <option key={o} value={o}>
                {l}
              </option>
            ))}
          </select>
          <input
            placeholder="value"
            value={draft.value}
            onChange={(e) => setDraft({ ...draft, value: e.target.value })}
            onKeyDown={(e) => {
              if (e.key === "Enter" && draft.value) {
                setFilters([...filters, `${draft.field}${draft.op}${draft.value}`]);
                setDraft({ ...draft, value: "" });
              }
            }}
          />
          <button
            className="btn btn-small"
            disabled={!draft.value}
            onClick={() => {
              setFilters([...filters, `${draft.field}${draft.op}${draft.value}`]);
              setDraft({ ...draft, value: "" });
            }}
          >
            Add filter
          </button>
          <div className="chips">
            {filters.map((f) => (
              <span key={f} className="chip on mono">
                {f}
                <button className="link" onClick={() => setFilters(filters.filter((x) => x !== f))}>
                  ✕
                </button>
              </span>
            ))}
          </div>
        </div>
        <p className="small muted">Filters are applied on the FortiGate and combined with AND. The search box below filters the loaded rows.</p>
      </div>
      {err && <div className="callout callout-error">{err}</div>}
      {page && (
        <>
          <div className="row">
            <input placeholder="Search loaded rows…" value={q} onChange={(e) => setQ(e.target.value)} style={{ minWidth: 280 }} />
            <span className="muted small grow">
              {shown.length} rows{page.total != null ? ` of ${page.total.toLocaleString()}` : ""} · rows {start + 1}–{start + data.length}
            </span>
            <button className="btn btn-small" disabled={busy || start === 0} onClick={() => load(Math.max(0, start - rows))}>
              ← Newer
            </button>
            <button className="btn btn-small" disabled={busy || data.length < rows} onClick={() => load(start + rows)}>
              Older →
            </button>
          </div>
          <div className={open ? "split-r" : ""}>
            <DataTable id={`logs-${category}`} columns={columns} rows={shown} rowKey={(r) => String(index.get(r))} onRowClick={setOpen} />
            {open && (
              <aside className="card editor">
                <div className="row">
                  <h2 className="grow">Log entry</h2>
                  <button className="btn btn-small btn-ghost" onClick={() => setOpen(null)}>
                    ✕
                  </button>
                </div>
                <dl className="kv small">
                  {Object.entries(open).map(([k, x]) => (
                    <div key={k} style={{ display: "contents" }}>
                      <dt>{k}</dt>
                      <dd className="mono">{fmt(x)}</dd>
                    </div>
                  ))}
                </dl>
              </aside>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function fmt(x: unknown): string {
  if (x == null) return "";
  if (typeof x === "object") return JSON.stringify(x);
  return String(x);
}
