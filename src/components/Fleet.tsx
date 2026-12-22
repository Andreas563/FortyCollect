import { ComponentProps, useEffect, useMemo, useState } from "react";
import { CollectOutcome, CustomerSummary, DeviceSummary, errText, net, SnapshotListItem } from "../api";
import { QuickConnect } from "./QuickConnect";
import { ConnState } from "./SideTree";
import { useTrust } from "./TrustDialog";

interface Props {
  vault: CustomerSummary[];
  snapshots: SnapshotListItem[];
  reloadSnapshots: () => Promise<void>;
  open: (snapshotId: string) => void;
  conn: ConnState;
  connect: (d: DeviceSummary, label: string, openAfter: boolean) => Promise<string | null>;
  quickForm: Omit<ComponentProps<typeof QuickConnect>, "onBusy" | "onDone" | "onCancel" | "preset">;
  /** The vault has been read, so an empty list really is empty. */
  loaded: boolean;
  onAdd: () => void;
}

/** Collect from one device, handling trust prompts. Returns the outcome. */
export function useCollect() {
  const ask = useTrust();
  return async function collect(deviceId: string, label: string): Promise<CollectOutcome> {
    for (let attempt = 0; attempt < 3; attempt++) {
      const r = await net.deviceCollect(deviceId);
      if (r.status === "trust_required" || r.status === "identity_changed") {
        const ok = await ask(deviceId, label, r);
        if (!ok) return { status: "failed", message: "Not trusted" };
        continue;
      }
      return r;
    }
    return { status: "failed", message: "Gave up after repeated trust prompts" };
  };
}

export function Fleet({ vault, snapshots, reloadSnapshots, open, conn, connect, quickForm, loaded, onAdd }: Props) {
  const rows = conn;
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  // The first setup stays on screen while it runs, also after the FortiGate is stored.
  const [first, setFirst] = useState(false);

  const devices = useMemo(
    () =>
      vault.flatMap((c) =>
        c.sites.flatMap((s) => s.devices.map((d) => ({ d, customer: c.name, site: s.name, label: `${c.name} / ${s.name} / ${d.name}` }))),
      ),
    [vault],
  );
  const snapByDevice = new Map(snapshots.filter((s) => s.device_id).map((s) => [s.device_id!, s]));
  const files = snapshots.filter((s) => !s.device_id);

  useEffect(() => {
    reloadSnapshots();
  }, [reloadSnapshots]);

  const one = (d: DeviceSummary, label: string) => connect(d, label, false);

  async function all() {
    setRunning(true);
    // Six at a time keeps 100+ FortiGates manageable without flooding links.
    const queue = [...devices];
    const worker = async () => {
      for (let x = queue.shift(); x; x = queue.shift()) await one(x.d, x.label);
    };
    await Promise.all(Array.from({ length: Math.min(6, queue.length) }, worker));
    setRunning(false);
  }

  async function importFile() {
    setError(null);
    try {
      const id = await net.configImport();
      await reloadSnapshots();
      if (id) open(id);
    } catch (e) {
      setError(errText(e));
    }
  }

  const ql = q.trim().toLowerCase();
  const shown = devices.filter((x) => !ql || x.label.toLowerCase().includes(ql) || x.d.host.includes(ql));
  const totals = snapshots.reduce(
    (a, s) => ({ sw: a.sw + s.switches, swOff: a.swOff + s.switches_offline, ap: a.ap + s.aps, apOff: a.apOff + s.aps_offline, high: a.high + s.high }),
    { sw: 0, swOff: 0, ap: 0, apOff: 0, high: 0 },
  );

  if (first || (loaded && devices.length === 0 && files.length === 0)) {
    return (
      <div className="page">
        <div className="card first">
          <div className="first-head">
            <img src="/logo.svg" alt="" width={56} height={56} />
            <div>
              <h2>Connect your first FortiGate</h2>
              <p className="muted small">Type its address and an administrator login. FortyCollect reads the rest from the FortiGate.</p>
            </div>
          </div>
          <QuickConnect {...quickForm} onBusy={(b) => b && setFirst(true)} onDone={() => setFirst(false)} />
          <p className="muted small">
            No FortiGate at hand?{" "}
            <button className="link" onClick={importFile}>
              Open a config file
            </button>{" "}
            and analyse it offline.
          </p>
          {error && <div className="callout callout-error">{error}</div>}
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Dashboard</h1>
        <input placeholder="Filter…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button className="btn" onClick={importFile}>
          Open config file…
        </button>
        <button className="btn" onClick={onAdd}>
          + Add FortiGate
        </button>
        <button className="btn btn-primary" disabled={running || devices.length === 0} onClick={all}>
          {running ? "Connecting…" : `Connect to all (${devices.length})`}
        </button>
      </div>
      <p className="muted">
        Connecting only reads from the FortiGates (REST GET and read-only CLI). Results stay in memory and are cleared when FortyCollect
        closes or locks. Click a FortiGate in the list on the left to connect to it and open it.
      </p>
      {error && <div className="callout callout-error">{error}</div>}

      <div className="kpis">
        <Kpi label="FortiGates" value={`${snapByDevice.size}/${devices.length}`} sub="connected" />
        <Kpi label="FortiSwitches" value={totals.sw} sub={totals.swOff ? `${totals.swOff} offline` : "all online or unknown"} bad={totals.swOff > 0} />
        <Kpi label="FortiAPs" value={totals.ap} sub={totals.apOff ? `${totals.apOff} offline` : "all online or unknown"} bad={totals.apOff > 0} />
        <Kpi label="High/critical findings" value={totals.high} bad={totals.high > 0} />
      </div>

      <table className="table">
        <thead>
          <tr>
            <th>FortiGate</th>
            <th>Customer / site</th>
            <th>Model · FortiOS</th>
            <th>Health</th>
            <th>CPU / mem</th>
            <th>Switches</th>
            <th>APs</th>
            <th>Score</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {shown.map(({ d, customer, site, label }) => {
            const s = snapByDevice.get(d.id);
            const st = rows[d.id] ?? {};
            return (
              <tr key={d.id} className={s ? "clickable" : ""} onClick={() => s && open(s.id)}>
                <td>
                  <b>{s?.hostname ?? d.name}</b>
                  <div className="muted small">{d.host}</div>
                </td>
                <td>
                  {customer}
                  <div className="muted small">{site}</div>
                </td>
                <td>
                  {s ? `${s.model ?? ""} · ${s.version ?? ""}` : <span className="muted">not connected</span>}
                  {s?.kind === "ssh" && <div className="muted small">SSH only</div>}
                </td>
                <td>
                  {st.busy ? (
                    <span className="muted">connecting…</span>
                  ) : st.error ? (
                    <span className="pill pill-danger" title={st.error}>
                      {st.error.length > 40 ? st.error.slice(0, 40) + "…" : st.error}
                    </span>
                  ) : s ? (
                    s.high > 0 ? <span className="pill pill-danger">{s.high} high</span> : <span className="pill pill-ok">ok</span>
                  ) : null}
                </td>
                <td>{s && s.cpu != null ? `${Math.round(s.cpu)}% / ${Math.round(s.mem ?? 0)}%` : ""}</td>
                <td>{s ? <Online total={s.switches} off={s.switches_offline} /> : ""}</td>
                <td>{s ? <Online total={s.aps} off={s.aps_offline} /> : ""}</td>
                <td>{s ? <Score v={s.score} /> : ""}</td>
                <td onClick={(e) => e.stopPropagation()}>
                  <button className="btn btn-small btn-primary" disabled={st.busy} onClick={() => connect(d, label, true)}>
                    {s ? "Refresh" : "Connect"}
                  </button>
                </td>
              </tr>
            );
          })}
          {devices.length === 0 && (
            <tr>
              <td colSpan={9}>
                <div className="empty">
                  <h2>No FortiGates yet</h2>
                  <button className="btn btn-primary" onClick={onAdd}>
                    + Add FortiGate
                  </button>
                </div>
              </td>
            </tr>
          )}
        </tbody>
      </table>

      {files.length > 0 && (
        <>
          <h2>Config files (offline analysis)</h2>
          <table className="table">
            <thead>
              <tr>
                <th>File</th>
                <th>Hostname</th>
                <th>Model · FortiOS</th>
                <th>Switches</th>
                <th>APs</th>
                <th>Findings</th>
                <th>Score</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {files.map((s) => (
                <tr key={s.id} className="clickable" onClick={() => open(s.id)}>
                  <td className="mono small">{s.label}</td>
                  <td>{s.hostname}</td>
                  <td>
                    {s.model} · {s.version}
                  </td>
                  <td>{s.switches}</td>
                  <td>{s.aps}</td>
                  <td>{s.findings}</td>
                  <td>
                    <Score v={s.score} />
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <button className="btn btn-small btn-ghost" onClick={() => net.snapshotRemove(s.id).then(reloadSnapshots)}>
                      Close
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}

export function Kpi({ label, value, sub, bad }: { label: string; value: string | number; sub?: string; bad?: boolean }) {
  return (
    <div className={`kpi ${bad ? "kpi-bad" : ""}`}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value}</div>
      {sub && <div className="kpi-sub">{sub}</div>}
    </div>
  );
}

export function Score({ v }: { v: number }) {
  const cls = v >= 80 ? "ok" : v >= 50 ? "warn" : "bad";
  return <span className={`score score-${cls}`}>{v}</span>;
}

function Online({ total, off }: { total: number; off: number }) {
  if (total === 0) return <span className="muted">0</span>;
  return (
    <span>
      {total}
      {off > 0 && <span className="pill pill-danger" style={{ marginLeft: 6 }}>{off} down</span>}
    </span>
  );
}
