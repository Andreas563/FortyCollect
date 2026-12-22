import { useCallback, useEffect } from "react";
import { HealthReport, net, SnapshotView } from "../api";
import { useLive } from "./useLive";

const DAY = 86400;

function Expires({ at }: { at: number | null }) {
  if (!at) return <span className="muted">no date</span>;
  const left = at - Date.now() / 1000;
  const days = Math.trunc(left / DAY);
  const cls = left < 0 ? "tag-bad" : days < 30 ? "tag-changed" : "tag-ok";
  return (
    <span className="nowrap">
      {new Date(at * 1000).toLocaleDateString()} <span className={`tag ${cls}`}>{left < 0 ? `expired ${-days} d ago` : `${days} d left`}</span>
    </span>
  );
}

const State = ({ ok, children }: { ok: boolean | null; children: React.ReactNode }) => (
  <span className={`tag ${ok == null ? "" : ok ? "tag-ok" : "tag-bad"}`}>{children}</span>
);

const n1 = (v: number | null, unit: string) => (v == null ? "" : `${v.toFixed(1)} ${unit}`);

export function Health({ v, label }: { v: SnapshotView; label: string }) {
  const { data: r, error, busy, load } = useLive<HealthReport>(v.device_id, label);
  const refresh = useCallback(() => load(net.healthFetch), [load]);
  useEffect(() => {
    refresh();
  }, [refresh]);

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Health</h1>
        <div className="callout callout-warn">Health is read live from the FortiGate. Open a FortiGate from the Dashboard (not a config file).</div>
      </div>
    );
  }
  const vd = (x: string | null) => (x && v.snapshot.system.vdom_mode ? ` (${x})` : "");
  const licences = [...(r?.licences ?? [])].sort((a, b) => (a.expires ?? Infinity) - (b.expires ?? Infinity));
  const certs = [...(r?.certificates ?? [])].sort((a, b) => (a.expires ?? Infinity) - (b.expires ?? Infinity));
  const sensors = [...(r?.sensors ?? [])].sort((a, b) => Number(b.alarm) - Number(a.alarm));

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Health</h1>
        <button className="btn btn-primary btn-small" onClick={refresh} disabled={busy}>
          {busy ? "Reading…" : "Refresh"}
        </button>
      </div>
      <p className="muted">WAN link quality, licences, certificates, HA sync, routing neighbours, sensors and unknown access points, read live.</p>
      {error && <div className="callout callout-error">{error}</div>}
      {busy && !r && <p className="muted">Reading from the FortiGate…</p>}
      {r && (
        <>
          {r.errors.length > 0 && <div className="callout callout-warn small">Some data could not be read: {r.errors.join("; ")}</div>}
          <div className="card">
            <h2>What needs attention</h2>
            {r.hints.length === 0 && <p className="muted">Nothing. Everything that could be read looks fine.</p>}
            {r.hints.map((h, i) => (
              <div key={i} className="sugg">
                <span className={`sev sev-${h.severity}`}>{h.severity}</span> <b>{h.title}</b>
                <div className="muted small">{h.detail}</div>
              </div>
            ))}
          </div>
          <div className="grid2-cards">
            {r.sdwan.length > 0 && (
              <Card title="SD-WAN links" head={["Check", "Member", "State", "Latency", "Jitter", "Loss"]}>
                {r.sdwan.map((s, i) => (
                  <tr key={i}>
                    <td>{s.check}{vd(s.vdom)}</td>
                    <td>{s.member}</td>
                    <td><State ok={s.status === "up"}>{s.status}</State>{s.sla_met === 0 && <State ok={false}>SLA missed</State>}</td>
                    <td>{n1(s.latency_ms, "ms")}</td>
                    <td>{n1(s.jitter_ms, "ms")}</td>
                    <td className={(s.loss_pct ?? 0) > 1 ? "text-bad" : ""}>{n1(s.loss_pct, "%")}</td>
                  </tr>
                ))}
              </Card>
            )}
            {r.neighbours.length > 0 && (
              <Card title="Routing neighbours" head={["Protocol", "Neighbour", "State"]}>
                {r.neighbours.map((n, i) => (
                  <tr key={i}>
                    <td>{n.protocol.toUpperCase()}{vd(n.vdom)}</td>
                    <td className="mono">{n.ip}</td>
                    <td><State ok={n.up}>{n.state}</State></td>
                  </tr>
                ))}
              </Card>
            )}
            {r.ha.length > 0 && (
              <Card title="HA synchronisation" head={["Member", "Role", "Configuration"]}>
                {r.ha.map((h) => (
                  <tr key={h.serial}>
                    <td className="mono">{h.serial}</td>
                    <td>{h.primary ? "primary" : "secondary"}</td>
                    <td>{h.differs.length ? <State ok={false}>differs in {h.differs.join(", ")}</State> : <State ok={true}>in sync</State>}</td>
                  </tr>
                ))}
              </Card>
            )}
            {licences.length > 0 && (
              <Card title="Licences" head={["Service", "Status", "Expires"]}>
                {licences.map((l, i) => (
                  <tr key={i}>
                    <td>{l.name}</td>
                    <td>{l.status.replace(/_/g, " ")}</td>
                    <td><Expires at={l.expires} /></td>
                  </tr>
                ))}
              </Card>
            )}
            {certs.length > 0 && (
              <Card title="Certificates" head={["Name", "Type", "Expires"]}>
                {certs.map((c, i) => (
                  <tr key={i}>
                    <td>
                      {c.name}{vd(c.vdom)}
                      <div className="muted small">{[c.source, c.key].filter(Boolean).join(" · ")}</div>
                    </td>
                    <td>{c.kind}</td>
                    <td><Expires at={c.expires} /></td>
                  </tr>
                ))}
              </Card>
            )}
            {sensors.length > 0 && (
              <Card title="Sensors" head={["Sensor", "Value", "State"]}>
                {sensors.map((s, i) => (
                  <tr key={i}>
                    <td>{s.name}</td>
                    <td>{s.value ?? ""} <span className="muted small">{s.kind}</span></td>
                    <td><State ok={!s.alarm}>{s.alarm ? "alarm" : "ok"}</State></td>
                  </tr>
                ))}
              </Card>
            )}
          </div>
          {r.rogue_aps.length > 0 && (
            <Card title={`Unknown access points nearby (${r.rogue_aps.length})`} head={["SSID", "BSSID", "Channel", "Signal", "Security", "On your network", "Seen by"]}>
              {r.rogue_aps.slice(0, 200).map((a, i) => (
                <tr key={i} className={a.on_wire ? "flagged" : ""}>
                  <td>{a.ssid || <span className="muted">hidden</span>}</td>
                  <td className="mono small">{a.bssid}</td>
                  <td>{a.channel ?? ""}</td>
                  <td>{a.signal_dbm != null ? `${a.signal_dbm} dBm` : ""}</td>
                  <td>{a.security}</td>
                  <td>{a.on_wire ? <State ok={false}>yes</State> : "no"}</td>
                  <td>{a.detected_by}</td>
                </tr>
              ))}
            </Card>
          )}
        </>
      )}
    </div>
  );
}

function Card({ title, head, children }: { title: string; head: string[]; children: React.ReactNode }) {
  return (
    <div className="card health-card">
      <h2>{title}</h2>
      <table className="table">
        <thead>
          <tr>
            {head.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
