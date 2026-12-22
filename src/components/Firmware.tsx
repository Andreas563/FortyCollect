import { SnapshotView } from "../api";

export function Firmware({ v }: { v: SnapshotView }) {
  const f = v.report.firmware;
  const today = new Date().toISOString().slice(0, 10);
  const over = (d: string | null) => (d && d < today ? "text-bad" : "");
  return (
    <div className="page">
      <h1>
        Firmware & upgrade {f.version && <span className="version-badge">FortiOS {f.version}</span>}
      </h1>
      <p className="muted">
        Known vulnerabilities for this version and what an upgrade changes for this configuration. The data ships with FortyCollect and was
        last checked against Fortinet's pages on {f.data_date}. Nothing is looked up online.
      </p>
      {!f.version ? (
        <div className="callout callout-warn">The FortiOS version is not known, so there is nothing to compare.</div>
      ) : (
        <>
          <div className="kpis">
            <Tile label="Running" value={f.version} sub={f.behind ? "newer patch available" : f.latest_in_train ? "newest patch" : "release not in the tables"} bad={f.behind} />
            <Tile label="Newest patch of this release" value={f.latest_in_train ?? "unknown"} />
            <Tile label="Engineering support until" value={f.engineering_support_until ?? "unknown"} cls={over(f.engineering_support_until)} />
            <Tile label="Support ends" value={f.support_until ?? "unknown"} cls={over(f.support_until)} />
          </div>
          <div className="card">
            <h2>Known vulnerabilities ({f.vulnerabilities.length})</h2>
            {f.vulnerabilities.length === 0 && <p className="muted">None of the advisories in the table affect this version.</p>}
            {f.vulnerabilities.length > 0 && (
              <table className="table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Vulnerability</th>
                    <th>Affects this FortiGate?</th>
                    <th>Fixed in</th>
                  </tr>
                </thead>
                <tbody>
                  {f.vulnerabilities.map((x) => (
                    <tr key={x.cve + x.advisory} className={x.applies === false ? "disabled" : ""}>
                      <td>
                        <span className={`sev sev-${x.severity}`}>{x.severity}</span>
                      </td>
                      <td>
                        <b>{x.title}</b> {x.exploited && <span className="tag tag-bad">used in attacks</span>}
                        <div className="muted small mono">
                          {x.cve} · {x.advisory}
                        </div>
                      </td>
                      <td>
                        {x.applies === true ? "Yes" : x.applies === false ? "No" : "Unknown"}
                        <div className="muted small">{x.condition}</div>
                      </td>
                      <td>{x.fixed_in ?? "see advisory"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          <div className="card">
            <h2>Before you upgrade</h2>
            {f.upgrade_notes.length === 0 && <p className="muted">No known changes in newer releases touch what this configuration uses.</p>}
            {f.upgrade_notes.map((n, i) => (
              <div key={i} className="sugg">
                <span className={`sev sev-${n.severity}`}>{n.severity}</span> <span className="tag">from {n.from}</span> <b>{n.title}</b>
                <div className="muted small">{n.detail}</div>
              </div>
            ))}
            <p className="muted small">Check Fortinet's Upgrade Path Tool for the supported steps, and take a configuration backup first.</p>
          </div>
        </>
      )}
    </div>
  );
}

function Tile({ label, value, sub, bad, cls }: { label: string; value: string; sub?: string; bad?: boolean; cls?: string }) {
  return (
    <div className={`kpi ${bad ? "kpi-bad" : ""}`}>
      <div className="kpi-label">{label}</div>
      <div className={`kpi-value ${cls ?? ""}`} style={{ fontSize: 20 }}>
        {value}
      </div>
      {sub && <div className="kpi-sub">{sub}</div>}
    </div>
  );
}
