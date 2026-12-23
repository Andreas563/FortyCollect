import { Fragment, useEffect, useState } from "react";
import { api, AuditReport, errText } from "../api";

const LABEL: Record<string, string> = {
  write_mode_enabled: "Write mode on",
  write_mode_disabled: "Write mode off",
  staged: "Staged",
  confirmed: "Confirmed",
  cancelled: "Cancelled",
  rejected: "Rejected",
  sent: "Sent",
  failed: "Not sent",
  identity_pinned: "Key/cert trusted",
};

export function AuditView() {
  const [r, setR] = useState<AuditReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  const load = () => api.auditRead().then(setR).catch((e) => setError(errText(e)));
  useEffect(() => {
    load();
  }, []);

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Audit log</h1>
        <button className="btn" onClick={load}>Refresh</button>
      </div>
      <p className="muted">
        Every write attempt is recorded here, encrypted on disk and hash-chained so that removed or edited entries are detected. Passwords and
        keys in commands are masked. The SHA-256 is of the exact text that was shown and sent.
      </p>
      {error && <div className="callout callout-error">{error}</div>}
      {r && (
        <div className={`callout ${r.intact ? "callout-ok" : "callout-error"}`}>
          {r.intact ? `Log intact · ${r.entries.length} entries` : `Log integrity problem: ${r.problems.join("; ")}`}
        </div>
      )}
      <table className="table">
        <thead>
          <tr>
            <th>#</th>
            <th>Time</th>
            <th>Event</th>
            <th>Device</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {r?.entries
            .slice()
            .reverse()
            .map((e) => (
              <Fragment key={e.seq}>
                <tr className={e.rendered ? "clickable" : ""} onClick={() => e.rendered && setOpen(open === e.seq ? null : e.seq)}>
                  <td className="mono">{e.seq}</td>
                  <td className="nowrap">{new Date(e.at).toLocaleString()}</td>
                  <td><span className={`pill pill-${e.event}`}>{LABEL[e.event] ?? e.event}</span></td>
                  <td>{e.device_label ?? ""}</td>
                  <td>{e.detail}</td>
                </tr>
                {open === e.seq && e.rendered && (
                  <tr>
                    <td colSpan={5}>
                      <pre className="payload">{e.rendered}</pre>
                      <div className="mono small muted">SHA-256 {e.digest}</div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
        </tbody>
      </table>
    </div>
  );
}
