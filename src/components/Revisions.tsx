import { useEffect, useMemo, useState } from "react";
import { errText, net, RevisionMeta, SectionDiff, SnapshotView } from "../api";

function when(at: string) {
  const d = new Date(at);
  return isNaN(d.getTime()) ? at : d.toLocaleString();
}

/**
 * Saved configuration revisions of one FortiGate (stored encrypted).
 * A revision is written whenever a connect sees a changed configuration, and
 * after every push from FortyCollect.
 */
export function Revisions({ v }: { v: SnapshotView }) {
  const dev = v.device_id;
  const [list, setList] = useState<RevisionMeta[]>([]);
  const [from, setFrom] = useState<string | null>(null);
  const [to, setTo] = useState<string | null>(null);
  const [diff, setDiff] = useState<SectionDiff[] | null>(null);
  const [text, setText] = useState<{ id: string; body: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const [q, setQ] = useState("");

  useEffect(() => {
    if (!dev) return;
    net
      .revisionsList(dev)
      .then((l) => {
        setList(l);
        if (l.length >= 2) {
          setFrom(l[l.length - 2].id);
          setTo(l[l.length - 1].id);
        } else if (l.length === 1) setTo(l[0].id);
      })
      .catch((e) => setErr(errText(e)));
  }, [dev]);

  useEffect(() => {
    if (!dev || !from || !to || from === to) {
      setDiff(null);
      return;
    }
    net
      .revisionDiff(dev, from, to)
      .then(setDiff)
      .catch((e) => setErr(errText(e)));
  }, [dev, from, to]);

  const shown = useMemo(() => {
    if (!diff) return [];
    const needle = q.trim().toLowerCase();
    return diff
      .filter((d) => all || d.important)
      .map((d) => ({
        ...d,
        changes: needle
          ? d.changes.filter((c) => `${c.key} ${c.label ?? ""} ${c.fields.map((f) => `${f.field} ${f.old ?? ""} ${f.new ?? ""}`).join(" ")}`.toLowerCase().includes(needle))
          : d.changes,
      }))
      .filter((d) => d.changes.length > 0);
  }, [diff, all, q]);

  if (!dev) return <div className="page"><p className="muted">Revisions are kept for connected FortiGates, not for opened files.</p></div>;

  const hidden = diff ? diff.filter((d) => !d.important).reduce((n, d) => n + d.changes.length, 0) : 0;
  const rev = [...list].reverse();

  return (
    <div className="page">
      <h1>Configuration revisions</h1>
      <p className="muted">
        The configuration is saved (encrypted) every time FortyCollect sees it change, and after each push. Pick two revisions to compare. FortiOS encrypts
        passwords anew in every export, so a changed password cannot be shown here.
      </p>
      {err && <div className="callout callout-error">{err}</div>}
      {list.length === 0 && <p className="muted">No revisions yet. Connect to the FortiGate to save the first one.</p>}

      <div className="rev-layout">
        <div className="card rev-list">
          <table className="table">
            <thead>
              <tr>
                <th title="Older revision">From</th>
                <th title="Newer revision">To</th>
                <th>When</th>
                <th>Changes</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rev.map((r) => (
                <tr key={r.id} className={r.id === to ? "sel" : ""}>
                  <td>
                    <input type="radio" name="from" checked={from === r.id} onChange={() => setFrom(r.id)} />
                  </td>
                  <td>
                    <input type="radio" name="to" checked={to === r.id} onChange={() => setTo(r.id)} />
                  </td>
                  <td className="nowrap">
                    {when(r.at)}
                    <div className="muted small">
                      {r.source}
                      {r.version ? ` · FortiOS ${r.version}` : ""}
                      {r.note ? ` · ${r.note}` : ""}
                    </div>
                  </td>
                  <td className="small">{r.summary.slice(0, 3).join("; ") || "—"}{r.summary.length > 3 ? " …" : ""}</td>
                  <td>
                    <button className="btn btn-small" onClick={() => net.revisionText(dev, r.id).then((body) => setText({ id: r.id, body })).catch((e) => setErr(errText(e)))}>
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="rev-diff">
          {from && to && from !== to && (
            <div className="toolbar">
              <input placeholder="Search in changes…" value={q} onChange={(e) => setQ(e.target.value)} />
              <label className="check">
                <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Show all sections
                {!all && hidden > 0 ? ` (${hidden} more changes)` : ""}
              </label>
            </div>
          )}
          {diff && shown.length === 0 && <p className="muted">No {all ? "" : "important "}differences between these revisions.</p>}
          {shown.map((d) => (
            <div key={`${d.vdom}|${d.section}`} className="card diff-section">
              <h3>
                {d.vdom && <span className="pill">{d.vdom}</span>} config {d.section}
                <span className="muted small"> · {d.changes.length} object{d.changes.length === 1 ? "" : "s"}</span>
              </h3>
              {d.changes.map((c, i) => (
                <details key={i} className={`diff-obj diff-${c.kind}`} open={d.changes.length <= 8}>
                  <summary>
                    <span className={`tag tag-${c.kind}`}>{c.kind}</span> <b>{c.key || "(settings)"}</b>
                    {c.label && c.label !== c.key ? <span className="muted"> · {c.label}</span> : null}
                  </summary>
                  {c.fields.length > 0 && (
                    <table className="table diff-fields">
                      <tbody>
                        {c.fields.map((f) => (
                          <tr key={f.field}>
                            <td className="mono">{f.field}</td>
                            <td className="mono diff-old">{f.old ?? ""}</td>
                            <td className="mono diff-new">{f.new ?? ""}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </details>
              ))}
            </div>
          ))}
        </div>
      </div>

      {text && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal modal-wide">
            <header>
              <h2 className="grow">Revision {when(list.find((r) => r.id === text.id)?.at ?? "")}</h2>
              <button className="btn btn-small" onClick={() => navigator.clipboard.writeText(text.body)}>
                Copy
              </button>
            </header>
            <pre className="payload output">{text.body}</pre>
            <footer>
              <button className="btn" onClick={() => setText(null)} autoFocus>
                Close
              </button>
            </footer>
          </div>
        </div>
      )}
    </div>
  );
}
