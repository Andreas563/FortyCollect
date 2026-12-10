import { useMemo, useState } from "react";
import { Finding, Severity, SnapshotView } from "../api";
import { adhoc, useChanges } from "../changes";
import { Score } from "./Fleet";

const SEV: Severity[] = ["critical", "high", "medium", "low", "info"];

export function FindingCard({ f, compact, v, label }: { f: Finding; compact?: boolean; v: SnapshotView; label: string }) {
  const c = useChanges();
  const [open, setOpen] = useState(false);
  const inList = !!c.forKey(label, `fix:${f.id}`);
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    if (!f.fix) return;
    await navigator.clipboard.writeText(f.fix.join("\n") + "\n");
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <div className={`finding sev-${f.severity}`}>
      <div className="finding-head" onClick={() => setOpen(!open)}>
        <span className={`sev sev-${f.severity}`}>{f.severity}</span>
        <span className="grow">{f.title}</span>
        {!compact && <span className="muted small">{f.category}</span>}
        {f.fix && <span className="tag">fix available</span>}
        <span className="muted">{open ? "▾" : "▸"}</span>
      </div>
      {open && (
        <div className="finding-body">
          <p>{f.detail}</p>
          {f.evidence.length > 0 && (
            <ul className="evidence">
              {f.evidence.slice(0, 50).map((e, i) => (
                <li key={i} className="mono small">
                  {e}
                </li>
              ))}
              {f.evidence.length > 50 && <li className="muted small">…and {f.evidence.length - 50} more</li>}
            </ul>
          )}
          {f.fix && (
            <>
              <div className="small muted">Suggested CLI</div>
              <pre className="payload">{f.fix.join("\n")}</pre>
              {f.fix_warning && <div className="callout callout-warn small">{f.fix_warning}</div>}
              <div className="row" style={{ marginTop: 8 }}>
                <button className="btn btn-small" onClick={copy}>
                  {copied ? "Copied" : "Copy"}
                </button>
                <button
                  className="btn btn-small"
                  disabled={inList}
                  onClick={() => c.upsert({ device_id: v.device_id, device_label: label, key: `fix:${f.id}`, title: `Fix: ${f.title}`, lines: f.fix! })}
                  title="Add to the change list. Nothing is sent."
                >
                  {inList ? "In changes ✓" : "Add to changes"}
                </button>
                {c.armed && v.device_id && (
                  <button className="btn btn-small btn-danger" onClick={() => c.push([adhoc(v.device_id, label, `Fix: ${f.title}`, f.fix!)])} title="Push only this fix">
                    Push this fix…
                  </button>
                )}
                {!v.device_id && <span className="muted small">Offline file: copy the CLI, or connect to the FortiGate to push it from here.</span>}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export function BestPractice({ v, label }: { v: SnapshotView; label: string }) {
  const [sev, setSev] = useState<Set<Severity>>(new Set(SEV));
  const [cat, setCat] = useState<string>("all");
  const cats = useMemo(() => Array.from(new Set(v.report.findings.map((f) => f.category))).sort(), [v]);
  const list = v.report.findings.filter((f) => sev.has(f.severity) && (cat === "all" || f.category === cat));

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Best practice & cleanup</h1>
        <Score v={v.report.score} />
      </div>
      <p className="muted">
        Checks for FortiOS 7.4+ hardening, policy hygiene, unused objects, HA, wireless, VPN and (when live) health. Add fixes to the
        change list, or in write mode push a single fix. Every push shows the exact CLI first.
      </p>
      <div className="row">
        {SEV.map((s) => (
          <button
            key={s}
            className={`chip sev-${s} ${sev.has(s) ? "on" : ""}`}
            onClick={() => {
              const n = new Set(sev);
              if (n.has(s)) n.delete(s);
              else n.add(s);
              setSev(n);
            }}
          >
            {s} {v.report.counts[s] ?? 0}
          </button>
        ))}
        <span className="grow" />
        <select value={cat} onChange={(e) => setCat(e.target.value)}>
          <option value="all">All categories</option>
          {cats.map((c) => (
            <option key={c}>{c}</option>
          ))}
        </select>
      </div>
      <div>
        {list.map((f) => (
          <FindingCard key={f.id} f={f} v={v} label={label} />
        ))}
        {list.length === 0 && <p className="muted">Nothing to show with these filters.</p>}
      </div>
    </div>
  );
}
