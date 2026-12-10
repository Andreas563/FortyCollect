import { useMemo, useState } from "react";
import { Finding, Severity, SnapshotView } from "../api";
import { Score } from "./Fleet";

const SEV: Severity[] = ["critical", "high", "medium", "low", "info"];

export function FindingCard({
  f,
  compact,
  canStage,
  onStage,
}: {
  f: Finding;
  compact?: boolean;
  canStage: boolean;
  onStage: (lines: string[], reason: string) => void;
}) {
  const [open, setOpen] = useState(false);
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
                {canStage ? (
                  <button className="btn btn-small btn-primary" onClick={() => onStage(f.fix!, `Best practice: ${f.title}`)}>
                    Review and send…
                  </button>
                ) : (
                  <span className="muted small">Offline file: copy the CLI, or connect to the FortiGate to send it from here.</span>
                )}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export function BestPractice({ v, onStageFix }: { v: SnapshotView; onStageFix: (lines: string[], reason: string) => void }) {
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
        Checks for FortiOS 7.4+ hardening, policy hygiene, unused objects, HA, wireless, VPN and (when live) health. Fixes open the
        confirmation pop-up with the exact CLI before anything is sent.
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
          <FindingCard key={f.id} f={f} canStage={!!v.device_id} onStage={onStageFix} />
        ))}
        {list.length === 0 && <p className="muted">Nothing to show with these filters.</p>}
      </div>
    </div>
  );
}

export function Policies({ v }: { v: SnapshotView }) {
  const [q, setQ] = useState("");
  const ql = q.toLowerCase();
  const live = v.snapshot.source.kind === "live";
  const flagged = new Set(
    v.report.findings
      .filter((f) => f.id.startsWith("policy-"))
      .map((f) => Number(f.id.split("-").pop()))
      .filter((n) => !Number.isNaN(n)),
  );
  const list = v.snapshot.policies.filter(
    (p) =>
      !ql ||
      [p.name, String(p.id), ...p.srcintf, ...p.dstintf, ...p.srcaddr, ...p.dstaddr, ...p.service].some((x) => x.toLowerCase().includes(ql)),
  );
  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Firewall policies</h1>
        <input placeholder="Filter by name, ID, interface, address, service…" value={q} onChange={(e) => setQ(e.target.value)} style={{ minWidth: 320 }} />
      </div>
      <table className="table policy-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Name</th>
            <th>From → To</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Service</th>
            <th>Action</th>
            <th>NAT</th>
            <th>Security</th>
            <th>Log</th>
            {live && <th>Hits</th>}
          </tr>
        </thead>
        <tbody>
          {list.map((p) => (
            <tr key={`${p.vdom}-${p.id}`} className={`${p.enabled ? "" : "disabled"} ${flagged.has(p.id) ? "flagged" : ""}`}>
              <td className="mono">{p.id}</td>
              <td>
                {p.name}
                {p.comments && <div className="muted small">{p.comments}</div>}
              </td>
              <td className="small">
                {p.srcintf.join(", ")} → {p.dstintf.join(", ")}
              </td>
              <td className="small">{p.srcaddr.join(", ")}{p.users.length > 0 && <div className="muted">{p.users.join(", ")}</div>}</td>
              <td className="small">{p.dstaddr.join(", ")}</td>
              <td className="small">{p.service.join(", ")}</td>
              <td>
                <span className={`tag ${p.action === "accept" ? "tag-ok" : "tag-bad"}`}>{p.action}</span>
              </td>
              <td>{p.nat ? "NAT" : ""}</td>
              <td className="small" title={p.profiles.join("\n")}>
                {p.utm ? `${p.profiles.length} profiles` : ""}
              </td>
              <td className={p.logtraffic === "disable" ? "text-bad" : ""}>{p.logtraffic}</td>
              {live && <td className={p.hit_count === 0 ? "muted" : ""}>{p.hit_count?.toLocaleString() ?? ""}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
