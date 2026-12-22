import { FormEvent, useMemo, useState } from "react";
import { net, PathReport, PathRoute, SnapshotView } from "../api";
import { useLive } from "./useLive";

const routeText = (r: PathRoute | null) =>
  r ? [r.interface && `out of ${r.interface}`, r.gateway ? `through ${r.gateway}` : "directly connected", r.network && `(route ${r.network})`].filter(Boolean).join(" ") : "no route found";

/** Ask the FortiGate which route and policy a connection would use. */
export function PathCheck({ v, label }: { v: SnapshotView; label: string }) {
  const s = v.snapshot;
  const [f, setF] = useState({ src: "", dst: "", dport: "443", protocol: "tcp" as "tcp" | "udp" | "icmp", srcintf: "", vdom: "" });
  const { data: r, error, busy, load } = useLive<PathReport>(v.device_id, label);
  const policy = useMemo(() => (r?.policy_id ? s.policies.find((p) => p.id === r.policy_id && (!s.system.vdom_mode || !r.vdom || p.vdom === r.vdom)) : undefined), [r, s]);

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Path check</h1>
        <div className="callout callout-warn">The path check asks a live FortiGate. Open a FortiGate from the Dashboard (not a config file).</div>
      </div>
    );
  }

  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((p) => ({ ...p, [k]: e.target.value }));
  const icmp = f.protocol === "icmp";
  const ready = f.src.trim() && f.dst.trim() && (icmp || Number(f.dport) > 0);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (ready) load((id) => net.pathCheck(id, { src: f.src.trim(), dst: f.dst.trim(), dport: icmp ? null : Number(f.dport), protocol: f.protocol, srcintf: f.srcintf || null, vdom: f.vdom || null }));
  };

  return (
    <div className="page">
      <h1>Path check</h1>
      <p className="muted">
        Why is this traffic blocked, or which policy lets it through? The FortiGate looks up the routes and the policy itself. No traffic is
        generated and nothing is changed.
      </p>
      <form className="card" onSubmit={submit}>
        <div className="path-form">
          <label className="field">
            <span>From (IP)</span>
            <input name="src" autoFocus placeholder="10.0.10.25" value={f.src} onChange={set("src")} spellCheck={false} />
          </label>
          <label className="field">
            <span>To (IP)</span>
            <input name="dst" placeholder="8.8.8.8" value={f.dst} onChange={set("dst")} spellCheck={false} />
          </label>
          <label className="field">
            <span>Protocol</span>
            <select value={f.protocol} onChange={set("protocol")}>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP (ping)</option>
            </select>
          </label>
          <label className="field">
            <span>Port</span>
            <input name="dport" type="number" min={1} max={65535} value={icmp ? "" : f.dport} onChange={set("dport")} disabled={icmp} />
          </label>
          <label className="field">
            <span>Incoming interface</span>
            <select value={f.srcintf} onChange={set("srcintf")}>
              <option value="">find it from the route</option>
              {s.interfaces.map((i) => (
                <option key={`${i.vdom}/${i.name}`}>{i.name}</option>
              ))}
            </select>
          </label>
          {s.system.vdom_mode && (
            <label className="field">
              <span>VDOM</span>
              <select value={f.vdom} onChange={set("vdom")}>
                <option value="">default</option>
                {s.system.vdoms.map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
          )}
          <button className="btn btn-primary" disabled={!ready || busy}>
            {busy ? "Checking…" : "Check"}
          </button>
        </div>
      </form>
      {error && <div className="callout callout-error">{error}</div>}
      {r && (
        <div className="card">
          <div className={`verdict verdict-${r.verdict}`}>
            <span className={`tag ${r.verdict === "allowed" ? "tag-ok" : r.verdict === "blocked" ? "tag-bad" : ""}`}>{r.verdict}</span> {r.headline}
          </div>
          <dl className="kv">
            <dt>Comes in on</dt>
            <dd>{r.srcintf ?? "unknown"}</dd>
            <dt>Route to the destination</dt>
            <dd>{routeText(r.dst_route)}</dd>
            <dt>Route back to the source</dt>
            <dd>{routeText(r.src_route)}</dd>
            <dt>Policy</dt>
            <dd>
              {r.policy_id ? `${r.policy_id}${r.policy_name ? ` · ${r.policy_name}` : ""}` : r.verdict === "unknown" ? "unknown" : "none (implicit deny)"}
              {policy && (
                <div className="muted small">
                  {policy.srcintf.join(", ")} to {policy.dstintf.join(", ")} · {policy.srcaddr.join(", ")} to {policy.dstaddr.join(", ")} · {policy.service.join(", ")} · {policy.action}
                  {policy.nat ? " · NAT" : ""}
                  {policy.profiles.length ? ` · ${policy.profiles.join(", ")}` : ""}
                </div>
              )}
            </dd>
          </dl>
          {r.notes.length > 0 && (
            <ul className="bullets">
              {r.notes.map((x, i) => (
                <li key={i}>{x}</li>
              ))}
            </ul>
          )}
          {r.errors.length > 0 && <div className="callout callout-warn small">{r.errors.join("; ")}</div>}
          <details>
            <summary className="small muted">Lookups that were made</summary>
            <pre className="payload small">{r.steps.join("\n")}</pre>
          </details>
        </div>
      )}
    </div>
  );
}
