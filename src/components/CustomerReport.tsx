import { useEffect, useState } from "react";
import { errText, net, ReportPart, SnapshotView } from "../api";
import { reportSave } from "../transport";

const PARTS: [ReportPart, string][] = [
  ["findings", "Recommendations"],
  ["affected", "What each recommendation is about (names of policies, admins and so on)"],
  ["firmware", "Firmware and known vulnerabilities"],
  ["interfaces", "Interfaces"],
  ["policies", "Firewall policies"],
  ["switches", "Switches"],
  ["wifi", "Wi-Fi"],
  ["vpn", "VPN"],
];

export function CustomerReport({ v, customer }: { v: SnapshotView; customer: string }) {
  const s = v.snapshot;
  const here = PARTS.filter(([p]) => (p === "switches" ? s.switches.length : p === "wifi" ? s.aps.length || s.ssids.length : p === "vpn" ? s.vpns.length : true));
  const [name, setName] = useState(customer);
  const [note, setNote] = useState("");
  // The policies are the most sensitive part, so they are only added on request.
  const [parts, setParts] = useState<ReportPart[]>(here.map(([p]) => p).filter((p) => p !== "policies"));
  const [doc, setDoc] = useState<{ html: string; file_name: string } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let old = false;
    // The old preview can't be saved once something was changed.
    setDoc(null);
    setMsg(null);
    const wait = setTimeout(() => {
      net.customerReport(v.id, { customer: name, note, parts }).then(
        (d) => {
          if (old) return;
          setDoc(d);
          setError(null);
        },
        (e) => !old && setError(errText(e)),
      );
    }, 300);
    return () => {
      old = true;
      clearTimeout(wait);
    };
  }, [v, name, note, parts]);

  async function save() {
    if (!doc) return;
    try {
      const where = await reportSave(doc.html, doc.file_name);
      if (where) setMsg(`Saved to ${where}`);
    } catch (e) {
      setError(errText(e));
    }
  }

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Customer report</h1>
        <button className="btn btn-primary" onClick={save} disabled={!doc}>
          Save report…
        </button>
      </div>
      <p className="muted">
        One file to hand over, made on this computer. It never holds passwords, keys, comments or CLI. Read the preview before you save: the file is exactly what
        you see. For a PDF, open the file and print it.
      </p>
      {error && <div className="callout callout-error">{error}</div>}
      {msg && <div className="callout">{msg}</div>}
      <div className="report">
        <div className="card">
          <label>
            Customer
            <input name="customer" value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label>
            Your note (optional)
            <textarea name="note" rows={5} value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
          {here.map(([p, label]) => (
            <label key={p} className="check">
              <input type="checkbox" checked={parts.includes(p)} disabled={p === "affected" && !parts.includes("findings")} onChange={(e) => setParts(e.target.checked ? [...parts, p] : parts.filter((x) => x !== p))} />
              <span>{label}</span>
            </label>
          ))}
        </div>
        {/* No scripts, forms or links out: the sandbox allows nothing. */}
        <iframe title="Preview of the report" sandbox="" srcDoc={doc?.html ?? ""} />
      </div>
    </div>
  );
}
