import { useEffect, useState } from "react";
import { api, CliClass, DeviceSummary, errText, HttpMethod, StagedWrite } from "../api";

/**
 * Compose a change for one FortiGate. Composing never sends anything: it
 * stages the change in Rust, which returns the exact text for the pop-up.
 */
export function CommandComposer({ device, onStaged }: { device: DeviceSummary; onStaged: (s: StagedWrite) => void }) {
  const [tab, setTab] = useState<"cli" | "api">("cli");
  const [cli, setCli] = useState("");
  const [method, setMethod] = useState<HttpMethod>("PUT");
  const [path, setPath] = useState("/api/v2/cmdb/");
  const [body, setBody] = useState("{\n  \n}");
  const [reason, setReason] = useState("");
  const [classes, setClasses] = useState<CliClass[]>([]);
  const [error, setError] = useState<string | null>(null);

  const lines = cli.split("\n");

  useEffect(() => {
    let alive = true;
    Promise.all(lines.map((l) => (l.trim() ? api.cliClassify(l) : Promise.resolve<CliClass>({ class: "read" }))))
      .then((c) => alive && setClasses(c))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cli]);

  async function stage() {
    setError(null);
    try {
      if (tab === "cli") {
        const ls = lines.map((l) => l.replace(/\s+$/, "")).filter((l) => l.trim());
        onStaged(await api.writeStage(device.id, { kind: "cli", lines: ls }, reason));
      } else {
        let parsed: unknown = null;
        if (method !== "DELETE" && body.trim()) {
          try {
            parsed = JSON.parse(body);
          } catch (e) {
            setError(`Body is not valid JSON: ${errText(e)}`);
            return;
          }
        }
        onStaged(await api.writeStage(device.id, { kind: "api", method, path: path.trim(), body: parsed }, reason));
      }
    } catch (e) {
      setError(errText(e));
    }
  }

  const writeCount = classes.filter((c) => c.class === "write").length;

  return (
    <div className="card">
      <div className="row">
        <h2 className="grow">Send a change</h2>
        <div className="tabs">
          <button className={tab === "cli" ? "active" : ""} onClick={() => setTab("cli")}>SSH CLI</button>
          <button className={tab === "api" ? "active" : ""} onClick={() => setTab("api")}>REST API</button>
        </div>
      </div>
      <p className="muted small">
        Nothing is sent from here. "Review" opens a pop-up with the exact text, and it is only sent after you confirm with write
        mode on.
      </p>

      {tab === "cli" ? (
        <div className="cli-editor">
          <div className="gutter">
            {lines.map((l, i) => {
              const c = classes[i];
              const w = l.trim() && c?.class === "write";
              return (
                <div key={i} className={w ? "g-write" : l.trim() ? "g-read" : ""} title={w && c.class === "write" ? c.why : l.trim() ? "read-only" : ""}>
                  {w ? "W" : l.trim() ? "R" : ""}
                </div>
              );
            })}
          </div>
          <textarea
            className="mono"
            rows={Math.max(6, lines.length + 1)}
            spellCheck={false}
            placeholder={"config system global\n    set admintimeout 10\nend"}
            value={cli}
            onChange={(e) => setCli(e.target.value)}
          />
        </div>
      ) : (
        <>
          <div className="row">
            <select value={method} onChange={(e) => setMethod(e.target.value as HttpMethod)}>
              <option>POST</option>
              <option>PUT</option>
              <option>DELETE</option>
            </select>
            <input className="mono grow" value={path} onChange={(e) => setPath(e.target.value)} spellCheck={false} />
          </div>
          {method !== "DELETE" && (
            <textarea className="mono" rows={8} spellCheck={false} value={body} onChange={(e) => setBody(e.target.value)} />
          )}
        </>
      )}

      <label className="field">
        <span>Reason (saved in the audit log)</span>
        <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. Ticket 4711: shorten admin timeout" />
      </label>
      {tab === "cli" && cli.trim() && (
        <p className="small muted">
          {writeCount === 0 ? "All lines are read-only commands." : `${writeCount} line(s) can change the FortiGate (marked W).`}
        </p>
      )}
      {error && <div className="callout callout-error">{error}</div>}
      <div className="row">
        <button className="btn btn-primary" onClick={stage} disabled={tab === "cli" ? !cli.trim() : !path.trim()}>
          Review…
        </button>
      </div>
    </div>
  );
}
