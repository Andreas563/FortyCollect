import { useState } from "react";
import { api, CustomerSummary, DeviceInput, DeviceSummary, errText, StagedWrite } from "../api";
import { CommandComposer } from "./CommandComposer";
import { ManageSel as Sel } from "./SideTree";

interface Props {
  data: CustomerSummary[];
  reload: () => Promise<void>;
  onStaged: (s: StagedWrite) => void;
  sel: Sel;
  setSel: (s: Sel) => void;
  /** Open the form that adds a FortiGate to this customer and site. */
  onAdd: (customer: string, site: string) => void;
  /** Connect to a FortiGate (read-only) and open it. */
  onConnect: (d: DeviceSummary) => void;
}

export function Inventory({ data, reload, onStaged, sel, setSel, onAdd, onConnect }: Props) {
  const [filter, setFilter] = useState("");
  const [error, setError] = useState<string | null>(null);

  const run = async (f: () => Promise<unknown>) => {
    setError(null);
    try {
      await f();
      await reload();
    } catch (e) {
      setError(errText(e));
    }
  };

  const q = filter.trim().toLowerCase();
  const match = (s: string) => !q || s.toLowerCase().includes(q);
  const counts = data.reduce(
    (a, c) => ({ sites: a.sites + c.sites.length, devices: a.devices + c.sites.reduce((n, s) => n + s.devices.length, 0) }),
    { sites: 0, devices: 0 },
  );

  return (
    <div className="page">
      {error && <div className="callout callout-error">{error}</div>}
      {sel.kind === "none" ? (
        <div className="card">
          <h2>Customers</h2>
          <p className="muted small">
            {data.length} customers · {counts.sites} sites · {counts.devices} FortiGates. Credentials are stored encrypted and never shown again after you
            save them.
          </p>
          <div className="row">
            <input placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} />
            <AddChild label="+ Customer" onAdd={(n) => run(async () => { const id = await api.customerAdd(n); await api.siteAdd(id, "Main site"); onAdd(n, "Main site"); })} />
          </div>
          <table className="table" style={{ marginTop: 12 }}>
            <tbody>
              {data.filter((c) => match(c.name)).map((c) => (
                <tr key={c.id} className="clickable" onClick={() => setSel({ kind: "customer", id: c.id })}>
                  <td>
                    <b>{c.name}</b>
                  </td>
                  <td className="muted small">
                    {c.sites.length} site(s) · {c.sites.reduce((n, s) => n + s.devices.length, 0)} FortiGate(s)
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          <div className="row" style={{ marginBottom: 8 }}>
            <button className="btn btn-small btn-ghost" onClick={() => setSel({ kind: "none" })}>
              ← All customers
            </button>
          </div>
          <Detail data={data} sel={sel} setSel={setSel} run={run} onStaged={onStaged} onAdd={onAdd} onConnect={onConnect} />
        </>
      )}
    </div>
  );
}

function Detail({
  data,
  sel,
  setSel,
  run,
  onStaged,
  onAdd,
  onConnect,
}: {
  data: CustomerSummary[];
  sel: Sel;
  setSel: (s: Sel) => void;
  run: (f: () => Promise<unknown>) => Promise<void>;
  onStaged: (s: StagedWrite) => void;
  onAdd: (customer: string, site: string) => void;
  onConnect: (d: DeviceSummary) => void;
}) {
  if (sel.kind === "customer") {
    const c = data.find((x) => x.id === sel.id);
    if (!c) return null;
    return (
      <NamedEntity
        title="Customer"
        name={c.name}
        notes={c.notes}
        onSave={(n, notes) => run(() => api.customerUpdate(c.id, n, notes))}
        onDelete={() => run(async () => { await api.customerDelete(c.id); setSel({ kind: "none" }); })}
        deleteWarning={`Delete ${c.name} with ${c.sites.length} site(s) and all stored credentials?`}
        extra={
          <>
            {c.sites.map((s) => (
              <button key={"e" + s.id} className="btn btn-ghost" onClick={() => setSel({ kind: "site", id: s.id, customerId: c.id })}>
                Site: {s.name} ({s.devices.length})
              </button>
            ))}
            <AddChild label="+ Site" onAdd={(n) => run(() => api.siteAdd(c.id, n))} />
            {c.sites.map((s) => (
              <button key={s.id} className="btn" onClick={() => onAdd(c.name, s.name)}>
                + FortiGate{c.sites.length > 1 ? ` in ${s.name}` : ""}
              </button>
            ))}
          </>
        }
      />
    );
  }
  if (sel.kind === "site") {
    const c = data.find((x) => x.sites.some((y) => y.id === sel.id));
    const s = c?.sites.find((x) => x.id === sel.id);
    if (!c || !s) return null;
    return (
      <NamedEntity
        title="Site"
        name={s.name}
        notes={s.notes}
        onSave={(n, notes) => run(() => api.siteUpdate(s.id, n, notes))}
        onDelete={() => run(async () => { await api.siteDelete(s.id); setSel({ kind: "none" }); })}
        deleteWarning={`Delete site ${s.name} with ${s.devices.length} FortiGate(s) and their credentials?`}
        extra={
          <button className="btn" onClick={() => onAdd(c.name, s.name)}>
            + FortiGate
          </button>
        }
      />
    );
  }
  if (sel.kind === "device") {
    const d = data.flatMap((c) => c.sites).flatMap((s) => s.devices).find((x) => x.id === sel.id);
    if (!d) return null;
    return (
      <>
        <div className="row" style={{ marginBottom: 12 }}>
          <button className="btn btn-primary" onClick={() => onConnect(d)} disabled={!d.has_api_token && !(d.ssh_username && (d.has_ssh_password || d.has_ssh_key))}>
            Connect (read-only)
          </button>
          {!d.has_api_token && !(d.ssh_username && (d.has_ssh_password || d.has_ssh_key)) && (
            <span className="muted small">Add a REST API token or SSH username and password below to connect.</span>
          )}
        </div>
        <DeviceForm
          key={d.id}
          device={d}
          onSave={(input) => run(() => api.deviceUpdate(d.id, input))}
          onDelete={() => run(async () => { await api.deviceDelete(d.id); setSel({ kind: "none" }); })}
        />
        <CommandComposer device={d} onStaged={onStaged} />
      </>
    );
  }
  return (
    <div className="empty">
      <img src="/logo.svg" alt="" width={72} height={72} />
      <h2>Select a customer, site or FortiGate</h2>
      <p className="muted">Credentials are stored encrypted and never shown again after you save them.</p>
    </div>
  );
}

function NamedEntity(props: {
  title: string;
  name: string;
  notes: string;
  onSave: (name: string, notes: string) => void;
  onDelete: () => void;
  deleteWarning: string;
  extra?: React.ReactNode;
}) {
  const [name, setName] = useState(props.name);
  const [notes, setNotes] = useState(props.notes);
  const [confirmDel, setConfirmDel] = useState(false);
  return (
    <div className="card" key={props.name}>
      <h2>{props.title}</h2>
      <label className="field">
        <span>Name</span>
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label className="field">
        <span>Notes</span>
        <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
      </label>
      <div className="row">
        <button className="btn btn-primary" onClick={() => props.onSave(name, notes)}>
          Save
        </button>
        {props.extra}
        <span className="grow" />
        {confirmDel ? (
          <span className="row">
            <span className="small">{props.deleteWarning}</span>
            <button className="btn btn-danger btn-small" onClick={props.onDelete}>Delete</button>
            <button className="btn btn-small" onClick={() => setConfirmDel(false)}>Keep</button>
          </span>
        ) : (
          <button className="btn btn-ghost" onClick={() => setConfirmDel(true)}>Delete…</button>
        )}
      </div>
    </div>
  );
}

function AddChild({ label, onAdd }: { label: string; onAdd: (name: string) => void }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  if (!open) return <button className="btn" onClick={() => setOpen(true)}>{label}</button>;
  return (
    <span className="row">
      <input autoFocus placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === "Enter" && name.trim() && (onAdd(name), setOpen(false), setName(""))} />
      <button className="btn btn-primary btn-small" disabled={!name.trim()} onClick={() => { onAdd(name); setOpen(false); setName(""); }}>Add</button>
    </span>
  );
}

function SecretField({ label, stored, value, onChange, multiline }: { label: string; stored: boolean; value: string | undefined; onChange: (v: string | undefined) => void; multiline?: boolean }) {
  const removing = value === "";
  const placeholder = stored ? "Stored securely. Leave blank to keep." : "Not set";
  return (
    <label className="field">
      <span>
        {label} {stored && !removing && <span className="pill pill-ok">stored</span>}
        {removing && <span className="pill pill-danger">will be removed</span>}
      </span>
      <span className="row">
        {multiline ? (
          <textarea className="mono grow" rows={3} placeholder={placeholder} value={value ?? ""} onChange={(e) => onChange(e.target.value || undefined)} autoComplete="off" spellCheck={false} />
        ) : (
          <input className="grow" type="password" placeholder={placeholder} value={value ?? ""} onChange={(e) => onChange(e.target.value || undefined)} autoComplete="new-password" />
        )}
        {stored && (
          <button type="button" className="btn btn-small btn-ghost" onClick={() => onChange(removing ? undefined : "")}>
            {removing ? "Undo" : "Remove"}
          </button>
        )}
      </span>
    </label>
  );
}

function DeviceForm({ device, onSave, onDelete }: { device: DeviceSummary; onSave: (i: DeviceInput) => void; onDelete: () => void }) {
  const [f, setF] = useState<DeviceInput>({
    name: device.name,
    host: device.host,
    api_port: device.api_port,
    ssh_port: device.ssh_port,
    vdom: device.vdom ?? "",
    notes: device.notes,
    ssh_username: device.ssh_username ?? "",
  });
  const [confirmDel, setConfirmDel] = useState(false);
  const set = <K extends keyof DeviceInput>(k: K, v: DeviceInput[K]) => setF((p) => ({ ...p, [k]: v }));

  const save = () => {
    onSave(f);
    // Clear secret inputs from memory as soon as they are handed to Rust.
    setF((p) => ({ ...p, api_token: undefined, ssh_password: undefined, ssh_private_key: undefined }));
  };

  return (
    <div className="card">
      <h2>{device.name}</h2>
      <div className="grid2">
        <label className="field"><span>Name</span><input value={f.name} onChange={(e) => set("name", e.target.value)} /></label>
        <label className="field"><span>Host / IP</span><input value={f.host} onChange={(e) => set("host", e.target.value)} placeholder="fw01.example.net or 10.0.0.1" /></label>
        <label className="field"><span>HTTPS port</span><input type="number" min={1} max={65535} value={f.api_port} onChange={(e) => set("api_port", Number(e.target.value))} /></label>
        <label className="field"><span>SSH port</span><input type="number" min={1} max={65535} value={f.ssh_port} onChange={(e) => set("ssh_port", Number(e.target.value))} /></label>
        <label className="field"><span>VDOM (optional)</span><input value={f.vdom} onChange={(e) => set("vdom", e.target.value)} placeholder="root" /></label>
        <label className="field"><span>SSH username</span><input value={f.ssh_username} onChange={(e) => set("ssh_username", e.target.value)} autoComplete="off" /></label>
      </div>
      <SecretField label="REST API token" stored={!!device.has_api_token} value={f.api_token} onChange={(v) => set("api_token", v)} />
      <SecretField label="SSH password" stored={!!device.has_ssh_password} value={f.ssh_password} onChange={(v) => set("ssh_password", v)} />
      <SecretField label="SSH private key (OpenSSH PEM)" stored={!!device.has_ssh_key} value={f.ssh_private_key} onChange={(v) => set("ssh_private_key", v)} multiline />
      <label className="field"><span>Notes</span><textarea rows={2} value={f.notes} onChange={(e) => set("notes", e.target.value)} /></label>
      <p className="muted small">
        HTTPS certificate: {device.tls_fingerprint ?? "learned on the first connect"} · SSH host key: {device.ssh_host_key ?? "learned on the first connect"}
      </p>
      <p className="muted small">Right-click the FortiGate in the list and choose "Set up REST API user" to create a read-only API key in one step. Pushing changes uses the SSH login.</p>
      <div className="row">
        <button className="btn btn-primary" onClick={save} disabled={!f.name.trim() || !f.host.trim()}>
          Save
        </button>
        <span className="grow" />
        {confirmDel ? (
            <span className="row">
              <span className="small">Delete this FortiGate and its credentials?</span>
              <button className="btn btn-danger btn-small" onClick={onDelete}>Delete</button>
              <button className="btn btn-small" onClick={() => setConfirmDel(false)}>Keep</button>
            </span>
          ) : (
            <button className="btn btn-ghost" onClick={() => setConfirmDel(true)}>Delete…</button>
          )}
      </div>
    </div>
  );
}
