import { useState } from "react";
import { api, CustomerSummary, DeviceInput, DeviceSummary, errText, StagedWrite } from "../api";
import { CommandComposer } from "./CommandComposer";

type Sel =
  | { kind: "none" }
  | { kind: "customer"; id: string }
  | { kind: "site"; id: string; customerId: string }
  | { kind: "device"; id: string; siteId: string }
  | { kind: "new-device"; siteId: string };

interface Props {
  data: CustomerSummary[];
  reload: () => Promise<void>;
  onStaged: (s: StagedWrite) => void;
}

export function Inventory({ data, reload, onStaged }: Props) {
  const [sel, setSel] = useState<Sel>({ kind: "none" });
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
    <div className="split">
      <aside className="tree">
        <div className="tree-head">
          <input placeholder="Filter customers, sites, devices…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <AddChild label="+ Customer" onAdd={(n) => run(() => api.customerAdd(n))} />
        </div>
        <div className="muted small tree-count">
          {data.length} customers · {counts.sites} sites · {counts.devices} FortiGates
        </div>
        <ul>
          {data.map((c) => {
            const sites = c.sites.filter((s) => match(c.name) || match(s.name) || s.devices.some((d) => match(d.name) || match(d.host)));
            if (q && !match(c.name) && sites.length === 0) return null;
            return (
              <li key={c.id}>
                <button className={`node node-customer ${sel.kind === "customer" && sel.id === c.id ? "active" : ""}`} onClick={() => setSel({ kind: "customer", id: c.id })}>
                  {c.name}
                </button>
                <ul>
                  {sites.map((s) => (
                    <li key={s.id}>
                      <button className={`node node-site ${sel.kind === "site" && sel.id === s.id ? "active" : ""}`} onClick={() => setSel({ kind: "site", id: s.id, customerId: c.id })}>
                        {s.name}
                      </button>
                      <ul>
                        {s.devices
                          .filter((d) => !q || match(c.name) || match(s.name) || match(d.name) || match(d.host))
                          .map((d) => (
                            <li key={d.id}>
                              <button className={`node node-device ${sel.kind === "device" && sel.id === d.id ? "active" : ""}`} onClick={() => setSel({ kind: "device", id: d.id, siteId: s.id })}>
                                <span>{d.name}</span>
                                <span className="muted small">{d.host}</span>
                              </button>
                            </li>
                          ))}
                      </ul>
                    </li>
                  ))}
                </ul>
              </li>
            );
          })}
        </ul>
        {data.length === 0 && <p className="muted pad">No customers yet. Add one to start.</p>}
      </aside>

      <section className="detail">
        {error && <div className="callout callout-error">{error}</div>}
        <Detail data={data} sel={sel} setSel={setSel} run={run} onStaged={onStaged} />
      </section>
    </div>
  );
}

function Detail({
  data,
  sel,
  setSel,
  run,
  onStaged,
}: {
  data: CustomerSummary[];
  sel: Sel;
  setSel: (s: Sel) => void;
  run: (f: () => Promise<unknown>) => Promise<void>;
  onStaged: (s: StagedWrite) => void;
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
        extra={<AddChild label="+ Site" onAdd={(n) => run(() => api.siteAdd(c.id, n))} />}
      />
    );
  }
  if (sel.kind === "site") {
    const s = data.flatMap((c) => c.sites).find((x) => x.id === sel.id);
    if (!s) return null;
    return (
      <NamedEntity
        title="Site"
        name={s.name}
        notes={s.notes}
        onSave={(n, notes) => run(() => api.siteUpdate(s.id, n, notes))}
        onDelete={() => run(async () => { await api.siteDelete(s.id); setSel({ kind: "none" }); })}
        deleteWarning={`Delete site ${s.name} with ${s.devices.length} FortiGate(s) and their credentials?`}
        extra={
          <button className="btn" onClick={() => setSel({ kind: "new-device", siteId: s.id })}>
            + FortiGate
          </button>
        }
      />
    );
  }
  if (sel.kind === "new-device") {
    return (
      <DeviceForm
        key="new"
        onSave={(input) =>
          run(async () => {
            const id = await api.deviceAdd(sel.siteId, input);
            setSel({ kind: "device", id, siteId: sel.siteId });
          })
        }
      />
    );
  }
  if (sel.kind === "device") {
    const d = data.flatMap((c) => c.sites).flatMap((s) => s.devices).find((x) => x.id === sel.id);
    if (!d) return null;
    return (
      <>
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
      <p className="muted">Credentials are encrypted on this PC and never shown again after you save them.</p>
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

function DeviceForm({ device, onSave, onDelete }: { device?: DeviceSummary; onSave: (i: DeviceInput) => void; onDelete?: () => void }) {
  const [f, setF] = useState<DeviceInput>({
    name: device?.name ?? "",
    host: device?.host ?? "",
    api_port: device?.api_port ?? 443,
    ssh_port: device?.ssh_port ?? 22,
    vdom: device?.vdom ?? "",
    notes: device?.notes ?? "",
    ssh_username: device?.ssh_username ?? "",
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
      <h2>{device ? device.name : "New FortiGate"}</h2>
      <div className="grid2">
        <label className="field"><span>Name</span><input value={f.name} onChange={(e) => set("name", e.target.value)} /></label>
        <label className="field"><span>Host / IP</span><input value={f.host} onChange={(e) => set("host", e.target.value)} placeholder="fw01.example.net or 10.0.0.1" /></label>
        <label className="field"><span>HTTPS port</span><input type="number" min={1} max={65535} value={f.api_port} onChange={(e) => set("api_port", Number(e.target.value))} /></label>
        <label className="field"><span>SSH port</span><input type="number" min={1} max={65535} value={f.ssh_port} onChange={(e) => set("ssh_port", Number(e.target.value))} /></label>
        <label className="field"><span>VDOM (optional)</span><input value={f.vdom} onChange={(e) => set("vdom", e.target.value)} placeholder="root" /></label>
        <label className="field"><span>SSH username</span><input value={f.ssh_username} onChange={(e) => set("ssh_username", e.target.value)} autoComplete="off" /></label>
      </div>
      <SecretField label="REST API token" stored={!!device?.has_api_token} value={f.api_token} onChange={(v) => set("api_token", v)} />
      <SecretField label="SSH password" stored={!!device?.has_ssh_password} value={f.ssh_password} onChange={(v) => set("ssh_password", v)} />
      <SecretField label="SSH private key (OpenSSH PEM)" stored={!!device?.has_ssh_key} value={f.ssh_private_key} onChange={(v) => set("ssh_private_key", v)} multiline />
      <label className="field"><span>Notes</span><textarea rows={2} value={f.notes} onChange={(e) => set("notes", e.target.value)} /></label>
      {device && (
        <p className="muted small">
          HTTPS certificate pin: {device.tls_fingerprint ?? "not pinned yet (pinned on first connect)"} · SSH host key: {device.ssh_host_key ?? "not pinned yet"}
        </p>
      )}
      <p className="muted small">Tip: use a FortiGate REST API admin with a read-only profile and trusted hosts limited to your PC.</p>
      <div className="row">
        <button className="btn btn-primary" onClick={save} disabled={!f.name.trim() || !f.host.trim()}>
          {device ? "Save" : "Add FortiGate"}
        </button>
        <span className="grow" />
        {onDelete &&
          (confirmDel ? (
            <span className="row">
              <span className="small">Delete this FortiGate and its credentials?</span>
              <button className="btn btn-danger btn-small" onClick={onDelete}>Delete</button>
              <button className="btn btn-small" onClick={() => setConfirmDel(false)}>Keep</button>
            </span>
          ) : (
            <button className="btn btn-ghost" onClick={() => setConfirmDel(true)}>Delete…</button>
          ))}
      </div>
    </div>
  );
}
