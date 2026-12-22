import { FormEvent, useEffect, useState } from "react";
import { api, CustomerSummary, DeviceSummary, errText, net } from "../api";

const LAST = "fc.lastCustomer";
const DEFAULT_CUSTOMER = "My FortiGates";
const DEFAULT_SITE = "Main site";

export interface QuickPreset {
  customer: string;
  site: string;
}

interface Props {
  data: CustomerSummary[];
  preset?: QuickPreset;
  /** Read-only connect. Resolves to an error text, or null when it worked. */
  connect: (d: DeviceSummary, label: string) => Promise<string | null>;
  /** Show progress of this device in the form. */
  steps: (deviceId: string) => string[];
  reload: () => Promise<void>;
  onBusy?: (busy: boolean) => void;
  onDone?: () => void;
  onCancel?: () => void;
}

/**
 * The whole setup: address, login, Connect. Name, version, ports and
 * certificates are read from the FortiGate. The form stays open with the
 * reason when something fails, so a typo can be corrected and tried again.
 */
export function QuickConnect({ data, preset, connect, steps, reload, onBusy, onDone, onCancel }: Props) {
  const [f, setF] = useState(() => ({
    address: "",
    username: "admin",
    password: "",
    private_key: "",
    api_token: "",
    customer: preset?.customer ?? localStorage.getItem(LAST) ?? data[0]?.name ?? DEFAULT_CUSTOMER,
    site: preset?.site ?? "",
    ssh_port: "",
    vdom: "",
  }));
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** Device this form created. Removed again if the address turns out wrong. */
  const [mine, setMine] = useState<{ id: string; key: string } | null>(null);
  const [current, setCurrent] = useState<string | null>(null);

  // Customers load after the form is shown.
  useEffect(() => {
    if (!preset && !localStorage.getItem(LAST) && data[0]) setF((p) => (p.customer === DEFAULT_CUSTOMER ? { ...p, customer: data[0].name } : p));
  }, [data, preset]);

  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((p) => ({ ...p, [k]: e.target.value }));
  const customer = data.find((c) => c.name.toLowerCase() === f.customer.trim().toLowerCase());
  const site = f.site.trim() || customer?.sites[0]?.name || DEFAULT_SITE;
  const hasLogin = f.api_token.trim() !== "" || (f.username.trim() !== "" && (f.password !== "" || f.private_key.trim() !== ""));
  const ready = f.address.trim() !== "" && f.customer.trim() !== "" && hasLogin;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    onBusy?.(true);
    setError(null);
    setCurrent(null);
    let ok = false;
    try {
      const key = [f.address, f.customer, site].map((x) => x.trim().toLowerCase()).join("|");
      const known = new Set((await api.vaultList()).flatMap((c) => c.sites).flatMap((s) => s.devices).map((d) => d.id));
      if (mine && mine.key !== key) {
        if (known.has(mine.id)) await api.deviceDelete(mine.id);
        known.delete(mine.id);
        setMine(null);
      }
      const id = await net.quickConnect({ ...f, site, ssh_port: f.ssh_port ? Number(f.ssh_port) : null, vdom: f.vdom.trim() || null });
      if (!known.has(id)) setMine({ id, key });
      localStorage.setItem(LAST, f.customer.trim());
      setCurrent(id);
      await reload();
      const list = await api.vaultList();
      for (const c of list)
        for (const s of c.sites)
          for (const d of s.devices)
            if (d.id === id) {
              const err = await connect(d, `${c.name} / ${s.name} / ${d.name}`);
              if (err) setError(err);
              else ok = true;
            }
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
    if (ok) {
      setF((p) => ({ ...p, password: "", private_key: "", api_token: "" }));
      onBusy?.(false);
      onDone?.();
    }
  }

  const progress = current ? steps(current) : [];

  return (
    <form className="quick" onSubmit={submit} autoComplete="off">
      <div className="grid2">
        <label className="field">
          <span>FortiGate address</span>
          <input autoFocus name="address" placeholder="10.0.0.1 or fw.example.com:8443" value={f.address} onChange={set("address")} spellCheck={false} disabled={busy} />
        </label>
        <label className="field">
          <span>Customer</span>
          <input name="customer" list="qc-customers" value={f.customer} onChange={set("customer")} disabled={busy} />
          <datalist id="qc-customers">
            {data.map((c) => (
              <option key={c.id} value={c.name} />
            ))}
          </datalist>
        </label>
        <label className="field">
          <span>Username</span>
          <input name="username" value={f.username} onChange={set("username")} autoComplete="off" spellCheck={false} disabled={busy} />
        </label>
        <label className="field">
          <span>Password</span>
          <input name="password" type="password" value={f.password} onChange={set("password")} autoComplete="new-password" disabled={busy} />
        </label>
      </div>
      <details open={more} onToggle={(e) => setMore(e.currentTarget.open)}>
        <summary className="small muted">More options: site, API token, SSH key, SSH port, VDOM</summary>
        <div className="grid2" style={{ marginTop: 8 }}>
          <label className="field">
            <span>Site</span>
            <input name="site" list="qc-sites" placeholder={site} value={f.site} onChange={set("site")} disabled={busy} />
            <datalist id="qc-sites">
              {customer?.sites.map((s) => (
                <option key={s.id} value={s.name} />
              ))}
            </datalist>
          </label>
          <label className="field">
            <span>REST API token (instead of, or next to, the login)</span>
            <input name="api_token" type="password" value={f.api_token} onChange={set("api_token")} autoComplete="new-password" disabled={busy} />
          </label>
          <label className="field">
            <span>SSH port</span>
            <input name="ssh_port" type="number" min={1} max={65535} placeholder="22" value={f.ssh_port} onChange={set("ssh_port")} disabled={busy} />
          </label>
          <label className="field">
            <span>VDOM (only when the login is limited to one)</span>
            <input name="vdom" value={f.vdom} onChange={set("vdom")} disabled={busy} />
          </label>
        </div>
        <label className="field">
          <span>SSH private key (OpenSSH PEM)</span>
          <textarea name="private_key" className="mono" rows={3} value={f.private_key} onChange={set("private_key")} autoComplete="off" spellCheck={false} disabled={busy} />
        </label>
      </details>
      {error && <div className="callout callout-error">{error}</div>}
      {busy && (
        <div className="quick-progress">
          <div className="progress-bar">
            <div />
          </div>
          <div className="muted small ellipsis">{progress[progress.length - 1] ?? "Starting (read-only)"}</div>
        </div>
      )}
      <div className="row">
        <span className="muted small grow">Connecting only reads. The login is stored encrypted.</span>
        {onCancel && (
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
        )}
        <button className="btn btn-primary" disabled={!ready || busy}>
          {busy ? "Connecting…" : error ? "Try again" : "Connect"}
        </button>
      </div>
    </form>
  );
}
