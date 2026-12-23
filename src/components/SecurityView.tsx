import { FormEvent, useState } from "react";
import { api, AppInfo, errText, HybridPublicKey } from "../api";
import { server } from "../transport";
import { UpdateCard } from "./Update";

export function SecurityView({ info, reload }: { info: AppInfo; reload: () => Promise<void> }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recipient, setRecipient] = useState("");

  const desktop = info.shell === "desktop";
  const here = desktop ? "this PC" : "this server";
  const myKey = JSON.stringify(info.public_key);

  async function exportBackup(forOther: boolean) {
    setMsg(null);
    setError(null);
    try {
      let pk: HybridPublicKey | undefined;
      if (forOther) {
        pk = JSON.parse(recipient) as HybridPublicKey;
        if (!pk.x25519 || !pk.mlkem768) throw new Error("That is not a FortyCollect public key.");
      }
      const path = await api.backupExport(pk);
      if (path) setMsg(`Encrypted backup saved to ${path}`);
    } catch (e) {
      setError(errText(e));
    }
  }

  async function importBackup() {
    setMsg(null);
    setError(null);
    try {
      if (await api.backupImport()) {
        await reload();
        setMsg("Backup imported. The vault was replaced with the backup contents. The previous vault is kept, still encrypted, next to the vault file (.before-import).");
      }
    } catch (e) {
      setError(errText(e));
    }
  }

  return (
    <div className="page">
      <h1>Security</h1>

      <div className="card">
        <h2>How your data is protected</h2>
        <ul className="bullets">
          <li>
            {desktop
              ? "Credentials are stored in an encrypted vault file. Its key is kept by your operating system (Windows Credential Manager with DPAPI) and tied to your user account, so there is no master password and other users on this PC cannot open it."
              : "Credentials are stored in an encrypted vault file. Its key is wrapped with your passphrase (Argon2id) and is only in memory while the vault is unlocked. The vault locks when you press Lock, an hour after the last tab was closed, and when the container restarts."}
          </li>
          <li>
            Data is encrypted with AES-256-GCM. Each save uses a new data key, which is wrapped with a hybrid post-quantum key
            exchange: <span className="mono">{info.crypto_suite}</span>.
          </li>
          <li>Passwords, API tokens and SSH keys never return to the screen after you save them.</li>
          <li>The app is read-only by default. Changes are only sent after a pop-up showing the exact text, with write mode on.</li>
          <li>Every write attempt is logged in an encrypted, tamper-evident audit log.</li>
        </ul>
        <dl className="kv">
          <dt>Vault file</dt>
          <dd className="mono small">{info.vault_path}</dd>
          <dt>Key fingerprint</dt>
          <dd className="mono">{info.fingerprint}</dd>
          <dt>Version</dt>
          <dd>{info.version}</dd>
        </dl>
      </div>

      <UpdateCard version={info.version} />

      <div className="card">
        <h2>Backup and moving to another computer</h2>
        <p className="muted">
          Keep an encrypted backup. A backup made for {here} can only be opened here. To move to another FortyCollect (a new PC, or the
          Docker version), copy its public key into the box below and export a backup for it.
        </p>
        <div className="row">
          <button className="btn" onClick={() => exportBackup(false)}>Export backup for {here}…</button>
          <button className="btn" onClick={importBackup}>Import backup…</button>
        </div>
        <label className="field">
          <span>Public key of {here} (paste it into the FortyCollect you are moving from)</span>
          <textarea className="mono small" rows={3} readOnly value={myKey} onFocus={(e) => e.currentTarget.select()} />
        </label>
        <label className="field">
          <span>Public key of the destination</span>
          <textarea className="mono small" rows={3} value={recipient} onChange={(e) => setRecipient(e.target.value)} placeholder='{"x25519":"…","mlkem768":"…"}' />
        </label>
        <button className="btn" disabled={!recipient.trim()} onClick={() => exportBackup(true)}>
          Export backup for that computer…
        </button>
        {msg && <div className="callout callout-ok">{msg}</div>}
        {error && <div className="callout callout-error">{error}</div>}
      </div>
      {!desktop && <ChangePassphrase />}
    </div>
  );
}

function ChangePassphrase() {
  const [f, setF] = useState({ current: "", next: "", again: "" });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await server.changePassphrase(f.current, f.next);
      setF({ current: "", next: "", again: "" });
      setMsg({ ok: true, text: "The passphrase was changed. Other browsers were signed out." });
    } catch (e) {
      setMsg({ ok: false, text: errText(e) });
    } finally {
      setBusy(false);
    }
  }
  const field = (k: keyof typeof f, label: string, ac: string) => (
    <label className="field">
      <span>{label}</span>
      <input type="password" autoComplete={ac} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
    </label>
  );
  return (
    <form className="card" onSubmit={submit}>
      <h2>Change the passphrase</h2>
      <div className="grid3">
        {field("current", "Current passphrase", "current-password")}
        {field("next", "New passphrase", "new-password")}
        {field("again", "Repeat the new one", "new-password")}
      </div>
      <button className="btn" disabled={busy || !f.current || !f.next || f.next !== f.again}>
        {busy ? "Changing…" : "Change passphrase"}
      </button>
      {msg && <div className={`callout ${msg.ok ? "callout-ok" : "callout-error"}`} style={{ marginTop: 12 }}>{msg.text}</div>}
    </form>
  );
}
