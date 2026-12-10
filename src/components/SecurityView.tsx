import { useState } from "react";
import { api, AppInfo, errText, HybridPublicKey } from "../api";

export function SecurityView({ info, reload }: { info: AppInfo; reload: () => Promise<void> }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recipient, setRecipient] = useState("");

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
        setMsg("Backup imported. The vault was replaced with the backup contents.");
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
            Credentials are stored in an encrypted vault file. Its key is kept by your operating system (Windows Credential
            Manager with DPAPI, or the macOS Keychain) and tied to your user account, so there is no master password and other
            users on this PC cannot open it.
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

      <div className="card">
        <h2>Backup and moving to another PC</h2>
        <p className="muted">
          The vault key lives in this PC's key store, so keep an encrypted backup. A backup made for this PC can only be opened
          here. To move to a new PC, copy the new PC's public key into the box below and export a backup for it.
        </p>
        <div className="row">
          <button className="btn" onClick={() => exportBackup(false)}>Export backup for this PC…</button>
          <button className="btn" onClick={importBackup}>Import backup…</button>
        </div>
        <label className="field">
          <span>This PC's public key (share it with the PC you are moving from)</span>
          <textarea className="mono small" rows={3} readOnly value={myKey} onFocus={(e) => e.currentTarget.select()} />
        </label>
        <label className="field">
          <span>Public key of the destination PC</span>
          <textarea className="mono small" rows={3} value={recipient} onChange={(e) => setRecipient(e.target.value)} placeholder='{"x25519":"…","mlkem768":"…"}' />
        </label>
        <button className="btn" disabled={!recipient.trim()} onClick={() => exportBackup(true)}>
          Export backup for that PC…
        </button>
        {msg && <div className="callout callout-ok">{msg}</div>}
        {error && <div className="callout callout-error">{error}</div>}
      </div>
    </div>
  );
}
