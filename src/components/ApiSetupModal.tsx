import { useState } from "react";
import { api, ApiSetupOutcome, errText, net, StagedWrite } from "../api";

const SKIP_KEY = "fc.apiSetup.skip";
/** Devices already offered the setup in this run of the app. */
const offered = new Set<string>();

/** True the first time per app run (and only if not skipped for good). */
export function shouldOfferApiSetup(deviceId: string): boolean {
  if (offered.has(deviceId) || apiSetupSkipped(deviceId)) return false;
  offered.add(deviceId);
  return true;
}

/** Devices the user asked us not to offer the API-user setup for again. */
export function apiSetupSkipped(deviceId: string): boolean {
  try {
    return (JSON.parse(localStorage.getItem(SKIP_KEY) ?? "[]") as string[]).includes(deviceId);
  } catch {
    return false;
  }
}

function skip(deviceId: string) {
  try {
    const list = JSON.parse(localStorage.getItem(SKIP_KEY) ?? "[]") as string[];
    if (!list.includes(deviceId)) list.push(deviceId);
    localStorage.setItem(SKIP_KEY, JSON.stringify(list));
  } catch {
    /* ignore */
  }
}

interface Props {
  staged: StagedWrite;
  onClose: (result?: ApiSetupOutcome) => void;
}

/**
 * Offered after an SSH-only connect: create a read-only REST API user over SSH,
 * generate its key and store it encrypted in the vault. Shows the exact CLI and
 * its digest. Write mode is not needed because it only adds a read-only user.
 */
export function ApiSetupModal({ staged, onClose }: Props) {
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      onClose(await net.apiSetupConfirm(staged.id, staged.digest));
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  async function cancel(never: boolean) {
    if (never) skip(staged.target.device_id);
    await api.writeCancel(staged.id).catch(() => undefined);
    onClose();
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="as-title">
      <div className="modal modal-danger">
        <header>
          <span className="pill pill-danger">SSH</span>
          <h2 id="as-title">Set up REST API access?</h2>
        </header>
        <p>
          <b>{staged.target.label}</b> is connected over SSH only. REST is faster and gives sessions, clients, logs and
          Wi-Fi data. FortyCollect can create a read-only admin profile and an API user called <code>fortycollect</code>, generate its key and
          store it encrypted in the vault. The key is never shown.
        </p>
        {staged.reason.startsWith("The API user") && <div className="callout callout-warn">{staged.reason}</div>}
        <dl className="kv">
          <dt>Channel</dt>
          <dd>SSH CLI as {staged.target.ssh_username ?? "?"}</dd>
          <dt>SHA-256</dt>
          <dd className="mono small">{staged.digest}</dd>
        </dl>
        <p className="muted">
          These lines are typed one at a time. If FortiOS asks for the current administrator password, FortyCollect answers
          with the stored SSH password for {staged.target.ssh_username ?? "this user"}. The password is not shown or logged.
          Nothing else is sent.
        </p>
        <pre className="payload">{staged.rendered}</pre>
        <div className="callout">
          <span>
          The new profile <code>fortycollect_ro</code> only has read access, so the key cannot change anything. Without trusted hosts the key works from any
          address, so add trusted hosts on the FortiGate later if you want to limit it.
          </span>
        </div>
        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I have read the commands above
          and want to send them.
        </label>
        {error && <div className="callout callout-error">{error}</div>}
        <footer>
          <button className="btn" onClick={() => cancel(true)} disabled={busy}>
            Don't ask again
          </button>
          <button className="btn" onClick={() => cancel(false)} disabled={busy}>
            Not now
          </button>
          <button className="btn btn-danger" onClick={confirm} disabled={!ack || busy}>
            {busy ? "Creating…" : "Create API user and connect"}
          </button>
        </footer>
      </div>
    </div>
  );
}
