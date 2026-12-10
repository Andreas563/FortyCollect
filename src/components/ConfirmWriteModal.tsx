import { useEffect, useState } from "react";
import { api, errText, Mode, StagedWrite } from "../api";

interface Props {
  staged: StagedWrite;
  mode: Mode;
  onClose: (result?: { sent: boolean; message: string; output: string }) => void;
  onArm: () => void;
}

/**
 * The only way a write leaves FortyCollect. Shows the exact text from the Rust
 * side (never re-rendered here), and confirms by echoing its SHA-256 digest so
 * the backend sends precisely what was shown.
 */
export function ConfirmWriteModal({ staged, mode, onClose, onArm }: Props) {
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const secondsLeft = Math.max(0, Math.floor((Date.parse(staged.expires_at) - now) / 1000));
  const armed = mode.mode === "write_armed";
  const lineCount = staged.rendered.trimEnd().split("\n").length;

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.writeConfirm(staged.id, staged.digest);
      onClose(r);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  async function cancel() {
    await api.writeCancel(staged.id).catch(() => undefined);
    onClose();
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="cw-title">
      <div className="modal modal-danger">
        <header>
          <span className="pill pill-danger">WRITE</span>
          <h2 id="cw-title">Confirm exactly what will be sent</h2>
        </header>

        <dl className="kv">
          <dt>Target</dt>
          <dd>{staged.target.label}</dd>
          <dt>Channel</dt>
          <dd>{staged.action.kind === "api" ? "REST API (HTTPS)" : "SSH CLI"}</dd>
          {staged.reason && (
            <>
              <dt>Reason</dt>
              <dd>{staged.reason}</dd>
            </>
          )}
          <dt>SHA-256</dt>
          <dd className="mono small">{staged.digest}</dd>
          <dt>Expires</dt>
          <dd>{secondsLeft > 0 ? `in ${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")}` : "expired"}</dd>
        </dl>

        <p className="muted">
          This is the complete payload, {lineCount} line{lineCount === 1 ? "" : "s"}. Nothing else is sent.
        </p>
        <pre className="payload">{staged.rendered}</pre>

        {!armed && (
          <div className="callout callout-warn">
            FortyCollect is in read-only mode. Enable write mode to send this.
            <button className="btn btn-small" onClick={onArm}>
              Enable write mode…
            </button>
          </div>
        )}

        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />I have read the text above and want to send it to{" "}
          <b>{staged.target.host}</b>.
        </label>

        {error && <div className="callout callout-error">{error}</div>}

        <footer>
          <button className="btn" onClick={cancel} autoFocus>
            Cancel
          </button>
          <button className="btn btn-danger" disabled={!ack || !armed || busy || secondsLeft === 0} onClick={confirm}>
            {busy ? "Sending…" : "Send"}
          </button>
        </footer>
      </div>
    </div>
  );
}
