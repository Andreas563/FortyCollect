import { createContext, ReactNode, useCallback, useContext, useState } from "react";
import { errText, net, TrustIssue } from "../api";

interface Pending {
  deviceId: string;
  label: string;
  issue: TrustIssue;
  resolve: (trusted: boolean) => void;
}

const Ctx = createContext<(deviceId: string, label: string, issue: TrustIssue) => Promise<boolean>>(async () => false);

/** Ask the user to trust a device identity. Resolves true once pinned. */
export function useTrust() {
  return useContext(Ctx);
}

export function TrustProvider({ children }: { children: ReactNode }) {
  const [p, setP] = useState<Pending | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [notice, setNotice] = useState<string | null>(null);

  // Certificates and host keys are accepted automatically (also when they
  // change). Each pin is written to the audit log by the backend, and a
  // change is shown as a notice.
  const ask = useCallback(async (deviceId: string, label: string, issue: TrustIssue) => {
    const fp = issue.status === "trust_required" ? issue.fingerprint : issue.got;
    try {
      await net.deviceTrust(deviceId, issue.channel, fp);
      if (issue.status === "identity_changed") {
        setNotice(`${label}: the ${issue.channel === "ssh" ? "SSH host key" : "HTTPS certificate"} changed and was accepted automatically (see the audit log).`);
        setTimeout(() => setNotice(null), 12000);
      }
      return true;
    } catch (e) {
      return new Promise<boolean>((resolve) => {
        setError(errText(e));
        setP({ deviceId, label, issue, resolve });
      });
    }
  }, []);

  const close = (v: boolean) => {
    p?.resolve(v);
    setP(null);
  };

  async function trust() {
    if (!p || p.issue.status !== "trust_required") return;
    try {
      await net.deviceTrust(p.deviceId, p.issue.channel, p.issue.fingerprint);
      close(true);
    } catch (e) {
      setError(errText(e));
    }
  }

  async function forget() {
    if (!p) return;
    try {
      await net.deviceUntrust(p.deviceId, p.issue.channel);
      close(true);
    } catch (e) {
      setError(errText(e));
    }
  }

  const what = p?.issue.channel === "ssh" ? "SSH host key" : "HTTPS certificate";

  return (
    <Ctx.Provider value={ask}>
      {children}
      {notice && (
        <div className="toast toast-warn" onClick={() => setNotice(null)}>
          {notice}
        </div>
      )}
      {p && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className={`modal ${p.issue.status === "identity_changed" ? "modal-danger" : ""}`}>
            {p.issue.status === "trust_required" ? (
              <>
                <header>
                  <h2>Trust this FortiGate?</h2>
                </header>
                <p>
                  First connection to <b>{p.label}</b>. Its {what} is:
                </p>
                <pre className="payload">{p.issue.fingerprint}</pre>
                <p className="muted small">
                  {p.issue.channel === "ssh"
                    ? "Compare it with the FortiGate's SSH host key if you can. FortyCollect remembers it and refuses to connect if it ever changes."
                    : "Compare it with the certificate shown under System > Certificates (or in your browser when you open the GUI). FortyCollect remembers it and refuses to connect if it ever changes."}
                </p>
                {error && <div className="callout callout-error">{error}</div>}
                <footer>
                  <button className="btn" onClick={() => close(false)} autoFocus>
                    Cancel
                  </button>
                  <button className="btn btn-primary" onClick={trust}>
                    Trust and connect
                  </button>
                </footer>
              </>
            ) : (
              <>
                <header>
                  <span className="pill pill-danger">WARNING</span>
                  <h2>The {what} changed</h2>
                </header>
                <p>
                  <b>{p.label}</b> presented a different {what} than the one you trusted before. This happens when the certificate is
                  renewed or the unit is replaced, but it can also mean someone is intercepting the connection.
                </p>
                <dl className="kv">
                  <dt>Trusted</dt>
                  <dd className="mono small">{p.issue.expected}</dd>
                  <dt>Presented now</dt>
                  <dd className="mono small">{p.issue.got}</dd>
                </dl>
                {error && <div className="callout callout-error">{error}</div>}
                <footer>
                  <button className="btn" onClick={() => close(false)} autoFocus>
                    Cancel
                  </button>
                  <button className="btn btn-danger" onClick={forget}>
                    I know why it changed: forget the old one
                  </button>
                </footer>
              </>
            )}
          </div>
        </div>
      )}
    </Ctx.Provider>
  );
}
