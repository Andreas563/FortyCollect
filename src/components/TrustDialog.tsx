import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { errText, net, TrustIssue } from "../api";

const Ctx = createContext<(deviceId: string, label: string, issue: TrustIssue) => Promise<boolean>>(async () => false);

/** Accept a device identity. Resolves true once it is stored. */
export function useTrust() {
  return useContext(Ctx);
}

/**
 * Certificates and host keys are accepted automatically, also when they
 * change. Each one is written to the audit log by the backend, and a change
 * is shown as a notice.
 */
export function TrustProvider({ children }: { children: ReactNode }) {
  const [notice, setNotice] = useState<string | null>(null);
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 12000);
    return () => clearTimeout(t);
  }, [notice]);

  const accept = useCallback(async (deviceId: string, label: string, issue: TrustIssue) => {
    const what = issue.channel === "ssh" ? "SSH host key" : "HTTPS certificate";
    try {
      await net.deviceTrust(deviceId, issue.channel, issue.status === "trust_required" ? issue.fingerprint : issue.got);
      if (issue.status === "identity_changed") setNotice(`${label}: the ${what} changed and was accepted automatically (see the audit log).`);
      return true;
    } catch (e) {
      setNotice(`${label}: the ${what} could not be stored. ${errText(e)}`);
      return false;
    }
  }, []);

  return (
    <Ctx.Provider value={accept}>
      {children}
      {notice && (
        <div className="toast toast-warn" onClick={() => setNotice(null)}>
          {notice}
        </div>
      )}
    </Ctx.Provider>
  );
}
