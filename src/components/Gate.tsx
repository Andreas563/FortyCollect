import { FormEvent, ReactNode, useCallback, useEffect, useState } from "react";
import { errText } from "../api";
import { isDesktop, onSignedOut, server, ServerState } from "../transport";

/**
 * Passphrase screen of the Docker version. The desktop app keeps the key in
 * the operating system's key store and goes straight in.
 */
export function Gate({ children }: { children: ReactNode }) {
  const [st, setSt] = useState<ServerState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const check = useCallback(() => {
    server.state().then(
      (s) => {
        setSt(s);
        setError(null);
      },
      (e) => setError(errText(e)),
    );
  }, []);
  useEffect(() => {
    if (isDesktop) return;
    onSignedOut(() => setSt((s) => (s ? { ...s, signed_in: false } : s)));
    check();
  }, [check]);

  if (isDesktop || st?.signed_in) return <>{children}</>;
  if (!st)
    return (
      <div className="fatal">
        <img src="/logo.svg" alt="" width={64} height={64} />
        {error && (
          <>
            <h1>FortyCollect is not reachable</h1>
            <p>{error}</p>
            <button className="btn btn-primary" onClick={check}>
              Try again
            </button>
          </>
        )}
      </div>
    );
  return <PassphraseForm key={String(st.needs_setup)} st={st} onIn={check} />;
}

function PassphraseForm({ st, onIn }: { st: ServerState; onIn: () => void }) {
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const setup = st.needs_setup;
  const long = a.length >= st.min_passphrase;
  const ready = setup ? long && a === b : a !== "";

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    setError(null);
    try {
      await (setup ? server.setup(a) : server.login(a));
      onIn();
    } catch (e) {
      setError(errText(e));
      setBusy(false);
    }
  }

  return (
    <form className="card gate" onSubmit={submit}>
      <img src="/logo.svg" alt="" width={56} height={56} />
      <h1>{setup ? "Choose a passphrase" : "Unlock FortyCollect"}</h1>
      <p className="muted small">
        {setup
          ? `It encrypts all logins and configurations on this server. Use at least ${st.min_passphrase} characters, for example four random words. It cannot be recovered, so keep it in your password manager.`
          : "The vault is locked until you enter the passphrase."}
      </p>
      <label className="field">
        <span>Passphrase</span>
        <input autoFocus type="password" autoComplete={setup ? "new-password" : "current-password"} value={a} onChange={(e) => setA(e.target.value)} />
      </label>
      {setup && (
        <label className="field">
          <span>Repeat it</span>
          <input type="password" autoComplete="new-password" value={b} onChange={(e) => setB(e.target.value)} />
        </label>
      )}
      {setup && b !== "" && a !== b && <div className="text-warn small">The two are not the same.</div>}
      {error && <div className="callout callout-error">{error}</div>}
      <button className="btn btn-primary" disabled={!ready || busy}>
        {busy ? "Opening the vault…" : setup ? "Start" : "Unlock"}
      </button>
    </form>
  );
}
