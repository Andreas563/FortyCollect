import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { errText } from "../api";
import { useChanges } from "../changes";
import { AvailableUpdate, isDesktop, updater, UpdateStatus } from "../transport";

const EVERY = 6 * 3600 * 1000;

interface Ctx {
  status: UpdateStatus | null;
  found: AvailableUpdate | null;
  /** Percent downloaded, or null when no update is running. */
  percent: number | null;
  error: string | null;
  check: () => Promise<void>;
  install: () => void;
  setAuto: (on: boolean) => void;
}

const UpdateCtx = createContext<Ctx | null>(null);

export function UpdateProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<UpdateStatus | null>(null);
  const [found, setFound] = useState<AvailableUpdate | null>(null);
  const [percent, setPercent] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const { dirty } = useChanges();

  const check = useCallback(async () => setFound(await updater.check()), []);

  useEffect(() => {
    if (isDesktop) updater.status().then(setStatus).catch(() => undefined);
  }, []);

  const auto = !!status?.enabled && status.auto;
  useEffect(() => {
    if (!auto) return;
    // Being offline is not worth a message; "Check now" shows errors.
    const run = () => check().catch(() => undefined);
    const first = setTimeout(run, 5000);
    const t = setInterval(run, EVERY);
    return () => {
      clearTimeout(first);
      clearInterval(t);
    };
  }, [auto, check]);

  const start = useCallback(() => {
    setAsking(false);
    setError(null);
    setPercent(0);
    updater.install(setPercent).catch((e) => {
      setError(errText(e));
      setPercent(null);
    });
  }, []);

  const value = useMemo<Ctx>(
    () => ({
      status,
      found,
      percent,
      error,
      check,
      install: () => (dirty ? setAsking(true) : start()),
      setAuto: (on) => {
        updater
          .setAuto(on)
          .then(() => setStatus((s) => s && { ...s, auto: on }))
          .catch((e) => setError(errText(e)));
      },
    }),
    [status, found, percent, error, check, dirty, start],
  );

  return (
    <UpdateCtx.Provider value={value}>
      {children}
      {asking && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal">
            <header>
              <h2>Your change list is not saved</h2>
            </header>
            <p>FortyCollect restarts to update. Unsaved changes in the list are lost. Nothing is sent to any FortiGate.</p>
            <footer>
              <button className="btn" onClick={() => setAsking(false)} autoFocus>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={start}>
                Update anyway
              </button>
            </footer>
          </div>
        </div>
      )}
    </UpdateCtx.Provider>
  );
}

function progressText(percent: number) {
  return percent < 100 ? `Downloading… ${percent}%` : "Verified. FortyCollect closes and opens again by itself.";
}

/** Shown under the top bar when a newer version exists. */
export function UpdateBar() {
  const u = useContext(UpdateCtx);
  const [notes, setNotes] = useState(false);
  const [later, setLater] = useState<string | null>(null);
  if (!u?.found || (later === u.found.version && u.percent === null)) return null;
  const busy = u.percent !== null;
  return (
    <div className="update-bar" role="status">
      <div className="row">
        <b>FortyCollect {u.found.version} is ready</b>
        <button className="btn btn-small btn-ghost" onClick={() => setNotes(!notes)} aria-expanded={notes}>
          What's new {notes ? "▴" : "▾"}
        </button>
        <span className="grow muted small">{busy && progressText(u.percent ?? 0)}</span>
        <button className="btn btn-small" disabled={busy} onClick={() => setLater(u.found?.version ?? null)}>
          Later
        </button>
        <button className="btn btn-small btn-primary" disabled={busy} onClick={u.install}>
          {busy ? "Updating…" : "Update now"}
        </button>
      </div>
      {notes && <div className="update-notes small">{u.found.notes}</div>}
      {u.error && <div className="text-warn small">Not updated. {u.error}</div>}
    </div>
  );
}

const KIND: Record<UpdateStatus["kind"], string> = {
  setup: "Installed for your user. Updates need no administrator rights.",
  msi: "Installed with the MSI. Windows asks for administrator approval at each update.",
  portable: "Portable. The program file is replaced in its folder.",
  other: "This version has no automatic update.",
};

/** Settings and manual check, on the Security page. */
export function UpdateCard({ version }: { version: string }) {
  const u = useContext(UpdateCtx);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  if (!isDesktop)
    return (
      <div className="card">
        <h2>Updates</h2>
        <p>This is version {version}. The container cannot replace itself, because that would need full control over Docker on the server. To update, run this in the FortyCollect folder on the server:</p>
        <pre className="payload">git pull --ff-only && docker compose up -d --build</pre>
        <p className="muted small">Your data stays in its volume. The vault is locked until you enter the passphrase again.</p>
      </div>
    );
  if (!u?.status) return null;
  const s = u.status;

  async function check() {
    setBusy(true);
    setMsg(null);
    try {
      await u?.check();
      setMsg({ ok: true, text: "Checked just now." });
    } catch (e) {
      setMsg({ ok: false, text: errText(e) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>Updates</h2>
      <p>
        {u.found ? `Version ${u.found.version} is ready. You have ${version}.` : `You have version ${version}.`}{" "}
        <span className="muted">{KIND[s.kind]}</span>
      </p>
      {s.enabled ? (
        <>
          <div className="row">
            <button className="btn" disabled={busy || u.percent !== null} onClick={check}>
              {busy ? "Checking…" : "Check now"}
            </button>
            {u.found && (
              <button className="btn btn-primary" disabled={u.percent !== null} onClick={u.install}>
                {u.percent !== null ? progressText(u.percent) : `Update to ${u.found.version}`}
              </button>
            )}
            <label className="row">
              <input type="checkbox" checked={s.auto} onChange={(e) => u.setAuto(e.target.checked)} />
              Check automatically
            </label>
          </div>
          <p className="muted small">
            Checks github.com at start and every 6 hours. Nothing about you, your customers or your FortiGates is sent. Only updates signed
            with FortyCollect's key are installed, and never an older version. Your vault is not touched.
          </p>
        </>
      ) : (
        <p className="muted small">This build cannot update itself. Install new versions by hand.</p>
      )}
      {msg && <div className={`callout ${msg.ok ? (u.found ? "callout-warn" : "callout-ok") : "callout-error"}`}>{msg.ok && !u.found ? "You have the newest version." : msg.text}</div>}
    </div>
  );
}
