// Pending changes: every edit or fix the user prepares lands here first.
// Nothing is sent until the user opens "Push changes", reads the exact CLI
// (rendered by the Rust guard) and confirms. "Save" stores the list
// encrypted in the vault without sending anything.

import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, Draft, errText, Mode, net, SendOutcome, StagedWrite } from "./api";

interface Ctx {
  drafts: Draft[];
  dirty: boolean;
  mode: Mode;
  armed: boolean;
  /** Add a change, or replace the one with the same device and key. Empty lines remove it. */
  upsert: (d: Omit<Draft, "id" | "created_at">) => void;
  remove: (ids: string[]) => void;
  save: () => Promise<void>;
  /** Open the push pop-up for these changes (or ad-hoc ones not in the list). */
  push: (drafts: Draft[]) => void;
  requestArm: () => void;
  forKey: (deviceLabel: string, key: string) => Draft | undefined;
}

const ChangesCtx = createContext<Ctx | null>(null);

export function useChanges(): Ctx {
  const c = useContext(ChangesCtx);
  if (!c) throw new Error("ChangesProvider missing");
  return c;
}

let seq = 0;
const newId = () => `${Date.now().toString(36)}-${(seq++).toString(36)}-${Math.random().toString(36).slice(2, 7)}`;

/** A one-off change that is pushed directly (e.g. a single fix) and never saved. */
export function adhoc(deviceId: string | null, deviceLabel: string, title: string, lines: string[], holdSecs = 0): Draft {
  return { id: newId(), device_id: deviceId, device_label: deviceLabel, key: `adhoc:${newId()}`, title, lines, created_at: new Date().toISOString(), hold_secs: holdSecs };
}

export function ChangesProvider({ mode, onArm, children, onToast }: { mode: Mode; onArm: () => void; onToast: (t: string) => void; children: ReactNode }) {
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const [dirty, setDirty] = useState(false);
  const [pushing, setPushing] = useState<Draft[] | null>(null);

  useEffect(() => {
    api.draftsGet().then(setDrafts).catch(() => undefined);
  }, []);

  const upsert = useCallback((d: Omit<Draft, "id" | "created_at">) => {
    setDrafts((list) => {
      const i = list.findIndex((x) => x.device_label === d.device_label && x.device_id === d.device_id && x.key === d.key);
      if (d.lines.length === 0) return i < 0 ? list : list.filter((_, j) => j !== i);
      const full: Draft = { ...d, id: i >= 0 ? list[i].id : newId(), created_at: new Date().toISOString() };
      if (i >= 0) {
        const n = list.slice();
        n[i] = full;
        return n;
      }
      return [...list, full];
    });
    setDirty(true);
  }, []);

  const remove = useCallback((ids: string[]) => {
    setDrafts((l) => l.filter((d) => !ids.includes(d.id)));
    setDirty(true);
  }, []);

  const save = useCallback(async () => {
    try {
      await api.draftsSet(drafts);
      setDirty(false);
      onToast(`Saved ${drafts.length} change${drafts.length === 1 ? "" : "s"} (encrypted). Nothing was sent.`);
    } catch (e) {
      onToast(errText(e));
    }
  }, [drafts, onToast]);

  const forKey = useCallback((label: string, key: string) => drafts.find((d) => d.device_label === label && d.key === key), [drafts]);

  const value = useMemo<Ctx>(
    () => ({ drafts, dirty, mode, armed: mode.mode === "write_armed", upsert, remove, save, push: setPushing, requestArm: onArm, forKey }),
    [drafts, dirty, mode, upsert, remove, save, onArm, forKey],
  );

  return (
    <ChangesCtx.Provider value={value}>
      {children}
      {pushing && (
        <PushModal
          drafts={pushing}
          mode={mode}
          onArm={onArm}
          onClose={(done) => {
            setPushing(null);
            if (done.length) {
              // Pushed without errors: drop them from the list and persist.
              setDrafts((l) => {
                const n = l.filter((d) => !done.includes(d.id));
                if (n.length !== l.length) api.draftsSet(n).then(() => setDirty(false)).catch(() => setDirty(true));
                return n;
              });
            }
          }}
        />
      )}
    </ChangesCtx.Provider>
  );
}

// ----- Top bar --------------------------------------------------------------

export function ChangesBar({ deviceLabel }: { deviceLabel: string }) {
  const c = useChanges();
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const n = c.drafts.length;

  useEffect(() => {
    setSel((s) => new Set([...s].filter((id) => c.drafts.some((d) => d.id === id))));
  }, [c.drafts]);

  const here = c.drafts.filter((d) => d.device_label === deviceLabel);
  const pushSet = sel.size ? c.drafts.filter((d) => sel.has(d.id)) : here.length ? here : c.drafts;

  return (
    <div className="changesbar">
      <button className={`btn btn-small ${n ? "btn-attn" : "btn-ghost"}`} onClick={() => setOpen(!open)} title="Prepared changes that have not been pushed">
        Changes {n > 0 && <span className="count">{n}</span>}
      </button>
      <button className="btn btn-small" disabled={!c.dirty} onClick={c.save} title="Save the change list encrypted on this PC. Nothing is sent.">
        {c.dirty ? "Save" : "Saved"}
      </button>
      <button
        className="btn btn-small btn-danger"
        disabled={n === 0}
        onClick={() => {
          setOpen(false);
          if (c.armed) c.push(pushSet);
          else c.requestArm();
        }}
        title={c.armed ? "Review the exact commands, then confirm" : "Enable write mode to push"}
      >
        Push changes{sel.size ? ` (${sel.size})` : ""}
      </button>
      {open && (
        <div className="changes-panel" onMouseLeave={() => setOpen(false)}>
          <div className="row">
            <b className="grow">Prepared changes</b>
            {n > 0 && (
              <button className="btn btn-small btn-ghost" onClick={() => c.remove(sel.size ? [...sel] : c.drafts.map((d) => d.id))}>
                Remove {sel.size ? "selected" : "all"}
              </button>
            )}
          </div>
          {n === 0 && <p className="muted small">No changes yet. Use "Add to changes" on a fix, or edit fields in write mode.</p>}
          {groupBy(c.drafts, (d) => d.device_label).map(([label, list]) => (
            <div key={label} className="changes-group">
              <div className="small muted">{label}{list[0].device_id ? "" : " · offline file, copy only"}</div>
              {list.map((d) => (
                <div key={d.id} className="change-item">
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={sel.has(d.id)}
                      onChange={() => {
                        const s = new Set(sel);
                        if (s.has(d.id)) s.delete(d.id);
                        else s.add(d.id);
                        setSel(s);
                      }}
                    />
                    <span className="grow">{d.title}</span>
                  </label>
                  <details>
                    <summary className="small muted">{d.lines.length} lines</summary>
                    <pre className="payload small">{d.lines.join("\n")}</pre>
                  </details>
                  <button className="btn btn-small btn-ghost" onClick={() => c.remove([d.id])} title="Remove">
                    ✕
                  </button>
                </div>
              ))}
            </div>
          ))}
          {n > 0 && !c.armed && <p className="small muted">Pushing needs write mode. Saving does not.</p>}
        </div>
      )}
    </div>
  );
}

export function groupBy<T>(list: T[], f: (x: T) => string): [string, T[]][] {
  const m = new Map<string, T[]>();
  for (const x of list) {
    const k = f(x);
    const a = m.get(k);
    if (a) a.push(x);
    else m.set(k, [x]);
  }
  return [...m.entries()];
}

// ----- Push pop-up ----------------------------------------------------------

interface Stage {
  deviceLabel: string;
  drafts: Draft[];
  staged?: StagedWrite;
  error?: string;
  result?: SendOutcome;
}

/**
 * Stages one write per FortiGate (the selected changes only, in order), shows
 * the exact text and SHA-256 from the Rust guard, then sends after one
 * confirmation and shows what FortiOS answered.
 */
function PushModal({ drafts, mode, onArm, onClose }: { drafts: Draft[]; mode: Mode; onArm: () => void; onClose: (pushedIds: string[]) => void }) {
  const [stages, setStages] = useState<Stage[]>([]);
  const [ack, setAck] = useState(false);
  const [phase, setPhase] = useState<"staging" | "review" | "sending" | "done">("staging");
  const armed = mode.mode === "write_armed";
  const offline = drafts.filter((d) => !d.device_id);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const groups = groupBy(
        drafts.filter((d) => d.device_id),
        (d) => d.device_id!,
      );
      const out: Stage[] = [];
      for (const [deviceId, list] of groups) {
        const lines = list.flatMap((d) => d.lines);
        const reason = list.map((d) => d.title).join("; ").slice(0, 500);
        const hold = Math.max(0, ...list.map((d) => d.hold_secs ?? 0));
        try {
          const staged = await api.writeStage(deviceId, { kind: "cli", lines, hold_secs: hold }, reason);
          out.push({ deviceLabel: list[0].device_label, drafts: list, staged });
        } catch (e) {
          out.push({ deviceLabel: list[0].device_label, drafts: list, error: errText(e) });
        }
      }
      if (cancelled) {
        for (const s of out) if (s.staged) api.writeCancel(s.staged.id).catch(() => undefined);
        return;
      }
      setStages(out);
      setPhase("review");
    })();
    return () => {
      cancelled = true;
    };
    // Staged once per opening on purpose.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function send() {
    setPhase("sending");
    const next = stages.slice();
    for (let i = 0; i < next.length; i++) {
      const s = next[i];
      if (!s.staged) continue;
      try {
        next[i] = { ...s, result: await api.writeConfirm(s.staged.id, s.staged.digest) };
      } catch (e) {
        next[i] = { ...s, error: errText(e) };
      }
      setStages(next.slice());
    }
    setPhase("done");
    // Read the configuration back so a new revision is saved.
    for (const s of next) {
      if (s.staged && s.result?.sent) net.deviceCollect(s.staged.target.device_id, "After push from FortyCollect").catch(() => undefined);
    }
  }

  async function cancel() {
    if (phase === "review") for (const s of stages) if (s.staged) await api.writeCancel(s.staged.id).catch(() => undefined);
    const ok = stages.filter((s) => s.result?.sent && s.result.errors.length === 0).flatMap((s) => s.drafts.map((d) => d.id));
    onClose(ok);
  }

  const ready = stages.filter((s) => s.staged);
  const totalLines = ready.reduce((n, s) => n + s.staged!.rendered.trimEnd().split("\n").length, 0);

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="push-title">
      <div className="modal modal-danger modal-wide">
        <header>
          <span className="pill pill-danger">PUSH</span>
          <h2 id="push-title" className="grow">
            {phase === "done" ? "Push result" : "Push exactly these commands"}
          </h2>
        </header>

        {phase === "staging" && <p className="muted">Preparing…</p>}

        {phase !== "staging" && (
          <>
            {phase !== "done" && (
              <p className="muted">
                {ready.length} FortiGate{ready.length === 1 ? "" : "s"}, {totalLines} lines in total, sent over SSH. Nothing else is sent. Each block below is the
                complete payload for that FortiGate.
              </p>
            )}
            {offline.length > 0 && (
              <div className="callout callout-warn small">
                {offline.length} change{offline.length === 1 ? " is" : "s are"} for an offline config file and can't be pushed. Copy the CLI from the change list instead.
              </div>
            )}
            {stages.map((s, i) => (
              <div key={i} className={`push-block ${s.result ? (s.result.sent && s.result.errors.length === 0 ? "ok" : "bad") : s.error ? "bad" : ""}`}>
                <div className="row">
                  <b className="grow">{s.deviceLabel}</b>
                  {s.result && (
                    <span className={`tag ${s.result.sent && !s.result.errors.length ? "tag-ok" : "tag-bad"}`}>
                      {!s.result.sent ? "failed" : s.result.errors.length ? `${s.result.errors.length} error(s)` : "applied"}
                    </span>
                  )}
                </div>
                <ul className="small">
                  {s.drafts.map((d) => (
                    <li key={d.id}>{d.title}</li>
                  ))}
                </ul>
                {s.error && <div className="callout callout-error">{s.error}</div>}
                {s.staged && !s.result && (
                  <>
                    <div className="mono small muted">SHA-256 {s.staged.digest}</div>
                    <pre className="payload">{s.staged.rendered}</pre>
                  </>
                )}
                {s.result && (
                  <>
                    <p className="small">{s.result.message}</p>
                    {s.result.errors.length > 0 && (
                      <pre className="payload output text-bad">{s.result.errors.join("\n")}</pre>
                    )}
                    <details open={!s.result.sent || s.result.errors.length > 0}>
                      <summary className="small">Full FortiGate output (debug)</summary>
                      <pre className="payload output">{s.result.output}</pre>
                    </details>
                  </>
                )}
              </div>
            ))}
          </>
        )}

        {phase === "review" && !armed && (
          <div className="callout callout-warn">
            Read-only mode. Enable write mode to push.
            <button className="btn btn-small" onClick={onArm}>
              Enable write mode…
            </button>
          </div>
        )}
        {phase === "review" && ready.length > 0 && (
          <label className="check">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />I have read every line above and want to push it.
          </label>
        )}

        <footer>
          <button className="btn" onClick={cancel} autoFocus disabled={phase === "sending"}>
            {phase === "done" ? "Close" : "Cancel"}
          </button>
          {phase !== "done" && (
            <button className="btn btn-danger" disabled={phase !== "review" || !ack || !armed || ready.length === 0} onClick={send}>
              {phase === "sending" ? "Pushing…" : `Push to ${ready.length} FortiGate${ready.length === 1 ? "" : "s"}`}
            </button>
          )}
        </footer>
      </div>
    </div>
  );
}
