import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, AppInfo, CustomerSummary, DeviceSummary, errText, Mode, net, SnapshotListItem, SnapshotView, StagedWrite } from "./api";
import { AuditView } from "./components/AuditView";
import { BestPractice } from "./components/BestPractice";
import { Clients } from "./components/Clients";
import { Interfaces } from "./components/Interfaces";
import { Logs } from "./components/Logs";
import { Policies } from "./components/Policies";
import { Revisions } from "./components/Revisions";
import { SwitchPorts } from "./components/SwitchPorts";
import { ChangesBar, ChangesProvider } from "./changes";
import { ApiSetupModal, shouldOfferApiSetup } from "./components/ApiSetupModal";
import { ConfirmWriteModal } from "./components/ConfirmWriteModal";
import { Fleet, useCollect } from "./components/Fleet";
import { Inventory } from "./components/Inventory";
import { ArmDialog, ModeBar } from "./components/ModeBar";
import { ConnState, ManageSel, SideTree } from "./components/SideTree";
import { Overview } from "./components/Overview";
import { SecurityView } from "./components/SecurityView";
import { Sessions } from "./components/Sessions";
import { Topology } from "./components/Topology";
import { Troubleshoot } from "./components/Troubleshoot";
import { TrustProvider } from "./components/TrustDialog";
import { WifiFan } from "./components/WifiFan";

type View =
  | "fleet"
  | "inventory"
  | "overview"
  | "policies"
  | "interfaces"
  | "topology"
  | "switchports"
  | "wifi"
  | "clients"
  | "sessions"
  | "logs"
  | "practice"
  | "revisions"
  | "troubleshoot"
  | "audit"
  | "security";

const DEVICE_VIEWS: [View, string][] = [
  ["overview", "Overview"],
  ["policies", "Policies"],
  ["interfaces", "Interfaces"],
  ["topology", "Switch topology"],
  ["switchports", "Switch ports"],
  ["wifi", "Wi-Fi / APs"],
  ["clients", "Clients"],
  ["sessions", "Sessions"],
  ["logs", "Logs"],
  ["practice", "Best practice"],
  ["revisions", "Config revisions"],
  ["troubleshoot", "Troubleshoot"],
];

export function App() {
  return (
    <TrustProvider>
      <Shell />
    </TrustProvider>
  );
}

function Shell() {
  const [view, setView] = useState<View>("fleet");
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [data, setData] = useState<CustomerSummary[]>([]);
  const [snapshots, setSnapshots] = useState<SnapshotListItem[]>([]);
  const [active, setActive] = useState<SnapshotView | null>(null);
  const [mode, setMode] = useState<Mode>({ mode: "read_only" });
  const [fatal, setFatal] = useState<string | null>(null);
  const [staged, setStaged] = useState<StagedWrite | null>(null);
  const [arming, setArming] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [result, setResult] = useState<{ title: string; text: string } | null>(null);
  const [portSwitch, setPortSwitch] = useState<string | undefined>(undefined);
  const onArmReq = useCallback(() => setArming(true), []);
  const [conn, setConn] = useState<ConnState>({});
  /** Live connect steps per device, from the backend's collect-progress events. */
  const [steps, setSteps] = useState<Record<string, { label: string; lines: { at: number; text: string }[]; done: boolean }>>({});
  useEffect(() => {
    let off: (() => void) | undefined;
    listen<{ device_id: string; text: string }>("collect-progress", (e) => {
      const { device_id, text } = e.payload;
      setSteps((m) => {
        const cur = m[device_id] ?? { label: "", lines: [], done: false };
        const last = cur.lines[cur.lines.length - 1];
        // Line-count updates replace the previous count for the same command.
        const same = last && text.includes("lines read") && last.text.split(":").slice(0, 2).join(":") === text.split(":").slice(0, 2).join(":");
        const lines = same ? [...cur.lines.slice(0, -1), { at: Date.now(), text }] : [...cur.lines, { at: Date.now(), text }].slice(-40);
        return { ...m, [device_id]: { ...cur, lines, done: text === "Done" } };
      });
    })
      .then((u) => (off = u))
      .catch(() => undefined);
    return () => off?.();
  }, []);
  const [manage, setManage] = useState<ManageSel>({ kind: "none" });
  const [dlg, setDlg] = useState<{ title: string; text: string; danger?: boolean; input?: string; ok: string; onOk: (v: string) => Promise<void> | void } | null>(null);
  const [diag, setDiag] = useState<{ label: string; text: string | null } | null>(null);
  const [apiSetup, setApiSetup] = useState<{ staged: StagedWrite; d: DeviceSummary; label: string } | null>(null);
  const collect = useCollect();

  const reload = useCallback(async () => {
    const [i, d] = await Promise.all([api.appInfo(), api.vaultList()]);
    setInfo(i);
    setMode(i.mode);
    setData(d);
  }, []);

  const reloadSnapshots = useCallback(async () => {
    const list = await net.snapshotList();
    setSnapshots(list);
    // Keep the open snapshot fresh after a refresh.
    setActive((a) => a);
  }, []);

  useEffect(() => {
    reload().catch((e) => setFatal(errText(e)));
  }, [reload]);

  useEffect(() => {
    const t = setInterval(() => api.guardMode().then(setMode).catch(() => undefined), 5000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 7000);
    return () => clearTimeout(t);
  }, [toast]);

  async function open(id: string) {
    try {
      setActive(await net.snapshotGet(id));
      setView("overview");
    } catch (e) {
      setToast(errText(e));
    }
  }

  /** Connect read-only to a FortiGate, then (optionally) open it. */
  const connect = useCallback(
    async (d: DeviceSummary, label: string, openAfter = true) => {
      setConn((c) => ({ ...c, [d.id]: { busy: true } }));
      setSteps((m) => ({ ...m, [d.id]: { label, lines: [{ at: Date.now(), text: "Starting (read-only)" }], done: false } }));
      try {
        const o = await collect(d.id, label);
        if (o.status === "ok") {
          setConn((c) => ({ ...c, [d.id]: {} }));
          const list = await net.snapshotList();
          setSnapshots(list);
          if (openAfter) {
            setActive(await net.snapshotGet(o.snapshot_id));
            setView("overview");
          }
          if (o.warnings.length) setToast(`Connected with ${o.warnings.length} warning(s): ${o.warnings.slice(0, 2).join("; ")}`);
          // SSH-only device: offer to create a read-only REST API user.
          const hasSsh = !!d.ssh_username && (d.has_ssh_password || d.has_ssh_key);
          if (openAfter && !d.has_api_token && hasSsh && shouldOfferApiSetup(d.id)) {
            net
              .apiSetupStage(d.id)
              .then((staged) => setApiSetup({ staged, d, label }))
              .catch((e) => setToast(`API user setup not offered: ${errText(e)}`));
          }
        } else {
          const msg = o.status === "failed" ? o.message : "The FortiGate's identity was not trusted.";
          setConn((c) => ({ ...c, [d.id]: { error: msg } }));
          if (openAfter) setToast(`${d.name}: ${msg}`);
        }
      } catch (e) {
        setConn((c) => ({ ...c, [d.id]: { error: errText(e) } }));
        if (openAfter) setToast(`${d.name}: ${errText(e)}`);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  const labelOf = (id: string, fallback: string) => {
    for (const c of data) for (const s of c.sites) for (const d of s.devices) if (d.id === id) return `${c.name} / ${s.name} / ${d.name}`;
    return fallback;
  };

  async function addDevice(c: CustomerSummary) {
    try {
      let siteId = c.sites[0]?.id;
      if (!siteId) {
        siteId = await api.siteAdd(c.id, "Main");
        await reload();
      }
      setManage({ kind: "new-device", siteId });
      setView("inventory");
    } catch (e) {
      setToast(errText(e));
    }
  }

  async function addCustomer(name: string) {
    try {
      const id = await api.customerAdd(name);
      const siteId = await api.siteAdd(id, "Main");
      await reload();
      setManage({ kind: "new-device", siteId });
      setView("inventory");
    } catch (e) {
      setToast(errText(e));
    }
  }

  async function openFile() {
    try {
      const id = await net.configImport();
      await reloadSnapshots();
      if (id) await open(id);
    } catch (e) {
      setToast(errText(e));
    }
  }

  // Refresh the active snapshot when the list changes (e.g. after Refresh).
  useEffect(() => {
    if (!active) return;
    const item = snapshots.find((s) => s.id === active.id);
    if (!item) return;
    if (item.collected_at !== active.snapshot.source.collected_at) net.snapshotGet(active.id).then(setActive).catch(() => undefined);
  }, [snapshots, active]);

  const deviceLabel = active ? `${active.snapshot.system.hostname} (${active.snapshot.source.label})` : "";

  if (fatal) {
    return (
      <div className="fatal">
        <img src="/logo.svg" alt="" width={64} height={64} />
        <h1>FortyCollect could not start</h1>
        <p>{fatal}</p>
      </div>
    );
  }

  return (
    <ChangesProvider mode={mode} onArm={onArmReq} onToast={setToast}>
    <div className={`app ${mode.mode === "write_armed" ? "app-armed" : ""}`}>
      <nav className="sidebar">
        <div className="brand">
          <img src="/logo.svg" alt="" width={28} height={28} />
          <span>
            Forty<b>Collect</b>
          </span>
        </div>
        <button className={view === "fleet" ? "active" : ""} onClick={() => setView("fleet")}>
          Dashboard
        </button>
        <div className="nav-section nav-scroll">
          <SideTree
            data={data}
            snapshots={snapshots}
            activeId={active && view !== "fleet" && view !== "inventory" && view !== "audit" && view !== "security" ? active.id : null}
            conn={conn}
            onConnect={(d, label) => connect(d, label, true)}
            onOpen={open}
            onManage={(m) => {
              setManage(m);
              setView("inventory");
            }}
            onAddCustomer={addCustomer}
            onAddDevice={addDevice}
            onOpenFile={openFile}
            onDelete={(kind, id, name, detail) =>
              setDlg({
                title: `Delete ${kind === "device" ? "FortiGate" : kind} “${name}”?`,
                text: `This removes ${detail} from this PC. Nothing is changed on any FortiGate. This cannot be undone.`,
                danger: true,
                ok: "Delete",
                onOk: async () => {
                  if (kind === "customer") await api.customerDelete(id);
                  else if (kind === "site") await api.siteDelete(id);
                  else await api.deviceDelete(id);
                  const list = await net.snapshotList();
                  if (kind === "device") {
                    await net.snapshotRemove(id).catch(() => undefined);
                    if (active?.device_id === id) {
                      setActive(null);
                      setView("fleet");
                    }
                  }
                  setManage({ kind: "none" });
                  await reload();
                  setSnapshots(list.filter((x) => x.device_id !== id));
                  setToast(`Deleted ${name}.`);
                },
              })
            }
            onDiagnose={(d, label) => {
              setDiag({ label, text: null });
              net
                .deviceDiagnose(d.id)
                .then((text) => setDiag({ label, text }))
                .catch((e) => setDiag({ label, text: errText(e) }));
            }}
            onApiSetup={(d, label) =>
              net
                .apiSetupStage(d.id)
                .then((staged) => setApiSetup({ staged, d, label }))
                .catch((e) => setToast(errText(e)))
            }
            onAddSite={(c) =>
              setDlg({
                title: `Add a site to ${c.name}`,
                text: "Site name",
                input: "",
                ok: "Add site",
                onOk: async (v) => {
                  if (!v.trim()) return;
                  await api.siteAdd(c.id, v.trim());
                  await reload();
                },
              })
            }
            onAddDeviceToSite={(siteId) => {
              setManage({ kind: "new-device", siteId });
              setView("inventory");
            }}
            onCloseFile={(id) => {
              net.snapshotRemove(id).catch(() => undefined);
              setSnapshots((l) => l.filter((x) => x.id !== id));
              if (active?.id === id) {
                setActive(null);
                setView("fleet");
              }
            }}
            deviceNav={DEVICE_VIEWS.map(([k, l]) => (
              <button key={k} className={view === k ? "active" : ""} onClick={() => setView(k)}>
                {l}
              </button>
            ))}
          />
        </div>
        <button className={view === "audit" ? "active" : ""} onClick={() => setView("audit")}>
          Audit log
        </button>
        <button className={view === "security" ? "active" : ""} onClick={() => setView("security")}>
          Security
        </button>
        {info && <div className="version">v{info.version}</div>}
      </nav>

      <main>
        <header className="topbar">
          <div className="grow muted small">{active && view !== "fleet" && view !== "inventory" ? deviceLabel : ""}</div>
          <ChangesBar deviceLabel={deviceLabel} />
          <ModeBar mode={mode} onArm={() => setArming(true)} onDisarm={() => api.guardDisarm().then(setMode).catch((e) => setToast(errText(e)))} />
        </header>
        {view === "fleet" && (
          <Fleet
            vault={data}
            snapshots={snapshots}
            reloadSnapshots={reloadSnapshots}
            open={open}
            conn={conn}
            connect={connect}
            onAddCustomer={() => {
              setManage({ kind: "none" });
              setView("inventory");
            }}
          />
        )}
        {view === "inventory" && (
          <Inventory data={data} reload={reload} onStaged={setStaged} sel={manage} setSel={setManage} onConnect={(d) => connect(d, labelOf(d.id, d.name), true)} />
        )}
        {active && view === "overview" && <Overview v={active} go={(x) => setView(x as View)} label={deviceLabel} />}
        {active && view === "policies" && <Policies v={active} label={deviceLabel} />}
        {active && view === "interfaces" && <Interfaces v={active} label={deviceLabel} />}
        {active && view === "topology" && (
          <Topology
            v={active}
            label={deviceLabel}
            onEditPorts={(sw) => {
              setPortSwitch(sw);
              setView("switchports");
            }}
          />
        )}
        {active && view === "switchports" && <SwitchPorts key={portSwitch} v={active} label={deviceLabel} initialSwitch={portSwitch} />}
        {active && view === "wifi" && <WifiFan v={active} />}
        {active && view === "clients" && <Clients v={active} label={deviceLabel} />}
        {active && view === "sessions" && <Sessions v={active} label={deviceLabel} />}
        {active && view === "logs" && <Logs v={active} label={deviceLabel} />}
        {active && view === "practice" && <BestPractice v={active} label={deviceLabel} />}
        {active && view === "revisions" && <Revisions key={active.id} v={active} />}
        {active && view === "troubleshoot" && <Troubleshoot v={active} label={deviceLabel} />}
        {view === "audit" && <AuditView />}
        {view === "security" && info && <SecurityView info={info} reload={reload} />}
      </main>

      {staged && (
        <ConfirmWriteModal
          staged={staged}
          mode={mode}
          onArm={() => setArming(true)}
          onClose={(r) => {
            const target = staged?.target.device_id;
            setStaged(null);
            if (r?.sent && target) net.deviceCollect(target, "After change from FortyCollect").catch(() => undefined);
            if (r) setResult({ title: r.sent ? (r.errors.length ? "Sent with FortiOS errors" : "Sent") : "Not sent", text: [r.message, ...r.errors, "", r.output].join("\n") });
          }}
        />
      )}
      {dlg && <Dialog d={dlg} onClose={() => setDlg(null)} />}
      <ConnectPanel steps={steps} conn={conn} onClose={(id) => setSteps((m) => { const n = { ...m }; delete n[id]; return n; })} />
      {diag && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal modal-wide">
            <header>
              <h2 className="grow">Connection test · {diag.label}</h2>
              {diag.text && (
                <button className="btn btn-small" onClick={() => navigator.clipboard.writeText(diag.text!)}>
                  Copy
                </button>
              )}
            </header>
            {diag.text == null ? <p className="muted">Testing DNS, SSH and the REST API (read-only)…</p> : <pre className="payload output">{diag.text}</pre>}
            <p className="muted small">Passwords and API keys are never included. Copy this report if you need help.</p>
            <footer>
              <button className="btn" onClick={() => setDiag(null)} autoFocus>
                Close
              </button>
            </footer>
          </div>
        </div>
      )}
      {apiSetup && (
        <ApiSetupModal
          staged={apiSetup.staged}
          onClose={(r) => {
            const { d, label } = apiSetup;
            setApiSetup(null);
            if (!r) return;
            if (r.ok) {
              setToast(`${d.name}: ${r.message}`);
              reload()
                .then(() => connect({ ...d, has_api_token: true }, label, true))
                .catch((e) => setToast(errText(e)));
            } else {
              setResult({ title: "API user was not set up", text: [r.message, "", r.output].join("\n") });
            }
          }}
        />
      )}
      {arming && (
        <ArmDialog
          onClose={() => setArming(false)}
          onArm={(m) =>
            api
              .guardArm(m)
              .then(setMode)
              .catch((e) => setToast(errText(e)))
              .finally(() => setArming(false))
          }
        />
      )}
      {result && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal">
            <header>
              <h2>{result.title}</h2>
            </header>
            <pre className="payload output">{result.text}</pre>
            <footer>
              <button className="btn" onClick={() => setResult(null)} autoFocus>
                Close
              </button>
            </footer>
          </div>
        </div>
      )}
      {toast && (
        <div className="toast" onClick={() => setToast(null)}>
          {toast}
        </div>
      )}
    </div>
    </ChangesProvider>
  );
}

function Dialog({ d, onClose }: { d: { title: string; text: string; danger?: boolean; input?: string; ok: string; onOk: (v: string) => Promise<void> | void }; onClose: () => void }) {
  const [v, setV] = useState(d.input ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function ok() {
    setBusy(true);
    setErr(null);
    try {
      await d.onOk(v);
      onClose();
    } catch (e) {
      setErr(errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className={`modal ${d.danger ? "modal-danger" : ""}`}>
        <header>
          <h2>{d.title}</h2>
        </header>
        {d.input !== undefined ? (
          <label>
            <span className="muted small">{d.text}</span>
            <input autoFocus value={v} onChange={(e) => setV(e.target.value)} onKeyDown={(e) => e.key === "Enter" && ok()} />
          </label>
        ) : (
          <p>{d.text}</p>
        )}
        {err && <div className="callout callout-error">{err}</div>}
        <footer>
          <button className="btn" onClick={onClose} disabled={busy} autoFocus={d.input === undefined}>
            Cancel
          </button>
          <button className={`btn ${d.danger ? "btn-danger" : "btn-primary"}`} onClick={ok} disabled={busy}>
            {busy ? "…" : d.ok}
          </button>
        </footer>
      </div>
    </div>
  );
}

function ConnectPanel({
  steps,
  conn,
  onClose,
}: {
  steps: Record<string, { label: string; lines: { at: number; text: string }[]; done: boolean }>;
  conn: ConnState;
  onClose: (id: string) => void;
}) {
  const [now, setNow] = useState(Date.now());
  const ids = Object.keys(steps).filter((id) => conn[id]?.busy || conn[id]?.error || !steps[id].done);
  useEffect(() => {
    if (!ids.length) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [ids.length]);
  if (!ids.length) return null;
  return (
    <div className="connect-panel">
      {ids.slice(0, 3).map((id) => {
        const s = steps[id];
        const busy = conn[id]?.busy;
        const err = conn[id]?.error;
        const start = s.lines[0]?.at ?? now;
        return (
          <div key={id} className="connect-card">
            <div className="row">
              <span className={`dot ${busy ? "dot-busy" : err ? "dot-danger" : "dot-ok"}`} />
              <b className="grow ellipsis">{s.label.split(" / ").pop()}</b>
              <span className="muted small">{Math.round((now - start) / 1000)} s</span>
              {!busy && (
                <button className="icon-btn" onClick={() => onClose(id)} title="Close">
                  ×
                </button>
              )}
            </div>
            {busy && <div className="progress-bar"><div /></div>}
            <ol className="connect-steps">
              {s.lines.slice(-7).map((l, i, arr) => (
                <li key={i} className={i === arr.length - 1 && busy ? "current" : /failed|FAILED/.test(l.text) ? "bad" : "ok"}>
                  {l.text}
                </li>
              ))}
              {err && !busy && <li className="bad">{err}</li>}
            </ol>
          </div>
        );
      })}
    </div>
  );
}
