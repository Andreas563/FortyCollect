import { useCallback, useEffect, useState } from "react";
import { api, AppInfo, CustomerSummary, errText, Mode, net, SnapshotListItem, SnapshotView, StagedWrite } from "./api";
import { AuditView } from "./components/AuditView";
import { BestPractice } from "./components/BestPractice";
import { Clients } from "./components/Clients";
import { Interfaces } from "./components/Interfaces";
import { Logs } from "./components/Logs";
import { Policies } from "./components/Policies";
import { SwitchPorts } from "./components/SwitchPorts";
import { ChangesBar, ChangesProvider } from "./changes";
import { ConfirmWriteModal } from "./components/ConfirmWriteModal";
import { Fleet } from "./components/Fleet";
import { Inventory } from "./components/Inventory";
import { ArmDialog, ModeBar } from "./components/ModeBar";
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
          Fleet
        </button>
        <button className={view === "inventory" ? "active" : ""} onClick={() => setView("inventory")}>
          Customers & devices
        </button>
        <div className="nav-section">
          {active ? (
            <>
              <div className="nav-device" title={active.snapshot.source.label}>
                {active.snapshot.system.hostname}
                <span className="muted small">{active.snapshot.source.kind === "live" ? "live" : active.snapshot.source.kind === "ssh" ? "ssh" : "config file"}</span>
              </div>
              {DEVICE_VIEWS.map(([k, l]) => (
                <button key={k} className={view === k ? "active" : ""} onClick={() => setView(k)}>
                  {l}
                </button>
              ))}
            </>
          ) : (
            <div className="muted small pad">Open a FortiGate or config file from Fleet to see its views.</div>
          )}
        </div>
        <div className="grow" />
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
        {view === "fleet" && <Fleet vault={data} snapshots={snapshots} reloadSnapshots={reloadSnapshots} open={open} />}
        {view === "inventory" && <Inventory data={data} reload={reload} onStaged={setStaged} />}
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
            setStaged(null);
            if (r) setResult({ title: r.sent ? (r.errors.length ? "Sent with FortiOS errors" : "Sent") : "Not sent", text: [r.message, ...r.errors, "", r.output].join("\n") });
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
