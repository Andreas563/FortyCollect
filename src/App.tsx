import { useCallback, useEffect, useState } from "react";
import { api, AppInfo, CustomerSummary, errText, Mode, StagedWrite } from "./api";
import { AuditView } from "./components/AuditView";
import { ConfirmWriteModal } from "./components/ConfirmWriteModal";
import { Inventory } from "./components/Inventory";
import { ArmDialog, ModeBar } from "./components/ModeBar";
import { SecurityView } from "./components/SecurityView";

type View = "inventory" | "audit" | "security";

const SOON = ["Overview", "Sessions", "Switch topology", "Wi-Fi / APs", "Best practice", "Troubleshoot"];

export function App() {
  const [view, setView] = useState<View>("inventory");
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [data, setData] = useState<CustomerSummary[]>([]);
  const [mode, setMode] = useState<Mode>({ mode: "read_only" });
  const [fatal, setFatal] = useState<string | null>(null);
  const [staged, setStaged] = useState<StagedWrite | null>(null);
  const [arming, setArming] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const reload = useCallback(async () => {
    const [i, d] = await Promise.all([api.appInfo(), api.vaultList()]);
    setInfo(i);
    setMode(i.mode);
    setData(d);
  }, []);

  useEffect(() => {
    reload().catch((e) => setFatal(errText(e)));
  }, [reload]);

  // Keep the mode badge honest: write mode expires on the Rust side.
  useEffect(() => {
    const t = setInterval(() => api.guardMode().then(setMode).catch(() => undefined), 5000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 6000);
    return () => clearTimeout(t);
  }, [toast]);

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
    <div className={`app ${mode.mode === "write_armed" ? "app-armed" : ""}`}>
      <nav className="sidebar">
        <div className="brand">
          <img src="/logo.svg" alt="" width={28} height={28} />
          <span>
            Forty<b>Collect</b>
          </span>
        </div>
        <button className={view === "inventory" ? "active" : ""} onClick={() => setView("inventory")}>Customers & devices</button>
        {SOON.map((s) => (
          <button key={s} disabled title="Coming in a later step">
            {s} <span className="soon">soon</span>
          </button>
        ))}
        <div className="grow" />
        <button className={view === "audit" ? "active" : ""} onClick={() => setView("audit")}>Audit log</button>
        <button className={view === "security" ? "active" : ""} onClick={() => setView("security")}>Security</button>
        {info && <div className="version">v{info.version}</div>}
      </nav>

      <main>
        <header className="topbar">
          <div className="grow" />
          <ModeBar
            mode={mode}
            onArm={() => setArming(true)}
            onDisarm={() => api.guardDisarm().then(setMode).catch((e) => setToast(errText(e)))}
          />
        </header>
        {view === "inventory" && <Inventory data={data} reload={reload} onStaged={setStaged} />}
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
            if (r) setToast(r);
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
      {toast && <div className="toast" onClick={() => setToast(null)}>{toast}</div>}
    </div>
  );
}
