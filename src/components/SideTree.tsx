// Left-hand navigation: every customer is a drop-down with its FortiGates.
// Clicking a FortiGate connects to it (read-only) and opens it; its views
// are listed right under it.

import { ReactNode, useEffect, useState } from "react";
import { CustomerSummary, DeviceSummary, SnapshotListItem } from "../api";

export type ConnState = Record<string, { busy?: boolean; error?: string }>;

export type ManageSel =
  | { kind: "none" }
  | { kind: "customer"; id: string }
  | { kind: "site"; id: string; customerId: string }
  | { kind: "device"; id: string; siteId: string }
  | { kind: "new-device"; siteId: string };

interface Props {
  data: CustomerSummary[];
  snapshots: SnapshotListItem[];
  activeId: string | null;
  conn: ConnState;
  onConnect: (d: DeviceSummary, label: string) => void;
  onOpen: (snapshotId: string) => void;
  onManage: (s: ManageSel) => void;
  onAddCustomer: (name: string) => void;
  onAddDevice: (customer: CustomerSummary) => void;
  onOpenFile: () => void;
  /** Rendered under the open FortiGate or file (its views). */
  deviceNav: ReactNode;
}

export function SideTree({ data, snapshots, activeId, conn, onConnect, onOpen, onManage, onAddCustomer, onAddDevice, onOpenFile, deviceNav }: Props) {
  const [open, setOpen] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem("tree-open") || "{}");
    } catch {
      return {};
    }
  });
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  useEffect(() => localStorage.setItem("tree-open", JSON.stringify(open)), [open]);

  const snapByDevice = new Map(snapshots.filter((s) => s.device_id).map((s) => [s.device_id!, s]));
  const files = snapshots.filter((s) => !s.device_id);
  const ql = q.trim().toLowerCase();
  const m = (s: string) => s.toLowerCase().includes(ql);

  // Open the customer that holds the active FortiGate.
  useEffect(() => {
    if (!activeId) return;
    const c = data.find((c) => c.sites.some((s) => s.devices.some((d) => snapByDevice.get(d.id)?.id === activeId)));
    if (c && !open[c.id]) setOpen((o) => ({ ...o, [c.id]: true }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeId, data]);

  return (
    <div className="stree">
      <div className="stree-head">
        <span className="grow">Customers</span>
        <button className="icon-btn" title="Add customer" onClick={() => setAdding(true)}>
          +
        </button>
      </div>
      {adding && (
        <div className="stree-add">
          <input
            autoFocus
            placeholder="Customer name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && name.trim()) {
                onAddCustomer(name.trim());
                setName("");
                setAdding(false);
              }
              if (e.key === "Escape") setAdding(false);
            }}
          />
        </div>
      )}
      {data.length > 6 && <input className="stree-filter" placeholder="Find FortiGate…" value={q} onChange={(e) => setQ(e.target.value)} />}
      {data.length === 0 && !adding && (
        <button className="stree-empty" onClick={() => setAdding(true)}>
          + Add your first customer
        </button>
      )}
      {data.map((c) => {
        const devs = c.sites.flatMap((s) => s.devices.map((d) => ({ d, s })));
        const shown = devs.filter(({ d, s }) => !ql || m(c.name) || m(s.name) || m(d.name) || m(d.host));
        if (ql && shown.length === 0) return null;
        const isOpen = !!ql || !!open[c.id];
        const multiSite = c.sites.length > 1;
        return (
          <div key={c.id} className="stree-customer">
            <div className="stree-row">
              <button className="stree-cust" onClick={() => setOpen((o) => ({ ...o, [c.id]: !o[c.id] }))}>
                <span className="caret">{isOpen ? "▾" : "▸"}</span>
                <span className="grow ellipsis">{c.name}</span>
                <span className="muted small">{devs.length}</span>
              </button>
              <button className="icon-btn" title="Edit customer and sites" onClick={() => onManage({ kind: "customer", id: c.id })}>
                ⚙
              </button>
            </div>
            {isOpen && (
              <div className="stree-children">
                {c.sites.map((s) => {
                  const list = shown.filter((x) => x.s.id === s.id);
                  if (list.length === 0 && !multiSite) return null;
                  return (
                    <div key={s.id}>
                      {multiSite && <div className="stree-site">{s.name}</div>}
                      {list.map(({ d }) => {
                        const snap = snapByDevice.get(d.id);
                        const st = conn[d.id] ?? {};
                        const label = `${c.name} / ${s.name} / ${d.name}`;
                        const isActive = !!snap && snap.id === activeId;
                        return (
                          <div key={d.id}>
                            <div className={`stree-row stree-dev ${isActive ? "active" : ""}`}>
                              <button className="stree-devbtn" onClick={() => (snap ? onOpen(snap.id) : onConnect(d, label))} title={st.error ?? `${d.host}${snap ? "" : " · click to connect"}`}>
                                <span className={`dot ${st.busy ? "dot-busy" : st.error ? "dot-danger" : snap ? (snap.high > 0 ? "dot-warn" : "dot-ok") : "dot-off"}`} />
                                <span className="grow ellipsis">{d.name}</span>
                              </button>
                              <button className="icon-btn" title={snap ? "Refresh (read-only)" : "Connect (read-only)"} disabled={st.busy} onClick={() => onConnect(d, label)}>
                                {st.busy ? "…" : "⟳"}
                              </button>
                              <button className="icon-btn" title="Edit address and credentials" onClick={() => onManage({ kind: "device", id: d.id, siteId: s.id })}>
                                ⚙
                              </button>
                            </div>
                            {st.error && !st.busy && <div className="stree-err">{st.error}</div>}
                            {isActive && <div className="stree-views">{deviceNav}</div>}
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
                <button className="stree-addbtn" onClick={() => onAddDevice(c)}>
                  + Add FortiGate
                </button>
              </div>
            )}
          </div>
        );
      })}

      <div className="stree-head" style={{ marginTop: 12 }}>
        <span className="grow">Config files</span>
        <button className="icon-btn" title="Open a FortiGate config backup for offline analysis" onClick={onOpenFile}>
          +
        </button>
      </div>
      {files.map((f) => (
        <div key={f.id}>
          <div className={`stree-row stree-dev ${f.id === activeId ? "active" : ""}`}>
            <button className="stree-devbtn" onClick={() => onOpen(f.id)} title={f.label}>
              <span className="dot dot-file" />
              <span className="grow ellipsis">{f.hostname}</span>
            </button>
          </div>
          {f.id === activeId && <div className="stree-views">{deviceNav}</div>}
        </div>
      ))}
      {files.length === 0 && <div className="muted small stree-hint">Open a backup (.conf) to analyse it offline.</div>}
    </div>
  );
}
