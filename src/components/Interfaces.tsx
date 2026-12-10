import { useMemo, useState } from "react";
import { fmtBytes, Interface, SnapshotView } from "../api";
import { adhoc, useChanges } from "../changes";
import { InterfaceEdit, interfaceChange, recallEdit, rememberEdit } from "../cli";
import { Column, DataTable } from "./DataTable";
import { ChangePreview } from "./Pickers";

const ikey = (i: Interface) => `interface:${i.name}`;
const ACCESS = ["ping", "https", "ssh", "http", "snmp", "fgfm", "radius-acc", "probe-response", "fabric", "ftm", "speed-test", "telnet"];
const ROLES = ["lan", "wan", "dmz", "undefined"];

export function Interfaces({ v, label }: { v: SnapshotView; label: string }) {
  const s = v.snapshot;
  const c = useChanges();
  const [q, setQ] = useState("");
  const [vdom, setVdom] = useState("");
  const [open, setOpen] = useState<Interface | null>(null);
  const live = s.source.kind === "live";
  const ql = q.toLowerCase();
  const rows = s.interfaces.filter(
    (i) => (!vdom || i.vdom === vdom) && (!ql || [i.name, i.alias ?? "", i.ip ?? "", i.description ?? "", i.kind, i.role, String(i.vlanid ?? "")].some((x) => x.toLowerCase().includes(ql))),
  );

  const columns: Column<Interface>[] = useMemo(
    () => [
      {
        key: "name",
        label: "Name",
        width: 170,
        sort: (i) => i.name,
        render: (i) => (
          <span>
            {i.name}
            {c.forKey(label, ikey(i)) && <span className="edited-dot" title="Has a prepared change" />}
            {i.alias && <div className="muted small">{i.alias}</div>}
          </span>
        ),
      },
      { key: "type", label: "Type", width: 90, sort: (i) => i.kind, render: (i) => <span className="small">{i.kind}{i.fortilink ? " (FortiLink)" : ""}</span> },
      { key: "vdom", label: "VDOM", width: 80, sort: (i) => i.vdom ?? "", render: (i) => <span className="small">{i.vdom}</span>, hidden: !s.system.vdom_mode },
      { key: "role", label: "Role", width: 70, sort: (i) => i.role, render: (i) => <span className="small">{i.role}</span> },
      { key: "ip", label: "IP/mask", width: 140, sort: (i) => i.ip ?? "", render: (i) => <span className="mono small">{i.ip ?? (i.mode === "dhcp" ? "DHCP" : "")}</span> },
      { key: "vlan", label: "VLAN", width: 60, sort: (i) => i.vlanid ?? -1, render: (i) => <span className="small">{i.vlanid ?? ""}</span> },
      { key: "parent", label: "Parent", width: 110, sort: (i) => i.parent ?? "", render: (i) => <span className="small">{i.parent ?? i.members.join(", ")}</span> },
      { key: "access", label: "Admin access", width: 180, sort: (i) => i.allowaccess.join(" "), render: (i) => <span className="small">{i.allowaccess.join(" ")}</span> },
      { key: "status", label: "Status", width: 70, sort: (i) => (i.status_up ? 1 : 0), render: (i) => (i.status_up ? (i.link === false ? <span className="text-bad small">no link</span> : <span className="small">up</span>) : <span className="tag">down</span>) },
      { key: "desc", label: "Description", width: 160, sort: (i) => i.description ?? "", render: (i) => <span className="small muted">{i.description}</span> },
      ...(live
        ? [
            { key: "speed", label: "Speed", width: 70, sort: (i: Interface) => i.speed_mbps ?? -1, render: (i: Interface) => <span className="small">{i.speed_mbps ? `${i.speed_mbps} Mb/s` : ""}</span> },
            { key: "rx", label: "RX", width: 70, sort: (i: Interface) => i.rx_bytes ?? -1, render: (i: Interface) => <span className="small">{fmtBytes(i.rx_bytes)}</span> },
            { key: "tx", label: "TX", width: 70, sort: (i: Interface) => i.tx_bytes ?? -1, render: (i: Interface) => <span className="small">{fmtBytes(i.tx_bytes)}</span> },
            { key: "err", label: "Errors", width: 70, sort: (i: Interface) => (i.rx_errors ?? 0) + (i.tx_errors ?? 0), render: (i: Interface) => { const e = (i.rx_errors ?? 0) + (i.tx_errors ?? 0); return <span className={e ? "text-bad small" : "small"}>{e || ""}</span>; } },
          ]
        : []),
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [live, c.drafts, s.system.vdom_mode],
  );

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Interfaces</h1>
        {s.system.vdom_mode && (
          <select value={vdom} onChange={(e) => setVdom(e.target.value)}>
            <option value="">All VDOMs</option>
            {s.system.vdoms.map((d) => (
              <option key={d}>{d}</option>
            ))}
          </select>
        )}
        <input placeholder="Filter…" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <div className={open ? "split-r" : ""}>
        <DataTable id="interfaces" columns={columns} rows={rows} rowKey={(i) => i.name} onRowClick={setOpen} selected={open?.name ?? null} rowClass={(i) => (i.status_up ? "" : "disabled")} />
        {open && <InterfaceEditor key={open.name} v={v} i={open} label={label} onClose={() => setOpen(null)} />}
      </div>
    </div>
  );
}

function InterfaceEditor({ v, i, label, onClose }: { v: SnapshotView; i: Interface; label: string; onClose: () => void }) {
  const c = useChanges();
  const draft = c.forKey(label, ikey(i));
  const [e, setE] = useState<InterfaceEdit>(() => (draft && recallEdit<InterfaceEdit>(label, ikey(i))) || {});
  const ro = !c.armed;
  const cur = { ...i, ...e };
  const built = interfaceChange(v.snapshot, i, e);
  const title = `Interface ${i.name}`;
  const access = [...ACCESS, ...i.allowaccess.filter((a) => !ACCESS.includes(a))];
  return (
    <aside className="card editor">
      <div className="row">
        <h2 className="grow">{title}</h2>
        <button className="btn btn-small btn-ghost" onClick={onClose}>
          ✕
        </button>
      </div>
      <div className="small muted">
        {i.kind} · {i.ip ?? i.mode} {i.vlanid ? `· VLAN ${i.vlanid}` : ""} {i.parent ? `on ${i.parent}` : ""}
      </div>
      <div className="form">
        <label className="field">
          <span>Alias</span>
          <input disabled={ro} maxLength={25} value={cur.alias ?? ""} onChange={(x) => setE({ ...e, alias: x.target.value })} />
        </label>
        <label className="field">
          <span>Description</span>
          <input disabled={ro} value={cur.description ?? ""} onChange={(x) => setE({ ...e, description: x.target.value })} />
        </label>
        <div className="row">
          <label className="field">
            <span>Role</span>
            <select disabled={ro} value={cur.role} onChange={(x) => setE({ ...e, role: x.target.value })}>
              {[...new Set([cur.role, ...ROLES])].map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
          </label>
          <label className="check">
            <input type="checkbox" disabled={ro} checked={cur.status_up} onChange={(x) => setE({ ...e, status_up: x.target.checked })} /> Administratively up
          </label>
        </div>
        <div className="field">
          <span>Administrative access</span>
          <div className="chips">
            {access.map((a) => {
              const on = cur.allowaccess.includes(a);
              return (
                <button
                  key={a}
                  disabled={ro}
                  className={`chip ${on ? "on" : ""} ${a === "http" || a === "telnet" ? "chip-warn" : ""}`}
                  onClick={() => setE({ ...e, allowaccess: on ? cur.allowaccess.filter((x) => x !== a) : [...cur.allowaccess, a] })}
                >
                  {a}
                </button>
              );
            })}
          </div>
        </div>
      </div>
      {!ro && (
        <ChangePreview
          {...built}
          armed={c.armed}
          canPush={!!v.device_id}
          onReset={() => {
            setE({});
            if (draft) {
              rememberEdit(label, ikey(i), null);
              c.remove([draft.id]);
            }
          }}
          onAdd={() => {
            rememberEdit(label, ikey(i), e);
            c.upsert({ device_id: v.device_id, device_label: label, key: ikey(i), title: `Edit ${title}`, lines: built.lines });
          }}
          onPush={() => c.push([adhoc(v.device_id, label, `Edit ${title}`, built.lines)])}
        />
      )}
    </aside>
  );
}
