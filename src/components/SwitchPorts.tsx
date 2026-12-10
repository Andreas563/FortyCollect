import { useMemo, useState } from "react";
import { SnapshotView, Switch, SwitchPort } from "../api";
import { adhoc, useChanges } from "../changes";
import { namesIn, PortEdit, portsChange, recallEdit, rememberEdit } from "../cli";
import { Column, DataTable } from "./DataTable";
import { ChangePreview, MultiPick } from "./Pickers";

type Edits = Record<string, PortEdit>;
const skey = (sw: Switch) => `ports:${sw.vdom ?? ""}:${sw.id}`;

export function SwitchPorts({ v, label, initialSwitch }: { v: SnapshotView; label: string; initialSwitch?: string }) {
  const s = v.snapshot;
  const [swId, setSwId] = useState(initialSwitch ?? s.switches[0]?.id ?? "");
  const [q, setQ] = useState("");
  const sw = s.switches.find((x) => x.id === swId);
  const ql = q.toLowerCase();
  const list = s.switches.filter((x) => !ql || [x.id, x.serial, x.description ?? "", x.model].some((y) => y.toLowerCase().includes(ql)));

  if (s.switches.length === 0) {
    return (
      <div className="page">
        <h1>Switch ports</h1>
        <p className="muted">This FortiGate manages no FortiSwitches.</p>
      </div>
    );
  }
  return (
    <div className="page">
      <h1>Switch ports</h1>
      <div className="split-l">
        <div className="card switch-list">
          <input placeholder="Find switch…" value={q} onChange={(e) => setQ(e.target.value)} />
          {list.map((x) => (
            <button key={x.id} className={`list-item ${x.id === swId ? "active" : ""}`} onClick={() => setSwId(x.id)}>
              <span className={`dot ${x.online === false ? "dot-danger" : x.online ? "dot-ok" : "dot-unknown"}`} />
              <span className="grow">
                {x.id}
                <div className="muted small">
                  {x.model} {x.description ? `· ${x.description}` : ""}
                </div>
              </span>
            </button>
          ))}
        </div>
        {sw && <PortsEditor key={sw.id} v={v} sw={sw} label={label} />}
      </div>
    </div>
  );
}

function PortsEditor({ v, sw, label }: { v: SnapshotView; sw: Switch; label: string }) {
  const s = v.snapshot;
  const c = useChanges();
  const ro = !c.armed;
  const draft = c.forKey(label, skey(sw));
  const [edits, setEdits] = useState<Edits>(() => (draft && recallEdit<Edits>(label, skey(sw))) || {});
  const [sel, setSel] = useState<Set<string>>(new Set());
  const vlans = useMemo(() => namesIn(s.names.switch_vlans, sw.vdom).map((x) => x.name), [s, sw.vdom]);
  const policies = useMemo(() => namesIn(s.names.port_security_policies, sw.vdom).map((x) => x.name), [s, sw.vdom]);
  const cur = (p: SwitchPort): SwitchPort => ({ ...p, ...(edits[p.name] ?? {}) }) as SwitchPort;
  const selPorts = sw.ports.filter((p) => sel.has(p.name));
  const built = portsChange(
    s,
    sw,
    sw.ports.filter((p) => edits[p.name]).map((p) => ({ port: p, edit: edits[p.name] })),
  );
  const changedPorts = Object.keys(edits).filter((k) => Object.keys(edits[k]).length > 0);

  function apply(e: PortEdit) {
    const n = { ...edits };
    for (const p of selPorts) n[p.name] = { ...(n[p.name] ?? {}), ...e };
    setEdits(n);
  }

  // Values shared by every selected port, for the bulk editor.
  const common = <K extends keyof SwitchPort>(k: K): SwitchPort[K] | undefined => {
    if (!selPorts.length) return undefined;
    const vals = selPorts.map((p) => JSON.stringify(cur(p)[k]));
    return vals.every((x) => x === vals[0]) ? cur(selPorts[0])[k] : undefined;
  };

  const columns: Column<SwitchPort>[] = useMemo(
    () => [
      {
        key: "sel",
        label: "",
        width: 30,
        render: (p) => (
          <input
            type="checkbox"
            checked={sel.has(p.name)}
            onClick={(e) => e.stopPropagation()}
            onChange={() => {
              const n = new Set(sel);
              if (n.has(p.name)) n.delete(p.name);
              else n.add(p.name);
              setSel(n);
            }}
          />
        ),
      },
      { key: "port", label: "Port", width: 80, sort: (p) => p.name, render: (p) => <span className="mono">{p.name}{edits[p.name] && <span className="edited-dot" />}</span> },
      { key: "desc", label: "Description", width: 140, sort: (p) => cur(p).description ?? "", render: (p) => <span className="small">{cur(p).description}</span> },
      { key: "link", label: "Link", width: 70, sort: (p) => (p.link_up ? 1 : 0), render: (p) => (cur(p).admin_up ? (p.link_up == null ? "" : p.link_up ? <span className="text-ok small">up {p.speed ?? ""}</span> : <span className="muted small">down</span>) : <span className="tag">disabled</span>) },
      { key: "native", label: "Native VLAN", width: 120, sort: (p) => cur(p).native_vlan ?? "", render: (p) => <span className="small">{cur(p).native_vlan}</span> },
      { key: "allowed", label: "Allowed (tagged)", width: 180, sort: (p) => cur(p).allowed_vlans.join(","), render: (p) => <span className="small">{cur(p).allowed_vlans_all ? "all" : cur(p).allowed_vlans.join(", ")}</span> },
      { key: "untagged", label: "Untagged", width: 140, sort: (p) => cur(p).untagged_vlans.join(","), render: (p) => <span className="small">{cur(p).untagged_vlans.join(", ")}</span> },
      { key: "8021x", label: "802.1X policy", width: 140, sort: (p) => cur(p).security_policy ?? "", render: (p) => <span className="small">{cur(p).security_policy}</span> },
      { key: "poe", label: "PoE", width: 70, sort: (p) => p.poe_watts ?? (cur(p).poe ? 0 : -1), render: (p) => <span className="small">{cur(p).poe === false ? "off" : p.poe_watts ? `${p.poe_watts.toFixed(1)} W` : ""}</span> },
      { key: "peer", label: "Neighbour", width: 150, sort: (p) => p.peer_device ?? "", render: (p) => <span className="small">{p.peer_device}</span> },
      { key: "err", label: "Errors", width: 60, sort: (p) => p.errors ?? -1, render: (p) => <span className={p.errors ? "text-bad small" : "small"}>{p.errors || ""}</span> },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [sel, edits],
  );

  const title = `Switch ${sw.id}: ${changedPorts.length} port${changedPorts.length === 1 ? "" : "s"}`;
  return (
    <div>
      <div className="row">
        <h2 className="grow">
          {sw.id} <span className="muted small">{sw.model} · {sw.serial}{sw.vdom && s.system.vdom_mode ? ` · VDOM ${sw.vdom}` : ""}</span>
        </h2>
        <button className="btn btn-small btn-ghost" onClick={() => setSel(new Set(sw.ports.filter((p) => !p.peer_device).map((p) => p.name)))}>
          Select access ports
        </button>
        <button className="btn btn-small btn-ghost" onClick={() => setSel(new Set())} disabled={!sel.size}>
          Clear selection
        </button>
      </div>
      <div className="faceplate">
        {sw.ports.map((p) => (
          <button
            key={p.name}
            className={`fp-port ${p.link_up ? "up" : ""} ${cur(p).admin_up ? "" : "off"} ${sel.has(p.name) ? "sel" : ""} ${p.peer_device ? "isl" : ""} ${edits[p.name] ? "edited" : ""}`}
            title={`${p.name}${p.peer_device ? ` → ${p.peer_device}` : ""}\nnative ${cur(p).native_vlan ?? "-"}`}
            onClick={(e) => {
              const n = new Set(e.shiftKey || e.ctrlKey || e.metaKey ? sel : []);
              if (n.has(p.name)) n.delete(p.name);
              else n.add(p.name);
              setSel(n);
            }}
          >
            {p.name.replace(/^port/, "")}
          </button>
        ))}
      </div>
      <p className="small muted">Click ports to select them (Ctrl or Shift adds to the selection). {ro ? "Enable write mode to edit." : "Edits apply to every selected port."}</p>
      <div className={selPorts.length && !ro ? "split-r" : ""}>
        <DataTable id="switchports" columns={columns} rows={sw.ports} rowKey={(p) => p.name} onRowClick={(p) => setSel(new Set([p.name]))} rowClass={(p) => (sel.has(p.name) ? "selected" : "")} />
        {!ro && selPorts.length > 0 && (
          <aside className="card editor">
            <h2>
              {selPorts.length === 1 ? selPorts[0].name : `${selPorts.length} ports`}
            </h2>
            {selPorts.some((p) => p.peer_device) && <div className="callout callout-warn small">The selection includes inter-switch or FortiLink ports.</div>}
            <div className="form">
              {selPorts.length === 1 && (
                <label className="field">
                  <span>Description</span>
                  <input value={cur(selPorts[0]).description ?? ""} onChange={(x) => apply({ description: x.target.value })} />
                </label>
              )}
              <label className="field">
                <span>Native VLAN</span>
                <select value={common("native_vlan") ?? ""} onChange={(x) => apply({ native_vlan: x.target.value })}>
                  <option value="" disabled>
                    {common("native_vlan") === undefined ? "(mixed)" : "-"}
                  </option>
                  {vlans.map((n) => (
                    <option key={n}>{n}</option>
                  ))}
                </select>
              </label>
              <label className="check">
                <input type="checkbox" checked={!!common("allowed_vlans_all")} onChange={(x) => apply({ allowed_vlans_all: x.target.checked })} /> Allow all VLANs (tagged)
              </label>
              {!common("allowed_vlans_all") && (
                <label className="field">
                  <span>Allowed VLANs (tagged)</span>
                  <MultiPick value={(common("allowed_vlans") as string[] | undefined) ?? []} options={vlans} placeholder={common("allowed_vlans") === undefined ? "(mixed, choosing replaces)" : "Add VLAN…"} onChange={(x) => apply({ allowed_vlans: x })} />
                </label>
              )}
              <label className="field">
                <span>Untagged VLANs (egress)</span>
                <MultiPick value={(common("untagged_vlans") as string[] | undefined) ?? []} options={vlans} placeholder={common("untagged_vlans") === undefined ? "(mixed, choosing replaces)" : "Add VLAN…"} onChange={(x) => apply({ untagged_vlans: x })} />
              </label>
              <label className="field">
                <span>802.1X security policy</span>
                <select value={common("security_policy") === undefined ? "__mixed" : (common("security_policy") ?? "")} onChange={(x) => apply({ security_policy: x.target.value || null })}>
                  {common("security_policy") === undefined && <option value="__mixed" disabled>(mixed)</option>}
                  <option value="">None</option>
                  {policies.map((n) => (
                    <option key={n}>{n}</option>
                  ))}
                </select>
              </label>
              <div className="row">
                <label className="check">
                  <input type="checkbox" checked={common("admin_up") ?? true} onChange={(x) => apply({ admin_up: x.target.checked })} /> Enabled
                </label>
                <label className="check">
                  <input type="checkbox" checked={common("poe") ?? true} onChange={(x) => apply({ poe: x.target.checked })} /> PoE
                </label>
              </div>
            </div>
          </aside>
        )}
      </div>
      {!ro && (
        <div className="card">
          <ChangePreview
            {...built}
            armed={c.armed}
            canPush={!!v.device_id}
            onReset={() => {
              setEdits({});
              if (draft) {
                rememberEdit(label, skey(sw), null);
                c.remove([draft.id]);
              }
            }}
            onAdd={() => {
              rememberEdit(label, skey(sw), edits);
              c.upsert({ device_id: v.device_id, device_label: label, key: skey(sw), title, lines: built.lines });
            }}
            onPush={() => c.push([adhoc(v.device_id, label, title, built.lines)])}
          />
        </div>
      )}
    </div>
  );
}
