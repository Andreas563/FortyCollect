import { useMemo, useState } from "react";
import { Policy, SnapshotView } from "../api";
import { adhoc, useChanges } from "../changes";
import { namesIn, PolicyEdit, policyChange, recallEdit, rememberEdit } from "../cli";
import { Column, DataTable } from "./DataTable";
import { ChangePreview, MultiPick } from "./Pickers";

const pkey = (p: Policy) => `policy:${p.vdom ?? ""}:${p.id}`;

export function Policies({ v, label }: { v: SnapshotView; label: string }) {
  const s = v.snapshot;
  const c = useChanges();
  const [q, setQ] = useState("");
  const [vdom, setVdom] = useState<string>(s.system.vdom_mode ? s.system.vdoms[0] ?? "root" : "");
  const [sections, setSections] = useState(true);
  const [open, setOpen] = useState<Policy | null>(null);
  const live = s.source.kind === "live";
  const hasSections = s.policies.some((p) => p.section);

  const flagged = useMemo(
    () =>
      new Set(
        v.report.findings
          .filter((f) => f.id.startsWith("policy-"))
          .map((f) => Number(f.id.split("-").pop()))
          .filter((n) => !Number.isNaN(n)),
      ),
    [v],
  );
  const ql = q.toLowerCase();
  const list = s.policies.filter(
    (p) =>
      (!vdom || (p.vdom ?? "root") === vdom) &&
      (!ql || [p.name, String(p.id), p.section ?? "", ...p.srcintf, ...p.dstintf, ...p.srcaddr, ...p.dstaddr, ...p.service, p.comments ?? ""].some((x) => x.toLowerCase().includes(ql))),
  );
  const edited = (p: Policy) => !!c.forKey(label, pkey(p));

  const columns: Column<Policy>[] = useMemo(
    () => [
      { key: "seq", label: "#", width: 44, sort: (p) => p.seq, render: (p) => <span className="muted small">{p.seq + 1}</span> },
      { key: "id", label: "ID", width: 60, sort: (p) => p.id, render: (p) => <span className="mono">{p.id}{edited(p) && <span className="edited-dot" title="Has a prepared change" />}</span> },
      {
        key: "name",
        label: "Name",
        width: 200,
        sort: (p) => p.name,
        render: (p) => (
          <>
            {p.name}
            {p.comments && <div className="muted small">{p.comments}</div>}
          </>
        ),
      },
      { key: "from", label: "From", width: 130, sort: (p) => p.srcintf.join(","), render: (p) => <span className="small">{p.srcintf.join(", ")}</span> },
      { key: "to", label: "To", width: 130, sort: (p) => p.dstintf.join(","), render: (p) => <span className="small">{p.dstintf.join(", ")}</span> },
      {
        key: "src",
        label: "Source",
        width: 170,
        sort: (p) => p.srcaddr.join(","),
        render: (p) => (
          <span className="small">
            {p.srcaddr.join(", ")}
            {p.users.length > 0 && <div className="muted">{p.users.join(", ")}</div>}
          </span>
        ),
      },
      { key: "dst", label: "Destination", width: 170, sort: (p) => p.dstaddr.join(","), render: (p) => <span className="small">{p.dstaddr.join(", ")}</span> },
      { key: "service", label: "Service", width: 140, sort: (p) => p.service.join(","), render: (p) => <span className="small">{p.service.join(", ")}</span> },
      { key: "schedule", label: "Schedule", width: 90, sort: (p) => p.schedule, render: (p) => <span className="small">{p.schedule}</span>, hidden: true },
      { key: "action", label: "Action", width: 80, sort: (p) => p.action, render: (p) => <span className={`tag ${p.action === "accept" ? "tag-ok" : "tag-bad"}`}>{p.action}</span> },
      { key: "status", label: "Status", width: 70, sort: (p) => (p.enabled ? 1 : 0), render: (p) => (p.enabled ? "" : <span className="tag">disabled</span>) },
      { key: "nat", label: "NAT", width: 55, sort: (p) => (p.nat ? 1 : 0), render: (p) => (p.nat ? "NAT" : "") },
      { key: "security", label: "Security", width: 90, sort: (p) => p.profiles.length, render: (p) => <span className="small" title={p.profiles.join("\n")}>{p.utm ? `${p.profiles.length} profiles` : ""}</span> },
      { key: "log", label: "Log", width: 70, sort: (p) => p.logtraffic, render: (p) => <span className={p.logtraffic === "disable" ? "text-bad" : ""}>{p.logtraffic}</span> },
      ...(live
        ? [
            { key: "hits", label: "Hits", width: 80, sort: (p: Policy) => p.hit_count ?? -1, render: (p: Policy) => <span className={p.hit_count === 0 ? "muted" : ""}>{p.hit_count?.toLocaleString() ?? ""}</span> },
            { key: "bytes", label: "Bytes", width: 80, sort: (p: Policy) => p.bytes ?? -1, render: (p: Policy) => <span className="small">{p.bytes != null ? fmtB(p.bytes) : ""}</span> },
          ]
        : []),
      { key: "section", label: "Section", width: 140, sort: (p) => p.section ?? "", render: (p) => <span className="small muted">{p.section}</span>, hidden: true },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [live, c.drafts],
  );

  return (
    <div className="page">
      <div className="row">
        <h1 className="grow">Firewall policies</h1>
        {s.system.vdom_mode && (
          <label className="row small">
            VDOM
            <select value={vdom} onChange={(e) => setVdom(e.target.value)}>
              {s.system.vdoms.map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
          </label>
        )}
        {hasSections && (
          <label className="check small">
            <input type="checkbox" checked={sections} onChange={(e) => setSections(e.target.checked)} /> Sections
          </label>
        )}
        <input placeholder="Filter by name, ID, interface, address, service…" value={q} onChange={(e) => setQ(e.target.value)} style={{ minWidth: 300 }} />
      </div>
      <p className="muted small">
        {list.length} of {s.policies.length} policies, in FortiGate order. {c.armed ? "Click a policy to edit it." : "Click a policy for details. Enable write mode to edit."}
      </p>
      <div className={open ? "split-r" : ""}>
        <DataTable
          id="policies"
          columns={columns}
          rows={list}
          rowKey={(p) => `${p.vdom}-${p.id}`}
          rowClass={(p) => `${p.enabled ? "" : "disabled"} ${flagged.has(p.id) ? "flagged" : ""}`}
          onRowClick={(p) => setOpen(p)}
          selected={open ? `${open.vdom}-${open.id}` : null}
          groupBy={hasSections && sections ? (p) => p.section ?? "" : undefined}
          groupLabel={(g) => <b>{g || "(before first section)"}</b>}
        />
        {open && <PolicyEditor key={pkey(open)} v={v} p={open} label={label} onClose={() => setOpen(null)} />}
      </div>
    </div>
  );
}

function fmtB(n: number) {
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < 4) {
    n /= 1000;
    i++;
  }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}

function PolicyEditor({ v, p, label, onClose }: { v: SnapshotView; p: Policy; label: string; onClose: () => void }) {
  const s = v.snapshot;
  const c = useChanges();
  const draft = c.forKey(label, pkey(p));
  const [e, setE] = useState<PolicyEdit>(() => (draft && recallEdit<PolicyEdit>(label, pkey(p))) || {});
  const ro = !c.armed;
  const n = s.names;
  const addrOpts = useMemo(
    () => ["all", "none", ...namesIn(n.addresses, p.vdom).map((x) => x.name), ...namesIn(n.address_groups, p.vdom).map((x) => x.name)].filter((x, i, a) => a.indexOf(x) === i),
    [n, p.vdom],
  );
  const svcOpts = useMemo(
    () => ["ALL", ...namesIn(n.services, p.vdom).map((x) => x.name), ...namesIn(n.service_groups, p.vdom).map((x) => x.name)].filter((x, i, a) => a.indexOf(x) === i),
    [n, p.vdom],
  );
  const schedOpts = namesIn(n.schedules, p.vdom).map((x) => x.name);
  const built = policyChange(s, p, e);
  const cur = { ...p, ...e };
  const title = `Policy ${p.id}${p.name ? ` "${p.name}"` : ""}${p.vdom && s.system.vdom_mode ? ` (VDOM ${p.vdom})` : ""}`;

  return (
    <aside className="card editor">
      <div className="row">
        <h2 className="grow">{title}</h2>
        <button className="btn btn-small btn-ghost" onClick={onClose}>
          ✕
        </button>
      </div>
      {p.section && <div className="small muted">Section: {p.section}</div>}
      <div className="form">
        <label className="field">
          <span>Name</span>
          <input disabled={ro} value={cur.name} maxLength={35} onChange={(x) => setE({ ...e, name: x.target.value })} />
        </label>
        <div className="row">
          <label className="check">
            <input type="checkbox" disabled={ro} checked={cur.enabled} onChange={(x) => setE({ ...e, enabled: x.target.checked })} /> Enabled
          </label>
          <label className="field">
            <span>Action</span>
            <select disabled={ro} value={cur.action} onChange={(x) => setE({ ...e, action: x.target.value })}>
              <option value="accept">accept</option>
              <option value="deny">deny</option>
            </select>
          </label>
          <label className="check">
            <input type="checkbox" disabled={ro || cur.action !== "accept"} checked={cur.nat} onChange={(x) => setE({ ...e, nat: x.target.checked })} /> NAT
          </label>
          <label className="field">
            <span>Log</span>
            <select disabled={ro} value={cur.logtraffic} onChange={(x) => setE({ ...e, logtraffic: x.target.value })}>
              <option value="all">all</option>
              {cur.action === "accept" && <option value="utm">utm</option>}
              <option value="disable">disable</option>
            </select>
          </label>
        </div>
        <div className="small muted">
          {p.srcintf.join(", ")} → {p.dstintf.join(", ")}
        </div>
        <label className="field">
          <span>Source</span>
          {ro ? <div className="small">{p.srcaddr.join(", ")}</div> : <MultiPick value={cur.srcaddr} options={addrOpts} onChange={(x) => setE({ ...e, srcaddr: x })} />}
        </label>
        <label className="field">
          <span>Destination</span>
          {ro || p.internet_service ? (
            <div className="small">{p.dstaddr.join(", ")}{p.internet_service && <span className="muted"> (Internet Service)</span>}</div>
          ) : (
            <MultiPick value={cur.dstaddr} options={addrOpts} onChange={(x) => setE({ ...e, dstaddr: x })} />
          )}
        </label>
        <label className="field">
          <span>Service</span>
          {ro || p.internet_service ? <div className="small">{p.service.join(", ")}</div> : <MultiPick value={cur.service} options={svcOpts} onChange={(x) => setE({ ...e, service: x })} />}
        </label>
        <label className="field">
          <span>Schedule</span>
          <select disabled={ro} value={cur.schedule} onChange={(x) => setE({ ...e, schedule: x.target.value })}>
            {[cur.schedule, ...schedOpts.filter((x) => x !== cur.schedule)].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Comments</span>
          <textarea disabled={ro} rows={2} value={cur.comments ?? ""} onChange={(x) => setE({ ...e, comments: x.target.value })} />
        </label>
        {p.profiles.length > 0 && (
          <div className="small">
            <div className="muted">Security profiles</div>
            {p.profiles.map((x) => (
              <div key={x}>{x}</div>
            ))}
          </div>
        )}
        {p.hit_count != null && <div className="small muted">Hits: {p.hit_count.toLocaleString()}</div>}
      </div>
      {!ro && (
        <ChangePreview
          {...built}
          armed={c.armed}
          canPush={!!v.device_id}
          onReset={() => {
            setE({});
            if (draft) {
              rememberEdit(label, pkey(p), null);
              c.remove([draft.id]);
            }
          }}
          onAdd={() => {
            rememberEdit(label, pkey(p), e);
            c.upsert({ device_id: v.device_id, device_label: label, key: pkey(p), title: `Edit ${title}`, lines: built.lines });
          }}
          onPush={() => c.push([adhoc(v.device_id, label, `Edit ${title}`, built.lines)])}
        />
      )}
    </aside>
  );
}
