import { fmtBytes, SnapshotView } from "../api";
import { Kpi, Score } from "./Fleet";
import { FindingCard } from "./BestPractice";

export function Overview({ v, go, onStageFix }: { v: SnapshotView; go: (view: string) => void; onStageFix: (lines: string[], reason: string) => void }) {
  const s = v.snapshot;
  const live = s.live;
  const swOn = s.switches.filter((w) => w.online).length;
  const apOn = s.aps.filter((a) => a.online).length;
  const vpnUp = s.vpns.filter((t) => t.up).length;
  const clients = s.aps.reduce((n, a) => n + (a.clients ?? 0), 0);
  const top = v.report.findings.filter((f) => f.severity === "critical" || f.severity === "high").slice(0, 5);
  const isLive = s.source.kind === "live";

  return (
    <div className="page">
      <div className="row">
        <div className="grow">
          <h1 style={{ marginBottom: 4 }}>{s.system.hostname}</h1>
          <div className="muted">
            {s.system.model ?? s.system.model_code} · FortiOS {s.system.version} build {s.system.build}
            {s.system.serial && ` · ${s.system.serial}`}
            {s.system.alias && s.system.alias !== s.system.model && ` · ${s.system.alias}`}
          </div>
        </div>
        <div className="muted small right">
          {isLive ? "Live" : s.source.kind === "ssh" ? "SSH" : "Config file"}: {s.source.label}
          {s.source.collected_at && <div>{new Date(s.source.collected_at).toLocaleString()}</div>}
        </div>
      </div>

      {live?.errors && live.errors.length > 0 && (
        <div className="callout callout-warn">
          <span>Some data could not be collected: {live.errors.join("; ")}</span>
        </div>
      )}

      <div className="kpis">
        <div className="kpi clickable" onClick={() => go("practice")}>
          <div className="kpi-label">Best-practice score</div>
          <div className="kpi-value">
            <Score v={v.report.score} />
          </div>
          <div className="kpi-sub">{v.report.findings.length} findings</div>
        </div>
        {isLive && <Kpi label="CPU" value={`${Math.round(live?.cpu_pct ?? 0)}%`} bad={(live?.cpu_pct ?? 0) > 80} />}
        {isLive && <Kpi label="Memory" value={`${Math.round(live?.mem_pct ?? 0)}%`} bad={(live?.mem_pct ?? 0) > 80} sub="conserve mode ≈ 88%" />}
        {isLive && <Kpi label="Sessions" value={(live?.sessions ?? 0).toLocaleString()} sub={live?.session_rate != null ? `${Math.round(live.session_rate)}/s new` : undefined} />}
        <div className="kpi clickable" onClick={() => go("topology")}>
          <div className="kpi-label">FortiSwitches</div>
          <div className="kpi-value">{isLive ? `${swOn}/${s.switches.length}` : s.switches.length}</div>
          <div className="kpi-sub">{isLive ? "online" : "configured"}</div>
        </div>
        <div className="kpi clickable" onClick={() => go("wifi")}>
          <div className="kpi-label">FortiAPs</div>
          <div className="kpi-value">{isLive ? `${apOn}/${s.aps.length}` : s.aps.length}</div>
          <div className="kpi-sub">{isLive ? `${clients} clients` : `${s.ssids.length} SSIDs`}</div>
        </div>
      </div>

      <div className="grid3">
        <div className="card">
          <h2>System</h2>
          <dl className="kv">
            <dt>Timezone</dt>
            <dd>{s.system.timezone ?? "default"}</dd>
            <dt>VDOMs</dt>
            <dd>{s.system.vdom_mode ? s.system.vdoms.join(", ") : "No (single VDOM)"}</dd>
            <dt>Admin ports</dt>
            <dd>
              HTTPS {s.system.admin_https_port} · SSH {s.system.admin_ssh_port}
            </dd>
            <dt>Admin timeout</dt>
            <dd>{s.system.admin_timeout_min} min</dd>
            <dt>Admins</dt>
            <dd>
              {s.admins.filter((a) => !a.api).length} admins · {s.admins.filter((a) => a.api).length} API users
            </dd>
          </dl>
        </div>
        <div className="card">
          <h2>High availability</h2>
          {s.ha ? (
            <dl className="kv">
              <dt>Mode</dt>
              <dd>
                {s.ha.mode.toUpperCase()} · {s.ha.group_name}
              </dd>
              <dt>Heartbeat</dt>
              <dd>{s.ha.hbdev.map(([i, p]) => `${i} (${p})`).join(", ") || "none"}</dd>
              <dt>Monitored</dt>
              <dd>{s.ha.monitor.join(", ") || <span className="text-warn">none</span>}</dd>
              <dt>Priority</dt>
              <dd>
                {s.ha.priority} · override {s.ha.override_enabled ? "on" : "off"}
              </dd>
              <dt>Session pickup</dt>
              <dd>{s.ha.session_pickup ? "on" : "off"}</dd>
              {live && live.ha_peers.length > 0 && (
                <>
                  <dt>Members</dt>
                  <dd>
                    {live.ha_peers.map((p) => (
                      <div key={p.serial}>
                        {p.hostname} · {p.serial} · {p.role}
                      </div>
                    ))}
                  </dd>
                </>
              )}
            </dl>
          ) : (
            <p className="muted">Standalone</p>
          )}
        </div>
        <div className="card">
          <h2>Routing & VPN</h2>
          <dl className="kv">
            <dt>Static routes</dt>
            <dd>
              {s.routing.static_routes} ({s.routing.default_routes} default)
            </dd>
            <dt>BGP</dt>
            <dd>{s.routing.bgp_as ? `AS ${s.routing.bgp_as}, ${s.routing.bgp_neighbors} neighbours` : "not configured"}</dd>
            <dt>OSPF</dt>
            <dd>{s.routing.ospf_areas.length ? `areas ${s.routing.ospf_areas.join(", ")}` : "not configured"}</dd>
            <dt>SD-WAN</dt>
            <dd>{s.sdwan?.enabled ? `${s.sdwan.members.length} members, ${s.sdwan.health_checks.length} SLA checks, ${s.sdwan.rules} rules` : "disabled"}</dd>
            <dt>IPsec</dt>
            <dd>
              {s.vpns.length} tunnels{isLive && ` · ${vpnUp} up`}
            </dd>
          </dl>
        </div>
      </div>

      <div className="grid3">
        <div className="card">
          <h2>Firewall</h2>
          <dl className="kv">
            <dt>Policies</dt>
            <dd>
              {s.policies.length} ({s.policies.filter((p) => !p.enabled).length} disabled)
            </dd>
            <dt>Addresses</dt>
            <dd>
              {s.objects.addresses} + {s.objects.address_groups} groups
            </dd>
            <dt>Services</dt>
            <dd>
              {s.objects.services} + {s.objects.service_groups} groups
            </dd>
            <dt>VIPs / IP pools</dt>
            <dd>
              {s.objects.vips} / {s.objects.ippools}
            </dd>
          </dl>
          <button className="btn btn-small" onClick={() => go("policies")}>
            View policies
          </button>
        </div>
        <div className="card span2">
          <h2>Top issues</h2>
          {top.length === 0 && <p className="muted">No high or critical findings.</p>}
          {top.map((f) => (
            <FindingCard key={f.id} f={f} compact canStage={!!v.device_id} onStage={onStageFix} />
          ))}
          <button className="btn btn-small" onClick={() => go("practice")}>
            All findings
          </button>
        </div>
      </div>

      <div className="card">
        <h2>Interfaces</h2>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Type</th>
              <th>Role</th>
              <th>IP</th>
              <th>Admin access</th>
              {isLive && <th>Link</th>}
              {isLive && <th>RX / TX</th>}
              {isLive && <th>Errors</th>}
            </tr>
          </thead>
          <tbody>
            {s.interfaces
              .filter((i) => i.ip || i.kind !== "physical" || i.link)
              .map((i) => (
                <tr key={i.name}>
                  <td>
                    <b>{i.name}</b>
                    {i.alias && <span className="muted small"> {i.alias}</span>}
                    {i.description && <div className="muted small">{i.description}</div>}
                  </td>
                  <td>
                    {i.kind}
                    {i.vlanid != null && ` ${i.vlanid}`}
                    {i.parent && <span className="muted small"> on {i.parent}</span>}
                  </td>
                  <td>{i.role}</td>
                  <td className="mono small">{i.ip ?? (i.mode === "dhcp" ? "DHCP" : "")}</td>
                  <td className="small">
                    {i.allowaccess.map((a) => (
                      <span key={a} className={`tag ${a === "http" || a === "telnet" ? "tag-bad" : ""}`}>
                        {a}
                      </span>
                    ))}
                  </td>
                  {isLive && <td>{i.link == null ? "" : i.link ? <span className="dot dot-ok" /> : <span className="dot dot-off" />}</td>}
                  {isLive && (
                    <td className="small">
                      {fmtBytes(i.rx_bytes)} / {fmtBytes(i.tx_bytes)}
                    </td>
                  )}
                  {isLive && <td className={(i.rx_errors ?? 0) + (i.tx_errors ?? 0) > 1000 ? "text-bad" : ""}>{(i.rx_errors ?? 0) + (i.tx_errors ?? 0) || ""}</td>}
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
