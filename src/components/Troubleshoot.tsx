import { useEffect, useMemo, useState } from "react";
import { api, CliClass, errText, net, SnapshotView } from "../api";
import { adhoc, useChanges } from "../changes";
import { useTrust } from "./TrustDialog";

/**
 * Command library. `read` commands run at once over SSH (they are on the
 * read-only allow-list). `push` commands change debug or session state, so
 * they are shown only in write mode and go through the push pop-up.
 * {name} placeholders are filled from the inputs shown with the command.
 */
interface Cmd {
  name: string;
  lines: string[];
  kind: "read" | "push";
  params?: string[];
  /** Seconds to keep the session open to capture debug output. */
  hold?: number;
  warn?: string;
  /** Lines that undo debug state, shown as a separate push. */
  stop?: string[];
}

const LIB: { group: string; items: Cmd[] }[] = [
  {
    group: "System",
    items: [
      { name: "Status", kind: "read", lines: ["get system status"] },
      { name: "Performance", kind: "read", lines: ["get system performance status"] },
      { name: "Top processes", kind: "read", lines: ["diagnose sys top 2 20 1"] },
      { name: "Memory detail", kind: "read", lines: ["diagnose hardware sysinfo memory"] },
      { name: "Crash log", kind: "read", lines: ["diagnose debug crashlog read"] },
      { name: "FortiGuard versions", kind: "read", lines: ["diagnose autoupdate versions"] },
      { name: "HA status", kind: "read", lines: ["get system ha status"] },
      { name: "HA checksums", kind: "read", lines: ["diagnose sys ha checksum cluster"] },
      { name: "NIC details", kind: "read", lines: ["diagnose hardware deviceinfo nic {interface}"], params: ["interface"] },
      { name: "Update FortiGuard now", kind: "push", lines: ["execute update-now"] },
    ],
  },
  {
    group: "Routing & SD-WAN",
    items: [
      { name: "Routing table", kind: "read", lines: ["get router info routing-table all"] },
      { name: "Route to IP", kind: "read", lines: ["get router info routing-table details {ip}"], params: ["ip"] },
      { name: "Policy routes", kind: "read", lines: ["diagnose firewall proute list"] },
      { name: "BGP summary", kind: "read", lines: ["get router info bgp summary"] },
      { name: "BGP neighbours", kind: "read", lines: ["get router info bgp neighbors"] },
      { name: "OSPF neighbours", kind: "read", lines: ["get router info ospf neighbor"] },
      { name: "SD-WAN health", kind: "read", lines: ["diagnose sys sdwan health-check"] },
      { name: "SD-WAN members", kind: "read", lines: ["diagnose sys sdwan member"] },
      { name: "SD-WAN rules", kind: "read", lines: ["diagnose sys sdwan service"] },
      { name: "Link monitor", kind: "read", lines: ["diagnose sys link-monitor status"] },
    ],
  },
  {
    group: "Firewall & sessions",
    items: [
      { name: "Session stats", kind: "read", lines: ["diagnose sys session stat"] },
      { name: "Which policy matches?", kind: "read", lines: ["diagnose firewall iprope lookup {src} {sport} {dst} {dport} {proto} {in_interface}"], params: ["src", "sport", "dst", "dport", "proto", "in_interface"] },
      { name: "Sessions to IP", kind: "push", lines: ["diagnose sys session filter clear", "diagnose sys session filter dst {ip}", "diagnose sys session list"], params: ["ip"] },
      { name: "Sessions from IP", kind: "push", lines: ["diagnose sys session filter clear", "diagnose sys session filter src {ip}", "diagnose sys session list"], params: ["ip"] },
      {
        name: "Clear sessions to IP",
        kind: "push",
        lines: ["diagnose sys session filter clear", "diagnose sys session filter dst {ip}", "diagnose sys session clear"],
        params: ["ip"],
        warn: "Drops every matching session. Users reconnect.",
      },
      { name: "Logged-in firewall users", kind: "read", lines: ["diagnose firewall auth list"] },
      { name: "Device inventory", kind: "read", lines: ["diagnose user device list"] },
      { name: "ARP table", kind: "read", lines: ["get system arp"] },
      { name: "Clear ARP table", kind: "push", lines: ["execute clear system arp table"], warn: "Traffic pauses briefly while ARP is relearned." },
      { name: "DHCP leases", kind: "read", lines: ["execute dhcp lease-list"] },
    ],
  },
  {
    group: "Packet capture & debug",
    items: [
      {
        name: "Sniffer (100 packets)",
        kind: "push",
        lines: ["diagnose sniffer packet {interface} '{filter}' 4 100 a"],
        params: ["interface", "filter"],
        hold: 30,
        warn: "Captures up to 100 packets for 30 seconds. Use 'any' as interface and a BPF filter such as 'host 10.0.0.5 and port 443'.",
      },
      {
        name: "IKE debug for peer",
        kind: "push",
        lines: ["diagnose debug reset", "diagnose vpn ike log-filter clear", "diagnose vpn ike log-filter rem-addr4 {peer_ip}", "diagnose debug application ike -1", "diagnose debug console timestamp enable", "diagnose debug enable"],
        params: ["peer_ip"],
        hold: 60,
        stop: ["diagnose debug disable", "diagnose debug reset"],
      },
      {
        name: "Authentication debug (fnbamd)",
        kind: "push",
        lines: ["diagnose debug reset", "diagnose debug application fnbamd -1", "diagnose debug console timestamp enable", "diagnose debug enable"],
        hold: 60,
        stop: ["diagnose debug disable", "diagnose debug reset"],
      },
      {
        name: "DHCP server debug",
        kind: "push",
        lines: ["diagnose debug reset", "diagnose debug application dhcps -1", "diagnose debug console timestamp enable", "diagnose debug enable"],
        hold: 60,
        stop: ["diagnose debug disable", "diagnose debug reset"],
      },
      {
        name: "FortiSwitch controller debug",
        kind: "push",
        lines: ["diagnose debug reset", "diagnose debug application flcfgd -1", "diagnose debug console timestamp enable", "diagnose debug enable"],
        hold: 60,
        stop: ["diagnose debug disable", "diagnose debug reset"],
      },
      {
        name: "CAPWAP (FortiAP) debug",
        kind: "push",
        lines: ["diagnose debug reset", "diagnose wireless-controller wlac -c wtp", "diagnose debug application cw_acd 0x7ff", "diagnose debug console timestamp enable", "diagnose debug enable"],
        hold: 60,
        stop: ["diagnose debug disable", "diagnose debug reset"],
      },
      { name: "Stop all debug", kind: "push", lines: ["diagnose debug disable", "diagnose debug reset"] },
    ],
  },
  {
    group: "VPN",
    items: [
      { name: "IPsec summary", kind: "read", lines: ["get vpn ipsec tunnel summary"] },
      { name: "IPsec tunnel details", kind: "read", lines: ["diagnose vpn tunnel list"] },
      { name: "IKE gateways", kind: "read", lines: ["diagnose vpn ike gateway list"] },
      { name: "IKE status", kind: "read", lines: ["diagnose vpn ike status"] },
    ],
  },
  {
    group: "FortiSwitch",
    items: [
      { name: "Connection status", kind: "read", lines: ["execute switch-controller get-conn-status"] },
      { name: "Physical links", kind: "read", lines: ["execute switch-controller get-physical-conn standard {fortilink}"], params: ["fortilink"] },
      { name: "LLDP neighbours", kind: "read", lines: ["diagnose switch-controller switch-info lldp neighbors-summary {switch}"], params: ["switch"] },
      { name: "MAC table", kind: "read", lines: ["diagnose switch-controller switch-info mac-table {switch}"], params: ["switch"] },
      { name: "Port statistics", kind: "read", lines: ["diagnose switch-controller switch-info port-stats {switch} {port}"], params: ["switch", "port"] },
      { name: "PoE status", kind: "read", lines: ["diagnose switch-controller switch-info poe {switch}"], params: ["switch"] },
      { name: "802.1X status", kind: "read", lines: ["diagnose switch-controller switch-info 802.1X {switch}"], params: ["switch"] },
      { name: "MAC cache", kind: "read", lines: ["diagnose switch-controller mac-cache show"] },
    ],
  },
  {
    group: "Wi-Fi",
    items: [
      { name: "FortiAP status", kind: "read", lines: ["diagnose wireless-controller wlac -c wtp"] },
      { name: "AP summary", kind: "read", lines: ["get wireless-controller wtp-status"] },
      { name: "Wi-Fi clients", kind: "read", lines: ["diagnose wireless-controller wlac -d sta"] },
    ],
  },
];

const fill = (l: string, p: Record<string, string>) => l.replace(/\{(\w+)\}/g, (_, k) => p[k] ?? `{${k}}`);
const missing = (c: Cmd, p: Record<string, string>) => (c.params ?? []).filter((k) => !(p[k] ?? "").trim());
// Parameter values are pasted into CLI lines: allow only plain tokens.
const safeParam = (v: string) => /^[\w.:/\- ]*$/.test(v) && !v.includes("'") && !v.includes('"');

const PLAYBOOKS: { title: string; steps: { text: string; cmd?: string }[] }[] = [
  {
    title: "A user can't reach a website or server",
    steps: [
      { text: "Start with Path check in the menu: it asks the FortiGate which route and policy the traffic would use." },
      { text: "Is there a route to the destination?", cmd: "get router info routing-table all" },
      { text: "Do sessions from the user exist? Use the Sessions view with the user's IP as source." },
      { text: "Can the FortiGate itself reach the destination?", cmd: "execute ping 8.8.8.8" },
      { text: "Which policy should match? Find it in Policies and check addresses, schedule and services." },
      { text: "Still unclear: run a debug flow (generated below) while the user retries. It shows which policy drops the traffic." },
    ],
  },
  {
    title: "Slow internet",
    steps: [
      { text: "CPU and memory", cmd: "get system performance status" },
      { text: "Busiest processes", cmd: "diagnose sys top 2 20 1" },
      { text: "SD-WAN link quality", cmd: "diagnose sys sdwan health-check" },
      { text: "Interface errors and drops", cmd: "get system interface physical" },
      { text: "Top talkers: open Sessions and sort by bytes." },
    ],
  },
  {
    title: "FortiAP or FortiSwitch offline",
    steps: [
      { text: "FortiSwitch connection state", cmd: "execute switch-controller get-conn-status" },
      { text: "FortiAP CAPWAP state", cmd: "diagnose wireless-controller wlac -c wtp" },
      { text: "Is the AP's switch port up and powered? Open Switch topology and click the switch." },
      { text: "Check DHCP on the FortiLink / AP VLAN", cmd: "execute dhcp lease-list" },
    ],
  },
  {
    title: "VPN tunnel down",
    steps: [
      { text: "Tunnel summary", cmd: "get vpn ipsec tunnel summary" },
      { text: "IKE gateway state", cmd: "diagnose vpn ike gateway list" },
      { text: "Route to the peer", cmd: "get router info routing-table all" },
      { text: "Check proposals and DH groups match on both sides (Best practice lists weak ones)." },
    ],
  },
];

export function Troubleshoot({ v, label }: { v: SnapshotView; label: string }) {
  const c = useChanges();
  const [cmd, setCmd] = useState("get system status");
  const [cls, setCls] = useState<CliClass | null>(null);
  const [out, setOut] = useState<{ cmd: string; text: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [params, setParams] = useState<Record<string, string>>({ interface: "any", proto: "6", sport: "12345" });
  const [pick, setPick] = useState<Cmd | null>(null);
  const [lib, setLib] = useState("");
  const [flow, setFlow] = useState({ src: "", dst: "", port: "", proto: "6" });
  const ask = useTrust();
  const s = v.snapshot;

  useEffect(() => {
    api.cliClassify(cmd).then(setCls).catch(() => setCls(null));
  }, [cmd]);

  const fortilinks = useMemo(() => s.interfaces.filter((i) => i.fortilink).map((i) => i.name), [s.interfaces]);
  useEffect(() => {
    setParams((p) => ({ fortilink: fortilinks[0] ?? "fortilink", switch: s.switches[0]?.id ?? "", ...p }));
  }, [fortilinks, s.switches]);

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Troubleshoot</h1>
        <div className="callout callout-warn">Troubleshooting runs commands on a FortiGate. Open a FortiGate from the Dashboard (not a config file).</div>
      </div>
    );
  }
  const deviceId = v.device_id;

  async function run(line: string) {
    setBusy(true);
    setError(null);
    try {
      for (let i = 0; i < 3; i++) {
        const o = await net.cliRead(deviceId, line);
        if (o.status === "ok") {
          setOut((p) => [{ cmd: line, text: o.output }, ...p].slice(0, 20));
          break;
        }
        if (o.status === "failed") {
          setError(o.message);
          break;
        }
        if (o.status === "needs_confirmation") {
          if (c.armed) c.push([adhoc(deviceId, label, `Troubleshoot: ${line}`, [line])]);
          else setError(`"${line}" is not on the read-only list (${o.why}). Enable write mode to push it.`);
          break;
        }
        if (!(await ask(deviceId, label, o))) break;
      }
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  function runCmd(x: Cmd) {
    const m = missing(x, params);
    if (m.length) {
      setPick(x);
      return;
    }
    if ((x.params ?? []).some((k) => !safeParam(params[k] ?? "") && k !== "filter")) {
      setError("Parameters may contain letters, digits, dots, colons, slashes, dashes and spaces only.");
      return;
    }
    if (x.params?.includes("filter") && /['"\;|]/.test(params.filter ?? "")) {
      setError("The sniffer filter can't contain quotes, backslashes, ';' or '|'.");
      return;
    }
    const lines = x.lines.map((l) => fill(l, params));
    if (x.kind === "read") {
      setCmd(lines[0]);
      run(lines[0]);
    } else c.push([adhoc(deviceId, label, `Troubleshoot: ${x.name}`, lines, x.hold ?? 0)]);
  }

  const flowCmds = [
    "diagnose debug reset",
    "diagnose debug flow filter clear",
    ...(flow.src ? [`diagnose debug flow filter saddr ${flow.src}`] : []),
    ...(flow.dst ? [`diagnose debug flow filter daddr ${flow.dst}`] : []),
    ...(flow.port ? [`diagnose debug flow filter dport ${flow.port}`] : []),
    `diagnose debug flow filter proto ${flow.proto}`,
    "diagnose debug flow show function-name enable",
    "diagnose debug console timestamp enable",
    "diagnose debug flow trace start 50",
    "diagnose debug enable",
  ];
  const flowOk = [flow.src, flow.dst, flow.port].every(safeParam) && (flow.src || flow.dst);
  const ll = lib.toLowerCase();

  return (
    <div className="page">
      <h1>
        Troubleshoot {s.system.version && <span className="version-badge">FortiOS {s.system.version}</span>}
      </h1>
      <p className="muted">
        Read-only commands run at once over SSH. Commands that change debug or session state are marked <span className="tag tag-bad">push</span> and only run in write
        mode, after the pop-up with the exact lines.
      </p>
      <div className="split-r">
        <div>
          <div className="card">
            <div className="row">
              <input className="mono grow" value={cmd} onChange={(e) => setCmd(e.target.value)} onKeyDown={(e) => e.key === "Enter" && run(cmd)} spellCheck={false} />
              {cls && (
                <span className={`tag ${cls.class === "read" ? "tag-ok" : "tag-bad"}`} title={cls.class === "write" ? cls.why : ""}>
                  {cls.class === "read" ? "read-only" : "push"}
                </span>
              )}
              <button className="btn btn-primary" disabled={busy || !cmd.trim() || (cls?.class === "write" && !c.armed)} onClick={() => run(cmd)}>
                {busy ? "Running…" : cls?.class === "write" ? "Push…" : "Run"}
              </button>
            </div>
            {pick && (
              <div className="param-box">
                <div className="small">
                  <b>{pick.name}</b> needs:
                </div>
                <div className="row">
                  {(pick.params ?? []).map((k) => (
                    <label key={k} className="field">
                      <span>{k.replace("_", " ")}</span>
                      {k === "switch" ? (
                        <select value={params[k] ?? ""} onChange={(e) => setParams({ ...params, [k]: e.target.value })}>
                          {s.switches.map((w) => (
                            <option key={w.id}>{w.id}</option>
                          ))}
                        </select>
                      ) : (
                        <input value={params[k] ?? ""} onChange={(e) => setParams({ ...params, [k]: e.target.value })} />
                      )}
                    </label>
                  ))}
                </div>
                <pre className="payload small">{pick.lines.map((l) => fill(l, params)).join("\n")}</pre>
                {pick.warn && <div className="callout callout-warn small">{pick.warn}</div>}
                <div className="row">
                  <button className="btn btn-small" onClick={() => setPick(null)}>
                    Close
                  </button>
                  <button
                    className={`btn btn-small ${pick.kind === "push" ? "btn-danger" : "btn-primary"}`}
                    disabled={busy || missing(pick, params).length > 0 || (pick.kind === "push" && !c.armed)}
                    onClick={() => runCmd(pick)}
                  >
                    {pick.kind === "push" ? "Push…" : "Run"}
                  </button>
                  {pick.stop && c.armed && (
                    <button className="btn btn-small" onClick={() => c.push([adhoc(deviceId, label, "Stop debug", pick.stop!)])}>
                      Stop debug…
                    </button>
                  )}
                </div>
              </div>
            )}
            {error && <div className="callout callout-error">{error}</div>}
          </div>
          {out.map((o, i) => (
            <div className="card" key={i}>
              <div className="row">
                <span className="mono grow">{o.cmd}</span>
                <button className="btn btn-small btn-ghost" onClick={() => navigator.clipboard.writeText(o.text)}>
                  Copy
                </button>
              </div>
              <pre className="payload output">{o.text.trim() ? o.text : "(the command printed nothing)"}</pre>
              {/Unknown action|command parse error|Command fail/i.test(o.text) && (
                <div className="callout callout-warn small">
                  FortiOS rejected this command. It may be named differently on FortiOS {s.system.version ?? "this version"}, or need a VDOM. The CLI
                  reference for this release lists what it accepts.
                </div>
              )}
            </div>
          ))}
        </div>
        <div className="side">
          <div className="card">
            <div className="row">
              <h2 className="grow">Commands</h2>
              <input placeholder="Find…" value={lib} onChange={(e) => setLib(e.target.value)} style={{ width: 120 }} />
            </div>
            {LIB.map((g) => {
              const items = g.items.filter((x) => !ll || x.name.toLowerCase().includes(ll) || x.lines.join(" ").includes(ll));
              if (!items.length) return null;
              return (
                <div key={g.group} className="preset-group">
                  <div className="small muted">{g.group}</div>
                  <div className="row wrap">
                    {items.map((x) => (
                      <button
                        key={x.name}
                        className={`btn btn-small ${x.kind === "push" ? "btn-push" : ""}`}
                        title={`${x.lines.join("\n")}${x.kind === "push" ? "\n\nChanges debug/session state: needs write mode and confirmation." : ""}`}
                        disabled={busy || (x.kind === "push" && !c.armed)}
                        onClick={() => (x.params?.length || x.warn ? setPick(x) : runCmd(x))}
                      >
                        {x.name}
                        {x.kind === "push" && " ⚑"}
                      </button>
                    ))}
                  </div>
                </div>
              );
            })}
            {!c.armed && <p className="small muted">⚑ commands need write mode.</p>}
          </div>
          <div className="card">
            <h2>Playbooks</h2>
            {PLAYBOOKS.map((p) => (
              <details key={p.title}>
                <summary>{p.title}</summary>
                <ol>
                  {p.steps.map((st, i) => (
                    <li key={i}>
                      {st.text}
                      {st.cmd && (
                        <button className="link mono small" onClick={() => { setCmd(st.cmd!); run(st.cmd!); }}>
                          {st.cmd}
                        </button>
                      )}
                    </li>
                  ))}
                </ol>
              </details>
            ))}
          </div>
          <div className="card">
            <h2>Debug flow</h2>
            <p className="small muted">Shows why traffic is allowed or dropped. The session stays open 30 seconds to capture the trace; retry the traffic meanwhile.</p>
            <div className="grid2">
              <input placeholder="Source IP" value={flow.src} onChange={(e) => setFlow({ ...flow, src: e.target.value })} />
              <input placeholder="Destination IP" value={flow.dst} onChange={(e) => setFlow({ ...flow, dst: e.target.value })} />
              <input placeholder="Dst port" value={flow.port} onChange={(e) => setFlow({ ...flow, port: e.target.value })} />
              <select value={flow.proto} onChange={(e) => setFlow({ ...flow, proto: e.target.value })}>
                <option value="6">TCP</option>
                <option value="17">UDP</option>
                <option value="1">ICMP</option>
              </select>
            </div>
            <pre className="payload small">{flowCmds.join("\n")}</pre>
            <div className="row">
              <button className="btn btn-small" onClick={() => navigator.clipboard.writeText(flowCmds.join("\n") + "\n")}>
                Copy
              </button>
              {c.armed ? (
                <>
                  <button className="btn btn-small btn-danger" disabled={!flowOk} onClick={() => c.push([adhoc(deviceId, label, "Debug flow", [...flowCmds], 30)])}>
                    Push…
                  </button>
                  <button className="btn btn-small" onClick={() => c.push([adhoc(deviceId, label, "Stop debug", ["diagnose debug disable", "diagnose debug reset"])])}>
                    Stop debug…
                  </button>
                </>
              ) : (
                <span className="small muted">Enable write mode to push.</span>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
