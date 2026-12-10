import { useEffect, useState } from "react";
import { api, CliClass, errText, net, SnapshotView } from "../api";
import { useTrust } from "./TrustDialog";

const PRESETS: { group: string; items: [string, string][] }[] = [
  {
    group: "System",
    items: [
      ["Status", "get system status"],
      ["Performance", "get system performance status"],
      ["Top processes", "diagnose sys top 2 20 1"],
      ["HA status", "get system ha status"],
      ["Crash log", "diagnose debug crashlog read"],
    ],
  },
  {
    group: "Network",
    items: [
      ["Interfaces", "get system interface physical"],
      ["ARP table", "get system arp"],
      ["Routing table", "get router info routing-table all"],
      ["BGP summary", "get router info bgp summary"],
      ["OSPF neighbours", "get router info ospf neighbor"],
      ["SD-WAN health", "diagnose sys sdwan health-check"],
      ["SD-WAN members", "diagnose sys sdwan member"],
    ],
  },
  {
    group: "Firewall & VPN",
    items: [
      ["Session stats", "diagnose sys session stat"],
      ["IPsec tunnels", "get vpn ipsec tunnel summary"],
      ["IKE gateways", "diagnose vpn ike gateway list"],
    ],
  },
  {
    group: "Switching & Wi-Fi",
    items: [
      ["FortiSwitch status", "execute switch-controller get-conn-status"],
      ["Switch physical links", "execute switch-controller get-physical-conn standard"],
      ["FortiAP status", "diagnose wireless-controller wlac -c wtp"],
      ["Wi-Fi clients", "diagnose wireless-controller wlac -d sta"],
    ],
  },
];

const PLAYBOOKS: { title: string; steps: { text: string; cmd?: string }[] }[] = [
  {
    title: "A user can't reach a website or server",
    steps: [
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

export function Troubleshoot({ v, label, onStage }: { v: SnapshotView; label: string; onStage: (lines: string[], reason: string) => void }) {
  const [cmd, setCmd] = useState("get system status");
  const [cls, setCls] = useState<CliClass | null>(null);
  const [out, setOut] = useState<{ cmd: string; text: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ping, setPing] = useState("");
  const [flow, setFlow] = useState({ src: "", dst: "", port: "", proto: "6" });
  const ask = useTrust();

  useEffect(() => {
    api.cliClassify(cmd).then(setCls).catch(() => setCls(null));
  }, [cmd]);

  if (!v.device_id) {
    return (
      <div className="page">
        <h1>Troubleshoot</h1>
        <div className="callout callout-warn">Troubleshooting runs commands on a FortiGate. Open a FortiGate from the Fleet view (not a config file).</div>
      </div>
    );
  }
  const deviceId = v.device_id;

  async function run(c: string) {
    setBusy(true);
    setError(null);
    try {
      for (let i = 0; i < 3; i++) {
        const o = await net.cliRead(deviceId, c);
        if (o.status === "ok") {
          setOut((p) => [{ cmd: c, text: o.output }, ...p].slice(0, 20));
          break;
        }
        if (o.status === "failed") {
          setError(o.message);
          break;
        }
        if (o.status === "needs_confirmation") {
          onStage([c], "Troubleshooting command that is not on the read-only list");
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

  const flowCmds = [
    "diagnose debug reset",
    "diagnose debug flow filter clear",
    ...(flow.src ? [`diagnose debug flow filter saddr ${flow.src}`] : []),
    ...(flow.dst ? [`diagnose debug flow filter daddr ${flow.dst}`] : []),
    ...(flow.port ? [`diagnose debug flow filter dport ${flow.port}`] : []),
    `diagnose debug flow filter proto ${flow.proto}`,
    "diagnose debug flow show function-name enable",
    "diagnose debug console timestamp enable",
    "diagnose debug flow trace start 20",
    "diagnose debug enable",
  ];

  return (
    <div className="page">
      <h1>Troubleshoot</h1>
      <p className="muted">Read-only commands run directly over SSH. Anything else opens the confirmation pop-up first.</p>
      <div className="split-r">
        <div>
          <div className="card">
            <div className="row">
              <input className="mono grow" value={cmd} onChange={(e) => setCmd(e.target.value)} onKeyDown={(e) => e.key === "Enter" && run(cmd)} spellCheck={false} />
              {cls && <span className={`tag ${cls.class === "read" ? "tag-ok" : "tag-bad"}`} title={cls.class === "write" ? cls.why : ""}>{cls.class === "read" ? "read-only" : "needs confirmation"}</span>}
              <button className="btn btn-primary" disabled={busy || !cmd.trim()} onClick={() => run(cmd)}>
                {busy ? "Running…" : "Run"}
              </button>
            </div>
            <div className="row" style={{ marginTop: 8 }}>
              <input placeholder="Ping / traceroute target" value={ping} onChange={(e) => setPing(e.target.value)} />
              <button className="btn btn-small" disabled={!ping || busy} onClick={() => run(`execute ping ${ping}`)}>
                Ping
              </button>
              <button className="btn btn-small" disabled={!ping || busy} onClick={() => run(`execute traceroute ${ping}`)}>
                Traceroute
              </button>
            </div>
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
              <pre className="payload output">{o.text}</pre>
            </div>
          ))}
        </div>
        <div className="side">
          <div className="card">
            <h2>Quick commands</h2>
            {PRESETS.map((g) => (
              <div key={g.group} className="preset-group">
                <div className="small muted">{g.group}</div>
                <div className="row">
                  {g.items.map(([n, c]) => (
                    <button key={c} className="btn btn-small" title={c} disabled={busy} onClick={() => { setCmd(c); run(c); }}>
                      {n}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="card">
            <h2>Playbooks</h2>
            {PLAYBOOKS.map((p) => (
              <details key={p.title}>
                <summary>{p.title}</summary>
                <ol>
                  {p.steps.map((s, i) => (
                    <li key={i}>
                      {s.text}
                      {s.cmd && (
                        <button className="link mono small" onClick={() => { setCmd(s.cmd!); run(s.cmd!); }}>
                          {s.cmd}
                        </button>
                      )}
                    </li>
                  ))}
                </ol>
              </details>
            ))}
          </div>
          <div className="card">
            <h2>Debug flow builder</h2>
            <p className="small muted">Shows why traffic is allowed or dropped. Debug commands change the FortiGate's debug state, so they go through the confirmation pop-up.</p>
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
              <button className="btn btn-small btn-primary" disabled={!flow.src && !flow.dst} onClick={() => onStage(flowCmds, "Debug flow")}>
                Review and send…
              </button>
              <button className="btn btn-small" onClick={() => onStage(["diagnose debug disable", "diagnose debug reset"], "Stop debug")}>
                Stop debug…
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
