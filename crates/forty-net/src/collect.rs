//! Collect a live snapshot of a FortiGate over the REST API (and SSH as a
//! fallback for the configuration).
//!
//! The monitor API's field names vary a little between FortiOS releases, so
//! every field is read defensively from a list of known names.

use forty_core::fortios::config::{parse, ConfigDoc};
use forty_core::fortios::version::FosVersion;
use forty_core::fortios::model::{AccessPoint, HaPeer, LiveStatus, Radio, Snapshot, Switch, SwitchPort, device_model_from_serial};
use serde_json::Value;

use crate::rest::RestClient;
use crate::ssh::SshSession;
use crate::NetError;

pub fn num(v: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter().find_map(|k| match v.get(*k) {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim_end_matches('%').parse().ok(),
        Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    })
}

pub fn text(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| match v.get(*k) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    })
}

fn results(v: &Value) -> &Value {
    v.get("results").unwrap_or(v)
}

fn arr(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        Value::Object(o) => o.values().cloned().collect(),
        _ => vec![],
    }
}

pub struct Collected {
    pub snapshot: Snapshot,
    pub config: Option<ConfigDoc>,
    /// The raw configuration text, kept for revisions.
    pub config_text: Option<String>,
    pub warnings: Vec<String>,
}

pub async fn collect_live(rest: &RestClient, ssh: Option<&SshSession>, label: &str, say: &(dyn Fn(String) + Send + Sync)) -> Result<Collected, NetError> {
    let mut warnings = Vec::new();
    say("HTTPS: reading system status".into());

    // 1. Status. Errors here (trust, auth, reachability) are fatal.
    let status = rest.get("/api/v2/monitor/system/status").await?;
    let st = results(&status);

    // 2. Configuration. 7.6 and later want POST for the (read-only) backup.
    let fos = text(&status, &["version"]).and_then(|v| FosVersion::find(&v));
    let post_first = fos.map(|v| v.at_least(7, 6)).unwrap_or(false);
    say(format!("HTTPS: FortiOS {} — downloading the configuration backup", fos.map(|v| v.to_string()).unwrap_or_else(|| "?".into())));
    let mut config_text = match rest.backup_config(post_first).await {
        Ok(t) if t.contains("config system") => Some(t),
        Ok(_) => None,
        Err(e) => {
            warnings.push(format!("Config backup over the API failed ({e})"));
            None
        }
    };
    if config_text.is_none() {
        if let Some(s) = ssh {
            say("SSH: reading the configuration (show full-configuration)".into());
            match s.read("show full-configuration").await {
                Ok(t) if t.contains("config system") => config_text = Some(t),
                Ok(t) => warnings.push(format!("Config over SSH returned no configuration: {}", t.chars().take(200).collect::<String>())),
                Err(e) => warnings.push(format!("Config over SSH failed ({e})")),
            }
        }
    }
    let config = config_text.as_deref().and_then(|t| parse(t).ok());
    let mut snap = match &config {
        Some(d) => Snapshot::from_config(d, label),
        None => {
            warnings.push("No configuration available; showing live status only.".into());
            Snapshot::default()
        }
    };
    snap.source.kind = "live".into();
    snap.source.label = label.into();
    snap.source.collected_at = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).ok();
    if let Some(h) = text(st, &["hostname"]) {
        snap.system.hostname = h;
    }
    snap.system.serial = text(&status, &["serial"]);
    if let Some(v) = text(&status, &["version"]) {
        snap.system.version = Some(v.trim_start_matches('v').to_string());
    }
    if let Some(b) = text(&status, &["build"]) {
        snap.system.build = Some(b);
    }
    if let (Some(name), Some(n)) = (text(st, &["model_name"]), text(st, &["model_number"])) {
        snap.system.model = Some(format!("{name}-{n}"));
    }

    say("HTTPS: reading live status (resources, interfaces, switches, APs, VPN)".into());
    let mut live = LiveStatus::default();

    // 3. Resources.
    match rest.get("/api/v2/monitor/system/resource/usage?interval=1-min&scope=global").await {
        Ok(v) => {
            let r = results(&v);
            let cur = |k: &str| r.get(k).and_then(|a| a.get(0)).and_then(|x| num(x, &["current"]));
            live.cpu_pct = cur("cpu");
            live.mem_pct = cur("mem");
            live.sessions = cur("session").map(|x| x as u64);
            live.session_rate = cur("setuprate");
        }
        Err(e) => warnings.push(format!("Resource usage: {e}")),
    }

    // 4. HA peers.
    if snap.ha.is_some() {
        match rest.get("/api/v2/monitor/system/ha-peer").await {
            Ok(v) => {
                for p in arr(results(&v)) {
                    live.ha_peers.push(HaPeer {
                        hostname: text(&p, &["hostname"]).unwrap_or_default(),
                        serial: text(&p, &["serial_no", "serial"]).unwrap_or_default(),
                        role: text(&p, &["role"]).unwrap_or_else(|| {
                            if num(&p, &["is_manage_primary", "is_root_primary", "is_manage_master"]) == Some(1.0) { "primary".into() } else { "secondary".into() }
                        }),
                        priority: num(&p, &["priority"]).map(|x| x as u32),
                    });
                }
            }
            Err(e) => warnings.push(format!("HA peers: {e}")),
        }
    }

    // 5. Interfaces.
    match rest.get("/api/v2/monitor/system/interface?include_vlan=true&include_aggregate=true").await {
        Ok(v) => {
            for i in arr(results(&v)) {
                let Some(name) = text(&i, &["name", "id"]) else { continue };
                let entry = match snap.interfaces.iter_mut().find(|x| x.name == name) {
                    Some(e) => e,
                    None => {
                        snap.interfaces.push(forty_core::fortios::model::Interface { name: name.clone(), kind: "physical".into(), role: "undefined".into(), mode: "static".into(), status_up: true, ..Default::default() });
                        snap.interfaces.last_mut().unwrap()
                    }
                };
                entry.link = num(&i, &["link"]).map(|x| x > 0.0);
                entry.speed_mbps = num(&i, &["speed"]);
                entry.rx_bytes = num(&i, &["rx_bytes"]).map(|x| x as u64);
                entry.tx_bytes = num(&i, &["tx_bytes"]).map(|x| x as u64);
                entry.rx_errors = num(&i, &["rx_errors"]).map(|x| x as u64);
                entry.tx_errors = num(&i, &["tx_errors"]).map(|x| x as u64);
            }
        }
        Err(e) => warnings.push(format!("Interfaces: {e}")),
    }

    // 6. Policy hit counts.
    match rest.get("/api/v2/monitor/firewall/policy").await {
        Ok(v) => {
            for p in arr(results(&v)) {
                let Some(id) = num(&p, &["policyid"]).map(|x| x as u32) else { continue };
                if let Some(pol) = snap.policies.iter_mut().find(|x| x.id == id) {
                    pol.hit_count = num(&p, &["hit_count"]).map(|x| x as u64);
                    pol.bytes = num(&p, &["bytes"]).map(|x| x as u64);
                    pol.last_used = num(&p, &["last_used"]).map(|x| x as i64);
                }
            }
        }
        Err(e) => warnings.push(format!("Policy statistics: {e}")),
    }

    // 7. FortiSwitches.
    match rest.get("/api/v2/monitor/switch-controller/managed-switch/status").await {
        Ok(v) => {
            for w in arr(results(&v)) {
                let id = text(&w, &["switch-id", "name", "serial"]).unwrap_or_default();
                let serial = text(&w, &["serial"]).unwrap_or_else(|| id.clone());
                let idx = match snap.switches.iter().position(|s| s.id == id || s.serial == serial) {
                    Some(i) => i,
                    None => {
                        snap.switches.push(Switch { id: id.clone(), model: device_model_from_serial(&serial), serial: serial.clone(), ..Default::default() });
                        snap.switches.len() - 1
                    }
                };
                let sw = &mut snap.switches[idx];
                let state = text(&w, &["status", "state"]).unwrap_or_default().to_lowercase();
                sw.online = Some(state.contains("connect") && !state.contains("disconnect") || state == "up" || state == "authorized");
                sw.os_version = text(&w, &["os_version", "version"]);
                sw.ip = text(&w, &["connecting_from", "ip"]);
                sw.uplink_to = text(&w, &["fgt_peer_intf_name", "fgt_peer_device_name"]);
                let mut poe_used = 0.0;
                for p in w.get("ports").map(arr).unwrap_or_default() {
                    let Some(pn) = text(&p, &["interface", "name", "port"]) else { continue };
                    let pidx = match sw.ports.iter().position(|x| x.name == pn) {
                        Some(i) => i,
                        None => {
                            sw.ports.push(SwitchPort { name: pn.clone(), admin_up: true, ..Default::default() });
                            sw.ports.len() - 1
                        }
                    };
                    let port = &mut sw.ports[pidx];
                    port.link_up = text(&p, &["status"]).map(|s| s.eq_ignore_ascii_case("up"));
                    port.speed = text(&p, &["speed"]);
                    port.poe_watts = num(&p, &["port_power", "poe_power", "power"]);
                    poe_used += port.poe_watts.unwrap_or(0.0);
                    if let Some(peer) = text(&p, &["isl_peer_device_name"]) {
                        port.peer_device = Some(peer);
                    }
                    if let Some(fgt) = text(&p, &["fgt_peer_device_name", "fgt_peer_port_name"]) {
                        port.peer_device = Some(fgt);
                        port.peer_is_fortigate = true;
                    }
                    port.errors = num(&p, &["rx_errors", "crc_alignments"]).map(|x| x as u64);
                }
                if poe_used > 0.0 {
                    sw.poe_used_w = Some(poe_used);
                }
                sw.poe_budget_w = num(&w, &["poe_budget", "max_poe_budget"]);
                sw.temperature_c = w.get("temperature").and_then(|t| arr(t).first().and_then(|x| num(x, &["value"])));
            }
        }
        Err(e) => warnings.push(format!("FortiSwitch status: {e}")),
    }

    // 8. FortiAPs.
    match rest.get("/api/v2/monitor/wifi/managed_ap").await {
        Ok(v) => {
            for a in arr(results(&v)) {
                let serial = text(&a, &["wtp_id", "serial"]).unwrap_or_default();
                let idx = match snap.aps.iter().position(|x| x.serial == serial) {
                    Some(i) => i,
                    None => {
                        snap.aps.push(AccessPoint {
                            serial: serial.clone(),
                            name: text(&a, &["name"]).unwrap_or_else(|| serial.clone()),
                            model: device_model_from_serial(&serial),
                            admin_enabled: true,
                            ..Default::default()
                        });
                        snap.aps.len() - 1
                    }
                };
                let ap = &mut snap.aps[idx];
                let st = text(&a, &["status", "state"]).unwrap_or_default().to_lowercase();
                ap.online = Some(st == "connected" || st == "online" || st == "run");
                ap.ip = text(&a, &["local_ipv4_addr", "connecting_from", "ip"]);
                ap.os_version = text(&a, &["os_version", "version"]);
                ap.clients = num(&a, &["clients", "client_count", "sta_count"]).map(|x| x as u32);
                ap.cpu_pct = num(&a, &["cpu_usage"]);
                if let (Some(free), Some(total)) = (num(&a, &["mem_free"]), num(&a, &["mem_total"])) {
                    if total > 0.0 {
                        ap.mem_pct = Some(100.0 - free / total * 100.0);
                    }
                }
                ap.uptime_s = num(&a, &["join_time_raw", "uptime"]).map(|x| x as u64);
                ap.radios = a
                    .get("radio")
                    .map(arr)
                    .unwrap_or_default()
                    .iter()
                    .filter(|r| text(r, &["mode"]).map(|m| m != "Disabled" && m != "disabled").unwrap_or(true))
                    .map(|r| Radio {
                        id: num(r, &["radio_id", "id"]).map(|x| x as u8).unwrap_or(0),
                        band: text(r, &["radio_type", "band"]).unwrap_or_default(),
                        mode: text(r, &["mode"]).unwrap_or_else(|| "ap".into()),
                        oper_channel: num(r, &["oper_chan", "channel"]).map(|x| x as u32),
                        tx_power_dbm: num(r, &["oper_txpower", "txpower"]),
                        clients: num(r, &["client_count", "clients"]).map(|x| x as u32),
                        channel_util_pct: num(r, &["channel_utilization_percent", "channel_utilization", "chan_util"]),
                        noise_dbm: num(r, &["noise_floor", "noise"]),
                        interfering_aps: num(r, &["interfering_aps"]).map(|x| x as u32),
                        tx_retries_pct: num(r, &["tx_retries_percent", "tx_retries"]),
                        ..Default::default()
                    })
                    .collect();
                if let Some(l) = a.get("lldp").map(arr).and_then(|l| l.into_iter().next()) {
                    ap.switch = text(&l, &["system_name"]);
                    ap.switch_port = text(&l, &["port_id", "port_description"]);
                }
            }
        }
        Err(e) => warnings.push(format!("FortiAP status: {e}")),
    }

    // 9. IPsec.
    if !snap.vpns.is_empty() {
        match rest.get("/api/v2/monitor/vpn/ipsec").await {
            Ok(v) => {
                for t in arr(results(&v)) {
                    let Some(name) = text(&t, &["name"]) else { continue };
                    let up = t.get("proxyid").map(arr).unwrap_or_default().iter().any(|p| text(p, &["status"]).as_deref() == Some("up"));
                    if let Some(x) = snap.vpns.iter_mut().find(|x| x.name == name) {
                        x.up = Some(up);
                    }
                }
            }
            Err(e) => warnings.push(format!("IPsec status: {e}")),
        }
    }

    live.errors = warnings.clone();
    snap.live = Some(live);
    Ok(Collected { snapshot: snap, config, config_text, warnings })
}
