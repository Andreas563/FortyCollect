//! Live health that is not part of the configuration: SD-WAN links, licences,
//! certificates, HA synchronisation, routing neighbours, sensors and rogue
//! access points.

use serde::Serialize;
use serde_json::Value;

use crate::collect::{arr, num, per_vdom, text};
use crate::rest::RestClient;
use crate::NetError;

#[derive(Clone, Debug, Default, Serialize)]
pub struct SdwanLink {
    pub vdom: Option<String>,
    pub check: String,
    pub member: String,
    pub status: String,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    /// Number of SLA targets met; None when the check has no SLA information.
    pub sla_met: Option<usize>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Licence {
    pub name: String,
    pub status: String,
    /// Epoch seconds.
    pub expires: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Certificate {
    pub vdom: Option<String>,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub expires: Option<i64>,
    pub key: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HaMember {
    pub serial: String,
    pub primary: bool,
    /// Names of the configuration parts whose checksum differs from the primary.
    pub differs: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Neighbour {
    pub vdom: Option<String>,
    pub protocol: String,
    pub ip: String,
    pub state: String,
    pub up: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Sensor {
    pub name: String,
    pub kind: String,
    pub value: Option<f64>,
    pub alarm: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RogueAp {
    pub ssid: String,
    pub bssid: String,
    pub channel: Option<u32>,
    pub signal_dbm: Option<f64>,
    pub security: String,
    pub on_wire: bool,
    pub detected_by: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Hint {
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct HealthReport {
    pub sdwan: Vec<SdwanLink>,
    pub licences: Vec<Licence>,
    pub certificates: Vec<Certificate>,
    pub ha: Vec<HaMember>,
    pub neighbours: Vec<Neighbour>,
    pub sensors: Vec<Sensor>,
    pub rogue_aps: Vec<RogueAp>,
    pub hints: Vec<Hint>,
    pub errors: Vec<String>,
}

pub fn parse_sdwan(v: &Value) -> Vec<SdwanLink> {
    let mut out = vec![];
    for (vdom, r) in per_vdom(v) {
        let Some(checks) = r.as_object() else { continue };
        for (check, members) in checks {
            for (member, m) in members.as_object().into_iter().flatten() {
                let status = text(m, &["status"]).unwrap_or_else(|| "unknown".into());
                out.push(SdwanLink {
                    vdom: vdom.clone(),
                    check: check.clone(),
                    member: member.clone(),
                    status,
                    latency_ms: num(m, &["latency"]),
                    jitter_ms: num(m, &["jitter"]),
                    loss_pct: num(m, &["packet_loss"]),
                    sla_met: m.get("sla_targets_met").and_then(Value::as_array).map(Vec::len),
                });
            }
        }
    }
    out
}

pub fn parse_licences(v: &Value) -> Vec<Licence> {
    let mut out = vec![];
    let r = v.get("results").unwrap_or(v);
    let pretty = |k: &str| k.replace('_', " ");
    for (k, x) in r.as_object().into_iter().flatten() {
        if let Some(sup) = x.get("support").and_then(Value::as_object) {
            for (sk, s) in sup {
                out.push(Licence { name: format!("Support: {}", text(s, &["support_level"]).unwrap_or_else(|| pretty(sk))), status: text(s, &["status"]).unwrap_or_default(), expires: num(s, &["expires"]).map(|x| x as i64) });
            }
        }
        let Some(status) = text(x, &["status"]) else { continue };
        let expires = num(x, &["expires"]).map(|x| x as i64);
        // Services without an entitlement (firmware lists and the like) say nothing useful.
        if expires.is_some() || matches!(status.as_str(), "expired" | "no_license") {
            out.push(Licence { name: pretty(k), status, expires });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn parse_certificates(v: &Value) -> Vec<Certificate> {
    let mut out: Vec<Certificate> = vec![];
    for (vdom, r) in per_vdom(v) {
        for c in arr(r) {
            let name = text(&c, &["name"]).unwrap_or_default();
            if name.is_empty() || c.get("exists").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            let bits = [text(&c, &["key_type"]), text(&c, &["key_size"])].into_iter().flatten().collect::<Vec<_>>().join(" ");
            let cert = Certificate {
                vdom: vdom.clone(),
                name,
                kind: text(&c, &["type"]).unwrap_or_default(),
                source: text(&c, &["source"]).unwrap_or_default(),
                expires: num(&c, &["valid_to"]).filter(|x| *x > 0.0).map(|x| x as i64),
                key: bits,
            };
            // Global certificates are repeated for every VDOM.
            if !out.iter().any(|o| o.name == cert.name && o.expires == cert.expires) {
                out.push(cert);
            }
        }
    }
    out
}

pub fn parse_ha(v: &Value) -> Vec<HaMember> {
    let rows = arr(v.get("results").unwrap_or(v));
    let primary = |r: &Value| num(r, &["is_manage_primary", "is_manage_master", "is_root_primary", "is_root_master"]) == Some(1.0);
    let sums = |r: &Value| r.get("checksum").and_then(Value::as_object).cloned().unwrap_or_default();
    let base = rows.iter().find(|r| primary(r)).or(rows.first()).map(&sums).unwrap_or_default();
    rows.iter()
        .map(|r| {
            let s = sums(r);
            let mut differs: Vec<String> = base.keys().chain(s.keys()).filter(|k| *k != "all" && base.get(*k) != s.get(*k)).cloned().collect();
            differs.sort();
            differs.dedup();
            if differs.is_empty() && base.get("all") != s.get("all") {
                differs.push("all".into());
            }
            HaMember { serial: text(r, &["serial_no", "serial"]).unwrap_or_default(), primary: primary(r), differs }
        })
        .collect()
}

pub fn parse_neighbours(v: &Value, protocol: &str) -> Vec<Neighbour> {
    let mut out = vec![];
    for (vdom, r) in per_vdom(v) {
        for n in arr(r) {
            // A peer that is shut down on purpose is not a fault.
            if n.get("admin_status").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            let state = text(&n, &["state"]).unwrap_or_default();
            let low = state.to_lowercase();
            // OSPF "Two way" is the normal end state between two non-designated routers.
            let up = low == "established" || low.starts_with("full") || low.starts_with("two way") || low.starts_with("2-way") || low.starts_with("2way");
            out.push(Neighbour { vdom: vdom.clone(), protocol: protocol.into(), ip: text(&n, &["neighbor_ip"]).unwrap_or_default(), state, up });
        }
    }
    out
}

pub fn parse_sensors(v: &Value) -> Vec<Sensor> {
    arr(v.get("results").unwrap_or(v))
        .iter()
        .map(|s| Sensor { name: text(s, &["name", "id"]).unwrap_or_default(), kind: text(s, &["type"]).unwrap_or_default(), value: num(s, &["value"]), alarm: s.get("alarm").and_then(Value::as_bool).unwrap_or(false) })
        .collect()
}

pub fn parse_rogue(v: &Value) -> Vec<RogueAp> {
    let mut out: Vec<RogueAp> = per_vdom(v)
        .into_iter()
        .flat_map(|(_, r)| arr(r))
        .map(|a| RogueAp {
            ssid: text(&a, &["ssid"]).unwrap_or_default(),
            bssid: text(&a, &["mac", "bssid"]).unwrap_or_default(),
            channel: num(&a, &["channel"]).map(|x| x as u32),
            signal_dbm: num(&a, &["signal_strength", "signal", "rssi"]),
            security: text(&a, &["security_mode", "security"]).unwrap_or_default(),
            on_wire: ["is_wired", "on_wire", "is_wire"].iter().any(|k| num(&a, &[k]) == Some(1.0)),
            detected_by: text(&a, &["wtp_name", "detected_by"]).unwrap_or_default(),
        })
        .collect();
    out.sort_by(|a, b| b.on_wire.cmp(&a.on_wire).then(b.signal_dbm.partial_cmp(&a.signal_dbm).unwrap_or(std::cmp::Ordering::Equal)));
    out
}

const DAY: i64 = 86_400;

/// Turn the numbers into advice. `now` is epoch seconds; `ssids` are our own.
pub fn hints(r: &HealthReport, now: i64, ssids: &[String]) -> Vec<Hint> {
    let mut h = vec![];
    let mut add = |severity: &str, title: String, detail: String| h.push(Hint { severity: severity.into(), title, detail });
    for l in &r.sdwan {
        let who = format!("{} on {}", l.check, l.member);
        match l.status.as_str() {
            "down" | "error" => add("high", format!("SD-WAN health check {who} is down"), "Check the line with the provider and that the probe server answers. Traffic uses the remaining members.".into()),
            "up" => {
                if l.loss_pct.unwrap_or(0.0) >= 2.0 {
                    add("medium", format!("{:.0}% packet loss: {who}", l.loss_pct.unwrap_or(0.0)), "Loss above 1 to 2% is heard in calls and slows TCP. Compare the interface error counters and shaping with the line's real speed.".into());
                }
                if l.latency_ms.unwrap_or(0.0) >= 150.0 || l.jitter_ms.unwrap_or(0.0) >= 30.0 {
                    add("low", format!("High delay: {who}"), format!("Latency {:.0} ms and jitter {:.0} ms. Voice wants below 150 ms and 30 ms.", l.latency_ms.unwrap_or(0.0), l.jitter_ms.unwrap_or(0.0)));
                }
                if l.sla_met == Some(0) {
                    add("medium", format!("{who} meets no SLA target"), "SLA based rules will avoid this link. Check that the target values fit the line.".into());
                }
            }
            _ => {}
        }
    }
    let left = |e: i64| (e - now) / DAY;
    for l in &r.licences {
        if let Some(d) = l.expires.map(left) {
            if l.expires < Some(now) {
                add("high", format!("Licence expired: {}", l.name), format!("It ran out {} day(s) ago. Signatures and support for it have stopped.", -d));
            } else if d <= 60 {
                add(if d <= 14 { "high" } else { "medium" }, format!("Licence expires in {d} day(s): {}", l.name), "Renew it before the date to avoid a gap in updates and support.".into());
            }
        } else if l.status == "expired" {
            add("high", format!("Licence expired: {}", l.name), "Signatures and support for it have stopped.".into());
        }
    }
    for c in &r.certificates {
        // Factory certificates are only a concern where they are used, which best practice covers.
        if c.source == "factory" {
            continue;
        }
        if let Some(d) = c.expires.map(left) {
            if c.expires < Some(now) {
                add("medium", format!("Certificate expired: {}", c.name), "Replace it where it is used, or delete it if nothing uses it.".into());
            } else if d <= 30 {
                add("medium", format!("Certificate expires in {d} day(s): {}", c.name), "Renew it before VPN users or administrators get certificate errors.".into());
            }
        }
    }
    for m in r.ha.iter().filter(|m| !m.differs.is_empty()) {
        add("high", format!("HA member {} is out of sync", m.serial), format!("Different parts: {}. A failover could activate an old configuration. Compare with `diagnose sys ha checksum cluster`.", m.differs.join(", ")));
    }
    for n in r.neighbours.iter().filter(|n| !n.up) {
        add("high", format!("{} neighbour {} is {}", n.protocol, n.ip, if n.state.is_empty() { "not up" } else { &n.state }), "Check reachability, addresses, authentication and timers on both sides.".into());
    }
    for s in r.sensors.iter().filter(|s| s.alarm) {
        add("high", format!("Hardware sensor alarm: {}", s.name), format!("Reading {}. Check power supplies, fans and room temperature.", s.value.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into())));
    }
    for a in &r.rogue_aps {
        if a.on_wire {
            add("critical", format!("Unknown access point on your own network: {}", if a.ssid.is_empty() { &a.bssid } else { &a.ssid }), format!("{} was seen both in the air and on the wire. Find the switch port and disconnect it.", a.bssid));
        } else if !a.ssid.is_empty() && ssids.contains(&a.ssid) {
            add("high", format!("Someone else is broadcasting your SSID {}", a.ssid), format!("{} is not one of your access points. It may be a fake (evil twin), or an own AP on another controller.", a.bssid));
        }
    }
    let rank = |s: &str| ["critical", "high", "medium", "low"].iter().position(|x| *x == s).unwrap_or(9);
    h.sort_by_key(|x| rank(&x.severity));
    h
}

/// What to ask for; parts the FortiGate does not use are skipped.
#[derive(Clone, Debug, Default)]
pub struct Want {
    pub multi_vdom: bool,
    pub sdwan: bool,
    pub ha: bool,
    pub bgp: bool,
    pub ospf: bool,
    pub wifi: bool,
}

pub async fn fetch(rest: &RestClient, w: &Want) -> Result<HealthReport, NetError> {
    let mut r = HealthReport::default();
    let all = if w.multi_vdom { "?vdom=*" } else { "" };
    let mut errors = vec![];
    let certs = if w.multi_vdom { "/api/v2/monitor/system/available-certificates?vdom=*" } else { "/api/v2/monitor/system/available-certificates?scope=global" };
    let p = |path: &str| format!("/api/v2/monitor/{path}{all}");
    let (sdwan, bgp, ospf, rogue) = (p("virtual-wan/health-check"), p("router/bgp/neighbors"), p("router/ospf/neighbors"), p("wifi/rogue_ap"));
    let paths = [
        (true, "/api/v2/monitor/license/status"),
        (true, certs),
        (true, "/api/v2/monitor/system/sensor-info"),
        (w.sdwan, &sdwan),
        (w.ha, "/api/v2/monitor/system/ha-checksums"),
        (w.bgp, &bgp),
        (w.ospf, &ospf),
        (w.wifi, &rogue),
    ];
    let mut got = rest.get_many(paths.iter().filter(|(wanted, _)| *wanted).map(|(_, p)| p.to_string()).collect()).await;
    // Identity and login problems concern the whole view; a missing endpoint does not.
    macro_rules! load {
        ($path:expr, $what:expr, |$v:ident| $use:expr) => {
            match got.take($path) {
                Ok($v) => $use,
                Err(e @ (NetError::UntrustedCert { .. } | NetError::CertChanged { .. } | NetError::Connect(_) | NetError::Timeout)) => return Err(e),
                // Not on this model or version.
                Err(NetError::NotFound { .. }) => {}
                Err(e) => errors.push(format!("{}: {e}", $what)),
            }
        };
    }
    load!("/api/v2/monitor/license/status", "Licences", |v| r.licences = parse_licences(&v));
    load!(certs, "Certificates", |v| r.certificates = parse_certificates(&v));
    load!("/api/v2/monitor/system/sensor-info", "Sensors", |v| r.sensors = parse_sensors(&v));
    if w.sdwan {
        load!(&sdwan, "SD-WAN", |v| r.sdwan = parse_sdwan(&v));
    }
    if w.ha {
        load!("/api/v2/monitor/system/ha-checksums", "HA checksums", |v| r.ha = parse_ha(&v));
    }
    if w.bgp {
        load!(&bgp, "BGP", |v| r.neighbours.extend(parse_neighbours(&v, "BGP")));
    }
    if w.ospf {
        load!(&ospf, "OSPF", |v| r.neighbours.extend(parse_neighbours(&v, "OSPF")));
    }
    if w.wifi {
        load!(&rogue, "Rogue APs", |v| r.rogue_aps = parse_rogue(&v));
    }
    r.errors = errors;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_health_and_gives_advice() {
        let now = 1_800_000_000;
        let mut r = HealthReport {
            sdwan: parse_sdwan(&json!([{"vdom":"root","results":{"Internet":{"wan1":{"status":"up","latency":5.6,"jitter":0.03,"packet_loss":0,"sla_targets_met":[1]},"wan2":{"status":"down"},"wan3":{"status":"disable"}}}}])),
            licences: parse_licences(&json!({"results":{"antivirus":{"status":"licensed","expires":now + 10 * DAY},"ips":{"status":"licensed","expires":now - 2 * DAY},"vdom":{"type":"platform","used":1},"forticare":{"status":"registered","support":{"hardware":{"status":"licensed","support_level":"Advanced HW","expires":now + 400 * DAY}}}}})),
            certificates: parse_certificates(&json!([{"vdom":"root","results":[{"name":"Fortinet_CA_SSL","source":"factory","valid_to":now - DAY},{"name":"vpn","source":"user","valid_to":now + 5 * DAY}]},{"vdom":"b","results":[{"name":"vpn","source":"user","valid_to":now + 5 * DAY}]}])),
            ha: parse_ha(&json!({"results":[{"is_manage_master":1,"serial_no":"A","checksum":{"global":"1","root":"2","all":"3"}},{"is_manage_master":0,"serial_no":"B","checksum":{"global":"1","root":"9","all":"8"}}]})),
            ..Default::default()
        };
        r.neighbours = parse_neighbours(&json!([{"vdom":"root","results":[{"neighbor_ip":"10.0.0.1","state":"Active","admin_status":true},{"neighbor_ip":"10.0.0.2","state":"Idle","admin_status":false},{"neighbor_ip":"10.0.0.3","state":"Two way"}]}]), "BGP");
        r.rogue_aps = parse_rogue(&json!({"results":[{"ssid":"corp","mac":"aa","signal_strength":-60}]}));
        assert_eq!(r.sdwan.len(), 3);
        assert_eq!(r.certificates.len(), 2, "global certificates are not repeated");
        assert_eq!(r.ha[1].differs, vec!["root"]);
        let h = hints(&r, now, &["corp".into()]);
        let t: Vec<&str> = h.iter().map(|x| x.title.as_str()).collect();
        for want in ["Internet on wan2 is down", "Licence expires in 10", "Licence expired: ips", "Certificate expires in 5 day(s): vpn", "HA member B", "BGP neighbour 10.0.0.1 is Active", "broadcasting your SSID corp"] {
            assert!(t.iter().any(|x| x.contains(want)), "{want}: {t:?}");
        }
        assert_eq!(h.len(), 7, "{t:?}");
    }
}
