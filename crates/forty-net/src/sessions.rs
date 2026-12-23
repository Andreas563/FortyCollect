//! Firewall session table (like FortiView → Sessions) with suggestions.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;

use forty_core::fortios::analysis::wan_interfaces;
use forty_core::fortios::model::Snapshot;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::collect::{num, text};
use crate::rest::{enc, Answers, RestClient};
use crate::NetError;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Session {
    /// Set when the FortiGate uses VDOMs.
    pub vdom: Option<String>,
    pub proto: String,
    pub src: String,
    pub sport: u32,
    pub dst: String,
    pub dport: u32,
    pub srcintf: String,
    pub dstintf: String,
    pub policy_id: Option<u32>,
    pub duration_s: u64,
    pub expiry_s: u64,
    pub sent_bytes: u64,
    pub rcvd_bytes: u64,
    pub sent_pkts: u64,
    pub rcvd_pkts: u64,
    pub nat_src: Option<String>,
    pub app: Option<String>,
    pub country: Option<String>,
    pub user: Option<String>,
    pub shaper: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SessionFilter {
    pub srcaddr: Option<String>,
    pub dstaddr: Option<String>,
    pub dstport: Option<u32>,
    pub policyid: Option<u32>,
    pub protocol: Option<String>,
    pub count: Option<u32>,
    /// One VDOM; every VDOM when empty.
    #[serde(default)]
    pub vdom: Option<String>,
    /// "ipv4" or "ipv6"; both when empty.
    #[serde(default)]
    pub family: Option<String>,
}

/// What was read, before it is analysed.
#[derive(Default)]
pub struct Table {
    pub sessions: Vec<Session>,
    pub total: Option<u64>,
    /// What could not be read, and why.
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Suggestion {
    pub severity: String,
    pub title: String,
    pub detail: String,
    /// A filter the UI can apply to show the sessions behind the suggestion.
    pub filter: Option<SessionFilter>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionReport {
    pub sessions: Vec<Session>,
    pub total_reported: Option<u64>,
    pub suggestions: Vec<Suggestion>,
    pub top_sources: Vec<(String, u64, u64)>,
    pub top_destinations: Vec<(String, u64, u64)>,
    pub top_ports: Vec<(String, u64)>,
    pub notes: Vec<String>,
}

fn proto_name(p: &str) -> String {
    match p {
        "6" => "tcp".into(),
        "17" => "udp".into(),
        "1" => "icmp".into(),
        "58" => "icmp6".into(),
        other => other.to_lowercase(),
    }
}

/// Newer releases have `firewall/sessions`; older ones `firewall/session`,
/// which uses other names for the same filters. An unknown filter name is
/// ignored by FortiOS, so the names must match the endpoint.
#[derive(Clone, Copy, PartialEq)]
enum Endpoint {
    Sessions,
    Session,
    /// `session` without the optional parameters.
    SessionMinimal,
}

/// Largest page FortiOS gives, and the smallest one it accepts.
const PAGE: u32 = 1000;
const PAGE_MIN: u32 = 20;
/// Most rows read for one view, for releases that ignore a filter.
const MAX_ROWS: usize = 20_000;

fn wrong_endpoint(e: &NetError) -> bool {
    matches!(e, NetError::NotFound { .. } | NetError::Http { status: 400 | 405, .. })
}

/// Fetch sessions from the newest endpoint this FortiGate has. `vdoms` are the
/// VDOMs to read; none means the FortiGate does not use them.
pub async fn fetch(rest: &RestClient, f: &SessionFilter, vdoms: &[String]) -> Result<Table, NetError> {
    let mut last = NetError::NotFound { path: "/api/v2/monitor/firewall/sessions".into() };
    for ep in [Endpoint::Sessions, Endpoint::Session, Endpoint::SessionMinimal] {
        match fetch_with(|p| rest.get_many(p), f, ep, vdoms).await {
            Err(e) if wrong_endpoint(&e) => last = e,
            r => return r,
        }
    }
    Err(last)
}

fn query(f: &SessionFilter, ep: Endpoint, vdom: Option<&str>, start: usize, count: u32) -> String {
    let fam = f.family();
    let mut q = match ep {
        Endpoint::Sessions => format!("/api/v2/monitor/firewall/sessions?ip_version={fam}&start={start}&count={count}&summary=true"),
        Endpoint::Session => format!("/api/v2/monitor/firewall/session?ip_version={fam}&start={start}&count={count}&summary=true"),
        Endpoint::SessionMinimal => format!("/api/v2/monitor/firewall/session?start={start}&count={count}"),
    };
    let (src, dst, port) = match (ep == Endpoint::Sessions, fam) {
        (true, "ipv6") => ("srcaddr6", "dstaddr6", "dstport"),
        (true, _) => ("srcaddr", "dstaddr", "dstport"),
        _ => ("source", "destination", "destport"),
    };
    for (k, v) in [
        (src, f.srcaddr.clone()),
        (dst, f.dstaddr.clone()),
        (port, f.dstport.map(|x| x.to_string())),
        ("policyid", f.policyid.map(|x| x.to_string())),
        ("protocol", f.protocol.clone()),
        ("vdom", vdom.map(str::to_string)),
    ] {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            q.push_str(&format!("&{k}={}", enc(&v)));
        }
    }
    q
}

impl SessionFilter {
    fn want(&self) -> usize {
        self.count.unwrap_or(1000).clamp(PAGE_MIN, 5000) as usize
    }

    /// The `ip_version` to ask for. An address decides it.
    pub fn family(&self) -> &'static str {
        let v6 = [&self.srcaddr, &self.dstaddr].into_iter().flatten().filter(|a| !a.is_empty()).map(|a| a.contains(':')).next();
        match (v6, self.family.as_deref()) {
            (Some(true), _) | (None, Some("ipv6")) => "ipv6",
            (Some(false), _) | (None, Some("ipv4")) => "ipv4",
            _ => "ipboth",
        }
    }

    /// Check a session against the filter. Used on REST results too, so a
    /// filter FortiOS ignored never shows unrelated sessions. Networks and
    /// ranges are left to FortiOS.
    fn matches(&self, s: &Session) -> bool {
        let ip = |want: &Option<String>, got: &str| match want.as_deref().and_then(|w| w.parse::<IpAddr>().ok()) {
            Some(w) => got.parse() == Ok(w),
            None => true,
        };
        let v6 = s.src.contains(':') || s.dst.contains(':');
        if matches!((self.family(), v6), ("ipv4", true) | ("ipv6", false)) {
            return false;
        }
        ip(&self.srcaddr, &s.src)
            && ip(&self.dstaddr, &s.dst)
            && self.dstport.is_none_or(|p| p == s.dport)
            && (self.policyid.is_none() || s.policy_id.is_none() || self.policyid == s.policy_id)
            && self.protocol.as_deref().filter(|p| !p.is_empty()).is_none_or(|p| p.eq_ignore_ascii_case(&s.proto) || p.parse::<u8>().is_ok())
    }
}

fn split_hostport(s: &str) -> (String, u32) {
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.starts_with('[') => (h.trim_matches(['[', ']']).to_string(), p.parse().unwrap_or(0)),
        _ => (s.to_string(), 0),
    }
}

/// Parse `get system session list` (SSH fallback when the REST endpoint is
/// not available):
/// `PROTO EXPIRE SOURCE SOURCE-NAT DESTINATION DESTINATION-NAT`.
pub fn parse_session_list(text: &str, f: &SessionFilter) -> Vec<Session> {
    let mut out = Vec::new();
    for l in text.lines() {
        let c: Vec<&str> = l.split_whitespace().collect();
        if c.len() < 5 || c[0] == "PROTO" || c[1].parse::<u64>().is_err() {
            continue;
        }
        let (src, sport) = split_hostport(c[2]);
        let (dst, dport) = split_hostport(c[4]);
        let nat = (c[3] != "-").then(|| split_hostport(c[3]).0);
        let s = Session { proto: c[0].to_lowercase(), src, sport, dst, dport, expiry_s: c[1].parse().unwrap_or(0), nat_src: nat, ..Default::default() };
        if !f.matches(&s) {
            continue;
        }
        out.push(s);
        if out.len() >= f.want() {
            break;
        }
    }
    out
}

/// The CLI form, for one VDOM or a FortiGate without them.
pub fn cli_commands(f: &SessionFilter, vdom: Option<&str>) -> Vec<String> {
    let mut v = Vec::new();
    if f.family() != "ipv6" {
        v.push("get system session list");
    }
    if f.family() != "ipv4" {
        v.push("diagnose sys session6 list");
    }
    v.into_iter().map(|c| vdom.map_or(c.to_string(), |d| format!("sudo {d} {c}"))).collect()
}

/// Parse `diagnose sys session6 list`: a block of lines for each session.
pub fn parse_session6_list(text: &str, f: &SessionFilter) -> Vec<Session> {
    fn word<'a>(l: &'a str, key: &str) -> Option<&'a str> {
        l.split_whitespace().find_map(|w| w.strip_prefix(key))
    }
    fn n<T: std::str::FromStr + Default>(l: &str, key: &str) -> T {
        word(l, key).and_then(|v| v.parse().ok()).unwrap_or_default()
    }
    // `ip:port`, where the address itself has colons.
    fn end(s: &str) -> Option<(String, u32)> {
        let (h, p) = s.trim().rsplit_once(':')?;
        h.parse::<IpAddr>().ok()?;
        Some((h.to_string(), p.parse().ok()?))
    }
    let mut out = Vec::new();
    for block in text.split("session6 info:").skip(1) {
        let mut s = Session::default();
        for (i, l) in block.lines().enumerate() {
            if i == 0 {
                s.proto = proto_name(word(l, "proto=").unwrap_or("?"));
                s.duration_s = n(l, "duration=");
                s.expiry_s = n(l, "expire=");
            } else if l.starts_with("statistic(") {
                let count = |k| -> (u64, u64) {
                    let mut p = word(l, k).unwrap_or("").split('/').map(|x| x.parse().unwrap_or(0));
                    (p.next().unwrap_or(0), p.next().unwrap_or(0))
                };
                (s.sent_bytes, s.sent_pkts) = count("org=");
                (s.rcvd_bytes, s.rcvd_pkts) = count("reply=");
            } else if l.starts_with("hook=") && l.contains("dir=org") {
                let Some((from, to)) = l.split_once("act=").and_then(|(_, r)| r.split_once(' ')).and_then(|(_, r)| r.split_once("->")) else { continue };
                let (to, nat) = to.split_once('(').unwrap_or((to, ""));
                if s.src.is_empty() {
                    if let (Some(a), Some(b)) = (end(from), end(to)) {
                        (s.src, s.sport) = a;
                        (s.dst, s.dport) = b;
                    }
                }
                if l.contains("act=snat") {
                    s.nat_src = end(nat.trim_end().trim_end_matches(')')).map(|x| x.0);
                }
            } else if let Some(p) = word(l, "policy_id=") {
                s.policy_id = p.parse().ok();
            }
        }
        if !s.src.is_empty() && f.matches(&s) {
            out.push(s);
            if out.len() >= f.want() {
                break;
            }
        }
    }
    out
}

fn from_api(s: &Value, vdom: Option<&str>) -> Session {
    let n = |keys: &[&str]| num(s, keys).unwrap_or(0.0);
    Session {
        vdom: vdom.map(str::to_string),
        proto: text(s, &["proto", "protocol"]).map_or("?".into(), |p| proto_name(&p)),
        src: text(s, &["saddr", "srcaddr", "src", "saddr6", "srcaddr6"]).unwrap_or_default(),
        sport: n(&["sport", "srcport"]) as u32,
        dst: text(s, &["daddr", "dstaddr", "dst", "daddr6", "dstaddr6"]).unwrap_or_default(),
        dport: n(&["dport", "dstport"]) as u32,
        srcintf: text(s, &["srcintf"]).unwrap_or_default(),
        dstintf: text(s, &["dstintf"]).unwrap_or_default(),
        policy_id: num(s, &["policyid"]).map(|x| x as u32),
        duration_s: n(&["duration"]) as u64,
        expiry_s: n(&["expiry"]) as u64,
        sent_bytes: n(&["sentbyte", "sent_bytes"]) as u64,
        rcvd_bytes: n(&["rcvdbyte", "rcvd_bytes"]) as u64,
        sent_pkts: n(&["sentpkt"]) as u64,
        rcvd_pkts: n(&["rcvdpkt"]) as u64,
        nat_src: text(s, &["snaddr"]).filter(|x| x != "0.0.0.0" && x != "::"),
        app: s
            .get("apps")
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .and_then(|a| text(a, &["name"]))
            .or_else(|| text(s, &["application"])),
        country: text(s, &["country", "dstcountry"]),
        user: text(s, &["username", "user"]),
        shaper: text(s, &["shaper"]),
    }
}

/// How far one VDOM has been read.
struct Cursor<'a> {
    vdom: Option<&'a str>,
    start: usize,
    done: bool,
    failed: bool,
    total: Option<u64>,
}

/// Read page by page, sharing the wanted number between the VDOMs. What one
/// VDOM does not have goes to the others.
async fn fetch_with<F: Future<Output = Answers>>(read: impl Fn(Vec<String>) -> F, f: &SessionFilter, ep: Endpoint, vdoms: &[String]) -> Result<Table, NetError> {
    let names: Vec<Option<&str>> = if vdoms.is_empty() { vec![None] } else { vdoms.iter().map(|v| Some(v.as_str())).collect() };
    let mut cur: Vec<Cursor> = names.into_iter().map(|vdom| Cursor { vdom, start: 0, done: false, failed: false, total: None }).collect();
    let want = f.want();
    let mut t = Table::default();
    let (mut rows, mut dropped) = (0, 0);
    loop {
        let open = cur.iter().filter(|c| !c.done).count();
        if open == 0 || t.sessions.len() >= want || rows >= MAX_ROWS {
            break;
        }
        // Rows may be left out again when FortiOS ignores the filter, so ask
        // for full pages then.
        let page = if dropped > 0 { PAGE } else { ((want - t.sessions.len()).div_ceil(open) as u32).clamp(PAGE_MIN, PAGE) };
        let paths: Vec<Option<String>> = cur.iter().map(|c| (!c.done).then(|| query(f, ep, c.vdom, c.start, page))).collect();
        let mut got = read(paths.iter().flatten().cloned().collect()).await;
        let mut errors = Vec::new();
        for (c, p) in cur.iter_mut().zip(&paths) {
            let Some(p) = p else { continue };
            let v = match got.take(p) {
                Ok(v) => v,
                Err(e) => {
                    (c.done, c.failed) = (true, true);
                    errors.push((c.vdom, e));
                    continue;
                }
            };
            let r = v.get("results").unwrap_or(&v);
            if c.total.is_none() {
                c.total = r.get("summary").and_then(|s| num(s, &["matched_count", "total", "session_count"])).map(|x| x as u64);
            }
            let list = r.get("details").unwrap_or(r).as_array().map(Vec::as_slice).unwrap_or_default();
            for s in list.iter().map(|s| from_api(s, c.vdom)) {
                if f.matches(&s) {
                    t.sessions.push(s);
                } else {
                    dropped += 1;
                }
            }
            rows += list.len();
            c.start += list.len();
            c.done = list.len() < page as usize;
        }
        if cur.iter().all(|c| c.failed) {
            // Nothing could be read at all: the first error says why.
            return Err(errors.remove(0).1);
        }
        for (vdom, e) in errors {
            t.notes.push(match (vdom, e) {
                (Some(v), NetError::Auth(_)) => format!("VDOM {v} was not read: the API user has no access to it."),
                (Some(v), e) => format!("VDOM {v} was not read completely: {e}"),
                (None, e) => format!("Not everything was read: {e}"),
            });
        }
    }
    let all_read = cur.iter().all(|c| c.done);
    if dropped > 0 && !all_read && t.sessions.len() < want {
        t.notes.push(format!("This FortiOS version did not apply the filter itself, so only the first {rows} sessions were searched."));
    }
    // Without its own filtering, the number FortiOS reports is of all sessions.
    t.total = match (dropped > 0, all_read) {
        (true, true) => Some(t.sessions.len() as u64),
        (true, false) => None,
        _ => cur.iter().filter(|c| !c.failed).map(|c| c.total).sum(),
    };
    t.sessions.truncate(want);
    Ok(t)
}

fn is_private(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_private() || a.is_loopback() || (a.octets()[0] == 100 && (64..=127).contains(&a.octets()[1])),
        Ok(IpAddr::V6(a)) => a.is_loopback() || a.is_multicast() || a.segments()[0] & 0xfe00 == 0xfc00 || a.segments()[0] & 0xffc0 == 0xfe80,
        Err(_) => false,
    }
}

#[derive(PartialEq)]
enum Way {
    Out,
    In,
    Inside,
}

/// Does a session leave to or arrive from the internet? Inside hosts have
/// public IPv6 addresses, so for IPv6 the interfaces decide.
fn way(s: &Session, wan: &HashSet<String>) -> Way {
    let v6 = s.dst.contains(':');
    let (src, dst) = (is_private(&s.src), is_private(&s.dst));
    if v6 {
        return match (wan.contains(&s.srcintf), wan.contains(&s.dstintf)) {
            (false, true) if !dst => Way::Out,
            (true, false) if !src => Way::In,
            _ => Way::Inside,
        };
    }
    match (src, dst) {
        (_, false) => Way::Out,
        (false, true) => Way::In,
        _ => Way::Inside,
    }
}

fn top<K: Clone + Ord + std::hash::Hash>(m: HashMap<K, (u64, u64)>, n: usize) -> Vec<(K, u64, u64)> {
    let mut v: Vec<(K, u64, u64)> = m.into_iter().map(|(k, (a, b))| (k, a, b)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
    v.truncate(n);
    v
}

pub fn analyse(table: Table, snap: Option<&Snapshot>) -> SessionReport {
    let Table { sessions, total, notes } = table;
    let wan = snap.map(wan_interfaces).unwrap_or_default();
    let mut sugg = Vec::new();
    let mut by_src: HashMap<String, (u64, u64)> = HashMap::new();
    let mut by_dst: HashMap<String, (u64, u64)> = HashMap::new();
    let mut by_port: HashMap<String, (u64, u64)> = HashMap::new();
    // The same policy ID can exist in several VDOMs.
    let mut by_policy: HashMap<(Option<&str>, u32), u64> = HashMap::new();
    for s in &sessions {
        let e = by_src.entry(s.src.clone()).or_default();
        e.0 += 1;
        e.1 += s.sent_bytes + s.rcvd_bytes;
        let e = by_dst.entry(s.dst.clone()).or_default();
        e.0 += 1;
        e.1 += s.sent_bytes + s.rcvd_bytes;
        by_port.entry(format!("{}/{}", s.proto, s.dport)).or_default().0 += 1;
        if let Some(p) = s.policy_id {
            *by_policy.entry((s.vdom.as_deref(), p)).or_default() += 1;
        }
    }
    let n = sessions.len().max(1) as f64;

    // One host with a large share of all sessions: scanning, malware or a
    // misbehaving application.
    for (src, (cnt, _)) in &by_src {
        if *cnt as f64 / n > 0.3 && *cnt > 200 {
            sugg.push(Suggestion {
                severity: "medium".into(),
                title: format!("{src} owns {:.0}% of the sessions shown", *cnt as f64 / n * 100.0),
                detail: "A single host with this many sessions can be a scanner, malware, a P2P client or a stuck application. Check which ports it talks to.".into(),
                filter: Some(SessionFilter { srcaddr: Some(src.clone()), ..Default::default() }),
            });
        }
    }

    // Many distinct destination ports from one source: port scan.
    let mut ports_per_src: HashMap<&str, HashSet<u32>> = HashMap::new();
    for s in &sessions {
        ports_per_src.entry(&s.src).or_default().insert(s.dport);
    }
    for (src, ports) in ports_per_src {
        if ports.len() > 100 {
            sugg.push(Suggestion {
                severity: "high".into(),
                title: format!("{src} is contacting {} different ports", ports.len()),
                detail: "This looks like a port scan. Check the host and consider an IPS sensor or a DoS policy.".into(),
                filter: Some(SessionFilter { srcaddr: Some(src.to_string()), ..Default::default() }),
            });
        }
    }

    // Risky protocols to public addresses.
    let risky = [(23u32, "Telnet"), (21, "FTP"), (445, "SMB"), (139, "NetBIOS"), (3389, "RDP"), (1433, "MS-SQL"), (3306, "MySQL"), (5900, "VNC")];
    for (port, name) in risky {
        let hits: Vec<&Session> = sessions.iter().filter(|s| s.dport == port && way(s, &wan) == Way::Out).collect();
        if !hits.is_empty() {
            sugg.push(Suggestion {
                severity: if matches!(port, 445 | 139 | 3389) { "high".into() } else { "medium".into() },
                title: format!("{} {name} session(s) to the internet", hits.len()),
                detail: format!("{name} should rarely leave the network. Block it outbound unless there is a documented need."),
                filter: Some(SessionFilter { dstport: Some(port), ..Default::default() }),
            });
        }
        let inbound: Vec<&Session> = sessions.iter().filter(|s| s.dport == port && way(s, &wan) == Way::In).collect();
        if !inbound.is_empty() {
            sugg.push(Suggestion {
                severity: "high".into(),
                title: format!("{} inbound {name} session(s) from the internet", inbound.len()),
                detail: format!("{name} is reachable from the internet. Put it behind a VPN or restrict the source addresses."),
                filter: Some(SessionFilter { dstport: Some(port), ..Default::default() }),
            });
        }
    }

    // DNS to public resolvers (bypasses internal DNS / DNS filter).
    let dns_out: Vec<&Session> = sessions.iter().filter(|s| s.dport == 53 && way(s, &wan) == Way::Out).collect();
    let dns_srcs: HashSet<&str> = dns_out.iter().map(|s| s.src.as_str()).collect();
    if dns_srcs.len() > 3 {
        sugg.push(Suggestion {
            severity: "low".into(),
            title: format!("{} clients use public DNS servers directly", dns_srcs.len()),
            detail: "Clients that bypass the internal resolver also bypass DNS filtering. Consider forcing DNS to your resolvers or applying a DNS filter profile.".into(),
            filter: Some(SessionFilter { dstport: Some(53), ..Default::default() }),
        });
    }

    // Traffic on any/any policies.
    if let Some(snap) = snap {
        for ((vdom, pid), cnt) in &by_policy {
            if let Some(p) = snap.policies.iter().find(|p| p.id == *pid && (vdom.is_none() || p.vdom.as_deref() == *vdom)) {
                let all = |v: &[String]| v.iter().any(|x| x == "all" || x == "ALL");
                if p.action == "accept" && all(&p.srcaddr) && all(&p.dstaddr) && all(&p.service) {
                    sugg.push(Suggestion {
                        severity: "medium".into(),
                        title: format!("{cnt} session(s) use broad policy #{pid} {}", p.name),
                        detail: "Use the ports and destinations seen here to replace the any/any rule with specific ones.".into(),
                        filter: Some(SessionFilter { policyid: Some(*pid), vdom: vdom.map(str::to_string), ..Default::default() }),
                    });
                }
            }
        }
    }

    // Long-lived idle sessions.
    let idle: Vec<&Session> = sessions.iter().filter(|s| s.duration_s > 86_400 && s.sent_pkts + s.rcvd_pkts < 100).collect();
    if idle.len() > 10 {
        sugg.push(Suggestion {
            severity: "low".into(),
            title: format!("{} sessions are over a day old with almost no traffic", idle.len()),
            detail: "Long session TTLs keep idle entries in the table. Check `config system session-ttl` and application keepalives.".into(),
            filter: None,
        });
    }

    if let Some(t) = total {
        if t > sessions.len() as u64 {
            sugg.push(Suggestion {
                severity: "info".into(),
                title: format!("Showing {} of {} sessions", sessions.len(), t),
                detail: "Use the filters to narrow the view; suggestions are based on the sessions shown.".into(),
                filter: None,
            });
        }
    }

    let top_ports = {
        let mut v: Vec<(String, u64)> = by_port.into_iter().map(|(k, (c, _))| (k, c)).collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        v.truncate(10);
        v
    };
    SessionReport {
        top_sources: top(by_src, 10),
        top_destinations: top(by_dst, 10),
        top_ports,
        sessions,
        total_reported: total,
        suggestions: sugg,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_names_follow_the_endpoint() {
        let f = SessionFilter { srcaddr: Some("10.0.0.5".into()), dstaddr: Some("8.8.8.8".into()), dstport: Some(53), protocol: Some("udp".into()), ..Default::default() };
        let new = query(&f, Endpoint::Sessions, None, 0, 100);
        assert!(new.contains("/sessions?") && new.contains("&srcaddr=10.0.0.5&dstaddr=8.8.8.8&dstport=53&protocol=udp"), "{new}");
        let old = query(&f, Endpoint::Session, None, 0, 100);
        assert!(old.contains("/session?") && old.contains("&source=10.0.0.5&destination=8.8.8.8&destport=53"), "{old}");
        // Unrelated rows are dropped even if FortiOS ignored the filter.
        assert!(!f.matches(&Session { src: "10.0.0.9".into(), dst: "8.8.8.8".into(), dport: 53, proto: "udp".into(), ..Default::default() }));
    }

    /// A FortiGate with VDOMs of these sizes. A size of None is a VDOM the API
    /// user may not read. The address filter is ignored, as FortiOS may do.
    async fn read(sizes: &[(&str, Option<usize>)], f: SessionFilter) -> (Result<Table, NetError>, usize) {
        let asked = std::cell::Cell::new(0);
        let names: Vec<String> = sizes.iter().map(|x| x.0.to_string()).collect();
        let get = |paths: Vec<String>| {
            asked.set(asked.get() + paths.len());
            let part = |p: &str, k: &str| p.split(['?', '&']).find_map(|x| x.strip_prefix(k).map(str::to_string)).unwrap_or_default();
            let all = paths.into_iter().map(|p| {
                let (start, count): (usize, usize) = (part(&p, "start=").parse().unwrap(), part(&p, "count=").parse().unwrap());
                assert!((20..=1000).contains(&count));
                let a = match sizes.iter().find(|x| x.0 == part(&p, "vdom=")).unwrap().1 {
                    None => Err(NetError::Auth("denied".into())),
                    Some(n) => {
                        let rows: Vec<Value> = (start..n.min(start + count)).map(|i| serde_json::json!({ "proto": 6, "saddr": format!("10.0.{}.{}", i / 250, i % 250), "daddr": "192.0.2.1", "dport": 443 })).collect();
                        Ok(serde_json::json!({ "results": { "details": rows, "summary": { "total": n } } }))
                    }
                };
                (p, a)
            });
            std::future::ready(Answers(all.collect()))
        };
        (fetch_with(get, &f, Endpoint::Sessions, &names).await, asked.get())
    }

    #[tokio::test]
    async fn vdoms_share_the_number_of_sessions() {
        let (t, asked) = read(&[("root", Some(100_000)), ("guest", Some(30)), ("lab", None)], SessionFilter { count: Some(1000), ..Default::default() }).await;
        let t = t.unwrap();
        assert_eq!((t.sessions.len(), t.total), (1000, Some(100_030)));
        assert_eq!(t.sessions.iter().filter(|s| s.vdom.as_deref() == Some("guest")).count(), 30);
        assert_eq!(t.notes, ["VDOM lab was not read: the API user has no access to it."]);
        assert!(asked <= 5, "{asked}");
        assert!(matches!(read(&[("lab", None)], SessionFilter::default()).await.0, Err(NetError::Auth(_))));
    }

    #[tokio::test]
    async fn an_ignored_filter_is_noticed() {
        let f = |ip: &str| SessionFilter { srcaddr: Some(ip.into()), ..Default::default() };
        let t = read(&[("root", Some(3000))], f("10.0.9.1")).await.0.unwrap();
        assert_eq!((t.sessions.len(), t.total, t.notes.len()), (1, Some(1), 0));
        let (t, asked) = read(&[("root", Some(1_000_000))], f("10.9.9.9")).await;
        let t = t.unwrap();
        assert_eq!((t.sessions.len(), t.total, t.notes.len(), asked), (0, None, 1, 20));
    }

    #[test]
    fn suggests_smb_and_scan() {
        let mut v = Vec::new();
        for p in 1..=150u32 {
            v.push(Session { proto: "tcp".into(), src: "10.0.0.5".into(), dst: "10.0.0.9".into(), dport: p, ..Default::default() });
        }
        v.push(Session { proto: "tcp".into(), src: "10.0.0.7".into(), dst: "8.8.4.4".into(), dport: 445, ..Default::default() });
        let r = analyse(Table { sessions: v, ..Default::default() }, None);
        assert!(r.suggestions.iter().any(|s| s.title.contains("different ports")));
        assert!(r.suggestions.iter().any(|s| s.title.contains("SMB")));
        assert_eq!(r.top_sources[0].0, "10.0.0.5");
    }

    #[test]
    fn private_ranges() {
        assert!(is_private("10.1.2.3"));
        assert!(is_private("172.20.0.1"));
        assert!(!is_private("172.32.0.1"));
        assert!(!is_private("8.8.8.8"));
        assert!(is_private("fd00::1") && is_private("fe80::1") && !is_private("2001:db8::1"));
    }

    #[test]
    fn ipv6_filters_use_their_own_names() {
        let f = SessionFilter { srcaddr: Some("2001:db8::5".into()), ..Default::default() };
        let q = query(&f, Endpoint::Sessions, Some("guest"), 0, 100);
        assert!(q.contains("ip_version=ipv6&") && q.contains("&srcaddr6=2001:db8::5") && q.ends_with("&vdom=guest"), "{q}");
        assert!(query(&SessionFilter::default(), Endpoint::Sessions, None, 0, 100).contains("ip_version=ipboth&"));
        // The same address written in another way.
        assert!(f.matches(&Session { src: "2001:db8:0:0::5".into(), dst: "2001:db8::1".into(), ..Default::default() }));
        let v4 = SessionFilter { family: Some("ipv4".into()), ..Default::default() };
        assert!(!v4.matches(&Session { src: "2001:db8::5".into(), dst: "2001:db8::1".into(), ..Default::default() }));
    }

    #[test]
    fn policies_are_told_apart_by_vdom() {
        use forty_core::fortios::model::Policy;
        let all = || vec!["all".to_string()];
        let p = |vdom: &str, open: bool| Policy { id: 1, vdom: Some(vdom.into()), name: vdom.into(), action: "accept".into(), srcaddr: all(), dstaddr: if open { all() } else { vec!["srv".into()] }, service: vec!["ALL".into()], ..Default::default() };
        let snap = Snapshot { policies: vec![p("root", false), p("guest", true)], ..Default::default() };
        let s = |vdom: &str| Session { vdom: Some(vdom.into()), policy_id: Some(1), src: "10.0.0.1".into(), dst: "10.0.0.2".into(), ..Default::default() };
        let r = analyse(Table { sessions: vec![s("root"), s("guest"), s("guest")], ..Default::default() }, Some(&snap));
        assert_eq!(r.suggestions.len(), 1);
        assert_eq!(r.suggestions[0].title, "2 session(s) use broad policy #1 guest");
        assert_eq!(r.suggestions[0].filter.as_ref().unwrap().vdom.as_deref(), Some("guest"));
    }

    #[test]
    fn ipv6_direction_comes_from_the_interfaces() {
        use forty_core::fortios::model::Interface;
        let snap = Snapshot { interfaces: vec![Interface { name: "port1".into(), role: "wan".into(), ..Default::default() }], ..Default::default() };
        let s = |a: &str, b: &str| Session { proto: "tcp".into(), src: "2001:db8:1::5".into(), dst: "2001:db8:2::9".into(), dport: 3389, srcintf: a.into(), dstintf: b.into(), ..Default::default() };
        let titles = |v| analyse(Table { sessions: vec![v], ..Default::default() }, Some(&snap)).suggestions.into_iter().map(|x| x.title).collect::<Vec<_>>();
        assert!(titles(s("lan", "dmz")).is_empty());
        assert!(titles(s("port1", "lan"))[0].contains("inbound RDP"));
        assert!(titles(s("lan", "port1"))[0].contains("to the internet"));
    }
}

#[cfg(test)]
mod list_tests {
    use super::*;

    #[test]
    fn parses_cli_session_list() {
        let t = "PROTO   EXPIRE SOURCE           SOURCE-NAT       DESTINATION      DESTINATION-NAT\ntcp     3594   10.1.1.10:52345  1.2.3.4:52345    8.8.8.8:443      -\nudp     170    10.1.1.11:5353   -                224.0.0.251:5353 -\n";
        let all = parse_session_list(t, &SessionFilter::default());
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].dport, 443);
        assert_eq!(all[0].nat_src.as_deref(), Some("1.2.3.4"));
        let f = SessionFilter { dstport: Some(5353), ..Default::default() };
        assert_eq!(parse_session_list(t, &f).len(), 1);
    }

    /// The example in Fortinet's hardware acceleration guide, twice.
    #[test]
    fn parses_cli_ipv6_sessions() {
        let one = "session6 info: proto=6 proto_state=01 duration=2 expire=3597 timeout=3600 flags=00000000 sockport=0 sockflag=0 use=3\norigin-shaper=\nreply-shaper=\nper_ip_shaper=\nha_id=0\npolicy_dir=0 tunnel=/\nstate=may_dirty npu\nstatistic(bytes/packets/allow_err): org=152/2/0 reply=160/3/0 tuples=2\nspeed(Bps/kbps): 0/0\norgin->sink: org pre->post, reply pre->post dev=13->14/14->13\nhook=pre dir=org act=noop 2000:172:16:200::55:59145 ->2000:10:1:100::11:80(:::0)\nhook=post dir=reply act=noop 2000:10:1:100::11:80 ->2000:172:16:200::55:59145(:::0)\nmisc=0 policy_id=1 auth_info=0 chk_client_info=0 vd=0 serial=0000027a\nnpu_state=0x000c00\n";
        let t = format!("{one}{}total session6 2\n", one.replace("proto=6 ", "proto=17 ").replace(":80", ":53"));
        let v = parse_session6_list(&t, &SessionFilter::default());
        assert_eq!(v.len(), 2);
        let s = &v[0];
        assert_eq!((s.proto.as_str(), s.src.as_str(), s.sport, s.dst.as_str(), s.dport), ("tcp", "2000:172:16:200::55", 59145, "2000:10:1:100::11", 80));
        assert_eq!((s.policy_id, s.duration_s, s.expiry_s, s.sent_bytes, s.rcvd_pkts), (Some(1), 2, 3597, 152, 3));
        assert_eq!(parse_session6_list(&t, &SessionFilter { dstport: Some(53), ..Default::default() })[0].proto, "udp");
        // Cut off in the middle, and text that is not a list.
        parse_session6_list(&t[..t.len() / 3], &SessionFilter::default());
        assert!(parse_session6_list("command parse error before 'session6'\n", &SessionFilter::default()).is_empty());
    }

    #[test]
    fn cli_commands_are_reads() {
        use forty_core::guard::{classify_cli, CliClass};
        for v in [None, Some("guest")] {
            let c = cli_commands(&SessionFilter::default(), v);
            assert_eq!(c.len(), 2);
            assert!(c.iter().all(|c| classify_cli(c) == CliClass::Read), "{c:?}");
        }
    }
}
