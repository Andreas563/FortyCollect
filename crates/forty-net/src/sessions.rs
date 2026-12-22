//! Firewall session table (like FortiView → Sessions) with suggestions.

use std::collections::HashMap;

use forty_core::fortios::model::Snapshot;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::collect::{num, text};
use crate::rest::{enc, RestClient};
use crate::NetError;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Session {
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
}

fn proto_name(v: &Value) -> String {
    match text(v, &["proto", "protocol"]) {
        Some(p) => match p.as_str() {
            "6" => "tcp".into(),
            "17" => "udp".into(),
            "1" => "icmp".into(),
            "58" => "icmp6".into(),
            other => other.to_lowercase(),
        },
        None => "?".into(),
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

/// Fetch sessions from the newest endpoint this FortiGate has.
pub async fn fetch(rest: &RestClient, f: &SessionFilter) -> Result<(Vec<Session>, Option<u64>), NetError> {
    let mut last = NetError::NotFound { path: "/api/v2/monitor/firewall/sessions".into() };
    for ep in [Endpoint::Sessions, Endpoint::Session, Endpoint::SessionMinimal] {
        match fetch_with(rest, f, ep).await {
            Err(e @ (NetError::NotFound { .. } | NetError::Http { status: 400 | 405, .. })) => last = e,
            Ok((list, total)) => return Ok((list.into_iter().filter(|s| f.matches(s)).collect(), total)),
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

fn query(f: &SessionFilter, ep: Endpoint, start: usize, count: u32) -> String {
    let mut q = match ep {
        Endpoint::Sessions => format!("/api/v2/monitor/firewall/sessions?ip_version=ipv4&start={start}&count={count}&summary=true"),
        Endpoint::Session => format!("/api/v2/monitor/firewall/session?ip_version=ipv4&start={start}&count={count}&summary=true"),
        Endpoint::SessionMinimal => format!("/api/v2/monitor/firewall/session?start={start}&count={count}"),
    };
    let (src, dst, port) = if ep == Endpoint::Sessions { ("srcaddr", "dstaddr", "dstport") } else { ("source", "destination", "destport") };
    for (k, v) in [
        (src, f.srcaddr.clone()),
        (dst, f.dstaddr.clone()),
        (port, f.dstport.map(|x| x.to_string())),
        ("policyid", f.policyid.map(|x| x.to_string())),
        ("protocol", f.protocol.clone()),
    ] {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            q.push_str(&format!("&{k}={}", enc(&v)));
        }
    }
    q
}

impl SessionFilter {
    /// Check a session against the filter. Used on REST results too, so a
    /// filter FortiOS ignored never shows unrelated sessions. Networks and
    /// ranges are left to FortiOS.
    fn matches(&self, s: &Session) -> bool {
        let ip = |want: &Option<String>, got: &str| match want.as_deref().filter(|w| w.parse::<std::net::IpAddr>().is_ok()) {
            Some(w) => w == got,
            None => true,
        };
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
        if out.len() as u32 >= f.count.unwrap_or(1000).clamp(20, 5000) {
            break;
        }
    }
    out
}

async fn fetch_with(rest: &RestClient, f: &SessionFilter, ep: Endpoint) -> Result<(Vec<Session>, Option<u64>), NetError> {
    let want = f.count.unwrap_or(1000).clamp(20, 5000);
    let mut out = Vec::new();
    let mut total = None;
    let mut start = 0;
    while (out.len() as u32) < want {
        let page = (want - out.len() as u32).min(1000);
        let q = query(f, ep, start, page);
        let v = rest.get(&q).await?;
        let r = v.get("results").unwrap_or(&v);
        let details = r.get("details").cloned().unwrap_or_else(|| r.clone());
        if total.is_none() {
            total = r.get("summary").and_then(|s| num(s, &["total", "matched_count", "session_count"])).map(|x| x as u64);
        }
        let list = details.as_array().cloned().unwrap_or_default();
        let n = list.len();
        for s in list {
            out.push(Session {
                proto: proto_name(&s),
                src: text(&s, &["saddr", "srcaddr", "src"]).unwrap_or_default(),
                sport: num(&s, &["sport", "srcport"]).unwrap_or(0.0) as u32,
                dst: text(&s, &["daddr", "dstaddr", "dst"]).unwrap_or_default(),
                dport: num(&s, &["dport", "dstport"]).unwrap_or(0.0) as u32,
                srcintf: text(&s, &["srcintf"]).unwrap_or_default(),
                dstintf: text(&s, &["dstintf"]).unwrap_or_default(),
                policy_id: num(&s, &["policyid"]).map(|x| x as u32),
                duration_s: num(&s, &["duration"]).unwrap_or(0.0) as u64,
                expiry_s: num(&s, &["expiry"]).unwrap_or(0.0) as u64,
                sent_bytes: num(&s, &["sentbyte", "sent_bytes"]).unwrap_or(0.0) as u64,
                rcvd_bytes: num(&s, &["rcvdbyte", "rcvd_bytes"]).unwrap_or(0.0) as u64,
                sent_pkts: num(&s, &["sentpkt"]).unwrap_or(0.0) as u64,
                rcvd_pkts: num(&s, &["rcvdpkt"]).unwrap_or(0.0) as u64,
                nat_src: text(&s, &["snaddr"]).filter(|x| x != "0.0.0.0"),
                app: s
                    .get("apps")
                    .and_then(|a| a.as_array())
                    .and_then(|a| a.first())
                    .and_then(|a| text(a, &["name"]))
                    .or_else(|| text(&s, &["application"])),
                country: text(&s, &["country", "dstcountry"]),
                user: text(&s, &["username", "user"]),
                shaper: text(&s, &["shaper"]),
            });
        }
        if n < page as usize {
            break;
        }
        start += n;
    }
    Ok((out, total))
}

fn is_private(ip: &str) -> bool {
    let o: Vec<u8> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
    if o.len() != 4 {
        return ip.starts_with("fd") || ip.starts_with("fe80");
    }
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) || o[0] == 127 || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn top<K: Clone + Ord + std::hash::Hash>(m: HashMap<K, (u64, u64)>, n: usize) -> Vec<(K, u64, u64)> {
    let mut v: Vec<(K, u64, u64)> = m.into_iter().map(|(k, (a, b))| (k, a, b)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
    v.truncate(n);
    v
}

pub fn analyse(sessions: Vec<Session>, total: Option<u64>, snap: Option<&Snapshot>) -> SessionReport {
    let mut sugg = Vec::new();
    let mut by_src: HashMap<String, (u64, u64)> = HashMap::new();
    let mut by_dst: HashMap<String, (u64, u64)> = HashMap::new();
    let mut by_port: HashMap<String, (u64, u64)> = HashMap::new();
    let mut by_policy: HashMap<u32, u64> = HashMap::new();
    for s in &sessions {
        let e = by_src.entry(s.src.clone()).or_default();
        e.0 += 1;
        e.1 += s.sent_bytes + s.rcvd_bytes;
        let e = by_dst.entry(s.dst.clone()).or_default();
        e.0 += 1;
        e.1 += s.sent_bytes + s.rcvd_bytes;
        by_port.entry(format!("{}/{}", s.proto, s.dport)).or_default().0 += 1;
        if let Some(p) = s.policy_id {
            *by_policy.entry(p).or_default() += 1;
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
    let mut ports_per_src: HashMap<&str, std::collections::HashSet<u32>> = HashMap::new();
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
        let hits: Vec<&Session> = sessions.iter().filter(|s| s.dport == port && !is_private(&s.dst)).collect();
        if !hits.is_empty() {
            sugg.push(Suggestion {
                severity: if matches!(port, 445 | 139 | 3389) { "high".into() } else { "medium".into() },
                title: format!("{} {name} session(s) to the internet", hits.len()),
                detail: format!("{name} should rarely leave the network. Block it outbound unless there is a documented need."),
                filter: Some(SessionFilter { dstport: Some(port), ..Default::default() }),
            });
        }
        let inbound: Vec<&Session> = sessions.iter().filter(|s| s.dport == port && !is_private(&s.src) && is_private(&s.dst)).collect();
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
    let dns_out: Vec<&Session> = sessions.iter().filter(|s| s.dport == 53 && !is_private(&s.dst)).collect();
    let dns_srcs: std::collections::HashSet<&str> = dns_out.iter().map(|s| s.src.as_str()).collect();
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
        for (pid, cnt) in &by_policy {
            if let Some(p) = snap.policies.iter().find(|p| p.id == *pid) {
                let all = |v: &[String]| v.iter().any(|x| x == "all" || x == "ALL");
                if p.action == "accept" && all(&p.srcaddr) && all(&p.dstaddr) && all(&p.service) {
                    sugg.push(Suggestion {
                        severity: "medium".into(),
                        title: format!("{cnt} session(s) use broad policy #{pid} {}", p.name),
                        detail: "Use the ports and destinations seen here to replace the any/any rule with specific ones.".into(),
                        filter: Some(SessionFilter { policyid: Some(*pid), ..Default::default() }),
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_names_follow_the_endpoint() {
        let f = SessionFilter { srcaddr: Some("10.0.0.5".into()), dstaddr: Some("8.8.8.8".into()), dstport: Some(53), protocol: Some("udp".into()), ..Default::default() };
        let new = query(&f, Endpoint::Sessions, 0, 100);
        assert!(new.contains("/sessions?") && new.contains("&srcaddr=10.0.0.5&dstaddr=8.8.8.8&dstport=53&protocol=udp"), "{new}");
        let old = query(&f, Endpoint::Session, 0, 100);
        assert!(old.contains("/session?") && old.contains("&source=10.0.0.5&destination=8.8.8.8&destport=53"), "{old}");
        // Unrelated rows are dropped even if FortiOS ignored the filter.
        assert!(!f.matches(&Session { src: "10.0.0.9".into(), dst: "8.8.8.8".into(), dport: 53, proto: "udp".into(), ..Default::default() }));
    }

    #[test]
    fn suggests_smb_and_scan() {
        let mut v = Vec::new();
        for p in 1..=150u32 {
            v.push(Session { proto: "tcp".into(), src: "10.0.0.5".into(), dst: "10.0.0.9".into(), dport: p, ..Default::default() });
        }
        v.push(Session { proto: "tcp".into(), src: "10.0.0.7".into(), dst: "8.8.4.4".into(), dport: 445, ..Default::default() });
        let r = analyse(v, None, None);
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
}
