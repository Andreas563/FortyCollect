//! "Why is this traffic blocked?": ask the FortiGate which route, interface
//! and policy a connection would use. Only lookups; nothing is generated on
//! the network.

use std::net::IpAddr;

use forty_core::fortios::model::{Policy, Snapshot};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::collect::{num, text};
use crate::rest::RestClient;
use crate::ssh::SshSession;
use crate::NetError;

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PathQuery {
    pub src: String,
    pub dst: String,
    pub dport: Option<u16>,
    pub sport: Option<u16>,
    /// tcp, udp or icmp.
    pub protocol: String,
    /// Leave empty to use the interface the route back to the source uses.
    pub srcintf: Option<String>,
    pub vdom: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Route {
    pub network: Option<String>,
    pub gateway: Option<String>,
    pub interface: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct PathReport {
    /// "allowed", "blocked" or "unknown".
    pub verdict: String,
    pub headline: String,
    pub src_route: Option<Route>,
    pub dst_route: Option<Route>,
    pub srcintf: Option<String>,
    pub policy_id: Option<u32>,
    pub policy_name: Option<String>,
    pub vdom: Option<String>,
    pub notes: Vec<String>,
    /// The lookups that were made, so the user can repeat them.
    pub steps: Vec<String>,
    pub errors: Vec<String>,
}

/// Validated query: everything put into a URL or a CLI line is checked here.
#[derive(Clone, Debug)]
pub struct Checked {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    proto: &'static str,
    srcintf: Option<String>,
    vdom: Option<String>,
}

fn safe_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 35 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn check(q: &PathQuery) -> Result<Checked, String> {
    let ip = |what: &str, s: &str| s.trim().parse::<IpAddr>().map_err(|_| format!("{what} must be an IP address (the lookup does not resolve names)"));
    let src = ip("Source", &q.src)?;
    let dst = ip("Destination", &q.dst)?;
    if src.is_ipv4() != dst.is_ipv4() {
        return Err("source and destination must both be IPv4 or both be IPv6".into());
    }
    let proto = match q.protocol.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => "tcp",
        "udp" | "17" => "udp",
        "icmp" | "1" => "icmp",
        _ => return Err("protocol must be tcp, udp or icmp".into()),
    };
    if proto != "icmp" && q.dport.unwrap_or(0) == 0 {
        return Err("enter the destination port".into());
    }
    let opt = |what: &str, s: &Option<String>| match s.as_deref().map(str::trim).filter(|x| !x.is_empty()) {
        None => Ok(None),
        Some(x) if safe_name(x) => Ok(Some(x.to_string())),
        Some(_) => Err(format!("{what} has characters that cannot be used in a lookup")),
    };
    Ok(Checked { src, dst, sport: q.sport.unwrap_or(50000), dport: q.dport.unwrap_or(0), proto, srcintf: opt("Incoming interface", &q.srcintf)?, vdom: opt("VDOM", &q.vdom)? })
}

fn route_from(v: &Value) -> Option<Route> {
    let r = v.get("results").unwrap_or(v);
    let r = r.as_array().and_then(|a| a.first()).unwrap_or(r);
    if r.get("success").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let route = Route { network: text(r, &["network", "ip_mask", "destination"]), gateway: text(r, &["gateway"]).filter(|g| g != "0.0.0.0" && g != "::"), interface: text(r, &["interface", "device"]) };
    route.interface.is_some().then_some(route)
}

/// The result of a policy lookup.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Match {
    Policy(u32),
    /// Policy 0, or no policy matched.
    ImplicitDeny,
    Unknown,
}

pub fn policy_from(v: &Value) -> Match {
    let r = v.get("results").unwrap_or(v);
    let r = r.as_array().and_then(|a| a.first()).unwrap_or(r);
    match num(r, &["policy_id", "policyid", "id"]) {
        Some(0.0) => Match::ImplicitDeny,
        Some(x) => Match::Policy(x as u32),
        None if r.get("success").and_then(Value::as_bool) == Some(false) => Match::ImplicitDeny,
        None => Match::Unknown,
    }
}

/// Parse `get router info routing-table details <ip>`.
pub fn parse_cli_route(out: &str) -> Option<Route> {
    let mut r = Route::default();
    for l in out.lines() {
        let t = l.trim();
        if let Some(n) = t.strip_prefix("Routing entry for ") {
            r.network = Some(n.trim().to_string());
        } else if let Some(h) = t.strip_prefix('*') {
            let h = h.trim();
            if r.interface.is_some() {
                continue;
            }
            // "192.168.1.1, via wan1" or "directly connected, port1"
            if let Some((a, b)) = h.split_once(',') {
                r.interface = b.trim().trim_start_matches("via ").split([',', ' ']).next().map(String::from).filter(|s| !s.is_empty());
                r.gateway = a.trim().split(' ').next().filter(|g| g.parse::<IpAddr>().is_ok()).map(String::from);
            }
        }
    }
    r.interface.is_some().then_some(r)
}

/// Parse `diagnose firewall iprope lookup …`: `… matches policy id: 2`.
pub fn parse_iprope(out: &str) -> Match {
    let low = out.to_ascii_lowercase();
    match low.find("policy id:").and_then(|i| low[i + 10..].split_whitespace().next().and_then(|n| n.trim_end_matches(|c: char| !c.is_ascii_digit()).parse::<u32>().ok())) {
        Some(0) => Match::ImplicitDeny,
        Some(n) => Match::Policy(n),
        None => Match::Unknown,
    }
}

enum Via<'a> {
    Rest(&'a RestClient),
    Ssh(&'a SshSession),
}

impl Via<'_> {
    fn vdom_q(q: &Checked) -> String {
        q.vdom.as_ref().map(|v| format!("&vdom={v}")).unwrap_or_default()
    }

    async fn route(&self, q: &Checked, ip: IpAddr, steps: &mut Vec<String>) -> Result<Option<Route>, NetError> {
        match self {
            Via::Rest(r) => {
                let v6 = if ip.is_ipv6() { "&ipv6=true" } else { "" };
                let p = format!("/api/v2/monitor/router/lookup?destination={ip}{v6}{}", Self::vdom_q(q));
                steps.push(format!("GET {p}"));
                Ok(route_from(&r.get(&p).await?))
            }
            Via::Ssh(s) => {
                let base = if ip.is_ipv6() { "get router info6 routing-table" } else { "get router info routing-table details" };
                let c = cli(q, &format!("{base} {ip}"));
                steps.push(c.clone());
                Ok(parse_cli_route(&s.read(&c).await?))
            }
        }
    }

    async fn policy(&self, q: &Checked, intf: &str, steps: &mut Vec<String>) -> Result<Match, NetError> {
        match self {
            Via::Rest(r) => {
                let mut p = format!("/api/v2/monitor/firewall/policy-lookup?srcintf={intf}&sourceip={}&dest={}&protocol={}", q.src, q.dst, q.proto);
                if q.proto == "icmp" {
                    p.push_str("&icmptype=8&icmpcode=0");
                } else {
                    p.push_str(&format!("&sourceport={}&destport={}", q.sport, q.dport));
                }
                if q.src.is_ipv6() {
                    p.push_str("&ipv6=true");
                }
                p.push_str(&Self::vdom_q(q));
                steps.push(format!("GET {p}"));
                Ok(policy_from(&r.get(&p).await?))
            }
            Via::Ssh(s) => {
                let (a, b) = if q.proto == "icmp" { (8, 0) } else { (q.sport, q.dport) };
                let c = cli(q, &format!("diagnose firewall iprope lookup {} {a} {} {b} {} {intf}", q.src, q.dst, q.proto));
                steps.push(c.clone());
                Ok(parse_iprope(&s.read(&c).await?))
            }
        }
    }
}

fn cli(q: &Checked, c: &str) -> String {
    match &q.vdom {
        Some(v) => format!("sudo {v} {c}"),
        None => c.to_string(),
    }
}

pub async fn over_rest(r: &RestClient, q: &Checked, snap: Option<&Snapshot>) -> Result<PathReport, NetError> {
    run(Via::Rest(r), q, snap).await
}

pub async fn over_ssh(s: &SshSession, q: &Checked, snap: Option<&Snapshot>) -> Result<PathReport, NetError> {
    run(Via::Ssh(s), q, snap).await
}

async fn run(via: Via<'_>, q: &Checked, snap: Option<&Snapshot>) -> Result<PathReport, NetError> {
    let mut rep = PathReport { vdom: q.vdom.clone(), ..Default::default() };
    let mut steps = vec![];
    rep.dst_route = via.route(q, q.dst, &mut steps).await?;
    rep.src_route = via.route(q, q.src, &mut steps).await?;
    rep.srcintf = q.srcintf.clone().or_else(|| rep.src_route.as_ref().and_then(|r| r.interface.clone()));
    let mut found = Match::Unknown;
    match &rep.srcintf {
        Some(i) => match via.policy(q, i, &mut steps).await {
            Ok(m) => found = m,
            Err(e) => rep.errors.push(format!("Policy lookup: {e}")),
        },
        None => rep.errors.push("There is no route back to the source, so the incoming interface is unknown. Choose it by hand and try again.".into()),
    }
    rep.steps = steps;
    conclude(&mut rep, q, found, snap);
    Ok(rep)
}

fn conclude(rep: &mut PathReport, q: &Checked, found: Match, snap: Option<&Snapshot>) {
    if let Match::Policy(id) = found {
        rep.policy_id = Some(id);
    }
    let pol: Option<&Policy> = rep.policy_id.and_then(|id| snap.and_then(|s| s.policies.iter().find(|p| p.id == id && (q.vdom.is_none() || p.vdom == q.vdom))));
    rep.policy_name = pol.map(|p| p.name.clone()).filter(|n| !n.is_empty());
    let named = |id: u32, n: &Option<String>| match n {
        Some(n) => format!("policy {id} ({n})"),
        None => format!("policy {id}"),
    };
    let (verdict, headline) = match (&rep.dst_route, found) {
        (None, _) => ("blocked", format!("There is no route to {}, so the FortiGate drops the traffic.", q.dst)),
        (_, Match::ImplicitDeny) => ("blocked", "No policy allows this traffic, so the implicit deny drops it.".to_string()),
        (_, Match::Policy(id)) => match pol.map(|p| p.action.as_str()) {
            Some("deny") => ("blocked", format!("Blocked by {}.", named(id, &rep.policy_name))),
            Some(_) => ("allowed", format!("Allowed by {}.", named(id, &rep.policy_name))),
            None => ("unknown", format!("It matches policy {id}, which is not in the collected configuration. Collect again to see its action.")),
        },
        (_, Match::Unknown) => ("unknown", "The FortiGate did not say which policy matches.".to_string()),
    };
    rep.verdict = verdict.into();
    rep.headline = headline;

    if let (Some(s), Some(d)) = (&rep.srcintf, rep.dst_route.as_ref().and_then(|r| r.interface.as_ref())) {
        if s == d {
            rep.notes.push(format!("The traffic enters and leaves on the same interface ({s}). It needs its own policy from {s} to {s}, unless FortiOS is set to allow traffic redirect."));
        }
        if matches!(found, Match::ImplicitDeny) {
            let near: Vec<String> = snap
                .map(|x| x.policies.iter().filter(|p| p.enabled && p.srcintf.iter().any(|i| i == s || i == "any") && p.dstintf.iter().any(|i| i == d || i == "any") && (q.vdom.is_none() || p.vdom == q.vdom)).take(5).map(|p| named(p.id, &Some(p.name.clone()).filter(|n| !n.is_empty()))).collect())
                .unwrap_or_default();
            rep.notes.push(if near.is_empty() {
                format!("No enabled policy names both {s} and {d} directly. Check policies that use a zone or the SD-WAN zone.")
            } else {
                format!("Policies between {s} and {d} exist but do not match this address, service or schedule: {}.", near.join(", "))
            });
        }
    }
    if let (Some(given), Some(r)) = (&q.srcintf, rep.src_route.as_ref().and_then(|r| r.interface.as_ref())) {
        if given != r {
            rep.notes.push(format!("The route back to {} uses {r}, not {given}. Reverse path check can drop this traffic (asymmetric routing).", q.src));
        }
    }
    if rep.src_route.is_none() {
        rep.notes.push(format!("There is no route back to {}. Reverse path check drops traffic from unknown sources.", q.src));
    }
    if let Some(p) = pol {
        if p.action != "deny" {
            if !p.profiles.is_empty() {
                rep.notes.push(format!("Security profiles on the policy can still block it: {}. Look in the security logs.", p.profiles.join(", ")));
            }
            if !p.users.is_empty() {
                rep.notes.push(format!("The policy requires a signed-in user or group: {}.", p.users.join(", ")));
            }
            if p.schedule != "always" && !p.schedule.is_empty() {
                rep.notes.push(format!("The policy only applies in schedule \"{}\".", p.schedule));
            }
            rep.notes.push(if p.nat { "The source address is translated (NAT is on).".into() } else { "NAT is off, so the destination side needs a route back to the source.".to_string() });
            if p.logtraffic == "disable" {
                rep.notes.push("Logging is off on this policy, so the traffic will not be in the logs.".into());
            }
        }
    }
    if rep.verdict == "allowed" {
        rep.notes.push("If it still fails, run the debug flow in Troubleshoot: it shows what happens to real packets.".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn q() -> PathQuery {
        PathQuery { src: "10.0.0.5".into(), dst: "8.8.8.8".into(), dport: Some(443), protocol: "TCP".into(), ..Default::default() }
    }

    #[test]
    fn refuses_values_that_could_change_the_lookup() {
        assert!(check(&q()).is_ok());
        for bad in ["port1&vdom=x", "port1 ; execute reboot", "a\nb", "a?"] {
            let mut x = q();
            x.srcintf = Some(bad.into());
            assert!(check(&x).is_err(), "{bad}");
        }
        assert!(check(&PathQuery { src: "host.example".into(), ..q() }).is_err());
        assert!(check(&PathQuery { dst: "::1".into(), ..q() }).is_err());
        assert!(check(&PathQuery { dport: None, ..q() }).is_err());
    }

    #[test]
    fn reads_lookups() {
        assert_eq!(policy_from(&json!({"results":{"success":true,"policy_id":7}})), Match::Policy(7));
        assert_eq!(policy_from(&json!({"results":{"success":true,"policy_id":0}})), Match::ImplicitDeny);
        assert_eq!(policy_from(&json!({"results":{"success":false}})), Match::ImplicitDeny);
        assert_eq!(policy_from(&json!({"results":{"success":true}})), Match::Unknown);
        assert_eq!(parse_iprope("<src [10.0.0.5-50000] dst [8.8.8.8-443] proto tcp dev lan> matches policy id: 2\n"), Match::Policy(2));
        assert_eq!(parse_iprope("<...> matches policy id: 0"), Match::ImplicitDeny);
        let r = parse_cli_route("Routing table for VRF=0\nRouting entry for 0.0.0.0/0\n  Known via \"static\", distance 10, metric 0, best\n  * 192.0.2.1, via wan1\n").unwrap();
        assert_eq!((r.gateway.as_deref(), r.interface.as_deref()), (Some("192.0.2.1"), Some("wan1")));
        let r = parse_cli_route("Routing entry for 10.0.0.0/24\n  Known via \"connected\", distance 0, metric 0, best\n  * is directly connected, lan\n").unwrap();
        assert_eq!((r.gateway, r.interface.as_deref()), (None, Some("lan")));
    }

    #[test]
    fn verdicts() {
        let c = check(&q()).unwrap();
        let snap = Snapshot {
            policies: vec![
                Policy { id: 7, name: "out".into(), enabled: true, action: "accept".into(), srcintf: vec!["lan".into()], dstintf: vec!["wan1".into()], schedule: "always".into(), ..Default::default() },
                Policy { id: 8, name: "no".into(), enabled: true, action: "deny".into(), ..Default::default() },
            ],
            ..Default::default()
        };
        let base = || PathReport { srcintf: Some("lan".into()), dst_route: Some(Route { interface: Some("wan1".into()), ..Default::default() }), src_route: Some(Route { interface: Some("lan".into()), ..Default::default() }), ..Default::default() };
        let go = |m, dst: bool| {
            let mut r = base();
            if !dst {
                r.dst_route = None;
            }
            conclude(&mut r, &c, m, Some(&snap));
            r
        };
        assert_eq!(go(Match::Policy(7), true).verdict, "allowed");
        assert_eq!(go(Match::Policy(8), true).verdict, "blocked");
        let d = go(Match::ImplicitDeny, true);
        assert_eq!(d.verdict, "blocked");
        assert!(d.notes.iter().any(|n| n.contains("policy 7 (out)")));
        assert!(go(Match::Policy(7), false).headline.contains("no route"));
        assert_eq!(go(Match::Unknown, true).verdict, "unknown");
    }
}
