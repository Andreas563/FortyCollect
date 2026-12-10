//! LLDP check across managed FortiSwitches.
//!
//! Runs `diagnose switch-controller switch-info lldp neighbors-summary <switch>`
//! for every switch (read-only, over SSH), then compares what each port sees
//! with the switches, FortiGate and APs that FortiOS knows about.

use std::collections::{BTreeMap, HashMap};

use forty_core::fortios::model::Snapshot;
use serde::{Deserialize, Serialize};

use crate::ssh::SshSession;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct LldpRow {
    pub port: String,
    pub status: String,
    pub device: String,
    pub ttl: String,
    pub capability: String,
    pub med_type: String,
    pub port_id: String,
}

/// Parse the neighbors-summary table. Rows look like
/// `port23  Up  S124EP3X17000000  120  BR  Network  port24`; ports with no
/// neighbour show `-` in the neighbour columns.
pub fn parse_summary(text: &str) -> Vec<LldpRow> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let p = cols[0].to_ascii_lowercase();
        let is_port = (p.starts_with("port") || p.starts_with("internal") || p.starts_with("mgmt") || p.starts_with("x") || p.starts_with("sfp"))
            && p.chars().any(|c| c.is_ascii_digit());
        let st = cols[1].to_ascii_lowercase();
        if !is_port || !(st == "up" || st == "down") {
            continue;
        }
        let get = |i: usize| cols.get(i).map(|s| s.to_string()).unwrap_or_else(|| "-".into());
        out.push(LldpRow {
            port: cols[0].to_string(),
            status: cols[1].to_string(),
            device: get(2),
            ttl: get(3),
            capability: get(4),
            med_type: get(5),
            port_id: if cols.len() > 6 { cols[6..].join(" ") } else { "-".into() },
        });
    }
    out
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Neighbor {
    pub switch: String,
    pub port: String,
    pub device: String,
    pub remote_port: String,
    pub capability: String,
    /// switch, fortigate, ap, unknown
    pub kind: String,
    /// Switch id or AP name when the neighbour is known.
    pub known_as: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LldpIssue {
    pub severity: String,
    pub switch: String,
    pub port: Option<String>,
    pub text: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UnknownDevice {
    pub name: String,
    pub capability: String,
    pub looks_like_switch: bool,
    /// (switch id, local port, remote port)
    pub links: Vec<(String, String, String)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LldpReport {
    pub checked: usize,
    pub neighbors: Vec<Neighbor>,
    pub unknown: Vec<UnknownDevice>,
    pub issues: Vec<LldpIssue>,
    pub errors: Vec<String>,
}

fn norm(s: &str) -> String {
    s.trim().trim_matches('"').to_ascii_lowercase()
}

/// The commands to run, one per switch.
pub fn commands(snap: &Snapshot) -> Vec<(String, String)> {
    snap.switches
        .iter()
        .map(|s| {
            let base = format!("diagnose switch-controller switch-info lldp neighbors-summary {}", s.id);
            let cmd = match (&s.vdom, snap.system.vdom_mode) {
                (Some(v), true) => format!("sudo {v} {base}"),
                _ => base,
            };
            (s.id.clone(), cmd)
        })
        .collect()
}

pub async fn run(ssh: &SshSession, snap: &Snapshot) -> LldpReport {
    let cmds = commands(snap);
    let lines: Vec<String> = cmds.iter().map(|(_, c)| c.clone()).collect();
    let results = ssh.read_many(&lines).await;
    let mut per_switch = Vec::new();
    let mut errors = Vec::new();
    for ((sw, _), (_, r)) in cmds.iter().zip(results) {
        match r {
            Ok(t) => per_switch.push((sw.clone(), parse_summary(&t))),
            Err(e) => errors.push(format!("{sw}: {e}")),
        }
    }
    let mut rep = analyse(snap, &per_switch);
    rep.errors.extend(errors);
    rep
}

/// Compare the LLDP tables with what FortiOS knows.
pub fn analyse(snap: &Snapshot, tables: &[(String, Vec<LldpRow>)]) -> LldpReport {
    // Known names → (kind, id)
    let mut known: HashMap<String, (&str, String)> = HashMap::new();
    for s in &snap.switches {
        known.insert(norm(&s.id), ("switch", s.id.clone()));
        known.insert(norm(&s.serial), ("switch", s.id.clone()));
        if let Some(d) = &s.description {
            known.entry(norm(d)).or_insert(("switch", s.id.clone()));
        }
    }
    known.insert(norm(&snap.system.hostname), ("fortigate", snap.system.hostname.clone()));
    if let Some(sn) = &snap.system.serial {
        known.insert(norm(sn), ("fortigate", snap.system.hostname.clone()));
    }
    if let Some(live) = &snap.live {
        for p in &live.ha_peers {
            known.insert(norm(&p.hostname), ("fortigate", p.hostname.clone()));
            known.insert(norm(&p.serial), ("fortigate", p.hostname.clone()));
        }
    }
    for a in &snap.aps {
        known.insert(norm(&a.serial), ("ap", a.name.clone()));
        known.insert(norm(&a.name), ("ap", a.name.clone()));
    }
    let lookup = |dev: &str| -> Option<(&str, String)> {
        let n = norm(dev);
        if let Some((k, id)) = known.get(&n) {
            return Some((k, id.clone()));
        }
        // LLDP may report a truncated or extended system name.
        known.iter().find(|(k, _)| k.len() >= 8 && (n.starts_with(k.as_str()) || k.starts_with(&n) && n.len() >= 8)).map(|(_, (k, id))| (*k, id.clone()))
    };

    let mut rep = LldpReport { checked: tables.len(), ..Default::default() };
    let mut unknown: BTreeMap<String, UnknownDevice> = BTreeMap::new();
    let mut adj: HashMap<String, usize> = HashMap::new();

    for (sw, rows) in tables {
        let sw_model = snap.switches.iter().find(|s| &s.id == sw);
        for r in rows {
            if r.device == "-" || r.device.is_empty() {
                // Expected a peer here (from the live port status) but LLDP sees none.
                if let Some(p) = sw_model.and_then(|s| s.ports.iter().find(|p| p.name == r.port)) {
                    if let Some(peer) = &p.peer_device {
                        if r.status.eq_ignore_ascii_case("up") {
                            rep.issues.push(LldpIssue {
                                severity: "medium".into(),
                                switch: sw.clone(),
                                port: Some(r.port.clone()),
                                text: format!("FortiOS reports {peer} on {sw} {} but LLDP sees no neighbour. Check that LLDP is enabled on both ends.", r.port),
                            });
                        }
                    }
                }
                continue;
            }
            let found = lookup(&r.device);
            let (kind, known_as) = match &found {
                Some((k, id)) => (k.to_string(), Some(id.clone())),
                None => ("unknown".to_string(), None),
            };
            *adj.entry(sw.clone()).or_default() += 1;
            if let Some(id) = &known_as {
                if kind == "switch" {
                    *adj.entry(id.clone()).or_default() += 1;
                }
            }
            // Compare with the peer FortiOS reports for the port.
            if let (Some(p), Some(id)) = (sw_model.and_then(|s| s.ports.iter().find(|p| p.name == r.port)), &known_as) {
                if let Some(peer) = &p.peer_device {
                    if lookup(peer).map(|(_, i)| i) != Some(id.clone()) && norm(peer) != norm(id) {
                        rep.issues.push(LldpIssue {
                            severity: "high".into(),
                            switch: sw.clone(),
                            port: Some(r.port.clone()),
                            text: format!("{sw} {} should connect to {peer} (FortiLink) but LLDP sees {} ({}). Check the cabling.", r.port, r.device, id),
                        });
                    }
                }
            }
            if kind == "ap" {
                if let Some(ap) = snap.aps.iter().find(|a| Some(&a.name) == known_as.as_ref()) {
                    if let (Some(s), Some(p)) = (&ap.switch, &ap.switch_port) {
                        if norm(s) != norm(sw) || norm(p) != norm(&r.port) {
                            rep.issues.push(LldpIssue {
                                severity: "low".into(),
                                switch: sw.clone(),
                                port: Some(r.port.clone()),
                                text: format!("AP {} is seen by LLDP on {sw} {} but the AP reports {s} {p}.", ap.name, r.port),
                            });
                        }
                    }
                }
            }
            if kind == "unknown" {
                let cap = r.capability.to_ascii_uppercase();
                let looks_like_switch = cap.contains('B') && !cap.contains('W');
                let u = unknown.entry(r.device.clone()).or_insert_with(|| UnknownDevice {
                    name: r.device.clone(),
                    capability: r.capability.clone(),
                    looks_like_switch,
                    links: vec![],
                });
                u.links.push((sw.clone(), r.port.clone(), r.port_id.clone()));
            }
            rep.neighbors.push(Neighbor {
                switch: sw.clone(),
                port: r.port.clone(),
                device: r.device.clone(),
                remote_port: r.port_id.clone(),
                capability: r.capability.clone(),
                kind,
                known_as,
            });
        }
    }

    for u in unknown.values() {
        let at = u.links.iter().map(|(s, p, _)| format!("{s} {p}")).collect::<Vec<_>>().join(", ");
        rep.issues.push(LldpIssue {
            severity: if u.looks_like_switch { "high" } else { "info" }.into(),
            switch: u.links[0].0.clone(),
            port: Some(u.links[0].1.clone()),
            text: if u.looks_like_switch {
                format!("Unknown switch {} is connected at {at}. It is not managed by this FortiGate; an unmanaged switch can cause loops and bypasses NAC.", u.name)
            } else {
                format!("Unknown LLDP device {} ({}) at {at}.", u.name, if u.capability == "-" { "no capability" } else { &u.capability })
            },
        });
    }
    // Switches whose LLDP table we read but that have no neighbours at all.
    for (sw, rows) in tables {
        if rows.iter().all(|r| r.device == "-") && !adj.contains_key(sw) {
            rep.issues.push(LldpIssue {
                severity: "medium".into(),
                switch: sw.clone(),
                port: None,
                text: format!("{sw} has no LLDP neighbours. Its uplink should show the FortiGate or another FortiSwitch."),
            });
        }
    }
    rep.unknown = unknown.into_values().collect();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use forty_core::fortios::model::{Switch, SwitchPort};

    const OUT: &str = "Capability codes: R:Router, B:Bridge, T:Telephone, C:DOCSIS Cable Device\n  W:WLAN Access Point, P:Repeater, S:Station, O:Other\nMED type codes: Generic:Generic Endpoint (Class 1), Media:Media Endpoint (Class 2)\n\n  Portname  Status Device-name               TTL   Capability  MED-type   Port-ID\n  __________ ______ _________________________ ____  __________  ________   _______\n  port1      Up     -                         -     -           -          -\n  port2      Down   -                         -     -           -          -\n  port23     Up     S124EP3X17000001          120   BR          Network    port24\n  port24     Up     cisco-sw1                 120   BR          -          Gi1/0/1\n  port25     Up     FP231FTF2000001           120   BW          Network    eth0\n";

    #[test]
    fn parses_and_flags() {
        let rows = parse_summary(OUT);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[2].device, "S124EP3X17000001");
        assert_eq!(rows[3].port_id, "Gi1/0/1");
        let mut snap = Snapshot::default();
        snap.system.hostname = "FGT".into();
        snap.switches = vec![
            Switch { id: "S148".into(), serial: "S148FFTF20000001".into(), ports: vec![SwitchPort { name: "port23".into(), ..Default::default() }], ..Default::default() },
            Switch { id: "S124EP3X17000001".into(), serial: "S124EP3X17000001".into(), ..Default::default() },
        ];
        snap.aps = vec![forty_core::fortios::model::AccessPoint { serial: "FP231FTF2000001".into(), name: "AP1".into(), ..Default::default() }];
        let rep = analyse(&snap, &[("S148".into(), rows)]);
        assert_eq!(rep.unknown.len(), 1);
        assert!(rep.unknown[0].looks_like_switch);
        assert_eq!(rep.neighbors.iter().filter(|n| n.kind == "switch").count(), 1);
        assert_eq!(rep.neighbors.iter().filter(|n| n.kind == "ap").count(), 1);
        assert!(rep.issues.iter().any(|i| i.text.contains("Unknown switch cisco-sw1")));
    }
}
