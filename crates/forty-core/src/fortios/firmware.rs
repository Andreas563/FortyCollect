//! Firmware advice that works offline: known vulnerabilities, support dates
//! and what an upgrade would change for this configuration.
//!
//! The data comes from Fortinet's PSIRT advisories, release notes and life
//! cycle page. It is a snapshot from [`DATA_DATE`], not a live feed, and the
//! UI says so.

use serde::{Deserialize, Serialize};

use super::analysis::Severity;
use super::config::ConfigDoc;
use super::model::Snapshot;
use super::version::FosVersion;

/// When the tables below were last checked against Fortinet's pages.
pub const DATA_DATE: &str = "2026-12-22";

/// Newest release per train on [`DATA_DATE`].
const LATEST: &[FosVersion] = &[FosVersion::new(7, 4, 14), FosVersion::new(7, 6, 9), FosVersion::new(8, 0, 3)];

/// Train, end of engineering support, end of support.
const SUPPORT: &[(u16, u16, &str, &str)] = &[(7, 4, "2027-05-11", "2028-11-11"), (7, 6, "2028-07-25", "2030-01-25")];

/// Which configuration a vulnerability needs.
#[derive(Clone, Copy, PartialEq)]
enum Needs {
    Nothing,
    ForticloudSso,
    Ha,
    Ospf,
    Bgp,
}

struct Advisory {
    cve: &'static str,
    id: &'static str,
    title: &'static str,
    severity: Severity,
    exploited: bool,
    needs: Needs,
    /// First fixed release per train. A train that is not listed is not affected.
    fixed: &'static [FosVersion],
}

const fn v(a: u16, b: u16, c: u16) -> FosVersion {
    FosVersion::new(a, b, c)
}

const ADVISORIES: &[Advisory] = &[
    Advisory { cve: "CVE-2026-24858", id: "FG-IR-26-060", title: "Admin login bypass through FortiCloud SSO", severity: Severity::Critical, exploited: true, needs: Needs::ForticloudSso, fixed: &[v(7, 4, 11), v(7, 6, 6)] },
    Advisory { cve: "CVE-2025-59718", id: "FG-IR-25-647", title: "Admin login bypass with a forged FortiCloud SSO message", severity: Severity::Critical, exploited: true, needs: Needs::ForticloudSso, fixed: &[v(7, 4, 9), v(7, 6, 4)] },
    Advisory { cve: "CVE-2025-25249", id: "FG-IR-25-084", title: "Heap overflow that can run code", severity: Severity::Critical, exploited: true, needs: Needs::Nothing, fixed: &[v(7, 4, 9), v(7, 6, 4)] },
    Advisory { cve: "CVE-2025-61624", id: "FG-IR-26-122", title: "Path traversal by a signed-in administrator", severity: Severity::High, exploited: true, needs: Needs::Nothing, fixed: &[v(7, 4, 10), v(7, 6, 5)] },
    Advisory { cve: "CVE-2025-68686", id: "FG-IR-25-934", title: "Files left by an earlier attack (symbolic link) can stay readable", severity: Severity::High, exploited: true, needs: Needs::Nothing, fixed: &[v(7, 4, 7), v(7, 6, 2)] },
    Advisory { cve: "CVE-2026-126259", id: "FG-IR-26-273", title: "HA heartbeat traffic can be abused by a host on the HA network", severity: Severity::Critical, exploited: false, needs: Needs::Ha, fixed: &[v(7, 4, 13), v(7, 6, 8), v(8, 0, 1)] },
    Advisory { cve: "CVE-2026-126253", id: "FG-IR-26-267", title: "OSPF packets can be abused by a neighbour", severity: Severity::Critical, exploited: false, needs: Needs::Ospf, fixed: &[v(7, 4, 13), v(7, 6, 8), v(8, 0, 2)] },
    Advisory { cve: "CVE-2026-126254", id: "FG-IR-26-268", title: "BGP messages from an internal peer can stop routing", severity: Severity::Critical, exploited: false, needs: Needs::Bgp, fixed: &[v(7, 4, 13), v(7, 6, 8), v(8, 0, 2)] },
    Advisory { cve: "CVE-2026-126256", id: "FG-IR-26-270", title: "Out-of-bounds access in the kernel", severity: Severity::High, exploited: false, needs: Needs::Nothing, fixed: &[v(7, 4, 13), v(7, 6, 8), v(8, 0, 2)] },
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vulnerability {
    pub cve: String,
    pub advisory: String,
    pub title: String,
    pub severity: Severity,
    /// Known to be used in attacks (CISA KEV).
    pub exploited: bool,
    pub fixed_in: Option<String>,
    /// Whether the feature it needs is in use: true, false, or None when the
    /// configuration was not available.
    pub applies: Option<bool>,
    pub condition: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpgradeNote {
    /// The first release where this matters, e.g. "7.6.3".
    pub from: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FirmwareReport {
    pub data_date: String,
    pub version: Option<String>,
    pub latest_in_train: Option<String>,
    pub behind: bool,
    pub engineering_support_until: Option<String>,
    pub support_until: Option<String>,
    pub vulnerabilities: Vec<Vulnerability>,
    pub upgrade_notes: Vec<UpgradeNote>,
}

pub fn report(doc: Option<&ConfigDoc>, snap: &Snapshot) -> FirmwareReport {
    let ver = snap.system.version.as_deref().and_then(FosVersion::find);
    let mut r = FirmwareReport { data_date: DATA_DATE.into(), version: ver.map(|v| v.to_string()), ..Default::default() };
    let Some(ver) = ver else { return r };
    let same = |x: &&FosVersion| (x.major, x.minor) == (ver.major, ver.minor);
    if let Some(l) = LATEST.iter().find(same) {
        r.latest_in_train = Some(l.to_string());
        r.behind = ver < *l;
    }
    if let Some((_, _, eng, end)) = SUPPORT.iter().find(|s| (s.0, s.1) == (ver.major, ver.minor)) {
        r.engineering_support_until = Some(eng.to_string());
        r.support_until = Some(end.to_string());
    }
    for a in ADVISORIES {
        let Some(fix) = a.fixed.iter().find(same) else { continue };
        if ver >= *fix {
            continue;
        }
        let (applies, condition) = in_use(a.needs, doc, snap);
        r.vulnerabilities.push(Vulnerability {
            cve: a.cve.into(),
            advisory: a.id.into(),
            title: a.title.into(),
            severity: a.severity,
            exploited: a.exploited,
            fixed_in: Some(fix.to_string()),
            applies,
            condition: condition.into(),
        });
    }
    r.vulnerabilities.sort_by_key(|x| (x.applies == Some(false), !x.exploited, x.severity));
    if let Some(d) = doc {
        r.upgrade_notes = upgrade_notes(d, snap, ver);
    }
    r
}

fn in_use(n: Needs, doc: Option<&ConfigDoc>, snap: &Snapshot) -> (Option<bool>, &'static str) {
    let known = |b: bool| doc.map(|_| b);
    match n {
        Needs::Nothing => (Some(true), "All configurations"),
        Needs::ForticloudSso => (
            doc.map(|d| d.first("system global").is_some_and(|g| g.is("admin-forticloud-sso-login", "enable"))),
            "Only with FortiCloud SSO login for administrators (admin-forticloud-sso-login) enabled",
        ),
        Needs::Ha => (
            known(snap.ha.is_some() || doc.is_some_and(|d| d.first("system ha").is_some_and(|h| h.is("standalone-config-sync", "enable")))),
            "Only in an HA cluster or with standalone config sync",
        ),
        Needs::Ospf => (known(!snap.routing.ospf_areas.is_empty()), "Only with OSPF configured"),
        Needs::Bgp => (known(snap.routing.bgp_as.is_some()), "Only with BGP configured"),
    }
}

/// Models that lose agentless (web mode) VPN in 8.0, by config-version code.
const NO_AGENTLESS_80: &[&str] = &["40F", "50G", "60F", "61F", "70G", "90G", "91G"];

fn upgrade_notes(d: &ConfigDoc, s: &Snapshot, ver: FosVersion) -> Vec<UpgradeNote> {
    let mut out = vec![];
    let mut add = |from: FosVersion, severity: Severity, title: &str, detail: String| {
        // A change that is already in the running release is history.
        if ver < from {
            out.push(UpgradeNote { from: from.to_string(), severity, title: title.into(), detail });
        }
    };
    let ssl = d.find("vpn ssl settings").iter().any(|l| !l.section.is("status", "disable") && l.section.values("source-interface").is_some_and(|v| !v.is_empty()));
    let portals: Vec<&str> = d.rows("vpn ssl web portal").into_iter().filter(|(_, r)| r.is("tunnel-mode", "enable")).map(|(_, r)| r.key).collect();
    if ssl {
        add(
            v(7, 6, 3),
            Severity::High,
            "SSL VPN tunnel mode is removed",
            format!("SSL VPN is in use here{}. From 7.6.3 tunnel mode no longer exists and its settings are not carried over. Move FortiClient users to IPsec (IKEv2) before the upgrade.", if portals.is_empty() { String::new() } else { format!(" (tunnel portals: {})", portals.join(", ")) }),
        );
        let model = s.system.model.clone().unwrap_or_default();
        if NO_AGENTLESS_80.iter().any(|m| model.split('-').nth(1).is_some_and(|x| x.starts_with(m))) {
            add(v(8, 0, 0), Severity::High, "Web mode VPN is removed on this model", format!("{model} no longer has agentless VPN (formerly SSL VPN web mode) in 8.0. The settings are not carried over."));
        }
    }
    let ike1: Vec<&str> = s.vpns.iter().filter(|t| t.ike_version == 1).map(|t| t.name.as_str()).collect();
    if !ike1.is_empty() {
        add(v(8, 0, 0), Severity::Medium, "IKEv1 is treated as insecure", format!("{} still use IKEv1. The upgrade keeps them, but new tunnels default to IKEv2, so tunnels created later must match the remote side.", ike1.join(", ")));
    }
    if !s.vpns.is_empty() {
        add(v(8, 0, 0), Severity::Low, "New IPsec defaults", "New tunnels no longer propose SHA-1 and use DH groups 20 and 21 instead of 14 and 5. The default tunnel MTU drops from 1420 to 1402 on many models. Check scripts and templates that rely on defaults.".into());
    }
    let hairpin = d.find("system global").iter().any(|l| !l.section.is("allow-traffic-redirect", "disable"));
    if hairpin && s.interfaces.iter().any(|i| i.role == "lan") {
        add(v(7, 6, 5), Severity::Medium, "Hairpin traffic needs a policy", "Traffic that enters and leaves on the same interface was allowed without a policy (allow-traffic-redirect). The upgrade turns that off. If a router behind the FortiGate relies on it, create a policy first.".into());
    }
    let old_aps: Vec<String> = s.aps.iter().filter(|a| ap_dropped_in_80(&a.serial)).map(|a| format!("{} ({})", a.name, a.model)).collect();
    if !old_aps.is_empty() {
        add(v(8, 0, 0), Severity::High, "Some access points are no longer supported", format!("The 8.0 controller drops FortiAP-C, FortiAP-U E-series and most FortiAP-W2 E-series: {}. Replace them before the upgrade.", old_aps.join(", ")));
    }
    if d.rows("firewall policy").iter().any(|(_, r)| r.get("internet-service-name").is_some() || r.get("internet-service-src-name").is_some()) {
        add(v(8, 0, 0), Severity::Medium, "Internet Service Database updates are off by default", "Policies here use Internet Service objects. In 8.0 `config system fortiguard / set update-ffdb` defaults to disable, so check it after the upgrade or the addresses go stale.".into());
    }
    let small = s.system.model.as_deref().and_then(|m| m.split('-').nth(1)).is_some_and(|m| ["40F", "50G", "60F"].iter().any(|x| m.starts_with(x)));
    if small && d.rows("firewall policy").iter().any(|(_, r)| r.is("inspection-mode", "proxy")) {
        add(v(7, 4, 4), Severity::Medium, "Proxy inspection on small models", "Some policies use proxy inspection. FortiGates with 2 GB of memory lose most proxy features. Check with `diagnose hardware sysinfo conserve`: a total below 2000 MB means the model is affected.".into());
    }
    if d.first("system global").is_some_and(|g| g.is("private-data-encryption", "enable")) {
        add(v(7, 6, 1), Severity::High, "Private data encryption changes its key", "The key becomes a random one made by the FortiGate instead of the one you typed. Take a backup before the upgrade and check that FortiManager is on a release that supports it.".into());
    }
    out.sort_by_key(|n| (n.severity, n.from.clone()));
    out
}

/// FortiAP-C, FortiAP-U E-series and FortiAP-W2 E-series, except 221E, 223E,
/// 421E and 423E. Serial numbers start with the model: `FP221E…`, `PU431E…`.
fn ap_dropped_in_80(serial: &str) -> bool {
    let e_series = |m: &str| m.len() >= 4 && m[..3].chars().all(|c| c.is_ascii_digit()) && m.as_bytes()[3] == b'E';
    if let Some(m) = serial.strip_prefix("PU") {
        return e_series(m);
    }
    if let Some(m) = serial.strip_prefix("FP") {
        if m.starts_with('C') {
            return true;
        }
        return e_series(m) && !["221E", "223E", "421E", "423E"].contains(&&m[..4]);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fortios::config::parse;

    fn rep(version: &str, conf: &str) -> FirmwareReport {
        let d = parse(&format!("#config-version=FGT60F-{version}-FW-build1-1:opmode=0\n{conf}")).unwrap();
        report(Some(&d), &Snapshot::from_config(&d, "t"))
    }

    #[test]
    fn matches_versions_to_advisories() {
        let sso = "config system global\n    set admin-forticloud-sso-login enable\nend\n";
        let r = rep("7.4.8", sso);
        let find = |r: &FirmwareReport, c: &str| r.vulnerabilities.iter().find(|x| x.cve == c).cloned();
        let x = find(&r, "CVE-2026-24858").unwrap();
        assert_eq!((x.applies, x.fixed_in.as_deref()), (Some(true), Some("7.4.11")));
        assert!(r.behind && r.latest_in_train.as_deref() == Some("7.4.14"));
        let r = rep("7.4.8", "config system global\nend\n");
        assert_eq!(find(&r, "CVE-2026-24858").unwrap().applies, Some(false));
        assert!(rep("7.4.14", sso).vulnerabilities.is_empty());
        assert!(rep("8.0.3", sso).vulnerabilities.is_empty());
        // 8.0.1 fixes the HA issue but not the kernel one.
        let r = rep("8.0.1", "config system ha\n    set mode a-p\nend\n");
        assert!(find(&r, "CVE-2026-126259").is_none() && find(&r, "CVE-2026-126256").is_some());
    }

    #[test]
    fn upgrade_notes_follow_the_config() {
        let conf = "config vpn ssl settings\n    set source-interface \"wan1\"\nend\nconfig wireless-controller wtp\n    edit \"FP431E0000000001\"\n    next\n    edit \"FP221E0000000001\"\n    next\nend\nconfig vpn ipsec phase1-interface\n    edit \"old\"\n    next\nend\n";
        let r = rep("7.4.14", conf);
        let t: Vec<&str> = r.upgrade_notes.iter().map(|n| n.title.as_str()).collect();
        assert!(t.contains(&"SSL VPN tunnel mode is removed"), "{t:?}");
        assert!(t.contains(&"Web mode VPN is removed on this model"), "{t:?}");
        assert!(t.contains(&"IKEv1 is treated as insecure"));
        let ap = r.upgrade_notes.iter().find(|n| n.title.contains("access points")).unwrap();
        assert!(ap.detail.contains("431E") && !ap.detail.contains("221E"));
        // Already past those releases: nothing to warn about.
        assert!(rep("8.0.3", conf).upgrade_notes.is_empty());
    }
}
