//! Best-practice, security and cleanup checks.
//!
//! Each finding explains what was found, why it matters and, where a safe and
//! mechanical fix exists, the exact CLI to apply it. Fixes are never applied
//! here: the UI stages them through the read-only guard, so they appear in the
//! confirmation pop-up like any other write.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::config::{ConfigDoc, Item, Section};
use super::firmware::{self, FirmwareReport};
use super::model::{Policy, Snapshot};
use super::version::FosVersion;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub evidence: Vec<String>,
    /// CLI lines that fix the issue, if a safe mechanical fix exists.
    pub fix: Option<Vec<String>>,
    /// Extra caution shown next to the fix.
    pub fix_warning: Option<String>,
    /// Title and detail without the names of anything on the FortiGate.
    #[serde(skip)]
    pub general: (String, String),
}

/// A name in a title or detail, and what to say instead where names are left
/// out. [`Ctx::add`] splits the two.
fn named(name: impl std::fmt::Display, instead: &str) -> String {
    let name: String = name.to_string().chars().filter(|c| !MARKS.contains(c)).collect();
    format!("{}{name}{}{instead}{}", MARKS[0], MARKS[1], MARKS[2])
}

/// Control characters, which FortiOS names can't hold.
const MARKS: [char; 3] = ['\u{1}', '\u{2}', '\u{3}'];

/// The text with names, and without.
fn split_names(s: &str) -> (String, String) {
    let (mut full, mut general) = (String::new(), String::new());
    let mut part = 0;
    for c in s.chars() {
        match MARKS.iter().position(|m| *m == c) {
            Some(i) => part = (i + 1) % 3,
            None => {
                if part != 2 {
                    full.push(c);
                }
                if part != 1 {
                    general.push(c);
                }
            }
        }
    }
    // The replacement can be the first word.
    let mut g = general.chars();
    let general = g.next().map(|c| c.to_uppercase().chain(g).collect()).unwrap_or_default();
    (full, general)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub score: u32,
    pub counts: HashMap<Severity, usize>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub firmware: FirmwareReport,
}

struct Ctx<'a> {
    out: Vec<Finding>,
    snap: &'a Snapshot,
}

impl Ctx<'_> {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        id: &str,
        sev: Severity,
        cat: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
        evidence: Vec<String>,
        fix: Option<Vec<String>>,
        fix_warning: Option<&str>,
    ) {
        let (title, general_title) = split_names(&title.into());
        let (detail, general_detail) = split_names(&detail.into());
        self.out.push(Finding {
            id: id.into(),
            severity: sev,
            category: cat.into(),
            title,
            detail,
            evidence,
            fix,
            fix_warning: fix_warning.map(str::to_string),
            general: (general_title, general_detail),
        });
    }
}

fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Interfaces that face the internet: role wan, SD-WAN members, or named wan*.
pub fn wan_interfaces(s: &Snapshot) -> HashSet<String> {
    let mut w: HashSet<String> = s
        .interfaces
        .iter()
        .filter(|i| i.role == "wan" || i.name.starts_with("wan"))
        .map(|i| i.name.clone())
        .collect();
    if let Some(sd) = &s.sdwan {
        w.extend(sd.members.iter().cloned());
    }
    w
}

fn is_all(v: &[String]) -> bool {
    v.iter().any(|x| x == "all" || x == "ALL" || x == "any")
}

pub fn analyze(doc: Option<&ConfigDoc>, snap: &Snapshot) -> Report {
    let mut c = Ctx { out: Vec::new(), snap };
    admin_checks(&mut c, doc);
    policy_checks(&mut c);
    if let Some(d) = doc {
        unused_objects(&mut c, d);
        system_checks(&mut c, d);
    }
    ha_checks(&mut c);
    wireless_checks(&mut c);
    vpn_checks(&mut c);
    switch_checks(&mut c);
    live_checks(&mut c);
    let firmware = firmware::report(doc, snap);
    firmware_checks(&mut c, &firmware);

    let mut findings = c.out;
    if snap.system.vdom_mode {
        for f in &mut findings {
            f.fix = f.fix.take().map(in_global);
        }
    }
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.category.cmp(&b.category)));
    let mut counts = HashMap::new();
    for f in &findings {
        *counts.entry(f.severity).or_insert(0) += 1;
    }
    // Diminishing penalty so a big config with many small issues still gets
    // a meaningful score: 100 / (1 + weighted / 50).
    let weighted: f64 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::Critical => 15.0,
            Severity::High => 5.0,
            Severity::Medium => 2.0,
            Severity::Low => 0.5,
            Severity::Info => 0.0,
        })
        .sum();
    let score = (100.0 / (1.0 + weighted / 50.0)).round() as u32;
    Report { score, counts, findings, firmware }
}

/// With VDOMs enabled, system settings live under `config global`. Fixes for
/// VDOM objects already carry their own `config vdom` lines.
fn in_global(fix: Vec<String>) -> Vec<String> {
    const VDOM_SCOPED: &[&str] = &["config vdom", "config global", "config system settings", "config system sdwan", "config system zone"];
    let first = fix.first().map(String::as_str).unwrap_or("");
    if !first.starts_with("config system ") || VDOM_SCOPED.iter().any(|p| first.starts_with(p)) {
        return fix;
    }
    wrap("config global", None, fix)
}

fn in_vdom(vdom: Option<&str>, fix: Vec<String>) -> Vec<String> {
    match vdom {
        Some(v) => wrap("config vdom", Some(format!("    edit {}", q(v))), fix),
        None => fix,
    }
}

fn wrap(open: &str, edit: Option<String>, fix: Vec<String>) -> Vec<String> {
    let pad = if edit.is_some() { "        " } else { "    " };
    let mut out = vec![open.to_string()];
    let has_edit = edit.is_some();
    out.extend(edit);
    out.extend(fix.into_iter().map(|l| format!("{pad}{l}")));
    if has_edit {
        out.push("    next".into());
    }
    out.push("end".into());
    out
}

// ----- Firmware ---------------------------------------------------------------

fn firmware_checks(c: &mut Ctx, f: &FirmwareReport) {
    let ver = f.version.clone().unwrap_or_default();
    let hit: Vec<_> = f.vulnerabilities.iter().filter(|v| v.applies != Some(false)).collect();
    if let Some(worst) = hit.iter().map(|v| if v.exploited { Severity::Critical } else { v.severity }).min() {
        let fixed = f.latest_in_train.clone().unwrap_or_default();
        c.add(
            "firmware-vulnerable",
            worst,
            "Firmware",
            format!("FortiOS {ver} has {} known vulnerabilit{} that can affect this FortiGate", hit.len(), if hit.len() == 1 { "y" } else { "ies" }),
            format!("Upgrade within the same train, to {fixed} or later. See Firmware for each advisory. Checked against Fortinet's advisories as of {}.", f.data_date),
            hit.iter().map(|v| format!("{} {}{}", v.cve, v.title, if v.exploited { " (used in attacks)" } else { "" })).collect(),
            None,
            None,
        );
    } else if f.behind {
        c.add(
            "firmware-behind",
            Severity::Low,
            "Firmware",
            format!("FortiOS {ver} is not the newest in its train ({} is)", f.latest_in_train.as_deref().unwrap_or("")),
            "Patch releases in the same train bring fixes with little risk. Read the release notes and plan the upgrade.",
            vec![],
            None,
            None,
        );
    }
    if FosVersion::find(&ver).is_some_and(|v| !v.at_least(7, 4)) {
        c.add(
            "firmware-eos",
            Severity::High,
            "Firmware",
            format!("FortiOS {ver} is no longer supported"),
            "Releases before 7.4 no longer get security fixes. Follow Fortinet's upgrade path to a supported release.",
            vec![],
            None,
            None,
        );
    }
}

// ----- Switching --------------------------------------------------------------

fn switch_checks(c: &mut Ctx) {
    let s = c.snap;
    for w in &s.switches {
        // Ports that carry one VLAN to an end device. Trunks and links to
        // other switches must not get these protections.
        let open: Vec<&str> = w
            .ports
            .iter()
            .filter(|p| p.admin_up && p.native_vlan.is_some() && !p.allowed_vlans_all && p.allowed_vlans.is_empty() && p.peer_device.is_none() && !p.peer_is_fortigate)
            .filter(|p| !p.loop_guard && !p.bpdu_guard)
            .map(|p| p.name.as_str())
            .collect();
        if open.is_empty() {
            continue;
        }
        let mut fix = vec!["config switch-controller managed-switch".to_string(), format!("    edit {}", q(&w.id)), "        config ports".into()];
        for p in &open {
            fix.extend([format!("            edit {}", q(p)), "                set loop-guard enabled".into(), "            next".into()]);
        }
        fix.extend(["        end".into(), "    next".into(), "end".into()]);
        c.add(
            &format!("switch-loop-{}", w.id),
            Severity::Low,
            "Switching",
            format!("{} access port(s) on {} have no loop protection", open.len(), named(&w.id, "a switch")),
            "A cable plugged in twice, or a small unmanaged switch, can loop the whole VLAN. Loop guard shuts only the port that loops. BPDU guard also stops foreign switches.",
            open.iter().map(|p| p.to_string()).collect(),
            Some(in_vdom(w.vdom.as_deref(), fix)),
            Some("Check that no other managed switch is behind these ports."),
        );
    }
    let vlans: Vec<&super::model::Interface> = s
        .interfaces
        .iter()
        .filter(|i| i.ip.is_some() && !i.dhcp_snooping && s.names.switch_vlans.iter().any(|v| v.name == i.name))
        // Management VLANs FortiLink creates by itself.
        .filter(|i| !["nac_segment", "quarantine", "rspan", "voice", "video", "onboarding"].iter().any(|x| i.name.starts_with(x)))
        .collect();
    if !vlans.is_empty() {
        let mut fix = vec!["config system interface".to_string()];
        for i in &vlans {
            fix.extend([format!("    edit {}", q(&i.name)), "        set switch-controller-dhcp-snooping enable".into(), "    next".into()]);
        }
        fix.push("end".into());
        c.add(
            "switch-dhcp-snooping",
            Severity::Low,
            "Switching",
            format!("{} FortiSwitch VLAN(s) without DHCP snooping", vlans.len()),
            "Any device can answer DHCP requests and take over the traffic of others. With DHCP snooping only trusted ports may answer.",
            vlans.iter().map(|i| i.name.clone()).collect(),
            Some(fix),
            Some("If a DHCP server sits behind a FortiSwitch port, set that port to `dhcp-snooping trusted` first, or clients stop getting addresses."),
        );
    }
}

// ----- Administrative access ------------------------------------------------

/// Interfaces where a local-in policy denies traffic (deny is the default
/// action) or uses a negated source, destination or service. "any" covers all.
fn local_in_covered(doc: Option<&ConfigDoc>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(d) = doc else { return out };
    for path in ["firewall local-in-policy", "firewall local-in-policy6"] {
        for (_, r) in d.rows(path) {
            if r.is("status", "disable") {
                continue;
            }
            let deny = !r.is("action", "accept");
            let negate = ["srcaddr-negate", "dstaddr-negate", "service-negate"].iter().any(|k| r.is(k, "enable"));
            if deny || negate {
                out.extend(r.values("intf").iter().cloned());
            }
        }
    }
    out
}

fn admin_checks(c: &mut Ctx, doc: Option<&ConfigDoc>) {
    let s = c.snap;
    let wan = wan_interfaces(s);
    // HTTP management is redirected to HTTPS unless admin-https-redirect is
    // explicitly disabled, so a plain "http" in allowaccess is not cleartext.
    let https_redirect = doc
        .and_then(|d| d.first("system global"))
        .map(|g| !g.is("admin-https-redirect", "disable"))
        .unwrap_or(true);
    let covered = local_in_covered(doc);
    let is_covered = |name: &str| covered.iter().any(|c| c == "any" || c == name);

    for i in &s.interfaces {
        let aa: Vec<&str> = i.allowaccess.iter().map(String::as_str).collect();
        let insecure: Vec<&str> = aa
            .iter()
            .copied()
            .filter(|a| *a == "telnet" || (*a == "http" && !https_redirect && !is_covered(&i.name)))
            .collect();
        // A deny or negated local-in policy on the interface already restricts
        // who can reach management, so don't flag it as exposed.
        let on_wan = wan.contains(&i.name) && !is_covered(&i.name);
        let mgmt_on_wan: Vec<&str> = if on_wan {
            aa.iter()
                .copied()
                .filter(|a| matches!(*a, "https" | "ssh" | "telnet" | "snmp") || (*a == "http" && !https_redirect))
                .collect()
        } else {
            vec![]
        };

        if !mgmt_on_wan.is_empty() {
            let keep: Vec<&str> = aa.iter().copied().filter(|a| !mgmt_on_wan.contains(a) && *a != "http").collect();
            c.add(
                &format!("admin-wan-{}", i.name),
                if mgmt_on_wan.iter().any(|a| matches!(*a, "http" | "telnet")) { Severity::Critical } else { Severity::High },
                "Admin access",
                format!("Management allowed on {}", named(format!("internet-facing interface {}", i.name), "an internet-facing interface")),
                "Admin services on a WAN interface are exposed to the whole internet and are a common target for exploits and brute force. Manage through a VPN, a dedicated management interface, or restrict with trusted hosts and a local-in policy.",
                vec![format!("{} ({}) allowaccess: {}", i.name, i.ip.as_deref().unwrap_or("no IP"), aa.join(" "))],
                Some(set_allowaccess(&i.name, &keep)),
                Some("Make sure you can still reach the FortiGate another way (VPN or internal interface) before removing management from WAN."),
            );
        } else if !insecure.is_empty() {
            let keep: Vec<&str> = aa.iter().copied().filter(|a| !insecure.contains(a)).collect();
            c.add(
                &format!("admin-cleartext-{}", i.name),
                Severity::Medium,
                "Admin access",
                format!("Unencrypted management ({}) on {}", insecure.join(", "), named(&i.name, "an interface")),
                "HTTP and Telnet send admin credentials in clear text. Use HTTPS and SSH only.",
                vec![format!("{} allowaccess: {}", i.name, aa.join(" "))],
                Some(set_allowaccess(&i.name, &keep)),
                None,
            );
        }
    }

    if s.system.admin_timeout_min > 15 {
        c.add(
            "admin-timeout",
            Severity::Low,
            "Admin access",
            format!("Admin idle timeout is {} minutes", s.system.admin_timeout_min),
            "Long idle timeouts leave unattended admin sessions open. 10 to 15 minutes is a common baseline.",
            vec![format!("system global admintimeout {}", s.system.admin_timeout_min)],
            Some(vec!["config system global".into(), "    set admintimeout 15".into(), "end".into()]),
            None,
        );
    }

    for a in &s.admins {
        // Trusted hosts are intentionally not checked (user preference).
        if a.api {
            continue;
        }
        if a.remote {
            continue;
        }
        if !a.two_factor {
            c.add(
                &format!("admin-2fa-{}", a.name),
                Severity::Medium,
                "Admin access",
                format!("{} has no two-factor authentication", named(format!("Local admin {}", a.name), "a local admin")),
                "Enable FortiToken or email/SMS two-factor authentication, or move admins to remote authentication with MFA.",
                vec![format!("system admin {}", a.name)],
                None,
                None,
            );
        }
        if a.name == "admin" {
            c.add(
                "admin-default-name",
                Severity::Low,
                "Admin access",
                "The default account name \"admin\" is in use",
                "Automated attacks try \"admin\" first. Create named accounts and remove or rename the default one.",
                vec![],
                None,
                None,
            );
        }
    }

    if let Some(g) = doc.and_then(|d| d.first("system global")) {
        if g.is("admin-forticloud-sso-login", "enable") {
            c.add(
                "admin-forticloud-sso",
                Severity::Medium,
                "Admin access",
                "Administrators can sign in with FortiCloud SSO",
                "Two login bypasses in this feature were used in attacks (CVE-2025-59718 and CVE-2026-24858). It is switched on when a FortiGate is registered in the GUI. Turn it off unless you use it.",
                vec!["system global admin-forticloud-sso-login enable".into()],
                Some(vec!["config system global".into(), "    set admin-forticloud-sso-login disable".into(), "end".into()]),
                Some("Make sure you have another admin login that works."),
            );
        }
        if g.is("strong-crypto", "disable") {
            c.add(
                "strong-crypto",
                Severity::High,
                "System",
                "Strong crypto is disabled",
                "Weak ciphers are allowed for HTTPS and SSH management and for other services.",
                vec!["system global strong-crypto disable".into()],
                Some(vec!["config system global".into(), "    set strong-crypto enable".into(), "end".into()]),
                None,
            );
        }
        if let Some(v) = g.values("admin-https-ssl-versions") {
            if v.iter().any(|x| x == "tlsv1-0" || x == "tlsv1-1") {
                c.add(
                    "admin-tls-old",
                    Severity::Medium,
                    "System",
                    "Admin GUI allows TLS 1.0/1.1",
                    "Use TLS 1.2 and 1.3 only.",
                    vec![format!("admin-https-ssl-versions {}", v.join(" "))],
                    Some(vec!["config system global".into(), "    set admin-https-ssl-versions tlsv1-2 tlsv1-3".into(), "end".into()]),
                    None,
                );
            }
        }
    }
}

fn set_allowaccess(intf: &str, keep: &[&str]) -> Vec<String> {
    let mut v = vec!["config system interface".to_string(), format!("    edit {}", q(intf))];
    if keep.is_empty() {
        v.push("        unset allowaccess".into());
    } else {
        v.push(format!("        set allowaccess {}", keep.join(" ")));
    }
    v.push("    next".into());
    v.push("end".into());
    v
}

// ----- Firewall policies ----------------------------------------------------

fn in_vdom_named(vdom: Option<&str>) -> String {
    vdom.map(|v| named(format!(" in VDOM {v}"), "")).unwrap_or_default()
}

fn suffix(vdom: Option<&str>) -> String {
    vdom.map(|v| format!("-{v}")).unwrap_or_default()
}

fn policy_checks(c: &mut Ctx) {
    let s = c.snap;
    let wan = wan_interfaces(s);
    let wanish = |v: &[String]| v.iter().any(|i| wan.contains(i) || i == "virtual-wan-link" || i.to_lowercase().contains("wan"));

    // One finding per VDOM, because policy ids repeat between them.
    let mut disabled: Vec<(Option<&str>, Vec<&Policy>)> = vec![];
    for p in s.policies.iter().filter(|p| !p.enabled) {
        match disabled.iter_mut().find(|(v, _)| *v == p.vdom.as_deref()) {
            Some((_, l)) => l.push(p),
            None => disabled.push((p.vdom.as_deref(), vec![p])),
        }
    }
    for (vdom, list) in disabled {
        let mut fix = vec!["config firewall policy".to_string()];
        fix.extend(list.iter().map(|p| format!("    delete {}", p.id)));
        fix.push("end".into());
        c.add(
            &format!("policy-disabled{}", suffix(vdom)),
            Severity::Info,
            "Cleanup",
            format!("{} disabled firewall polic{}{}", list.len(), if list.len() == 1 { "y" } else { "ies" }, in_vdom_named(vdom)),
            "Disabled policies add clutter and can be re-enabled by mistake. Delete them if they are no longer needed.",
            list.iter().map(|p| format!("#{} {}", p.id, p.name)).collect(),
            Some(in_vdom(vdom, fix)),
            Some("Check with the customer before deleting; some disabled policies are kept on purpose."),
        );
    }

    for p in s.policies.iter().filter(|p| p.enabled && p.action == "accept") {
        let vd = suffix(p.vdom.as_deref());
        let label = format!("#{} {}{}", p.id, if p.name.is_empty() { "(no name)" } else { &p.name }, p.vdom.as_ref().map(|v| format!(" [{v}]")).unwrap_or_default());
        if is_all(&p.srcaddr) && is_all(&p.dstaddr) && is_all(&p.service) && !p.internet_service && !p.negated {
            c.add(
                &format!("policy-anyany-{}{vd}", p.id),
                if p.users.is_empty() { Severity::High } else { Severity::Medium },
                "Firewall policy",
                format!("{} allows all sources, destinations and services", named(format!("Policy {label}"), "a policy")),
                "Any/any/ALL accept rules defeat segmentation. Narrow the addresses and services to what is actually needed. Use the session view and policy hit counts to see real traffic.",
                vec![format!("{} → {} : {} → {} [{}]", p.srcintf.join(","), p.dstintf.join(","), p.srcaddr.join(","), p.dstaddr.join(","), p.service.join(","))],
                None,
                None,
            );
        }
        if p.logtraffic == "disable" {
            c.add(
                &format!("policy-nolog-{}{vd}", p.id),
                Severity::Medium,
                "Logging",
                format!("{} does not log traffic", named(format!("Policy {label}"), "a policy")),
                "Without traffic logs you can't troubleshoot or investigate incidents on this rule.",
                vec!["logtraffic disable".to_string()],
                Some(in_vdom(
                    p.vdom.as_deref(),
                    vec!["config firewall policy".into(), format!("    edit {}", p.id), "        set logtraffic all".into(), "    next".into(), "end".into()],
                )),
                None,
            );
        }
        if wanish(&p.dstintf) && !p.utm && !wanish(&p.srcintf) {
            c.add(
                &format!("policy-noutm-{}{vd}", p.id),
                Severity::Low,
                "Firewall policy",
                format!("{} has no security profiles", named(format!("Internet policy {label}"), "a policy to the internet")),
                "Outbound internet access without AV, web filter, DNS filter or IPS leaves users unprotected.",
                vec![format!("{} → {}", p.srcintf.join(","), p.dstintf.join(","))],
                None,
                None,
            );
        }
    }

    // Shadowed policies: a later rule that can never match because an earlier
    // enabled rule in the same VDOM covers all of its traffic.
    let vips: HashSet<(&str, Option<&str>)> = s.names.vips.iter().map(|v| (v.name.as_str(), v.vdom.as_deref())).collect();
    // An empty list means the policy matches on something else, such as an
    // Internet Service, so it is not covered by a list of addresses.
    let covers = |a: &[String], b: &[String]| is_all(a) || (!b.is_empty() && b.iter().all(|x| a.contains(x)));
    // Earlier policies per VDOM that could cover a later one.
    let mut above: HashMap<Option<&str>, Vec<&Policy>> = HashMap::new();
    for later in s.policies.iter().filter(|p| p.enabled && !p.negated) {
        let list = above.entry(later.vdom.as_deref()).or_default();
        // "all" as destination does not match traffic to a virtual IP.
        let vip: Vec<&String> = later.dstaddr.iter().filter(|x| vips.contains(&(x.as_str(), later.vdom.as_deref()))).collect();
        let found = list.iter().find(|earlier| {
            covers(&earlier.srcaddr, &later.srcaddr)
                && covers(&earlier.dstaddr, &later.dstaddr)
                && covers(&earlier.service, &later.service)
                && covers(&earlier.srcintf, &later.srcintf)
                && covers(&earlier.dstintf, &later.dstintf)
                && vip.iter().all(|x| earlier.dstaddr.contains(x))
        });
        match found {
            Some(earlier) => {
                c.add(
                    &format!("policy-shadow-{}{}", later.id, suffix(later.vdom.as_deref())),
                    Severity::Medium,
                    "Firewall policy",
                    named(format!("Policy #{} is shadowed by #{}", later.id, earlier.id), "a policy is shadowed by an earlier one"),
                    format!(
                        "{} Move it up, merge the two, or delete it.",
                        named(
                            format!("Policy #{} ({}) sits above #{} ({}) and matches all of its traffic, so #{} never matches.", earlier.id, earlier.name, later.id, later.name, later.id),
                            "The earlier policy matches all of its traffic, so the later one never matches.",
                        )
                    ),
                    vec![
                        format!("#{} {} {} → {}", earlier.id, earlier.action, earlier.srcaddr.join(","), earlier.dstaddr.join(",")),
                        format!("#{} {} {} → {}", later.id, later.action, later.srcaddr.join(","), later.dstaddr.join(",")),
                    ],
                    None,
                    None,
                );
            }
            // A shadowed policy adds nothing to what is already covered.
            None if later.users.is_empty() && !later.internet_service && later.schedule == "always" => list.push(later),
            None => {}
        }
    }

    if s.live.is_some() {
        let unused: Vec<&Policy> = s.policies.iter().filter(|p| p.enabled && p.hit_count == Some(0)).collect();
        if !unused.is_empty() {
            let up = s.live.as_ref().and_then(|l| l.uptime_s).map(|u| u / 86_400);
            c.add(
                "policy-zero-hits",
                Severity::Low,
                "Cleanup",
                format!("{} enabled polic{} zero hits", unused.len(), if unused.len() == 1 { "y has" } else { "ies have" }),
                match up {
                    Some(d) => format!("Hit counters start over at a reboot, and this FortiGate has been up for {d} day(s). Policies that never match are candidates for removal{}.", if d < 30 { ", but wait until it has been up for at least a month" } else { "" }),
                    None => "Hit counters start over at a reboot, so check the uptime first. Policies that never match are candidates for removal.".to_string(),
                },
                unused.iter().map(|p| format!("#{} {}", p.id, p.name)).collect(),
                None,
                None,
            );
        }
    }
}

// ----- Unused objects ---------------------------------------------------------

const BUILTIN: &[&str] = &[
    "all", "none", "FABRIC_DEVICE", "FIREWALL_AUTH_PORTAL_ADDRESS", "SSLVPN_TUNNEL_ADDR1", "login.microsoftonline.com",
    "login.microsoft.com", "login.windows.net", "gmail.com", "wildcard.google.com", "wildcard.dropbox.com",
    "FCTEMS_ALL_FORTICLOUD_SERVERS", "G Suite", "Microsoft Office 365", "EMS_ALL_UNKNOWN_CLIENTS", "EMS_ALL_UNMANAGEABLE_CLIENTS",
    "ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP", "ALL_ICMP6", "GRE", "AH", "ESP", "AOL", "BGP", "DHCP", "DNS", "FINGER", "FTP", "FTP_GET",
    "FTP_PUT", "GOPHER", "H323", "HTTP", "HTTPS", "IKE", "IMAP", "IMAPS", "Internet-Locator-Service", "IRC", "L2TP", "LDAP", "NetMeeting",
    "NFS", "NNTP", "NTP", "OSPF", "PC-Anywhere", "PING", "TIMESTAMP", "INFO_REQUEST", "INFO_ADDRESS", "ONC-RPC", "DCE-RPC", "POP3", "POP3S",
    "PPTP", "QUAKE", "RAUDIO", "REXEC", "RIP", "RLOGIN", "RSH", "SCCP", "SIP", "SIP-MSNmessenger", "SAMBA", "SMTP", "SMTPS", "SNMP", "SSH",
    "SYSLOG", "TALK", "TELNET", "TFTP", "MGCP", "UUCP", "VDOLIVE", "WAIS", "WINFRAME", "X-WINDOWS", "PING6", "MS-SQL", "MYSQL", "RDP",
    "VNC", "DHCP6", "SQUID", "SOCKS", "WINS", "KERBEROS", "LDAP_UDP", "SMB", "NONE", "webproxy", "Email Access", "Web Access",
    "Windows AD", "Exchange Server", "always", "default", "Microsoft-Teams", "SSLVPN_TUNNEL_IPv6_ADDR1",
];

fn collect_refs(sec: &Section, refs: &mut HashMap<String, usize>) {
    for i in &sec.items {
        match i {
            Item::Set { values, .. } => {
                for v in values {
                    *refs.entry(v.clone()).or_insert(0) += 1;
                }
            }
            Item::Config { body, .. } | Item::Edit { body, .. } => collect_refs(body, refs),
            Item::Unset { .. } => {}
        }
    }
}

fn unused_objects(c: &mut Ctx, doc: &ConfigDoc) {
    let mut refs = HashMap::new();
    collect_refs(&doc.root, &mut refs);
    let builtin: HashSet<&str> = BUILTIN.iter().copied().collect();

    // Groups first so a single fix can delete a group and then its members.
    let tables = [
        ("firewall addrgrp", "address groups"),
        ("firewall address", "addresses"),
        ("firewall service group", "service groups"),
        ("firewall service custom", "custom services"),
        ("firewall vipgrp", "VIP groups"),
        ("firewall vip", "virtual IPs"),
        ("firewall ippool", "IP pools"),
        ("firewall schedule recurring", "recurring schedules"),
        ("firewall schedule onetime", "one-time schedules"),
    ];
    for (path, label) in tables {
        for loc in doc.find(path) {
            let unused: Vec<&str> = loc
                .section
                .rows()
                .map(|r| r.key)
                .filter(|k| !builtin.contains(k) && refs.get(*k).copied().unwrap_or(0) == 0)
                // Built-in Microsoft/Google FQDN objects and EMS tags.
                .filter(|k| !k.starts_with("EMS") && !k.starts_with("FCTEMS"))
                .collect();
            if unused.is_empty() {
                continue;
            }
            let mut fix = Vec::new();
            if let Some(v) = loc.vdom {
                fix.push("config vdom".to_string());
                fix.push(format!("edit {}", q(v)));
            }
            fix.push(format!("config {path}"));
            for k in &unused {
                fix.push(format!("    delete {}", q(k)));
            }
            fix.push("end".into());
            if loc.vdom.is_some() {
                fix.push("end".into());
            }
            c.add(
                &format!("unused-{}-{}", path.replace(' ', "-"), loc.vdom.unwrap_or("global")),
                Severity::Info,
                "Cleanup",
                format!("{} unused {}{}", unused.len(), label, in_vdom_named(loc.vdom)),
                "These objects are not referenced anywhere in the configuration. Removing them makes the config easier to read and audit.",
                unused.iter().map(|s| s.to_string()).collect(),
                Some(fix),
                Some("Objects used only by FortiManager or external automation may look unused here."),
            );
        }
    }
}

// ----- System ---------------------------------------------------------------------

fn system_checks(c: &mut Ctx, doc: &ConfigDoc) {
    let has = |path: &str| doc.first(path).is_some_and(|s| s.is("status", "enable"));
    let remote_log = has("log fortianalyzer setting")
        || has("log fortianalyzer2 setting")
        || has("log syslogd setting")
        || has("log syslogd2 setting")
        || has("log fortiguard setting")
        || doc.first("log fortianalyzer-cloud setting").is_some_and(|s| s.is("status", "enable"));
    if !remote_log {
        c.add(
            "log-remote",
            Severity::Medium,
            "Logging",
            "No remote log destination is enabled",
            "Logs stored only on the FortiGate are lost on failure and are easy to tamper with. Send logs to FortiAnalyzer, FortiAnalyzer Cloud or syslog.",
            vec![],
            None,
            None,
        );
    }
    for l in doc.find("vpn ssl settings") {
        let intf = l.section.values("source-interface").unwrap_or(&[]);
        if !intf.is_empty() && !l.section.is("status", "disable") {
            c.add(
                &format!("sslvpn-active{}", suffix(l.vdom)),
                Severity::Medium,
                "VPN",
                format!("SSL VPN is in use{}", in_vdom_named(l.vdom)),
                "SSL VPN has been a frequent target, and tunnel mode is gone from FortiOS 7.6.3. Plan to move users to IPsec with IKEv2, and limit who can reach the portal until then.",
                vec![format!("listens on {} port {}", intf.join(", "), l.section.get_or("port", "443"))],
                None,
                None,
            );
        }
    }
    if doc.first("system ntp").is_some_and(|n| n.is("ntpsync", "disable")) {
        c.add(
            "ntp",
            Severity::Medium,
            "System",
            "NTP time sync is disabled",
            "Wrong time breaks log correlation, certificates and FortiToken.",
            vec![],
            Some(vec!["config system ntp".into(), "    set ntpsync enable".into(), "end".into()]),
            None,
        );
    }
    if !doc.first("system password-policy").is_some_and(|p| p.is("status", "enable")) {
        c.add(
            "password-policy",
            Severity::Low,
            "Admin access",
            "No admin password policy",
            "Enforce minimum length and complexity for local admin passwords.",
            vec![],
            Some(vec![
                "config system password-policy".into(),
                "    set status enable".into(),
                "    set minimum-length 12".into(),
                "    set min-lower-case-letter 1".into(),
                "    set min-upper-case-letter 1".into(),
                "    set min-number 1".into(),
                "end".into(),
            ]),
            None,
        );
    }
    for (_, r) in doc.rows("system snmp community") {
        let open = r.sub("hosts").is_none_or(|h| {
            h.row_count() == 0 || h.rows().any(|x| x.values("ip").first().map(String::as_str) == Some("0.0.0.0"))
        });
        if r.is("status", "disable") {
            continue;
        }
        if open {
            c.add(
                &format!("snmp-open-{}", r.key),
                Severity::Medium,
                "System",
                // The name is the password in SNMP v1/v2c, so only the number.
                format!("{} accepts any host", named(format!("SNMP community {}", r.key), "an SNMP community")),
                "SNMP v1/v2c communities are clear text. Restrict them to your monitoring servers or move to SNMPv3.",
                vec![],
                None,
                None,
            );
        }
    }
}

// ----- HA ------------------------------------------------------------------------

fn ha_checks(c: &mut Ctx) {
    let Some(h) = &c.snap.ha else { return };
    let ev = vec![format!("mode {} group {}", h.mode, h.group_name.as_deref().unwrap_or("?"))];
    if h.hbdev.len() < 2 {
        c.add(
            "ha-hbdev",
            Severity::Medium,
            "High availability",
            "Only one HA heartbeat interface",
            "If the single heartbeat link fails, both units become primary (split brain). Use two heartbeat interfaces, ideally on separate NICs.",
            vec![format!("hbdev {}", h.hbdev.iter().map(|(i, p)| format!("{i} {p}")).collect::<Vec<_>>().join(" "))],
            None,
            None,
        );
    }
    if !h.encryption || !h.authentication {
        c.add(
            "ha-plain",
            Severity::Medium,
            "High availability",
            "HA heartbeat is not encrypted and authenticated",
            "Anyone on the heartbeat network can read or forge cluster messages. Connect the heartbeat ports directly, or on an isolated VLAN, and turn on encryption and authentication. The HA vulnerability from 2026 (CVE-2026-126259) is used from that network.",
            ev.clone(),
            Some(vec!["config system ha".into(), "    set authentication enable".into(), "    set encryption enable".into(), "end".into()]),
            Some("Every member must have the same setting and the same HA password. Do it in a maintenance window: the cluster renegotiates, and heartbeat throughput drops a little."),
        );
    }
    if h.monitor.is_empty() {
        c.add(
            "ha-monitor",
            Severity::Medium,
            "High availability",
            "HA does not monitor any interfaces",
            "Without interface monitoring the cluster will not fail over when a WAN or LAN link on the primary goes down.",
            ev.clone(),
            None,
            None,
        );
    }
    if h.override_enabled {
        c.add(
            "ha-override",
            Severity::Low,
            "High availability",
            "HA override is enabled",
            "With override, the higher-priority unit takes the primary role back after recovery, which causes an extra failover. Fortinet recommends keeping it disabled unless you need a fixed primary.",
            ev.clone(),
            None,
            None,
        );
    }
    if !h.session_pickup {
        c.add(
            "ha-session-pickup",
            Severity::Low,
            "High availability",
            "HA session pickup is disabled",
            "Existing sessions drop on failover. Enable session-pickup for seamless failover of TCP sessions.",
            ev,
            Some(vec!["config system ha".into(), "    set session-pickup enable".into(), "end".into()]),
            None,
        );
    }
}

// ----- Wireless --------------------------------------------------------------------

fn wireless_checks(c: &mut Ctx) {
    let s = c.snap;
    for v in &s.ssids {
        match v.security.as_str() {
            "open" => c.add(
                &format!("ssid-open-{}", v.name),
                Severity::High,
                "Wireless",
                format!("{} is open", named(format!("SSID {}", v.ssid), "a Wi-Fi network")),
                "Open SSIDs have no encryption. Use OWE (Enhanced Open) for guest networks or WPA2/WPA3.",
                vec![],
                None,
                None,
            ),
            "wpa2-only-personal" | "wpa-personal" | "wpa2-personal" if !v.radius_mac_auth => c.add(
                &format!("ssid-wpa2-{}", v.name),
                Severity::Low,
                "Wireless",
                format!("{} uses WPA2-Personal", named(format!("SSID {}", v.ssid), "a Wi-Fi network")),
                "Consider WPA3-SAE (or the WPA2/WPA3 transition mode) to protect the passphrase against offline cracking.",
                vec![format!("security {}", v.security)],
                None,
                None,
            ),
            _ => {}
        }
        if v.security.starts_with("wpa3") && v.pmf == "disable" {
            c.add(
                &format!("ssid-pmf-{}", v.name),
                Severity::Medium,
                "Wireless",
                format!("{} uses WPA3 without PMF", named(format!("SSID {}", v.ssid), "a Wi-Fi network")),
                "WPA3 requires protected management frames.",
                vec![],
                None,
                None,
            );
        }
    }
    for p in &s.ap_profiles {
        let used = s.aps.iter().filter(|a| a.profile.as_deref() == Some(&p.name)).count();
        if used == 0 {
            continue;
        }
        for r in &p.radios {
            if r.mode != "ap" {
                continue;
            }
            let is_24 = r.band.contains("2G") || r.band.contains("802.11g");
            if is_24 && r.width.as_deref().is_some_and(|w| w != "20MHz") {
                c.add(
                    &format!("radio-24-width-{}-{}", p.name, r.id),
                    Severity::Medium,
                    "Wireless",
                    format!("2.4 GHz radio in {} uses {}", named(format!("profile {}", p.name), "an AP profile"), r.width.as_deref().unwrap_or("")),
                    "2.4 GHz has only three non-overlapping 20 MHz channels. Wider channels cause co-channel interference.",
                    vec![format!("{} APs use this profile", used)],
                    None,
                    None,
                );
            }
            if !r.darrp && r.channels.is_empty() {
                c.add(
                    &format!("radio-darrp-{}-{}", p.name, r.id),
                    Severity::Low,
                    "Wireless",
                    format!("Radio {} in {} has neither DARRP nor fixed channels", r.id, named(format!("profile {}", p.name), "an AP profile")),
                    "Enable DARRP so the controller can pick channels automatically.",
                    vec![format!("{} APs use this profile", used)],
                    None,
                    None,
                );
            }
            if r.band.contains("5G") && r.width.as_deref() == Some("160MHz") && used > 10 {
                c.add(
                    &format!("radio-5-width-{}-{}", p.name, r.id),
                    Severity::Low,
                    "Wireless",
                    format!("5 GHz radio in {} uses 160 MHz with {} APs", named(format!("profile {}", p.name), "an AP profile"), used),
                    "In dense deployments 160 MHz channels overlap. 40 MHz (or 80 MHz) usually gives better total capacity.",
                    vec![],
                    None,
                    None,
                );
            }
        }
    }
}

// ----- VPN ----------------------------------------------------------------------------

fn vpn_checks(c: &mut Ctx) {
    let fos = c.snap.system.version.as_deref().and_then(FosVersion::find);
    if fos.is_some_and(|x| x.at_least(7, 6)) {
        let plain: Vec<String> = c.snap.vpns.iter().filter(|v| v.ike_version == 2 && !v.pqc).map(|v| v.name.clone()).collect();
        if !plain.is_empty() {
            c.add(
                "vpn-pqc",
                Severity::Info,
                "VPN",
                format!("{} IKEv2 tunnel(s) without post-quantum key exchange", plain.len()),
                "Traffic recorded today could be decrypted by a future quantum computer. FortiOS 7.6 and later can add ML-KEM to IKEv2 (phase 1 `addke1 ml-kem-768`). Both ends must support it.",
                plain,
                None,
                None,
            );
        }
    }
    for v in &c.snap.vpns {
        let weak: Vec<&String> = v
            .proposals
            .iter()
            .filter(|p| p.contains("des") || p.ends_with("md5") || p.ends_with("sha1"))
            .collect();
        if !weak.is_empty() {
            c.add(
                &format!("vpn-weak-{}", v.name),
                Severity::Medium,
                "VPN",
                format!("{} allows weak proposals", named(format!("IPsec tunnel {}", v.name), "an IPsec tunnel")),
                "DES/3DES, MD5 and SHA-1 are deprecated. Use AES-GCM or AES with SHA-256 or better, on both ends.",
                weak.iter().map(|w| w.to_string()).collect(),
                None,
                None,
            );
        }
        let weak_dh: Vec<&String> = v.dhgrp.iter().filter(|g| matches!(g.as_str(), "1" | "2" | "5")).collect();
        if !weak_dh.is_empty() {
            c.add(
                &format!("vpn-dh-{}", v.name),
                Severity::Medium,
                "VPN",
                format!("{} allows weak DH groups ({})", named(format!("IPsec tunnel {}", v.name), "an IPsec tunnel"), weak_dh.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")),
                "Use DH group 14 or higher (19, 20, 21 recommended).",
                vec![],
                None,
                None,
            );
        }
        if v.ike_version == 1 {
            c.add(
                &format!("vpn-ikev1-{}", v.name),
                if fos.is_some_and(|x| x.at_least(8, 0)) { Severity::Medium } else { Severity::Low },
                "VPN",
                format!("{} uses IKEv1", named(format!("IPsec tunnel {}", v.name), "an IPsec tunnel")),
                "IKEv2 is more robust and secure. Migrate when the remote side supports it.",
                vec![],
                None,
                None,
            );
        }
    }
}

// ----- Live -------------------------------------------------------------------------

fn live_checks(c: &mut Ctx) {
    let s = c.snap;
    let Some(l) = &s.live else { return };
    if let Some(m) = l.mem_pct {
        if m >= 80.0 {
            c.add(
                "live-mem",
                if m >= 88.0 { Severity::Critical } else { Severity::High },
                "Performance",
                format!("Memory usage is {m:.0}%"),
                "FortiOS enters conserve mode near 88% memory, where it stops inspecting new sessions or fails open/closed. Check session counts, proxy inspection and logging to memory.",
                vec![],
                None,
                None,
            );
        }
    }
    if let Some(cpu) = l.cpu_pct {
        if cpu >= 80.0 {
            c.add("live-cpu", Severity::High, "Performance", format!("CPU usage is {cpu:.0}%"), "High CPU slows management and can drop traffic. Check `diagnose sys top` for the busiest process.", vec![], None, None);
        }
    }
    let off_sw: Vec<String> = s.switches.iter().filter(|w| w.online == Some(false)).map(|w| w.id.clone()).collect();
    if !off_sw.is_empty() {
        c.add("live-switch-offline", Severity::High, "Switching", format!("{} FortiSwitch(es) offline", off_sw.len()), "Check FortiLink, uplink cabling and power.", off_sw, None, None);
    }
    for w in &s.switches {
        if let (Some(b), Some(u)) = (w.poe_budget_w, w.poe_used_w) {
            if b > 0.0 && u / b > 0.9 {
                c.add(&format!("live-poe-{}", w.id), Severity::Medium, "Switching", format!("{} uses {:.0}% of its PoE budget", named(&w.id, "a switch"), u / b * 100.0), "New PoE devices may not power up.", vec![], None, None);
            }
        }
        let err: Vec<String> = w.ports.iter().filter(|p| p.errors.unwrap_or(0) > 1000).map(|p| format!("{} {} errors", p.name, p.errors.unwrap_or(0))).collect();
        if !err.is_empty() {
            c.add(&format!("live-port-errors-{}", w.id), Severity::Medium, "Switching", format!("Ports with errors on {}", named(&w.id, "a switch")), "CRC/frame errors usually mean bad cabling, optics or duplex mismatch.", err, None, None);
        }
    }
    let off_ap: Vec<String> = s.aps.iter().filter(|a| a.admin_enabled && a.online == Some(false)).map(|a| a.name.clone()).collect();
    if !off_ap.is_empty() {
        c.add("live-ap-offline", Severity::High, "Wireless", format!("{} FortiAP(s) offline", off_ap.len()), "Check PoE, the switch port and CAPWAP reachability.", off_ap, None, None);
    }
    for a in &s.aps {
        for r in &a.radios {
            if r.channel_util_pct.unwrap_or(0.0) > 70.0 {
                c.add(
                    &format!("live-ap-util-{}-{}", a.serial, r.id),
                    Severity::Medium,
                    "Wireless",
                    format!("{} radio {} channel utilisation {:.0}%", named(&a.name, "an access point:"), r.id, r.channel_util_pct.unwrap_or(0.0)),
                    "A busy channel means slow Wi-Fi. Check for neighbouring APs on the same channel, narrow the channel width, or add capacity.",
                    vec![format!("channel {}, {} clients", r.oper_channel.map_or("unknown".into(), |c| c.to_string()), r.clients.unwrap_or(0))],
                    None,
                    None,
                );
            }
            if r.noise_dbm.is_some_and(|n| n > -80.0) {
                c.add(
                    &format!("live-ap-noise-{}-{}", a.serial, r.id),
                    Severity::Low,
                    "Wireless",
                    format!("{} radio {} noise floor {:.0} dBm", named(&a.name, "an access point:"), r.id, r.noise_dbm.unwrap_or(0.0)),
                    "A noise floor above -80 dBm suggests non-Wi-Fi interference.",
                    vec![],
                    None,
                    None,
                );
            }
            if r.clients.unwrap_or(0) > 50 {
                c.add(
                    &format!("live-ap-clients-{}-{}", a.serial, r.id),
                    Severity::Low,
                    "Wireless",
                    format!("{} radio {} has {} clients", named(&a.name, "an access point:"), r.id, r.clients.unwrap_or(0)),
                    "Many clients on one radio reduces airtime per client. Consider band steering or another AP.",
                    vec![],
                    None,
                    None,
                );
            }
        }
    }
    for i in &s.interfaces {
        let e = i.rx_errors.unwrap_or(0) + i.tx_errors.unwrap_or(0);
        if e > 1000 {
            c.add(&format!("live-intf-errors-{}", i.name), Severity::Medium, "Interfaces", format!("{} has {} errors", named(&i.name, "an interface"), e), "Check cabling, optics and speed/duplex settings.", vec![], None, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fortios::config::parse;

    const CONF: &str = r#"#config-version=FG1H0F-7.4.5-FW-build2702-240101:opmode=0:vdom=0:user=admin
config system global
    set hostname "T"
    set admintimeout 60
end
config system interface
    edit "wan1"
        set role wan
        set ip 203.0.113.2 255.255.255.0
        set allowaccess ping https ssh http
    next
    edit "internal"
        set role lan
        set allowaccess ping https ssh telnet
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
    next
end
config system ha
    set mode a-p
    set hbdev "ha" 0
    set override enable
end
config firewall address
    edit "used"
    next
    edit "unused1"
    next
    edit "all"
    next
end
config firewall policy
    edit 1
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set logtraffic disable
    next
    edit 2
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "used"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
    next
    edit 3
        set status disable
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
    next
end
"#;

    #[test]
    fn finds_expected_issues() {
        let d = parse(CONF).unwrap();
        let s = Snapshot::from_config(&d, "test");
        let r = analyze(Some(&d), &s);
        let ids: Vec<&str> = r.findings.iter().map(|f| f.id.as_str()).collect();
        for want in [
            "admin-wan-wan1",
            "admin-cleartext-internal",
            "admin-timeout",
            "admin-2fa-admin",
            "admin-default-name",
            "policy-anyany-1",
            "policy-nolog-1",
            "policy-shadow-2",
            "policy-disabled",
            "unused-firewall-address-global",
            "ha-hbdev",
            "ha-monitor",
            "ha-override",
            "log-remote",
        ] {
            assert!(ids.contains(&want), "missing {want}; got {ids:?}");
        }
        let unused = r.findings.iter().find(|f| f.id == "unused-firewall-address-global").unwrap();
        assert_eq!(unused.evidence, vec!["unused1"]);
        assert!(unused.fix.as_ref().unwrap().contains(&"    delete \"unused1\"".to_string()));
        let wan = r.findings.iter().find(|f| f.id == "admin-wan-wan1").unwrap();
        // http is redirected to https by default, so this is High, not Critical.
        assert_eq!(wan.severity, Severity::High);
        assert!(!ids.iter().any(|i| i.contains("trusthost")));
        assert!(wan.fix.as_ref().unwrap().contains(&"        set allowaccess ping".to_string()));
        assert!(r.score < 100);
    }

    #[test]
    fn http_and_local_in_rules() {
        let no_redirect = CONF.replace("    set admintimeout 60\n", "    set admintimeout 60\n    set admin-https-redirect disable\n");
        let d = parse(&no_redirect).unwrap();
        let r = analyze(Some(&d), &Snapshot::from_config(&d, "t"));
        let wan = r.findings.iter().find(|f| f.id == "admin-wan-wan1").unwrap();
        assert_eq!(wan.severity, Severity::Critical);

        let with_local_in = format!(
            "{CONF}config firewall local-in-policy\n    edit 1\n        set intf \"wan1\"\n        set srcaddr \"mgmt\"\n        set srcaddr-negate enable\n        set dstaddr \"all\"\n        set service \"HTTPS\" \"HTTP\"\n        set schedule \"always\"\n    next\nend\n"
        );
        let d = parse(&with_local_in).unwrap();
        let r = analyze(Some(&d), &Snapshot::from_config(&d, "t"));
        assert!(r.findings.iter().all(|f| f.id != "admin-wan-wan1"));
        // Telnet on the LAN is still flagged.
        assert!(r.findings.iter().any(|f| f.id == "admin-cleartext-internal"));
    }

    fn ids(conf: &str) -> Vec<String> {
        let d = parse(conf).unwrap();
        analyze(Some(&d), &Snapshot::from_config(&d, "t")).findings.into_iter().map(|f| f.id).collect()
    }

    #[test]
    fn fixes_are_scoped_in_multi_vdom_mode() {
        let c = "#config-version=FG1H0F-7.4.14-FW-build1-1:opmode=0:vdom=1\nconfig vdom\nedit root\nnext\nedit b\nnext\nend\nconfig global\nconfig system global\n    set admintimeout 60\nend\nend\nconfig vdom\nedit root\nconfig firewall policy\n    edit 1\n        set status disable\n    next\nend\nnext\nend\nconfig vdom\nedit b\nconfig firewall policy\n    edit 1\n        set status disable\n    next\nend\nnext\nend\n";
        let d = parse(c).unwrap();
        let r = analyze(Some(&d), &Snapshot::from_config(&d, "t"));
        let fix = |id: &str| r.findings.iter().find(|f| f.id == id).unwrap_or_else(|| panic!("{id}")).fix.clone().unwrap();
        assert_eq!(fix("admin-timeout"), ["config global", "    config system global", "        set admintimeout 15", "    end", "end"]);
        assert_eq!(fix("policy-disabled-b")[..3], ["config vdom", "    edit \"b\"", "        config firewall policy"]);
        assert_eq!(fix("policy-disabled-root")[3], "            delete 1");
    }

    #[test]
    fn shadow_check_knows_vips_and_negation() {
        let c = |extra: &str, dst: &str| format!("config firewall vip\n    edit \"web\"\n    next\nend\nconfig firewall policy\n    edit 1\n        set srcintf \"a\"\n        set dstintf \"b\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set service \"ALL\"\n{extra}    next\n    edit 2\n        set srcintf \"a\"\n        set dstintf \"b\"\n        set srcaddr \"x\"\n        set dstaddr \"{dst}\"\n        set service \"ALL\"\n    next\nend\n");
        assert!(ids(&c("", "y")).contains(&"policy-shadow-2".to_string()));
        assert!(!ids(&c("", "web")).contains(&"policy-shadow-2".to_string()));
        assert!(!ids(&c("        set srcaddr-negate enable\n", "y")).contains(&"policy-shadow-2".to_string()));
        // An Internet Service policy has no destination list, which is not "covered".
        let isdb = "config firewall policy\n    edit 1\n        set srcintf \"a\"\n        set dstintf \"b\"\n        set srcaddr \"all\"\n        set dstaddr \"y\"\n        set service \"HTTPS\"\n    next\n    edit 2\n        set srcintf \"a\"\n        set dstintf \"b\"\n        set srcaddr \"x\"\n        set internet-service enable\n        set internet-service-name \"Microsoft-Office365\"\n    next\nend\n";
        assert!(!ids(isdb).contains(&"policy-shadow-2".to_string()));
    }

    #[test]
    fn version_defaults_and_new_checks() {
        let vpn = "config vpn ipsec phase1-interface\n    edit \"t\"\n    next\nend\n";
        let old = ids(&format!("#config-version=FGT60F-7.4.14-FW-build1-1:opmode=0\n{vpn}"));
        assert!(old.contains(&"vpn-ikev1-t".to_string()) && old.contains(&"vpn-dh-t".to_string()));
        let new = ids(&format!("#config-version=FGT60F-8.0.3-FW-build1-1:opmode=0\n{vpn}"));
        assert!(!new.iter().any(|i| i == "vpn-ikev1-t" || i == "vpn-dh-t"), "{new:?}");
        assert!(new.contains(&"vpn-pqc".to_string()));
        let sw = ids("config switch-controller managed-switch\n    edit \"S1\"\n        config ports\n            edit \"port1\"\n                set vlan \"lan\"\n            next\n            edit \"port2\"\n                set vlan \"lan\"\n                set loop-guard enabled\n            next\n        end\n    next\nend\nconfig system ha\n    set mode a-p\nend\nconfig vpn ssl settings\n    set source-interface \"wan1\"\nend\n");
        for want in ["switch-loop-S1", "ha-plain", "sslvpn-active"] {
            assert!(sw.contains(&want.to_string()), "{want}: {sw:?}");
        }
    }
}
