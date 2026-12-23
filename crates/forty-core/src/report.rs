//! A report about one FortiGate to hand to a customer: one HTML file that
//! loads nothing and runs nothing.
//!
//! It is built from chosen fields of the snapshot and the findings, never from
//! the configuration text. Comments, descriptions and CLI fixes are left out,
//! and everything that came from the FortiGate goes through [`t`].

use serde::Deserialize;

use crate::fortios::analysis::{Finding, Report, Severity};
use crate::fortios::model::Snapshot;
use crate::guard::is_hidden;
use crate::redact::redact;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Findings,
    /// The objects each finding is about, such as policy and admin names.
    /// Without it no finding names anything.
    Affected,
    Firmware,
    Interfaces,
    Policies,
    Switches,
    Wifi,
    Vpn,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Options {
    #[serde(default)]
    pub customer: String,
    /// A few words from the engineer, placed first.
    #[serde(default)]
    pub note: String,
    pub parts: Vec<Part>,
}

/// Text as safe HTML: secrets masked, characters that do not show replaced and
/// markup escaped.
fn t(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in redact(s).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(' '),
            c if is_hidden(c) => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

fn opt(s: &Option<String>) -> String {
    s.as_deref().filter(|x| !x.is_empty()).map_or_else(|| "-".into(), t)
}

fn list(v: &[String]) -> String {
    t(&v.join(", "))
}

fn up(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "Up",
        Some(false) => "<b class=\"bad\">Down</b>",
        None => "-",
    }
}

/// A table from cells that are HTML already.
fn table<const N: usize>(head: [&str; N], rows: impl Iterator<Item = [String; N]>) -> String {
    let th: String = head.iter().map(|h| format!("<th>{h}</th>")).collect();
    let tr: String = rows.map(|r| format!("<tr>{}</tr>\n", r.map(|c| format!("<td>{c}</td>")).concat())).collect();
    if tr.is_empty() {
        return "<p>None.</p>\n".into();
    }
    format!("<table><thead><tr>{th}</tr></thead><tbody>\n{tr}</tbody></table>\n")
}

fn sev(s: Severity) -> (&'static str, &'static str) {
    match s {
        Severity::Critical => ("critical", "Critical"),
        Severity::High => ("high", "High"),
        Severity::Medium => ("medium", "Medium"),
        Severity::Low => ("low", "Low"),
        Severity::Info => ("info", "For information"),
    }
}

/// Most objects listed under one finding.
const AFFECTED: usize = 15;

const STYLE: &str = "body{font:14px/1.5 system-ui,'Segoe UI',Arial,sans-serif;color:#1c2128;background:#fff;max-width:960px;margin:0 auto;padding:32px}\
h1{font-size:26px;margin:0}h2{font-size:18px;margin:32px 0 8px;border-bottom:2px solid #da291c;padding-bottom:4px}h3{font-size:14px;margin:0}\
.sub,.foot{color:#57606a}.foot{margin-top:40px;font-size:12px}.note{white-space:pre-wrap;border-left:3px solid #da291c;padding-left:12px}\
.tiles{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}.tile{border:1px solid #d0d7de;border-radius:6px;padding:10px 16px;min-width:110px}.tile b{display:block;font-size:22px}\
table{border-collapse:collapse;width:100%;font-size:12px}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #d0d7de;padding:5px 8px 5px 0;overflow-wrap:anywhere}\
.f{border:1px solid #d0d7de;border-left-width:5px;border-radius:4px;padding:10px 14px;margin:10px 0;break-inside:avoid}.f p{margin:4px 0}.f ul{margin:4px 0;padding-left:20px;font-size:12px}\
.critical{border-left-color:#8b0000}.high{border-left-color:#da291c}.medium{border-left-color:#bf6a02}.low{border-left-color:#9a8700}.info{border-left-color:#57606a}\
.s{font-size:12px;color:#57606a}.bad{color:#b42318}@media print{body{padding:0;max-width:none}tr{break-inside:avoid}}";

pub fn html(s: &Snapshot, r: &Report, o: &Options) -> String {
    let has = |p| o.parts.contains(&p);
    let sys = &s.system;
    let mut h = String::new();
    let host = t(&sys.hostname);
    h.push_str(&format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Firewall report: {host}</title>\n<style>{STYLE}</style></head><body>\n"
    ));
    let when = s.source.collected_at.as_deref().map(|d| format!(", read {} UTC", t(&d.chars().take(16).collect::<String>().replace('T', " ")))).unwrap_or_default();
    h.push_str(&format!("<h1>Firewall report</h1>\n<p class=\"sub\">{}{host}{when}</p>\n", if o.customer.trim().is_empty() { String::new() } else { format!("{} · ", t(o.customer.trim())) }));
    if !o.note.trim().is_empty() {
        // Line breaks are kept here.
        h.push_str(&format!("<p class=\"note\">{}</p>\n", o.note.trim().lines().map(t).collect::<Vec<_>>().join("\n")));
    }

    h.push_str("<div class=\"tiles\">");
    let mut tile = |label: &str, value: String| h.push_str(&format!("<div class=\"tile\"><b>{value}</b>{label}</div>"));
    tile("Score of 100", r.score.to_string());
    let n = |x| r.counts.get(&x).copied().unwrap_or(0);
    tile("Critical and high", (n(Severity::Critical) + n(Severity::High)).to_string());
    tile("Medium", n(Severity::Medium).to_string());
    tile("Low", n(Severity::Low).to_string());
    if !s.switches.is_empty() {
        tile("Switches", s.switches.len().to_string());
    }
    if !s.aps.is_empty() {
        tile("Access points", s.aps.len().to_string());
    }
    h.push_str("</div>\n");
    let ha = s.ha.as_ref().map_or("No".into(), |x| format!("Yes ({})", t(&x.mode)));
    h.push_str(&table(
        ["Model", "Serial number", "FortiOS", "High availability", "VDOMs"],
        std::iter::once([opt(&sys.model), opt(&sys.serial), opt(&sys.version), ha, if sys.vdom_mode { list(&sys.vdoms) } else { "Not used".into() }]),
    ));

    if has(Part::Findings) {
        h.push_str("<h2>Recommendations</h2>\n");
        if r.findings.is_empty() {
            h.push_str("<p>The checks found nothing to improve.</p>\n");
        }
        // Without names, findings about several objects read the same.
        let mut list: Vec<(&Finding, usize)> = Vec::new();
        for f in &r.findings {
            match list.iter_mut().find(|(x, _)| !has(Part::Affected) && x.general == f.general && x.severity == f.severity) {
                Some((_, n)) => *n += 1,
                None => list.push((f, 1)),
            }
        }
        for (f, n) in list {
            let (class, name) = sev(f.severity);
            let (title, detail) = if has(Part::Affected) { (&f.title, &f.detail) } else { (&f.general.0, &f.general.1) };
            let times = if n > 1 { format!(" ({n} times)") } else { String::new() };
            h.push_str(&format!("<div class=\"f {class}\"><h3>{}{times}</h3><div class=\"s\">{name} · {}</div><p>{}</p>", t(title), t(&f.category), t(detail)));
            if has(Part::Affected) && !f.evidence.is_empty() {
                h.push_str("<ul>");
                for e in f.evidence.iter().take(AFFECTED) {
                    h.push_str(&format!("<li>{}</li>", t(e)));
                }
                if f.evidence.len() > AFFECTED {
                    h.push_str(&format!("<li>and {} more</li>", f.evidence.len() - AFFECTED));
                }
                h.push_str("</ul>");
            }
            h.push_str("</div>\n");
        }
    }
    if has(Part::Firmware) {
        let fw = &r.firmware;
        h.push_str("<h2>Firmware</h2>\n");
        h.push_str(&table(
            ["Running", "Newest in this release", "Support ends"],
            std::iter::once([opt(&fw.version), opt(&fw.latest_in_train), opt(&fw.support_until)]),
        ));
        h.push_str("<h3>Known vulnerabilities in this version</h3>\n");
        h.push_str(&table(
            ["CVE", "Severity", "What", "Fixed in", "Applies"],
            fw.vulnerabilities.iter().filter(|v| v.applies != Some(false)).map(|v| {
                [t(&v.cve), sev(v.severity).1.into(), format!("{}{}", t(&v.title), if v.exploited { " <b class=\"bad\">Used in attacks</b>" } else { "" }), opt(&v.fixed_in), t(&v.condition)]
            }),
        ));
        h.push_str(&format!("<p class=\"s\">FortyCollect's own list, updated {}. It holds the most important advisories, not all of them.</p>\n", t(&fw.data_date)));
    }
    if has(Part::Interfaces) {
        h.push_str("<h2>Interfaces</h2>\n");
        h.push_str(&table(
            ["Name", "Alias", "Role", "Address", "VLAN", "Management access", "Link"],
            s.interfaces.iter().filter(|i| i.status_up && (i.ip.is_some() || i.link.is_some())).map(|i| {
                [t(&i.name), opt(&i.alias), if i.role == "undefined" { "-".into() } else { t(&i.role) }, opt(&i.ip), i.vlanid.map_or("-".into(), |v| v.to_string()), list(&i.allowaccess), up(i.link).into()]
            }),
        ));
    }
    if has(Part::Policies) {
        h.push_str("<h2>Firewall policies</h2>\n");
        h.push_str(&table(
            ["ID", "Name", "From", "To", "Source", "Destination", "Service", "Action"],
            s.policies.iter().map(|p| {
                let id = p.vdom.as_ref().filter(|_| sys.vdom_mode).map_or(p.id.to_string(), |v| format!("{} / {}", t(v), p.id));
                [id, t(&p.name), list(&p.srcintf), list(&p.dstintf), list(&p.srcaddr), list(&p.dstaddr), if p.internet_service { "Internet service".into() } else { list(&p.service) }, format!("{}{}", t(&p.action), if p.enabled { "" } else { " (off)" })]
            }),
        ));
    }
    if has(Part::Switches) {
        h.push_str("<h2>Switches</h2>\n");
        h.push_str(&table(
            ["Name", "Model", "Serial number", "Firmware", "Ports in use", "Status"],
            s.switches.iter().map(|w| {
                let live = w.ports.iter().filter(|p| p.link_up == Some(true)).count();
                [t(&w.id), t(&w.model), t(&w.serial), opt(&w.os_version), format!("{live} of {}", w.ports.len()), up(w.online).into()]
            }),
        ));
    }
    if has(Part::Wifi) {
        h.push_str("<h2>Wi-Fi</h2>\n");
        h.push_str(&table(
            ["Access point", "Model", "Serial number", "Firmware", "Clients", "Status"],
            s.aps.iter().map(|a| [t(&a.name), t(&a.model), t(&a.serial), opt(&a.os_version), a.clients.map_or("-".into(), |c| c.to_string()), up(a.online).into()]),
        ));
        h.push_str(&table(["Network", "Security", "Protected management frames"], s.ssids.iter().map(|x| [t(&x.ssid), t(&x.security), t(&x.pmf)])));
    }
    if has(Part::Vpn) {
        h.push_str("<h2>VPN</h2>\n");
        h.push_str(&table(
            ["Tunnel", "Peer", "IKE", "Encryption", "Status"],
            s.vpns.iter().map(|v| [t(&v.name), opt(&v.remote_gw), v.ike_version.to_string(), list(&v.proposals), up(v.up).into()]),
        ));
    }
    h.push_str("<p class=\"foot\">Made with FortyCollect from a read-only look at the firewall. Nothing was changed. The report has no passwords, keys or configuration text, and it loads nothing from the internet.</p>\n</body></html>\n");
    h
}

/// A file name that is safe on every system.
pub fn file_name(s: &Snapshot) -> String {
    let host: String = s.system.hostname.chars().filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c)).take(40).collect();
    let day: String = s.source.collected_at.as_deref().unwrap_or("").chars().take(10).filter(|c| c.is_ascii_digit() || *c == '-').collect();
    [("FortiGate-report", true), (&host, !host.is_empty()), (&day, !day.is_empty())].iter().filter(|x| x.1).map(|x| x.0).collect::<Vec<_>>().join("-") + ".html"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fortios::analysis::analyze;
    use crate::fortios::config::parse;

    const ALL: [Part; 8] = [Part::Findings, Part::Affected, Part::Firmware, Part::Interfaces, Part::Policies, Part::Switches, Part::Wifi, Part::Vpn];

    #[test]
    fn untrusted_text_stays_text_and_secrets_stay_out() {
        let evil = "<img src=x onerror=alert(1)>";
        let cfg = format!(
            "#config-version=FGT60F-7.4.8-FW-build2795-250101:opmode=0:vdom=0:user=admin\n\
             config system global\n    set hostname \"{evil}\"\nend\n\
             config system admin\n    edit \"{evil}\"\n        set accprofile \"super_admin\"\n        set password ENC SECRET1\n    next\nend\n\
             config system interface\n    edit \"wan1\"\n        set ip 192.0.2.1 255.255.255.0\n        set allowaccess ping https http telnet\n        set alias \"</style><script>\"\n        set role wan\n        set description \"SECRET2\"\n    next\nend\n\
             config firewall policy\n    edit 1\n        set name \"{evil}\"\n        set srcintf \"any\"\n        set dstintf \"any\"\n        set action accept\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set service \"ALL\"\n        set schedule \"always\"\n        set comments \"SECRET3\"\n    next\nend\n\
             config vpn ipsec phase1-interface\n    edit \"{evil}\"\n        set interface \"wan1\"\n        set remote-gw 198.51.100.7\n        set psksecret ENC SECRET4\n    next\nend\n\
             config wireless-controller vap\n    edit \"w\"\n        set ssid \"{evil}\"\n        set passphrase ENC SECRET5\n    next\nend\n\
             config system snmp community\n    edit 1\n        set name \"SECRET7\"\n    next\nend\n"
        );
        let doc = parse(&cfg).unwrap();
        let mut s = Snapshot::from_config(&doc, "x");
        s.interfaces[0].link = Some(true);
        let r = analyze(Some(&doc), &s);
        let o = Options { customer: evil.into(), note: format!("Hello\n{evil}\nset password SECRET6"), parts: ALL.to_vec() };
        let h = html(&s, &r, &o);
        assert!(h.contains("SNMP community 1 accepts any host"));
        assert!(!h.contains("SECRET") && !serde_json::to_string(&r).unwrap().contains("SECRET"), "{h}");
        assert!(!h.contains("<img") && !h.contains("<script") && h.matches("</style>").count() == 1, "{h}");
        assert!(h.matches("&lt;img src=x").count() >= 6, "{h}");
        for link in ["http://", "https://", "src=\"", "href=", "url("] {
            assert!(!h.contains(link), "{link}");
        }
        // Tables and boxes are closed.
        for tag in ["table", "tr", "td", "div", "ul", "li"] {
            assert_eq!(h.matches(&format!("<{tag}>")).count() + h.matches(&format!("<{tag} ")).count(), h.matches(&format!("</{tag}>")).count(), "{tag}");
        }
        assert_eq!(file_name(&s), "FortiGate-report-imgsrcxonerroralert1.html");
    }

    /// Every finding that can name something, without its names.
    #[test]
    fn no_names_when_they_are_left_out() {
        use crate::fortios::model::*;
        let cfg = "#config-version=FGT60F-7.6.4-FW-build1-250101:opmode=0:vdom=1:user=admin\n\
            config vdom\nedit NAMEVD\nnext\nend\nconfig global\nconfig system global\n    set hostname \"fw\"\n    set vdom-mode multi-vdom\nend\n\
            config system admin\n    edit \"NAMEADM\"\n        set accprofile \"super_admin\"\n    next\nend\n\
            config system interface\n    edit \"NAMEWAN\"\n        set vdom \"NAMEVD\"\n        set role wan\n        set allowaccess https\n    next\n    edit \"NAMELAN\"\n        set vdom \"NAMEVD\"\n        set allowaccess telnet\n    next\nend\n\
            config system snmp community\n    edit 1\n        set name \"NAMECOM\"\n    next\nend\nend\n\
            config vdom\nedit NAMEVD\nconfig firewall address\n    edit \"NAMEADDR\"\n    next\nend\n\
            config vpn ssl settings\n    set source-interface \"NAMEWAN\"\nend\n\
            config vpn ipsec phase1-interface\n    edit \"NAMEVPN\"\n        set interface \"NAMEWAN\"\n        set proposal 3des-md5\n        set dhgrp 2\n    next\nend\n\
            config firewall policy\n    edit 1\n        set name \"NAMEP1\"\n        set srcintf \"NAMELAN\"\n        set dstintf \"NAMEWAN\"\n        set action accept\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set service \"ALL\"\n        set schedule \"always\"\n        set logtraffic disable\n    next\n    edit 2\n        set name \"NAMEP2\"\n        set srcintf \"NAMELAN\"\n        set dstintf \"NAMEWAN\"\n        set action accept\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set service \"ALL\"\n        set schedule \"always\"\n    next\n    edit 3\n        set name \"NAMEP3\"\n        set status disable\n    next\nend\nnext\nend\n";
        let doc = parse(cfg).unwrap();
        let mut s = Snapshot::from_config(&doc, "x");
        let n = |x: &str| format!("NAME{x}");
        for i in &mut s.interfaces {
            i.rx_errors = Some(5000);
        }
        for (name, security, pmf) in [("S1", "open", ""), ("S2", "wpa2-only-personal", ""), ("S3", "wpa3-sae", "disable")] {
            s.ssids.push(Ssid { name: n(name), ssid: n(name), security: security.into(), pmf: pmf.into(), ..Default::default() });
        }
        let radio = |id, band: &str, width: &str| Radio { id, band: band.into(), mode: "ap".into(), width: Some(width.into()), ..Default::default() };
        s.ap_profiles.push(ApProfile { name: n("PROF"), platform: None, radios: vec![radio(1, "802.11ax-2G", "40MHz"), radio(2, "802.11ax-5G", "160MHz")] });
        for i in 0..11 {
            let r = Radio { channel_util_pct: Some(90.0), noise_dbm: Some(-70.0), clients: Some(60), ..radio(1, "", "") };
            s.aps.push(AccessPoint { name: n(&format!("AP{i}")), profile: Some(n("PROF")), admin_enabled: true, online: Some(false), radios: vec![r], ..Default::default() });
        }
        let port = SwitchPort { name: n("PORT"), admin_up: true, native_vlan: Some(n("VLAN")), errors: Some(5000), ..Default::default() };
        s.switches.push(Switch { id: n("SW"), online: Some(false), poe_budget_w: Some(10.0), poe_used_w: Some(9.9), ports: vec![port], ..Default::default() });
        s.ha = Some(HaInfo { mode: "a-p".into(), group_name: Some(n("HA")), override_enabled: true, ..Default::default() });
        s.live = Some(LiveStatus { mem_pct: Some(90.0), cpu_pct: Some(90.0), ..Default::default() });
        let r = analyze(Some(&doc), &s);
        let page = |parts: &[Part]| html(&s, &r, &Options { parts: parts.to_vec(), ..Default::default() }).split_once("<h2>").unwrap().1.to_string();
        let h = page(&[Part::Findings]);
        assert!(!h.contains("NAME"), "{}", h.split("NAME").map(|x| &x[x.char_indices().rev().nth(80).map_or(0, |c| c.0)..]).collect::<Vec<_>>().join("\n"));
        assert!(!h.contains("#1") && !h.contains('\u{fffd}'), "{h}");
        assert!(h.contains("<h3>A policy allows all sources, destinations and services (2 times)</h3>"), "{h}");
        assert!(h.contains("<h3>A policy is shadowed by an earlier one</h3>") && h.contains("<h3>An SNMP community accepts any host</h3>"), "{h}");
        // With them, every kind of name is there.
        let h = page(&[Part::Findings, Part::Affected]);
        for x in ["ADM", "WAN", "LAN", "VPN", "P1", "P2", "P3", "ADDR", "S1", "S2", "S3", "PROF", "AP0", "SW", "PORT", "HA"] {
            assert!(h.contains(&n(x)), "{x}");
        }
        assert!(!h.contains("NAMECOM") && !h.contains('\u{fffd}'));
    }

    #[test]
    fn only_the_chosen_parts() {
        let doc = parse("#config-version=FGT60F-7.4.8-FW-build2795-250101:opmode=0:vdom=0:user=admin\nconfig system global\n    set hostname \"fw\"\nend\n").unwrap();
        let s = Snapshot::from_config(&doc, "x");
        let r = analyze(Some(&doc), &s);
        let h = html(&s, &r, &Options { parts: vec![Part::Firmware], ..Default::default() });
        assert!(h.contains("<h2>Firmware</h2>") && h.matches("<h2>").count() == 1);
        assert_eq!(t("a\u{202e}b\n<"), "a\u{fffd}b &lt;");
    }
}
