//! Object-level differences between two FortiOS configurations: which
//! policies, addresses, interfaces … were added, removed or changed, and
//! which settings changed inside them.

use std::collections::BTreeMap;

use serde::Serialize;

use super::config::{ConfigDoc, Item, Section};
use crate::redact::is_secret_field;

/// Sections that matter most when reviewing a change; shown first.
pub const IMPORTANT: &[&str] = &[
    "firewall policy",
    "firewall local-in-policy",
    "firewall address",
    "firewall addrgrp",
    "firewall vip",
    "firewall vipgrp",
    "firewall ippool",
    "firewall service custom",
    "firewall service group",
    "firewall shaping-policy",
    "system interface",
    "system zone",
    "system admin",
    "system api-user",
    "system global",
    "system ha",
    "system dns",
    "system ntp",
    "system settings",
    "system sdwan",
    "router static",
    "router bgp",
    "router ospf",
    "vpn ipsec phase1-interface",
    "vpn ipsec phase2-interface",
    "vpn ssl settings",
    "user local",
    "user group",
    "switch-controller managed-switch",
    "switch-controller security-policy 802-1X",
    "wireless-controller wtp",
    "wireless-controller wtp-profile",
    "wireless-controller vap",
    "log setting",
    "log fortianalyzer setting",
];

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct FieldChange {
    pub field: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ObjectChange {
    /// "added", "removed" or "changed".
    pub kind: String,
    /// Row key (`edit` name or id), empty for settings blocks.
    pub key: String,
    /// The row's `name` or `comments`, when it has one (policies use ids).
    pub label: Option<String>,
    pub fields: Vec<FieldChange>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SectionDiff {
    pub vdom: Option<String>,
    pub section: String,
    pub important: bool,
    pub changes: Vec<ObjectChange>,
}

/// object path -> (section, vdom, key) and its settings
type Flat = BTreeMap<String, (String, Option<String>, String, BTreeMap<String, String>)>;

fn mask(section: &str, field: &str, v: &str) -> String {
    // FortiOS salts these again for every export, so a new value does not mean
    // a new password.
    if v.starts_with("ENC ") || (v.starts_with("-----BEGIN") && v.contains("PRIVATE KEY")) {
        "(encrypted by FortiOS)".into()
    } else if field.contains("secret") || is_secret_field(section, field) {
        format!("(secret #{})", &crate::crypto::sha256_hex(v.as_bytes())[..8])
    } else {
        v.to_string()
    }
}

fn flatten(doc: &ConfigDoc) -> Flat {
    let mut out = Flat::new();
    if doc.multi_vdom() {
        if let Some(g) = doc.root.sub("global") {
            walk(g, None, "", "", &mut out);
        }
        // A backup has an empty `config vdom` block that declares the VDOMs
        // and then one block per VDOM with its settings.
        for i in &doc.root.items {
            if let Item::Config { path, body } = i {
                if path == "vdom" {
                    for r in body.rows() {
                        walk(r.body, Some(r.key), "", "", &mut out);
                    }
                }
            }
        }
    } else {
        walk(&doc.root, None, "", "", &mut out);
    }
    out
}

/// `section` is the config path of the nearest table or settings block,
/// `obj` the path of the object inside it.
fn walk(s: &Section, vdom: Option<&str>, section: &str, obj: &str, out: &mut Flat) {
    for i in &s.items {
        match i {
            Item::Set { key, values } => {
                let id = format!("{}|{section}|{obj}", vdom.unwrap_or(""));
                let e = out.entry(id).or_insert_with(|| (section.to_string(), vdom.map(String::from), obj.to_string(), BTreeMap::new()));
                e.3.insert(key.clone(), mask(section, key, &values.join(" ")));
            }
            Item::Unset { .. } => {}
            Item::Config { path, body } => {
                if section.is_empty() || obj.is_empty() {
                    // A new top-level (or settings-nested) section.
                    let sec = if section.is_empty() { path.clone() } else { format!("{section} {path}") };
                    walk(body, vdom, &sec, "", out);
                } else {
                    // A table inside an object (e.g. ports of a switch): keep it on the object.
                    walk(body, vdom, section, &format!("{obj} › {path}"), out);
                }
            }
            Item::Edit { key, body } => {
                let o = if obj.is_empty() { key.clone() } else { format!("{obj} › {key}") };
                let id = format!("{}|{section}|{o}", vdom.unwrap_or(""));
                out.entry(id).or_insert_with(|| (section.to_string(), vdom.map(String::from), o.clone(), BTreeMap::new()));
                walk(body, vdom, section, &o, out);
            }
        }
    }
}

fn label(fields: &BTreeMap<String, String>) -> Option<String> {
    fields.get("name").or_else(|| fields.get("comments")).or_else(|| fields.get("alias")).cloned()
}

pub fn diff_docs(old: &ConfigDoc, new: &ConfigDoc) -> Vec<SectionDiff> {
    let a = flatten(old);
    let b = flatten(new);
    let mut by_section: BTreeMap<(Option<String>, String), Vec<ObjectChange>> = BTreeMap::new();
    for (id, (sec, vd, key, fa)) in &a {
        match b.get(id) {
            None => by_section.entry((vd.clone(), sec.clone())).or_default().push(ObjectChange {
                kind: "removed".into(),
                key: key.clone(),
                label: label(fa),
                fields: vec![],
            }),
            Some((_, _, _, fb)) => {
                let mut fields = Vec::new();
                for (f, v) in fa {
                    match fb.get(f) {
                        Some(w) if w == v => {}
                        w => fields.push(FieldChange { field: f.clone(), old: Some(v.clone()), new: w.cloned() }),
                    }
                }
                for (f, w) in fb {
                    if !fa.contains_key(f) {
                        fields.push(FieldChange { field: f.clone(), old: None, new: Some(w.clone()) });
                    }
                }
                if !fields.is_empty() {
                    by_section.entry((vd.clone(), sec.clone())).or_default().push(ObjectChange {
                        kind: "changed".into(),
                        key: key.clone(),
                        label: label(fb).or_else(|| label(fa)),
                        fields,
                    });
                }
            }
        }
    }
    for (id, (sec, vd, key, fb)) in &b {
        if !a.contains_key(id) {
            by_section.entry((vd.clone(), sec.clone())).or_default().push(ObjectChange {
                kind: "added".into(),
                key: key.clone(),
                label: label(fb),
                fields: fb.iter().map(|(f, v)| FieldChange { field: f.clone(), old: None, new: Some(v.clone()) }).collect(),
            });
        }
    }
    let mut out: Vec<SectionDiff> = by_section
        .into_iter()
        .map(|((vdom, section), changes)| SectionDiff { important: IMPORTANT.contains(&section.as_str()), vdom, section, changes })
        .collect();
    out.sort_by_key(|d| (!d.important, IMPORTANT.iter().position(|s| *s == d.section).unwrap_or(usize::MAX), d.vdom.clone(), d.section.clone()));
    out
}

/// One line per section, e.g. "firewall policy: 1 added, 2 changed".
pub fn summary(diffs: &[SectionDiff]) -> Vec<String> {
    diffs
        .iter()
        .take(12)
        .map(|d| {
            let n = |k: &str| d.changes.iter().filter(|c| c.kind == k).count();
            let parts: Vec<String> = [("added", n("added")), ("removed", n("removed")), ("changed", n("changed"))]
                .iter()
                .filter(|(_, c)| *c > 0)
                .map(|(k, c)| format!("{c} {k}"))
                .collect();
            match &d.vdom {
                Some(v) => format!("[{v}] {}: {}", d.section, parts.join(", ")),
                None => format!("{}: {}", d.section, parts.join(", ")),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fortios::config::parse;

    #[test]
    fn finds_object_changes() {
        let a = parse("config firewall policy\n    edit 1\n        set name \"lan-out\"\n        set action accept\n    next\n    edit 2\n        set name \"old\"\n    next\nend\nconfig system admin\n    edit \"admin\"\n        set password ENC abc\n    next\nend\n").unwrap();
        let b = parse("config firewall policy\n    edit 1\n        set name \"lan-out\"\n        set action deny\n    next\n    edit 3\n        set name \"new\"\n    next\nend\nconfig system admin\n    edit \"admin\"\n        set password ENC xyz\n    next\nend\n").unwrap();
        let d = diff_docs(&a, &b);
        assert_eq!(d[0].section, "firewall policy");
        let kinds: Vec<_> = d[0].changes.iter().map(|c| (c.kind.as_str(), c.key.as_str())).collect();
        assert!(kinds.contains(&("changed", "1")));
        assert!(kinds.contains(&("removed", "2")));
        assert!(kinds.contains(&("added", "3")));
        let ch = d[0].changes.iter().find(|c| c.key == "1").unwrap();
        assert_eq!(ch.fields, vec![FieldChange { field: "action".into(), old: Some("accept".into()), new: Some("deny".into()) }]);
        // FortiOS salts ENC values anew for every export: that is not a change.
        assert!(d.iter().all(|s| s.section != "system admin"));
        // Other secrets are masked but a change still shows.
        let m = |v: &str| mask("system x", "passwd", v);
        assert!(m("one").starts_with("(secret #") && m("one") != m("two"));
        assert!(mask("system snmp community", "name", "public").starts_with("(secret #"));
        assert_eq!(mask("firewall policy", "name", "public"), "public");
        assert_eq!(summary(&d)[0], "firewall policy: 1 added, 1 removed, 1 changed");
    }

    #[test]
    fn sees_changes_in_every_vdom_block() {
        let t = |n: &str| format!("config vdom\nedit root\nnext\nedit b\nnext\nend\nconfig global\nconfig system global\n    set hostname \"x\"\nend\nend\nconfig vdom\nedit root\nconfig firewall policy\n    edit 1\n        set name \"a\"\n    next\nend\nnext\nend\nconfig vdom\nedit b\nconfig firewall policy\n    edit 1\n        set name \"{n}\"\n    next\nend\nnext\nend\n");
        let d = diff_docs(&parse(&t("one")).unwrap(), &parse(&t("two")).unwrap());
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!((d[0].vdom.as_deref(), d[0].changes[0].key.as_str()), (Some("b"), "1"));
    }
}
