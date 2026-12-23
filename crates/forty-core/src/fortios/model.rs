//! A normalised view of one FortiGate, built from its configuration and
//! (when connected) enriched with live monitor data.
//!
//! The configuration of a `show` export omits default values, so every
//! accessor here applies the FortiOS default when a key is missing (the
//! default of the release that wrote the file, where releases differ).

use serde::{Deserialize, Serialize};

use super::config::{ConfigDoc, Row};
use super::version::FosVersion;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub source: Source,
    pub system: SystemInfo,
    pub ha: Option<HaInfo>,
    pub interfaces: Vec<Interface>,
    pub policies: Vec<Policy>,
    pub switches: Vec<Switch>,
    pub aps: Vec<AccessPoint>,
    pub ssids: Vec<Ssid>,
    pub ap_profiles: Vec<ApProfile>,
    pub vpns: Vec<VpnTunnel>,
    pub sdwan: Option<Sdwan>,
    pub routing: Routing,
    pub objects: ObjectCounts,
    pub admins: Vec<Admin>,
    pub live: Option<LiveStatus>,
    /// Names of objects that edit forms can pick from.
    #[serde(default)]
    pub names: ObjectNames,
}

/// A named object and the VDOM it belongs to (None in single-VDOM mode or for global objects).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamedRef {
    pub name: String,
    pub vdom: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ObjectNames {
    pub addresses: Vec<NamedRef>,
    pub address_groups: Vec<NamedRef>,
    pub services: Vec<NamedRef>,
    pub service_groups: Vec<NamedRef>,
    pub schedules: Vec<NamedRef>,
    /// FortiLink VLAN interfaces usable on switch ports.
    pub switch_vlans: Vec<NamedRef>,
    /// switch-controller security-policy 802-1X entries.
    pub port_security_policies: Vec<NamedRef>,
    /// Virtual IPs and VIP groups.
    #[serde(default)]
    pub vips: Vec<NamedRef>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Source {
    /// "config-file" or "live".
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub collected_at: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SystemInfo {
    pub hostname: String,
    pub alias: Option<String>,
    pub model_code: Option<String>,
    pub model: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub timezone: Option<String>,
    pub vdom_mode: bool,
    pub vdoms: Vec<String>,
    pub admin_https_port: u16,
    pub admin_ssh_port: u16,
    pub admin_timeout_min: u32,
    pub serial: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HaInfo {
    pub mode: String,
    pub group_name: Option<String>,
    pub hbdev: Vec<(String, u32)>,
    pub monitor: Vec<String>,
    pub session_pickup: bool,
    pub override_enabled: bool,
    pub priority: u32,
    pub mgmt_interfaces: bool,
    /// Heartbeat encryption and authentication.
    #[serde(default)]
    pub encryption: bool,
    #[serde(default)]
    pub authentication: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub vdom: Option<String>,
    pub kind: String,
    pub alias: Option<String>,
    pub role: String,
    pub ip: Option<String>,
    pub mode: String,
    pub allowaccess: Vec<String>,
    pub vlanid: Option<u32>,
    pub parent: Option<String>,
    pub members: Vec<String>,
    pub status_up: bool,
    pub description: Option<String>,
    #[serde(default)]
    pub fortilink: bool,
    /// DHCP snooping on this FortiSwitch VLAN.
    #[serde(default)]
    pub dhcp_snooping: bool,
    // Live
    #[serde(default)]
    pub link: Option<bool>,
    #[serde(default)]
    pub speed_mbps: Option<f64>,
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    #[serde(default)]
    pub tx_bytes: Option<u64>,
    #[serde(default)]
    pub rx_errors: Option<u64>,
    #[serde(default)]
    pub tx_errors: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Policy {
    pub id: u32,
    pub seq: usize,
    pub vdom: Option<String>,
    pub name: String,
    pub enabled: bool,
    pub action: String,
    pub srcintf: Vec<String>,
    pub dstintf: Vec<String>,
    pub srcaddr: Vec<String>,
    pub dstaddr: Vec<String>,
    pub service: Vec<String>,
    pub internet_service: bool,
    pub users: Vec<String>,
    /// A source, destination or service is negated ("everything except").
    #[serde(default)]
    pub negated: bool,
    pub schedule: String,
    pub nat: bool,
    pub logtraffic: String,
    pub utm: bool,
    pub profiles: Vec<String>,
    pub comments: Option<String>,
    /// Policy section (global-label), carried forward like the FortiGate GUI does.
    #[serde(default)]
    pub section: Option<String>,
    // Live
    #[serde(default)]
    pub hit_count: Option<u64>,
    #[serde(default)]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub last_used: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SwitchPort {
    pub name: String,
    pub description: Option<String>,
    pub native_vlan: Option<String>,
    pub allowed_vlans: Vec<String>,
    #[serde(default)]
    pub untagged_vlans: Vec<String>,
    #[serde(default)]
    pub allowed_vlans_all: bool,
    #[serde(default)]
    pub security_policy: Option<String>,
    pub admin_up: bool,
    pub poe: Option<bool>,
    #[serde(default)]
    pub loop_guard: bool,
    #[serde(default)]
    pub bpdu_guard: bool,
    // Live
    #[serde(default)]
    pub link_up: Option<bool>,
    #[serde(default)]
    pub speed: Option<String>,
    #[serde(default)]
    pub poe_watts: Option<f64>,
    #[serde(default)]
    pub peer_device: Option<String>,
    #[serde(default)]
    pub peer_is_fortigate: bool,
    #[serde(default)]
    pub errors: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Switch {
    pub id: String,
    pub serial: String,
    pub model: String,
    pub description: Option<String>,
    pub fortilink: Option<String>,
    #[serde(default)]
    pub vdom: Option<String>,
    pub ports: Vec<SwitchPort>,
    // Live
    #[serde(default)]
    pub online: Option<bool>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub uplink_to: Option<String>,
    #[serde(default)]
    pub poe_budget_w: Option<f64>,
    #[serde(default)]
    pub poe_used_w: Option<f64>,
    #[serde(default)]
    pub temperature_c: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Radio {
    pub id: u8,
    pub band: String,
    pub mode: String,
    pub channels: Vec<String>,
    pub width: Option<String>,
    pub darrp: bool,
    pub auto_power: bool,
    pub ssids: Vec<String>,
    // Live
    #[serde(default)]
    pub oper_channel: Option<u32>,
    #[serde(default)]
    pub tx_power_dbm: Option<f64>,
    #[serde(default)]
    pub clients: Option<u32>,
    #[serde(default)]
    pub channel_util_pct: Option<f64>,
    #[serde(default)]
    pub noise_dbm: Option<f64>,
    #[serde(default)]
    pub interfering_aps: Option<u32>,
    #[serde(default)]
    pub tx_retries_pct: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ApProfile {
    pub name: String,
    pub platform: Option<String>,
    pub radios: Vec<Radio>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccessPoint {
    pub serial: String,
    pub name: String,
    pub model: String,
    pub location: Option<String>,
    pub profile: Option<String>,
    pub admin_enabled: bool,
    // Live
    #[serde(default)]
    pub online: Option<bool>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub clients: Option<u32>,
    #[serde(default)]
    pub cpu_pct: Option<f64>,
    #[serde(default)]
    pub mem_pct: Option<f64>,
    #[serde(default)]
    pub uptime_s: Option<u64>,
    #[serde(default)]
    pub radios: Vec<Radio>,
    #[serde(default)]
    pub switch: Option<String>,
    #[serde(default)]
    pub switch_port: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ssid {
    pub name: String,
    pub ssid: String,
    pub security: String,
    pub pmf: String,
    pub broadcast: bool,
    pub local_bridging: bool,
    pub radius_mac_auth: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VpnTunnel {
    pub name: String,
    pub interface: Option<String>,
    pub remote_gw: Option<String>,
    pub ike_version: u8,
    pub proposals: Vec<String>,
    pub dhgrp: Vec<String>,
    pub kind: String,
    pub dpd: String,
    /// An additional post-quantum key exchange (ML-KEM) is configured.
    #[serde(default)]
    pub pqc: bool,
    // Live
    #[serde(default)]
    pub up: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sdwan {
    pub enabled: bool,
    pub members: Vec<String>,
    pub health_checks: Vec<String>,
    pub rules: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Routing {
    pub static_routes: usize,
    pub default_routes: usize,
    pub bgp_as: Option<String>,
    pub bgp_neighbors: usize,
    pub ospf_areas: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ObjectCounts {
    pub addresses: usize,
    pub address_groups: usize,
    pub services: usize,
    pub service_groups: usize,
    pub vips: usize,
    pub ippools: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Admin {
    pub name: String,
    pub profile: String,
    pub trusted_hosts: Vec<String>,
    pub two_factor: bool,
    pub remote: bool,
    pub api: bool,
}

/// Live-only numbers from the monitor API.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LiveStatus {
    pub cpu_pct: Option<f64>,
    pub mem_pct: Option<f64>,
    pub sessions: Option<u64>,
    pub session_rate: Option<f64>,
    pub uptime_s: Option<u64>,
    pub ha_peers: Vec<HaPeer>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HaPeer {
    pub hostname: String,
    pub serial: String,
    pub role: String,
    pub priority: Option<u32>,
}

// ----- Building from config ------------------------------------------------

/// Map a config-version model code to a marketing name (best effort).
pub fn model_name(code: &str) -> Option<String> {
    // FG4H0F → FortiGate-400F, FG1K0F → FortiGate-1000F, FG100F, FGT60F …
    let c = code.trim_start_matches("FGT").trim_start_matches("FG").trim_start_matches("FWF");
    let wifi = code.starts_with("FWF");
    let mut chars = c.chars();
    let a = chars.next()?;
    let rest: String = chars.collect();
    let mult = match rest.chars().next()? {
        'H' => Some(100u32),
        'K' => Some(1000),
        _ => None,
    };
    let name = if let Some(m) = mult {
        let digit = a.to_digit(10)?;
        let tail: String = rest.chars().skip(1).collect();
        let tail_digit: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        let suffix: String = tail.chars().skip_while(|c| c.is_ascii_digit()).collect();
        let extra: u32 = tail_digit.parse().unwrap_or(0);
        format!("{}{}", digit * m + extra * if m == 1000 { 100 } else { 1 }, suffix)
    } else {
        c.to_string()
    };
    Some(format!("{}-{}", if wifi { "FortiWiFi" } else { "FortiGate" }, name))
}

/// FortiAP / FortiSwitch model from serial prefix (best effort).
pub fn device_model_from_serial(sn: &str) -> String {
    if let Some(r) = sn.strip_prefix("FP") {
        let m: String = r.chars().take_while(|c| c.is_ascii_alphanumeric()).take(4).collect();
        return format!("FAP-{m}");
    }
    if let Some(r) = sn.strip_prefix("FS") {
        // FS1E48T4… → FS-1048E ; FS3E32T… → FS-3032E
        let b: Vec<char> = r.chars().collect();
        if b.len() >= 4 && b[0].is_ascii_digit() && b[1].is_ascii_alphabetic() && b[2].is_ascii_digit() {
            return format!("FS-{}0{}{}{}", b[0], b[2], b[3], b[1]);
        }
    }
    if let Some(r) = sn.strip_prefix('S') {
        // S648FF… → FS-648F ; S124FP… → FS-124F
        let m: String = r.chars().take(4).collect();
        if m.len() == 4 && m[..3].chars().all(|c| c.is_ascii_digit()) {
            return format!("FS-{m}");
        }
    }
    sn.chars().take(6).collect()
}

fn parse_u32(s: Option<&str>, default: u32) -> u32 {
    s.and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn ip_mask(r: &Row) -> Option<String> {
    let v = r.values("ip");
    match v {
        [ip, mask] if ip != "0.0.0.0" => Some(format!("{ip}/{}", mask_bits(mask))),
        [ipmask] if !ipmask.starts_with("0.0.0.0") => Some(ipmask.clone()),
        _ => None,
    }
}

pub fn mask_bits(mask: &str) -> u32 {
    mask.split('.').filter_map(|o| o.parse::<u8>().ok()).map(|o| o.count_ones()).sum()
}

impl Snapshot {
    pub fn from_config(doc: &ConfigDoc, label: &str) -> Self {
        let mut s = Snapshot {
            source: Source { kind: "config-file".into(), label: label.into(), collected_at: None },
            ..Default::default()
        };

        // System
        let g = doc.first("system global");
        let code = doc.header("config-version").map(|v| v.split('-').next().unwrap_or("").to_string());
        let version = doc
            .header("config-version")
            .and_then(|v| v.split('-').nth(1).map(str::to_string));
        s.system = SystemInfo {
            hostname: g.and_then(|g| g.get("hostname")).unwrap_or("FortiGate").to_string(),
            alias: g.and_then(|g| g.get("alias")).map(str::to_string),
            model: code.as_deref().and_then(model_name),
            model_code: code,
            version,
            build: doc.header("buildno").map(str::to_string),
            timezone: g.and_then(|g| g.get("timezone")).map(str::to_string),
            vdom_mode: doc.multi_vdom(),
            vdoms: doc.vdoms().into_iter().map(String::from).collect(),
            admin_https_port: parse_u32(g.and_then(|g| g.get("admin-sport")), 443) as u16,
            admin_ssh_port: parse_u32(g.and_then(|g| g.get("admin-ssh-port")), 22) as u16,
            admin_timeout_min: parse_u32(g.and_then(|g| g.get("admintimeout")), 5),
            serial: None,
        };

        // HA
        if let Some(h) = doc.first("system ha") {
            let mode = h.get_or("mode", "standalone").to_string();
            if mode != "standalone" {
                let hb = h.values("hbdev").unwrap_or(&[]);
                s.ha = Some(HaInfo {
                    mode,
                    group_name: h.get("group-name").map(str::to_string),
                    hbdev: hb.chunks(2).map(|c| (c[0].clone(), c.get(1).and_then(|p| p.parse().ok()).unwrap_or(0))).collect(),
                    monitor: h.values("monitor").map(<[String]>::to_vec).unwrap_or_default(),
                    session_pickup: h.is("session-pickup", "enable"),
                    override_enabled: h.is("override", "enable"),
                    priority: parse_u32(h.get("priority"), 128),
                    mgmt_interfaces: h.sub("ha-mgmt-interfaces").is_some_and(|m| m.row_count() > 0),
                    encryption: h.is("encryption", "enable"),
                    authentication: h.is("authentication", "enable"),
                });
            }
        }

        // Interfaces
        for (_, r) in doc.rows("system interface") {
            s.interfaces.push(Interface {
                name: r.key.to_string(),
                vdom: r.get("vdom").map(str::to_string),
                // A backup leaves the type out for VLAN interfaces.
                kind: r.get_or("type", if r.get("vlanid").is_some() { "vlan" } else { "physical" }).to_string(),
                alias: r.get("alias").map(str::to_string),
                role: r.get_or("role", "undefined").to_string(),
                ip: ip_mask(&r),
                mode: r.get_or("mode", "static").to_string(),
                allowaccess: r.values("allowaccess").to_vec(),
                vlanid: r.get("vlanid").and_then(|v| v.parse().ok()),
                parent: r.get("interface").map(str::to_string),
                members: r.values("member").to_vec(),
                status_up: !r.is("status", "down"),
                description: r.get("description").map(str::to_string),
                fortilink: r.is("fortilink", "enable"),
                dhcp_snooping: r.is("switch-controller-dhcp-snooping", "enable"),
                ..Default::default()
            });
        }

        // Policies
        let mut section: Option<(Option<String>, String)> = None;
        for (seq, (vdom, r)) in doc.rows("firewall policy").into_iter().enumerate() {
            // global-label starts a section that runs until the next label (per VDOM).
            let vd = vdom.map(str::to_string);
            if section.as_ref().is_some_and(|(v, _)| *v != vd) {
                section = None;
            }
            if let Some(l) = r.get("global-label") {
                section = Some((vd.clone(), l.to_string()));
            }
            let profiles: Vec<String> = [
                "av-profile",
                "webfilter-profile",
                "dnsfilter-profile",
                "ips-sensor",
                "application-list",
                "file-filter-profile",
                "ssl-ssh-profile",
            ]
            .iter()
            .filter_map(|k| r.get(k).map(|v| format!("{k}: {v}")))
            .collect();
            let mut users = r.values("groups").to_vec();
            users.extend(r.values("users").to_vec());
            s.policies.push(Policy {
                id: r.key.parse().unwrap_or(0),
                seq,
                vdom: vdom.map(str::to_string),
                name: r.get_or("name", "").to_string(),
                enabled: !r.is("status", "disable"),
                action: r.get_or("action", "deny").to_string(),
                srcintf: r.values("srcintf").to_vec(),
                dstintf: r.values("dstintf").to_vec(),
                srcaddr: {
                    let mut v = r.values("srcaddr").to_vec();
                    v.extend(r.values("internet-service-src-name").to_vec());
                    v
                },
                dstaddr: {
                    let mut v = r.values("dstaddr").to_vec();
                    v.extend(r.values("internet-service-name").to_vec());
                    v
                },
                service: r.values("service").to_vec(),
                internet_service: r.is("internet-service", "enable") || r.is("internet-service-src", "enable"),
                users,
                negated: ["srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service-negate", "internet-service-src-negate"].iter().any(|k| r.is(k, "enable")),
                schedule: r.get_or("schedule", "always").to_string(),
                nat: r.is("nat", "enable"),
                logtraffic: r.get_or("logtraffic", "utm").to_string(),
                utm: r.is("utm-status", "enable"),
                profiles,
                comments: r.get("comments").map(str::to_string),
                section: section.as_ref().map(|(_, l)| l.clone()),
                ..Default::default()
            });
        }

        // Switches
        for (vdom, r) in doc.rows("switch-controller managed-switch") {
            let sn = r.get_or("sn", r.key).to_string();
            let ports = r
                .sub("ports")
                .map(|p| {
                    p.rows()
                        .map(|pr| SwitchPort {
                            name: pr.key.to_string(),
                            description: pr.get("description").map(str::to_string),
                            native_vlan: pr.get("vlan").map(str::to_string),
                            allowed_vlans: pr.values("allowed-vlans").to_vec(),
                            untagged_vlans: pr.values("untagged-vlans").to_vec(),
                            allowed_vlans_all: pr.is("allowed-vlans-all", "enable"),
                            security_policy: pr.get("port-security-policy").map(str::to_string),
                            admin_up: !pr.is("status", "down"),
                            poe: pr.get("poe-status").map(|v| v == "enable"),
                            loop_guard: pr.is("loop-guard", "enabled"),
                            bpdu_guard: pr.is("stp-bpdu-guard", "enabled"),
                            ..Default::default()
                        })
                        .collect()
                })
                .unwrap_or_default();
            s.switches.push(Switch {
                id: r.key.to_string(),
                model: device_model_from_serial(&sn),
                serial: sn,
                description: r.get("description").map(str::to_string),
                fortilink: r.get("fsw-wan1-peer").map(str::to_string),
                vdom: vdom.map(str::to_string),
                ports,
                ..Default::default()
            });
        }

        // AP profiles
        for (_, r) in doc.rows("wireless-controller wtp-profile") {
            let mut radios = Vec::new();
            for i in 1..=4u8 {
                if let Some(rs) = r.sub(&format!("radio-{i}")) {
                    let mode = rs.get_or("mode", "ap").to_string();
                    let band = rs.values("band").map(|b| b.join(" ")).unwrap_or_default();
                    let mut ssids = rs.values("vaps").map(<[String]>::to_vec).unwrap_or_default();
                    for k in ["vap1", "vap2", "vap3", "vap4", "vap5", "vap6", "vap7", "vap8"] {
                        if let Some(v) = rs.get(k) {
                            if !ssids.iter().any(|s| s == v) {
                                ssids.push(v.to_string());
                            }
                        }
                    }
                    radios.push(Radio {
                        id: i,
                        band,
                        mode,
                        channels: rs.values("channel").map(<[String]>::to_vec).unwrap_or_default(),
                        width: rs.get("channel-bonding").map(str::to_string),
                        darrp: rs.is("darrp", "enable"),
                        auto_power: rs.is("auto-power-level", "enable"),
                        ssids,
                        ..Default::default()
                    });
                }
            }
            s.ap_profiles.push(ApProfile {
                name: r.key.to_string(),
                platform: r.sub("platform").and_then(|p| p.get("type")).map(str::to_string),
                radios,
            });
        }

        // APs
        for (_, r) in doc.rows("wireless-controller wtp") {
            s.aps.push(AccessPoint {
                serial: r.key.to_string(),
                name: r.get_or("name", r.key).to_string(),
                model: device_model_from_serial(r.key),
                location: r.get("location").map(str::to_string),
                profile: r.get("wtp-profile").map(str::to_string),
                admin_enabled: !r.is("admin", "discovered") && !r.is("admin", "disable"),
                ..Default::default()
            });
        }

        // SSIDs
        for (_, r) in doc.rows("wireless-controller vap") {
            s.ssids.push(Ssid {
                name: r.key.to_string(),
                ssid: r.get_or("ssid", r.key).to_string(),
                security: r.get_or("security", "wpa2-only-personal").to_string(),
                pmf: r.get_or("pmf", "disable").to_string(),
                broadcast: !r.is("broadcast-ssid", "disable"),
                local_bridging: r.is("local-bridging", "enable"),
                radius_mac_auth: r.is("radius-mac-auth", "enable"),
            });
        }

        // VPN
        let fos8 = s.system.version.as_deref().and_then(FosVersion::find).is_some_and(|v| v.at_least(8, 0));
        let default_dh: &[&str] = if fos8 { &["20", "21"] } else { &["14", "5"] };
        for (_, r) in doc.rows("vpn ipsec phase1-interface") {
            s.vpns.push(VpnTunnel {
                name: r.key.to_string(),
                interface: r.get("interface").map(str::to_string),
                remote_gw: r.get("remote-gw").map(str::to_string),
                ike_version: parse_u32(r.get("ike-version"), if fos8 { 2 } else { 1 }) as u8,
                proposals: r.values("proposal").to_vec(),
                dhgrp: if r.values("dhgrp").is_empty() { default_dh.iter().map(|g| g.to_string()).collect() } else { r.values("dhgrp").to_vec() },
                kind: r.get_or("type", "static").to_string(),
                dpd: r.get_or("dpd", "on-demand").to_string(),
                pqc: (1..=7).any(|i| r.values(&format!("addke{i}")).iter().any(|v| v.starts_with("ml-kem") || v.starts_with("kyber"))),
                up: None,
            });
        }

        // SD-WAN
        if let Some(sd) = doc.first("system sdwan") {
            s.sdwan = Some(Sdwan {
                enabled: sd.is("status", "enable"),
                members: sd
                    .sub("members")
                    .map(|m| m.rows().map(|r| r.get_or("interface", r.key).to_string()).collect())
                    .unwrap_or_default(),
                health_checks: sd.sub("health-check").map(|m| m.rows().map(|r| r.key.to_string()).collect()).unwrap_or_default(),
                rules: sd.sub("service").map(|m| m.row_count()).unwrap_or(0),
            });
        }

        // Routing
        let statics = doc.rows("router static");
        s.routing.static_routes = statics.len();
        s.routing.default_routes = statics
            .iter()
            .filter(|(_, r)| {
                let d = r.values("dst");
                d.is_empty() || (d.first().map(String::as_str) == Some("0.0.0.0") && d.get(1).map(String::as_str) == Some("0.0.0.0"))
            })
            .count();
        if let Some(b) = doc.first("router bgp") {
            s.routing.bgp_as = b.get("as").map(str::to_string).filter(|a| a != "0");
            s.routing.bgp_neighbors = b.sub("neighbor").map(|n| n.row_count()).unwrap_or(0)
                + b.sub("neighbor-group").map(|n| n.row_count()).unwrap_or(0);
        }
        if let Some(o) = doc.first("router ospf") {
            s.routing.ospf_areas = o.sub("area").map(|a| a.rows().map(|r| r.key.to_string()).collect()).unwrap_or_default();
        }

        s.objects = ObjectCounts {
            addresses: doc.rows("firewall address").len(),
            address_groups: doc.rows("firewall addrgrp").len(),
            services: doc.rows("firewall service custom").len(),
            service_groups: doc.rows("firewall service group").len(),
            vips: doc.rows("firewall vip").len(),
            ippools: doc.rows("firewall ippool").len(),
        };

        let names = |path: &str| -> Vec<NamedRef> {
            doc.rows(path)
                .into_iter()
                .map(|(v, r)| NamedRef { name: r.key.to_string(), vdom: v.map(str::to_string) })
                .collect()
        };
        let fortilink: Vec<&str> = s.interfaces.iter().filter(|i| i.fortilink).map(|i| i.name.as_str()).collect();
        let switch_vlans = s
            .interfaces
            .iter()
            .filter(|i| i.parent.as_deref().is_some_and(|p| fortilink.contains(&p)))
            .map(|i| NamedRef { name: i.name.clone(), vdom: i.vdom.clone() })
            .collect();
        let mut schedules = names("firewall schedule recurring");
        schedules.extend(names("firewall schedule onetime"));
        schedules.extend(names("firewall schedule group"));
        if !schedules.iter().any(|n| n.name == "always") {
            schedules.insert(0, NamedRef { name: "always".into(), vdom: None });
        }
        s.names = ObjectNames {
            addresses: names("firewall address"),
            address_groups: names("firewall addrgrp"),
            services: names("firewall service custom"),
            service_groups: names("firewall service group"),
            schedules,
            switch_vlans,
            port_security_policies: names("switch-controller security-policy 802-1X"),
            vips: names("firewall vip").into_iter().chain(names("firewall vipgrp")).collect(),
        };

        for (_, r) in doc.rows("system admin") {
            let mut hosts = Vec::new();
            for i in 1..=10 {
                let v = r.values(&format!("trusthost{i}"));
                if !v.is_empty() && !(v.first().map(String::as_str) == Some("0.0.0.0")) {
                    hosts.push(v.join(" "));
                }
            }
            s.admins.push(Admin {
                name: r.key.to_string(),
                profile: r.get_or("accprofile", "").to_string(),
                trusted_hosts: hosts,
                two_factor: r.get("two-factor").is_some_and(|v| v != "disable"),
                remote: r.is("remote-auth", "enable") || r.get("wildcard").is_some(),
                api: false,
            });
        }
        for (_, r) in doc.rows("system api-user") {
            let hosts = r
                .sub("trusthost")
                .map(|t| t.rows().map(|h| h.values("ipv4-trusthost").join(" ")).filter(|h| !h.starts_with("0.0.0.0")).collect())
                .unwrap_or_default();
            s.admins.push(Admin {
                name: r.key.to_string(),
                profile: r.get_or("accprofile", "").to_string(),
                trusted_hosts: hosts,
                two_factor: false,
                remote: false,
                api: true,
            });
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names() {
        assert_eq!(model_name("FG4H0F").as_deref(), Some("FortiGate-400F"));
        assert_eq!(model_name("FG1K0F").as_deref(), Some("FortiGate-1000F"));
        assert_eq!(model_name("FG1H0F").as_deref(), Some("FortiGate-100F"));
        assert_eq!(model_name("FGT60F").as_deref(), Some("FortiGate-60F"));
        assert_eq!(device_model_from_serial("FP441KTF00000001"), "FAP-441K");
        assert_eq!(device_model_from_serial("S648FFTV00000001"), "FS-648F");
        assert_eq!(device_model_from_serial("FS1E48T400000001"), "FS-1048E");
    }
}
