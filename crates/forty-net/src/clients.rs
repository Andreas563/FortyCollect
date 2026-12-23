//! Clients: every device the FortiGate knows about, merged by MAC address
//! from the device inventory, Wi-Fi clients, FortiSwitch MAC tables, DHCP
//! leases and the ARP table.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::collect::{num, per_vdom, text};
use crate::rest::RestClient;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Client {
    pub mac: String,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub os: Option<String>,
    pub user: Option<String>,
    /// FortiGate interface (VLAN interface) the client was seen on.
    pub interface: Option<String>,
    pub vlan: Option<u32>,
    /// "wifi", "wired" or "unknown".
    pub connection: String,
    pub ssid: Option<String>,
    pub ap: Option<String>,
    pub band: Option<String>,
    pub signal_dbm: Option<f64>,
    pub switch: Option<String>,
    pub port: Option<String>,
    pub online: Option<bool>,
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClientsReport {
    pub clients: Vec<Client>,
    /// Endpoint → error, for sources that could not be read.
    pub errors: Vec<String>,
}

pub fn norm_mac(m: &str) -> Option<String> {
    let hex: String = m.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    if hex.len() != 12 {
        return None;
    }
    Some(hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("00")).collect::<Vec<_>>().join(":"))
}

fn rows(v: &Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a.clone(),
        _ => vec![],
    }
}

fn set<T: Clone>(slot: &mut Option<T>, v: Option<T>) {
    if slot.is_none() {
        *slot = v;
    }
}

/// Merge the raw monitor results. Kept separate from the network code so it
/// can be tested.
pub fn merge(device_query: &[Value], wifi: &[Value], detected: &[Value], dhcp: &[Value], arp: &[Value]) -> Vec<Client> {
    let mut m: BTreeMap<String, Client> = BTreeMap::new();
    let mut entry = |mac: Option<String>, src: &str| -> Option<String> {
        let mac = norm_mac(&mac?)?;
        let c = m.entry(mac.clone()).or_insert_with(|| Client { mac: mac.clone(), connection: "unknown".into(), ..Default::default() });
        if !c.sources.iter().any(|s| s == src) {
            c.sources.push(src.into());
        }
        Some(mac)
    };
    let mut todo: Vec<(String, &Value, &str)> = Vec::new();
    for (list, src) in [(device_query, "device"), (wifi, "wifi"), (detected, "switch"), (dhcp, "dhcp"), (arp, "arp")] {
        for v in list {
            if let Some(mac) = entry(text(v, &["mac", "mac_address", "mac-address", "macaddr"]), src) {
                todo.push((mac, v, src));
            }
        }
    }
    for (mac, v, src) in todo {
        let c = m.get_mut(&mac).expect("inserted above");
        match src {
            "wifi" => {
                c.connection = "wifi".into();
                set(&mut c.ip, text(v, &["ip", "ipv4_address"]));
                set(&mut c.ssid, text(v, &["ssid", "vap_name"]));
                c.ap = text(v, &["wtp_name", "wtp_id"]).or(c.ap.take());
                set(&mut c.band, text(v, &["band", "radio_type"]));
                set(&mut c.signal_dbm, num(v, &["signal", "rssi"]));
                set(&mut c.hostname, text(v, &["host", "hostname"]));
                set(&mut c.os, text(v, &["os", "os_name"]));
                set(&mut c.vendor, text(v, &["manufacturer"]));
                set(&mut c.user, text(v, &["user"]));
                set(&mut c.vlan, num(v, &["vlan_id", "vlanid"]).map(|n| n as u32));
                c.online = Some(true);
            }
            "switch" => {
                if c.connection == "unknown" {
                    c.connection = "wired".into();
                }
                set(&mut c.switch, text(v, &["switch_id", "switch", "fortiswitch_id"]));
                set(&mut c.port, text(v, &["port_name", "port", "fortiswitch_port_name"]));
                set(&mut c.vlan, num(v, &["vlan_id", "vlan"]).map(|n| n as u32));
            }
            "device" => {
                set(&mut c.ip, text(v, &["ipv4_address", "ip", "ip_addr"]));
                set(&mut c.hostname, text(v, &["hostname", "host"]));
                set(&mut c.vendor, text(v, &["hardware_vendor", "vendor", "manufacturer"]));
                set(&mut c.os, text(v, &["os_name", "os"]));
                set(&mut c.user, text(v, &["user", "user_info"]));
                set(&mut c.interface, text(v, &["detected_interface", "interface"]));
                set(&mut c.switch, text(v, &["fortiswitch_id", "fortiswitch"]));
                set(&mut c.port, text(v, &["fortiswitch_port_name", "fortiswitch_port"]));
                set(&mut c.ap, text(v, &["fortiap_name", "fortiap_id", "wtp_name"]));
                set(&mut c.ssid, text(v, &["ssid"]));
                if c.online.is_none() {
                    c.online = v.get("is_online").and_then(Value::as_bool);
                }
                if c.ap.is_some() || c.ssid.is_some() {
                    c.connection = "wifi".into();
                } else if c.switch.is_some() && c.connection == "unknown" {
                    c.connection = "wired".into();
                }
            }
            "dhcp" => {
                set(&mut c.ip, text(v, &["ip"]));
                set(&mut c.hostname, text(v, &["hostname"]));
                set(&mut c.interface, text(v, &["interface"]));
            }
            _ => {
                set(&mut c.ip, text(v, &["ip"]));
                set(&mut c.interface, text(v, &["interface"]));
            }
        }
    }
    m.into_values().collect()
}

/// With `multi_vdom` every VDOM is read, not only the one of the API user.
pub async fn fetch(rest: &RestClient, multi_vdom: bool) -> ClientsReport {
    let paths = [
        "/api/v2/monitor/user/device/query",
        "/api/v2/monitor/wifi/client",
        "/api/v2/monitor/switch-controller/detected-device",
        "/api/v2/monitor/system/dhcp",
        "/api/v2/monitor/network/arp",
    ];
    let all = if multi_vdom { "?vdom=*" } else { "" };
    let mut got = rest.get_many(paths.iter().map(|p| format!("{p}{all}")).collect()).await;
    let mut lists: Vec<Vec<Value>> = Vec::new();
    let mut errors = Vec::new();
    for p in paths {
        match got.take(&format!("{p}{all}")) {
            Ok(v) => {
                // DHCP returns results per interface or a flat list.
                let mut l: Vec<Value> = per_vdom(&v).into_iter().flat_map(|(_, r)| rows(r)).collect();
                if l.iter().all(|x| x.get("list").is_some()) && !l.is_empty() {
                    l = l.iter().flat_map(|x| rows(&x["list"])).collect();
                }
                lists.push(l);
            }
            Err(e) => {
                errors.push(format!("{p}: {e}"));
                lists.push(vec![]);
            }
        }
    }
    ClientsReport { clients: merge(&lists[0], &lists[1], &lists[2], &lists[3], &lists[4]), errors }
}

fn is_ipv4(s: &str) -> bool {
    let p: Vec<&str> = s.split('.').collect();
    p.len() == 4 && p.iter().all(|x| x.parse::<u8>().is_ok())
}

/// Build clients from CLI output when the REST monitor API is not available:
/// `get system arp` and `execute dhcp lease-list`.
pub fn from_cli(arp: &str, dhcp: &str) -> Vec<Client> {
    let mut m: BTreeMap<String, Client> = BTreeMap::new();
    fn get<'a>(m: &'a mut BTreeMap<String, Client>, mac: &str, src: &str) -> Option<&'a mut Client> {
        let mac = norm_mac(mac)?;
        let c = m.entry(mac.clone()).or_insert_with(|| Client { mac, connection: "unknown".into(), ..Default::default() });
        if !c.sources.iter().any(|s| s == src) {
            c.sources.push(src.into());
        }
        Some(c)
    }
    // Address  Age(min)  Hardware Addr  Interface
    for l in arp.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.len() >= 4 && is_ipv4(t[0]) {
            if let Some(c) = get(&mut m, t[2], "arp") {
                set(&mut c.ip, Some(t[0].to_string()));
                set(&mut c.interface, Some(t[3].to_string()));
            }
        }
    }
    // <interface>
    //   IP  MAC-Address  Hostname  VCI  SSID  AP  SERVER-ID  Expiry
    let mut iface: Option<String> = None;
    for l in dhcp.lines() {
        let t: Vec<&str> = l.split_whitespace().collect();
        if t.len() == 1 && !is_ipv4(t[0]) {
            iface = Some(t[0].to_string());
            continue;
        }
        if t.len() >= 2 && is_ipv4(t[0]) && norm_mac(t[1]).is_some() {
            let host = t.get(2).filter(|h| {
                !["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(h) && h.parse::<u32>().is_err() && !h.starts_with("MSFT") && !h.starts_with("android-dhcp") && !h.starts_with("udhcp")
            });
            if let Some(c) = get(&mut m, t[1], "dhcp") {
                set(&mut c.ip, Some(t[0].to_string()));
                set(&mut c.hostname, host.map(|h| h.to_string()));
                set(&mut c.interface, iface.clone());
            }
        }
    }
    m.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merges_by_mac() {
        let dq = vec![json!({"mac":"AA:BB:CC:00:00:01","ipv4_address":"10.0.0.5","hostname":"pc1","detected_interface":"vlan10"})];
        let wifi = vec![json!({"mac":"aa:bb:cc:00:00:02","ip":"10.0.1.9","ssid":"Corp","wtp_name":"AP1","signal":-61})];
        let det = vec![json!({"mac":"aabb.cc00.0001","switch_id":"SW1","port_name":"port7","vlan_id":10})];
        let arp = vec![json!({"mac":"aa-bb-cc-00-00-03","ip":"10.0.0.20","interface":"vlan10"})];
        let c = merge(&dq, &wifi, &det, &[], &arp);
        assert_eq!(c.len(), 3);
        let pc = c.iter().find(|x| x.mac == "aa:bb:cc:00:00:01").unwrap();
        assert_eq!(pc.connection, "wired");
        assert_eq!(pc.port.as_deref(), Some("port7"));
        assert_eq!(pc.vlan, Some(10));
        assert_eq!(pc.ip.as_deref(), Some("10.0.0.5"));
        let w = c.iter().find(|x| x.mac == "aa:bb:cc:00:00:02").unwrap();
        assert_eq!((w.connection.as_str(), w.ap.as_deref()), ("wifi", Some("AP1")));
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn clients_from_cli() {
        let arp = "Address           Age(min)   Hardware Addr      Interface\n192.168.1.110     0          aa:bb:cc:dd:ee:01 internal\n10.0.0.1          2          aa:bb:cc:dd:ee:02 wan1\n";
        let dhcp = "internal\n  IP                MAC-Address         Hostname            VCI                 SSID    AP SERVER-ID  Expiry\n  192.168.1.110     aa:bb:cc:dd:ee:01   laptop-1            MSFT 5.0                    1  Thu Dec 11 10:00:00 2026\n  192.168.1.111     aa:bb:cc:dd:ee:03   Thu Dec 11 10:00:00 2026\n";
        let c = from_cli(arp, dhcp);
        assert_eq!(c.len(), 3);
        let a = c.iter().find(|x| x.mac.ends_with("01")).unwrap();
        assert_eq!(a.hostname.as_deref(), Some("laptop-1"));
        assert_eq!(a.interface.as_deref(), Some("internal"));
        assert_eq!(c.iter().find(|x| x.mac.ends_with("03")).unwrap().hostname, None);
    }
}
