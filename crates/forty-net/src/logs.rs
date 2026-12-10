//! Log viewer: reads logs from FortiGate memory, disk or FortiAnalyzer
//! through `GET /api/v2/log/{device}/{type}[/{subtype}]`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rest::RestClient;
use crate::NetError;

pub const DEVICES: &[&str] = &["memory", "disk", "fortianalyzer", "forticloud"];

/// Log categories the viewer offers: (path after the device, label).
pub const CATEGORIES: &[(&str, &str)] = &[
    ("traffic/forward", "Forward traffic"),
    ("traffic/local", "Local traffic"),
    ("traffic/sniffer", "Sniffer traffic"),
    ("event/system", "System events"),
    ("event/user", "User events"),
    ("event/vpn", "VPN events"),
    ("event/router", "Router events"),
    ("event/wireless", "Wi-Fi events"),
    ("event/switch-controller", "FortiSwitch events"),
    ("event/ha", "HA events"),
    ("event/sdwan", "SD-WAN events"),
    ("event/endpoint", "Endpoint events"),
    ("virus", "Antivirus"),
    ("webfilter", "Web filter"),
    ("ips", "Intrusion prevention"),
    ("app-ctrl", "Application control"),
    ("anomaly", "Anomaly (DoS)"),
    ("dns", "DNS query"),
    ("ssl", "SSL"),
    ("file-filter", "File filter"),
    ("emailfilter", "Email filter"),
    ("dlp", "Data leak prevention"),
    ("waf", "Web application firewall"),
    ("ztna", "ZTNA"),
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogQuery {
    pub device: String,
    pub category: String,
    pub rows: u32,
    pub start: u32,
    /// FortiOS log filters such as `srcip==10.0.0.1` or `action==deny`.
    /// Several entries are ANDed; use `,` inside one entry for OR.
    #[serde(default)]
    pub filters: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogPage {
    pub rows: Vec<Value>,
    pub total: Option<u64>,
    pub path: String,
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub fn build_path(q: &LogQuery) -> Result<String, NetError> {
    if !DEVICES.contains(&q.device.as_str()) {
        return Err(NetError::Other(format!("unknown log device {}", q.device)));
    }
    if !CATEGORIES.iter().any(|(c, _)| *c == q.category) {
        return Err(NetError::Other(format!("unknown log category {}", q.category)));
    }
    let rows = q.rows.clamp(1, 2000);
    let mut p = format!("/api/v2/log/{}/{}?rows={rows}&start={}", q.device, q.category, q.start);
    for f in q.filters.iter().map(|f| f.trim()).filter(|f| !f.is_empty()) {
        if f.len() > 300 {
            return Err(NetError::Other("filter too long".into()));
        }
        p.push_str("&filter=");
        p.push_str(&enc(f));
    }
    Ok(p)
}

pub async fn fetch(rest: &RestClient, q: &LogQuery) -> Result<LogPage, NetError> {
    let path = build_path(q)?;
    let v = rest.get(&path).await?;
    let rows = match v.get("results") {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![],
    };
    let total = v.get("total_lines").and_then(Value::as_u64);
    Ok(LogPage { rows, total, path })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_safe_paths() {
        let q = LogQuery { device: "memory".into(), category: "traffic/forward".into(), rows: 50, start: 0, filters: vec!["srcip==10.0.0.1".into(), "action==deny,action==drop".into()] };
        assert_eq!(build_path(&q).unwrap(), "/api/v2/log/memory/traffic/forward?rows=50&start=0&filter=srcip%3D%3D10.0.0.1&filter=action%3D%3Ddeny%2Caction%3D%3Ddrop");
        let bad = LogQuery { category: "../../cmdb".into(), ..q.clone() };
        assert!(build_path(&bad).is_err());
    }
}
