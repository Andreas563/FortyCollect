//! Developer tool: parse a FortiOS config file and print the analysis.
//! cargo run -p forty-core --example parse_conf -- path/to/file.conf
use forty_core::fortios::{analysis, config, model::Snapshot};

fn main() {
    let p = std::env::args().nth(1).expect("path");
    let text = std::fs::read_to_string(&p).expect("read");
    let t = std::time::Instant::now();
    let d = config::parse(&text).expect("parse");
    let s = Snapshot::from_config(&d, &p);
    let r = analysis::analyze(Some(&d), &s);
    eprintln!("parsed + analysed in {:?}", t.elapsed());
    println!("{} {:?} {:?} HA={:?}", s.system.hostname, s.system.model, s.system.version, s.ha.as_ref().map(|h| &h.mode));
    println!("intf {} pol {} sw {} ap {} ssid {} vpn {}", s.interfaces.len(), s.policies.len(), s.switches.len(), s.aps.len(), s.ssids.len(), s.vpns.len());
    println!("score {} counts {:?}", r.score, r.counts);
    for f in &r.findings {
        println!("[{:?}] {} | {} | ev={} fix={}", f.severity, f.category, f.title, f.evidence.len(), f.fix.is_some());
    }
}
