//! Developer tool: write the snapshot + report JSON for a config file (for UI work).
//! cargo run -p forty-core --example dump_json -- in.conf out.json
use forty_core::fortios::{analysis, config, model::Snapshot};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let text = std::fs::read_to_string(&a[1]).expect("read");
    let d = config::parse(&text).expect("parse");
    let s = Snapshot::from_config(&d, std::path::Path::new(&a[1]).file_name().unwrap().to_str().unwrap());
    let r = analysis::analyze(Some(&d), &s);
    let v = serde_json::json!({"id": "file-1", "device_id": null, "snapshot": s, "report": r});
    std::fs::write(&a[2], serde_json::to_string(&v).unwrap()).unwrap();
}
