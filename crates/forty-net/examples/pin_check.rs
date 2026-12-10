//! Developer check: talk to a FortiGate (or test server) and show the pin flow.
//! cargo run -p forty-net --example pin_check -- host port token [fingerprint]
use forty_net::rest::RestClient;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let c = RestClient::new(&a[1], a[2].parse().unwrap(), &a[3], None, a.get(4).cloned()).unwrap();
    match c.get("/api/v2/monitor/system/status").await {
        Ok(v) => println!("OK {}", v),
        Err(e) => println!("ERR {:?}", e),
    }
}
