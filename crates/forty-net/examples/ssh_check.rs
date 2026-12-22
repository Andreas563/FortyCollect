//! Developer check for the SSH connector.
//! cargo run -p forty-net --example ssh_check -- host port user pass [hostkey-fp]
use forty_net::ssh::{SshAuth, SshSession};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let auth = SshAuth { username: a[3].clone(), password: Some(Zeroizing::new(a[4].clone())), private_key: None };
    match SshSession::connect(&a[1], a[2].parse().unwrap(), &auth, a.get(5).cloned()).await {
        Ok(s) => {
            for (c, r) in s.read_many(&["get system status".into(), "show".into(), "get system arp".into(), "get system session list".into()]).await {
                match r {
                    Ok(t) => println!("== {c}: {} lines, more={}, first={:?}, last={:?}", t.lines().count(), t.contains("More"), t.lines().next(), t.lines().last()),
                    Err(e) => println!("== {c}: ERR {e}"),
                }
            }
            println!("blocked: {:?}", s.read("execute reboot").await.err());
            let lines: Vec<String> = ["config system api-user", "edit \"fortycollect\"", "set accprofile \"fortycollect_ro\"", "next", "end", "execute api-user generate-key fortycollect"].map(String::from).to_vec();
            let pw = a.get(4).map(|s| s.as_str());
            println!("interactive: {}", s.run_script(&lines, 0, pw, forty_net::ssh::may_fail).await.map(|r| format!("{}\nstopped: {:?}", r.output, r.stopped)).unwrap_or_else(|e| e.to_string()));
            s.close().await;
        }
        Err(e) => println!("ERR {e:?}"),
    }
}
