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
            println!("read: {:?}", s.read("get system status").await);
            println!("blocked: {:?}", s.read("execute reboot").await.err());
            println!("script: {:?}", s.run_script(&["config system global".into(), "end".into(), "execute api-user generate-key fc".into()], 0).await);
            s.close().await;
        }
        Err(e) => println!("ERR {e:?}"),
    }
}
