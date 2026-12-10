//! SSH access to the FortiOS CLI with host-key pinning.
//!
//! * Reads (`get`, `show`, allow-listed `diagnose`/`execute`) run as SSH exec
//!   requests and are checked by the guard's classifier first.
//! * Writes run in an interactive shell, line by line, and are only accepted
//!   from an action the guard has released.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use forty_core::guard::{classify_cli, CliClass};
use russh::client::{self, AuthResult, Handle};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::ChannelMsg;
use zeroize::Zeroizing;

use crate::NetError;

pub struct SshAuth {
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    pub private_key: Option<Zeroizing<String>>,
}

struct Pin {
    pinned: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Pin {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fp = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256).to_string(),
            PublicKeyOrCertificate::Certificate(c) => c.public_key().fingerprint(HashAlg::Sha256).to_string(),
        };
        *self.seen.lock().unwrap() = Some(fp.clone());
        Ok(self.pinned.as_deref() == Some(fp.as_str()))
    }
}

pub struct SshSession {
    handle: Handle<Pin>,
}

const MAX_OUTPUT: usize = 64 * 1024 * 1024;

impl SshSession {
    pub async fn connect(host: &str, port: u16, auth: &SshAuth, pinned: Option<String>) -> Result<Self, NetError> {
        let cfg = client::Config { inactivity_timeout: Some(Duration::from_secs(120)), ..Default::default() };
        let seen = Arc::new(Mutex::new(None));
        let pin = Pin { pinned: pinned.clone(), seen: seen.clone() };
        let addr = (host.trim_start_matches('[').trim_end_matches(']'), port);
        let fut = client::connect(Arc::new(cfg), addr, pin);
        let res = tokio::time::timeout(Duration::from_secs(10), fut).await.map_err(|_| NetError::Timeout)?;
        let mut handle = match res {
            Ok(h) => h,
            Err(e) => {
                let s = seen.lock().unwrap().clone();
                return Err(match (s, pinned) {
                    (Some(fp), None) => NetError::UntrustedHostKey { fingerprint: fp },
                    (Some(fp), Some(p)) if fp != p => NetError::HostKeyChanged { expected: p, got: fp },
                    _ => NetError::Connect(e.to_string()),
                });
            }
        };

        let mut ok = false;
        if let Some(k) = &auth.private_key {
            let key = decode_secret_key(k, None).map_err(|e| NetError::Auth(format!("cannot read SSH private key: {e}")))?;
            let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
            let r = handle
                .authenticate_publickey(&auth.username, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await
                .map_err(|e| NetError::Connect(e.to_string()))?;
            ok = matches!(r, AuthResult::Success);
        }
        if !ok {
            if let Some(p) = &auth.password {
                let r = handle
                    .authenticate_password(&auth.username, p.as_str())
                    .await
                    .map_err(|e| NetError::Connect(e.to_string()))?;
                ok = matches!(r, AuthResult::Success);
            }
        }
        if !ok {
            return Err(NetError::Auth("SSH login failed".into()));
        }
        Ok(Self { handle })
    }

    /// Run one read-only command. Refused if the classifier calls it a write.
    pub async fn read(&self, command: &str) -> Result<String, NetError> {
        if let CliClass::Write(why) = classify_cli(command) {
            return Err(NetError::Other(format!("refusing to run a non-read command over the read path: {why}")));
        }
        let mut ch = self.handle.channel_open_session().await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.exec(true, command).await.map_err(|e| NetError::Connect(e.to_string()))?;
        collect(&mut ch, Duration::from_secs(120)).await
    }

    /// Run a released write script in an interactive shell.
    pub async fn run_script(&self, lines: &[String]) -> Result<String, NetError> {
        let mut ch = self.handle.channel_open_session().await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_shell(true).await.map_err(|e| NetError::Connect(e.to_string()))?;
        let mut script = String::new();
        for l in lines {
            script.push_str(l);
            script.push('\n');
        }
        script.push_str("exit\n");
        ch.data(script.as_bytes()).await.map_err(|e| NetError::Connect(e.to_string()))?;
        collect(&mut ch, Duration::from_secs(180)).await
    }

    pub async fn close(self) {
        let _ = self.handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    }
}

async fn collect(ch: &mut russh::Channel<client::Msg>, limit: Duration) -> Result<String, NetError> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let msg = tokio::time::timeout_at(deadline, ch.wait()).await.map_err(|_| NetError::Timeout)?;
        match msg {
            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                out.extend_from_slice(&data);
                if out.len() > MAX_OUTPUT {
                    return Err(NetError::Other("command output too large".into()));
                }
            }
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
            _ => {}
        }
    }
    Ok(String::from_utf8_lossy(&out).replace("\r\n", "\n"))
}
