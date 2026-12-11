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
    progress: Option<crate::Progress>,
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
        Ok(Self { handle, progress: None })
    }

    /// Report console steps (login, banner, lines read) to `p`.
    pub fn set_progress(&mut self, p: crate::Progress) {
        self.progress = Some(p);
    }

    fn say(&self, msg: impl Into<String>) {
        if let Some(p) = &self.progress {
            p(msg.into());
        }
    }

    /// Run one read-only command. Refused if the classifier calls it a write.
    pub async fn read(&self, command: &str) -> Result<String, NetError> {
        let mut r = self.read_many(&[command.to_string()]).await;
        r.pop().map(|(_, o)| o).unwrap_or_else(|| Err(NetError::Other("no output".into())))
    }

    /// Run several read-only commands in one interactive console. FortiOS
    /// holds exec commands behind a post-login banner, so the console is
    /// used instead: the banner is accepted, `--More--` pages are skipped and
    /// the output of each command is cut out between its echo and the next
    /// prompt. A failing command does not stop the rest.
    pub async fn read_many(&self, lines: &[String]) -> Vec<(String, Result<String, NetError>)> {
        let mut out = Vec::with_capacity(lines.len());
        let mut console = None;
        for l in lines {
            if let CliClass::Write(why) = classify_cli(l) {
                out.push((l.clone(), Err(NetError::Other(format!("refusing to run a non-read command over the read path: {why}")))));
                continue;
            }
            if console.is_none() {
                match self.open_console().await {
                    Ok(c) => console = Some(c),
                    Err(e) => {
                        out.push((l.clone(), Err(e)));
                        continue;
                    }
                }
            }
            let (ch, host) = console.as_mut().unwrap();
            self.say(format!("SSH: running `{l}`"));
            let r = run_in_console(ch, host, l, self.progress.as_ref()).await;
            match &r {
                Ok(t) => self.say(format!("SSH: `{l}` done ({} lines)", t.lines().count())),
                Err(e) => self.say(format!("SSH: `{l}` failed: {e}")),
            }
            if r.is_err() {
                // Start a fresh console for the next command.
                if let Some((ch, _)) = console.take() {
                    let _ = ch.close().await;
                }
            }
            out.push((l.clone(), r));
        }
        if let Some((ch, _)) = console {
            let _ = ch.data(&b"exit\n"[..]).await;
            let _ = ch.close().await;
        }
        out
    }

    /// Diagnostics: log in to the console, describe the banner and prompt,
    /// then run `get system status`. Returns a human-readable transcript.
    pub async fn probe(&self) -> String {
        let mut log = Vec::new();
        let mut ch = match self.handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => return format!("open session channel: FAILED {e}"),
        };
        if let Err(e) = ch.request_pty(false, "vt100", 512, 1000, 0, 0, &[]).await {
            log.push(format!("request pty: FAILED {e}"));
        }
        if let Err(e) = ch.request_shell(true).await {
            log.push(format!("request shell: FAILED {e}"));
            return log.join("\n");
        }
        let started = std::time::Instant::now();
        match wait_ready(&mut ch).await {
            Ok(g) => {
                let banner = g.to_ascii_lowercase().contains(BANNER_PROMPT);
                log.push(format!("login console ready after {:.1} s; post-login banner: {}", started.elapsed().as_secs_f32(), if banner { "yes, answered 'a'" } else { "no" }));
                let clean = clean_paging(&g);
                let last = clean.trim_end().rsplit('\n').next().unwrap_or("").to_string();
                log.push(format!("last line seen: {last:?}"));
                match prompt_host(&g) {
                    Some(h) => {
                        log.push(format!("prompt host: {h}"));
                        let t = std::time::Instant::now();
                        match run_in_console(&mut ch, &h, "get system status", None).await {
                            Ok(o) => {
                                log.push(format!("get system status: OK in {:.1} s, {} lines", t.elapsed().as_secs_f32(), o.lines().count()));
                                for l in o.lines().filter(|l| l.starts_with("Version") || l.starts_with("Hostname") || l.starts_with("Virtual domain") || l.starts_with("Operation Mode")).take(6) {
                                    log.push(format!("    {l}"));
                                }
                            }
                            Err(e) => log.push(format!("get system status: FAILED {e}")),
                        }
                    }
                    None => {
                        log.push("prompt: NOT RECOGNISED (expected a line ending in '#'). Raw tail (escaped):".into());
                        let raw: String = g.chars().rev().take(200).collect::<Vec<_>>().into_iter().rev().collect();
                        log.push(format!("    {}", raw.escape_debug()));
                    }
                }
            }
            Err(e) => log.push(format!("waiting for the prompt: FAILED {e}")),
        }
        let _ = ch.data(&b"exit\n"[..]).await;
        let _ = ch.close().await;
        log.join("\n")
    }

    async fn open_console(&self) -> Result<(russh::Channel<client::Msg>, String), NetError> {
        let mut ch = self.handle.channel_open_session().await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_pty(false, "vt100", 512, 1000, 0, 0, &[]).await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_shell(true).await.map_err(|e| NetError::Connect(e.to_string()))?;
        self.say("SSH: logged in, waiting for the prompt");
        let greeting = wait_ready(&mut ch).await?;
        if greeting.to_ascii_lowercase().contains(BANNER_PROMPT) {
            self.say("SSH: post-login banner accepted");
        }
        let host = prompt_host(&greeting).ok_or_else(|| NetError::Other(format!("no FortiOS prompt after login: {}", greeting.trim())))?;
        Ok((ch, host))
    }

    /// Run a released write script in an interactive shell.
    pub async fn run_script(&self, lines: &[String], hold_secs: u32) -> Result<String, NetError> {
        let mut ch = self.handle.channel_open_session().await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_pty(false, "vt100", 512, 1000, 0, 0, &[]).await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_shell(true).await.map_err(|e| NetError::Connect(e.to_string()))?;
        // Get past a post-login banner ("Press 'a' to accept") before typing,
        // otherwise the first character of the script answers the banner.
        let greeting = wait_ready(&mut ch).await?;
        let greeting = strip_banner(&greeting);
        let mut script = String::new();
        for l in lines {
            script.push_str(l);
            script.push('\n');
        }
        if hold_secs == 0 {
            script.push_str("exit\n");
            ch.data(script.as_bytes()).await.map_err(|e| NetError::Connect(e.to_string()))?;
            return collect(&mut ch, Duration::from_secs(180)).await.map(|o| greeting + &strip_ansi(&o));
        }
        // Keep the console open to capture debug output, then leave.
        ch.data(script.as_bytes()).await.map_err(|e| NetError::Connect(e.to_string()))?;
        let mut out = Vec::new();
        let until = tokio::time::Instant::now() + Duration::from_secs(hold_secs as u64);
        loop {
            match tokio::time::timeout_at(until, ch.wait()).await {
                Err(_) => break,
                Ok(Some(ChannelMsg::Data { data })) | Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                    out.extend_from_slice(&data);
                    if out.len() > MAX_OUTPUT {
                        break;
                    }
                }
                Ok(Some(ChannelMsg::Eof)) | Ok(Some(ChannelMsg::Close)) | Ok(None) => {
                    return Ok(greeting + &String::from_utf8_lossy(&out).replace("\r\n", "\n"));
                }
                Ok(_) => {}
            }
        }
        ch.data(&b"exit\n"[..]).await.map_err(|e| NetError::Connect(e.to_string()))?;
        let rest = collect(&mut ch, Duration::from_secs(30)).await.unwrap_or_default();
        Ok(greeting + &String::from_utf8_lossy(&out).replace("\r\n", "\n") + &rest)
    }

    /// Type a script one line at a time, waiting for the prompt after each.
    /// When FortiOS asks "Please enter current administrator password:" (7.4+
    /// when an admin or API user is saved), answer with `admin_password`. The
    /// password is never echoed by FortiOS and never appears in the output.
    pub async fn run_interactive(&self, lines: &[String], admin_password: Option<&str>) -> Result<String, NetError> {
        let mut ch = self.handle.channel_open_session().await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_pty(false, "vt100", 512, 1000, 0, 0, &[]).await.map_err(|e| NetError::Connect(e.to_string()))?;
        ch.request_shell(true).await.map_err(|e| NetError::Connect(e.to_string()))?;
        let greeting = wait_ready(&mut ch).await?;
        let mut out = strip_banner(&greeting);
        let mut queue: std::collections::VecDeque<String> = lines.iter().cloned().collect();
        queue.push_back("exit".into());
        while let Some(line) = queue.pop_front() {
            ch.data(format!("{line}\n").as_bytes()).await.map_err(|e| NetError::Connect(e.to_string()))?;
            loop {
                let (chunk, closed) = read_until_prompt(&mut ch, Duration::from_secs(60)).await?;
                out.push_str(&chunk);
                if closed {
                    return Ok(out);
                }
                if is_password_prompt(&chunk) {
                    match admin_password {
                        Some(pw) => {
                            let mut msg = Zeroizing::new(pw.to_string());
                            msg.push('\n');
                            ch.data(msg.as_bytes()).await.map_err(|e| NetError::Connect(e.to_string()))?;
                            out.push_str("<password sent>\n");
                            continue;
                        }
                        None => {
                            // Cancel the prompt and stop: the rest would be read as a password.
                            let _ = ch.data(&b"\x03"[..]).await;
                            out.push_str("\nFortyCollect: FortiOS asked for the administrator password, but no SSH password is stored.\n");
                            let _ = ch.data(&b"exit\n"[..]).await;
                            return Ok(out);
                        }
                    }
                }
                break;
            }
        }
        Ok(out)
    }

    pub async fn close(self) {
        let _ = self.handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    }
}

/// The prompt FortiOS shows after a post-login banner (`set post-login-banner enable`).
const BANNER_PROMPT: &str = "to accept)";

fn has_banner_prompt(buf: &[u8]) -> bool {
    let tail = &buf[buf.len().saturating_sub(4096)..];
    String::from_utf8_lossy(tail).to_ascii_lowercase().contains(&format!("press 'a' {BANNER_PROMPT}"))
}

/// Remove a post-login banner (everything up to "(Press 'a' to accept):") from output.
pub fn strip_banner(out: &str) -> String {
    let low = out.to_ascii_lowercase();
    match low.find(BANNER_PROMPT) {
        Some(i) => {
            let rest = &out[i + BANNER_PROMPT.len()..];
            rest.trim_start_matches(':').trim_start_matches(['a', ' ']).trim_start_matches('\n').to_string()
        }
        None => out.to_string(),
    }
}

/// Wait until the shell is ready for input: answer a post-login banner with
/// "a", then wait for the CLI prompt (or a short quiet period).
async fn wait_ready(ch: &mut russh::Channel<client::Msg>) -> Result<String, NetError> {
    let mut out: Vec<u8> = Vec::new();
    let mut answered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let quiet = if out.is_empty() { Duration::from_secs(5) } else { Duration::from_millis(1500) };
        let until = std::cmp::min(deadline, tokio::time::Instant::now() + quiet);
        match tokio::time::timeout_at(until, ch.wait()).await {
            Err(_) => break, // quiet: ready
            Ok(Some(ChannelMsg::Data { data })) | Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                out.extend_from_slice(&data);
                if !answered && has_banner_prompt(&out) {
                    ch.data(&b"a"[..]).await.map_err(|e| NetError::Connect(e.to_string()))?;
                    answered = true;
                    continue;
                }
                let text = clean_paging(&String::from_utf8_lossy(&out));
                let last = text.trim_end_matches([' ', '\r', '\n']).rsplit('\n').next().unwrap_or("");
                if (last.ends_with('#') || last.ends_with('$')) && last.len() < 200 && (!has_banner_prompt(&out) || answered) {
                    break;
                }
            }
            Ok(Some(ChannelMsg::Eof)) | Ok(Some(ChannelMsg::Close)) | Ok(None) => {
                return Err(NetError::Other(format!("the SSH session closed during login: {}", String::from_utf8_lossy(&out).trim())));
            }
            Ok(_) => {}
        }
    }
    Ok(String::from_utf8_lossy(&out).replace("\r\n", "\n"))
}

/// The host part of a FortiOS prompt such as `FGT-1 # ` or `FGT-1 (root) # `.
pub fn prompt_host(text: &str) -> Option<String> {
    let last = clean_paging(text);
    let last = last.trim_end().rsplit('\n').next()?.trim().to_string();
    if !(last.ends_with('#') || last.ends_with('$')) {
        return None;
    }
    let host = last.split([' ', '(']).next()?.trim().to_string();
    (!host.is_empty() && host.len() < 80).then_some(host)
}

fn is_prompt_line(line: &str, host: &str) -> bool {
    let l = line.trim();
    l.starts_with(host) && (l.ends_with('#') || l.ends_with('$')) && l.len() < host.len() + 80
}

/// Remove terminal escape sequences (colours, cursor moves, title sets) that
/// some FortiOS builds send to a vt100 console.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\u{1b}' {
            if c == '\u{7}' || c == '\0' {
                continue;
            }
            out.push(c);
            continue;
        }
        match it.peek() {
            Some('[') => {
                it.next();
                // CSI: parameters, then one final byte in @..~
                for d in it.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
            Some(']') => {
                it.next();
                // OSC: up to BEL or ESC \
                while let Some(d) = it.next() {
                    if d == '\u{7}' {
                        break;
                    }
                    if d == '\u{1b}' {
                        it.next();
                        break;
                    }
                }
            }
            Some(_) => {
                it.next();
            }
            None => {}
        }
    }
    out
}

/// Remove `--More--` paging prompts and the carriage-return erasing that follows.
pub fn clean_paging(text: &str) -> String {
    let t = strip_ansi(text).replace("\r\n", "\n").replace("--More-- ", "").replace("--More--", "");
    let mut out = String::with_capacity(t.len());
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                // "\r      \r" erases the pager line: drop it.
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
                if chars.peek() == Some(&'\r') {
                    chars.next();
                }
            }
            '\u{8}' => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// Type one command, page through `--More--`, and return what it printed.
async fn run_in_console(ch: &mut russh::Channel<client::Msg>, host: &str, command: &str, progress: Option<&crate::Progress>) -> Result<String, NetError> {
    let mut lines = 0usize;
    let mut next_report = 2000usize;
    ch.data(format!("{command}\n").as_bytes()).await.map_err(|e| NetError::Connect(e.to_string()))?;
    let mut buf: Vec<u8> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(900);
    loop {
        let until = std::cmp::min(deadline, tokio::time::Instant::now() + Duration::from_secs(60));
        match tokio::time::timeout_at(until, ch.wait()).await {
            Err(_) => return Err(NetError::Timeout),
            Ok(Some(ChannelMsg::Data { data })) | Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                buf.extend_from_slice(&data);
                if buf.len() > MAX_OUTPUT {
                    return Err(NetError::Other("command output too large".into()));
                }
                lines += data.iter().filter(|b| **b == b'\n').count();
                if lines >= next_report {
                    next_report += 2000;
                    if let Some(p) = progress {
                        p(format!("SSH: `{command}`: {lines} lines read…"));
                    }
                }
                let tail = strip_ansi(&String::from_utf8_lossy(&buf[buf.len().saturating_sub(256)..]));
                if tail.trim_end().ends_with("--More--") {
                    ch.data(&b" "[..]).await.map_err(|e| NetError::Connect(e.to_string()))?;
                    continue;
                }
                if !tail.ends_with(' ') {
                    continue;
                }
                // Only the tail is checked for the prompt: cleaning the whole
                // buffer after every page was quadratic on big configurations.
                let t = clean_paging(&String::from_utf8_lossy(&buf[buf.len().saturating_sub(1024)..]));
                let last = t.rsplit('\n').next().unwrap_or("");
                if is_prompt_line(last, host) {
                    let text = clean_paging(&String::from_utf8_lossy(&buf));
                    return Ok(cut_output(&text, command));
                }
            }
            Ok(Some(ChannelMsg::Eof)) | Ok(Some(ChannelMsg::Close)) | Ok(None) => {
                let text = clean_paging(&String::from_utf8_lossy(&buf));
                return Ok(cut_output(&text, command));
            }
            Ok(_) => {}
        }
    }
}

/// Drop the echoed command line and the trailing prompt.
pub fn cut_output(text: &str, command: &str) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    if let Some(i) = lines.iter().take(3).position(|l| l.trim_end().ends_with(command.trim())) {
        lines.drain(..=i);
    }
    if lines.last().map(|l| l.trim().ends_with('#') || l.trim().ends_with('$') || l.trim().is_empty()) == Some(true) {
        lines.pop();
    }
    let mut s = lines.join("\n");
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

pub fn is_password_prompt(chunk: &str) -> bool {
    let last = chunk.trim_end_matches([' ', '\r', '\n']).rsplit('\n').next().unwrap_or("").to_ascii_lowercase();
    last.contains("password") && last.ends_with(':')
}

/// Read until the console shows a prompt (`#`, `$` or a password question),
/// goes quiet for 3 s, or closes. Returns the text and whether it closed.
async fn read_until_prompt(ch: &mut russh::Channel<client::Msg>, limit: Duration) -> Result<(String, bool), NetError> {
    let mut out: Vec<u8> = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let until = std::cmp::min(deadline, tokio::time::Instant::now() + Duration::from_secs(3));
        match tokio::time::timeout_at(until, ch.wait()).await {
            Err(_) => break,
            Ok(Some(ChannelMsg::Data { data })) | Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                out.extend_from_slice(&data);
                if out.len() > MAX_OUTPUT {
                    return Err(NetError::Other("command output too large".into()));
                }
                let text = clean_paging(&String::from_utf8_lossy(&out));
                let last = text.trim_end_matches([' ', '\r', '\n']).rsplit('\n').next().unwrap_or("");
                if is_password_prompt(&text) || ((last.ends_with('#') || last.ends_with('$')) && text.ends_with(' ')) {
                    break;
                }
            }
            Ok(Some(ChannelMsg::Eof)) | Ok(Some(ChannelMsg::Close)) | Ok(None) => {
                return Ok((strip_ansi(&String::from_utf8_lossy(&out)).replace("\r\n", "\n"), true));
            }
            Ok(_) => {}
        }
    }
    Ok((strip_ansi(&String::from_utf8_lossy(&out)).replace("\r\n", "\n"), false))
}

async fn collect(ch: &mut russh::Channel<client::Msg>, limit: Duration) -> Result<String, NetError> {
    let mut out = Vec::new();
    let mut answered = false;
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let msg = tokio::time::timeout_at(deadline, ch.wait()).await.map_err(|_| NetError::Timeout)?;
        match msg {
            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                out.extend_from_slice(&data);
                if out.len() > MAX_OUTPUT {
                    return Err(NetError::Other("command output too large".into()));
                }
                // A post-login banner also holds exec commands until it is accepted.
                if !answered && has_banner_prompt(&out) {
                    ch.data(&b"a"[..]).await.map_err(|e| NetError::Connect(e.to_string()))?;
                    answered = true;
                }
            }
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
            _ => {}
        }
    }
    Ok(String::from_utf8_lossy(&out).replace("\r\n", "\n"))
}

/// Error lines FortiOS prints when a CLI line is rejected. FortiOS keeps going
/// after an error inside a `config` block, so these must be read from the
/// output to know whether a push really applied.
const FORTIOS_ERRORS: &[&str] = &[
    "command fail",
    "command parse error",
    "value parse error",
    "entry not found in datasource",
    "node_check_object fail",
    "object check operation failed",
    "unknown action",
    "must be set",
    "is used by other",
    "attribute '",
    "permission denied",
    "invalid ",
    "not found in table",
    "return code -",
];

/// Lines of FortiOS CLI output that report an error, with the command that
/// was echoed just before them when available.
pub fn detect_errors(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut last_cmd: Option<&str> = None;
    for line in output.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if FORTIOS_ERRORS.iter().any(|e| low.contains(e)) {
            match last_cmd {
                Some(c) => out.push(format!("{t}  (after: {c})")),
                None => out.push(t.to_string()),
            }
        } else if let Some(i) = t.find(" # ").or_else(|| t.find(") # ")) {
            // Prompt echo, e.g. "FGT (policy) # set action accept"
            let cmd = t[i..].trim_start_matches([')', ' ', '#']).trim();
            if !cmd.is_empty() {
                last_cmd = Some(cmd);
            }
        }
    }
    out
}

/// The key printed by `execute api-user generate-key <name>`
/// ("New API key: <key>").
pub fn parse_api_key(output: &str) -> Option<String> {
    output.lines().find_map(|l| {
        let i = l.to_ascii_lowercase().find("new api key:")?;
        let k = l[i + "new api key:".len()..].split_whitespace().next()?;
        (k.len() >= 20 && k.chars().all(|c| c.is_ascii_alphanumeric())).then(|| k.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::{clean_paging, cut_output, detect_errors, is_password_prompt, parse_api_key, prompt_host, strip_banner};

    #[test]
    fn pages_and_cuts_console_output() {
        let raw = "show system dns\r\nconfig system dns\r\n    set primary 1.1.1.1\r\n--More-- \r         \r    set secondary 8.8.8.8\r\nend\r\n\r\nFGT-1 # ";
        let t = clean_paging(raw);
        assert_eq!(cut_output(&t, "show system dns"), "config system dns\n    set primary 1.1.1.1\n    set secondary 8.8.8.8\nend\n");
        assert_eq!(prompt_host("Welcome\r\n\r\nFGT-1 (root) # ").as_deref(), Some("FGT-1"));
        assert_eq!(prompt_host("FGT-1 # ").as_deref(), Some("FGT-1"));
        assert_eq!(prompt_host("\u{1b}[?1h\u{1b}=\u{1b}[1;32mfgt-edge\u{1b}[0m # ").as_deref(), Some("fgt-edge"));
    }

    #[test]
    fn spots_password_prompt() {
        assert!(is_password_prompt("next\nFGT (fortycollect) # Please enter current administrator password: "));
        assert!(!is_password_prompt("FGT (fortycollect) # set comments \"password: none\"\nFGT (fortycollect) # "));
    }

    #[test]
    fn finds_new_api_key() {
        let out = "FGT # execute api-user generate-key fortycollect\nNew API key: Abc123def456ghi789jkl012mno345\n\nNOTE: The bearer of this API key will be granted all access privileges assigned to the api-user fortycollect.\n";
        assert_eq!(parse_api_key(out).as_deref(), Some("Abc123def456ghi789jkl012mno345"));
        assert_eq!(parse_api_key("Command fail. Return code -3"), None);
    }

    #[test]
    fn strips_post_login_banner() {
        let out = "POST WARNING:\nThis is a private computer system.\n \n(Press 'a' to accept):a\nFGT # get system status\nVersion: x\n";
        assert_eq!(strip_banner(out), "FGT # get system status\nVersion: x\n");
        assert_eq!(strip_banner("Version: x\n"), "Version: x\n");
    }

    #[test]
    fn finds_fortios_errors() {
        let out = "FGT # config firewall policy\nFGT (policy) # edit 5\nFGT (5) # set srcaddr \"nope\"\nentry not found in datasource\n\nvalue parse error before 'nope'\nCommand fail. Return code -3\nFGT (5) # next\nFGT (policy) # end\nFGT # exit\n";
        let e = detect_errors(out);
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(e[0].contains("set srcaddr"));
        assert!(detect_errors("FGT # config system global\nFGT (global) # set admintimeout 15\nFGT (global) # end\nFGT # exit\n").is_empty());
    }
}
