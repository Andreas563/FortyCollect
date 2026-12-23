//! One-click update. `forty_net::update` finds, downloads and verifies the new
//! version; this file installs it and starts it again.
//!
//! The vault, the audit log and the key in Windows Credential Manager are
//! outside the program folder and are never touched. A change that is being
//! sent to a FortiGate is always finished before the app closes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use forty_app::App;
use forty_net::update::{unpack, Source};
use serde::Serialize;
use serde_json::json;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{Mutex, RwLock};

/// How this copy got on the PC, which decides how it is replaced.
#[derive(Clone, Copy, Serialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Setup,
    Msi,
    Portable,
    /// Not Windows: no automatic update.
    Other,
}

pub struct Updater {
    source: Source,
    kind: Kind,
    dir: PathBuf,
    installing: Mutex<()>,
    /// Held for reading while a change is sent, for writing while the app closes.
    pub sending: RwLock<()>,
}

#[derive(Serialize)]
pub struct Status {
    enabled: bool,
    kind: Kind,
    auto: bool,
}

#[derive(Serialize)]
pub struct Available {
    version: String,
    notes: String,
}

fn source() -> Source {
    let keys = include_str!("../update-key.pub");
    #[cfg(feature = "update-test")]
    if let (Ok(port), Ok(key)) = (std::env::var("FORTY_UPDATE_PORT"), std::env::var("FORTY_UPDATE_KEY")) {
        return Source::local(port.parse().expect("port"), &key);
    }
    Source::github(keys)
}

fn kind(exe: &Path) -> Kind {
    if !cfg!(windows) {
        return Kind::Other;
    }
    if exe.with_file_name("uninstall.exe").is_file() {
        Kind::Setup
    } else if ["ProgramFiles", "ProgramW6432"].iter().filter_map(std::env::var_os).any(|p| exe.starts_with(p)) {
        Kind::Msi
    } else {
        Kind::Portable
    }
}

/// The portable file keeps its name, except that a version in it is updated.
fn portable_name(name: &str, old: &str, new: &str) -> String {
    name.replace(old, new)
}

fn beside(p: &Path, ext: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(ext);
    s.into()
}

/// Put `data` in the place of the running program. Windows allows a running
/// program to be renamed but not overwritten.
fn swap_portable(exe: &Path, target: &Path, data: &[u8]) -> std::io::Result<()> {
    let (new, old) = (beside(target, ".new"), beside(target, ".old"));
    std::fs::write(&new, data)?;
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old)?;
    std::fs::rename(&new, target).inspect_err(|_| {
        let _ = std::fs::rename(&old, exe);
    })
}

impl Updater {
    pub fn new(dir: PathBuf) -> Self {
        let exe = std::env::current_exe().unwrap_or_default();
        // The previous portable version may need a moment to close.
        let old = beside(&exe, ".old");
        if old.is_file() {
            std::thread::spawn(move || {
                for _ in 0..20 {
                    if std::fs::remove_file(&old).is_ok() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            });
        }
        let _ = std::fs::remove_dir_all(dir.join("updates"));
        Self { source: source(), kind: kind(&exe), dir, installing: Mutex::new(()), sending: RwLock::new(()) }
    }

    fn auto_file(&self) -> PathBuf {
        self.dir.join("no-update-check")
    }

    fn enabled(&self) -> bool {
        self.source.enabled() && self.kind != Kind::Other
    }

    /// Write the verified package and start it.
    fn launch(&self, zip: &[u8], version: &str) -> Result<(), String> {
        let io = |e: std::io::Error| format!("The update could not be started: {e}");
        if self.kind == Kind::Portable {
            let exe = std::env::current_exe().map_err(io)?;
            let name = exe.file_name().unwrap_or_default().to_string_lossy();
            let target = exe.with_file_name(portable_name(&name, env!("CARGO_PKG_VERSION"), version));
            swap_portable(&exe, &target, &unpack(zip, ".exe")?).map_err(|e| format!("The program could not be replaced in its folder: {e}"))?;
            if let Err(e) = std::process::Command::new(&target).spawn() {
                let _ = std::fs::remove_file(&target);
                let _ = std::fs::rename(beside(&target, ".old"), &exe);
                return Err(io(e));
            }
            return Ok(());
        }
        let dir = self.dir.join("updates");
        std::fs::create_dir_all(&dir).map_err(io)?;
        let mut cmd = if self.kind == Kind::Setup {
            let f = dir.join("FortyCollect-setup.exe");
            std::fs::write(&f, unpack(zip, "-setup.exe")?).map_err(io)?;
            let mut c = std::process::Command::new(f);
            // Progress window only, start the app afterwards, keep settings.
            c.args(["/P", "/R", "/UPDATE"]);
            c
        } else {
            let f = dir.join("FortyCollect.msi");
            std::fs::write(&f, unpack(zip, ".msi")?).map_err(io)?;
            let sys = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let mut c = std::process::Command::new(Path::new(&sys).join("System32").join("msiexec.exe"));
            c.arg("/i").arg(f).args(["/passive", "/norestart", "AUTOLAUNCHAPP=True"]);
            c
        };
        cmd.spawn().map(|_| ()).map_err(io)
    }
}

#[tauri::command]
pub fn update_status(u: State<'_, Updater>) -> Status {
    Status { enabled: u.enabled(), kind: u.kind, auto: !u.auto_file().exists() }
}

#[tauri::command]
pub fn update_set_auto(u: State<'_, Updater>, on: bool) -> Result<(), String> {
    let f = u.auto_file();
    let r = if !on {
        std::fs::create_dir_all(&u.dir).and_then(|_| std::fs::write(&f, ""))
    } else if f.exists() {
        std::fs::remove_file(&f)
    } else {
        Ok(())
    };
    r.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn update_check(u: State<'_, Updater>) -> Result<Option<Available>, String> {
    let m = u.source.check(env!("CARGO_PKG_VERSION")).await?;
    Ok(m.map(|m| Available { version: m.version, notes: m.notes }))
}

/// Download, verify, install and restart. Only returns if something failed.
#[tauri::command]
pub async fn update_install(handle: AppHandle, u: State<'_, Updater>, app: State<'_, Arc<App>>) -> Result<(), String> {
    let _one = u.installing.try_lock().map_err(|_| "The update is already running.".to_string())?;
    if !u.enabled() {
        return Err("This copy cannot update itself.".into());
    }
    let m = u.source.check(env!("CARGO_PKG_VERSION")).await?.ok_or("You already have the newest version.")?;
    let p = if u.kind == Kind::Portable { &m.portable } else { &m.installer };
    let mut shown = u64::MAX;
    let zip = u
        .source
        .download(&m, p, |n| {
            let pct = n * 100 / p.size.max(1);
            if pct != shown {
                shown = pct;
                let _ = handle.emit("update-progress", json!({ "percent": pct }));
            }
        })
        .await?;
    // Waits for a change that is being sent and holds back new ones.
    let _closing = u.sending.write().await;
    u.launch(&zip, &m.version)?;
    // Waits for a save in progress and drops the keys from memory.
    app.lock();
    handle.cleanup_before_exit();
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_swap() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("FortyCollect_0.6.0_portable.exe");
        std::fs::write(&exe, "old").unwrap();
        let target = d.path().join(portable_name("FortyCollect_0.6.0_portable.exe", "0.6.0", "0.6.1"));
        assert_eq!(target.file_name().unwrap(), "FortyCollect_0.6.1_portable.exe");
        swap_portable(&exe, &target, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!exe.exists());
        // A name without a version stays the same.
        swap_portable(&target, &target, b"newer").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"newer");
        assert_eq!(std::fs::read(beside(&target, ".old")).unwrap(), b"new");
    }
}
