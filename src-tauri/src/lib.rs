//! Desktop shell: opens the vault with the OS key store, shows native file
//! dialogs and passes every other UI call to `forty_app::rpc`.

mod os_keystore;
mod updater;

use std::path::Path;
use std::sync::Arc;

use forty_app::{App, Core};
use forty_core::crypto::HybridPublicKey;
use forty_core::keystore::load_or_create_root;
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

type CmdResult<T> = Result<T, String>;
type Shared<'a> = State<'a, Arc<App>>;

fn open_core(dir: &Path) -> forty_core::Result<Core> {
    let root = load_or_create_root(&os_keystore::OsKeyStore, !dir.join(forty_app::VAULT_FILE).exists())?;
    Core::open(dir, root)
}

#[tauri::command]
async fn rpc(app: Shared<'_>, updater: State<'_, updater::Updater>, cmd: String, args: Value) -> CmdResult<Value> {
    // An update waits until a change has been sent completely.
    let _sending = if cmd.ends_with("_confirm") { Some(updater.sending.read().await) } else { None };
    forty_app::rpc(&app, &cmd, args).await
}

/// Export an encrypted backup addressed to `recipient` (the public key shown
/// in Settings on the destination PC, or this PC's own key).
#[tauri::command]
async fn backup_export(handle: AppHandle, app: Shared<'_>, recipient: Option<HybridPublicKey>) -> CmdResult<Option<String>> {
    let bytes = forty_app::commands::backup_export_bytes(&app, recipient)?;
    let Some(path) = handle.dialog().file().set_file_name("FortyCollect-backup.fcb").add_filter("FortyCollect backup", &["fcb"]).blocking_save_file() else {
        return Ok(None);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    forty_core::vault::atomic_write(&path, &bytes).map_err(|e| e.to_string())?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command]
async fn backup_import(handle: AppHandle, app: Shared<'_>) -> CmdResult<bool> {
    let Some(path) = handle.dialog().file().add_filter("FortyCollect backup", &["fcb"]).blocking_pick_file() else {
        return Ok(false);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    forty_app::commands::backup_import_bytes(&app, &bytes)?;
    Ok(true)
}

/// Save the customer report exactly as it was previewed.
#[tauri::command]
async fn report_save(handle: AppHandle, html: String, file_name: String) -> CmdResult<Option<String>> {
    let Some(path) = handle.dialog().file().set_file_name(file_name).add_filter("Web page", &["html"]).blocking_save_file() else {
        return Ok(None);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    forty_core::vault::atomic_write(&path, html.as_bytes()).map_err(|e| e.to_string())?;
    Ok(Some(path.display().to_string()))
}

/// Open a FortiGate configuration file (backup or `show` output) and analyse
/// it offline. Nothing is sent anywhere; the file is not copied.
#[tauri::command]
async fn config_import(handle: AppHandle, app: Shared<'_>) -> CmdResult<Option<String>> {
    let Some(path) = handle
        .dialog()
        .file()
        .add_filter("FortiGate configuration", &["conf", "cfg", "txt"])
        .add_filter("All files", &["*"])
        .blocking_pick_file()
    else {
        return Ok(None);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > forty_app::net::MAX_IMPORT as u64 {
        return Err("that file is larger than 200 MB; is it really a FortiGate config?".into());
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let label = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    forty_app::net::config_import_bytes(&app, &bytes, &label).map(Some)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            let handle = app.handle().clone();
            let emit = Arc::new(move |name: &str, payload: Value| {
                let _ = handle.emit(name, payload);
            });
            let version = app.package_info().version.to_string();
            app.manage(Arc::new(App::new(open_core(&dir), &version, "desktop", emit)));
            app.manage(updater::Updater::new(app.path().app_local_data_dir()?));
            #[cfg(feature = "update-test")]
            if std::env::var_os("FORTY_UPDATE_SEED").is_some() {
                // Something in the vault that the update must leave alone.
                let app = app.state::<Arc<App>>();
                let args = serde_json::json!({ "name": "Update test", "notes": "" });
                tauri::async_runtime::block_on(forty_app::rpc(&app, "customer_add", args))?;
            }
            #[cfg(feature = "update-test")]
            if std::env::var_os("FORTY_UPDATE_PORT").is_some() {
                let h = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let r = updater::update_install(h.clone(), h.state(), h.state()).await;
                    eprintln!("update: {r:?}");
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![rpc, backup_export, backup_import, config_import, report_save, updater::update_status, updater::update_set_auto, updater::update_check, updater::update_install])
        .run(tauri::generate_context!())
        .expect("error while running FortyCollect");
}
