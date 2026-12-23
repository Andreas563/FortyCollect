//! HTTP routes.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, Request, State as Ext};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use forty_app::{App, Core};
use forty_core::crypto::HybridPublicKey;
use forty_core::passphrase::PassphraseFile;
use forty_core::vault::Secret;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::auth::{Sessions, Throttle, COOKIE};

pub struct Config {
    pub data: PathBuf,
    pub ui: PathBuf,
    pub hosts: Vec<String>,
    pub secure_cookie: bool,
}

pub struct State {
    cfg: Config,
    app: App,
    key: PassphraseFile,
    sessions: Sessions,
    throttle: Throttle,
    /// One unlock at a time: Argon2 uses 64 MB each.
    unlocking: tokio::sync::Mutex<()>,
    events: broadcast::Sender<(String, Value)>,
    ui: HashMap<String, (&'static str, Bytes)>,
    /// Serialises opening and locking the vault.
    opening: Mutex<()>,
}

type Shared = Arc<State>;

impl State {
    pub fn new(cfg: Config) -> Result<Self, String> {
        std::fs::create_dir_all(&cfg.data).map_err(|e| format!("{}: {e}", cfg.data.display()))?;
        let mut ui = HashMap::new();
        load_ui(&cfg.ui, "", &mut ui).map_err(|e| format!("UI files in {}: {e}", cfg.ui.display()))?;
        if !ui.contains_key("/index.html") {
            return Err(format!("no index.html in {}", cfg.ui.display()));
        }
        let (events, _) = broadcast::channel(512);
        let tx = events.clone();
        let emit = Arc::new(move |name: &str, payload: Value| {
            let _ = tx.send((name.to_string(), payload));
        });
        let app = App::new(Err(forty_core::Error::KeyStore("sign in to unlock it".into())), env!("CARGO_PKG_VERSION"), "server", emit);
        let key = PassphraseFile::new(cfg.data.join("key.fck"));
        // Without its key an existing vault cannot be read, and must not be
        // replaced by an empty one.
        if !key.exists() && cfg.data.join(forty_app::VAULT_FILE).exists() {
            return Err("there is a vault but no key.fck in the data folder. Restore key.fck from the backup of the data volume".into());
        }
        Ok(Self { cfg, app, key, sessions: Default::default(), throttle: Default::default(), unlocking: Default::default(), events, ui, opening: Mutex::new(()) })
    }

    pub fn sweep(&self) {
        let _g = self.opening.lock().unwrap();
        if self.sessions.sweep() && self.app.is_open() {
            self.app.lock();
        }
    }

    pub fn lock_all(&self) {
        let _g = self.opening.lock().unwrap();
        self.sessions.clear();
        self.app.lock();
    }

    fn signed_in(&self, h: &HeaderMap) -> bool {
        token(h).is_some_and(|t| self.sessions.valid(&t)) && self.app.is_open()
    }

    fn host_ok(&self, host: &str) -> bool {
        self.cfg.hosts.contains(&host_name(host))
    }
}

/// `Name:port` without the port, in lower case.
fn host_name(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    match h.rfind(':') {
        Some(i) if !h.ends_with(']') => h[..i].to_string(),
        _ => h,
    }
}

fn load_ui(dir: &Path, prefix: &str, out: &mut HashMap<String, (&'static str, Bytes)>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = format!("{prefix}/{}", e.file_name().to_string_lossy());
        if e.file_type()?.is_dir() {
            load_ui(&e.path(), &name, out)?;
        } else {
            let mime = match name.rsplit('.').next().unwrap_or("") {
                "html" => "text/html; charset=utf-8",
                "js" => "text/javascript; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "svg" => "image/svg+xml",
                "png" => "image/png",
                "ico" => "image/x-icon",
                "woff2" => "font/woff2",
                "json" => "application/json",
                _ => "application/octet-stream",
            };
            out.insert(name, (mime, Bytes::from(std::fs::read(e.path())?)));
        }
    }
    Ok(())
}

fn token(h: &HeaderMap) -> Option<String> {
    h.get(header::COOKIE)?.to_str().ok()?.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('=').map(String::from))
}

pub fn router(state: Shared) -> Router {
    let big = DefaultBodyLimit::max(forty_app::net::MAX_IMPORT);
    let private = Router::new()
        .route("/api/rpc", post(rpc).layer(DefaultBodyLimit::max(16 * 1024 * 1024)))
        .route("/api/events", get(events))
        .route("/api/backup-export", post(backup_export))
        .route("/api/backup-import", post(backup_import).layer(big))
        .route("/api/passphrase", post(change_passphrase))
        .route("/api/config-import", post(config_import).layer(big))
        .route_layer(middleware::from_fn_with_state(state.clone(), need_login));
    Router::new()
        .route("/api/state", get(state_info))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .merge(private)
        .fallback(static_file)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), protect))
        .with_state(state)
}

fn fail(code: StatusCode, message: impl Into<String>) -> Response {
    (code, Json(json!({ "error": message.into() }))).into_response()
}

/// Host and origin checks for every request, security headers on every answer.
async fn protect(Ext(st): Ext<Shared>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut resp = if !st.host_ok(&host) {
        fail(StatusCode::MISDIRECTED_REQUEST, "unknown host name. Open FortyCollect as http://localhost:<port>, or add the name to FORTY_ALLOWED_HOSTS")
    } else if req.method() != Method::GET && !same_site(h, &host) {
        fail(StatusCode::FORBIDDEN, "request from another site refused")
    } else if !matches!(*req.method(), Method::GET | Method::POST) {
        StatusCode::METHOD_NOT_ALLOWED.into_response()
    } else {
        next.run(req).await
    };
    let r = resp.headers_mut();
    for (k, v) in [
        ("content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
    ] {
        r.insert(k, HeaderValue::from_static(v));
    }
    r.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    resp
}

/// Browsers send `Origin` with every POST. The custom header cannot be set by
/// a page on another site without a CORS approval, which is never given.
fn same_site(h: &HeaderMap, host: &str) -> bool {
    let origin = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or("");
    let same = origin.split_once("://").is_some_and(|(_, o)| o.eq_ignore_ascii_case(host));
    same && h.contains_key("x-fortycollect")
}

async fn need_login(Ext(st): Ext<Shared>, req: Request, next: Next) -> Response {
    if st.signed_in(req.headers()) {
        next.run(req).await
    } else {
        fail(StatusCode::UNAUTHORIZED, "sign in first")
    }
}

async fn state_info(Ext(st): Ext<Shared>, h: HeaderMap) -> Json<Value> {
    Json(json!({ "needs_setup": !st.key.exists(), "signed_in": st.signed_in(&h), "min_passphrase": forty_core::passphrase::MIN_PASSPHRASE }))
}

#[derive(Deserialize)]
struct Pass {
    passphrase: Secret,
}

async fn setup(Ext(st): Ext<Shared>, Json(p): Json<Pass>) -> Response {
    if st.key.exists() {
        return fail(StatusCode::CONFLICT, "a passphrase is already set");
    }
    open(st, p, true).await
}

async fn login(Ext(st): Ext<Shared>, Json(p): Json<Pass>) -> Response {
    if !st.key.exists() {
        return fail(StatusCode::CONFLICT, "choose a passphrase first");
    }
    open(st, p, false).await
}

async fn open(st: Shared, p: Pass, create: bool) -> Response {
    let _one = st.unlocking.lock().await;
    if let Some(s) = st.throttle.wait() {
        return fail(StatusCode::TOO_MANY_REQUESTS, format!("too many wrong passphrases. Try again in {s} seconds"));
    }
    let s = st.clone();
    let res = tokio::task::spawn_blocking(move || {
        let root = if create { s.key.create(p.passphrase.expose())? } else { s.key.unlock(p.passphrase.expose())? };
        let _g = s.opening.lock().unwrap();
        if !s.app.is_open() {
            s.app.set_core(Core::open(&s.cfg.data, root)?);
        }
        Ok::<_, forty_core::Error>(s.sessions.create())
    })
    .await;
    match res {
        Ok(Ok(token)) => {
            st.throttle.reset();
            let secure = if st.cfg.secure_cookie { "; Secure" } else { "" };
            let cookie = format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/{secure}");
            ([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response()
        }
        Ok(Err(e @ forty_core::Error::Invalid(_))) => {
            if !create {
                st.throttle.failed();
            }
            fail(StatusCode::FORBIDDEN, e.to_string().trim_start_matches("invalid input: ").to_string())
        }
        Ok(Err(e)) => fail(StatusCode::INTERNAL_SERVER_ERROR, format!("could not open the vault: {e}")),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "could not open the vault"),
    }
}

#[derive(Deserialize)]
struct Change {
    current: Secret,
    next: Secret,
}

async fn change_passphrase(Ext(st): Ext<Shared>, h: HeaderMap, Json(c): Json<Change>) -> Response {
    // Not a guess at the current passphrase, so it is not counted as one.
    if c.next.expose().chars().count() < forty_core::passphrase::MIN_PASSPHRASE {
        return fail(StatusCode::BAD_REQUEST, format!("the new passphrase must be at least {} characters", forty_core::passphrase::MIN_PASSPHRASE));
    }
    let _one = st.unlocking.lock().await;
    if let Some(s) = st.throttle.wait() {
        return fail(StatusCode::TOO_MANY_REQUESTS, format!("too many wrong passphrases. Try again in {s} seconds"));
    }
    let s = st.clone();
    match tokio::task::spawn_blocking(move || s.key.change(c.current.expose(), c.next.expose())).await {
        Ok(Ok(())) => {
            st.throttle.reset();
            // Someone who knew the old passphrase may be signed in elsewhere.
            st.sessions.keep_only(&token(&h).unwrap_or_default());
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Err(e @ forty_core::Error::Invalid(_))) => {
            st.throttle.failed();
            fail(StatusCode::FORBIDDEN, e.to_string().trim_start_matches("invalid input: ").to_string())
        }
        _ => fail(StatusCode::INTERNAL_SERVER_ERROR, "could not change the passphrase"),
    }
}

/// Signing out locks the vault for every tab.
async fn logout(Ext(st): Ext<Shared>, h: HeaderMap) -> Response {
    if st.signed_in(&h) {
        st.lock_all();
    }
    ([(header::SET_COOKIE, format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"))], Json(json!({ "ok": true }))).into_response()
}

#[derive(Deserialize)]
struct Call {
    cmd: String,
    #[serde(default)]
    args: Value,
}

async fn rpc(Ext(st): Ext<Shared>, Json(c): Json<Call>) -> Response {
    // Run it as its own task: a write must finish and be logged even when the
    // browser tab is closed while it is being sent.
    let res = tokio::spawn(async move { forty_app::rpc(&st.app, &c.cmd, c.args).await }).await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => fail(StatusCode::BAD_REQUEST, e),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

async fn events(Ext(st): Ext<Shared>, h: HeaderMap) -> Response {
    let tok = token(&h).unwrap_or_default();
    let rx = st.events.subscribe();
    let stream = futures::stream::unfold((rx, st, tok), |(mut rx, st, tok)| async move {
        loop {
            match rx.recv().await {
                Ok((name, v)) => {
                    if !st.sessions.valid(&tok) {
                        return None;
                    }
                    let ev = Event::default().event(name).data(v.to_string());
                    return Some((Ok::<_, Infallible>(ev), (rx, st, tok)));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

#[derive(Deserialize)]
struct Export {
    recipient: Option<HybridPublicKey>,
}

async fn backup_export(Ext(st): Ext<Shared>, Json(e): Json<Export>) -> Response {
    match forty_app::commands::backup_export_bytes(&st.app, e.recipient) {
        Ok(b) => ([(header::CONTENT_TYPE, "application/octet-stream")], b).into_response(),
        Err(e) => fail(StatusCode::BAD_REQUEST, e),
    }
}

async fn backup_import(Ext(st): Ext<Shared>, body: Bytes) -> Response {
    match forty_app::commands::backup_import_bytes(&st.app, &body) {
        Ok(()) => Json(true).into_response(),
        Err(e) => fail(StatusCode::BAD_REQUEST, e),
    }
}

async fn config_import(Ext(st): Ext<Shared>, Query(q): Query<HashMap<String, String>>, body: Bytes) -> Response {
    let label: String = q.get("label").map(|l| l.chars().filter(|c| !c.is_control()).take(200).collect()).unwrap_or_default();
    match forty_app::net::config_import_bytes(&st.app, &body, &label) {
        Ok(id) => Json(id).into_response(),
        Err(e) => fail(StatusCode::BAD_REQUEST, e),
    }
}

async fn static_file(Ext(st): Ext<Shared>, uri: Uri) -> Response {
    let path = if uri.path() == "/" { "/index.html" } else { uri.path() };
    match st.ui.get(path) {
        Some((mime, body)) => {
            // Asset names carry a hash of their content.
            let cache = if path.starts_with("/assets/") { "private, max-age=31536000, immutable" } else { "no-store" };
            ([(header::CONTENT_TYPE, *mime), (header::CACHE_CONTROL, cache)], body.clone()).into_response()
        }
        None => fail(StatusCode::NOT_FOUND, "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names() {
        assert_eq!(host_name("LocalHost:8088"), "localhost");
        assert_eq!(host_name("[::1]:8088"), "[::1]");
        assert_eq!(host_name("[::1]"), "[::1]");
        assert_eq!(host_name("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn origin_must_match_the_host() {
        let mut h = HeaderMap::new();
        h.insert("x-fortycollect", HeaderValue::from_static("1"));
        assert!(!same_site(&h, "localhost:8088"));
        h.insert(header::ORIGIN, HeaderValue::from_static("http://evil.example"));
        assert!(!same_site(&h, "localhost:8088"));
        h.insert(header::ORIGIN, HeaderValue::from_static("http://localhost:8088"));
        assert!(same_site(&h, "localhost:8088"));
        h.remove("x-fortycollect");
        assert!(!same_site(&h, "localhost:8088"));
    }
}
