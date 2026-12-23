//! FortiOS REST API client with certificate pinning.
//!
//! FortiGates usually present self-signed certificates, so normal CA
//! validation does not help. Instead the SHA-256 fingerprint of the server's
//! certificate is pinned on first use (after the user accepts it in the UI)
//! and every later connection must present exactly that certificate. The TLS
//! handshake signature is still verified against that certificate's key.
//!
//! TLS uses rustls with the aws-lc-rs provider. It offers the hybrid
//! post-quantum key exchange X25519MLKEM768 first; FortiOS picks it if the
//! firmware supports it, otherwise a classical group.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forty_core::guard::{api_is_read, body_text, HttpMethod};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::NetError;

pub fn cert_fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
        .to_uppercase()
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug)]
struct PinVerifier {
    pinned: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = cert_fingerprint(end_entity.as_ref());
        *self.seen.lock().unwrap() = Some(fp.clone());
        match &self.pinned {
            Some(p) if p.eq_ignore_ascii_case(&fp) => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::General("certificate not pinned".into())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Percent-encode a query value.
pub fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_') { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

const MAX_BODY: usize = 128 * 1024 * 1024;

pub struct RestClient {
    base: String,
    token: Zeroizing<String>,
    vdom: Option<String>,
    http: reqwest::Client,
    pinned: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl RestClient {
    pub fn new(host: &str, port: u16, token: &str, vdom: Option<&str>, pinned: Option<String>) -> Result<Self, NetError> {
        let provider: Arc<CryptoProvider> = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let seen = Arc::new(Mutex::new(None));
        let verifier = PinVerifier { pinned: pinned.clone(), seen: seen.clone(), algs: provider.signature_verification_algorithms };
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| NetError::Other(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            // A redirect could carry the request, and for writes the body, to a
            // place the user never saw. The FortiOS API does not use them.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("FortyCollect/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NetError::Other(e.to_string()))?;
        let h = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
        Ok(Self {
            base: format!("https://{h}:{port}"),
            token: Zeroizing::new(token.to_string()),
            vdom: vdom.map(str::to_string),
            http,
            pinned,
            seen,
        })
    }

    fn map_send_err(&self, e: reqwest::Error) -> NetError {
        let seen = self.seen.lock().unwrap().clone();
        if let Some(fp) = seen {
            match &self.pinned {
                None => return NetError::UntrustedCert { fingerprint: fp },
                Some(p) if !p.eq_ignore_ascii_case(&fp) => {
                    return NetError::CertChanged { expected: p.clone(), got: fp }
                }
                _ => {}
            }
        }
        if e.is_timeout() {
            NetError::Timeout
        } else if e.is_connect() {
            NetError::Connect(format!("{e}"))
        } else {
            NetError::Other(format!("{e}"))
        }
    }

    fn url(&self, path: &str) -> String {
        let mut u = format!("{}{}", self.base, path);
        if let Some(v) = &self.vdom {
            if !path.contains("vdom=") && !path.contains("scope=global") {
                u.push(if path.contains('?') { '&' } else { '?' });
                u.push_str("vdom=");
                u.push_str(&enc(v));
            }
        }
        u
    }

    async fn check(resp: reqwest::Response, path: &str) -> Result<reqwest::Response, NetError> {
        let st = resp.status();
        if st.is_success() {
            return Ok(resp);
        }
        if st.is_redirection() {
            return Err(NetError::Other(format!("{} answered with a redirect ({}). This port is probably not the HTTPS admin port.", path.split('?').next().unwrap_or(path), st.as_u16())));
        }
        let body = Self::text(resp).await.unwrap_or_default();
        Err(match st.as_u16() {
            401 => NetError::Auth("the API token was rejected".into()),
            403 => NetError::Auth(
                "access denied: check the API user's profile and that this PC is in its trusted hosts".into(),
            ),
            404 => NetError::NotFound { path: path.split('?').next().unwrap_or(path).to_string() },
            _ => NetError::Http { status: st.as_u16(), body: body.chars().take(400).collect() },
        })
    }

    /// The body as text, up to a size no FortiGate answer reaches.
    async fn text(mut resp: reqwest::Response) -> Result<String, NetError> {
        let mut out = Vec::new();
        while let Some(c) = resp.chunk().await.map_err(|e| NetError::Other(e.to_string()))? {
            if out.len() + c.len() > MAX_BODY {
                return Err(NetError::Other("the answer is too large".into()));
            }
            out.extend_from_slice(&c);
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Read-only GET. Refuses anything the guard would not call a read.
    pub async fn get(&self, path: &str) -> Result<Value, NetError> {
        if !api_is_read(&HttpMethod::Get, path) {
            return Err(NetError::Other(format!("refusing non-read path {path}")));
        }
        let resp = self
            .http
            .get(self.url(path))
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|e| self.map_send_err(e))?;
        let body = Self::text(Self::check(resp, path).await?).await?;
        serde_json::from_str(&body).map_err(|e| NetError::Other(format!("bad JSON from {path}: {e}")))
    }

    /// Several reads, a few at a time so that small models keep up. The answers
    /// are kept by path.
    pub async fn get_many(&self, paths: Vec<String>) -> Answers {
        use futures::StreamExt;
        let reads = paths.into_iter().map(|p| async move {
            let r = self.get(&p).await;
            (p, r)
        });
        Answers(futures::stream::iter(reads).buffer_unordered(4).collect().await)
    }

    pub async fn get_text(&self, path: &str) -> Result<String, NetError> {
        if !api_is_read(&HttpMethod::Get, path) {
            return Err(NetError::Other(format!("refusing non-read path {path}")));
        }
        let resp = self
            .http
            .get(self.url(path))
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|e| self.map_send_err(e))?;
        Self::text(Self::check(resp, path).await?).await
    }

    /// Download the configuration backup. FortiOS 7.6 and later only accept
    /// POST for this read-only call (GET answers 405), older releases GET.
    pub async fn backup_config(&self, post_first: bool) -> Result<String, NetError> {
        const PATH: &str = "/api/v2/monitor/system/config/backup";
        let try_post = || async {
            let resp = self
                .http
                .post(self.url(PATH))
                .bearer_auth(self.token.as_str())
                .json(&serde_json::json!({ "destination": "file", "scope": "global" }))
                .send()
                .await
                .map_err(|e| self.map_send_err(e))?;
            Self::text(Self::check(resp, PATH).await?).await
        };
        if post_first {
            return match try_post().await {
                Ok(t) => Ok(t),
                Err(NetError::Http { status: 405, .. }) | Err(NetError::NotFound { .. }) => self.get_text(&format!("{PATH}?scope=global")).await,
                Err(e) => Err(e),
            };
        }
        match self.get_text(&format!("{PATH}?scope=global")).await {
            Err(NetError::Http { status: 405, .. }) | Err(NetError::NotFound { .. }) => try_post().await,
            other => other,
        }
    }

    /// Send a write. Only call this with an action released by the guard.
    pub async fn send_write(&self, method: &HttpMethod, path: &str, body: Option<&Value>) -> Result<Value, NetError> {
        let m = match method {
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Delete => reqwest::Method::DELETE,
            HttpMethod::Get => return Err(NetError::Other("GET is not a write".into())),
        };
        // The rendered text shown to the user has the exact path, so the VDOM
        // must not be appended silently here.
        let url = exact_url(&self.base, path)?;
        let mut req = self.http.request(m, url).bearer_auth(self.token.as_str());
        if let Some(b) = body {
            req = req.header(reqwest::header::CONTENT_TYPE, "application/json").body(body_text(b));
        }
        let resp = req.send().await.map_err(|e| self.map_send_err(e))?;
        let resp = Self::check(resp, path).await?;
        Ok(serde_json::from_str(&Self::text(resp).await.unwrap_or_default()).unwrap_or(Value::Null))
    }
}

pub struct Answers(pub(crate) HashMap<String, Result<Value, NetError>>);

impl Answers {
    /// The answer for a path that was asked for with [`RestClient::get_many`].
    pub fn take(&mut self, path: &str) -> Result<Value, NetError> {
        self.0.remove(path).unwrap_or_else(|| Err(NetError::Other(format!("{path} was not read"))))
    }
}

/// Parse a write's URL and refuse it if the HTTP client would send another
/// path or query than the one the user confirmed.
fn exact_url(base: &str, path: &str) -> Result<reqwest::Url, NetError> {
    let url = reqwest::Url::parse(&format!("{base}{path}")).map_err(|e| NetError::Other(format!("bad URL: {e}")))?;
    let sent = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    if sent != path || url.fragment().is_some() {
        return Err(NetError::Other("not sent: the address would differ from the one shown".into()));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::exact_url;

    #[test]
    fn a_write_goes_to_the_shown_path_only() {
        let b = "https://10.0.0.1:443";
        assert!(exact_url(b, "/api/v2/cmdb/firewall/address/a%20b?vdom=root").is_ok());
        for p in ["/api/v2/cmdb/../x", "/api/v2/cmdb/%2e%2e/x", "/api/v2/cmdb/x#y", "/api/v2/cmdb/a b", "/api/v2/cmdb/x?a='b'"] {
            assert!(exact_url(b, p).is_err(), "{p}");
        }
    }
}
