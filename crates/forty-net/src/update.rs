//! Updates of the desktop app from FortyCollect's GitHub releases.
//!
//! Every release carries `update.json` with the version, what changed, and the
//! size and SHA-256 of each download. It is only read from this repository,
//! over HTTPS, and only a newer version is accepted. Nothing is unpacked
//! before its size and SHA-256 match.
//!
//! Releases are not signed. The checks catch a damaged or swapped download,
//! but not a release published by someone who controls the GitHub repository.

use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const RELEASES: &str = "https://github.com/Andreas563/FortyCollect/releases";
pub const MANIFEST: &str = "update.json";
const PRODUCT: &str = "FortyCollect";
const MAX_MANIFEST: u64 = 64 << 10;
const MAX_DOWNLOAD: u64 = 100 << 20;
const MAX_UNPACKED: u64 = 300 << 20;

/// Where updates come from.
#[derive(Clone)]
pub struct Source {
    base: String,
    /// Only for tests: plain HTTP to this machine.
    local: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Package {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Manifest {
    product: String,
    pub version: String,
    /// What changed, as plain text.
    pub notes: String,
    pub installer: Package,
    pub portable: Package,
}

/// `major.minor.patch`, digits only.
fn version(v: &str) -> Option<[u32; 3]> {
    let p: Vec<u32> = v.split('.').map(|x| if x.bytes().all(|b| b.is_ascii_digit()) { x.parse().ok() } else { None }).collect::<Option<_>>()?;
    p.try_into().ok()
}

pub fn newer(a: &str, b: &str) -> bool {
    matches!((version(a), version(b)), (Some(a), Some(b)) if a > b)
}

fn open_manifest(file: &[u8]) -> Result<Manifest, String> {
    let m: Manifest = serde_json::from_slice(file).map_err(|_| "The update information could not be read.".to_string())?;
    let name_ok = |p: &Package| p.name.ends_with(".zip") && p.name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if m.product != PRODUCT || version(&m.version).is_none() || !name_ok(&m.installer) || !name_ok(&m.portable) {
        return Err("The update information is not valid for this app.".into());
    }
    Ok(m)
}

/// GitHub answers downloads with a redirect to its own storage.
fn host_ok(url: &reqwest::Url) -> bool {
    url.scheme() == "https" && url.host_str().is_some_and(|h| h == "github.com" || h.ends_with(".githubusercontent.com"))
}

impl Source {
    pub fn github() -> Self {
        Self { base: RELEASES.into(), local: false }
    }

    /// Test source: a server on this machine.
    pub fn local(port: u16) -> Self {
        Self { base: format!("http://127.0.0.1:{port}"), local: true }
    }

    fn client(&self) -> Result<reqwest::Client, String> {
        let local = self.local;
        reqwest::Client::builder()
            .https_only(!local)
            .redirect(reqwest::redirect::Policy::custom(move |a| {
                if a.previous().len() > 5 || !(local || host_ok(a.url())) {
                    a.error("unexpected redirect")
                } else {
                    a.follow()
                }
            }))
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(60))
            .user_agent("FortyCollect")
            .build()
            .map_err(|e| e.to_string())
    }

    async fn get(&self, path: &str, max: u64, mut progress: impl FnMut(u64)) -> Result<Vec<u8>, String> {
        let offline = |e: reqwest::Error| format!("Could not reach GitHub: {}", e.without_url());
        let mut r = self.client()?.get(format!("{}/{path}", self.base)).send().await.map_err(offline)?;
        match r.status().as_u16() {
            200 => {}
            404 => return Err("GitHub has no published update yet.".into()),
            s => return Err(format!("GitHub answered {s}. Try again later.")),
        }
        let mut out = Vec::new();
        while let Some(c) = r.chunk().await.map_err(offline)? {
            if (out.len() + c.len()) as u64 > max {
                return Err("The download is larger than it should be, so it was refused.".into());
            }
            out.extend_from_slice(&c);
            progress(out.len() as u64);
        }
        Ok(out)
    }

    /// The newest release if it is newer than `current`. Older ones are never offered.
    pub async fn check(&self, current: &str) -> Result<Option<Manifest>, String> {
        let m = open_manifest(&self.get(&format!("latest/download/{MANIFEST}"), MAX_MANIFEST, |_| ()).await?)?;
        Ok(newer(&m.version, current).then_some(m))
    }

    /// Download one package and check its size and SHA-256.
    pub async fn download(&self, m: &Manifest, p: &Package, progress: impl FnMut(u64)) -> Result<Vec<u8>, String> {
        let data = self.get(&format!("download/v{}/{}", m.version, p.name), p.size.min(MAX_DOWNLOAD), progress).await?;
        if data.len() as u64 != p.size || !hex::encode(Sha256::digest(&data)).eq_ignore_ascii_case(&p.sha256) {
            return Err("The download does not match the published SHA-256, so it was refused.".into());
        }
        Ok(data)
    }
}

/// The one file in a verified zip whose name ends with `suffix`.
pub fn unpack(zip: &[u8], suffix: &str) -> Result<Vec<u8>, String> {
    let err = |e: zip::result::ZipError| format!("The update could not be unpacked: {e}");
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip)).map_err(err)?;
    let names: Vec<String> = z.file_names().filter_map(|n| n.ok()).filter(|n| n.ends_with(suffix)).map(|n| n.into_owned()).collect();
    let [name] = names.as_slice() else {
        return Err(format!("The update has {} files ending in {suffix} instead of one.", names.len()));
    };
    let mut out = Vec::new();
    z.by_name(name).map_err(err)?.take(MAX_UNPACKED).read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn zip_with(names: &[&str]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for n in names {
            z.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(n.as_bytes()).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    fn body(v: &str, zip: &[u8]) -> String {
        let p = |name: &str| Package { name: name.into(), size: zip.len() as u64, sha256: hex::encode(Sha256::digest(zip)) };
        serde_json::to_string(&Manifest { product: PRODUCT.into(), version: v.into(), notes: "New".into(), installer: p("i.zip"), portable: p("p.zip") }).unwrap()
    }

    /// Serves fixed answers by path until the test ends.
    async fn serve(files: Vec<(&'static str, Vec<u8>)>) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = vec![0u8; 4096];
                let n = s.read(&mut b).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]).to_string();
                let path = req.split(' ').nth(1).unwrap_or("").to_string();
                let (code, data) = files.iter().find(|(p, _)| *p == path).map(|(_, d)| ("200 OK", d.clone())).unwrap_or(("404 Not Found", vec![]));
                let _ = s.write_all(format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", data.len()).as_bytes()).await;
                let _ = s.write_all(&data).await;
            }
        });
        port
    }

    #[test]
    fn versions() {
        assert!(newer("0.6.0", "0.5.9"));
        assert!(newer("0.10.0", "0.9.9"));
        assert!(!newer("0.6.0", "0.6.0"));
        assert!(!newer("0.5.0", "0.6.0"));
        for bad in ["", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.+3", "9.9.9-rc1"] {
            assert!(!newer(bad, "0.0.1"), "{bad}");
        }
    }

    #[test]
    fn manifest_must_be_for_this_app() {
        let b = body("0.6.0", b"x");
        assert_eq!(open_manifest(b.as_bytes()).unwrap().version, "0.6.0");
        for (from, to) in [(PRODUCT, "Other"), ("i.zip", "../i.zip"), ("p.zip", "p.exe"), ("0.6.0", "latest")] {
            assert!(open_manifest(b.replace(from, to).as_bytes()).is_err(), "{to}");
        }
        assert!(open_manifest(b"<html>").is_err());
    }

    #[test]
    fn redirects_stay_at_github() {
        for (u, ok) in [
            ("https://github.com/x", true),
            ("https://release-assets.githubusercontent.com/x", true),
            ("http://github.com/x", false),
            ("https://github.com.evil.example/x", false),
            ("https://evilgithubusercontent.com/x", false),
        ] {
            assert_eq!(host_ok(&u.parse().unwrap()), ok, "{u}");
        }
    }

    #[test]
    fn unpack_wants_exactly_one() {
        let z = zip_with(&["README.txt", "a-setup.exe", "a.msi"]);
        assert_eq!(unpack(&z, "-setup.exe").unwrap(), b"a-setup.exe");
        assert!(unpack(&z, ".dmg").is_err());
        assert!(unpack(&zip_with(&["a.exe", "b.exe"]), ".exe").is_err());
        assert!(unpack(b"not a zip", ".exe").is_err());
    }

    #[tokio::test]
    async fn check_and_download() {
        let z = zip_with(&["a-setup.exe"]);
        let mut swapped = z.clone();
        swapped[40] ^= 1;
        let port = serve(vec![
            ("/latest/download/update.json", body("0.6.0", &z).into_bytes()),
            ("/download/v0.6.0/i.zip", z.clone()),
            ("/download/v0.6.0/p.zip", swapped),
        ])
        .await;
        let s = Source::local(port);
        // Same version or older: nothing to install.
        assert_eq!(s.check("0.6.0").await.unwrap(), None);
        assert_eq!(s.check("0.7.0").await.unwrap(), None);
        let m = s.check("0.5.0").await.unwrap().unwrap();
        let mut last = 0;
        assert_eq!(s.download(&m, &m.installer, |n| last = n).await.unwrap(), z);
        assert_eq!(last, z.len() as u64);
        assert!(s.download(&m, &m.portable, |_| ()).await.unwrap_err().contains("refused"));
        let short = Package { size: m.installer.size - 1, ..m.installer.clone() };
        assert!(s.download(&m, &short, |_| ()).await.unwrap_err().contains("larger"));
    }
}
