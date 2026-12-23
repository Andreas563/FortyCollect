//! Sessions and login throttling.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use forty_core::crypto::{random_bytes, sha256_hex};

pub const COOKIE: &str = "fortycollect_session";
/// A tab polls, so this is the time after the last tab was closed.
pub const IDLE: Duration = Duration::from_secs(60 * 60);
/// Longest session regardless of activity.
pub const MAX_AGE: Duration = Duration::from_secs(12 * 60 * 60);
const FREE_TRIES: u32 = 5;

struct Session {
    created: Instant,
    seen: Instant,
}

/// Sessions are kept by the hash of their token, in memory only.
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, Session>>);

impl Sessions {
    pub fn create(&self) -> String {
        let token = sha256_hex(&random_bytes::<32>());
        let now = Instant::now();
        self.0.lock().unwrap().insert(sha256_hex(token.as_bytes()), Session { created: now, seen: now });
        token
    }

    pub fn valid(&self, token: &str) -> bool {
        self.valid_at(token, Instant::now())
    }

    fn valid_at(&self, token: &str, now: Instant) -> bool {
        let mut m = self.0.lock().unwrap();
        let key = sha256_hex(token.as_bytes());
        match m.get_mut(&key) {
            Some(s) if alive(s, now) => {
                s.seen = now;
                true
            }
            Some(_) => {
                m.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Sign out everyone except the holder of this token.
    pub fn keep_only(&self, token: &str) {
        let key = sha256_hex(token.as_bytes());
        self.0.lock().unwrap().retain(|k, _| *k == key);
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// Drop old sessions. Returns true when none are left.
    pub fn sweep(&self) -> bool {
        let now = Instant::now();
        let mut m = self.0.lock().unwrap();
        m.retain(|_, s| alive(s, now));
        m.is_empty()
    }
}

fn alive(s: &Session, now: Instant) -> bool {
    now.duration_since(s.seen) < IDLE && now.duration_since(s.created) < MAX_AGE
}

/// Slows down passphrase guessing. Counted for the whole server: through a
/// tunnel or Docker every client has the same address.
#[derive(Default)]
pub struct Throttle(Mutex<(u32, Option<Instant>)>);

impl Throttle {
    /// Seconds to wait, if any.
    pub fn wait(&self) -> Option<u64> {
        let g = self.0.lock().unwrap();
        g.1.and_then(|t| t.checked_duration_since(Instant::now())).map(|d| d.as_secs() + 1)
    }

    pub fn failed(&self) {
        let mut g = self.0.lock().unwrap();
        g.0 += 1;
        if g.0 >= FREE_TRIES {
            let secs = (15u64 << (g.0 - FREE_TRIES).min(6)).min(900);
            g.1 = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    pub fn reset(&self) {
        *self.0.lock().unwrap() = (0, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_expire_and_clear() {
        let s = Sessions::default();
        let t = s.create();
        assert!(s.valid(&t) && !s.valid("other"));
        let later = Instant::now() + IDLE + Duration::from_secs(1);
        assert!(!s.valid_at(&t, later));
        let (t, other) = (s.create(), s.create());
        s.keep_only(&t);
        assert!(s.valid(&t) && !s.valid(&other));
        s.clear();
        assert!(!s.valid(&t) && s.sweep());
    }

    #[test]
    fn throttle_starts_after_five_failures() {
        let t = Throttle::default();
        for _ in 0..4 {
            t.failed();
        }
        assert!(t.wait().is_none());
        t.failed();
        assert!(t.wait().is_some_and(|s| s <= 16));
        t.reset();
        assert!(t.wait().is_none());
    }
}
