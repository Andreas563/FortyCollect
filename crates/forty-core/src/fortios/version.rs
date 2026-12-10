//! FortiOS release detection, so commands and API calls can follow the
//! release a FortiGate actually runs (7.4, 7.6, 8.0 …).

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Default)]
pub struct FosVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl FosVersion {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self { major, minor, patch }
    }

    /// Find a version in text such as `7.4.13`, `v7.6.1`,
    /// `FortiGate-400F v7.4.13,build2933,…` or `#config-version=FGT40F-7.6.2-FW-…`.
    pub fn find(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        for i in 0..b.len() {
            if !b[i].is_ascii_digit() || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.')) {
                continue;
            }
            let rest = &text[i..];
            let mut parts = rest.split(|c: char| !(c.is_ascii_digit() || c == '.')).next().unwrap_or("").split('.');
            let (Some(a), Some(m), Some(p)) = (parts.next(), parts.next(), parts.next()) else { continue };
            if parts.next().is_some() {
                continue; // an IP address, not a version
            }
            let (Ok(a), Ok(m), Ok(p)) = (a.parse::<u16>(), m.parse::<u16>(), p.parse::<u16>()) else { continue };
            if (5..=20).contains(&a) && m < 20 {
                return Some(Self::new(a, m, p));
            }
        }
        None
    }

    pub fn train(&self) -> String {
        format!("{}.{}", self.major, self.minor)
    }

    pub fn at_least(&self, major: u16, minor: u16) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

impl std::fmt::Display for FosVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_versions() {
        assert_eq!(FosVersion::find("v7.4.13"), Some(FosVersion::new(7, 4, 13)));
        assert_eq!(FosVersion::find("Version: FortiGate-400F v7.6.2,build3462,250130 (GA.M)"), Some(FosVersion::new(7, 6, 2)));
        assert_eq!(FosVersion::find("#config-version=FG40FI-8.0.0-FW-build0100-260101:opmode=0"), Some(FosVersion::new(8, 0, 0)));
        assert_eq!(FosVersion::find("10.0.0.1 nothing"), None);
        assert!(FosVersion::new(7, 6, 0).at_least(7, 6));
        assert!(!FosVersion::new(7, 4, 9).at_least(7, 6));
    }
}
