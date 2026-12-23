//! Masking of secrets in FortiOS text that is shown or logged.
//!
//! The pop-up always shows the exact text. This is for what comes after: the
//! audit log, saved revisions on screen and the output of commands.

pub const MASK: &str = "********";

/// Is this a setting whose value is a password, shared secret or key?
fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    if n.contains("policy") || n.contains("expire") || n.contains("renewal") {
        return false;
    }
    n.contains("passw")
        || n.contains("passphrase")
        || n.ends_with("secret")
        || n.ends_with("pwd")
        || n.ends_with("token")
        || (n.ends_with("-key") && !n.contains("public"))
        || n.contains("private-key")
        || n.ends_with("authkey")
        || n.ends_with("enckey")
        || matches!(n.as_str(), "key" | "apikey" | "key-string" | "psk" | "pre-shared-key")
}

/// Is this the table of SNMP v1/v2c communities, by config or API path? The
/// name of a community is its password.
fn is_communities(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("snmp") && p.contains("community") || p.trim() == "community" || p.contains("/wireless-controller/snmp")
}

/// Is setting `name` of an object in the config section `section` a secret?
pub fn is_secret_field(section: &str, name: &str) -> bool {
    is_secret_name(name) || (name == "name" && is_communities(section))
}

fn is_plain_choice(v: &str) -> bool {
    matches!(v.trim_matches(['"', ',', ' ']), "" | "enable" | "disable" | "true" | "false" | "null" | "[]" | "{" | "[")
}

/// Is a double quote still open at the end of `s`?
fn quote_open(s: &str) -> bool {
    let (mut open, mut esc) = (false, false);
    for c in s.chars() {
        match c {
            _ if esc => esc = false,
            '\\' => esc = true,
            '"' => open = !open,
            _ => {}
        }
    }
    open
}

/// Where the secret value starts in one line, if the line holds one.
fn secret_at(line: &str, communities: bool) -> Option<usize> {
    let is_secret_name = |n: &str| is_secret_name(n) || (communities && n == "name");
    if let Some(i) = line.find(" ENC ") {
        return Some(i + 5);
    }
    if let Some(i) = line.to_ascii_lowercase().find("new api key:") {
        return Some(i + 12);
    }
    // `set psksecret value`, also after an echoed prompt.
    let set = if line.trim_start().starts_with("set ") { Some(line.len() - line.trim_start().len()) } else { line.find("# set ").or_else(|| line.find("$ set ")).map(|i| i + 2) };
    if let Some(i) = set {
        let rest = line[i + 4..].trim_start();
        let start = line.len() - rest.len();
        let (name, value) = rest.split_once(' ')?;
        return (is_secret_name(name) && !is_plain_choice(value)).then_some(start + name.len() + 1);
    }
    // `"password": "value"` anywhere in a line of JSON.
    line.match_indices("\":").find_map(|(i, _)| {
        let name = line[..i].rsplit('"').next()?;
        let value = line[i + 2..].trim_start();
        let plain = is_plain_choice(value) || ["\"\"", "null", "true", "false"].iter().any(|p| value.starts_with(p));
        (is_secret_name(name) && !plain).then(|| line.len() - value.len())
    })
}

/// Replace every secret value with [`MASK`]. Other text stays as it is.
pub fn redact(text: &str) -> String {
    enum In {
        Text,
        /// Inside a quoted secret that continues on the next line.
        Quoted,
        Key,
    }
    let mut state = In::Text;
    // How deep the line is inside a table of SNMP communities.
    let mut depth = 0usize;
    // The same for a request to the API, or its answer.
    let api = text.lines().any(|l| l.contains("/api/v2/") && is_communities(l)) || (text.contains("\"system.snmp\"") && text.contains("\"community\""));
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (l, end) = match line.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (line, ""),
        };
        match state {
            In::Quoted => {
                if quote_open(l) {
                    state = In::Text;
                }
                continue;
            }
            In::Key => {
                if l.contains("-----END") {
                    state = In::Text;
                }
                continue;
            }
            In::Text => {}
        }
        // The command itself, without an echoed prompt.
        let cmd = l.rsplit_once("# ").or_else(|| l.rsplit_once("$ ")).map_or(l, |x| x.1).trim();
        if let Some(path) = cmd.strip_prefix("config ") {
            if depth > 0 || is_communities(path) {
                depth += 1;
            }
        } else if cmd == "end" {
            depth = depth.saturating_sub(1);
        }
        if let Some(i) = l.find("-----BEGIN").filter(|_| l.contains("PRIVATE KEY")) {
            if !l.contains("-----END") {
                state = In::Key;
            }
            out.push_str(&l[..i]);
            out.push_str(MASK);
        } else if let Some(i) = secret_at(l, depth > 0 || api) {
            if quote_open(&l[i..]) {
                state = In::Quoted;
            }
            out.push_str(&l[..i]);
            out.push_str(MASK);
        } else {
            out.push_str(l);
        }
        out.push_str(end);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_secrets_and_keeps_the_rest() {
        let t = "config system admin\n    edit \"bob\"\n        set password Pa55 word\n        set password-expire 2027-01-01\n        set passwd ENC AbC=\n    next\nend\n";
        let r = redact(t);
        assert!(!r.contains("Pa55") && !r.contains("AbC="), "{r}");
        assert!(r.contains("set password-expire 2027-01-01") && r.contains("edit \"bob\"") && r.ends_with("next\nend\n"));
        assert_eq!(redact("FGT (x) # set psksecret s3cret\nFGT (x) # next\n"), "FGT (x) # set psksecret ********\nFGT (x) # next\n");
        assert_eq!(redact("set two-factor disable\nset password disable"), "set two-factor disable\nset password disable");
        assert!(!redact("New API key: abc123\n").contains("abc123"));
        assert_eq!(redact("  \"name\": \"x\",\n  \"passwd\": \"y\"\n"), "  \"name\": \"x\",\n  \"passwd\": ********\n");
    }

    #[test]
    fn hides_secrets_in_json() {
        assert_eq!(redact("\"password\":éabc"), "\"password\":********");
        assert_eq!(redact("\"password\":\"x\"\nnext"), "\"password\":********\nnext");
        assert_eq!(redact("\"password\": \"é\""), "\"password\": ********");
        assert_eq!(redact("{\"name\":\"a\",\"password\":null,\"psksecret\":\"x,y\"}"), "{\"name\":\"a\",\"password\":null,\"psksecret\":********");
        assert_eq!(redact("{\"status\":\"error\",\"password\":\"\"}"), "{\"status\":\"error\",\"password\":\"\"}");
    }

    #[test]
    fn hides_snmp_communities() {
        let t = "config system snmp community\n    edit 1\n        set name \"LEAK\"\n        config hosts\n            edit 1\n                set ip 10.0.0.1\n            next\n        end\n        set name LEAK\n    next\nend\nconfig firewall policy\n    edit 1\n        set name \"shown\"\n";
        let r = redact(t);
        assert!(!r.contains("LEAK") && r.contains("set name \"shown\"") && r.contains("set ip 10.0.0.1"), "{r}");
        assert!(!redact("fw # config wireless-controller snmp\nfw (snmp) # config community\nfw (community) # edit 1\nfw (1) # set name LEAK\n").contains("LEAK"));
        let r = redact("POST https://fw:443/api/v2/cmdb/system.snmp/community?vdom=root\n\n{\n  \"id\": 1,\n  \"name\": \"LEAK\"\n}");
        assert!(!r.contains("LEAK") && r.contains("\"id\": 1"), "{r}");
        assert!(!redact("{\"results\":[{\"id\":1,\"name\":\"LEAK\"}],\"path\":\"system.snmp\",\"name\":\"community\"}").contains("LEAK"));
        assert!(!redact("fw $ config system snmp community\nfw (community) $ edit 1\nfw (1) $ set name LEAK\n").contains("LEAK"));
        assert_eq!(redact("POST https://fw:443/api/v2/cmdb/firewall/address\n{\n  \"name\": \"a\"\n}"), "POST https://fw:443/api/v2/cmdb/firewall/address\n{\n  \"name\": \"a\"\n}");
        assert_eq!(redact("set key-string abc\nset authentication-key abc\nset ssh-public-key \"ssh-rsa A\""), "set key-string ********\nset authentication-key ********\nset ssh-public-key \"ssh-rsa A\"");
    }

    /// Every mix of the pieces the masking looks for and odd text around them.
    #[test]
    fn never_panics() {
        let parts = ["", " ", "\u{3000}", "é", "İ", "😀", "\"", "\\", "\n", "\r", "set ", "# set ", "password", " ENC ", "\":", "New API key:", "-----BEGIN", "PRIVATE KEY", "-----END", "\u{0}"];
        for a in parts {
            for b in parts {
                for c in parts {
                    for d in parts {
                        redact(&[a, b, c, d].concat());
                        redact(&["\"password", a, b, c, d].concat());
                        redact(&["set password", a, b, c, d].concat());
                    }
                }
            }
        }
    }

    #[test]
    fn hides_whole_private_keys() {
        let t = "set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIabc\n-----END ENCRYPTED PRIVATE KEY-----\"\nset certificate \"-----BEGIN CERTIFICATE-----\nMIIpub\n-----END CERTIFICATE-----\"\n";
        let r = redact(t);
        assert!(!r.contains("MIIabc") && r.contains("MIIpub"), "{r}");
        let r = redact("set psksecret \"line1\nline2\"\nset x 1\n");
        assert!(!r.contains("line2") && r.contains("set x 1"), "{r}");
    }
}
