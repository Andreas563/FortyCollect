//! Parser for FortiOS configuration files (`show`, `show full-configuration`
//! and backup files from 7.4 and later).
//!
//! The format is a tree of `config <path>` blocks that contain `set`/`unset`
//! statements, nested `config` blocks and `edit <key>` … `next` table rows.
//! Quoted strings can span several lines (certificates, replacement messages).

use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Section {
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Item {
    Set { key: String, values: Vec<String> },
    Unset { key: String },
    Config { path: String, body: Section },
    Edit { key: String, body: Section },
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ConfigDoc {
    /// `#key=value` header lines, e.g. config-version, buildno.
    pub header: Vec<(String, String)>,
    pub root: Section,
}

/// A table row (`edit "name"` block) with helpers.
#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    pub key: &'a str,
    pub body: &'a Section,
}

impl Section {
    /// First value of `set <key> ...`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values(key).and_then(|v| v.first().map(String::as_str))
    }

    /// All values of `set <key> v1 v2 ...`.
    pub fn values(&self, key: &str) -> Option<&[String]> {
        self.items.iter().find_map(|i| match i {
            Item::Set { key: k, values } if k == key => Some(values.as_slice()),
            _ => None,
        })
    }

    pub fn get_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.get(key).unwrap_or(default)
    }

    pub fn is(&self, key: &str, value: &str) -> bool {
        self.get(key) == Some(value)
    }

    /// Nested `config <path>` directly inside this section.
    pub fn sub(&self, path: &str) -> Option<&Section> {
        self.items.iter().find_map(|i| match i {
            Item::Config { path: p, body } if p == path => Some(body),
            _ => None,
        })
    }

    /// `edit` rows directly inside this section.
    pub fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        self.items.iter().filter_map(|i| match i {
            Item::Edit { key, body } => Some(Row { key, body }),
            _ => None,
        })
    }

    pub fn row(&self, key: &str) -> Option<Row<'_>> {
        self.rows().find(|r| r.key == key)
    }

    pub fn row_count(&self) -> usize {
        self.rows().count()
    }
}

impl<'a> Row<'a> {
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.body.get(key)
    }
    pub fn values(&self, key: &str) -> &'a [String] {
        self.body.values(key).unwrap_or(&[])
    }
    pub fn get_or(&self, key: &str, default: &'a str) -> &'a str {
        self.body.get(key).unwrap_or(default)
    }
    pub fn is(&self, key: &str, value: &str) -> bool {
        self.body.is(key, value)
    }
    pub fn sub(&self, path: &str) -> Option<&'a Section> {
        self.body.sub(path)
    }
}

/// A located top-level section, with the VDOM it belongs to (None = global
/// or a non-VDOM FortiGate).
#[derive(Clone, Copy, Debug)]
pub struct Located<'a> {
    pub vdom: Option<&'a str>,
    pub section: &'a Section,
}

impl ConfigDoc {
    pub fn header(&self, key: &str) -> Option<&str> {
        self.header.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// `true` if the file uses `config vdom` / `config global` blocks.
    pub fn multi_vdom(&self) -> bool {
        self.root.sub("vdom").is_some() && self.root.sub("global").is_some()
    }

    pub fn vdoms(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for i in &self.root.items {
            if let Item::Config { path, body } = i {
                if path == "vdom" {
                    for r in body.rows() {
                        if !out.contains(&r.key) {
                            out.push(r.key);
                        }
                    }
                }
            }
        }
        out
    }

    /// Find every instance of a top-level section, wherever it lives: at the
    /// root (no VDOMs), under `config global`, or under each `config vdom` /
    /// `edit <vdom>`. A VDOM can appear in several `config vdom` blocks.
    pub fn find(&self, path: &str) -> Vec<Located<'_>> {
        let mut out = Vec::new();
        for i in &self.root.items {
            if let Item::Config { path: p, body } = i {
                if p == path {
                    out.push(Located { vdom: None, section: body });
                } else if p == "global" {
                    if let Some(s) = body.sub(path) {
                        out.push(Located { vdom: None, section: s });
                    }
                } else if p == "vdom" {
                    for r in body.rows() {
                        for item in &r.body.items {
                            if let Item::Config { path: pp, body: b } = item {
                                if pp == path {
                                    out.push(Located { vdom: Some(r.key), section: b });
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// First instance of a section.
    pub fn first(&self, path: &str) -> Option<&Section> {
        self.find(path).into_iter().next().map(|l| l.section)
    }

    /// All rows of a table section across VDOMs.
    pub fn rows(&self, path: &str) -> Vec<(Option<&str>, Row<'_>)> {
        self.find(path)
            .into_iter()
            .flat_map(|l| l.section.rows().map(move |r| (l.vdom, r)))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// One statement: tokens plus the line it started on.
struct Stmt {
    line: usize,
    tokens: Vec<String>,
}

fn tokenize(text: &str) -> (Vec<(String, String)>, Vec<Stmt>) {
    let mut header = Vec::new();
    let mut stmts = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut have_tok = false;
    let mut line = 1usize;
    let mut stmt_line = 1usize;
    let mut chars = text.chars().peekable();
    let mut at_line_start = true;

    while let Some(c) = chars.next() {
        if at_line_start && !in_quote && tokens.is_empty() && !have_tok {
            // Header / comment lines.
            if c == '#' {
                let mut l = String::new();
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                    l.push(n);
                }
                line += 1;
                if let Some((k, v)) = l.trim_end_matches('\r').split_once('=') {
                    // "#config-version=FG4H0F-7.4.13-FW-build2933-260929:opmode=0:vdom=0:user=admin"
                    header.push((k.to_string(), v.to_string()));
                }
                continue;
            }
        }
        at_line_start = false;
        if in_quote {
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        if n == '\n' {
                            line += 1;
                        }
                        cur.push(n);
                    }
                }
                '"' => in_quote = false,
                '\n' => {
                    line += 1;
                    cur.push('\n');
                }
                _ => cur.push(c),
            }
            continue;
        }
        match c {
            '"' => {
                in_quote = true;
                have_tok = true;
            }
            ' ' | '\t' | '\r' => {
                if have_tok {
                    tokens.push(std::mem::take(&mut cur));
                    have_tok = false;
                }
            }
            '\n' => {
                if have_tok {
                    tokens.push(std::mem::take(&mut cur));
                    have_tok = false;
                }
                if !tokens.is_empty() {
                    stmts.push(Stmt { line: stmt_line, tokens: std::mem::take(&mut tokens) });
                }
                line += 1;
                stmt_line = line;
                at_line_start = true;
            }
            _ => {
                if !have_tok && tokens.is_empty() {
                    stmt_line = line;
                }
                have_tok = true;
                cur.push(c);
            }
        }
    }
    if have_tok {
        tokens.push(cur);
    }
    if !tokens.is_empty() {
        stmts.push(Stmt { line: stmt_line, tokens });
    }
    (header, stmts)
}

/// Parse a configuration. Unknown statements are ignored; structural errors
/// (unbalanced blocks) are reported but the parser recovers where it can.
pub fn parse(text: &str) -> Result<ConfigDoc, ParseError> {
    let (header_raw, stmts) = tokenize(text);
    let mut header = Vec::new();
    for (k, v) in header_raw {
        // Split "config-version=X:opmode=0:vdom=0:user=admin" into parts.
        if k == "config-version" {
            let mut parts = v.split(':');
            if let Some(first) = parts.next() {
                header.push((k.clone(), first.to_string()));
            }
            for p in parts {
                if let Some((a, b)) = p.split_once('=') {
                    header.push((a.to_string(), b.to_string()));
                }
            }
        } else {
            header.push((k, v));
        }
    }

    enum Frame {
        Config(String, Section),
        Edit(String, Section),
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut root = Section::default();

    fn push_item(stack: &mut [Frame], root: &mut Section, item: Item) {
        match stack.last_mut() {
            Some(Frame::Config(_, s)) | Some(Frame::Edit(_, s)) => s.items.push(item),
            None => root.items.push(item),
        }
    }

    for st in stmts {
        let t = &st.tokens;
        match t[0].as_str() {
            "config" => {
                let path = t[1..].join(" ");
                stack.push(Frame::Config(path, Section::default()));
            }
            "edit" => {
                let key = t.get(1).cloned().unwrap_or_default();
                stack.push(Frame::Edit(key, Section::default()));
            }
            "next" => match stack.pop() {
                Some(Frame::Edit(key, body)) => push_item(&mut stack, &mut root, Item::Edit { key, body }),
                Some(other) => {
                    stack.push(other);
                    return Err(ParseError { line: st.line, message: "`next` without `edit`".into() });
                }
                None => return Err(ParseError { line: st.line, message: "`next` at top level".into() }),
            },
            "end" => {
                // An `end` closes the innermost `config`. FortiOS allows the
                // last `next` before `end` to be omitted, so close edits too.
                loop {
                    match stack.pop() {
                        Some(Frame::Edit(key, body)) => push_item(&mut stack, &mut root, Item::Edit { key, body }),
                        Some(Frame::Config(path, body)) => {
                            push_item(&mut stack, &mut root, Item::Config { path, body });
                            break;
                        }
                        None => return Err(ParseError { line: st.line, message: "`end` at top level".into() }),
                    }
                }
            }
            "set" | "append" if t.len() >= 2 => {
                push_item(&mut stack, &mut root, Item::Set { key: t[1].clone(), values: t[2..].to_vec() })
            }
            "unset" if t.len() >= 2 => push_item(&mut stack, &mut root, Item::Unset { key: t[1].clone() }),
            _ => {}
        }
    }
    // Close anything left open (truncated file).
    while let Some(f) = stack.pop() {
        let item = match f {
            Frame::Config(path, body) => Item::Config { path, body },
            Frame::Edit(key, body) => Item::Edit { key, body },
        };
        push_item(&mut stack, &mut root, item);
    }
    Ok(ConfigDoc { header, root })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const SAMPLE: &str = r#"#config-version=FG4H0F-7.4.13-FW-build2933-260929:opmode=0:vdom=0:user=admin
#conf_file_ver=1
#buildno=2933
config system global
    set hostname "FW-TEST"
    set admin-sport 443
    set timezone "Europe/Copenhagen"
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ping https ssh http
        set description "WAN \"primary\""
    next
    edit "fortilink"
        set vdom "root"
        set type aggregate
    end
config system replacemsg mail "email-block"
    set buffer "<html>
line two
</html>"
end
"#;

    #[test]
    fn parses_sample() {
        let d = parse(SAMPLE).unwrap();
        assert_eq!(d.header("config-version"), Some("FG4H0F-7.4.13-FW-build2933-260929"));
        assert_eq!(d.header("vdom"), Some("0"));
        let g = d.first("system global").unwrap();
        assert_eq!(g.get("hostname"), Some("FW-TEST"));
        let ifs = d.first("system interface").unwrap();
        assert_eq!(ifs.row_count(), 2);
        let p1 = ifs.row("port1").unwrap();
        assert_eq!(p1.values("ip"), &["192.0.2.1", "255.255.255.0"]);
        assert_eq!(p1.values("allowaccess").len(), 4);
        assert_eq!(p1.get("description"), Some("WAN \"primary\""));
        let rm = d.first("system replacemsg mail \"email-block\"");
        assert!(rm.is_none(), "quoted section keys are unquoted by the tokenizer");
        let rm = d.first("system replacemsg mail email-block").unwrap();
        assert!(rm.get("buffer").unwrap().contains("line two"));
    }

    #[test]
    fn multi_vdom() {
        let t = "config global\nconfig system global\nset hostname \"X\"\nend\nend\nconfig vdom\nedit root\nconfig firewall policy\nedit 1\nset name \"a\"\nnext\nend\nnext\nedit dmz\nconfig firewall policy\nedit 1\nnext\nedit 2\nnext\nend\nnext\nend\n";
        let d = parse(t).unwrap();
        assert!(d.multi_vdom());
        assert_eq!(d.vdoms(), vec!["root", "dmz"]);
        assert_eq!(d.first("system global").unwrap().get("hostname"), Some("X"));
        assert_eq!(d.rows("firewall policy").len(), 3);
    }
}
