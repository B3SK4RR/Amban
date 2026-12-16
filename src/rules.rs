use crate::scan::Svc;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize, Clone, Debug)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub service: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub product_contains: Vec<String>,
    #[serde(default)]
    pub requires_product: bool,
    #[serde(default)]
    pub udp: bool,
    pub risk: String,
    pub tool: String,
    pub cmd: String,
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    pub why: String,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default)]
    pub empty_if: Vec<String>,
    #[serde(default)]
    pub ok_exit: Vec<i32>,
    #[serde(default)]
    pub fail_is_negative: bool,
    #[serde(default)]
    pub next: String,
    /// What access level a `"finding"` on this rule proves the operator has (e.g. "anonymous").
    /// Free text, not an enum, so a new rule can name a new level without a schema change.
    /// Complements `record_credential_signals`'s generic phrase scan in engine.rs: this is for
    /// grants the output text itself doesn't name (anonymous FTP/SMB/Redis/MongoDB access).
    #[serde(default)]
    pub grants_access: Option<String>,
    /// A known-default credential this rule's success always implies, as `"user:secret"` (either
    /// side may be empty — e.g. `":public"` for the SNMP community string). Use this instead of
    /// `credential_pattern` when the credential never varies by target.
    #[serde(default)]
    pub fixed_credential: Option<String>,
    /// A regex with named captures `user` and/or `secret`, matched line-by-line against the
    /// rule's own matched evidence when it finds something (e.g. hydra's own `login: … password:
    /// …` output — not covered by `record_credential_signals`'s netexec/secretsdump/hashcat
    /// patterns). Use this instead of `fixed_credential` when the credential varies by target.
    #[serde(default)]
    pub credential_pattern: Option<String>,
    /// What kind of secret `fixed_credential`/`credential_pattern` captures: "password" (default),
    /// "hash", or "community_string".
    #[serde(default)]
    pub credential_kind: Option<String>,
}

fn d_timeout() -> u64 {
    180
}

#[derive(Deserialize, Default)]
struct RuleFile {
    #[serde(default)]
    wordlists: HashMap<String, Vec<String>>,
    #[serde(default)]
    rule: Vec<Rule>,
}

pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub wordlists: HashMap<String, Vec<String>>,
}

const DEFAULT_RULES: &str = include_str!("../rules/default.toml");

pub fn load() -> Result<RuleSet, String> {
    let base: RuleFile = toml::from_str(DEFAULT_RULES).map_err(|e| format!("built-in rules broke: {}", e))?;
    let mut set = RuleSet { rules: base.rule, wordlists: base.wordlists };
    let dir = crate::store::config_dir().join("rules.d");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut files: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().map(|x| x == "toml").unwrap_or(false)).collect();
        files.sort();
        for f in files {
            let txt = std::fs::read_to_string(&f).map_err(|e| format!("{}: {}", f.display(), e))?;
            let rf: RuleFile = toml::from_str(&txt).map_err(|e| format!("{}: {}", f.display(), e))?;
            for (k, v) in rf.wordlists {
                set.wordlists.insert(k, v);
            }
            for r in rf.rule {
                if let Some(slot) = set.rules.iter_mut().find(|x| x.id == r.id) {
                    *slot = r;
                } else {
                    set.rules.push(r);
                }
            }
        }
    }
    for r in &set.rules {
        if !matches!(r.risk.as_str(), "safe" | "noisy" | "intrusive") {
            return Err(format!("rule {}: risk must be safe, noisy or intrusive (got {})", r.id, r.risk));
        }
    }
    Ok(set)
}

pub fn risk_rank(r: &str) -> u8 {
    match r {
        "safe" => 0,
        "noisy" => 1,
        _ => 2,
    }
}

impl Rule {
    pub fn matches(&self, s: &Svc, canon: &str) -> bool {
        if !self.service.iter().any(|x| x == "*" || x == canon) {
            return false;
        }
        if self.udp != (s.proto == "udp") {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.contains(&s.port) {
            return false;
        }
        if self.requires_product && s.product.is_empty() {
            return false;
        }
        if !self.product_contains.is_empty() {
            let p = s.product.to_lowercase();
            if !self.product_contains.iter().any(|x| p.contains(&x.to_lowercase())) {
                return false;
            }
        }
        true
    }

    pub fn is_wildcard(&self) -> bool {
        self.service.iter().any(|x| x == "*")
    }

    /// Fill placeholders. Err(name) means a wordlist could not be found.
    pub fn render(&self, host: &str, s: &Svc, canon: &str, wl: &HashMap<String, Vec<String>>) -> Result<String, String> {
        let mut c = self.cmd.clone();
        let scheme = if canon == "https" { "https" } else { "http" };
        let ver1 = s.version.split_whitespace().next().unwrap_or("").to_string();
        c = c.replace("{host}", host).replace("{port}", &s.port.to_string()).replace("{scheme}", scheme).replace("{product}", &s.product).replace("{version}", &ver1);
        c = c.replace("{query}", &format!("{} {}", s.product, ver1).trim().to_string());
        for (name, cands) in wl {
            let tok = format!("{{wl:{}}}", name);
            if c.contains(&tok) {
                match cands.iter().find(|p| std::path::Path::new(p).exists()) {
                    Some(p) => c = c.replace(&tok, p),
                    None => return Err(name.clone()),
                }
            }
        }
        Ok(c)
    }
}

pub fn classify(rule: &Rule, code: Option<i32>, out: &str) -> (String, String) {
    let ok_codes: Vec<i32> = if rule.ok_exit.is_empty() { vec![0] } else { rule.ok_exit.clone() };
    let text = crate::ui::strip_ansi(out);
    let lower = text.to_lowercase();
    let exit_ok = code.map(|c| ok_codes.contains(&c)).unwrap_or(false);
    let matched: Vec<String> = text
        .lines()
        .filter(|l| {
            let ll = l.to_lowercase();
            rule.signals.iter().any(|s| ll.contains(&s.to_lowercase()))
        })
        .map(|l| crate::ui::trunc(l.trim().trim_start_matches('|').trim_start_matches('_').trim(), 160))
        .filter(|l| !l.is_empty())
        .take(5)
        .collect();
    if !matched.is_empty() {
        return ("finding".into(), matched.join(" ⏎ "));
    }
    if !exit_ok {
        if rule.fail_is_negative {
            return ("negative".into(), format!("refused or empty (exit {})", code.map(|c| c.to_string()).unwrap_or("?".into())));
        }
        return ("failed".into(), format!("exit {}: {}", code.map(|c| c.to_string()).unwrap_or("?".into()), crate::ui::trunc(text.lines().map(|l| l.trim()).find(|l| !l.is_empty()).unwrap_or(""), 120)));
    }
    if rule.empty_if.iter().any(|e| lower.contains(&e.to_lowercase())) {
        return ("negative".into(), "no results".into());
    }
    if !rule.signals.is_empty() {
        return ("negative".into(), "no signal matched".into());
    }
    let first: Vec<String> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with("Starting Nmap") && !l.starts_with("Nmap done") && !l.starts_with("Host is up") && !l.starts_with("PORT ") && !l.starts_with("Nmap scan report") && !l.starts_with("Service detection") && !l.starts_with("Not shown") && !l.ends_with(':') && !is_port_line(l)).take(3).map(|l| crate::ui::trunc(l.trim_start_matches('|').trim_start_matches('_').trim(), 140)).collect();
    if first.is_empty() {
        ("negative".into(), "empty output".into())
    } else {
        ("info".into(), first.join(" ⏎ "))
    }
}

fn is_port_line(l: &str) -> bool {
    match l.split_once('/') {
        Some((a, rest)) => a.chars().all(|c| c.is_ascii_digit()) && !a.is_empty() && (rest.starts_with("tcp") || rest.starts_with("udp")),
        None => false,
    }
}
