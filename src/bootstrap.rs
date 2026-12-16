use crate::out::{Ask, AskKind, Kind, Out};
use crate::tools;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

pub fn which(bin: &str) -> Option<PathBuf> {
    tools::find(bin)
}

pub fn pkg_for(tool: &str) -> &str {
    match tools::def_for(tool) {
        Some(d) if !d.apt.is_empty() => d.apt,
        _ => match tool {
            "seclists" => "seclists",
            other => other,
        },
    }
}

pub struct Boot {
    pub yes: bool,
    declined: HashSet<String>,
    apt_updated: bool,
}

impl Boot {
    pub fn new(yes: bool) -> Boot {
        Boot { yes, declined: HashSet::new(), apt_updated: false }
    }

    /// Found anywhere on the box (PATH or not)? Otherwise offer to fetch it by whatever method works.
    pub fn ensure(&mut self, tool: &str, out: &Out) -> bool {
        if tools::find(tool).is_some() {
            return true;
        }
        if self.declined.contains(tool) || out.cancelled() {
            return false;
        }
        out.log(Kind::Warn, 1, &format!("`{}` isn't on this box. bro forgot the tool, kinda sus.", tool));
        let ok = tools::install(tool, &format!("`{}` missing", tool), self.yes, &mut self.apt_updated, out);
        if !ok {
            self.declined.insert(tool.to_string());
            out.log(Kind::Meh, 1, &format!("skipping `{}` for this run", tool));
        }
        ok
    }

    /// Plain apt package that isn't a binary (wordlists).
    pub fn install_pkg(&mut self, pkg: &str, reason: &str, out: &Out) -> bool {
        if self.declined.contains(pkg) || out.cancelled() {
            return false;
        }
        out.log(Kind::Warn, 1, reason);
        let go = self.yes
            || out.ask(Ask { kind: AskKind::Install, title: format!("fetch `{}` via apt-get", pkg), why: reason.to_string(), cmd: format!("apt-get install {}", pkg), risk: "safe".into() });
        if !go {
            self.declined.insert(pkg.to_string());
            return false;
        }
        out.log(Kind::Info, 1, &format!("fetching `{}`...", pkg));
        out.run_start(&format!("apt-get install {}", pkg));
        let root = crate::scan::is_root();
        let mut ok = true;
        if !self.apt_updated {
            ok = self.apt(root, &["update"], out);
            self.apt_updated = true;
        }
        let ok = ok && self.apt(root, &["install", pkg], out);
        out.run_end();
        if ok {
            out.log(Kind::Win, 1, &format!("`{}` acquired. we are so back", pkg));
        } else {
            out.log(Kind::Fail, 1, &format!("apt could not install `{}` (wrong distro, no network, or sudo not cached)", pkg));
            self.declined.insert(pkg.to_string());
        }
        ok
    }

    fn apt(&self, root: bool, args: &[&str], out: &Out) -> bool {
        let mut c = if root {
            Command::new("apt-get")
        } else {
            let mut s = Command::new("sudo");
            s.args(["-n", "apt-get"]);
            s
        };
        c.env("DEBIAN_FRONTEND", "noninteractive").args(["-y", "-qq"]).args(args);
        c.stdin(std::process::Stdio::null());
        match c.output() {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                for l in err.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev() {
                    out.log(Kind::Meh, 2, l);
                }
                false
            }
            Err(_) => false,
        }
    }
}
