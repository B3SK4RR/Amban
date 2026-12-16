//! Reads a failed run and proposes a concrete fix.
use crate::tools;

pub enum Fix {
    /// the tool itself is missing
    Install(String),
    /// run this command, then retry the original
    Run { why: String, cmd: String },
    /// retry with this changed command
    Rewrite { why: String, cmd: String },
    /// nothing to automate, but here's what's going on
    Advice(String),
}

fn has(hay: &str, needle: &str) -> bool {
    hay.contains(needle)
}

pub fn diagnose(argv: &[String], output: &str, code: Option<i32>, timed_out: bool, spawn_err: Option<&str>) -> Option<Fix> {
    let tool = argv.first().map(|s| s.rsplit('/').next().unwrap_or(s).to_string()).unwrap_or_default();
    let low = output.to_lowercase();
    let rest = if argv.len() > 1 { argv[1..].join(" ") } else { String::new() };
    let root = crate::scan::is_root();

    if let Some(e) = spawn_err {
        if e.contains("No such file") || e.contains("not found") {
            return Some(Fix::Install(tool));
        }
        if e.contains("Permission denied") {
            return Some(Fix::Advice(format!("`{}` exists but isn't executable. try: chmod +x $(command -v {})", tool, tool)));
        }
    }
    if timed_out {
        return Some(Fix::Advice(format!("`{}` hit its time limit. the target may be slow or rate limiting. raise `timeout` for this rule in ~/.config/beskar/rules.d/, or try the quiet profile.", tool)));
    }

    // ruby tool launched under the wrong ruby (rbenv/rvm shadowing the system one the package was built for)
    if has(&low, "cannot load such file") && has(&low, "(loaderror)") {
        let missing = output.split("cannot load such file --").nth(1).and_then(|s| s.split_whitespace().next()).unwrap_or("").trim().to_string();
        if let Some(path) = tools::find(&tool) {
            if path.starts_with("/usr/") && std::path::Path::new("/usr/bin/ruby").exists() && !argv[0].contains("ruby") {
                return Some(Fix::Rewrite { why: format!("`{}` is a Ruby script and the active ruby can't see its libraries. the system ruby can.", tool), cmd: format!("/usr/bin/ruby {} {}", path.display(), rest) });
            }
        }
        if !missing.is_empty() && missing != tool {
            let sudo = if root { "" } else { "sudo -n " };
            return Some(Fix::Run { why: format!("ruby library `{}` is missing", missing), cmd: format!("{}gem install {}", sudo, missing) });
        }
    }
    if let Some(m) = output.split("ModuleNotFoundError: No module named '").nth(1).and_then(|s| s.split('\'').next()) {
        return Some(Fix::Run { why: format!("python module `{}` is missing", m), cmd: format!("pip install --break-system-packages {}", m) });
    }
    if (has(&low, "requires root") || has(&low, "requires root privileges") || has(&low, "operation not permitted") || has(&low, "dnet: failed to open device")) && !root {
        if tools::find("sudo").is_some() && !argv.contains(&"sudo".to_string()) {
            return Some(Fix::Rewrite { why: "this scan type needs raw sockets (root). retry through sudo.".into(), cmd: format!("sudo -n {} {}", argv[0], rest) });
        }
        return Some(Fix::Advice("needs root. rerun beskar with sudo.".into()));
    }
    if (has(&low, "no such file or directory") || has(&low, "could not open") || has(&low, "wordlist")) && (has(&low, ".txt") || has(&low, "wordlist")) {
        return Some(Fix::Install("seclists".into()));
    }
    if has(&low, "ssl") && (has(&low, "certificate verify failed") || has(&low, "self signed") || has(&low, "self-signed") || has(&low, "unable to get local issuer")) {
        if (tool == "curl" || tool == "feroxbuster") && !argv.iter().any(|a| a == "-k") {
            return Some(Fix::Rewrite { why: "the target's TLS certificate isn't trusted (normal for labs and internal hosts). skip verification.".into(), cmd: format!("{} -k {}", argv[0], rest) });
        }
    }
    if has(&low, "too many open files") {
        return Some(Fix::Run { why: "file descriptor limit too low for a fast scan".into(), cmd: "sh -c 'ulimit -n 8192'".into() });
    }
    if has(&low, "name or service not known") || has(&low, "could not resolve") || has(&low, "failed to resolve") || has(&low, "temporary failure in name resolution") || has(&low, "nodename nor servname") {
        return Some(Fix::Advice("the hostname doesn't resolve. check the spelling, your DNS, or use the IP.".into()));
    }
    if has(&low, "connection refused") {
        return Some(Fix::Advice("the port answered during the sweep but refuses now: service restarted, or something is rate-limiting/firewalling you. wait a bit, or rerun with --force.".into()));
    }
    if has(&low, "no route to host") || has(&low, "network is unreachable") {
        return Some(Fix::Advice("no route to the target. check your VPN/interface (tun0?) and routes.".into()));
    }
    if has(&low, "permission denied") {
        return Some(Fix::Advice("permission denied on a local file or socket. try rerunning with sudo, or check the file's owner.".into()));
    }
    if has(&low, "command not found") {
        return Some(Fix::Install(tool));
    }
    let _ = code;
    None
}
