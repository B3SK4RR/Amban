use crate::exec;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Svc {
    pub port: u16,
    pub proto: String,
    pub name: String,
    pub product: String,
    pub version: String,
    pub extra: String,
    pub tunnel: String,
    pub scripts: Vec<(String, String)>,
}

/// Map nmap's service names onto the short names rules use.
pub fn canon(name: &str, tunnel: &str) -> String {
    let n = name.to_lowercase();
    let n = n.trim_start_matches("ssl/");
    if n.starts_with("http") && n != "http-rpc-epmap" {
        return if tunnel == "ssl" || n == "https" || n.starts_with("https") { "https".into() } else { "http".into() };
    }
    match n {
        "microsoft-ds" | "netbios-ssn" => "smb".into(),
        "domain" => "dns".into(),
        "ms-wbt-server" => "rdp".into(),
        "ldaps" => "ldap".into(),
        "rpcbind" | "sunrpc" => "rpc".into(),
        "mongod" => "mongodb".into(),
        "postgres" => "postgresql".into(),
        "mariadb" => "mysql".into(),
        "ssl" | "tcpwrapped" | "unknown" | "" => "unknown".into(),
        other => other.to_string(),
    }
}

pub fn parse(xml: &str) -> Result<Vec<Svc>, String> {
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).map_err(|e| format!("bad nmap xml: {}", e))?;
    let mut out = vec![];
    for port in doc.descendants().filter(|n| n.has_tag_name("port")) {
        let state_ok = port.children().any(|c| c.has_tag_name("state") && c.attribute("state") == Some("open"));
        if !state_ok {
            continue;
        }
        let portid: u16 = port.attribute("portid").and_then(|p| p.parse().ok()).unwrap_or(0);
        let proto = port.attribute("protocol").unwrap_or("tcp").to_string();
        let mut s = Svc { port: portid, proto, name: String::new(), product: String::new(), version: String::new(), extra: String::new(), tunnel: String::new(), scripts: vec![] };
        for c in port.children() {
            if c.has_tag_name("service") {
                s.name = c.attribute("name").unwrap_or("").into();
                s.product = c.attribute("product").unwrap_or("").into();
                s.version = c.attribute("version").unwrap_or("").into();
                s.extra = c.attribute("extrainfo").unwrap_or("").into();
                s.tunnel = c.attribute("tunnel").unwrap_or("").into();
            } else if c.has_tag_name("script") {
                s.scripts.push((c.attribute("id").unwrap_or("").into(), c.attribute("output").unwrap_or("").into()));
            }
        }
        out.push(s);
    }
    out.sort_by_key(|s| (s.proto.clone(), s.port));
    Ok(out)
}

fn run_nmap(args: Vec<String>, xml_path: &Path, label: &str, timeout: u64, out: &crate::out::Out) -> Result<Vec<Svc>, String> {
    let mut argv = vec!["nmap".to_string()];
    argv.extend(args);
    argv.push("-oX".into());
    argv.push(xml_path.display().to_string());
    let res = exec::run(&argv, timeout, label, out);
    if let exec::ExecStatus::SpawnFail(e) = &res.status {
        return Err(format!("could not start nmap: {}", e));
    }
    if matches!(res.status, exec::ExecStatus::Cancelled) {
        return Err("cancelled".into());
    }
    if matches!(res.status, exec::ExecStatus::Timeout) {
        return Err("nmap timed out".into());
    }
    let xml = std::fs::read_to_string(xml_path).map_err(|_| format!("nmap wrote no xml. stderr: {}", crate::ui::trunc(&res.err, 300)))?;
    parse(&xml)
}

pub fn is_root() -> bool {
    std::process::Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    Loud,
    Stealth,
}

impl Profile {
    pub fn name(&self) -> &'static str {
        match self {
            Profile::Loud => "loud",
            Profile::Stealth => "stealth",
        }
    }
}

fn parse_greppable(txt: &str) -> Vec<u16> {
    let mut v = vec![];
    for line in txt.lines() {
        if let (Some(a), Some(b)) = (line.find('['), line.rfind(']')) {
            if a < b {
                for p in line[a + 1..b].split(',') {
                    if let Ok(n) = p.trim().parse::<u16>() {
                        if !v.contains(&n) {
                            v.push(n);
                        }
                    }
                }
            }
        }
    }
    v.sort();
    v
}

/// Phase I: find what is listening. Loud = rustscan (fast) with nmap fallback. Stealth = slow, low-rate nmap.
pub fn discover(host: &str, quick: bool, udp: bool, profile: Profile, rustscan: Option<&Path>, hint: Option<u16>, dir: &Path, out: &crate::out::Out) -> Result<Vec<(u16, String)>, String> {
    use crate::out::Kind;
    let mut ports: Vec<(u16, String)> = vec![];
    let mut done = false;

    if profile == Profile::Loud {
        if let Some(rs) = rustscan {
            let mut argv: Vec<String> = vec![rs.display().to_string(), "-a".into(), host.into(), "-g".into(), "--ulimit".into(), "5000".into(), "-b".into(), "2000".into(), "-t".into(), "1500".into()];
            if quick {
                argv.push("--top".into());
            }
            let res = exec::run(&argv, if quick { 300 } else { 900 }, "rustscan sweep", out);
            if matches!(res.status, exec::ExecStatus::Cancelled) {
                return Err("cancelled".into());
            }
            let found = parse_greppable(&res.out);
            if !found.is_empty() {
                out.log(Kind::Info, 0, &format!("rustscan swept {} in {:.1}s", if quick { "the top ports" } else { "all 65535 ports" }, res.secs));
                ports = found.into_iter().map(|p| (p, "tcp".to_string())).collect();
                done = true;
            } else {
                out.log(Kind::Warn, 0, "rustscan found nothing or failed. falling back to nmap.");
            }
        }
    }
    if !done {
        let mut args: Vec<String> = vec!["-Pn".into(), "-n".into(), "--open".into()];
        match profile {
            Profile::Loud => {
                for a in ["-T4", "--min-rate", "3000"] {
                    args.push(a.into());
                }
                if quick {
                    args.extend(["--top-ports".to_string(), "1000".to_string()]);
                } else {
                    args.push("-p-".into());
                }
            }
            Profile::Stealth => {
                if is_root() {
                    args.push("-sS".into());
                }
                for a in ["-T2", "--max-retries", "1", "--scan-delay", "200ms", "--max-rate", "25", "--data-length", "24"] {
                    args.push(a.into());
                }
                args.extend(["--top-ports".to_string(), if quick { "100".to_string() } else { "300".to_string() }]);
            }
        }
        args.push(host.into());
        let to = if profile == Profile::Stealth { 7200 } else if quick { 600 } else { 1800 };
        let svcs = run_nmap(args, &dir.join("discover-tcp.xml"), if profile == Profile::Stealth { "nmap stealth sweep (slow on purpose)" } else { "nmap tcp sweep" }, to, out)?;
        ports = svcs.iter().map(|s| (s.port, s.proto.clone())).collect();
    }
    if let Some(h) = hint {
        if !ports.iter().any(|p| p.0 == h && p.1 == "tcp") {
            let mut a: Vec<String> = vec!["-Pn".into(), "-n".into(), "--open".into(), "-p".into(), h.to_string()];
            if profile == Profile::Stealth {
                a.extend(["-T2".to_string(), "--max-retries".to_string(), "1".to_string()]);
            }
            a.push(host.into());
            if let Ok(extra) = run_nmap(a, &dir.join("discover-hint.xml"), "probing the port from your URL", 120, out) {
                for s in extra {
                    ports.push((s.port, s.proto));
                }
            }
        }
    }
    if udp {
        if is_root() {
            let t = if profile == Profile::Stealth { "-T2" } else { "-T4" };
            let a: Vec<String> = ["-Pn", "-n", "-sU", t, "--open", "--top-ports", "25", host].iter().map(|s| s.to_string()).collect();
            match run_nmap(a, &dir.join("discover-udp.xml"), "nmap udp sweep", 900, out) {
                Ok(u) => ports.extend(u.iter().map(|s| (s.port, s.proto.clone()))),
                Err(e) => out.log(Kind::Warn, 0, &format!("udp sweep failed: {}", e)),
            }
        } else {
            out.log(Kind::Warn, 0, "udp sweep needs root. skipping, no cap");
        }
    }
    ports.sort();
    ports.dedup();
    Ok(ports)
}

/// Phase II: figure out what each open port actually is.
pub fn fingerprint(host: &str, ports: &[(u16, String)], profile: Profile, dir: &Path, out: &crate::out::Out) -> Result<Vec<Svc>, String> {
    let tcp: Vec<String> = ports.iter().filter(|p| p.1 == "tcp").map(|p| p.0.to_string()).collect();
    let udp: Vec<String> = ports.iter().filter(|p| p.1 == "udp").map(|p| p.0.to_string()).collect();
    let mut spec = vec![];
    if !tcp.is_empty() {
        spec.push(format!("T:{}", tcp.join(",")));
    }
    if !udp.is_empty() {
        spec.push(format!("U:{}", udp.join(",")));
    }
    let mut args: Vec<String> = vec!["-Pn".into(), "-n".into(), "-sV".into()];
    match profile {
        Profile::Loud => {
            for a in ["--version-intensity", "5", "-sC", "-T4", "--script-args", "http.useragent=B3SK4R"] {
                args.push(a.into());
            }
        }
        Profile::Stealth => {
            for a in ["--version-light", "-T2", "--scan-delay", "200ms", "--max-retries", "1"] {
                args.push(a.into());
            }
        }
    }
    if !udp.is_empty() {
        args.push("-sU".into());
        if !tcp.is_empty() {
            args.push("-sS".into());
        }
    }
    args.push("-p".into());
    args.push(spec.join(","));
    args.push(host.into());
    run_nmap(args, &dir.join("fingerprint.xml"), if profile == Profile::Stealth { "nmap -sV (light, slow)" } else { "nmap -sV -sC" }, if profile == Profile::Stealth { 7200 } else { 1200 }, out)
}
