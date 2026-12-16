//! Tool catalog, locator (finds tools even when they are not on PATH) and multi-method installer.
use crate::exec;
use crate::out::{Ask, AskKind, Kind, Out};
use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub struct ToolDef {
    pub name: &'static str,
    pub bins: &'static [&'static str],
    pub cat: &'static str,
    pub desc: &'static str,
    pub modern: bool,
    pub apt: &'static str,
    pub cargo: &'static str,
    pub go: &'static str,
    pub pipx: &'static str,
}

macro_rules! t {
    ($n:expr, $b:expr, $c:expr, $d:expr, $m:expr, $a:expr, $ca:expr, $g:expr, $p:expr) => {
        ToolDef { name: $n, bins: $b, cat: $c, desc: $d, modern: $m, apt: $a, cargo: $ca, go: $g, pipx: $p }
    };
}

pub const CATALOG: &[ToolDef] = &[
    t!("nmap", &["nmap"], "port scan", "the standard: sweeps, fingerprints, NSE scripts", false, "nmap", "", "", ""),
    t!("rustscan", &["rustscan"], "port scan", "all 65535 ports in seconds, hands results to nmap", true, "rustscan", "rustscan", "", ""),
    t!("feroxbuster", &["feroxbuster"], "content discovery", "fast recursive directory brute force", true, "feroxbuster", "feroxbuster", "", ""),
    t!("ffuf", &["ffuf"], "content discovery", "fast fuzzer for paths, params and vhosts", true, "ffuf", "", "github.com/ffuf/ffuf/v2@latest", ""),
    t!("gobuster", &["gobuster"], "content discovery", "dir/dns/vhost brute force", false, "gobuster", "", "github.com/OJ/gobuster/v3@latest", ""),
    t!("httpx", &["httpx", "httpx-toolkit"], "web fingerprint", "probe web servers: title, status, tech", true, "httpx-toolkit", "", "github.com/projectdiscovery/httpx/cmd/httpx@latest", ""),
    t!("whatweb", &["whatweb"], "web fingerprint", "identify CMS, frameworks, libraries", false, "whatweb", "", "", ""),
    t!("nuclei", &["nuclei"], "vuln scan", "template-driven vulnerability scanner", true, "nuclei", "", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", ""),
    t!("nikto", &["nikto"], "vuln scan", "classic web server misconfig checks", false, "nikto", "", "", ""),
    t!("sslscan", &["sslscan"], "tls", "protocol and cipher audit", false, "sslscan", "", "", ""),
    t!("ssh-audit", &["ssh-audit"], "ssh", "SSH crypto and version audit", true, "ssh-audit", "", "", "ssh-audit"),
    t!("hydra", &["hydra"], "brute force", "online credential guessing", false, "hydra", "", "", ""),
    t!("netexec", &["nxc", "netexec"], "smb", "modern SMB/WinRM/LDAP swiss army knife (successor to crackmapexec)", true, "netexec", "", "", "git+https://github.com/Pennyw0rth/NetExec"),
    t!("enum4linux-ng", &["enum4linux-ng"], "smb", "SMB/RPC enumeration", true, "enum4linux-ng", "", "", "enum4linux-ng"),
    t!("smbclient", &["smbclient"], "smb", "SMB share browsing", false, "smbclient", "", "", ""),
    t!("dig", &["dig"], "dns", "DNS queries", false, "dnsutils", "", "", ""),
    t!("redis-cli", &["redis-cli"], "database", "talk to Redis", false, "redis-tools", "", "", ""),
    t!("showmount", &["showmount"], "nfs", "list NFS exports", false, "nfs-common", "", "", ""),
    t!("snmpwalk", &["snmpwalk"], "snmp", "walk SNMP trees", false, "snmp", "", "", ""),
    t!("searchsploit", &["searchsploit"], "exploit lookup", "offline exploit-db search", false, "exploitdb", "", "", ""),
    t!("curl", &["curl"], "http", "HTTP client", false, "curl", "", "", ""),
    t!("subfinder", &["subfinder"], "dns", "passive+active subdomain enumeration", true, "subfinder", "", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", ""),
    t!("assetfinder", &["assetfinder"], "dns", "subdomain enumeration via public sources", true, "", "", "github.com/tomnomnom/assetfinder@latest", ""),
    t!("bloodhound-python", &["bloodhound-python", "bloodhound.py"], "active directory", "collects AD data for BloodHound (ldap/smb/wmi)", true, "", "", "", "bloodhound"),
    t!("rusthound", &["rusthound", "rusthound-ce"], "active directory", "Rust BloodHound collector, faster than bloodhound-python (installs rusthound-ce, the BloodHound-CE-compatible fork)", true, "", "rusthound-ce", "", ""),
    t!("ldapsearch", &["ldapsearch"], "active directory", "raw LDAP queries", false, "ldap-utils", "", "", ""),
    t!("testssl.sh", &["testssl.sh", "testssl"], "tls", "deep TLS/cipher/vuln audit (heartbleed, POODLE, ...)", true, "testssl.sh", "", "", ""),
    t!("wpscan", &["wpscan"], "web fingerprint", "WordPress-specific vuln + enum scanner", true, "wpscan", "", "", "wpscan"),
    t!("gowitness", &["gowitness"], "web fingerprint", "screenshots every live web target automatically", true, "", "", "github.com/sensepost/gowitness@latest", ""),
    t!("naabu", &["naabu"], "port scan", "fast SYN port scanner, alternative to rustscan", true, "naabu", "", "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", ""),
];

pub fn def_for(name: &str) -> Option<&'static ToolDef> {
    CATALOG.iter().find(|d| d.name == name || d.bins.contains(&name))
}

fn cache() -> &'static Mutex<HashMap<String, Option<PathBuf>>> {
    static C: OnceLock<Mutex<HashMap<String, Option<PathBuf>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn forget() {
    cache().lock().unwrap().clear();
}

// Amban targets Linux (apt/go/pipx tooling); this is the one spot that needs a non-unix fallback
// so the crate still type-checks when building/testing on a non-Linux dev machine.
#[cfg(unix)]
fn is_exec(p: &Path) -> bool {
    p.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}
#[cfg(not(unix))]
fn is_exec(p: &Path) -> bool {
    p.metadata().map(|m| m.is_file()).unwrap_or(false)
}

fn home() -> PathBuf {
    // Prefer the real (sudo-invoking) user's home over a possibly-reset $HOME when running
    // under sudo. ensure_root() in main.rs already pins $HOME correctly for beskar's OWN internal
    // sudo re-exec, but a user who types `sudo beskar ...` themselves starts the process as root
    // from the very beginning, before any of beskar's own code runs - sudo's env_reset typically
    // sets $HOME to root's home in that case, which silently breaks rustup-managed tool lookup
    // (~/.cargo/bin resolves to the wrong home entirely). SUDO_USER is the standard env var sudo
    // sets on the process it elevates, regardless of who did the elevating.
    if let Ok(user) = std::env::var("SUDO_USER") {
        if !user.is_empty() {
            if let Some(h) = sudo_user_home(&user) {
                return h;
            }
        }
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
}

/// Resolve a username's home directory via `getent passwd` (the standard NSS-aware lookup,
/// handles LDAP/sssd-backed users too, not just /etc/passwd), falling back to the conventional
/// `/home/<user>` if getent isn't available, fails, or the result isn't a real directory.
fn sudo_user_home(user: &str) -> Option<PathBuf> {
    if let Ok(out) = std::process::Command::new("getent").arg("passwd").arg(user).output() {
        if out.status.success() {
            if let Ok(line) = String::from_utf8(out.stdout) {
                let fields: Vec<&str> = line.trim().split(':').collect();
                if fields.len() >= 6 && !fields[5].is_empty() {
                    let p = PathBuf::from(fields[5]);
                    if p.is_dir() {
                        return Some(p);
                    }
                }
            }
        }
    }
    let guess = PathBuf::from("/home").join(user);
    guess.is_dir().then_some(guess)
}

fn extra_dirs() -> Vec<PathBuf> {
    let h = home();
    let mut v: Vec<PathBuf> = vec![];
    if let Ok(x) = std::env::var("BESKAR_EXTRA_PATH") {
        v.extend(x.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
    }
    for d in [".cargo/bin", "go/bin", ".local/bin", ".local/share/pipx/bin", "bin", ".pdtm/go/bin"] {
        v.push(h.join(d));
    }
    for d in ["/usr/local/go/bin", "/usr/local/bin", "/usr/local/sbin", "/usr/sbin", "/sbin", "/snap/bin", "/usr/games", "/opt/bin", "/usr/share/exploitdb"] {
        v.push(PathBuf::from(d));
    }
    v
}

fn shallow_find(base: &Path, bin: &str, depth: u8, budget: &mut u32) -> Option<PathBuf> {
    if depth == 0 || *budget == 0 {
        return None;
    }
    let rd = std::fs::read_dir(base).ok()?;
    let mut dirs = vec![];
    for e in rd.flatten() {
        if *budget == 0 {
            return None;
        }
        *budget -= 1;
        let p = e.path();
        if p.file_name().map(|n| n == bin).unwrap_or(false) && is_exec(&p) {
            return Some(p);
        }
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            dirs.push(p);
        }
    }
    dirs.into_iter().find_map(|d| shallow_find(&d, bin, depth - 1, budget))
}

fn locate_bin(bin: &str) -> Option<PathBuf> {
    // A rustup-managed toolchain always wins for these three, even if a stale
    // distro package shadows it earlier on PATH. Without this, a shell that
    // launched beskar before rustup updated PATH (e.g. right after install.sh
    // bootstrapped it in a *different* shell) silently falls back to an old
    // apt-installed cargo/rustc that's too old for current crates - this bit
    // `cargo install rusthound` in practice (time-macros needing rustc 1.88+
    // while the shell's PATH still resolved apt's 1.85.1 cargo first).
    if matches!(bin, "cargo" | "rustc" | "rustup") {
        let managed = home().join(".cargo/bin").join(bin);
        if is_exec(&managed) {
            return Some(managed);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        if let Some(p) = std::env::split_paths(&path).map(|d| d.join(bin)).find(|p| is_exec(p)) {
            return Some(p);
        }
    }
    for d in extra_dirs() {
        let p = d.join(bin);
        if is_exec(&p) {
            return Some(p);
        }
    }
    // last resort: shallow walk of the usual "I cloned it somewhere" spots
    let h = home();
    let bases = [PathBuf::from("/opt"), h.join("tools"), h.join("Tools"), h.join("git"), h.join("src"), h.join("Downloads"), PathBuf::from("/usr/share")];
    let mut budget = 40_000u32;
    for b in bases {
        if let Some(p) = shallow_find(&b, bin, 3, &mut budget) {
            return Some(p);
        }
    }
    None
}

/// Resolve a tool name (catalog name or binary) to an executable path, PATH or not.
pub fn find(name: &str) -> Option<PathBuf> {
    if let Some(hit) = cache().lock().unwrap().get(name) {
        return hit.clone();
    }
    let bins: Vec<&str> = match def_for(name) {
        Some(d) => d.bins.to_vec(),
        None => vec![name],
    };
    let found = bins.iter().find_map(|b| locate_bin(b));
    cache().lock().unwrap().insert(name.to_string(), found.clone());
    found
}

fn have(bin: &str) -> bool {
    locate_bin(bin).is_some()
}

pub struct Method {
    pub label: String,
    pub argv: Vec<String>,
}

pub fn methods_for(name: &str) -> Vec<Method> {
    let mut v = vec![];
    let (apt, cargo, go, pipx) = match def_for(name) {
        Some(d) => (d.apt, d.cargo, d.go, d.pipx),
        None => (crate::bootstrap::pkg_for(name), "", "", ""),
    };
    let root = crate::scan::is_root();
    if !apt.is_empty() && have("apt-get") && (root || have("sudo")) {
        let mut argv: Vec<String> = if root { vec![] } else { vec!["sudo".into(), "-n".into()] };
        argv.extend(["apt-get", "install", "-y", "-qq", apt].iter().map(|s| s.to_string()));
        v.push(Method { label: format!("apt-get install {}", apt), argv });
    }
    // argv[0] is the resolved real path, not the bare name: a bare name makes the OS do its own
    // PATH lookup at spawn time, which can pick a stale distro binary that locate_bin() skipped.
    // The label keeps the bare word for readability.
    if !cargo.is_empty() && have("cargo") {
        let bin = locate_bin("cargo").map(|p| p.display().to_string()).unwrap_or_else(|| "cargo".into());
        v.push(Method { label: format!("cargo install {}", cargo), argv: vec![bin, "install".into(), cargo.into()] });
    }
    if !go.is_empty() && have("go") {
        let bin = locate_bin("go").map(|p| p.display().to_string()).unwrap_or_else(|| "go".into());
        v.push(Method { label: format!("go install {}", go), argv: vec![bin, "install".into(), go.into()] });
    }
    if !pipx.is_empty() && have("pipx") {
        let bin = locate_bin("pipx").map(|p| p.display().to_string()).unwrap_or_else(|| "pipx".into());
        v.push(Method { label: format!("pipx install {}", pipx), argv: vec![bin, "install".into(), pipx.into()] });
    }
    v
}

/// Try each install method in order until the tool can be found. Asks first unless `yes`.
pub fn install(name: &str, why: &str, yes: bool, apt_updated: &mut bool, out: &Out) -> bool {
    let ms = methods_for(name);
    if ms.is_empty() {
        out.log(Kind::Fail, 1, &format!("no way to install `{}` here (no apt/cargo/go/pipx route available)", name));
        return false;
    }
    let plan = ms.iter().map(|m| m.label.clone()).collect::<Vec<_>>().join("  →  then  ");
    let go = yes
        || out.ask(Ask { kind: AskKind::Install, title: format!("fetch `{}`", name), why: why.to_string(), cmd: plan, risk: "safe".into() });
    if !go {
        return false;
    }
    let root = crate::scan::is_root();
    for m in ms {
        if out.cancelled() {
            return false;
        }
        if m.argv.contains(&"apt-get".to_string()) && !*apt_updated {
            let mut up: Vec<String> = if root { vec![] } else { vec!["sudo".into(), "-n".into()] };
            up.extend(["apt-get", "update", "-qq"].iter().map(|s| s.to_string()));
            let _ = exec::run(&up, 300, "apt-get update", out);
            *apt_updated = true;
        }
        out.log(Kind::Info, 1, &format!("trying: {}", m.label));
        let res = exec::run(&m.argv, 1800, &m.label, out);
        forget();
        if find(name).is_some() {
            out.log(Kind::Win, 1, &format!("`{}` acquired via {}. we are so back", name, m.label.split_whitespace().next().unwrap_or("")));
            return true;
        }
        let msg = format!("{}{}", res.out, res.err);
        for l in msg.lines().rev().filter(|l| !l.trim().is_empty()).take(2).collect::<Vec<_>>().into_iter().rev() {
            out.log(Kind::Meh, 2, &crate::ui::trunc(l, 120));
        }
        out.log(Kind::Warn, 1, &format!("{} didn't work", m.label));
    }
    false
}

/// Best-effort, silent refresh of an already-installed cargo/go/pipx-managed tool to its latest
/// version. Never asks, never logs failure loudly - a failed refresh just means the existing
/// binary keeps being used, same as before this existed. Cheap and idempotent if already current:
/// `go install x@latest` always re-resolves the latest tag and skips rebuilding via Go's build
/// cache when unchanged; `cargo install x` checks the registry index and no-ops if the installed
/// version is already newest; `pipx upgrade x` is a quick no-op too. apt-managed tools are
/// intentionally left alone here - a full `apt-get update` + upgrade per lookup is too slow and
/// too privileged to trigger silently on every hunt.
pub fn ensure_latest(name: &str, out: &Out) {
    let Some(d) = def_for(name) else { return };
    let candidate = if !d.cargo.is_empty() && have("cargo") {
        locate_bin("cargo").map(|p| (vec![p.display().to_string(), "install".into(), d.cargo.to_string()], "cargo"))
    } else if !d.go.is_empty() && have("go") {
        locate_bin("go").map(|p| (vec![p.display().to_string(), "install".into(), d.go.to_string()], "go"))
    } else if !d.pipx.is_empty() && have("pipx") {
        locate_bin("pipx").map(|p| (vec![p.display().to_string(), "upgrade".into(), d.pipx.to_string()], "pipx"))
    } else {
        None
    };
    let Some((argv, via)) = candidate else { return };
    let label = format!("{} (latest-check via {})", name, via);
    let _ = exec::run(&argv, 120, &label, out);
    forget();
}

#[cfg(test)]
mod rustup_precedence_tests {
    use super::locate_bin;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    /// Both tests below mutate process-global HOME/PATH; the test runner is multi-threaded,
    /// so they must not overlap or they can stomp on each other's env mid-test.
    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn make_fake_exe(path: &std::path::Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = fs::File::create(path).unwrap();
        writeln!(f, "#!/bin/sh\necho fake").unwrap();
        let mut perm = f.metadata().unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(path, perm).unwrap();
    }

    /// Reproduces the real bug: a stale distro `cargo` earlier on PATH must
    /// NOT shadow a rustup-managed one sitting in ~/.cargo/bin, even though
    /// plain PATH search order would normally find the PATH one first.
    #[test]
    fn rustup_managed_cargo_beats_a_stale_one_earlier_on_path() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let fake_path_dir = tmp.join("usr_bin");
        make_fake_exe(&fake_path_dir.join("cargo"));
        make_fake_exe(&fake_home.join(".cargo/bin").join("cargo"));

        let old_home = std::env::var_os("HOME");
        let old_path = std::env::var_os("PATH");
        std::env::set_var("HOME", &fake_home);
        std::env::set_var("PATH", &fake_path_dir); // stale cargo is the ONLY thing on PATH

        let found = locate_bin("cargo");

        if let Some(h) = old_home { std::env::set_var("HOME", h); } else { std::env::remove_var("HOME"); }
        if let Some(p) = old_path { std::env::set_var("PATH", p); } else { std::env::remove_var("PATH"); }
        let _ = fs::remove_dir_all(&tmp);

        assert_eq!(found, Some(fake_home.join(".cargo/bin/cargo")), "must prefer the rustup-managed cargo over a stale one found via PATH");
    }

    /// Reproduces the install-step bug: methods_for() must spawn the resolved real path for
    /// cargo, not the bare "cargo" string - otherwise a stale distro cargo earlier on the child
    /// process's PATH wins even though locate_bin() (used by `have()`) prefers the rustup one.
    #[test]
    fn methods_for_cargo_uses_the_resolved_real_path_not_the_bare_name() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-methodsfor-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let fake_path_dir = tmp.join("usr_bin");
        make_fake_exe(&fake_path_dir.join("cargo"));
        make_fake_exe(&fake_home.join(".cargo/bin").join("cargo"));

        let old_home = std::env::var_os("HOME");
        let old_path = std::env::var_os("PATH");
        std::env::set_var("HOME", &fake_home);
        std::env::set_var("PATH", &fake_path_dir); // stale cargo is the ONLY thing on PATH

        super::forget(); // don't let a cached lookup from another test leak in
        let methods = super::methods_for("rusthound"); // catalog entry with a cargo method and no apt method

        if let Some(h) = old_home { std::env::set_var("HOME", h); } else { std::env::remove_var("HOME"); }
        if let Some(p) = old_path { std::env::set_var("PATH", p); } else { std::env::remove_var("PATH"); }
        let _ = fs::remove_dir_all(&tmp);
        super::forget();

        let cargo_method = methods
            .iter()
            .find(|m| m.label.starts_with("cargo install"))
            .expect("rusthound should have a cargo install method");
        assert_eq!(
            cargo_method.argv[0],
            fake_home.join(".cargo/bin/cargo").display().to_string(),
            "the install argv must use the resolved rustup-managed cargo path, not the bare \"cargo\" string"
        );
    }
}
