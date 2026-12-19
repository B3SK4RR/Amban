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
    /// git-clone+build last-resort install route, for tools with no packaged distribution at
    /// all (archived/unmaintained GitHub-only projects). Empty string means "no git route".
    pub git: &'static str,
    /// Shell command run with the clone dir as cwd to produce the binary. Runs via `sh -c`, so
    /// `&&`/`;` chains and subshells are fine.
    pub git_build: &'static str,
    /// Path of the built binary, relative to the clone dir, to place in `~/.local/bin`.
    pub git_bin: &'static str,
    /// Doctor-only free-text note shown alongside the install route (or instead of one), for
    /// caveats a plain route label can't carry: Kali-only apt packages, tools that need
    /// mono/wine to run, build steps that need extra network, or "no route exists yet".
    pub note: &'static str,
}

macro_rules! t {
    ($n:expr, $b:expr, $c:expr, $d:expr, $m:expr, $a:expr, $ca:expr, $g:expr, $p:expr) => {
        ToolDef { name: $n, bins: $b, cat: $c, desc: $d, modern: $m, apt: $a, cargo: $ca, go: $g, pipx: $p, git: "", git_build: "", git_bin: "", note: "" }
    };
    ($n:expr, $b:expr, $c:expr, $d:expr, $m:expr, $a:expr, $ca:expr, $g:expr, $p:expr, $gr:expr, $gb:expr, $gbin:expr, $note:expr) => {
        ToolDef { name: $n, bins: $b, cat: $c, desc: $d, modern: $m, apt: $a, cargo: $ca, go: $g, pipx: $p, git: $gr, git_build: $gb, git_bin: $gbin, note: $note }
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

    // --- wbird backend coverage (CLI binaries wbird's 16 abilities shell out to; see
    //     cmd_tools_wbird / tools::WBIRD_BINS, which mirrors wbird's src/backends registry) ---
    t!("hashcat", &["hashcat"], "cracking", "GPU-accelerated password/hash cracking", false, "hashcat", "", "", ""),
    t!("impacket", &["secretsdump.py"], "active directory", "Impacket's secretsdump.py and friends — remote/offline secret extraction", true, "", "", "", "impacket"),
    t!("ligolo-ng-agent", &["agent"], "pivoting", "Ligolo-ng agent (target-side half of the tunnel; pair with the `proxy` operator-side binary below)", true, "", "", "github.com/nicocha30/ligolo-ng/cmd/agent@latest", ""),
    t!("ligolo-ng-proxy", &["proxy"], "pivoting", "Ligolo-ng proxy (operator-side half; not required by any wbird ability directly, but needed to actually catch an agent)", true, "", "", "github.com/nicocha30/ligolo-ng/cmd/proxy@latest", ""),
    t!(
        "evilginx2", &["evilginx"], "phishing",
        "transparent reverse-proxy phishing framework (binary is named `evilginx`, not `evilginx2`)",
        true, "", "", "", "",
        "https://github.com/kgretzky/evilginx2",
        "go build -o ./build/evilginx -mod=vendor main.go",
        "build/evilginx",
        ""
    ),
    t!(
        "scarecrow", &["ScareCrow"], "payload",
        "EDR-evading payload loader generator",
        false, "", "", "", "",
        "https://github.com/optiv/ScareCrow",
        "go build -o ./ScareCrow .",
        "ScareCrow",
        "archived upstream (optiv no longer maintains it) — go build resolves modules from the Go proxy, needs outbound network to proxy.golang.org beyond the clone itself"
    ),
    t!(
        "phishery", &["phishery"], "phishing",
        "docx template URL injector for Basic-Auth credential capture",
        false, "", "", "", "",
        "https://github.com/ryhanson/phishery",
        "test -f go.mod || go mod init github.com/ryhanson/phishery; go mod tidy; go build -o phishery .",
        "phishery",
        "unmaintained, pre-Go-modules source — the build step bootstraps a go.mod/go.sum on the fly, which needs outbound network to the Go module proxy"
    ),
    t!(
        "setoolkit", &["setoolkit"], "social engineering",
        "Social-Engineer Toolkit — spearphish/mass-mail console",
        false, "set", "", "", "",
        "https://github.com/trustedsec/social-engineer-toolkit",
        "python3 -m pip install --user -r requirements.txt",
        "setoolkit",
        "the apt `set` package only exists on Kali's repos; everywhere else this falls through to the git+pip route"
    ),
    t!(
        "metasploit", &["msfconsole"], "exploit",
        "Metasploit Framework console",
        false, "metasploit-framework", "", "", "",
        "", "", "",
        "apt route is Kali-only (the package doesn't exist on vanilla Debian/Ubuntu repos); elsewhere beskar downloads Rapid7's official msfinstall script to a file and runs it, same download-then-execute pattern install.sh uses for rustup — never piped straight from curl into sh"
    ),
    t!(
        "evilclippy", &["EvilClippy.exe"], "payload",
        "VBA macro obfuscation/stomping for malicious Office documents",
        false, "", "", "", "",
        "", "", "",
        "Windows PE binary with no Linux source build attempted — beskar fetches the latest GitHub release .exe only; running it for real needs mono or wine on top, which beskar does NOT install for you"
    ),
    t!(
        "shellforge", &["shellforge"], "payload",
        "shellcode-mutation step wbird's shellforge_mutate ability shells out to",
        false, "", "", "", "",
        "", "", "",
        "UNRESOLVED — no canonical upstream project matching wbird's shellforge params was identified; this is deliberately NOT wired to an installer. confirm the real upstream tool before adding a route; needs manual install until then"
    ),
];

pub fn def_for(name: &str) -> Option<&'static ToolDef> {
    CATALOG.iter().find(|d| d.name == name || d.bins.contains(&name))
}

/// One CLI binary a wbird ability shells out to, per its `build_command`.
pub struct WbirdBin {
    pub ability: &'static str,
    pub bin: &'static str,
}

/// Mirrors wbird's own `src/backends` registry (16 abilities, one per `Box::new(...)` entry in
/// `registry()`) - every CLI binary a wbird backend's `build_command` invokes. This is the thing
/// a fully-green `beskar doctor` has to guarantee: if every line here resolves, every wbird
/// ability can actually run. Keep this list in step with wbird's backends by hand; there's no
/// automated cross-repo check for it (wbird isn't a dependency of this crate).
pub const WBIRD_BINS: &[WbirdBin] = &[
    WbirdBin { ability: "bloodhound_rusthound_collect", bin: "rusthound" },
    WbirdBin { ability: "evilclippy_stomp", bin: "EvilClippy.exe" },
    WbirdBin { ability: "evilginx2_launch", bin: "evilginx" },
    WbirdBin { ability: "report_export", bin: "curl" },
    WbirdBin { ability: "gophish_launch_campaign", bin: "curl" },
    WbirdBin { ability: "hashcat_crack", bin: "hashcat" },
    WbirdBin { ability: "impacket_secretsdump", bin: "secretsdump.py" },
    WbirdBin { ability: "ligolo_agent_connect", bin: "agent" },
    WbirdBin { ability: "metasploit_exploit", bin: "msfconsole" },
    WbirdBin { ability: "netexec_smb_auth_check", bin: "nxc" },
    WbirdBin { ability: "nuclei_scan", bin: "nuclei" },
    WbirdBin { ability: "phishery_inject", bin: "phishery" },
    WbirdBin { ability: "scarecrow_loader", bin: "ScareCrow" },
    WbirdBin { ability: "searchsploit_lookup", bin: "searchsploit" },
    WbirdBin { ability: "set_spearphish", bin: "setoolkit" },
    WbirdBin { ability: "shellforge_mutate", bin: "shellforge" },
];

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

/// One line of the verbose install/event log: every install attempt, win or lose, appends one
/// of these as a JSON object to `install.log` under beskar's data dir, so a failed run can be
/// replayed step-by-step after the fact instead of just leaving "didn't work" on the screen.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct LogEntry {
    pub ts: String,
    pub tool: String,
    pub method: String,
    pub cmd: String,
    pub exit_code: Option<i32>,
    pub outcome: String, // "success" | "failed" | "no_route" | "declined" | "cancelled" | "spawn_error" | "timeout"
    pub stderr_tail: String,
}

pub fn data_dir() -> PathBuf {
    home().join(".local/share/beskar")
}

pub fn log_path() -> PathBuf {
    data_dir().join("install.log")
}

fn append_log(entry: &LogEntry) {
    let path = log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(line) = serde_json::to_string(entry) else { return };
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{}", line);
    }
}

fn log_attempt(tool: &str, method: &str, cmd: &str, exit_code: Option<i32>, outcome: &str, stderr_tail: &str) {
    append_log(&LogEntry {
        ts: crate::ui::fmt_ts(crate::ui::now()),
        tool: tool.to_string(),
        method: method.to_string(),
        cmd: cmd.to_string(),
        exit_code,
        outcome: outcome.to_string(),
        stderr_tail: stderr_tail.to_string(),
    });
}

/// For callers that short-circuit before ever reaching `install()` (the armory scan skips
/// straight past a tool it already knows has no install route, to avoid an install() call that
/// would just immediately bail) - still worth one log line so the event log stays a complete
/// record of what beskar looked at, not just what it actually tried to run.
pub fn log_no_route(tool: &str) {
    log_attempt(tool, "-", "-", None, "no_route", "");
}

/// Same install log, same line shape, for `heal::self_heal`'s own attempts (update checks,
/// diagnose-fix retries, git fallbacks, DB refreshers) - kept as one shared log rather than a
/// second file so `beskar doctor --log` shows the complete picture of everything beskar has
/// ever tried, boot-heal included.
pub fn log_heal_attempt(tool: &str, method: &str, cmd: &str, exit_code: Option<i32>, outcome: &str, stderr_tail: &str) {
    log_attempt(tool, method, cmd, exit_code, outcome, stderr_tail);
}

/// Read every recorded attempt back out, oldest first, for `beskar doctor --log`. Lines that
/// don't parse (hand-edited, truncated by a crash mid-write) are skipped rather than failing
/// the whole read.
pub fn read_log() -> Vec<LogEntry> {
    let Ok(text) = std::fs::read_to_string(log_path()) else { return vec![] };
    text.lines().filter_map(|l| serde_json::from_str::<LogEntry>(l).ok()).collect()
}

/// Render the log for a human: one line per attempt plus its stderr tail indented underneath.
pub fn render_log() -> String {
    let entries = read_log();
    if entries.is_empty() {
        return "(install.log is empty - nothing's been attempted yet)".to_string();
    }
    let mut s = String::new();
    for e in entries {
        let code = e.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into());
        s.push_str(&format!("[{}] {:<10} {:<28} exit={:<4} {}\n", e.ts, e.tool, e.method, code, e.outcome));
        s.push_str(&format!("          $ {}\n", e.cmd));
        for l in e.stderr_tail.lines() {
            s.push_str(&format!("          | {}\n", l));
        }
    }
    s
}

/// Where cloned-and-built tool sources live, and where their built binaries get symlinked/copied
/// to so `locate_bin`'s `~/.local/bin` scan finds them. Shared by the git method and tests.
pub fn git_src_dir(tool: &str) -> PathBuf {
    home().join(".local/share/beskar/src").join(tool)
}

fn local_bin_dir() -> PathBuf {
    home().join(".local/bin")
}

/// Build the idempotent shell script for the git-clone+build install route: clone (or
/// fast-forward pull if already cloned), run the tool's own build command with the clone dir as
/// cwd, then copy the resulting binary into `~/.local/bin` under its real name so the normal
/// locator (and every other install method) finds it the same way. `set -e` means any step
/// failing aborts the whole script with a non-zero exit, which `install()` treats like any other
/// failed method - it just moves on to try the next one (there usually isn't one; git is the
/// last resort).
fn git_install_script(d: &ToolDef) -> String {
    let dir = git_src_dir(d.name);
    let bin_name = Path::new(d.git_bin).file_name().and_then(|n| n.to_str()).unwrap_or(d.name);
    let dest = local_bin_dir().join(bin_name);
    format!(
        "set -e; mkdir -p {bindir}; if [ -d {dir}/.git ]; then git -C {dir} pull --ff-only --depth 1 || true; else rm -rf {dir}; mkdir -p $(dirname {dir}); git clone --depth 1 {repo} {dir}; fi; cd {dir} && {build}; cp -f {built} {dest}; chmod +x {dest}",
        bindir = sh_quote(&local_bin_dir()),
        dir = sh_quote(&dir),
        repo = sh_quote_str(d.git),
        build = d.git_build,
        built = sh_quote(&dir.join(d.git_bin)),
        dest = sh_quote(&dest),
    )
}

fn sh_quote(p: &Path) -> String {
    sh_quote_str(&p.display().to_string())
}

fn sh_quote_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Methods for the two tools whose install route genuinely isn't apt/cargo/go/pipx/git-build,
/// and can't be folded into the generic git method: metasploit (distro-conditional: apt on
/// Kali, Rapid7's own installer script elsewhere) and EvilClippy (a prebuilt Windows PE release
/// asset, not something built from source here). Both are deliberately hand-rolled rather than
/// another generic ToolDef field, since each is a one-off shape.
fn special_methods(name: &str) -> Vec<Method> {
    match name {
        "metasploit" if have("curl") => {
            // Same download-to-a-file-then-execute shape install.sh uses for rustup: a pipeline's
            // exit status is only the last command's, so `curl ... | sh` would look successful
            // even if the download itself failed.
            let script = "set -e; d=$(mktemp -d); curl --proto '=https' --tlsv1.2 -sSf \
                 https://raw.githubusercontent.com/rapid7/metasploit-framework/master/msfupdate.sh \
                 -o \"$d/msfinstall\"; chmod 755 \"$d/msfinstall\"; \"$d/msfinstall\"; rm -rf \"$d\""
                .to_string();
            vec![Method { label: "msfinstall (Rapid7's official installer script)".into(), argv: vec!["sh".into(), "-c".into(), script] }]
        }
        "evilclippy" if have("curl") => {
            let dest = local_bin_dir().join("EvilClippy.exe");
            let script = format!(
                "set -e; mkdir -p {bindir}; \
                 url=$(curl -sSf https://api.github.com/repos/outflanknl/EvilClippy/releases/latest \
                 | grep -o 'https://[^\"]*EvilClippy\\.exe' | head -n1); \
                 [ -n \"$url\" ]; curl -sSfL \"$url\" -o {dest}; chmod +x {dest}",
                bindir = sh_quote(&local_bin_dir()),
                dest = sh_quote(&dest),
            );
            vec![Method { label: "fetch latest EvilClippy.exe release asset (needs mono/wine to run)".into(), argv: vec!["sh".into(), "-c".into(), script] }]
        }
        _ => vec![],
    }
}

pub fn methods_for(name: &str) -> Vec<Method> {
    let mut v = vec![];
    let def = def_for(name);
    let (apt, cargo, go, pipx) = match def {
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
    // Last resort: clone the upstream repo and build it ourselves. Only reached by catalog
    // entries that set `git` (the archived/unmaintained GitHub-only tools with no package route
    // at all); everything above this still gets tried first when it applies.
    if let Some(d) = def {
        if !d.git.is_empty() && have("git") {
            v.push(Method { label: format!("git clone+build {}", d.name), argv: vec!["sh".into(), "-c".into(), git_install_script(d)] });
        }
    }
    // Resolve to the canonical catalog name before dispatching the hand-rolled special cases,
    // so this still works whether the caller passed "metasploit"/"evilclippy" or one of their
    // bins ("msfconsole"/"EvilClippy.exe") - the wbird-bins doctor check does the latter.
    let canon = def.map(|d| d.name).unwrap_or(name);
    v.extend(special_methods(canon));
    v
}

/// Try each install method in order until the tool can be found. Asks first unless `yes`.
pub fn install(name: &str, why: &str, yes: bool, apt_updated: &mut bool, out: &Out) -> bool {
    let ms = methods_for(name);
    if ms.is_empty() {
        out.log(Kind::Fail, 1, &format!("no way to install `{}` here (no apt/cargo/go/pipx route available)", name));
        log_attempt(name, "-", "-", None, "no_route", "");
        return false;
    }
    let plan = ms.iter().map(|m| m.label.clone()).collect::<Vec<_>>().join("  →  then  ");
    let go = yes
        || out.ask(Ask { kind: AskKind::Install, title: format!("fetch `{}`", name), why: why.to_string(), cmd: plan, risk: "safe".into() });
    if !go {
        log_attempt(name, "-", "-", None, "declined", "");
        return false;
    }
    let root = crate::scan::is_root();
    for m in ms {
        if out.cancelled() {
            log_attempt(name, &m.label, &m.argv.join(" "), None, "cancelled", "");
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
        let stderr_tail = res.err.lines().rev().filter(|l| !l.trim().is_empty()).take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
        let cmd = m.argv.join(" ");
        if find(name).is_some() {
            out.log(Kind::Win, 1, &format!("`{}` acquired via {}. we are so back", name, m.label.split_whitespace().next().unwrap_or("")));
            log_attempt(name, &m.label, &cmd, res.code, "success", &stderr_tail);
            return true;
        }
        let outcome = match res.status {
            exec::ExecStatus::Timeout => "timeout",
            exec::ExecStatus::Cancelled => "cancelled",
            exec::ExecStatus::SpawnFail(_) => "spawn_error",
            exec::ExecStatus::Done => "failed",
        };
        log_attempt(name, &m.label, &cmd, res.code, outcome, &stderr_tail);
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

// Unix-only: it chmod's a fake binary executable to test PATH precedence, which is a Unix
// permission-bit concept (Windows determines executability by extension, not mode bits).
#[cfg(all(test, unix))]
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

#[cfg(test)]
mod wbird_hardening_tests {
    use super::*;

    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// methods_for() must offer a git clone+build route for evilginx2 - it has no apt/cargo/go/
    /// pipx packaging anywhere, so the git method is its *only* route.
    #[test]
    fn methods_for_evilginx2_includes_a_git_method() {
        let ms = methods_for("evilginx2");
        assert!(
            ms.iter().any(|m| m.label.starts_with("git clone+build")),
            "evilginx2 should have a git clone+build method, got: {:?}",
            ms.iter().map(|m| &m.label).collect::<Vec<_>>()
        );
        // and it should also resolve the same way via its bin name, since the wbird-bins doctor
        // check looks tools up by the exact binary wbird invokes, not the catalog name.
        let via_bin = methods_for("evilginx");
        assert!(via_bin.iter().any(|m| m.label.starts_with("git clone+build")));
    }

    /// The constructed git-method command: clones the right repo, builds with the catalog's own
    /// build command, and copies the resulting binary into ~/.local/bin under its real name -
    /// every value must appear verbatim in the generated script so a failure is traceable back
    /// to this exact command.
    #[test]
    fn git_install_script_for_evilginx2_has_the_exact_clone_build_and_place_steps() {
        let d = def_for("evilginx2").expect("evilginx2 must be in the catalog");
        let script = git_install_script(d);
        assert!(script.contains("git clone --depth 1 'https://github.com/kgretzky/evilginx2'"), "{script}");
        assert!(script.contains("go build -o ./build/evilginx -mod=vendor main.go"), "{script}");
        assert!(script.contains("src/evilginx2"), "clone dir should be namespaced under beskar's data dir: {script}");
        assert!(script.contains("build/evilginx"), "should reference the built binary's relative path: {script}");
        assert!(script.contains(".local/bin/evilginx'"), "should place the binary at ~/.local/bin/evilginx: {script}");
    }

    /// Tools with no git route at all (everything apt/cargo/go/pipx covers, plus the two
    /// hand-rolled special cases) must not get a spurious git method.
    #[test]
    fn tools_without_a_git_field_get_no_git_method() {
        let ms = methods_for("nmap");
        assert!(!ms.iter().any(|m| m.label.starts_with("git clone+build")));
    }

    /// metasploit and evilclippy are deliberately hand-rolled rather than generic git-build
    /// routes; both must still produce at least one install method on a box with curl.
    #[test]
    fn special_cased_tools_get_their_hand_rolled_method() {
        let msf = methods_for("metasploit");
        assert!(msf.iter().any(|m| m.label.contains("msfinstall")), "{:?}", msf.iter().map(|m| &m.label).collect::<Vec<_>>());
        // also resolvable by its bin name, the way the wbird-bins doctor check calls it
        let msf_by_bin = methods_for("msfconsole");
        assert!(msf_by_bin.iter().any(|m| m.label.contains("msfinstall")));

        let ec = methods_for("evilclippy");
        assert!(ec.iter().any(|m| m.label.contains("EvilClippy.exe")), "{:?}", ec.iter().map(|m| &m.label).collect::<Vec<_>>());
    }

    /// shellforge is explicitly unresolved: no apt/cargo/go/pipx/git route, and the catalog note
    /// says so rather than quietly looking installable.
    #[test]
    fn shellforge_is_marked_unresolved_with_no_install_route() {
        let d = def_for("shellforge").expect("shellforge must have a catalog entry so doctor can show its note");
        assert!(methods_for("shellforge").is_empty(), "shellforge must not have a guessed-at install route");
        assert!(d.note.to_lowercase().contains("unresolved"));
    }

    /// The wbird-bins manifest must be non-empty, match wbird's 16-ability registry, and every
    /// one of its binaries must resolve to a catalog entry (so the doctor can always report
    /// *something* about it: present, or a concrete install route / note if missing).
    #[test]
    fn wbird_bins_manifest_is_non_empty_and_every_binary_resolves_in_the_catalog() {
        assert_eq!(WBIRD_BINS.len(), 16, "wbird has 16 abilities in its backends registry");
        for wb in WBIRD_BINS {
            assert!(!wb.ability.is_empty());
            assert!(!wb.bin.is_empty());
            assert!(def_for(wb.bin).is_some(), "no catalog entry resolves wbird's `{}` binary (ability {})", wb.bin, wb.ability);
        }
    }

    /// The install log: an attempt gets appended as one parseable JSON line, and render_log()
    /// produces human-readable output containing the command and outcome.
    #[test]
    fn install_log_round_trips_through_append_and_render() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-log-{}", std::process::id()));
        let old_home = std::env::var_os("HOME");
        std::env::set_var("HOME", &tmp);

        log_attempt("testtool", "apt-get install testtool", "apt-get install -y testtool", Some(1), "failed", "E: unable to locate package");
        let entries = read_log();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tool, "testtool");
        assert_eq!(entries[0].outcome, "failed");
        assert_eq!(entries[0].exit_code, Some(1));

        let rendered = render_log();
        assert!(rendered.contains("testtool"));
        assert!(rendered.contains("apt-get install -y testtool"));
        assert!(rendered.contains("unable to locate package"));

        if let Some(h) = old_home { std::env::set_var("HOME", h); } else { std::env::remove_var("HOME"); }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Real end-to-end proof the git method actually works, not just that it builds the right
    /// string: clones evilginx2 for real, builds it for real (it vendors its deps, so this works
    /// offline-after-clone too), and confirms the binary lands where `find()` looks for it.
    /// Needs network + go on PATH, so it's `#[ignore]`d by default - run explicitly with
    /// `cargo test --release -- --ignored git_install_script_evilginx2_actually_builds`.
    #[test]
    #[ignore]
    fn git_install_script_evilginx2_actually_builds_end_to_end() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("beskar-test-e2e-{}", std::process::id()));
        let old_home = std::env::var_os("HOME");
        std::env::set_var("HOME", &tmp);
        forget();

        let d = def_for("evilginx2").unwrap();
        let script = git_install_script(d);
        let out = std::process::Command::new("sh").arg("-c").arg(&script).output().expect("sh -c should spawn");
        let ok = out.status.success();
        if !ok {
            eprintln!("stdout: {}", String::from_utf8_lossy(&out.stdout));
            eprintln!("stderr: {}", String::from_utf8_lossy(&out.stderr));
        }
        assert!(ok, "git_install_script for evilginx2 must exit 0");

        let placed = tmp.join(".local/bin/evilginx");
        assert!(placed.is_file(), "built binary should be copied to ~/.local/bin/evilginx");
        forget();
        assert_eq!(find("evilginx2"), Some(placed), "find() should locate the freshly built binary via ~/.local/bin");

        if let Some(h) = old_home { std::env::set_var("HOME", h); } else { std::env::remove_var("HOME"); }
        let _ = std::fs::remove_dir_all(&tmp);
        forget();
    }
}
