mod bootstrap;
mod diagnose;
mod engagement;
mod engine;
mod exec;
mod heal;
mod llm;
mod out;
mod rules;
mod scan;
mod store;
mod target;
mod panes;
mod tools;
mod tui;
mod ui;

use engine::{Ctx, Opts};
use std::path::{Path, PathBuf};
use store::Store;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help() {
    ui::banner();
    println!("  {}", ui::gold("USAGE"));
    println!("    beskar <target> [flags]       hunt a single host (IPv4/IPv6/hostname) in the live interface");
    println!("    beskar show <target>          dossier from the fact store");
    println!("    beskar history                every target on record, across engagements");
    println!("    beskar engagements            list engagements (id, label, created, last touched, targets)");
    println!("    beskar diff <a> <b>           what changed between two engagements (ids or labels, you pick both)");
    println!("    beskar lessons                what the experience library has learned");
    println!("    beskar teach <match> <note>   teach it something, e.g. teach 'openssh 7.2' 'user enum CVE-2018-15473'");
    println!("    beskar rules [--tag web]      list rules, risk and whether the tool is installed");
    println!("    beskar doctor [--yes]         check (and fetch) every tool and wordlist the rules need");
    println!("    beskar doctor --heal [--yes]  force a full self-heal pass now (missing -> install, outdated -> update)");
    println!("    beskar doctor --log [path]    print (or save) the install/self-heal event log");
    println!();
    println!("  {}", ui::gold("FLAGS"));
    println!("    --quick         scan only the top 1000 TCP ports (default is all 65535)");
    println!("    --udp           add a UDP top-25 sweep (needs root)");
    println!("    --noisy         run 'noisy' rules without asking (intrusive ones always ask)");
    println!("    --only-safe     run only 'safe' rules");
    println!("    --tags a,b      only rules carrying one of these tags");
    println!("    --lean          skip rules the library says are duds for this product");
    println!("    --force         ignore the fact store and redo finished steps");
    println!("    --yes           auto-approve tool installs (apt-get). does NOT lift any risk gate");
    println!("    --authorized    confirm you have permission to test this target (recorded)");
    println!("    --resume <id|label>  continue an existing engagement instead of starting a new one");
    println!("    --label <text>  name a new engagement (cosmetic)");
    println!("    --quota-gb <n>  fact-store size cap before the retention prompt fires (default 10)");
    println!("    --no-llm        never consult the LLM fallback");
    println!("    --plain         no TUI, plain text output (automatic when not on a terminal)");
    println!();
    println!("  {}", ui::gold("IN THE INTERFACE"));
    println!("    y / n           answer the popup: fire the command or pass. no files to dig through");
    println!("    a               on a loud-rule popup: yes to every loud one this hunt");
    println!("    up/down, f      pick a service / follow the hunt     PgUp/PgDn, End: scroll the log");
    println!("    q               stand down (cancels the running tool, keeps everything saved)");
    println!();
    println!("  {}", ui::gold("LLM FALLBACK (optional)"));
    println!("    BESKAR_LLM_URL=http://localhost:11434/v1/chat/completions  BESKAR_LLM_MODEL=llama3");
    println!("    used only for services no rule covers. every suggestion goes through the y/n popup.");
    println!();
    println!("  data: {}", ui::dim(&store::data_dir().display().to_string()));
    println!("  extra rules: {}", ui::dim(&store::config_dir().join("rules.d/*.toml").display().to_string()));
    println!();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        help();
        return;
    }
    let code = match args[0].as_str() {
        "version" | "--version" => {
            println!("beskar {}", VERSION);
            0
        }
        "show" => cmd_show(&args[1..]),
        "history" => cmd_history(),
        "engagements" => cmd_engagements(),
        "diff" => cmd_diff(&args[1..]),
        "lessons" => cmd_lessons(),
        "teach" => cmd_teach(&args[1..]),
        "rules" => cmd_rules(&args[1..]),
        "doctor" | "tools" => cmd_tools(&args[1..]),
        "scan" | "hunt" => cmd_hunt(&args[1..]),
        _ => cmd_hunt(&args),
    };
    restore_ownership_if_elevated();
    std::process::exit(code);
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { quota_gb: engagement::DEFAULT_QUOTA_GB, ..Opts::default() };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--resume" => {
                i += 1;
                o.resume = Some(args.get(i).ok_or("--resume needs an engagement id or label")?.clone());
            }
            "--label" => {
                i += 1;
                o.label = Some(args.get(i).ok_or("--label needs a name")?.clone());
            }
            "--quota-gb" => {
                i += 1;
                let v = args.get(i).ok_or("--quota-gb needs a number of GB")?;
                o.quota_gb = v.parse::<f64>().ok().filter(|g| *g > 0.0).ok_or(format!("--quota-gb wants a positive number, got `{}`", v))?;
            }
            "--quick" => o.quick = true,
            "--udp" => o.udp = true,
            "--noisy" => o.noisy = true,
            "--lean" => o.lean = true,
            "--force" => o.force = true,
            "--authorized" => o.authorized = true,
            "--yes" | "-y" => o.yes = true,
            "--only-safe" => o.only_safe = true,
            "--no-llm" => o.no_llm = true,
            "--plain" => o.plain = true,
            "--loud" | "--fast" => o.profile = Some(scan::Profile::Loud),
            "--stealth" | "--quiet" | "--sneaky" => o.profile = Some(scan::Profile::Stealth),
            "--no-chase" => o.no_chase = true,
            "--parallel" => {
                i += 1;
                let v = args.get(i).ok_or("--parallel needs a number")?;
                o.parallel = v.parse().map_err(|_| format!("--parallel wants a number, got `{}`", v))?;
            }
            "--tags" => {
                i += 1;
                let v = args.get(i).ok_or("--tags needs a value")?;
                o.tags = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            }
            s if s.starts_with('-') => return Err(format!("unknown flag {}", s)),
            s => {
                if !o.target.is_empty() {
                    return Err(format!("one target at a time (got `{}` and `{}`)", o.target, s));
                }
                o.target = s.to_string();
            }
        }
        i += 1;
    }
    if o.target.is_empty() {
        return Err("no target given".into());
    }
    let t = target::parse(&o.target)?;
    o.target = t.host;
    o.hint_port = t.hint_port;
    Ok(o)
}

fn cmd_hunt(args: &[String]) -> i32 {
    let mut o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            ui::fail(&e);
            eprintln!("  try: beskar --help");
            return 2;
        }
    };
    if !ui::is_tty() {
        o.plain = true;
    }
    // Boot self-heal: the cadence check is one file read (no network, sub-millisecond) and runs
    // on this thread; the actual heal pass, if due, is spawned on a detached background thread
    // and immediately forgotten, so a hunt never waits on it even on a slow or offline box.
    heal::maybe_background_heal();
    match hunt(o) {
        Ok(code) => code,
        Err(e) => {
            ui::fail(&e);
            1
        }
    }
}

/// Re-exec the whole process under `sudo`, once, before any privileged work starts. Most of what a
/// hunt or tool-fetch actually does (SYN/UDP scans wanting CAP_NET_RAW, apt-get installs) wants
/// root; asking here beats a scan silently degrading to a slower connect-scan, or an install
/// failing later on a `sudo -n` call with nothing cached. No-op if we're already root, if there's
/// no terminal to prompt a password through (scripted/piped run), or if `sudo` isn't installed.
#[cfg(not(unix))]
fn ensure_root(_reason: &str, _extra_env: Option<(&str, String)>) {
    // sudo re-exec (std::os::unix::process::CommandExt::exec) is Unix-only by nature — nothing
    // to do on other platforms. Dev-build-only fallback; Amban's real target is Linux.
}

#[cfg(unix)]
fn ensure_root(reason: &str, extra_env: Option<(&str, String)>) {
    if scan::is_root() || !ui::is_tty() {
        return;
    }
    if bootstrap::which("sudo").is_none() {
        ui::warn(&format!("{} wants root and `sudo` isn't on this box — run beskar as root yourself, or install sudo.", reason));
        return;
    }
    ui::info(&format!("{} wants root (raw-socket scans, apt-get installs) — asking for sudo once, up front:", reason));
    // Pin these before privilege changes: sudo's default env_reset resets $HOME to root's home
    // (and drops custom vars like BESKAR_HOME) for the command it elevates, which would otherwise
    // silently move the fact store (and the ~/.cargo/bin lookup tools::locate_bin relies on) out
    // from under the real user. `--preserve-env=` only works if sudoers policy allows it, so force
    // it unconditionally by running `env HOME=... BESKAR_HOME=... <beskar>` AS the elevated
    // command instead of relying on sudo to forward our own inherited env through.
    let home = std::env::var("HOME").unwrap_or_default();
    let data_dir = store::data_dir();
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            ui::fail(&format!("can't resolve my own executable path to re-exec as root: {}", e));
            return;
        }
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("sudo");
    cmd.arg("--preserve-env=PATH")
        .arg("env")
        .arg(format!("HOME={}", home))
        .arg(format!("BESKAR_HOME={}", data_dir.display()));
    if let Some((k, v)) = extra_env {
        cmd.arg(format!("{}={}", k, v));
    }
    let err = cmd
        .arg(&exe)
        .args(&args)
        .exec(); // replaces this process on success; only returns on failure
    ui::fail(&format!("could not re-exec as root via sudo: {}", err));
    eprintln!("  run it yourself: sudo {} {}", exe.display(), args.join(" "));
    std::process::exit(1);
}

/// After a self-elevated run, hand the fact store (and anything else under BESKAR_HOME) back to
/// the real user — `sudo` sets SUDO_UID/SUDO_GID automatically on the child it elevates — so a
/// later unprivileged `beskar show`/`wbird <db>` can still read and write it without needing root
/// themselves. No-op (and harmless) if we were never actually elevated via sudo.
fn restore_ownership_if_elevated() {
    let (uid, gid) = match (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) {
        (Ok(u), Ok(g)) => (u, g),
        _ => return,
    };
    let dir = store::data_dir();
    if !dir.exists() {
        return;
    }
    let _ = std::process::Command::new("chown").arg("-R").arg(format!("{}:{}", uid, gid)).arg(&dir).status();
}

/// Everything that needs a plain terminal (prompts for password / authorization) happens before the TUI takes over.
fn hunt(o: Opts) -> Result<i32, String> {
    if o.resume.is_some() && o.label.is_some() {
        return Err("--label names a brand-new engagement, so it can't go with --resume".into());
    }
    ensure_root(&format!("hunting {}", o.target), None);
    ui::banner();
    let rs = std::sync::Arc::new(rules::load()?);
    let store = Store::open()?;
    let mut boot = bootstrap::Boot::new(o.yes);
    let pre = out::Out::plain(PathBuf::new());

    if !boot.ensure("nmap", &pre) {
        return Err("no nmap, no hunt. install it and run again".into());
    }

    // Authorization is settled before anything is written, so a declined prompt leaves no row behind.
    // On --resume it is whatever this engagement already recorded for the host.
    let resumed = match &o.resume {
        Some(sel) => Some(store.resolve_engagement(sel)?),
        None if o.label.is_none() => store.find_latest_target(&o.target).map(|(eng, _)| eng),
        None => None,
    };
    let already = resumed.and_then(|eng| store.find_target(eng, &o.target)).map(|t| store.authorized(t)).unwrap_or(false);
    if !already && !o.authorized {
        ui::warn(&format!("target {} has no authorization on record.", ui::bold(&o.target)));
        ui::info("the creed: only hunt what you own or have written permission to test.");
        if !ui::ask_exact(&format!("type 'yes' if you are authorized to test {}:", o.target), "yes") {
            return Err("no authorization, no hunt. (use --authorized in scripts)".into());
        }
    }

    // --resume, or a bare run against a host already in some engagement, continues that engagement; --label (or a genuinely new host) starts a brand-new one.
    let eng = match resumed {
        Some(id) => id,
        None => store.create_engagement(o.label.as_deref())?,
    };
    store.touch_engagement(eng);
    let tid = store.target_id(eng, &o.target)?;
    store.authorize(tid);

    let started = ui::now();
    let ts_dir = ui::fmt_ts(started).replace([' ', ':'], "-");
    let loot: PathBuf = store::data_dir().join("loot").join(o.target.replace(':', "_")).join(ts_dir);
    std::fs::create_dir_all(&loot).map_err(|e| format!("cannot create {}: {}", loot.display(), e))?;

    let target = o.target.clone();
    let mut ctx = Ctx { o: o.clone(), rs, store, boot, eng, tid, loot: loot.clone(), started, tally: out::Tally::default(), profile: o.profile.unwrap_or(scan::Profile::Loud), lane: 0 };

    if o.plain {
        let out = out::Out::plain(loot);
        engine::run(&mut ctx, &out);
        offer_wbird_handoff(o.yes, eng);
        plain_quota_note(o.quota_gb);
        return Ok(0);
    }

    let (out, rx) = out::Out::tui();
    let handle = std::thread::spawn(move || {
        engine::run(&mut ctx, &out);
    });
    let done = tui::run(rx, &target, eng, o.quota_gb);
    out::cancel();
    let _ = handle.join();

    // after the interface closes, leave a plain summary in the scrollback
    println!();
    let finished = done.is_some();
    match done {
        Some(d) => {
            println!("  {} {}", ui::gold("◆ BESKAR"), ui::bold(&target));
            if d.bounties.is_empty() {
                ui::meh("no bounties on this target.");
            }
            for (w, e, new) in &d.bounties {
                ui::win(&format!("{} [{}]  {}", ui::bold(w), if *new { "new" } else { "remembered" }, ui::trunc(&e.replace(" ⏎ ", " · "), 110)));
            }
            if let Some(e) = &d.error {
                ui::fail(e);
            }
            ui::info(&format!("dossier: {}", d.report));
            println!("  {}", ui::gold("this is the way."));
        }
        None => ui::meh("stood down before the hunt reported back. what ran is in the fact store (beskar show)."),
    }
    println!();
    // A finished hunt was already offered wbird in-TUI (see tui::run), so only a stood-down hunt is asked here.
    if !finished {
        offer_wbird_handoff(o.yes, eng);
    }
    Ok(0)
}

/// Plain-text runs have no popup, so the quota check just says what it found. Nothing is deleted.
fn plain_quota_note(quota_gb: f64) {
    let used = store::db_bytes();
    if engagement::over_threshold(used, engagement::quota_bytes(quota_gb)) {
        ui::warn(&format!(
            "beskar.db is {} — past 75% of the {} GB quota. `beskar engagements` lists what's stored; nothing is deleted without you saying so.",
            fmt_bytes(used),
            quota_gb
        ));
    }
}

fn fmt_bytes(b: u64) -> String {
    let gib = b as f64 / (1024.0 * 1024.0 * 1024.0);
    if gib >= 1.0 {
        format!("{:.2} GB", gib)
    } else {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    }
}

/// Clone (or update) wbird's source and build+install it via its own install.sh. No asking here
/// - the caller has already decided to fetch it. Returns the installed binary's path, or None if
/// the clone or build failed (already reported to the user).
pub(crate) fn fetch_wbird() -> Option<PathBuf> {
    let src = store::data_dir().join("wbird-src");
    let clone_ok = if src.join(".git").is_dir() {
        std::process::Command::new("git").args(["-C"]).arg(&src).args(["pull", "--ff-only"]).status()
    } else {
        if let Some(parent) = src.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::process::Command::new("git").args(["clone", "--depth", "1", "https://github.com/B3SK4RR/wbird"]).arg(&src).status()
    };
    match clone_ok {
        Ok(s) if s.success() => {}
        _ => {
            ui::fail("couldn't fetch wbird - check your network and try again (beskar is fine either way)");
            return None;
        }
    }
    match std::process::Command::new("./install.sh").current_dir(&src).status() {
        Ok(s) if s.success() => {}
        _ => {
            ui::fail("wbird's install.sh didn't finish cleanly - see its output above");
            return None;
        }
    }
    tools::forget(); // the cache above remembers wbird as absent; it just got installed
    match bootstrap::which("wbird") {
        Some(p) => Some(p),
        None => {
            ui::fail("wbird installed, but isn't resolving on PATH yet - open a new shell and run it by hand: wbird");
            None
        }
    }
}

/// Spawn wbird pointed at this run's fact store and the engagement it just hunted, as a normal
/// child process beskar waits on. `--engagement` keeps wbird on that exact engagement rather than
/// guessing "newest". Prefers the native wbird-gui app over the plain TUI when a display's up and
/// wbird-gui is actually installed - falls back to the TUI otherwise (the common case for a
/// headless SSH engagement box with no display at all).
pub(crate) fn launch_wbird(wbird_bin: &Path, engagement_id: i64) {
    let db = store::db_path();
    let bin: PathBuf = if has_display() {
        match bootstrap::which("wbird-gui") {
            Some(gui) => {
                ui::info("a display's up and wbird-gui's installed - launching the native GUI instead of the plain TUI");
                gui
            }
            None => wbird_bin.to_path_buf(),
        }
    } else {
        wbird_bin.to_path_buf()
    };
    println!();
    match std::process::Command::new(&bin).arg(&db).arg("--engagement").arg(engagement_id.to_string()).status() {
        Ok(_) => {}
        Err(e) => ui::fail(&format!("couldn't launch wbird: {}", e)),
    }
}

/// Best-effort check for a usable graphical display (X11 or Wayland) - env vars are the
/// standard, portable signal; a headless SSH session typically has neither set, while a local
/// session or a VNC/remote-desktop session typically has at least one.
fn has_display() -> bool {
    std::env::var("DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
        || std::env::var("WAYLAND_DISPLAY").map(|v| !v.is_empty()).unwrap_or(false)
}

/// At the end of a hunt, offer to hand off to wbird (the COA generator that reads this same
/// fact store): fetch+build it if it isn't on this box yet, then optionally spawn it pointed
/// at the db this hunt just wrote to. Only on a real terminal - there's no one to answer the
/// prompts otherwise, and nothing useful to attach an interactive TUI to.
///
/// Used by the `--plain` path. The TUI path asks the same two questions itself, as an in-TUI
/// popup the instant the hunt reports done (see tui::run) rather than waiting for the operator
/// to quit first, then calls `fetch_wbird`/`launch_wbird` directly - it doesn't go through this
/// function, so a question already answered inside the TUI is never asked a second time here.
fn offer_wbird_handoff(auto_fetch: bool, engagement_id: i64) {
    if !ui::is_tty() {
        return;
    }

    if bootstrap::which("wbird").is_some() {
        // Already installed - don't trust that it's current. Pull the latest source and
        // rebuild before handing off, same as a from-scratch install would.
        let go = auto_fetch || ui::ask("wbird's on this box already - pull the latest build and continue there now?");
        if !go {
            return;
        }
        if let Some(wbird_bin) = fetch_wbird() {
            launch_wbird(&wbird_bin, engagement_id);
        }
        return;
    }

    let go = auto_fetch || ui::ask("wbird (COA planner over this fact store) isn't installed. fetch and build it now?");
    if !go {
        return;
    }
    let Some(wbird_bin) = fetch_wbird() else { return };

    if !ui::ask("continue in wbird now?") {
        return;
    }
    launch_wbird(&wbird_bin, engagement_id);
}

fn cmd_show(args: &[String]) -> i32 {
    let Some(t) = args.first() else {
        ui::fail("show what? beskar show <target>");
        return 2;
    };
    let store = match Store::open() {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    match store.find_latest_target(t) {
        Some((eng, tid)) => {
            println!("  {} {}", ui::dim("engagement"), ui::bold(&eng_name(&store, eng)));
            println!("{}", engine::render_dossier(&store, tid, t));
            0
        }
        None => {
            ui::fail(&format!("never hunted {}", t));
            1
        }
    }
}

/// `#3 acme-q3`, or just `#3` when the engagement has no label.
fn eng_name(store: &Store, id: i64) -> String {
    match store.engagements().into_iter().find(|e| e.id == id).and_then(|e| e.label) {
        Some(l) => format!("#{} {}", id, l),
        None => format!("#{}", id),
    }
}

fn cmd_engagements() -> i32 {
    let store = match Store::open() {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    let rows = store.engagements();
    if rows.is_empty() {
        ui::meh("no engagements yet. the first hunt starts one.");
    } else {
        println!("  {:<6} {:<28} {:<17} {:<17} {:>7}", ui::bold("id"), "label", "created", "last touched", "targets");
        for e in &rows {
            println!(
                "  {:<6} {:<28} {:<17} {:<17} {:>7}",
                format!("#{}", e.id),
                ui::trunc(e.label.as_deref().unwrap_or("-"), 28),
                ui::fmt_ts(e.created),
                ui::fmt_ts(e.last_touched),
                e.targets
            );
        }
    }
    let used = store::db_bytes();
    println!("  {}", ui::dim(&format!("store {} of {} GB quota", fmt_bytes(used), engagement::DEFAULT_QUOTA_GB)));
    if engagement::over_threshold(used, engagement::quota_bytes(engagement::DEFAULT_QUOTA_GB)) {
        ui::warn("past 75% of the default quota. hunts offer to clear engagements older than 3 months, one pick at a time.");
    }
    0
}

fn cmd_diff(args: &[String]) -> i32 {
    let [a, b] = args else {
        ui::fail("usage: beskar diff <engagement_a> <engagement_b>   (ids or labels, from `beskar engagements`)");
        return 2;
    };
    let store = match Store::open() {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    let resolved = (store.resolve_engagement(a), store.resolve_engagement(b));
    let (ea, eb) = match resolved {
        (Ok(x), Ok(y)) => (x, y),
        (Err(e), _) | (_, Err(e)) => {
            ui::fail(&e);
            return 1;
        }
    };
    let d = engagement::diff(&store.facts(ea), &store.facts(eb));
    print!("{}", d.render(&eng_name(&store, ea), &eng_name(&store, eb)));
    0
}

fn cmd_history() -> i32 {
    let store = match Store::open() {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    let t = store.targets();
    if t.is_empty() {
        ui::meh("empty ledger. go hunt something.");
        return 0;
    }
    println!("  {:<6} {:<28} {:<17} {:>5} {:>5} {:>8}", ui::bold("eng"), ui::bold("target"), "last hunt", "svcs", "runs", "bounties");
    for (eng, host, last, svcs, runs, finds) in t {
        println!("  {:<6} {:<28} {:<17} {:>5} {:>5} {:>8}", format!("#{}", eng), host, ui::fmt_ts(last), svcs, runs, ui::gold(&finds.to_string()));
    }
    0
}

fn cmd_lessons() -> i32 {
    let store = match Store::open() {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    let l = store.all_lessons();
    if l.is_empty() {
        ui::meh("the library is empty. it learns as you hunt.");
    }
    for (key, rule, ls) in l {
        println!("  {:<28} {:<20} runs {:>3}  hits {:>3}  intel {:>3}  empty {:>3}  {}", key, rule, ls.runs, ui::gold(&ls.hits.to_string()), ls.infos, ls.negs, ui::dim(&ui::trunc(&ls.last_hit_evidence, 40)));
    }
    let notes = store.all_notes();
    if !notes.is_empty() {
        println!();
        println!("  {}", ui::gold("taught by you"));
        for (k, n) in notes {
            println!("    {:<24} {}", k, n);
        }
    }
    0
}

fn cmd_teach(args: &[String]) -> i32 {
    if args.len() < 2 {
        ui::fail("usage: beskar teach <match> <note>   e.g. beskar teach 'openssh 7.2' 'user enum, try CVE-2018-15473'");
        return 2;
    }
    let store = match Store::open() {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    match store.add_note(&args[0], &args[1..].join(" ")) {
        Ok(()) => {
            ui::win("noted. it'll bring this up whenever a service matches. we got lore now.");
            0
        }
        Err(e) => {
            ui::fail(&e);
            1
        }
    }
}

fn cmd_rules(args: &[String]) -> i32 {
    let tag = args.windows(2).find(|w| w[0] == "--tag").map(|w| w[1].clone());
    let rs = match rules::load() {
        Ok(r) => r,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    println!("  {:<20} {:<10} {:<14} {:<16} {}", ui::bold("rule"), "risk", "services", "tool", "why");
    for r in &rs.rules {
        if let Some(t) = &tag {
            if !r.tags.contains(t) {
                continue;
            }
        }
        let risk = match r.risk.as_str() {
            "safe" => ui::green("safe"),
            "noisy" => ui::orange("noisy"),
            _ => ui::red("intrusive"),
        };
        let have = if bootstrap::which(&r.tool).is_some() { ui::green("✓") } else { ui::red("✗") };
        println!("  {:<20} {:<19} {:<14} {} {:<14} {}", r.id, risk, r.service.join(","), have, r.tool, ui::dim(&ui::trunc(&r.why, 50)));
    }
    println!("  {} rules loaded", rs.rules.len());
    0
}

fn cmd_tools(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--heal") {
        let yes = args.iter().any(|a| a == "--yes" || a == "-y");
        ui::banner();
        println!("  {}", ui::gold("SELF-HEAL"));
        println!("  {}", ui::dim("forced full pass: missing -> install, present -> update, failure -> diagnose -> retry -> git fallback -> skip"));
        println!();
        let out = out::Out::plain(PathBuf::new());
        heal::self_heal(&out, yes);
        println!();
        ui::info(&format!("full log: beskar doctor --log  (written to {})", tools::log_path().display()));
        return 0;
    }
    if let Some(i) = args.iter().position(|a| a == "--log") {
        let rendered = tools::render_log();
        match args.get(i + 1).filter(|a| !a.starts_with('-')) {
            Some(path) => match std::fs::write(path, &rendered) {
                Ok(()) => ui::win(&format!("install log written to {}", path)),
                Err(e) => {
                    ui::fail(&format!("couldn't write {}: {}", path, e));
                    return 1;
                }
            },
            None => {
                println!("  {}", ui::gold(&format!("INSTALL LOG — {}", tools::log_path().display())));
                print!("{}", rendered);
            }
        }
        return 0;
    }
    let yes = args.iter().any(|a| a == "--yes" || a == "-y");
    let rs = match rules::load() {
        Ok(r) => r,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    // Re-exec'd after sudo elevation: ensure_root() replaces this process, so the banner and the
    // full armory scan already ran once in the unprivileged pass. Skip straight to the installs.
    if let Ok(csv) = std::env::var("BESKAR_TOOLS_MISSING") {
        let missing: Vec<&tools::ToolDef> = csv
            .split(',')
            .filter_map(|n| tools::CATALOG.iter().find(|d| d.name == n))
            .collect();
        ui::info(&format!("elevated — installing {} tool(s)", missing.len()));
        install_missing(&missing, &rs, yes);
        return 0;
    }
    ui::banner();
    println!("  {}", ui::gold("ARMORY INVENTORY"));
    println!("  {}", ui::dim("looking on PATH, ~/.cargo/bin, ~/go/bin, ~/.local/bin, /opt, ~/tools and friends"));
    println!();
    let mut missing: Vec<&tools::ToolDef> = vec![];
    let mut cat = "";
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    for d in tools::CATALOG {
        if d.cat != cat {
            cat = d.cat;
            println!("  {}", ui::steel(&cat.to_uppercase()));
        }
        let tag = if d.modern { ui::gold(" ★modern") } else { String::new() };
        match tools::find(d.name) {
            Some(p) => {
                let off = p.parent().map(|par| !path_dirs.iter().any(|x| x == par)).unwrap_or(false);
                let note = if off { ui::orange("  (found OFF your PATH, beskar uses it anyway)") } else { String::new() };
                println!("    {} {:<14}{} {}{}", ui::green("✓"), d.name, tag, ui::dim(&p.display().to_string()), note);
            }
            None => {
                println!("    {} {:<14}{} {}", ui::red("✗"), d.name, tag, ui::dim(d.desc));
                missing.push(d);
            }
        }
    }
    println!();
    for (name, cands) in &rs.wordlists {
        match cands.iter().find(|p| Path::new(p).exists()) {
            Some(p) => println!("    {} wordlist {:<10} {}", ui::green("✓"), name, ui::dim(p)),
            None => println!("    {} wordlist {:<10} {}", ui::red("✗"), name, ui::dim("(seclists)")),
        }
    }
    println!();
    wbird_coverage(&mut missing);
    println!();
    if missing.is_empty() {
        ui::win("armory full. nothing to fetch. we are so back.");
        return 0;
    }
    let csv = missing.iter().map(|d| d.name).collect::<Vec<_>>().join(",");
    ensure_root("fetching missing tools", Some(("BESKAR_TOOLS_MISSING", csv)));
    install_missing(&missing, &rs, yes);
    0
}

/// Checks every CLI binary wbird's 16 backend abilities shell out to (tools::WBIRD_BINS, which
/// mirrors wbird's own src/backends registry) and reports, per binary: present/missing and the
/// install route beskar would use. A fully green report here is the actual guarantee that every
/// wbird ability can run - not just that Amban's own 29-tool recon catalog is satisfied. Any
/// catalog `ToolDef` that's missing and not already queued gets added to `missing` so the normal
/// fetch flow below picks it up too.
fn wbird_coverage(missing: &mut Vec<&'static tools::ToolDef>) {
    println!("  {}", ui::gold("WBIRD BACKEND COVERAGE"));
    println!("  {}", ui::dim("every CLI binary wbird's 16 abilities invoke — mirrors wbird/src/backends"));
    for wb in tools::WBIRD_BINS {
        let def = tools::def_for(wb.bin);
        match tools::find(wb.bin) {
            Some(p) => {
                println!("    {} {:<30} {:<18} {}", ui::green("✓"), wb.ability, ui::dim(wb.bin), ui::dim(&p.display().to_string()));
            }
            None => {
                let route = def
                    .map(|d| tools::methods_for(d.name))
                    .filter(|ms| !ms.is_empty())
                    .map(|ms| ms[0].label.clone())
                    .unwrap_or_else(|| "no install route — needs manual install".to_string());
                println!("    {} {:<30} {:<18} {}", ui::red("✗"), wb.ability, ui::dim(wb.bin), ui::orange(&route));
                if let Some(d) = def {
                    if !d.note.is_empty() {
                        println!("        {}", ui::dim(d.note));
                    }
                    if !missing.iter().any(|m| m.name == d.name) {
                        missing.push(d);
                    }
                }
            }
        }
    }
}

/// Install each missing catalog tool (per-tool spinner comes from tools::install), then seclists if a wordlist is absent.
fn install_missing(missing: &[&tools::ToolDef], rs: &rules::RuleSet, yes: bool) {
    let mut boot = bootstrap::Boot::new(yes);
    let out = out::Out::plain(PathBuf::new());
    ui::info(&format!("{} tool(s) missing. say yes per tool and I'll try apt, cargo, go, pipx in that order.", missing.len()));
    for d in missing {
        if tools::methods_for(d.name).is_empty() {
            println!("    {} {} no install route on this box", ui::dim("·"), d.name);
            tools::log_no_route(d.name);
            continue;
        }
        boot.ensure(d.name, &out);
    }
    for (name, cands) in &rs.wordlists {
        if !cands.iter().any(|p| Path::new(p).exists()) {
            boot.install_pkg("seclists", &format!("wordlist `{}` missing", name), &out);
            break;
        }
    }
}

#[cfg(test)]
mod display_tests {
    use super::has_display;
    use std::sync::Mutex;

    static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn with_env(display: Option<&str>, wayland: Option<&str>) -> bool {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_display = std::env::var_os("DISPLAY");
        let prev_wayland = std::env::var_os("WAYLAND_DISPLAY");
        match display {
            Some(v) => std::env::set_var("DISPLAY", v),
            None => std::env::remove_var("DISPLAY"),
        }
        match wayland {
            Some(v) => std::env::set_var("WAYLAND_DISPLAY", v),
            None => std::env::remove_var("WAYLAND_DISPLAY"),
        }
        let result = has_display();
        match prev_display {
            Some(v) => std::env::set_var("DISPLAY", v),
            None => std::env::remove_var("DISPLAY"),
        }
        match prev_wayland {
            Some(v) => std::env::set_var("WAYLAND_DISPLAY", v),
            None => std::env::remove_var("WAYLAND_DISPLAY"),
        }
        result
    }

    #[test]
    fn has_display_cases() {
        assert!(!with_env(None, None), "both unset => no display");
        assert!(with_env(Some(":1"), None), "DISPLAY set => display");
        assert!(with_env(None, Some("wayland-0")), "WAYLAND_DISPLAY set => display");
        assert!(!with_env(Some(""), Some("")), "both set but empty => no display");
    }
}
