//! The hunt itself. Talks to the operator only through `Out`, so it runs the same under the TUI or plain text.
use crate::bootstrap::{self, Boot};
use crate::exec;
use crate::llm;
use crate::out::*;
use crate::rules::{self, Rule, RuleSet};
use crate::scan::{self, Profile, Svc};
use crate::tools;
use crate::diagnose::{self, Fix};
use crate::panes;
use crate::store::{FactOrigin, Lesson, RunRec, Store};
use regex::Regex;
use crate::ui;
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default, Clone)]
pub struct Opts {
    pub target: String,
    pub quick: bool,
    pub udp: bool,
    pub noisy: bool,
    pub lean: bool,
    pub force: bool,
    pub authorized: bool,
    pub yes: bool,
    pub only_safe: bool,
    pub no_llm: bool,
    pub plain: bool,
    pub tags: Vec<String>,
    pub profile: Option<Profile>,
    pub hint_port: Option<u16>,
    pub parallel: usize,
    pub no_chase: bool,
    /// `--resume <id|label>`: continue this engagement instead of starting a new one.
    pub resume: Option<String>,
    /// `--label <text>`: cosmetic name for a new engagement.
    pub label: Option<String>,
    /// `--quota-gb <n>`: soft cap on beskar.db size before the retention prompt fires.
    pub quota_gb: f64,
}

pub struct Ctx {
    pub o: Opts,
    pub rs: Arc<RuleSet>,
    pub store: Store,
    pub boot: Boot,
    /// The engagement this hunt writes to. Discovered hosts get target rows under it.
    pub eng: i64,
    pub tid: i64,
    pub loot: PathBuf,
    pub started: i64,
    pub tally: Tally,
    pub profile: Profile,
    pub lane: usize,
}

pub fn fingerprint(s: &Svc, canon: &str) -> String {
    format!("{}|{}|{}|{}", canon, s.product, s.version, s.tunnel)
}

pub fn run(c: &mut Ctx, out: &Out) {
    let r = hunt(c, out);
    let mut err = None;
    match r {
        Ok(()) => {}
        Err(e) if e == "cancelled" => {
            panes::stop_all();
            out.log(Kind::Warn, 0, "hunt cancelled. everything so far is saved in the fact store. any tmux panes we opened got a Ctrl-C.");
        }
        Err(e) => {
            out.log(Kind::Fail, 0, &e);
            err = Some(e);
        }
    }
    finish(c, out, err);
}

fn hunt(c: &mut Ctx, out: &Out) -> Result<(), String> {
    let o = c.o.clone();
    out.log(Kind::Win, 0, &format!("locking onto {}. {}", o.target, ui::pick(&["no cap, we ride at dawn.", "bounty puck acquired.", "chat, we are so locked in."])));
    if !scan::is_root() {
        out.log(Kind::Warn, 0, "not root: nmap falls back to TCP connect scans (slower, louder). run with sudo for the real deal.");
    }

    let profile = match o.profile {
        Some(p) => p,
        None => {
            let pick = out.choose(
                &format!("HOW LOUD ARE WE BEING? · {}", o.target),
                vec![
                    ("LOUD  ·  fast".into(), "rustscan: all 65535 ports in seconds, then nmap -sV -sC. every rule on.".into()),
                    ("STEALTH  ·  slow".into(), "low-rate nmap, light probes, safe rules only. slow on purpose.".into()),
                ],
            );
            match pick {
                Some(1) => Profile::Stealth,
                Some(_) => Profile::Loud,
                None if out.cancelled() => return Err("cancelled".into()),
                None => Profile::Loud,
            }
        }
    };
    c.profile = profile;
    if profile == Profile::Stealth {
        c.o.only_safe = true;
        c.o.noisy = false;
        c.o.no_llm = true;
        out.log(Kind::Info, 0, "stealth profile: low rate, light probes, safe rules only, no LLM calls. patience, young padawan.");
    } else {
        out.log(Kind::Info, 0, "loud profile: speed over subtlety.");
    }
    let o = c.o.clone();
    let rustscan = if profile == Profile::Loud {
        if c.boot.ensure("rustscan", out) { tools::find("rustscan") } else { out.log(Kind::Meh, 0, "no rustscan, nmap will do the sweep (slower)."); None }
    } else {
        None
    };

    out.phase("I", "THE HUNT BEGINS", "discovery: what is even listening");
    let ports = scan::discover(&o.target, o.quick, o.udp, profile, rustscan.as_deref(), o.hint_port, &c.loot, out)?;
    if ports.is_empty() {
        out.log(Kind::Meh, 0, "nothing answering. ghost town. check the host is up and not dropping probes.");
        return Ok(());
    }
    out.log(Kind::Info, 0, &format!("{} open port(s): {}", ports.len(), ports.iter().map(|p| format!("{}/{}", p.0, p.1)).collect::<Vec<_>>().join(" ")));

    out.phase("II", "TRACKING THE MARK", "fingerprinting every open port");
    let svcs = scan::fingerprint(&o.target, &ports, profile, &c.loot, out)?;
    out.log(Kind::Info, 0, &format!("{} service(s) identified", svcs.len()));
    c.store.reset_services(c.tid);
    let mut views = vec![];
    for s in &svcs {
        let canon = scan::canon(&s.name, &s.tunnel);
        c.store.upsert_service(c.tid, s, &canon, &fingerprint(s, &canon));
        views.push(view(s, &canon));
    }
    out.services(views);

    out.phase("III", "CLAIMING THE BOUNTY", "rule-driven enumeration, memory-aware");
    offer_modern(c, out, &svcs);
    run_concurrent(c, out, svcs)?;
    Ok(())
}

enum Job {
    Svc(Svc),
    SubdomainEnum { domain: String },
    BloodHound { domain: String, dc: String },
}

/// Bounded worker pool: several services' rule chains run at once, each on its own thread with
/// its own Store connection (SQLite/WAL handles that fine) and its own Boot. A finding on one
/// service can enqueue a brand-new job onto the same shared queue — that's how "found SMB with
/// a domain, go chase BloodHound" or "found a webapp on a real hostname, go chase subdomains"
/// turns into something that actually runs, picked up by whichever worker is free next.
fn run_concurrent(c: &mut Ctx, out: &Out, svcs: Vec<Svc>) -> Result<(), String> {
    let parallel = if c.o.parallel > 0 { c.o.parallel } else if c.profile == Profile::Stealth { 1 } else { 4.min(svcs.len().max(1)) };
    out.log(Kind::Info, 0, &format!("running up to {} lane(s) in parallel{}", parallel, if panes::available() { " · tmux detected, chase chains get their own pane" } else { "" }));

    let queue: Arc<Mutex<VecDeque<Job>>> = Arc::new(Mutex::new(svcs.into_iter().map(Job::Svc).collect()));
    let fired: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let target_is_hostname = !is_ip(&c.o.target);
    let failed_hard = Arc::new(AtomicBool::new(false));

    let mut handles = vec![];
    for lane in 0..parallel {
        let queue = Arc::clone(&queue);
        let fired = Arc::clone(&fired);
        let failed_hard = Arc::clone(&failed_hard);
        let o = c.o.clone();
        let rs = Arc::clone(&c.rs);
        let tid = c.tid;
        let eng = c.eng;
        let loot = c.loot.clone();
        let profile = c.profile;
        let out = out.for_lane(&format!("lane{}", lane));
        handles.push(std::thread::spawn(move || -> Tally {
            let store = match Store::open() {
                Ok(s) => s,
                Err(e) => {
                    out.log(Kind::Fail, 0, &format!("lane {}: couldn't open its own store connection: {}", lane, e));
                    failed_hard.store(true, Ordering::Relaxed);
                    return Tally::default();
                }
            };
            let boot = Boot::new(o.yes);
            let mut wc = Ctx { o, rs, store, boot, eng, tid, loot, started: ui::now(), tally: Tally::default(), profile, lane };
            loop {
                if out.cancelled() {
                    return wc.tally;
                }
                let job = queue.lock().unwrap().pop_front();
                let Some(job) = job else { return wc.tally };
                match job {
                    Job::Svc(s) => {
                        let _ = handle_service(&mut wc, &out, &s);
                        out.service_done(s.port, &s.proto);
                        if !wc.o.no_chase {
                            enqueue_chases(&wc, &out, &s, &queue, &fired, target_is_hostname);
                        }
                    }
                    Job::SubdomainEnum { domain } => chase_subdomain_enum(&mut wc, &out.for_lane("subdomain-enum"), &domain),
                    Job::BloodHound { domain, dc } => chase_bloodhound(&mut wc, &out.for_lane("bloodhound"), &domain, &dc),
                }
            }
        }));
    }
    for h in handles {
        if let Ok(t) = h.join() {
            c.tally.ran += t.ran;
            c.tally.findings += t.findings;
            c.tally.infos += t.infos;
            c.tally.negs += t.negs;
            c.tally.skipped += t.skipped;
            c.tally.declined += t.declined;
            c.tally.failed += t.failed;
            c.tally.missing += t.missing;
        }
    }
    out.tally(0, &c.tally);
    if failed_hard.load(Ordering::Relaxed) {
        return Err("one or more worker lanes couldn't open the fact store".into());
    }
    if out.cancelled() {
        return Err("cancelled".into());
    }
    Ok(())
}

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// After a service's rule chain finishes, look at what it just wrote to loot and the fact store
/// to decide whether a chase chain should fire. Dedup'd so a chain only ever fires once per hunt.
fn enqueue_chases(wc: &Ctx, out: &Out, s: &Svc, queue: &Arc<Mutex<VecDeque<Job>>>, fired: &Arc<Mutex<HashSet<String>>>, target_is_hostname: bool) {
    let canon = scan::canon(&s.name, &s.tunnel);
    if (canon == "http" || canon == "https") && target_is_hostname {
        let mut f = fired.lock().unwrap();
        if f.insert("subdomain-enum".to_string()) {
            drop(f);
            out.add_service(SvcView { port: 0, proto: "chase".into(), canon: "subdomain-enum".into(), product: String::new(), version: String::new() });
            queue.lock().unwrap().push_back(Job::SubdomainEnum { domain: wc.o.target.clone() });
        }
    }
    if canon == "smb" {
        if let Some(domain) = smb_domain_signal(&wc.loot, s.port) {
            let mut f = fired.lock().unwrap();
            if f.insert(format!("bloodhound:{}", domain)) {
                drop(f);
                out.add_service(SvcView { port: 1, proto: "chase".into(), canon: "bloodhound".into(), product: String::new(), version: String::new() });
                queue.lock().unwrap().push_back(Job::BloodHound { domain, dc: wc.o.target.clone() });
            }
        }
    }
}

/// Scan this service's own loot output for a non-WORKGROUP domain (netexec/enum4linux-ng/smb-nmap
/// all print one when the box is domain-joined). Reading finished files on disk instead of
/// threading evidence through every return type keeps this decoupled from the rule engine.
fn smb_domain_signal(loot: &Path, port: u16) -> Option<String> {
    let rd = std::fs::read_dir(loot).ok()?;
    let marker = format!("-{}-tcp.txt", port);
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(&marker) {
            continue;
        }
        let Ok(txt) = std::fs::read_to_string(entry.path()) else { continue };
        for line in txt.lines() {
            let low = line.to_lowercase();
            if let Some(idx) = low.find("domain:") {
                let val = line[idx + 7..].trim().trim_matches(['[', ']', '\'']).to_string();
                let val = val.split_whitespace().next().unwrap_or("").to_string();
                if !val.is_empty() && !val.eq_ignore_ascii_case("workgroup") && val.contains('.') {
                    return Some(val);
                }
            }
        }
    }
    None
}


/// Scan a finished rule's raw output for recognizable credential/access-level signals and
/// record them as structured facts in Amban's own store — same "read real tool output for a
/// real signal" approach as smb_domain_signal above, just applied inline on what's already
/// in memory instead of re-reading loot off disk. wbird reads these tables, it doesn't write them.
fn record_credential_signals(store: &Store, tid: i64, rule_id: &str, s: &Svc, canon: &str, run_id: i64, combined: &str) {
    // This rule's own run/service, when the signal has no port of its own (a phrase match
    // spanning the whole output) it's still truthfully "this service's run said so".
    let origin = FactOrigin { run_id: Some(run_id), port: Some(s.port), proto: Some(&s.proto), service: Some(canon) };
    for raw in combined.lines() {
        let line = raw.trim();

        // netexec / crackmapexec: "SMB  10.10.11.5  445  DC01  [+] CORP.LOCAL\jsmith:Passw0rd! (Pwn3d!)"
        if let Some(idx) = line.find("[+] ") {
            let rest = &line[idx + 4..];
            if let Some((principal, pass_part)) = rest.split_once(':') {
                let principal = principal.trim();
                let secret = pass_part.split(" (").next().unwrap_or(pass_part).trim();
                if !principal.is_empty() && !secret.is_empty() && principal.contains('\\') {
                    store.upsert_credential(tid, principal, secret, "password", rule_id, origin, &ui::trunc(line, 160));
                    if line.contains("(Pwn3d!)") {
                        store.upsert_access_level(tid, principal, "admin", rule_id, origin, &ui::trunc(line, 160));
                    }
                }
            }
        }

        // secretsdump.py SAM/NTDS dump: "Administrator:500:aad3b435b51404ee...:31d6cfe0d16ae931...:::"
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 4
            && !parts[0].is_empty()
            && !parts[1].is_empty()
            && parts[1].chars().all(|c| c.is_ascii_digit())
            && parts[2].len() == 32
            && parts[3].len() == 32
            && parts[2].chars().all(|c| c.is_ascii_hexdigit())
            && parts[3].chars().all(|c| c.is_ascii_hexdigit())
        {
            let secret = format!("{}:{}", parts[2], parts[3]);
            store.upsert_credential(tid, parts[0], &secret, "ntlm_hash", rule_id, origin, &ui::trunc(line, 160));
        }

        // hashcat/john cracked output: "31d6cfe0d16ae931b73c59d7e0c089c0:Password123"
        if let Some((hash_part, plain_part)) = line.split_once(':') {
            let plain_part = plain_part.trim();
            if hash_part.len() == 32
                && hash_part.chars().all(|c| c.is_ascii_hexdigit())
                && !plain_part.is_empty()
                && !plain_part.contains(':')
            {
                store.upsert_credential(tid, hash_part, plain_part, "cracked", rule_id, origin, &ui::trunc(line, 160));
            }
        }
    }

    // phrase-level access signals with no attached principal in the line itself
    let low = combined.to_lowercase();
    for (needle, level) in [
        ("domain admin", "domain_admin"),
        ("administrator access", "admin"),
        ("root shell", "root"),
        ("nt authority\\system", "system"),
    ] {
        if low.contains(needle) {
            store.upsert_access_level(tid, "(unspecified)", level, rule_id, origin, &ui::trunc(combined, 160));
        }
    }
}

/// The complement to `record_credential_signals` above: facts a *rule itself* declares rather
/// than ones mined from raw output. Needed for findings the generic scanner can't infer from
/// text alone — a known-default credential that never appears as "user:secret" in the tool's own
/// output (SNMP's "public" community string), or a bare access grant with no principal at all
/// (anonymous FTP/SMB/Redis/MongoDB access). Only runs on a `"finding"`; most rules declare
/// neither `grants_access` nor `fixed_credential`/`credential_pattern`, so this is a no-op for them.
fn extract_declared_facts(store: &Store, tid: i64, r: &Rule, s: &Svc, canon: &str, run_id: i64, evidence: &str) {
    let origin = FactOrigin { run_id: Some(run_id), port: Some(s.port), proto: Some(&s.proto), service: Some(canon) };
    if let Some(level) = &r.grants_access {
        store.upsert_access_level(tid, "(unspecified)", level, &r.id, origin, &ui::trunc(evidence, 160));
    }
    if let Some(fixed) = &r.fixed_credential {
        let (user, secret) = fixed.split_once(':').unwrap_or((fixed.as_str(), ""));
        upsert_cred_if_any(store, tid, r, user, secret, origin, evidence);
    }
    if let Some(pat) = &r.credential_pattern {
        match Regex::new(pat) {
            Ok(re) => {
                for line in evidence.split(" ⏎ ") {
                    if let Some(caps) = re.captures(line) {
                        let user = caps.name("user").map(|m| m.as_str()).unwrap_or("");
                        let secret = caps.name("secret").map(|m| m.as_str()).unwrap_or("");
                        upsert_cred_if_any(store, tid, r, user, secret, origin, line);
                    }
                }
            }
            Err(_) => ui::meh(&format!("rule {}: credential_pattern is not a valid regex, skipping extraction", r.id)),
        }
    }
}

fn upsert_cred_if_any(store: &Store, tid: i64, r: &Rule, user: &str, secret: &str, origin: FactOrigin, evidence: &str) {
    if user.is_empty() && secret.is_empty() {
        return;
    }
    let principal = if user.is_empty() { "(unspecified)" } else { user };
    store.upsert_credential(tid, principal, secret, r.credential_kind.as_deref().unwrap_or("password"), &r.id, origin, &ui::trunc(evidence, 160));
}

fn view(s: &Svc, canon: &str) -> SvcView {
    SvcView { port: s.port, proto: s.proto.clone(), canon: canon.to_string(), product: s.product.clone(), version: s.version.split_whitespace().next().unwrap_or("").to_string() }
}

fn handle_service(c: &mut Ctx, out: &Out, s: &Svc) -> Result<(), String> {
    let canon = scan::canon(&s.name, &s.tunnel);
    let fp = fingerprint(s, &canon);
    let product_lc = s.product.to_lowercase();
    let lessons = c.store.lessons_for(&canon, &product_lc);
    let notes = c.store.notes_for(&format!("{} {} {}", canon, product_lc, s.version.to_lowercase()));

    out.active(&view(s, &canon));
    for n in &notes {
        out.log(Kind::Note, 1, &format!("you taught me: {}", n));
    }

    let o = c.o.clone();
    let mut matched: Vec<Rule> = c.rs.rules.iter().filter(|r| r.matches(s, &canon)).cloned().collect();
    if !o.tags.is_empty() {
        matched.retain(|r| r.tags.iter().any(|t| o.tags.contains(t)));
    }
    if o.only_safe {
        matched.retain(|r| r.risk == "safe");
    }
    let has_specific = matched.iter().any(|r| !r.is_wildcard());
    let score = |r: &Rule| lessons.get(&r.id).map(|l| l.hits * 3 + l.infos).unwrap_or(0);
    matched.sort_by(|a, b| rules::risk_rank(&a.risk).cmp(&rules::risk_rank(&b.risk)).then(score(b).cmp(&score(a))));

    for r in &matched {
        out.rule(rev(s, r, "queued", "", 0.0));
    }
    for r in &matched {
        if out.cancelled() {
            return Err("cancelled".into());
        }
        run_rule(c, out, s, &canon, &fp, r, lessons.get(&r.id));
    }

    if !has_specific && !o.no_llm && o.tags.is_empty() {
        llm_fallback(c, out, s, &canon, &fp);
    }
    Ok(())
}

fn rev(s: &Svc, r: &Rule, status: &str, evidence: &str, secs: f64) -> RuleEv {
    RuleEv { port: s.port, proto: s.proto.clone(), id: r.id.clone(), risk: r.risk.clone(), status: status.into(), evidence: evidence.into(), secs }
}

fn run_rule(c: &mut Ctx, out: &Out, s: &Svc, canon: &str, fp: &str, r: &Rule, lesson: Option<&Lesson>) {
    // memory first
    if !c.o.force {
        if let Some((st, ev, ts)) = c.store.finished_run(c.tid, s.port, &s.proto, &r.id, fp) {
            c.tally.skipped += 1;
            out.log(Kind::Skip, 1, &format!("{} — {} ({}, {})", r.id, ui::pick(&["already hunted, skipping. rerunning is cringe.", "seen it, logged it, moving on.", "memory says done. we are efficient, chat."]), st, ui::fmt_ts(ts)));
            if st == "finding" {
                out.log(Kind::Meh, 2, &format!("↳ {}", ui::trunc(&ev, 120)));
            }
            out.rule(rev(s, r, if st == "finding" { "remembered*" } else { "remembered" }, &ev, 0.0));
            out.tally(c.lane, &c.tally);
            return;
        }
    }
    if c.o.lean {
        if let Some(l) = lesson {
            if l.negs >= 3 && l.hits == 0 && l.infos == 0 {
                c.tally.skipped += 1;
                out.log(Kind::Skip, 1, &format!("{}: {} dry runs on past targets, 0 hits. lean mode says skip.", r.id, l.negs));
                out.rule(rev(s, r, "skipped", "lean: proven dud", 0.0));
                out.tally(c.lane, &c.tally);
                return;
            }
        }
    }
    if let Some(l) = lesson {
        if l.hits > 0 {
            out.log(Kind::Lesson, 1, &format!("memory: {} hit {}/{} times before (last on {}: {})", r.id, l.hits, l.runs, l.last_hit_target, ui::trunc(&l.last_hit_evidence, 70)));
        } else if l.negs >= 3 && l.infos == 0 {
            out.log(Kind::Meh, 1, &format!("memory: {} came up empty {} times on this kind of target. lowkey mid.", r.id, l.negs));
        }
    }

    // tool + wordlist bootstrap
    if !c.boot.ensure(&r.tool, out) {
        c.tally.missing += 1;
        out.log(Kind::Meh, 1, &format!("{}: needs `{}`, not installed. skipped (not recorded as done).", r.id, r.tool));
        out.rule(rev(s, r, "skipped", &format!("needs {}", r.tool), 0.0));
        out.tally(c.lane, &c.tally);
        return;
    }
    let cmd_line = match r.render(&c.o.target, s, canon, &c.rs.wordlists) {
        Ok(x) => x,
        Err(wl) => {
            let ok = c.boot.install_pkg("seclists", &format!("wordlist `{}` not found anywhere on this box.", wl), out);
            match (ok, r.render(&c.o.target, s, canon, &c.rs.wordlists)) {
                (true, Ok(x)) => x,
                _ => {
                    c.tally.missing += 1;
                    out.log(Kind::Meh, 1, &format!("{}: no `{}` wordlist available. skipped.", r.id, wl));
                    out.rule(rev(s, r, "skipped", &format!("no {} wordlist", wl), 0.0));
                    out.tally(c.lane, &c.tally);
                    return;
                }
            }
        }
    };

    // the gate: y/n right here, no files to hunt for
    let ask = |kind| Ask { kind, title: r.id.clone(), why: r.why.clone(), cmd: cmd_line.clone(), risk: r.risk.clone() };
    let approved = match r.risk.as_str() {
        "safe" => true,
        "noisy" => c.o.noisy || out.ask(ask(AskKind::Noisy)),
        _ => out.ask(ask(AskKind::Gate)),
    };
    if !approved {
        c.tally.declined += 1;
        out.log(Kind::Meh, 1, &format!("{}: you passed. not recorded, it'll ask again next hunt.", r.id));
        out.rule(rev(s, r, "declined", "", 0.0));
        out.tally(c.lane, &c.tally);
        return;
    }
    let spec = StepSpec { rule_id: r.id.clone(), risk: r.risk.clone(), why: r.why.clone(), cmd: cmd_line, timeout: r.timeout, rule: Some(r.clone()) };
    execute(c, out, s, canon, fp, &spec);
}

struct StepSpec {
    rule_id: String,
    risk: String,
    why: String,
    cmd: String,
    timeout: u64,
    rule: Option<Rule>,
}

fn execute(c: &mut Ctx, out: &Out, s: &Svc, canon: &str, fp: &str, sp: &StepSpec) {
    let mut argv = exec::shell_split(&sp.cmd);
    if argv.is_empty() {
        return;
    }
    // use the resolved absolute path so tools living off-PATH just work
    if !argv[0].contains('/') {
        if let Some(p) = tools::find(&argv[0]) {
            argv[0] = p.display().to_string();
        }
    }
    let mut sp_cmd = sp.cmd.clone();
    let mk = |status: &str, evd: &str, secs: f64| RuleEv { port: s.port, proto: s.proto.clone(), id: sp.rule_id.clone(), risk: sp.risk.clone(), status: status.into(), evidence: evd.into(), secs };
    out.rule(mk("running", &sp.cmd, 0.0));
    out.log(Kind::Info, 1, &format!("firing {} → {}", sp.rule_id, ui::trunc(&sp.cmd, 100)));
    let started = ui::now();
    let mut res = exec::run(&argv, sp.timeout, &sp.rule_id, out);
    if matches!(res.status, exec::ExecStatus::Cancelled) {
        out.rule(mk("skipped", "cancelled", res.secs));
        return;
    }
    let mut combined = format!("{}{}{}", res.out, if res.err.is_empty() { "" } else { "\n" }, res.err);
    // failed? read why, propose a concrete fix, retry once
    let hard_fail = match &res.status {
        exec::ExecStatus::SpawnFail(_) | exec::ExecStatus::Timeout => true,
        _ => match &sp.rule {
            Some(r) => rules::classify(r, res.code, &combined).0 == "failed",
            None => false,
        },
    };
    if hard_fail {
        let spawn_err = match &res.status { exec::ExecStatus::SpawnFail(e) => Some(e.clone()), _ => None };
        let timed = matches!(res.status, exec::ExecStatus::Timeout);
        if let Some(fix) = diagnose::diagnose(&argv, &combined, res.code, timed, spawn_err.as_deref()) {
            let mut retry: Option<Vec<String>> = None;
            match fix {
                Fix::Install(tool) => {
                    out.log(Kind::Fix, 2, &format!("diagnosis: `{}` is missing", tool));
                    let ok = if tool == "seclists" { c.boot.install_pkg("seclists", "wordlist missing, that's why it failed", out) } else { c.boot.ensure(&tool, out) };
                    if ok {
                        if let Some(p) = tools::find(&argv[0]) { argv[0] = p.display().to_string(); }
                        retry = Some(argv.clone());
                    }
                }
                Fix::Run { why, cmd } => {
                    out.log(Kind::Fix, 2, &format!("diagnosis: {}", why));
                    if out.ask(Ask { kind: AskKind::Fix, title: format!("{} failed", sp.rule_id), why, cmd: cmd.clone(), risk: "safe".into() }) {
                        let fa = exec::shell_split(&cmd);
                        let r2 = exec::run(&fa, 300, "applying fix", out);
                        if matches!(r2.status, exec::ExecStatus::Done) && r2.code == Some(0) {
                            retry = Some(argv.clone());
                        } else {
                            out.log(Kind::Fail, 2, "the fix itself failed. you're on your own, boss.");
                        }
                    }
                }
                Fix::Rewrite { why, cmd } => {
                    out.log(Kind::Fix, 2, &format!("diagnosis: {}", why));
                    if out.ask(Ask { kind: AskKind::Fix, title: format!("{} failed", sp.rule_id), why, cmd: cmd.clone(), risk: "safe".into() }) {
                        retry = Some(exec::shell_split(&cmd));
                        sp_cmd = cmd;
                    }
                }
                Fix::Advice(a) => out.log(Kind::Fix, 2, &format!("diagnosis: {}", a)),
            }
            if let Some(a2) = retry {
                if !out.cancelled() {
                    out.log(Kind::Fix, 2, "retrying…");
                    let r2 = exec::run(&a2, sp.timeout, &sp.rule_id, out);
                    if !matches!(r2.status, exec::ExecStatus::Cancelled) {
                        combined = format!("{}{}{}", r2.out, if r2.err.is_empty() { "" } else { "\n" }, r2.err);
                        res = r2;
                    }
                }
            }
        }
    }
    let out_path = c.loot.join(format!("{}-{}-{}.txt", sp.rule_id, s.port, s.proto));
    let _ = std::fs::write(&out_path, format!("$ {}\n\n{}", sp_cmd, ui::strip_ansi(&combined)));

    let (status, evidence) = match res.status {
        exec::ExecStatus::SpawnFail(ref e) => ("failed".to_string(), format!("could not start: {}", e)),
        exec::ExecStatus::Timeout => ("timeout".to_string(), format!("timed out after {}s", sp.timeout)),
        _ => match &sp.rule {
            Some(r) => rules::classify(r, res.code, &combined),
            None => {
                let dummy = Rule { id: sp.rule_id.clone(), tags: vec![], service: vec![], ports: vec![], product_contains: vec![], requires_product: false, udp: false, risk: sp.risk.clone(), tool: argv[0].clone(), cmd: sp.cmd.clone(), timeout: sp.timeout, why: sp.why.clone(), signals: vec![], empty_if: vec![], ok_exit: vec![0], fail_is_negative: true, next: String::new(), grants_access: None, fixed_credential: None, credential_pattern: None, credential_kind: None };
                rules::classify(&dummy, res.code, &combined)
            }
        },
    };

    let run_id = c.store.insert_run(&RunRec {
        target_id: c.tid,
        port: s.port,
        proto: s.proto.clone(),
        rule_id: sp.rule_id.clone(),
        fingerprint: fp.into(),
        risk: sp.risk.clone(),
        cmd: sp.cmd.clone(),
        why: sp.why.clone(),
        status: status.clone(),
        evidence: evidence.clone(),
        exit_code: res.code,
        secs: res.secs,
        output_path: out_path.display().to_string(),
        started,
    });
    c.store.bump_lesson(canon, &s.product.to_lowercase(), &sp.rule_id, &status, &c.o.target, &evidence);
    record_credential_signals(&c.store, c.tid, &sp.rule_id, s, canon, run_id, &combined);
    if status == "finding" {
        if let Some(r) = &sp.rule {
            extract_declared_facts(&c.store, c.tid, r, s, canon, run_id, &evidence);
        }
    }
    c.tally.ran += 1;
    match status.as_str() {
        "finding" => {
            c.tally.findings += 1;
            out.log(Kind::Hit, 1, &format!("{} — {} ({:.0}s)", sp.rule_id, ui::pick(&["BOUNTY SPOTTED. W.", "that's bussin fr.", "it's giving vulnerable.", "caught in 4k."]), res.secs));
            for part in evidence.split(" ⏎ ").take(3) {
                out.log(Kind::Hit, 2, &format!("↳ {}", part));
            }
            if let Some(r) = &sp.rule {
                if !r.next.is_empty() {
                    let t = r.next.replace("{host}", &c.o.target).replace("{port}", &s.port.to_string());
                    out.log(Kind::Next, 2, &format!("next: {}", t));
                }
            }
        }
        "info" => {
            c.tally.infos += 1;
            out.log(Kind::Intel, 1, &format!("{} — intel ({:.0}s)", sp.rule_id, res.secs));
            for part in evidence.split(" ⏎ ").take(2) {
                out.log(Kind::Meh, 2, &format!("↳ {}", part));
            }
        }
        "negative" => {
            c.tally.negs += 1;
            out.log(Kind::Neg, 1, &format!("{} — {} ({}) ({:.0}s)", sp.rule_id, ui::pick(&["nothing. lowkey mid.", "empty. skill issue (theirs).", "clean. ratio'd.", "zero. touch grass."]), evidence, res.secs));
        }
        _ => {
            c.tally.failed += 1;
            out.log(Kind::Fail, 1, &format!("{} — {} {}", sp.rule_id, status, ui::trunc(&evidence, 120)));
        }
    }
    out.rule(mk(&status, &evidence, res.secs));
    out.tally(c.lane, &c.tally);
}

fn llm_fallback(c: &mut Ctx, out: &Out, s: &Svc, canon: &str, fp: &str) {
    if llm::configured().is_none() {
        out.log(Kind::Meh, 1, "no rule for this service and no LLM configured (BESKAR_LLM_URL). teach me: beskar teach <match> <note>");
        return;
    }
    out.log(Kind::Note, 1, "no rule covers this. phoning the LLM (banner only leaves this box). every suggestion hits the gate.");
    match llm::suggest(&c.o.target, s, canon) {
        Err(e) => out.log(Kind::Fail, 1, &format!("llm: {}", e)),
        Ok(list) if list.is_empty() => out.log(Kind::Meh, 1, "llm had nothing usable to say"),
        Ok(list) => {
            for sg in list {
                if out.cancelled() {
                    return;
                }
                let cmd = sg.cmd.replace("{port}", &s.port.to_string());
                let argv = exec::shell_split(&cmd);
                let tool = argv.first().cloned().unwrap_or_default();
                let id = format!("llm-{:08x}", fnv(&cmd));
                if !c.o.force && c.store.finished_run(c.tid, s.port, &s.proto, &id, fp).is_some() {
                    c.tally.skipped += 1;
                    out.log(Kind::Skip, 1, &format!("{} already ran for this fingerprint", id));
                    continue;
                }
                if bootstrap::which(&tool).is_none() {
                    out.log(Kind::Meh, 1, &format!("llm suggested `{}` which isn't installed. skipped.", tool));
                    continue;
                }
                out.rule(RuleEv { port: s.port, proto: s.proto.clone(), id: id.clone(), risk: "intrusive".into(), status: "queued".into(), evidence: sg.why.clone(), secs: 0.0 });
                let why = format!("LLM suggestion: {}", sg.why);
                if out.ask(Ask { kind: AskKind::Gate, title: id.clone(), why: why.clone(), cmd: cmd.clone(), risk: "intrusive".into() }) {
                    execute(c, out, s, canon, fp, &StepSpec { rule_id: id, risk: "intrusive".into(), why, cmd, timeout: 180, rule: None });
                } else {
                    c.tally.declined += 1;
                    out.rule(RuleEv { port: s.port, proto: s.proto.clone(), id, risk: "intrusive".into(), status: "declined".into(), evidence: String::new(), secs: 0.0 });
                    out.tally(c.lane, &c.tally);
                }
            }
        }
    }
}

fn fnv(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

fn finish(c: &mut Ctx, out: &Out, err: Option<String>) {
    let rows = c.store.latest_runs(c.tid);
    let bounties: Vec<(String, String, bool)> = rows.iter().filter(|r| r.status == "finding").map(|r| (format!("{}/{} {}", r.port, r.proto, r.rule_id), r.evidence.clone(), r.started >= c.started)).collect();
    let report = c.loot.join("report.md");
    let _ = std::fs::write(&report, render_dossier(&c.store, c.tid, &c.o.target));
    if out.is_plain() {
        let t = &c.tally;
        println!();
        println!("  {}", ui::steel(&"═".repeat(66)));
        println!(
            "  {} ran {} · bounties {} · intel {} · empty {} · remembered/skipped {} · passed {} · failed {} · tool missing {}",
            ui::gold("SUMMARY"),
            t.ran,
            ui::gold(&t.findings.to_string()),
            t.infos,
            t.negs,
            t.skipped,
            t.declined,
            t.failed,
            t.missing
        );
        if bounties.is_empty() {
            ui::meh("no bounties on this target. clean, or we need the spicy rules.");
        }
        for (w, e, new) in &bounties {
            ui::win(&format!("{} [{}]  {}", ui::bold(w), if *new { "new" } else { "remembered" }, ui::trunc(e, 110)));
        }
        if c.loot.join("manual-commands.txt").exists() {
            ui::info(&format!("unanswered gates saved: {}", c.loot.join("manual-commands.txt").display()));
        }
        ui::info(&format!("dossier: {}", report.display()));
        println!("  {}", ui::gold(ui::pick(&["bounty collected. this is the way.", "target logged. it'll remember this next time. this is the way.", "W hunt. this is the way."])));
        println!();
    }
    out.tally(c.lane, &c.tally);
    out.done(DoneInfo { report: report.display().to_string(), bounties, error: err });
}

pub fn render_dossier(store: &Store, tid: i64, host: &str) -> String {
    let mut out = format!("# Dossier: {}\n\n", host);
    out.push_str("## Services\n\n| port | service | product | version |\n|---|---|---|---|\n");
    for s in store.services_of(tid) {
        if s.state == "open" {
            out.push_str(&format!("| {}/{} | {} | {} | {} |\n", s.port, s.proto, s.name, s.product, s.version));
        }
    }
    let rows = store.latest_runs(tid);
    out.push_str("\n## Bounties (findings)\n\n");
    let mut any = false;
    for r in rows.iter().filter(|r| r.status == "finding") {
        any = true;
        out.push_str(&format!("- **{}/{} {}** — {}\n  - why: {}\n  - evidence: {}\n  - cmd: `{}`\n  - raw: {}\n", r.port, r.proto, r.rule_id, ui::fmt_ts(r.started), r.why, r.evidence, r.cmd, r.output_path));
    }
    if !any {
        out.push_str("none on record\n");
    }
    out.push_str("\n## Everything we tried (why record)\n\n| port | rule | status | when | evidence |\n|---|---|---|---|---|\n");
    for r in &rows {
        out.push_str(&format!("| {}/{} | {} | {} | {} | {} |\n", r.port, r.proto, r.rule_id, r.status, ui::fmt_ts(r.started), r.evidence.replace('|', "/").replace('\n', " ")));
    }
    out
}

/// Before the enumeration phase: offer modern/better tools for what we actually found. One question, not twenty.
fn offer_modern(c: &mut Ctx, out: &Out, svcs: &[Svc]) {
    let mut want: Vec<(&str, &str)> = vec![];
    let canons: Vec<String> = svcs.iter().map(|s| scan::canon(&s.name, &s.tunnel)).collect();
    let has = |k: &str| canons.iter().any(|c| c == k);
    if has("http") || has("https") {
        want.extend([("httpx", "modern web probe"), ("feroxbuster", "fast content discovery"), ("nuclei", "template vuln scanner")]);
    }
    if has("smb") {
        want.extend([("netexec", "modern SMB toolkit"), ("enum4linux-ng", "SMB/RPC enumeration")]);
    }
    if has("ssh") {
        want.push(("ssh-audit", "SSH crypto audit"));
    }
    if c.profile == Profile::Stealth {
        want.retain(|w| !matches!(w.0, "feroxbuster" | "nuclei"));
    }
    let missing: Vec<&(&str, &str)> = want.iter().filter(|w| tools::find(w.0).is_none()).collect();
    if missing.is_empty() {
        return;
    }
    let list = missing.iter().map(|w| w.0).collect::<Vec<_>>().join(", ");
    out.log(Kind::Info, 0, &format!("better gear exists for what we found, not installed: {}", list));
    if !c.o.yes {
        let pick = out.choose(
            &format!("UPGRADE THE ARMORY? · {}", list),
            vec![
                ("Fetch them now".into(), "apt first, then cargo / go / pipx, whichever works.".into()),
                ("Skip, use what's here".into(), "rules with a missing tool will ask one by one instead.".into()),
            ],
        );
        if pick != Some(0) {
            return;
        }
    }
    for (t, _) in missing {
        if out.cancelled() {
            return;
        }
        c.boot.yes = true;
        c.boot.ensure(t, out);
        c.boot.yes = c.o.yes;
    }
}

/// Shared guts for a chase chain's one-off commands: resolve the tool, gate if it's not safe,
/// run it (through a tmux pane when one's available and the step is worth watching live),
/// diagnose-and-retry once on failure, and log a plain verdict. Returns the raw result so the
/// caller can parse/classify it however that chain needs to.
fn run_adhoc(wc: &Ctx, out: &Out, label: &str, risk: &str, why: &str, cmd: &str, timeout: u64, live: bool) -> Option<exec::ExecRes> {
    if out.cancelled() {
        return None;
    }
    let mut argv = exec::shell_split(cmd);
    if argv.is_empty() {
        return None;
    }
    if !argv[0].contains('/') {
        if let Some(p) = tools::find(&argv[0]) {
            argv[0] = p.display().to_string();
        }
    }
    let fixed_cmd = argv.join(" ");
    let approved = match risk {
        "safe" => true,
        "noisy" => wc.o.noisy || out.ask(Ask { kind: AskKind::Noisy, title: label.into(), why: why.into(), cmd: fixed_cmd.clone(), risk: risk.into() }),
        _ => out.ask(Ask { kind: AskKind::Gate, title: label.into(), why: why.into(), cmd: fixed_cmd.clone(), risk: risk.into() }),
    };
    if !approved {
        out.log(Kind::Meh, 1, &format!("{}: declined.", label));
        return None;
    }
    out.log(Kind::Info, 1, &format!("firing {} → {}", label, ui::trunc(&fixed_cmd, 110)));
    let mut res = if live && panes::available() {
        panes::run(&fixed_cmd, label, label, &wc.loot, timeout, out)
    } else {
        exec::run(&argv, timeout, label, out)
    };
    if matches!(res.status, exec::ExecStatus::Cancelled) {
        out.log(Kind::Meh, 1, &format!("{}: cancelled.", label));
        return None;
    }
    let combined = format!("{}{}{}", res.out, if res.err.is_empty() { "" } else { "\n" }, res.err);
    let hard_fail = matches!(res.status, exec::ExecStatus::SpawnFail(_) | exec::ExecStatus::Timeout) || (res.code.is_some() && res.code != Some(0) && combined.trim().is_empty());
    if hard_fail {
        let spawn_err = match &res.status { exec::ExecStatus::SpawnFail(e) => Some(e.clone()), _ => None };
        let timed = matches!(res.status, exec::ExecStatus::Timeout);
        if let Some(fix) = diagnose::diagnose(&argv, &combined, res.code, timed, spawn_err.as_deref()) {
            match fix {
                Fix::Install(tool) => {
                    out.log(Kind::Fix, 1, &format!("diagnosis: `{}` is missing", tool));
                }
                Fix::Run { why, .. } | Fix::Rewrite { why, .. } => out.log(Kind::Fix, 1, &format!("diagnosis: {}", why)),
                Fix::Advice(a) => out.log(Kind::Fix, 1, &format!("diagnosis: {}", a)),
            }
        }
        out.log(Kind::Fail, 1, &format!("{}: didn't come back clean ({:?})", label, res.code));
    }
    res.out = combined;
    Some(res)
}

/// Passive (crt.sh, zero traffic to the target) then active (subfinder/assetfinder, still just
/// public-source lookups — no packets at the target either) subdomain enumeration, then a quick
/// httpx liveness pass over whatever turned up. Runs the moment the first webapp on a real
/// hostname is found, in parallel with everything else, because this never touches the target.
fn chase_subdomain_enum(wc: &mut Ctx, out: &Out, domain: &str) {
    let view = SvcView { port: 0, proto: "chase".into(), canon: "subdomain-enum".into(), product: String::new(), version: String::new() };
    out.active(&view);
    let dir = wc.loot.join("subdomain-enum");
    let _ = std::fs::create_dir_all(&dir);
    let mut all: HashSet<String> = HashSet::new();

    out.rule(RuleEv { port: 0, proto: "chase".into(), id: "crtsh-passive".into(), risk: "safe".into(), status: "running".into(), evidence: String::new(), secs: 0.0 });
    let t0 = ui::now();
    let crtsh_cmd = format!("curl -s --max-time 20 https://crt.sh/?q=%25.{}&output=json", domain);
    if let Some(res) = run_adhoc(wc, out, "crtsh-passive", "safe", "certificate-transparency lookup — public records only, nothing touches the target", &crtsh_cmd, 30, false) {
        for chunk in res.out.split("\"name_value\":\"").skip(1) {
            if let Some(end) = chunk.find('"') {
                for line in chunk[..end].split("\\n") {
                    let l = line.trim().trim_start_matches("*.").to_lowercase();
                    if !l.is_empty() && l.ends_with(&domain.to_lowercase()) {
                        all.insert(l);
                    }
                }
            }
        }
        let status = if all.is_empty() { "negative" } else { "finding" };
        out.rule(RuleEv { port: 0, proto: "chase".into(), id: "crtsh-passive".into(), risk: "safe".into(), status: status.into(), evidence: format!("{} unique name(s)", all.len()), secs: (ui::now() - t0) as f64 });
        out.log(if all.is_empty() { Kind::Neg } else { Kind::Hit }, 1, &format!("crt.sh: {} subdomain name(s) in certificate transparency logs", all.len()));
    } else {
        out.rule(RuleEv { port: 0, proto: "chase".into(), id: "crtsh-passive".into(), risk: "safe".into(), status: "failed".into(), evidence: String::new(), secs: (ui::now() - t0) as f64 });
    }

    let active_tool = if tools::find("subfinder").is_some() || wc_ensure(wc, out, "subfinder") {
        Some(("subfinder", format!("subfinder -silent -d {}", domain)))
    } else if tools::find("assetfinder").is_some() || wc_ensure(wc, out, "assetfinder") {
        Some(("assetfinder", format!("assetfinder --subs-only {}", domain)))
    } else {
        None
    };
    if let Some((name, cmd)) = active_tool {
        out.rule(RuleEv { port: 0, proto: "chase".into(), id: name.into(), risk: "safe".into(), status: "running".into(), evidence: String::new(), secs: 0.0 });
        let t1 = ui::now();
        if let Some(res) = run_adhoc(wc, out, name, "safe", "aggregates public sources (certs, search engines, DNS datasets) — still no packets at the target", &cmd, 120, true) {
            let before = all.len();
            for l in res.out.lines() {
                let l = l.trim().to_lowercase();
                if !l.is_empty() && l.ends_with(&domain.to_lowercase()) {
                    all.insert(l);
                }
            }
            out.rule(RuleEv { port: 0, proto: "chase".into(), id: name.into(), risk: "safe".into(), status: "finding".into(), evidence: format!("+{} new", all.len().saturating_sub(before)), secs: (ui::now() - t1) as f64 });
        }
    } else {
        out.log(Kind::Meh, 1, "no active subdomain tool (subfinder/assetfinder) available, sticking with crt.sh only");
    }

    let list_path = dir.join("subdomains.txt");
    let mut sorted: Vec<&String> = all.iter().collect();
    sorted.sort();
    let _ = std::fs::write(&list_path, sorted.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n"));
    out.log(Kind::Win, 1, &format!("subdomain-enum: {} unique name(s) written to {}", all.len(), list_path.display()));

    // Bookkeeping only: each discovered name gets a target row in this hunt's engagement so it
    // shows up in `beskar show`/`diff`. No authorization is granted and no scan is queued.
    let found: Vec<String> = sorted.iter().map(|s| s.to_string()).collect();
    match record_discovered_hosts(&wc.store, wc.eng, &wc.o.target, &found) {
        Ok(ids) if !ids.is_empty() => out.log(Kind::Info, 1, &format!("recorded {} discovered host(s) as tracked targets in this engagement (seen only, not authorized, not scanned)", ids.len())),
        Ok(_) => {}
        Err(e) => out.log(Kind::Warn, 1, &format!("could not record discovered hosts: {}", e)),
    }

    let mut live_hosts: Vec<String> = vec![];
    if !all.is_empty() && (tools::find("httpx").is_some() || wc_ensure(wc, out, "httpx")) {
        let cmd = format!("httpx -l {} -silent -title -status-code -tech-detect", list_path.display());
        out.rule(RuleEv { port: 0, proto: "chase".into(), id: "httpx-live".into(), risk: "safe".into(), status: "running".into(), evidence: String::new(), secs: 0.0 });
        let t2 = ui::now();
        if let Some(res) = run_adhoc(wc, out, "httpx-live", "safe", "probes each discovered subdomain for a live web server", &cmd, 180, true) {
            let live = res.out.lines().filter(|l| !l.trim().is_empty()).count();
            let _ = std::fs::write(dir.join("live.txt"), &res.out);
            out.rule(RuleEv { port: 0, proto: "chase".into(), id: "httpx-live".into(), risk: "safe".into(), status: if live > 0 { "finding" } else { "negative" }.into(), evidence: format!("{} live host(s)", live), secs: (ui::now() - t2) as f64 });
            out.log(if live > 0 { Kind::Hit } else { Kind::Neg }, 1, &format!("httpx: {} subdomain(s) answering over http(s)", live));
            live_hosts = res.out.lines().filter_map(|l| l.split_whitespace().next()).map(|s| s.to_string()).collect();
        }
    }
    if !live_hosts.is_empty() && (tools::find("gowitness").is_some() || wc_ensure(wc, out, "gowitness")) {
        let shots = dir.join("screenshots");
        let _ = std::fs::create_dir_all(&shots);
        let urls_path = dir.join("live-urls.txt");
        let _ = std::fs::write(&urls_path, live_hosts.join("\n"));
        let cmd = format!("gowitness scan file -f {} --screenshot-path {} --write-db=false", urls_path.display(), shots.display());
        out.rule(RuleEv { port: 0, proto: "chase".into(), id: "gowitness".into(), risk: "safe".into(), status: "running".into(), evidence: String::new(), secs: 0.0 });
        let t3 = ui::now();
        if run_adhoc(wc, out, "gowitness", "safe", "screenshots every live subdomain so you don't have to open each one by hand", &cmd, 180, true).is_some() {
            let n = std::fs::read_dir(&shots).map(|d| d.flatten().count()).unwrap_or(0);
            out.rule(RuleEv { port: 0, proto: "chase".into(), id: "gowitness".into(), risk: "safe".into(), status: if n > 0 { "finding" } else { "negative" }.into(), evidence: format!("{} screenshot(s)", n), secs: (ui::now() - t3) as f64 });
            if n > 0 {
                out.log(Kind::Hit, 1, &format!("gowitness: {} screenshot(s) in {}", n, shots.display()));
            }
        }
    }
    out.service_done(0, "chase");
}

/// Writes one target row per discovered name into `eng`, skipping the literal CLI target (already
/// has its row). Returns the row ids. This creates rows and nothing else: it starts no rule, no
/// probe and no chase, and `authorized_at` stays unset, so a discovered host is never authorized.
pub fn record_discovered_hosts(store: &Store, eng: i64, literal_target: &str, found: &[String]) -> Result<Vec<i64>, String> {
    let mut ids = vec![];
    for h in found.iter().filter(|h| !h.eq_ignore_ascii_case(literal_target)) {
        ids.push(store.target_id(eng, h)?);
    }
    Ok(ids)
}

fn wc_ensure(wc: &Ctx, out: &Out, tool: &str) -> bool {
    // adhoc installer that doesn't need &mut Boot (Boot::ensure needs &mut self; chase functions
    // only hold &Ctx so they can run concurrently with the orchestrator's own borrow of wc).
    // since Boot is per-lane anyway (not shared), a bare tools::install call here is equivalent.
    if tools::find(tool).is_none() {
        let mut updated = false;
        tools::install(tool, &format!("`{}` would help this chase chain", tool), wc.o.yes, &mut updated, out)
    } else {
        true
    }
}

/// Best-effort anonymous/null-session AD collection once SMB enumeration reveals a real domain
/// (not WORKGROUP). This is intrusive — full gate, not just noisy — and is honest in the log
/// about how often a null session yields little without valid creds.
fn chase_bloodhound(wc: &mut Ctx, out: &Out, domain: &str, dc: &str) {
    let view = SvcView { port: 1, proto: "chase".into(), canon: "bloodhound".into(), product: String::new(), version: String::new() };
    out.active(&view);
    let dir = wc.loot.join("bloodhound");
    let _ = std::fs::create_dir_all(&dir);

    let (tool, cmd) = if tools::find("rusthound").is_some() || wc_ensure(wc, out, "rusthound") {
        ("rusthound".to_string(), format!("rusthound -d {} -u '' -p '' -n {} -z -o {}", domain, dc, dir.display()))
    } else if tools::find("bloodhound-python").is_some() || wc_ensure(wc, out, "bloodhound-python") {
        ("bloodhound-python".to_string(), format!("bloodhound-python -u '' -p '' --no-pass -d {} -ns {} -c All --zip -op {}/bh", domain, dc, dir.display()))
    } else {
        out.log(Kind::Meh, 1, "no BloodHound collector available (rusthound / bloodhound-python) and neither could be fetched. skipping.");
        out.service_done(1, "chase");
        return;
    };
    out.rule(RuleEv { port: 1, proto: "chase".into(), id: tool.clone(), risk: "intrusive".into(), status: "queued".into(), evidence: String::new(), secs: 0.0 });
    let why = format!("SMB enumeration found domain `{}`. collect AD objects/ACLs/sessions for BloodHound (anonymous/null bind — often limited without real creds, but worth a shot).", domain);
    let t0 = ui::now();
    let res = run_adhoc(wc, out, &tool, "intrusive", &why, &cmd, 600, true);
    let secs = (ui::now() - t0) as f64;
    match res {
        None => {
            out.rule(RuleEv { port: 1, proto: "chase".into(), id: tool, risk: "intrusive".into(), status: "declined".into(), evidence: String::new(), secs });
        }
        Some(r) => {
            let low = r.out.to_lowercase();
            let got_something = (low.contains("objects") || low.contains("users") || low.contains("computers")) && !low.contains("0 users") && r.code == Some(0);
            if got_something {
                out.rule(RuleEv { port: 1, proto: "chase".into(), id: tool, risk: "intrusive".into(), status: "finding".into(), evidence: format!("collected AD data for `{}`", domain), secs });
                out.log(Kind::Hit, 1, "bloodhound collection produced data. caught in 4k.");
                out.log(Kind::Next, 2, &format!("next: import {}/*.zip into BloodHound CE (upload button in the web UI), or the legacy app + a running neo4j instance", dir.display()));
            } else {
                out.rule(RuleEv { port: 1, proto: "chase".into(), id: tool, risk: "intrusive".into(), status: "negative".into(), evidence: "null session yielded little or nothing".into(), secs });
                out.log(Kind::Neg, 1, "bloodhound: null session came back empty-ish — expected without real creds. re-run with --parallel after you have a foothold account.");
            }
        }
    }
    out.service_done(1, "chase");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh on-disk store in the OS temp dir, never BESKAR_HOME.
    fn temp_store(tag: &str) -> (Store, PathBuf) {
        let p = std::env::temp_dir().join(format!("beskar-engine-test-{}-{}-{}.db", tag, std::process::id(), ui::now()));
        let _ = std::fs::remove_file(&p);
        (Store::open_at(&p).unwrap(), p)
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn discovered_hosts_get_rows_in_the_hunt_engagement() {
        let (st, p) = temp_store("disc");
        let eng = st.create_engagement(Some("hunt")).unwrap();
        let other = st.create_engagement(Some("other")).unwrap();
        let literal = "lab.example";
        st.target_id(eng, literal).unwrap();

        let ids = record_discovered_hosts(&st, eng, literal, &names(&["api.lab.example", "lab.example", "dev.lab.example"])).unwrap();
        // the literal target is skipped here: it already has its row
        assert_eq!(ids.len(), 2);
        assert!(st.find_target(eng, "api.lab.example").is_some());
        assert!(st.find_target(eng, "dev.lab.example").is_some());
        assert!(st.find_target(other, "api.lab.example").is_none(), "discovery must stay inside its engagement");
        assert_eq!(st.engagements().iter().find(|e| e.id == eng).unwrap().targets, 3);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn same_discovered_name_in_two_engagements_does_not_collide() {
        let (st, p) = temp_store("collide");
        let a = st.create_engagement(Some("client-a")).unwrap();
        let b = st.create_engagement(Some("client-b")).unwrap();
        let ia = record_discovered_hosts(&st, a, "lab.example", &names(&["api.lab.example"])).unwrap();
        let ib = record_discovered_hosts(&st, b, "lab.example", &names(&["api.lab.example"])).unwrap();
        assert_eq!(ia.len(), 1);
        assert_eq!(ib.len(), 1);
        assert_ne!(ia[0], ib[0], "same discovered name in two engagements is two rows");
        assert_eq!(st.find_target(a, "api.lab.example"), Some(ia[0]));
        assert_eq!(st.find_target(b, "api.lab.example"), Some(ib[0]));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn creating_a_discovered_row_is_inert() {
        // creating the row starts no scan and records no run, service or fact, and grants no authorization
        let (st, p) = temp_store("inert");
        let eng = st.create_engagement(Some("hunt")).unwrap();
        let before: i64 = st.conn.query_row(
            "SELECT (SELECT COUNT(*) FROM runs)+(SELECT COUNT(*) FROM services)+(SELECT COUNT(*) FROM credentials)+(SELECT COUNT(*) FROM access_levels)+(SELECT COUNT(*) FROM lessons)",
            [],
            |r| r.get(0),
        ).unwrap();

        let ids = record_discovered_hosts(&st, eng, "lab.example", &names(&["api.lab.example", "vpn.lab.example"])).unwrap();
        assert_eq!(ids.len(), 2);

        let after: i64 = st.conn.query_row(
            "SELECT (SELECT COUNT(*) FROM runs)+(SELECT COUNT(*) FROM services)+(SELECT COUNT(*) FROM credentials)+(SELECT COUNT(*) FROM access_levels)+(SELECT COUNT(*) FROM lessons)",
            [],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(before, after, "a target row alone must not add any run, service, fact or lesson");
        for id in &ids {
            assert!(!st.authorized(*id), "a discovered host is seen, not authorized");
            assert!(st.services_of(*id).is_empty());
            assert!(st.latest_runs(*id).is_empty());
        }
        assert_eq!(st.facts(eng).targets.get("api.lab.example"), Some(&false));
        let _ = std::fs::remove_file(p);
    }
}
