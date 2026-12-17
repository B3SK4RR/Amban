//! Boot self-heal: "check on every boot if we have the newest updates from each tool; if not
//! download them; if they fail, find out why and retry with a fix; last resort clone the direct
//! repo/tool; if they fail again skip and use old" - the user's exact spec.
//!
//! Non-blocking by design (see `maybe_background_heal`): the cadence check itself (file stat +
//! maybe a JSON parse) is the only thing that ever runs on the hot path of a normal `beskar
//! <target>` invocation, and it's sub-millisecond. The actual heal pass - which touches the
//! network per tool - only ever runs: (a) explicitly via `beskar doctor --heal`, synchronously,
//! because the user asked and is watching; or (b) in a detached background thread, spawned and
//! immediately forgotten, when the cadence interval has elapsed. Either way a hunt never waits on
//! it. The background thread additionally carries its own hard wall-clock deadline (`BUDGET_SECS`)
//! so it can't run forever even off the critical path - it just stops early and logs that it did.
use crate::diagnose::{self, Fix};
use crate::exec;
use crate::out::{Kind, Out};
use crate::tools::{self, ToolDef, WBIRD_BINS};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Default cadence: a full version-update pass runs at most once per this many seconds.
/// Missing-tool presence is still checked every call (cheap: `locate_bin`, no network) but
/// updating/installing only happens this often, or when `--heal` forces it.
pub const DEFAULT_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Hard wall-clock budget for one heal pass. Checked between tools (and between the extra DB
/// refreshers), never mid-command - a single stuck external command is still bounded by its own
/// `exec::run` timeout below, this is the belt-and-suspenders outer limit on the whole pass.
const BUDGET_SECS: u64 = 180;

// ---------------------------------------------------------------------------------------------
// cadence state
// ---------------------------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct HealState {
    last_heal: u64,
}

fn state_path() -> PathBuf {
    tools::data_dir().join("heal_state.json")
}

fn read_state() -> HealState {
    std::fs::read_to_string(state_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_state(st: &HealState) {
    let path = state_path();
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if let Ok(s) = serde_json::to_string(st) {
        let _ = std::fs::write(path, s);
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Pure so cadence logic is unit-testable without touching the real data dir.
fn due(last_heal: u64, now: u64, interval_secs: u64) -> bool {
    now.saturating_sub(last_heal) >= interval_secs
}

/// Is a full pass due right now, per the on-disk `last_heal` timestamp? Cheap: one file read.
pub fn is_due(interval_secs: u64) -> bool {
    due(read_state().last_heal, now_secs(), interval_secs)
}

fn mark_healed() {
    write_state(&HealState { last_heal: now_secs() });
}

// ---------------------------------------------------------------------------------------------
// decision table: present/missing/outdated -> action
// ---------------------------------------------------------------------------------------------

#[allow(dead_code)] // part of the documented decision table (see `decide`); exercised by tests
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolState {
    Missing,
    Outdated,
    Current,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Noop,
    Install,
    Update,
}

/// The whole decision table the mission describes in one place, independent of how a tool's
/// state was determined - kept pure and public so it's trivially unit-tested. `heal_one` inlines
/// the same three-way branch against live state (`tools::find` / update-command presence) rather
/// than calling this directly, since its branches need real values (install vs. update command)
/// attached; this stays as the single source of truth for the shape of that decision.
#[allow(dead_code)]
pub fn decide(state: ToolState) -> Action {
    match state {
        ToolState::Missing => Action::Install,
        ToolState::Outdated => Action::Update,
        ToolState::Current => Action::Noop,
    }
}

// ---------------------------------------------------------------------------------------------
// mockable command execution, so tests never touch the network
// ---------------------------------------------------------------------------------------------

/// One command outcome, trimmed to what the decision logic needs. `Executor` is the seam tests
/// hook into: `RealExecutor` shells out via `exec::run` (and logs to the install log); tests
/// supply a scripted `Executor` that returns canned outcomes and records what was asked of it,
/// so the failure -> diagnose -> retry -> git-fallback -> skip ordering is provable with zero
/// real installs or network calls.
pub struct CmdOutcome {
    pub ok: bool,
    pub out: String,
    pub err: String,
    pub code: Option<i32>,
    pub timed_out: bool,
    pub spawn_err: Option<String>,
}

impl CmdOutcome {
    #[allow(dead_code)] // used by the test mock executor
    pub fn success() -> Self {
        CmdOutcome { ok: true, out: String::new(), err: String::new(), code: Some(0), timed_out: false, spawn_err: None }
    }
    pub fn failed(err: &str) -> Self {
        CmdOutcome { ok: false, out: String::new(), err: err.to_string(), code: Some(1), timed_out: false, spawn_err: None }
    }
}

pub trait Executor {
    /// Run `argv` (argv[0] is the program), time-boxed to `timeout_s`, labeled `label` for logs.
    fn run(&mut self, argv: &[String], timeout_s: u64, label: &str) -> CmdOutcome;
}

/// The production executor: shells out for real via `exec::run`, time-boxed, and appends one
/// line to the install log per attempt (reusing the same log the normal install path writes to,
/// so `beskar doctor --log` shows heal activity too).
pub struct RealExecutor<'a> {
    pub out: &'a Out,
}

impl<'a> Executor for RealExecutor<'a> {
    fn run(&mut self, argv: &[String], timeout_s: u64, label: &str) -> CmdOutcome {
        if argv.is_empty() {
            return CmdOutcome::failed("empty command");
        }
        let res = exec::run(argv, timeout_s, label, self.out);
        tools::forget();
        match res.status {
            exec::ExecStatus::Done if res.code == Some(0) => CmdOutcome { ok: true, out: res.out, err: res.err, code: res.code, timed_out: false, spawn_err: None },
            exec::ExecStatus::Done => CmdOutcome { ok: false, out: res.out, err: res.err, code: res.code, timed_out: false, spawn_err: None },
            exec::ExecStatus::Timeout => CmdOutcome { ok: false, out: res.out, err: res.err, code: res.code, timed_out: true, spawn_err: None },
            exec::ExecStatus::Cancelled => CmdOutcome { ok: false, out: res.out, err: res.err, code: res.code, timed_out: false, spawn_err: None },
            exec::ExecStatus::SpawnFail(e) => CmdOutcome { ok: false, out: res.out, err: res.err, code: None, timed_out: false, spawn_err: Some(e) },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// the failure -> diagnose -> retry -> git-fallback -> skip chain, one tool/one command at a time
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepResult {
    /// worked on the first try
    SucceededDirect,
    /// first try failed, diagnosed, retried with a fix, that worked
    SucceededAfterRetry,
    /// everything above failed, fell through to the git clone+build route, that worked
    SucceededViaGitFallback,
    /// every route failed - keep whatever was already there (or stay absent) and move on
    Skipped,
}

/// One attempt of the full chain for a single command: try it; on failure, diagnose and retry
/// once with the suggested fix; on failure again, try `git_fallback` if one is given; otherwise
/// skip. Never panics, never blocks longer than the sum of the time-boxed commands it runs.
/// `argv`/`label` describe the primary command (install or update); `git_fallback` is the
/// last-resort git-clone+build `Method`'s argv/label, when the tool has one.
pub fn run_chain<E: Executor>(
    exec: &mut E,
    tool: &str,
    argv: &[String],
    label: &str,
    timeout_s: u64,
    git_fallback: Option<(&[String], &str)>,
    out: &Out,
) -> StepResult {
    let primary = exec.run(argv, timeout_s, label);
    if primary.ok {
        log_heal(tool, label, &argv.join(" "), primary.code, "success", &tail(&primary.err));
        return StepResult::SucceededDirect;
    }
    log_heal(tool, label, &argv.join(" "), primary.code, outcome_str(&primary), &tail(&primary.err));
    out.log(Kind::Warn, 2, &format!("self-heal: `{}` via {} failed, diagnosing...", tool, label));

    // diagnose + retry once with the suggested fix
    let combined = format!("{}{}", primary.out, primary.err);
    if let Some(fix) = diagnose::diagnose(argv, &combined, primary.code, primary.timed_out, primary.spawn_err.as_deref()) {
        match fix {
            Fix::Run { why, cmd } => {
                out.log(Kind::Fix, 2, &format!("self-heal: {} — running fix then retrying", why));
                let fix_argv = exec::shell_split(&cmd);
                let fix_res = exec.run(&fix_argv, timeout_s, "self-heal fix");
                log_heal(tool, "self-heal fix", &cmd, fix_res.code, outcome_str(&fix_res), &tail(&fix_res.err));
                let retry = exec.run(argv, timeout_s, label);
                if retry.ok {
                    log_heal(tool, label, &argv.join(" "), retry.code, "success", &tail(&retry.err));
                    return StepResult::SucceededAfterRetry;
                }
                log_heal(tool, label, &argv.join(" "), retry.code, outcome_str(&retry), &tail(&retry.err));
            }
            Fix::Rewrite { why, cmd } => {
                out.log(Kind::Fix, 2, &format!("self-heal: {} — retrying with the rewritten command", why));
                let new_argv = exec::shell_split(&cmd);
                let retry = exec.run(&new_argv, timeout_s, label);
                if retry.ok {
                    log_heal(tool, label, &cmd, retry.code, "success", &tail(&retry.err));
                    return StepResult::SucceededAfterRetry;
                }
                log_heal(tool, label, &cmd, retry.code, outcome_str(&retry), &tail(&retry.err));
            }
            Fix::Install(missing) => {
                out.log(Kind::Meh, 2, &format!("self-heal: `{}` is blocked on missing `{}` - no automated fetch mid-retry, falling through", tool, missing));
            }
            Fix::Advice(why) => {
                out.log(Kind::Meh, 2, &format!("self-heal: `{}` — {}", tool, why));
            }
        }
    } else {
        out.log(Kind::Meh, 2, &format!("self-heal: `{}` failed with no recognized pattern to fix", tool));
    }

    // last resort: git clone+build
    if let Some((gargv, glabel)) = git_fallback {
        out.log(Kind::Info, 2, &format!("self-heal: `{}` — last resort, git clone+build", tool));
        let gres = exec.run(gargv, timeout_s.max(300), glabel);
        if gres.ok {
            log_heal(tool, glabel, &gargv.join(" "), gres.code, "success", &tail(&gres.err));
            return StepResult::SucceededViaGitFallback;
        }
        log_heal(tool, glabel, &gargv.join(" "), gres.code, outcome_str(&gres), &tail(&gres.err));
    }

    out.log(Kind::Skip, 2, &format!("self-heal: `{}` — every route failed, skipped, using old/absent state", tool));
    log_heal(tool, "-", "-", None, "skipped_using_old", "");
    StepResult::Skipped
}

fn outcome_str(c: &CmdOutcome) -> &'static str {
    if c.timed_out {
        "timeout"
    } else if c.spawn_err.is_some() {
        "spawn_error"
    } else {
        "failed"
    }
}

fn tail(s: &str) -> String {
    s.lines().rev().filter(|l| !l.trim().is_empty()).take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
}

fn log_heal(tool: &str, method: &str, cmd: &str, code: Option<i32>, outcome: &str, stderr_tail: &str) {
    tools::log_heal_attempt(tool, method, cmd, code, outcome, stderr_tail);
}

// ---------------------------------------------------------------------------------------------
// per-tool update command selection (cargo/go/pipx via refresh, apt via --only-upgrade, git via pull)
// ---------------------------------------------------------------------------------------------

/// Build the primary update command for an already-installed tool, preferring the same manager
/// `tools::methods_for` would install it with: cargo/go/pipx re-resolve "latest" and no-op when
/// already current (cheap either way); apt gets an explicit `--only-upgrade` so it never tries to
/// install a package that isn't there; git-built tools get a fast-forward pull + rebuild.
fn update_command(d: &ToolDef) -> Option<(Vec<String>, String)> {
    if !d.cargo.is_empty() && tools::find("cargo").is_some() {
        let bin = tools::find("cargo").map(|p| p.display().to_string()).unwrap_or_else(|| "cargo".into());
        return Some((vec![bin, "install".into(), d.cargo.to_string()], format!("cargo install {} (update check)", d.cargo)));
    }
    if !d.go.is_empty() && tools::find("go").is_some() {
        let bin = tools::find("go").map(|p| p.display().to_string()).unwrap_or_else(|| "go".into());
        return Some((vec![bin, "install".into(), d.go.to_string()], format!("go install {} (update check)", d.go)));
    }
    if !d.pipx.is_empty() && tools::find("pipx").is_some() {
        let bin = tools::find("pipx").map(|p| p.display().to_string()).unwrap_or_else(|| "pipx".into());
        return Some((vec![bin, "upgrade".into(), d.pipx.to_string()], format!("pipx upgrade {}", d.pipx)));
    }
    if !d.apt.is_empty() && tools::find("apt-get").is_some() {
        let root = crate::scan::is_root();
        let mut argv: Vec<String> = if root { vec![] } else { vec!["sudo".into(), "-n".into()] };
        argv.extend(["apt-get", "install", "--only-upgrade", "-y", "-qq", d.apt].iter().map(|s| s.to_string()));
        return Some((argv, format!("apt-get install --only-upgrade {}", d.apt)));
    }
    if !d.git.is_empty() {
        let dir = tools::git_src_dir(d.name);
        if dir.join(".git").is_dir() {
            let script = format!("set -e; git -C {} pull --ff-only --depth 1", sh(&dir));
            return Some((vec!["sh".into(), "-c".into(), script], format!("git pull (update check) for {}", d.name)));
        }
    }
    None
}

fn sh(p: &std::path::Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', "'\\''"))
}

fn git_fallback_method(d: &ToolDef) -> Option<(Vec<String>, String)> {
    tools::methods_for(d.name).into_iter().find(|m| m.label.starts_with("git clone+build")).map(|m| (m.argv, m.label))
}

// ---------------------------------------------------------------------------------------------
// the full pass
// ---------------------------------------------------------------------------------------------

/// Every tool self-heal cares about: the full recon catalog plus anything wbird needs that
/// isn't already a catalog entry (there shouldn't be any - `WBIRD_BINS` is covered by catalog
/// checks in `wbird_coverage` - but this stays defensive rather than assuming it).
fn heal_targets() -> Vec<&'static ToolDef> {
    let mut v: Vec<&'static ToolDef> = tools::CATALOG.iter().collect();
    for wb in WBIRD_BINS {
        if let Some(d) = tools::def_for(wb.bin) {
            if !v.iter().any(|x| x.name == d.name) {
                v.push(d);
            }
        }
    }
    v
}

/// The full heal pass: for every tool in `heal_targets()`, missing -> install (full method
/// chain), present -> try an update and run the failure/diagnose/retry/fallback/skip chain on
/// failure. Time-boxed overall by `BUDGET_SECS` - checked between tools, so one stuck tool can't
/// eat the whole budget (each command underneath is separately time-boxed too) but a long tail of
/// slow-but-working tools can still cause an early, logged stop rather than a hang.
pub fn self_heal(out: &Out, yes: bool) {
    let start = Instant::now();
    out.log(Kind::Info, 1, "self-heal: starting boot update pass");
    let mut apt_updated = false;
    let mut did = 0usize;
    let mut skipped_budget = false;
    for d in heal_targets() {
        if start.elapsed().as_secs() >= BUDGET_SECS {
            skipped_budget = true;
            break;
        }
        heal_one(d, out, yes, &mut apt_updated);
        did += 1;
    }
    if skipped_budget {
        out.log(Kind::Warn, 1, &format!("self-heal: hit its {}s time box after {} tool(s), stopping early for this pass", BUDGET_SECS, did));
    }
    refresh_dbs(out, start);
    mark_healed();
    out.log(Kind::Win, 1, "self-heal: pass complete");
}

fn heal_one(d: &ToolDef, out: &Out, yes: bool, apt_updated: &mut bool) {
    if tools::find(d.name).is_none() {
        if tools::methods_for(d.name).is_empty() {
            return; // no route at all (e.g. shellforge) - nothing to try, nothing to log twice
        }
        // missing: full existing method chain already tries apt -> cargo -> go -> pipx -> git in
        // order and logs each attempt; that IS the install-side "diagnose via next method" path.
        tools::install(d.name, "self-heal: missing tool", yes, apt_updated, out);
        return;
    }
    let Some((argv, label)) = update_command(d) else { return };
    let mut rx = RealExecutor { out };
    let fallback = git_fallback_method(d);
    let fb_ref = fallback.as_ref().map(|(a, l)| (a.as_slice(), l.as_str()));
    run_chain(&mut rx, d.name, &argv, &label, 120, fb_ref, out);
}

/// `searchsploit -u` and `nuclei -update-templates`: best-effort, logged, time-boxed, so the
/// local exploit-db / nuclei-template mirrors stay fresh as part of the same pass. Neither is
/// fatal if it fails or isn't installed - they're DB refreshes, not required tools.
fn refresh_dbs(out: &Out, pass_start: Instant) {
    if pass_start.elapsed().as_secs() >= BUDGET_SECS {
        return;
    }
    if let Some(p) = tools::find("searchsploit") {
        let argv = vec![p.display().to_string(), "-u".to_string()];
        let mut rx = RealExecutor { out };
        let res = rx.run(&argv, 60, "searchsploit -u (db refresh)");
        log_heal("searchsploit-db", "searchsploit -u", &argv.join(" "), res.code, if res.ok { "success" } else { "failed" }, &tail(&res.err));
    }
    if pass_start.elapsed().as_secs() >= BUDGET_SECS {
        return;
    }
    if let Some(p) = tools::find("nuclei") {
        let argv = vec![p.display().to_string(), "-update-templates".to_string()];
        let mut rx = RealExecutor { out };
        let res = rx.run(&argv, 60, "nuclei -update-templates (db refresh)");
        log_heal("nuclei-templates", "nuclei -update-templates", &argv.join(" "), res.code, if res.ok { "success" } else { "failed" }, &tail(&res.err));
    }
}

/// Entry point for normal startup: spawn-and-forget. Returns immediately. The cadence check
/// (`is_due`) is one file read and happens on the calling thread since it's sub-millisecond; the
/// actual pass (network, installs) happens on a detached background thread so a hunt never waits
/// on it, and that thread carries its own `BUDGET_SECS` hard stop regardless.
pub fn maybe_background_heal() {
    if !is_due(DEFAULT_INTERVAL_SECS) {
        return;
    }
    std::thread::spawn(|| {
        // A background pass never has a terminal to ask through and must never surprise the user
        // with install prompts while they're mid-hunt looking at the TUI, so it runs fully
        // unattended (`yes = true`) and writes only to the install/heal log, not the screen.
        let out = Out::plain(PathBuf::new());
        self_heal(&out, true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    // --- cadence ---------------------------------------------------------------------------

    #[test]
    fn cadence_not_due_right_after_a_heal() {
        assert!(!due(1000, 1000 + 60, 24 * 60 * 60), "60s after a heal, a 24h cadence must not be due");
    }

    #[test]
    fn cadence_due_once_interval_elapses() {
        assert!(due(1000, 1000 + 24 * 60 * 60, 24 * 60 * 60), "exactly at the interval boundary, it should be due");
        assert!(due(1000, 1000 + 999_999, 24 * 60 * 60), "well past the interval, it should be due");
    }

    #[test]
    fn cadence_due_when_never_healed() {
        assert!(due(0, 1_700_000_000, DEFAULT_INTERVAL_SECS));
    }

    // --- decision table ----------------------------------------------------------------------

    #[test]
    fn decision_table_matches_spec() {
        assert_eq!(decide(ToolState::Missing), Action::Install);
        assert_eq!(decide(ToolState::Outdated), Action::Update);
        assert_eq!(decide(ToolState::Current), Action::Noop);
    }

    // --- mock executor for the failure/retry/fallback chain --------------------------------

    enum Script {
        Ok,
        Fail(&'static str),
    }

    struct MockExec {
        scripted: VecDeque<Script>,
        pub calls: Vec<String>,
    }

    impl MockExec {
        fn new(scripted: Vec<Script>) -> Self {
            MockExec { scripted: scripted.into(), calls: vec![] }
        }
    }

    impl Executor for MockExec {
        fn run(&mut self, argv: &[String], _timeout_s: u64, label: &str) -> CmdOutcome {
            self.calls.push(format!("{}::{}", label, argv.join(" ")));
            match self.scripted.pop_front() {
                Some(Script::Ok) => CmdOutcome::success(),
                Some(Script::Fail(e)) => CmdOutcome::failed(e),
                None => CmdOutcome::failed("mock exhausted"),
            }
        }
    }

    fn out_for_tests() -> Out {
        Out::plain(PathBuf::new())
    }

    #[test]
    fn chain_succeeds_direct_when_first_try_works() {
        let mut m = MockExec::new(vec![Script::Ok]);
        let out = out_for_tests();
        let argv = vec!["true".to_string()];
        let r = run_chain(&mut m, "demo", &argv, "demo update", 5, None, &out);
        assert_eq!(r, StepResult::SucceededDirect);
        assert_eq!(m.calls.len(), 1, "must not call anything else once the primary succeeds");
    }

    #[test]
    fn chain_retries_with_diagnosed_fix_on_module_not_found() {
        // ModuleNotFoundError triggers diagnose::Fix::Run (pip install), which must be run
        // before the primary is retried - and the retry succeeding ends the chain there,
        // without ever touching the git fallback.
        let mut m = MockExec::new(vec![
            Script::Fail("Traceback...\nModuleNotFoundError: No module named 'requests'"),
            Script::Ok, // the pip install fix command
            Script::Ok, // the retried primary command
        ]);
        let out = out_for_tests();
        let argv = vec!["some-py-tool".to_string()];
        let fallback = (vec!["git-fallback".to_string()], "git clone+build demo".to_string());
        let r = run_chain(&mut m, "demo", &argv, "demo update", 5, Some((fallback.0.as_slice(), fallback.1.as_str())), &out);
        assert_eq!(r, StepResult::SucceededAfterRetry);
        assert_eq!(m.calls.len(), 3);
        assert!(m.calls[1].contains("pip install"), "fix command should run before the retry: {:?}", m.calls);
        assert!(!m.calls.iter().any(|c| c.contains("git-fallback")), "must not reach the git fallback once the retry succeeds");
    }

    #[test]
    fn chain_falls_through_to_git_fallback_when_retry_also_fails() {
        let mut m = MockExec::new(vec![
            Script::Fail("ModuleNotFoundError: No module named 'requests'"),
            Script::Fail("pip install also failed, no network"), // the fix command fails
            Script::Fail("still no module"),                     // retry of the primary fails too
            Script::Ok,                                          // last resort: git clone+build
        ]);
        let out = out_for_tests();
        let argv = vec!["some-py-tool".to_string()];
        let fallback = (vec!["git-fallback".to_string()], "git clone+build demo".to_string());
        let r = run_chain(&mut m, "demo", &argv, "demo update", 5, Some((fallback.0.as_slice(), fallback.1.as_str())), &out);
        assert_eq!(r, StepResult::SucceededViaGitFallback);
        assert_eq!(m.calls.len(), 4);
        assert!(m.calls[3].contains("git-fallback"), "the 4th call must be the git fallback: {:?}", m.calls);
    }

    #[test]
    fn chain_skips_when_even_git_fallback_fails() {
        let mut m = MockExec::new(vec![
            Script::Fail("connection refused"), // no recognized fix -> Advice, no retry possible
            Script::Fail("git clone also failed: no route to host"),
        ]);
        let out = out_for_tests();
        let argv = vec!["some-tool".to_string()];
        let fallback = (vec!["git-fallback".to_string()], "git clone+build demo".to_string());
        let r = run_chain(&mut m, "demo", &argv, "demo update", 5, Some((fallback.0.as_slice(), fallback.1.as_str())), &out);
        assert_eq!(r, StepResult::Skipped);
        assert_eq!(m.calls.len(), 2, "advice-only diagnosis must not retry the primary, only fall through to the git fallback");
    }

    #[test]
    fn chain_skips_without_fallback_when_none_configured() {
        let mut m = MockExec::new(vec![Script::Fail("connection refused")]);
        let out = out_for_tests();
        let argv = vec!["some-tool".to_string()];
        let r = run_chain(&mut m, "demo", &argv, "demo update", 5, None, &out);
        assert_eq!(r, StepResult::Skipped);
        assert_eq!(m.calls.len(), 1, "with no fallback configured, there is nothing left to call after the first failure");
    }

    #[test]
    fn chain_rewrite_fix_retries_with_the_rewritten_command_not_the_original() {
        // "ssl certificate verify failed" against curl triggers Fix::Rewrite (add -k), which
        // must be what gets retried, not the original argv.
        let mut m = MockExec::new(vec![Script::Fail("curl: SSL certificate problem: self signed certificate"), Script::Ok]);
        let out = out_for_tests();
        let argv = vec!["curl".to_string(), "https://example.test".to_string()];
        let r = run_chain(&mut m, "curl", &argv, "curl update", 5, None, &out);
        assert_eq!(r, StepResult::SucceededAfterRetry);
        assert_eq!(m.calls.len(), 2);
        assert!(m.calls[1].contains("-k"), "retry must use the rewritten (-k) command: {:?}", m.calls);
    }

    // --- heal targets sanity -----------------------------------------------------------------

    #[test]
    fn heal_targets_cover_every_wbird_bin() {
        let targets = heal_targets();
        for wb in WBIRD_BINS {
            let d = tools::def_for(wb.bin).expect("every wbird bin must resolve to a catalog entry");
            assert!(targets.iter().any(|t| t.name == d.name), "heal_targets must include `{}` (backs wbird's `{}`)", d.name, wb.bin);
        }
    }
}
