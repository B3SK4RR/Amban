//! Spawns real, visible terminal panes for the heavier "chase" chains when beskar is itself
//! running inside tmux, so the operator sees a separate pane working rather than just a log line.
//! When there's no tmux to split, callers fall back to running the same command in-process
//! (see engine::run_cmd) — nothing about gating or the fact store changes either way.
use crate::exec::{ExecRes, ExecStatus};
use crate::out::Out;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());
static WARNED: AtomicBool = AtomicBool::new(false);

/// Are we actually inside a tmux session (not just that the binary exists)?
pub fn available() -> bool {
    std::env::var_os("TMUX").is_some() && crate::tools::find("tmux").is_some()
}

fn tmux(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("tmux").args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

/// Run `cmd` inside a freshly split tmux pane, titled `lane`, output teed to `label` under
/// `loot`. Blocks (polling, same cancel/timeout behavior as exec::run) until it finishes.
pub fn run(cmd: &str, lane: &str, label: &str, loot: &Path, timeout_s: u64, out: &Out) -> ExecRes {
    let start = Instant::now();
    let out_path = loot.join(format!("{}.pane.log", label));
    let done_path = loot.join(format!("{}.pane.done", label));
    let _ = std::fs::remove_file(&done_path);
    let wrapped = format!(
        "printf '\\033]2;beskar: {lane}\\007'; echo '--- {lane} ({label}) ---'; {cmd} > >(tee '{outp}') 2>&1; echo $? > '{donep}'; echo; echo '[{lane} finished — this pane stays open]'; exec bash",
        lane = lane.replace('\'', ""),
        label = label,
        cmd = cmd,
        outp = out_path.display(),
        donep = done_path.display(),
    );
    let pane_id = tmux(&["split-window", "-d", "-P", "-F", "#{pane_id}", "-t", &std::env::var("TMUX_PANE").unwrap_or_default(), "bash", "-lc", &wrapped]);
    let Some(pid) = pane_id else {
        if !WARNED.swap(true, Ordering::Relaxed) {
            out.log(crate::out::Kind::Warn, 1, "couldn't split a tmux pane (window too small, or tmux refused). running inline instead.");
        }
        return crate::exec::run(&crate::exec::shell_split(cmd), timeout_s, label, out);
    };
    OPENED.lock().unwrap().push(pid.clone());
    let _ = tmux(&["select-pane", "-t", &pid, "-T", lane]);
    out.log(crate::out::Kind::Info, 1, &format!("→ opened tmux pane {} for `{}` — flip over and watch it live", pid, lane));
    out.run_start(label);
    let mut tick = 0usize;
    let (status, code) = loop {
        if out.cancelled() {
            let _ = tmux(&["send-keys", "-t", &pid, "C-c"]);
            break (ExecStatus::Cancelled, None);
        }
        if let Ok(s) = std::fs::read_to_string(&done_path) {
            let code = s.trim().parse::<i32>().ok();
            break (ExecStatus::Done, code);
        }
        if start.elapsed().as_secs() >= timeout_s {
            let _ = tmux(&["send-keys", "-t", &pid, "C-c"]);
            break (ExecStatus::Timeout, None);
        }
        out.tick(label, start.elapsed().as_secs(), tick);
        tick += 1;
        std::thread::sleep(Duration::from_millis(250));
    };
    out.run_end();
    let combined = std::fs::read_to_string(&out_path).unwrap_or_default();
    ExecRes { status, code, out: combined, err: String::new(), secs: start.elapsed().as_secs_f64() }
}

/// Best-effort: send Ctrl-C to every pane we opened. Called when the hunt is cancelled so a
/// `q` out of beskar doesn't leave orphaned scans running forever in the background.
pub fn stop_all() {
    for pid in OPENED.lock().unwrap().drain(..) {
        let _ = std::process::Command::new("tmux").args(["send-keys", "-t", &pid, "C-c"]).output();
    }
}
