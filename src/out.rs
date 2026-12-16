//! One output layer, two faces: plain text (pipes, --plain) and the ratatui interface.
use crate::ui;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};

static CANCEL: AtomicBool = AtomicBool::new(false);

pub fn cancel() {
    CANCEL.store(true, Ordering::SeqCst);
}
pub fn cancelled() -> bool {
    CANCEL.load(Ordering::SeqCst)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Info,
    Win,
    Meh,
    Warn,
    Fail,
    Hit,
    Intel,
    Neg,
    Lesson,
    Note,
    Skip,
    Fix,
    Next,
}

#[derive(Clone, Debug)]
pub struct SvcView {
    pub port: u16,
    pub proto: String,
    pub canon: String,
    pub product: String,
    pub version: String,
}

#[derive(Clone, Debug)]
pub struct RuleEv {
    pub port: u16,
    pub proto: String,
    pub id: String,
    pub risk: String,
    pub status: String, // queued | running | finding | info | negative | failed | timeout | remembered | skipped | declined
    pub evidence: String,
    pub secs: f64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AskKind {
    Gate,
    Noisy,
    Install,
    Fix,
    /// Store-quota prompt (review stale engagements). Only ever raised by the TUI, never the plain path.
    Retention,
    /// Confirm deleting one engagement. TUI only, same as `Retention`.
    RetentionDelete,
}

#[derive(Clone, Debug)]
pub struct Ask {
    pub kind: AskKind,
    pub title: String,
    pub why: String,
    pub cmd: String,
    pub risk: String,
}

#[derive(Default, Clone, Debug)]
pub struct Tally {
    pub ran: usize,
    pub findings: usize,
    pub infos: usize,
    pub negs: usize,
    pub skipped: usize,
    pub declined: usize,
    pub failed: usize,
    pub missing: usize,
}

#[derive(Clone, Debug, Default)]
pub struct DoneInfo {
    pub report: String,
    pub bounties: Vec<(String, String, bool)>, // (where+rule, evidence, is_new)
    pub error: Option<String>,
}

pub enum Ev {
    Phase(String, String, String),
    Log(Kind, u8, String),
    Services(Vec<SvcView>),
    Active(u16, String),
    Rule(RuleEv),
    Run(Option<String>),
    Ask(Ask, Sender<bool>),
    Choose(String, Vec<(String, String)>, Sender<Option<usize>>),
    Tally(usize, Tally),
    ServiceDone(u16, String),
    AddService(SvcView),
    Done(DoneInfo),
}

#[derive(Clone)]
pub enum Out {
    Plain { loot: PathBuf, lane: Option<String> },
    Tui { tx: Sender<Ev> },
}

impl Out {
    pub fn plain(loot: PathBuf) -> Out {
        Out::Plain { loot, lane: None }
    }

    /// A clone of this Out tagged with a lane name, so plain-mode log lines show which
    /// concurrent chain they came from (e.g. "[smb] " prefix). TUI mode ignores the tag;
    /// it routes by port/proto instead, which is already unambiguous.
    pub fn for_lane(&self, name: &str) -> Out {
        match self {
            Out::Plain { loot, .. } => Out::Plain { loot: loot.clone(), lane: Some(name.to_string()) },
            Out::Tui { tx } => Out::Tui { tx: tx.clone() },
        }
    }
    pub fn tui() -> (Out, mpsc::Receiver<Ev>) {
        let (tx, rx) = mpsc::channel();
        (Out::Tui { tx }, rx)
    }

    pub fn cancelled(&self) -> bool {
        cancelled()
    }

    pub fn is_plain(&self) -> bool {
        matches!(self, Out::Plain { .. })
    }

    pub fn set_loot(&mut self, p: PathBuf) {
        if let Out::Plain { loot, .. } = self {
            *loot = p;
        }
    }

    pub fn phase(&self, n: &str, title: &str, sub: &str) {
        match self {
            Out::Plain { .. } => ui::phase(n, title, sub),
            Out::Tui { tx } => {
                let _ = tx.send(Ev::Phase(n.into(), title.into(), sub.into()));
            }
        }
    }

    pub fn log(&self, kind: Kind, depth: u8, text: &str) {
        match self {
            Out::Tui { tx } => {
                let _ = tx.send(Ev::Log(kind, depth, text.to_string()));
            }
            Out::Plain { lane, .. } => {
                let pre = if depth > 0 { format!("  {}   ", ui::gold("┃")) } else { "  ".to_string() };
                let pre = match lane {
                    Some(l) => format!("{}{} ", pre, ui::dim(&format!("[{}]", l))),
                    None => pre,
                };
                let (glyph, body) = match kind {
                    Kind::Info => (ui::steel("›"), text.to_string()),
                    Kind::Win => (ui::gold("◆"), text.to_string()),
                    Kind::Hit => (ui::gold("◆"), ui::gold(text)),
                    Kind::Meh => (ui::dim("·"), ui::dim(text)),
                    Kind::Warn => (ui::orange("⚠"), text.to_string()),
                    Kind::Fail => (ui::red("✗"), ui::red(text)),
                    Kind::Intel => (ui::steel("●"), ui::steel(text)),
                    Kind::Neg => (ui::dim("○"), ui::dim(text)),
                    Kind::Lesson => (ui::orange("↯"), ui::orange(text)),
                    Kind::Note => (ui::orange("✎"), ui::orange(text)),
                    Kind::Skip => (ui::dim("↺"), ui::dim(text)),
                    Kind::Fix => (ui::green("✚"), ui::green(text)),
                    Kind::Next => (ui::steel("➜"), ui::steel(text)),
                };
                println!("{}{} {}", pre, glyph, body);
            }
        }
    }

    pub fn services(&self, v: Vec<SvcView>) {
        if let Out::Tui { tx } = self {
            let _ = tx.send(Ev::Services(v));
        }
    }

    pub fn active(&self, s: &SvcView) {
        match self {
            Out::Tui { tx } => {
                let _ = tx.send(Ev::Active(s.port, s.proto.clone()));
            }
            Out::Plain { .. } => {
                println!();
                println!(
                    "  {} {}/{}  {}  {}",
                    ui::gold("┣━"),
                    ui::bold(&s.port.to_string()),
                    s.proto,
                    ui::steel(&s.canon),
                    ui::dim(&format!("{} {}", s.product, s.version).trim().to_string())
                );
            }
        }
    }

    pub fn rule(&self, r: RuleEv) {
        if let Out::Tui { tx } = self {
            let _ = tx.send(Ev::Rule(r));
        }
    }

    pub fn tally(&self, lane: usize, t: &Tally) {
        if let Out::Tui { tx } = self {
            let _ = tx.send(Ev::Tally(lane, t.clone()));
        }
    }

    /// Mark a service's row as finished (its rule chain is done). Explicit rather than inferred
    /// from Active-switching, because with concurrent lanes more than one service is "active" at once.
    pub fn service_done(&self, port: u16, proto: &str) {
        if let Out::Tui { tx } = self {
            let _ = tx.send(Ev::ServiceDone(port, proto.to_string()));
        }
    }

    /// Append a pseudo-service row for a dynamically spawned chase chain (subdomain-enum,
    /// bloodhound-collect, ...) so it shows up in the services list and gets its own RULES pane.
    pub fn add_service(&self, v: SvcView) {
        match self {
            Out::Tui { tx } => {
                let _ = tx.send(Ev::AddService(v));
            }
            Out::Plain { .. } => {
                // plain mode prints the section header once the chase actually starts, via
                // active() below — nothing to do here, avoids printing the same header twice.
            }
        }
    }

    pub fn run_start(&self, label: &str) {
        if let Out::Tui { tx } = self {
            let _ = tx.send(Ev::Run(Some(label.to_string())));
        }
    }
    pub fn run_end(&self) {
        match self {
            Out::Tui { tx } => {
                let _ = tx.send(Ev::Run(None));
            }
            Out::Plain { .. } => {
                if ui::is_tty() {
                    use std::io::Write;
                    print!("\r\x1b[2K");
                    let _ = std::io::stdout().flush();
                }
            }
        }
    }
    pub fn tick(&self, label: &str, secs: u64, frame: usize) {
        if let Out::Plain { .. } = self {
            if ui::is_tty() {
                use std::io::Write;
                print!("\r\x1b[2K  {} {} {}", ui::gold(ui::spinner_frame(frame)), ui::dim(label), ui::dim(&format!("{}s", secs)));
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Ask the operator. In the TUI this opens a modal and blocks the engine thread until y/n.
    pub fn ask(&self, a: Ask) -> bool {
        if cancelled() {
            return false;
        }
        match self {
            Out::Tui { tx } => {
                let (rtx, rrx) = mpsc::channel();
                if tx.send(Ev::Ask(a, rtx)).is_err() {
                    return false;
                }
                rrx.recv().unwrap_or(false)
            }
            Out::Plain { loot, .. } => {
                let pre = format!("  {}   ", ui::gold("┃"));
                match a.kind {
                    AskKind::Install => {
                        println!("{}{} {}", pre, ui::dim("$"), ui::dim(&a.cmd));
                        ui::ask(&format!("{}?", a.title))
                    }
                    AskKind::Fix => {
                        println!("{}{} {}", pre, ui::green("✚"), ui::green(&a.why));
                        println!("{}  {}", pre, ui::steel(&a.cmd));
                        ui::ask("apply this fix and retry?")
                    }
                    AskKind::Retention | AskKind::RetentionDelete => false,
                    AskKind::Noisy => {
                        println!("{}{} {} {}", pre, ui::orange("◌"), ui::bold(&a.title), ui::dim(&a.why));
                        println!("{}  {}", pre, ui::dim(&a.cmd));
                        if ui::ask("run it?") {
                            true
                        } else {
                            park(loot, &a, &pre);
                            false
                        }
                    }
                    AskKind::Gate => {
                        println!("{}{} {} {}", pre, ui::red("☠"), ui::bold(&a.title), ui::red("MANUAL GATE. this one's spicy."));
                        println!("{}  {}", pre, ui::dim(&format!("why: {}", a.why)));
                        println!("{}  {}", pre, ui::steel(&a.cmd));
                        if ui::ask("fire it?") {
                            true
                        } else {
                            park(loot, &a, &pre);
                            false
                        }
                    }
                }
            }
        }
    }

    /// Pick one of several options. Returns None if the operator backs out or can't answer.
    pub fn choose(&self, title: &str, opts: Vec<(String, String)>) -> Option<usize> {
        if cancelled() {
            return None;
        }
        match self {
            Out::Tui { tx } => {
                let (rtx, rrx) = mpsc::channel();
                if tx.send(Ev::Choose(title.to_string(), opts, rtx)).is_err() {
                    return None;
                }
                rrx.recv().unwrap_or(None)
            }
            Out::Plain { .. } => {
                use std::io::{BufRead, IsTerminal};
                if !std::io::stdin().is_terminal() {
                    return None;
                }
                println!("  {} {}", ui::gold("?"), ui::bold(title));
                for (i, (name, desc)) in opts.iter().enumerate() {
                    println!("    {} {}  {}", ui::gold(&format!("[{}]", i + 1)), ui::bold(name), ui::dim(desc));
                }
                print!("  choose 1-{} (enter = 1): ", opts.len());
                let _ = std::io::stdout().flush();
                let mut line = String::new();
                if std::io::stdin().lock().read_line(&mut line).is_err() {
                    return None;
                }
                let t = line.trim();
                if t.is_empty() {
                    return Some(0);
                }
                t.parse::<usize>().ok().filter(|n| *n >= 1 && *n <= opts.len()).map(|n| n - 1)
            }
        }
    }

    pub fn done(&self, d: DoneInfo) {
        match self {
            Out::Tui { tx } => {
                let _ = tx.send(Ev::Done(d));
            }
            Out::Plain { .. } => {}
        }
    }
}

fn park(loot: &PathBuf, a: &Ask, pre: &str) {
    // only reached when nobody can answer (piped stdin) or the operator said no
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(loot.join("manual-commands.txt")) {
        use std::io::Write;
        let _ = writeln!(f, "# {} — {}\n{}\n", a.title, a.why, a.cmd);
    }
    println!("{}{} {}", pre, ui::dim("⏸"), ui::dim(&format!("{} parked in manual-commands.txt", a.title)));
}
