use crate::engagement;
use crate::out::*;
use crate::store::{EngagementRow, Store};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, LineGauge, List, ListItem, ListState, Paragraph, Row, Table, Wrap};
use ratatui::Frame;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

const STEEL: Color = Color::Indexed(110);
const GOLD: Color = Color::Indexed(179);
const EMBER: Color = Color::Indexed(172);
const RED: Color = Color::Indexed(167);
const GREEN: Color = Color::Indexed(78);
const ORANGE: Color = Color::Indexed(208);
const DIM: Color = Color::Indexed(244);
const DARK: Color = Color::Indexed(238);

const ART: [&str; 6] = [
    "██████╗ ███████╗███████╗██╗  ██╗ █████╗ ██████╗ ",
    "██╔══██╗██╔════╝██╔════╝██║ ██╔╝██╔══██╗██╔══██╗",
    "██████╔╝█████╗  ███████╗█████╔╝ ███████║██████╔╝",
    "██╔══██╗██╔══╝  ╚════██║██╔═██╗ ██╔══██║██╔══██╗",
    "██████╔╝███████╗███████║██║  ██╗██║  ██║██║  ██║",
    "╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝",
];
const SHADES: [u8; 6] = [244, 247, 250, 110, 179, 172];
const SPIN: [&str; 8] = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"];

struct SvcState {
    view: SvcView,
    rules: Vec<RuleEv>,
    done: bool,
}

/// Which wbird question is currently up as an in-TUI popup, shown the instant the hunt reports
/// done rather than waiting for the operator to quit first (see the done-detection block in
/// `run`). `AskFetch` covers "wbird isn't installed, fetch it?"; `AskContinue` covers "wbird's
/// already here, continue in it?" - both resolve to a single [Y]/[N] in this popup, with the
/// actual fetch/launch happening after the TUI tears itself down (see `run`'s tail).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WbirdOffer {
    AskFetch,
    AskContinue,
}

/// The store-quota popup, raised once a hunt is done and beskar.db is past 75% of its quota.
/// `Offer` asks whether to review; `Pick(i)` lists the stale engagements (index into
/// `App::retention_stale`); `Confirm(i)` asks about deleting that one. Nothing is removed except
/// on a `Confirm` answered with Y.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RetentionStep {
    Offer,
    Pick(usize),
    Confirm(usize),
}

struct App {
    target: String,
    started: Instant,
    phase: u8,
    phase_title: String,
    phase_sub: String,
    services: Vec<SvcState>,
    sel: usize,
    follow: bool,
    active: Option<usize>,
    log: Vec<(Kind, u8, String)>,
    log_back: usize,
    bounties: Vec<(String, String, bool)>,
    running: Option<(String, Instant)>,
    tally: Tally,
    lane_tallies: std::collections::HashMap<usize, Tally>,
    ask: Option<(Ask, Sender<bool>)>,
    choose: Option<(String, Vec<(String, String)>, usize, Sender<Option<usize>>)>,
    auto_noisy: bool,
    done: Option<DoneInfo>,
    quitting: Option<Instant>,
    frame: usize,
    bounty_flash_until: usize,
    wbird_offer: Option<WbirdOffer>,
    wbird_offered: bool,
    /// The engagement this hunt wrote to; handed to wbird as `--engagement <id>`.
    engagement_id: i64,
    retention_checked: bool,
    retention: Option<RetentionStep>,
    retention_stale: Vec<EngagementRow>,
    retention_note: String,
}

impl App {
    fn new(target: &str, engagement_id: i64) -> App {
        App {
            target: target.to_string(),
            started: Instant::now(),
            phase: 0,
            phase_title: "WARMING UP".into(),
            phase_sub: "armor on, scanners hot".into(),
            services: vec![],
            sel: 0,
            follow: true,
            active: None,
            log: vec![],
            log_back: 0,
            bounties: vec![],
            running: None,
            tally: Tally::default(),
            lane_tallies: std::collections::HashMap::new(),
            ask: None,
            choose: None,
            auto_noisy: false,
            done: None,
            quitting: None,
            frame: 0,
            bounty_flash_until: 0,
            wbird_offer: None,
            wbird_offered: false,
            engagement_id,
            retention_checked: false,
            retention: None,
            retention_stale: vec![],
            retention_note: String::new(),
        }
    }

    fn apply(&mut self, ev: Ev) {
        match ev {
            Ev::Phase(n, t, sub) => {
                self.phase = match n.as_str() {
                    "I" => 1,
                    "II" => 2,
                    _ => 3,
                };
                self.phase_title = t;
                self.phase_sub = sub;
            }
            Ev::Log(k, d, t) => {
                self.log.push((k, d, t));
                if self.log.len() > 3000 {
                    self.log.drain(0..500);
                }
            }
            Ev::Services(v) => {
                self.services = v.into_iter().map(|view| SvcState { view, rules: vec![], done: false }).collect();
                self.sel = 0;
            }
            Ev::Active(port, proto) => {
                if let Some(i) = self.services.iter().position(|s| s.view.port == port && s.view.proto == proto) {
                    self.active = Some(i);
                    if self.follow {
                        self.sel = i;
                    }
                }
            }
            Ev::ServiceDone(port, proto) => {
                if let Some(s) = self.services.iter_mut().find(|s| s.view.port == port && s.view.proto == proto) {
                    s.done = true;
                }
            }
            Ev::AddService(v) => {
                self.services.push(SvcState { view: v, rules: vec![], done: false });
            }
            Ev::Rule(r) => {
                if let Some(s) = self.services.iter_mut().find(|s| s.view.port == r.port && s.view.proto == r.proto) {
                    if let Some(slot) = s.rules.iter_mut().find(|x| x.id == r.id) {
                        *slot = r.clone();
                    } else {
                        s.rules.push(r.clone());
                    }
                }
                if r.status == "finding" || r.status == "remembered*" {
                    let key = format!("{}/{} {}", r.port, r.proto, r.id);
                    let new = r.status == "finding";
                    if let Some(b) = self.bounties.iter_mut().find(|b| b.0 == key) {
                        b.1 = r.evidence.clone();
                        b.2 = new;
                    } else {
                        self.bounties.push((key, r.evidence.clone(), new));
                        self.bounty_flash_until = self.frame + 10;
                    }
                }
            }
            Ev::Run(l) => self.running = l.map(|l| (l, Instant::now())),
            Ev::Ask(a, tx) => {
                if a.kind == AskKind::Noisy && self.auto_noisy {
                    let _ = tx.send(true);
                } else if self.quitting.is_some() {
                    let _ = tx.send(false);
                } else {
                    self.ask = Some((a, tx));
                }
            }
            Ev::Choose(title, opts, tx) => {
                if self.quitting.is_some() {
                    let _ = tx.send(None);
                } else {
                    self.choose = Some((title, opts, 0, tx));
                }
            }
            Ev::Tally(lane, t) => {
                self.lane_tallies.insert(lane, t);
                self.tally = self.lane_tallies.values().fold(Tally::default(), |mut a, b| {
                    a.ran += b.ran;
                    a.findings += b.findings;
                    a.infos += b.infos;
                    a.negs += b.negs;
                    a.skipped += b.skipped;
                    a.declined += b.declined;
                    a.failed += b.failed;
                    a.missing += b.missing;
                    a
                });
            }
            Ev::Done(d) => {
                if let Some(prev) = self.active {
                    if let Some(s) = self.services.get_mut(prev) {
                        s.done = true;
                    }
                }
                self.phase = 4;
                self.running = None;
                if d.error.is_none() && self.quitting.is_none() {
                    self.phase_title = "BOUNTY COLLECTED".into();
                    self.phase_sub = "this is the way. press q to leave".into();
                } else if self.quitting.is_some() {
                    self.phase_title = "STANDING DOWN".into();
                    self.phase_sub = "hunt cancelled, everything so far is saved".into();
                } else {
                    self.phase_title = "HUNT FAILED".into();
                    self.phase_sub = "see the log. press q to leave".into();
                }
                self.done = Some(d);
            }
        }
    }

    fn progress(&self) -> f64 {
        match self.phase {
            0 => 0.02,
            1 => 0.10,
            2 => 0.25,
            3 => {
                let total = self.services.len().max(1) as f64;
                let finished = self.services.iter().filter(|s| s.done).count() as f64;
                0.30 + 0.70 * (finished / total)
            }
            _ => 1.0,
        }
    }
}

/// Runs the interface until the operator leaves. Returns the final DoneInfo if the hunt finished.
/// `engagement_id` is the engagement this hunt wrote to; `quota_gb` is the store's soft cap.
pub fn run(rx: Receiver<Ev>, target: &str, engagement_id: i64, quota_gb: f64) -> Option<DoneInfo> {
    let mut terminal = ratatui::init();
    let _ = terminal.clear();
    let mut app = App::new(target, engagement_id);
    let mut disconnected = false;
    // Set the instant the operator accepts the in-TUI wbird popup; acted on after the loop below
    // breaks and the terminal is torn down, so a cargo build / wbird's own full-screen TUI never
    // fights this one for the terminal.
    let mut wbird_decision: Option<WbirdOffer> = None;
    let result = loop {
        // drain engine events
        loop {
            match rx.try_recv() {
                Ok(ev) => app.apply(ev),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if disconnected && app.done.is_none() {
            app.apply(Ev::Done(DoneInfo { error: Some("engine thread ended unexpectedly".into()), ..Default::default() }));
        }
        // The moment the hunt reports done, check the store against its quota. Once per run: if the
        // store is over 75% and there are engagements stale enough to offer, raise the retention popup.
        if app.done.is_some() && !app.retention_checked {
            app.retention_checked = true;
            if let Ok(store) = Store::open() {
                let used = crate::store::db_bytes();
                let quota = engagement::quota_bytes(quota_gb);
                if engagement::over_threshold(used, quota) {
                    let stale = store.stale_engagements(crate::ui::now());
                    if !stale.is_empty() {
                        app.retention_note = format!("beskar.db is {} of its {} GB quota", crate::fmt_bytes(used), quota_gb);
                        app.retention_stale = stale;
                        app.retention = Some(RetentionStep::Offer);
                    }
                }
            }
        }
        // The moment the hunt reports done, decide whether to offer wbird - as a popup right
        // here in the still-open TUI, not something that only appears once the operator quits.
        // It waits until any retention popup is dealt with, so the two never sit on screen together.
        if app.done.is_some() && !app.wbird_offered && app.retention.is_none() {
            app.wbird_offered = true;
            app.wbird_offer = Some(if crate::bootstrap::which("wbird").is_some() { WbirdOffer::AskContinue } else { WbirdOffer::AskFetch });
        }
        app.frame = app.frame.wrapping_add(1);
        let _ = terminal.draw(|f| draw(f, &app));

        if let Some(t) = app.quitting {
            if app.done.is_some() || t.elapsed() > Duration::from_secs(4) {
                break app.done.clone();
            }
        }

        if event::poll(Duration::from_millis(50)).unwrap_or(false) {
            if let Ok(Event::Key(k)) = event::read() {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                let ctrl_c = k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c');
                if ctrl_c {
                    begin_quit(&mut app);
                    if app.done.is_some() {
                        break app.done.clone();
                    }
                    continue;
                }
                if app.choose.is_some() {
                    let n = app.choose.as_ref().map(|c| c.1.len()).unwrap_or(0);
                    match k.code {
                        KeyCode::Up | KeyCode::Char('k') => {
                            if let Some(c) = app.choose.as_mut() {
                                c.2 = c.2.saturating_sub(1);
                            }
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            if let Some(c) = app.choose.as_mut() {
                                if c.2 + 1 < n {
                                    c.2 += 1;
                                }
                            }
                        }
                        KeyCode::Char(ch) if ch.is_ascii_digit() && (ch as usize - '0' as usize) >= 1 && (ch as usize - '0' as usize) <= n => {
                            let i = ch as usize - '0' as usize - 1;
                            if let Some(c) = app.choose.take() {
                                let _ = c.3.send(Some(i));
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(c) = app.choose.take() {
                                let _ = c.3.send(Some(c.2));
                            }
                        }
                        KeyCode::Esc | KeyCode::Char('n') => {
                            if let Some(c) = app.choose.take() {
                                let _ = c.3.send(None);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                if app.ask.is_some() {
                    match k.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') => answer(&mut app, true),
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => answer(&mut app, false),
                        KeyCode::Char('a') | KeyCode::Char('A') => {
                            if app.ask.as_ref().map(|a| a.0.kind == AskKind::Noisy).unwrap_or(false) {
                                app.auto_noisy = true;
                                answer(&mut app, true);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                if let Some(step) = app.retention {
                    handle_retention_key(&mut app, step, k.code);
                    continue;
                }
                if let Some(stage) = app.wbird_offer {
                    match k.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') => {
                            app.wbird_offer = None;
                            wbird_decision = Some(stage);
                            break app.done.clone();
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            app.wbird_offer = None;
                        }
                        _ => {}
                    }
                    continue;
                }
                match k.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        if app.done.is_some() {
                            break app.done.clone();
                        }
                        begin_quit(&mut app);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        app.follow = false;
                        if app.sel + 1 < app.services.len() {
                            app.sel += 1;
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        app.follow = false;
                        app.sel = app.sel.saturating_sub(1);
                    }
                    KeyCode::Char('f') => app.follow = true,
                    KeyCode::PageUp => app.log_back = (app.log_back + 8).min(app.log.len()),
                    KeyCode::PageDown => app.log_back = app.log_back.saturating_sub(8),
                    KeyCode::End | KeyCode::Char('G') => app.log_back = 0,
                    KeyCode::Home | KeyCode::Char('g') => app.log_back = app.log.len(),
                    _ => {}
                }
            }
        }
    };
    ratatui::restore();
    if let Some(stage) = wbird_decision {
        // The popup already asked the one relevant question - don't ask it again here. AskFetch
        // means "yes, fetch it", so the follow-up "continue in wbird now?" still needs asking
        // (fetching and continuing are two separate decisions); AskContinue means the operator
        // already answered that exact question, so go straight to pulling the latest build
        // (never reuse a stale one already on PATH) and launching it.
        let bin = match stage {
            WbirdOffer::AskFetch => crate::fetch_wbird().filter(|_| crate::ui::ask("continue in wbird now?")),
            WbirdOffer::AskContinue => crate::fetch_wbird(),
        };
        if let Some(bin) = bin {
            crate::launch_wbird(&bin, engagement_id);
        }
    }
    result
}

fn answer(app: &mut App, yes: bool) {
    if let Some((_, tx)) = app.ask.take() {
        let _ = tx.send(yes);
    }
}

fn begin_quit(app: &mut App) {
    if app.done.is_some() {
        return;
    }
    cancel();
    app.quitting = Some(Instant::now());
    if let Some((_, tx)) = app.ask.take() {
        let _ = tx.send(false);
    }
    if let Some(c) = app.choose.take() {
        let _ = c.3.send(None);
    }
}

/// Keys for the retention popup. A delete happens only on Y at the `Confirm` step; every other key
/// backs out without touching the store.
fn handle_retention_key(app: &mut App, step: RetentionStep, code: KeyCode) {
    let n = app.retention_stale.len();
    match step {
        RetentionStep::Offer => match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => app.retention = Some(RetentionStep::Pick(0)),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => app.retention = None,
            _ => {}
        },
        RetentionStep::Pick(sel) => match code {
            KeyCode::Up | KeyCode::Char('k') => app.retention = Some(RetentionStep::Pick(sel.saturating_sub(1))),
            KeyCode::Down | KeyCode::Char('j') => app.retention = Some(RetentionStep::Pick((sel + 1).min(n.saturating_sub(1)))),
            KeyCode::Enter => app.retention = Some(RetentionStep::Confirm(sel)),
            KeyCode::Char(ch) if ch.is_ascii_digit() && ch != '0' && (ch as usize - '0' as usize) <= n => {
                app.retention = Some(RetentionStep::Confirm(ch as usize - '0' as usize - 1));
            }
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => app.retention = None,
            _ => {}
        },
        RetentionStep::Confirm(i) => match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                if i < n {
                    let e = app.retention_stale.remove(i);
                    let label = e.label.clone().unwrap_or_else(|| "-".into());
                    match Store::open().and_then(|s| s.delete_engagement(e.id)) {
                        Ok(()) => app.log.push((Kind::Win, 0, format!("deleted engagement #{} {}", e.id, label))),
                        Err(err) => app.log.push((Kind::Fail, 0, format!("couldn't delete engagement #{}: {}", e.id, err))),
                    }
                }
                app.retention = if app.retention_stale.is_empty() { None } else { Some(RetentionStep::Pick(i.min(app.retention_stale.len() - 1))) };
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => app.retention = Some(RetentionStep::Pick(i.min(n.saturating_sub(1)))),
            _ => {}
        },
    }
}

fn retention_offer_ask(note: &str, n: usize) -> Ask {
    Ask {
        kind: AskKind::Retention,
        title: format!("{} · {} engagement(s) untouched for 3+ months", note, n),
        why: "review them and pick any to delete. nothing is removed unless you pick one and confirm it.".into(),
        cmd: "beskar engagements".into(),
        risk: "safe".into(),
    }
}

fn retention_delete_ask(e: &EngagementRow) -> Ask {
    Ask {
        kind: AskKind::RetentionDelete,
        title: format!("delete engagement #{} \"{}\"?", e.id, e.label.as_deref().unwrap_or("-")),
        why: format!(
            "last touched {} · {} target(s). removes its targets, services, runs, credentials and access levels. notes and lessons stay. can't be undone.",
            crate::ui::fmt_ts(e.last_touched),
            e.targets
        ),
        cmd: format!("DELETE engagement {} then VACUUM", e.id),
        risk: "safe".into(),
    }
}

fn stale_option(e: &EngagementRow) -> (String, String) {
    (
        format!("#{} {}", e.id, e.label.as_deref().unwrap_or("-")),
        format!("last touched {} · {} target(s)", crate::ui::fmt_ts(e.last_touched), e.targets),
    )
}

fn status_cell(r: &RuleEv, frame: usize) -> (String, Style) {
    match r.status.as_str() {
        "finding" => ("◆ BOUNTY".into(), Style::default().fg(GOLD).add_modifier(Modifier::BOLD)),
        "info" => ("● intel".into(), Style::default().fg(STEEL)),
        "negative" => ("○ empty".into(), Style::default().fg(DIM)),
        "failed" => ("✗ failed".into(), Style::default().fg(RED)),
        "timeout" => ("⌛ timeout".into(), Style::default().fg(RED)),
        "running" => (format!("{} running", SPIN[frame / 2 % SPIN.len()]), Style::default().fg(ORANGE).add_modifier(Modifier::BOLD)),
        "queued" => ("… queued".into(), Style::default().fg(DARK)),
        "remembered*" => ("↺ ◆ remembered".into(), Style::default().fg(EMBER)),
        "remembered" => ("↺ remembered".into(), Style::default().fg(DIM)),
        "declined" => ("✋ passed".into(), Style::default().fg(DIM)),
        _ => ("∅ skipped".into(), Style::default().fg(DIM)),
    }
}

fn risk_style(r: &str) -> Style {
    match r {
        "safe" => Style::default().fg(GREEN),
        "noisy" => Style::default().fg(ORANGE),
        _ => Style::default().fg(RED).add_modifier(Modifier::BOLD),
    }
}

fn clip(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n <= w {
        s.to_string()
    } else if w == 0 {
        String::new()
    } else {
        let mut t: String = s.chars().take(w - 1).collect();
        t.push('…');
        t
    }
}

fn block(title: &str, color: Color) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color))
        .title(Span::styled(format!(" {} ", title), Style::default().fg(GOLD).add_modifier(Modifier::BOLD)))
}

fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let tall = area.height >= 36;
    let header_h: u16 = if tall { 9 } else { 3 };
    let bounty_rows = app.bounties.len().clamp(1, 5) as u16;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(header_h), Constraint::Min(8), Constraint::Length(bounty_rows + 2), Constraint::Length(1)])
        .split(area);

    draw_header(f, app, chunks[0], tall);

    let body = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(30), Constraint::Percentage(70)]).split(chunks[1]);
    draw_services(f, app, body[0]);
    let right = Layout::default().direction(Direction::Vertical).constraints([Constraint::Percentage(45), Constraint::Percentage(55)]).split(body[1]);
    draw_rules(f, app, right[0]);
    draw_log(f, app, right[1]);
    draw_bounties(f, app, chunks[2]);
    draw_footer(f, app, chunks[3]);
    if let Some((a, _)) = &app.ask {
        draw_ask(f, a, area);
    }
    if let Some((t, o, sel, _)) = &app.choose {
        draw_choose(f, t, o, *sel, area);
    }
    if let Some(step) = app.retention {
        match step {
            RetentionStep::Offer => draw_ask(f, &retention_offer_ask(&app.retention_note, app.retention_stale.len()), area),
            RetentionStep::Pick(sel) => {
                let opts: Vec<(String, String)> = app.retention_stale.iter().map(stale_option).collect();
                draw_choose(f, "STORE QUOTA · pick an engagement to clear (Esc keeps them all)", &opts, sel, area);
            }
            RetentionStep::Confirm(i) => {
                if let Some(e) = app.retention_stale.get(i) {
                    draw_ask(f, &retention_delete_ask(e), area);
                }
            }
        }
    }
    if let Some(stage) = app.wbird_offer {
        draw_ask(f, &wbird_offer_ask(stage, app.engagement_id), area);
    }
}

fn wbird_offer_ask(stage: WbirdOffer, engagement_id: i64) -> Ask {
    match stage {
        WbirdOffer::AskFetch => Ask {
            kind: AskKind::Install,
            title: "wbird isn't installed".into(),
            why: "wbird is the COA planner that reads this hunt's fact store and works out what to try next. fetch and build it now?".into(),
            cmd: "git clone B3SK4RR/wbird  →  ./install.sh  →  continue in wbird".into(),
            risk: "safe".into(),
        },
        WbirdOffer::AskContinue => Ask {
            kind: AskKind::Install,
            title: "continue in wbird?".into(),
            why: "wbird's on this box already - pulling the latest build first so it's never stale.".into(),
            cmd: format!("git -C wbird-src pull --ff-only  →  ./install.sh  →  wbird <this hunt's fact store> --engagement {}", engagement_id),
            risk: "safe".into(),
        },
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect, tall: bool) {
    let blk = block("BESKAR · recon forged in beskar", STEEL);
    let inner = blk.inner(area);
    f.render_widget(blk, area);
    let elapsed = app.started.elapsed().as_secs();
    let info = |w: u16| -> Vec<Line<'static>> {
        let t = &app.tally;
        vec![
            Line::from(vec![Span::styled("TARGET ", Style::default().fg(DIM)), Span::styled(clip(&app.target, w as usize), Style::default().fg(GOLD).add_modifier(Modifier::BOLD))]),
            Line::from(vec![
                Span::styled(format!("PHASE {} ", if app.phase == 0 { "·".to_string() } else if app.phase > 3 { "✓".to_string() } else { ["", "I", "II", "III"][app.phase as usize].to_string() }), Style::default().fg(DIM)),
                Span::styled(app.phase_title.clone(), Style::default().fg(STEEL).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(Span::styled(clip(&app.phase_sub, w as usize), Style::default().fg(DIM))),
            Line::from(vec![
                Span::styled(format!("◆ {} ", t.findings), Style::default().fg(GOLD).add_modifier(Modifier::BOLD)),
                Span::styled(format!("● {} ", t.infos), Style::default().fg(STEEL)),
                Span::styled(format!("○ {} ", t.negs), Style::default().fg(DIM)),
                Span::styled(format!("↺ {} ", t.skipped), Style::default().fg(DIM)),
                Span::styled(format!("✋ {} ", t.declined), Style::default().fg(DIM)),
                Span::styled(format!("✗ {} ", t.failed), Style::default().fg(RED)),
                Span::styled(format!("∅ {}", t.missing), Style::default().fg(DARK)),
            ]),
            Line::from(Span::styled(format!("elapsed {:02}:{:02}", elapsed / 60, elapsed % 60), Style::default().fg(DIM))),
        ]
    };
    if tall {
        let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Length(52), Constraint::Min(20)]).split(inner);
        let art: Vec<Line> = ART
            .iter()
            .enumerate()
            .map(|(row, l)| {
                if app.done.is_some() {
                    Line::from(Span::styled(*l, Style::default().fg(Color::Indexed(SHADES[row]))))
                } else {
                    // a diagonal chrome shimmer sweeps across the wordmark while the hunt is live
                    let spans: Vec<Span> = l
                        .chars()
                        .enumerate()
                        .map(|(col, ch)| {
                            let idx = (row + col / 3 + app.frame / 3) % SHADES.len();
                            Span::styled(ch.to_string(), Style::default().fg(Color::Indexed(SHADES[idx])))
                        })
                        .collect();
                    Line::from(spans)
                }
            })
            .collect();
        f.render_widget(Paragraph::new(art), cols[0]);
        let r = Layout::default().direction(Direction::Vertical).constraints([Constraint::Min(5), Constraint::Length(1)]).split(cols[1]);
        f.render_widget(Paragraph::new(info(cols[1].width)), r[0]);
        f.render_widget(LineGauge::default().filled_style(Style::default().fg(GOLD)).unfilled_style(Style::default().fg(DARK)).ratio(app.progress()).label("hunt"), r[1]);
    } else {
        let line = Line::from(vec![
            Span::styled(" BESKAR ", Style::default().fg(Color::Black).bg(GOLD).add_modifier(Modifier::BOLD)),
            Span::raw(" "),
            Span::styled(clip(&app.target, 24), Style::default().fg(GOLD).add_modifier(Modifier::BOLD)),
            Span::styled(format!("  {}  ", app.phase_title), Style::default().fg(STEEL)),
            Span::styled(format!("◆{} ●{} ○{}", app.tally.findings, app.tally.infos, app.tally.negs), Style::default().fg(DIM)),
        ]);
        f.render_widget(Paragraph::new(line), inner);
    }
}

fn draw_services(f: &mut Frame, app: &App, area: Rect) {
    let w = area.width.saturating_sub(4) as usize;
    let items: Vec<ListItem> = app
        .services
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let hits = s.rules.iter().filter(|r| r.status == "finding" || r.status == "remembered*").count();
            let running = app.active == Some(i) && app.done.is_none();
            let mark = if running { SPIN[app.frame / 2 % SPIN.len()].to_string() } else if s.done { "✓".into() } else { "·".to_string() };
            let mark_style = if running { Style::default().fg(ORANGE) } else if s.done { Style::default().fg(GREEN) } else { Style::default().fg(DARK) };
            let prod = format!("{} {}", s.view.product, s.view.version).trim().to_string();
            let head = format!("{:>5}/{:<3} {:<8}", s.view.port, s.view.proto, clip(&s.view.canon, 8));
            let tail_w = w.saturating_sub(head.chars().count() + 5);
            let mut spans = vec![Span::styled(format!("{} ", mark), mark_style), Span::styled(head, Style::default().fg(STEEL)), Span::styled(format!(" {}", clip(&prod, tail_w)), Style::default().fg(DIM))];
            if hits > 0 {
                spans.push(Span::styled(format!(" ◆{}", hits), Style::default().fg(GOLD).add_modifier(Modifier::BOLD)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    let mut st = ListState::default();
    if !app.services.is_empty() {
        st.select(Some(app.sel.min(app.services.len() - 1)));
    }
    let title = format!("SERVICES {}", if app.follow { "· following" } else { "· pinned (f to follow)" });
    let list = List::new(items).block(block(&title, STEEL)).highlight_style(Style::default().bg(Color::Indexed(236)).add_modifier(Modifier::BOLD)).highlight_symbol("▌");
    f.render_stateful_widget(list, area, &mut st);
}

fn draw_rules(f: &mut Frame, app: &App, area: Rect) {
    let title = match app.services.get(app.sel) {
        Some(s) => format!("RULES · {}/{} {}", s.view.port, s.view.proto, s.view.canon),
        None => "RULES".to_string(),
    };
    let w = area.width.saturating_sub(2) as usize;
    let ev_w = w.saturating_sub(24 + 9 + 16 + 7 + 4);
    let mut rows: Vec<Row> = vec![];
    if let Some(s) = app.services.get(app.sel) {
        for r in &s.rules {
            let (st_txt, st_style) = status_cell(r, app.frame);
            let ev = if r.status == "running" { String::new() } else { r.evidence.replace(" ⏎ ", " · ") };
            rows.push(Row::new(vec![
                ratatui::widgets::Cell::from(clip(&r.id, 24)).style(Style::default().fg(Color::Indexed(252))),
                ratatui::widgets::Cell::from(r.risk.clone()).style(risk_style(&r.risk)),
                ratatui::widgets::Cell::from(st_txt).style(st_style),
                ratatui::widgets::Cell::from(if r.secs > 0.0 { format!("{:.0}s", r.secs) } else { String::new() }).style(Style::default().fg(DIM)),
                ratatui::widgets::Cell::from(clip(&ev, ev_w)).style(Style::default().fg(DIM)),
            ]));
        }
    }
    let t = Table::new(rows, [Constraint::Length(24), Constraint::Length(9), Constraint::Length(16), Constraint::Length(5), Constraint::Min(10)])
        .header(Row::new(vec!["rule", "risk", "status", "time", "evidence"]).style(Style::default().fg(GOLD).add_modifier(Modifier::BOLD)))
        .block(block(&title, STEEL));
    f.render_widget(t, area);
}

fn draw_log(f: &mut Frame, app: &App, area: Rect) {
    let h = area.height.saturating_sub(2) as usize;
    let w = area.width.saturating_sub(4) as usize;
    let end = app.log.len().saturating_sub(app.log_back.min(app.log.len()));
    let start = end.saturating_sub(h);
    let lines: Vec<Line> = app.log[start..end]
        .iter()
        .map(|(k, d, t)| {
            let (g, st) = match k {
                Kind::Info => ("›", Style::default().fg(STEEL)),
                Kind::Win => ("◆", Style::default().fg(GOLD)),
                Kind::Hit => ("◆", Style::default().fg(GOLD).add_modifier(Modifier::BOLD)),
                Kind::Meh => ("·", Style::default().fg(DIM)),
                Kind::Warn => ("⚠", Style::default().fg(ORANGE)),
                Kind::Fail => ("✗", Style::default().fg(RED)),
                Kind::Intel => ("●", Style::default().fg(STEEL)),
                Kind::Neg => ("○", Style::default().fg(DIM)),
                Kind::Lesson => ("↯", Style::default().fg(ORANGE)),
                Kind::Note => ("✎", Style::default().fg(ORANGE)),
                Kind::Skip => ("↺", Style::default().fg(DIM)),
                Kind::Fix => ("✚", Style::default().fg(GREEN)),
                Kind::Next => ("➜", Style::default().fg(STEEL)),
            };
            let indent = " ".repeat((*d as usize) * 2);
            Line::from(vec![Span::raw(indent.clone()), Span::styled(format!("{} ", g), st), Span::styled(clip(t, w.saturating_sub(indent.len() + 2)), st)])
        })
        .collect();
    let title = if app.log_back > 0 { format!("LOG · scrolled back {} (End = live)", app.log_back) } else { "LOG".to_string() };
    f.render_widget(Paragraph::new(lines).block(block(&title, STEEL)), area);
}

fn draw_bounties(f: &mut Frame, app: &App, area: Rect) {
    let w = area.width.saturating_sub(4) as usize;
    let lines: Vec<Line> = if app.bounties.is_empty() {
        vec![Line::from(Span::styled("no bounties yet. the hunt continues.", Style::default().fg(DIM)))]
    } else {
        app.bounties
            .iter()
            .rev()
            .take(5)
            .map(|(k, e, new)| {
                Line::from(vec![
                    Span::styled("◆ ", Style::default().fg(GOLD)),
                    Span::styled(format!("{:<26}", clip(k, 26)), Style::default().fg(GOLD).add_modifier(Modifier::BOLD)),
                    Span::styled(if *new { "new  " } else { "mem  " }, Style::default().fg(if *new { GREEN } else { DIM })),
                    Span::styled(clip(&e.replace(" ⏎ ", " · "), w.saturating_sub(34)), Style::default().fg(Color::Indexed(252))),
                ])
            })
            .collect()
    };
    let flashing = app.frame < app.bounty_flash_until;
    let (border_color, title) = if flashing && app.frame % 4 < 2 {
        (Color::White, format!("◆◆◆ BOUNTY ({}) ◆◆◆", app.bounties.len()))
    } else {
        (GOLD, format!("BOUNTIES ({})", app.bounties.len()))
    };
    f.render_widget(Paragraph::new(lines).block(block(&title, border_color)), area);
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let left = if app.done.is_some() { " q leave · ↑↓ browse services · PgUp/PgDn log ".to_string() } else { " q stand down · ↑↓ select · f follow · PgUp/PgDn log ".to_string() };
    let right = match (&app.running, app.quitting) {
        (_, Some(_)) => "standing down…".to_string(),
        (Some((l, t)), _) => format!("{} {} {}s ", SPIN[app.frame / 2 % SPIN.len()], clip(l, 30), t.elapsed().as_secs()),
        (None, _) if app.done.is_some() => "complete ".to_string(),
        _ => "thinking… ".to_string(),
    };
    let w = area.width as usize;
    let pad = w.saturating_sub(left.chars().count() + right.chars().count());
    let line = Line::from(vec![Span::styled(left, Style::default().fg(DIM)), Span::raw(" ".repeat(pad)), Span::styled(right, Style::default().fg(ORANGE))]);
    f.render_widget(Paragraph::new(line), area);
}

fn draw_ask(f: &mut Frame, a: &Ask, area: Rect) {
    let (title, color, tag) = match a.kind {
        AskKind::Gate => ("☠ MANUAL GATE · this one's spicy", RED, "intrusive"),
        AskKind::Noisy => ("◌ LOUD ONE · it'll show up in their logs", ORANGE, "noisy"),
        AskKind::Install => ("⬇ TOOL RUN · fetch what's missing", GOLD, "install"),
        AskKind::Fix => ("✚ AUTO-FIX · read the failure, found a patch", GREEN, "fix"),
        AskKind::Retention => ("▣ STORE QUOTA · clear old engagements?", STEEL, "retention"),
        AskKind::RetentionDelete => ("✖ DELETE ENGAGEMENT · permanent", RED, "delete"),
    };
    let w = (area.width as f32 * 0.74) as u16;
    let w = w.clamp(40.min(area.width), area.width);
    let h = 12u16.min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height.saturating_sub(h)) / 2, width: w, height: h };
    f.render_widget(Clear, r);
    let keys = match a.kind {
        AskKind::Noisy => "  [Y] fire it    [N] pass    [A] yes to every loud one this hunt",
        AskKind::Fix => "  [Y] apply + retry    [N] leave it broken",
        AskKind::Retention => "  [Y] review them    [N] keep everything",
        AskKind::RetentionDelete => "  [Y] delete it    [N] keep it",
        _ => "  [Y] fire it    [N] pass",
    };
    let mut lines = vec![
        Line::from(vec![Span::styled(format!("{}  ", a.title), Style::default().fg(Color::Indexed(252)).add_modifier(Modifier::BOLD)), Span::styled(format!("[{}]", tag), Style::default().fg(color))]),
        Line::from(""),
        Line::from(Span::styled(a.why.clone(), Style::default().fg(DIM))),
        Line::from(""),
        Line::from(vec![Span::styled("$ ", Style::default().fg(color)), Span::styled(a.cmd.clone(), Style::default().fg(STEEL).add_modifier(Modifier::BOLD))]),
        Line::from(""),
    ];
    lines.push(Line::from(Span::styled(keys, Style::default().fg(GOLD).add_modifier(Modifier::BOLD))));
    let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default().borders(Borders::ALL).border_type(BorderType::Double).border_style(Style::default().fg(color)).title(Span::styled(format!(" {} ", title), Style::default().fg(color).add_modifier(Modifier::BOLD))),
    );
    f.render_widget(p, r);
}

fn draw_choose(f: &mut Frame, title: &str, opts: &[(String, String)], sel: usize, area: Rect) {
    let w = ((area.width as f32 * 0.7) as u16).clamp(44.min(area.width), area.width);
    let h = ((opts.len() as u16) * 3 + 6).min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height.saturating_sub(h)) / 2, width: w, height: h };
    f.render_widget(Clear, r);
    let mut lines = vec![Line::from("")];
    for (i, (name, desc)) in opts.iter().enumerate() {
        let on = i == sel;
        let mark = if on { "▶" } else { " " };
        let st = if on { Style::default().fg(GOLD).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::Indexed(252)) };
        lines.push(Line::from(vec![Span::styled(format!(" {} [{}] ", mark, i + 1), Style::default().fg(GOLD)), Span::styled(name.clone(), st)]));
        lines.push(Line::from(Span::styled(format!("       {}", desc), Style::default().fg(DIM))));
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled("  ↑↓ move · 1-9 or Enter pick · Esc back out", Style::default().fg(GOLD))));
    let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default().borders(Borders::ALL).border_type(BorderType::Double).border_style(Style::default().fg(GOLD)).title(Span::styled(format!(" {} ", title), Style::default().fg(GOLD).add_modifier(Modifier::BOLD))),
    );
    f.render_widget(p, r);
}
