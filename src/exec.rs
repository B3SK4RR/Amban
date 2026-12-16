use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub enum ExecStatus {
    Done,
    Timeout,
    Cancelled,
    SpawnFail(String),
}

pub struct ExecRes {
    pub status: ExecStatus,
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
    pub secs: f64,
}

/// Split a command line into argv, honoring simple single/double quotes and backslashes.
pub fn shell_split(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_tok = true;
                }
                '\\' => {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                        in_tok = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_tok {
                        out.push(std::mem::take(&mut cur));
                        in_tok = false;
                    }
                }
                _ => {
                    cur.push(c);
                    in_tok = true;
                }
            },
        }
    }
    if in_tok {
        out.push(cur);
    }
    out
}

pub fn run(argv: &[String], timeout_s: u64, label: &str, out: &crate::out::Out) -> ExecRes {
    let start = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ExecRes { status: ExecStatus::SpawnFail(e.to_string()), code: None, out: String::new(), err: String::new(), secs: 0.0 };
        }
    };
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let t_out = thread::spawn(move || {
        let mut buf = vec![];
        let _ = (&mut so).take(16 * 1024 * 1024).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let t_err = thread::spawn(move || {
        let mut buf = vec![];
        let _ = (&mut se).take(4 * 1024 * 1024).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    out.run_start(label);
    let mut tick = 0usize;
    let mut timed_out = false;
    let mut cancelled = false;
    let code;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                code = st.code();
                break;
            }
            Ok(None) => {}
            Err(_) => {
                code = None;
                break;
            }
        }
        if out.cancelled() {
            let _ = child.kill();
            let st = child.wait().ok();
            code = st.and_then(|s| s.code());
            cancelled = true;
            break;
        }
        if start.elapsed().as_secs() >= timeout_s {
            let _ = child.kill();
            let st = child.wait().ok();
            code = st.and_then(|s| s.code());
            timed_out = true;
            break;
        }
        out.tick(label, start.elapsed().as_secs(), tick);
        tick += 1;
        thread::sleep(Duration::from_millis(90));
    }
    out.run_end();
    let so = t_out.join().unwrap_or_default();
    let se = t_err.join().unwrap_or_default();
    let status = if cancelled { ExecStatus::Cancelled } else if timed_out { ExecStatus::Timeout } else { ExecStatus::Done };
    ExecRes { status, code, out: so, err: se, secs: start.elapsed().as_secs_f64() }
}
