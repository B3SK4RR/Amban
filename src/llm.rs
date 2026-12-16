use crate::scan::Svc;
use std::io::Write;
use std::process::{Command, Stdio};

pub struct Suggestion {
    pub cmd: String,
    pub why: String,
}

pub fn configured() -> Option<String> {
    std::env::var("BESKAR_LLM_URL").ok().filter(|s| !s.is_empty())
}

/// Ask an OpenAI-compatible chat endpoint (Ollama, llama.cpp, vLLM, hosted) what to try for a service no rule covers.
/// Only the service banner goes over the wire. Suggestions are NEVER auto-run; they go through the manual gate.
pub fn suggest(host_placeholder: &str, s: &Svc, canon: &str) -> Result<Vec<Suggestion>, String> {
    let url = configured().ok_or("BESKAR_LLM_URL not set")?;
    let model = std::env::var("BESKAR_LLM_MODEL").unwrap_or_else(|_| "default".into());
    let banner = format!(
        "port {}/{} service={} product={} version={} extra={} tunnel={}\nnmap script output:\n{}",
        s.port,
        s.proto,
        canon,
        s.product,
        s.version,
        s.extra,
        s.tunnel,
        s.scripts.iter().map(|(i, o)| format!("[{}] {}", i, crate::ui::trunc(o, 600))).collect::<Vec<_>>().join("\n")
    );
    let sys = "You assist with an authorized penetration test. For the service described, propose at most 3 READ-ONLY enumeration commands that are standard on Kali Linux. No exploitation, no brute forcing, no destructive actions. Use the literal placeholders {host} and {port}. Reply with ONLY lines of the form: CMD: <command> || WHY: <one short reason>";
    let body = serde_json::json!({
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": sys},
            {"role": "user", "content": banner}
        ]
    })
    .to_string();
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-m", "90", "-H", "Content-Type: application/json"]);
    if let Ok(k) = std::env::var("BESKAR_LLM_KEY") {
        cmd.arg("-H").arg(format!("Authorization: Bearer {}", k));
    }
    cmd.args(["--data-binary", "@-", &url]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("curl: {}", e))?;
    child.stdin.take().unwrap().write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("llm endpoint unreachable: {}", crate::ui::trunc(&String::from_utf8_lossy(&out.stderr), 200)));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("llm reply was not json: {}", e))?;
    let text = v["choices"][0]["message"]["content"].as_str().ok_or("llm reply had no choices[0].message.content")?;
    let mut res = vec![];
    for line in text.lines() {
        let l = line.trim().trim_start_matches(['-', '*', '`', ' ']);
        if let Some(rest) = l.strip_prefix("CMD:") {
            let (c, w) = match rest.split_once("||") {
                Some((c, w)) => (c.trim(), w.trim().trim_start_matches("WHY:").trim()),
                None => (rest.trim(), ""),
            };
            let c = c.trim_matches('`').trim();
            if !c.is_empty() && !c.contains(';') && !c.contains('|') && !c.contains('&') && !c.contains('>') && !c.contains('$') {
                res.push(Suggestion { cmd: c.replace("{host}", host_placeholder), why: w.to_string() });
            }
        }
        if res.len() >= 3 {
            break;
        }
    }
    Ok(res)
}
