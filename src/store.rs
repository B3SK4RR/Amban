use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    if let Ok(h) = std::env::var("BESKAR_HOME") {
        return PathBuf::from(h);
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(x).join("beskar");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share/beskar")
}

pub fn config_dir() -> PathBuf {
    if let Ok(h) = std::env::var("BESKAR_HOME") {
        return PathBuf::from(h).join("config");
    }
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("beskar");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".config/beskar")
}

pub struct Store {
    pub conn: Connection,
}

#[derive(Clone, Default, Debug)]
pub struct Lesson {
    pub runs: i64,
    pub hits: i64,
    pub infos: i64,
    pub negs: i64,
    pub last_hit_target: String,
    pub last_hit_evidence: String,
}

pub struct RunRec {
    pub target_id: i64,
    pub port: u16,
    pub proto: String,
    pub rule_id: String,
    pub fingerprint: String,
    pub risk: String,
    pub cmd: String,
    pub why: String,
    pub status: String,
    pub evidence: String,
    pub exit_code: Option<i32>,
    pub secs: f64,
    pub output_path: String,
    pub started: i64,
}

pub struct RunRow {
    pub rule_id: String,
    pub port: i64,
    pub proto: String,
    pub status: String,
    pub evidence: String,
    pub why: String,
    pub cmd: String,
    pub started: i64,
    pub output_path: String,
}

pub struct SvcRow {
    pub port: i64,
    pub proto: String,
    pub state: String,
    pub name: String,
    pub product: String,
    pub version: String,
}

pub struct CredRow {
    pub principal: String,
    pub secret: String,
    pub kind: String,
    pub source_rule: String,
    pub run_id: Option<i64>,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub service: Option<String>,
    pub evidence: String,
}

pub struct AccessRow {
    pub principal: String,
    pub level: String,
    pub source_rule: String,
    pub run_id: Option<i64>,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub service: Option<String>,
    pub evidence: String,
}

/// Lets a caller pin a credential/access-level fact to the exact run/port/service that produced
/// it (wbird's graph wants that for service-scoped edges), without forcing every call site to
/// know it — `smb_domain_signal`-style free-text matches genuinely don't have a single port/run.
#[derive(Default, Clone, Copy)]
pub struct FactOrigin<'a> {
    pub run_id: Option<i64>,
    pub port: Option<u16>,
    pub proto: Option<&'a str>,
    pub service: Option<&'a str>,
}

const SCHEMA: &str = "PRAGMA journal_mode=WAL;
     CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, host TEXT UNIQUE NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER);
     CREATE TABLE IF NOT EXISTS services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id,port,proto));
     CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, proto TEXT, rule_id TEXT, fingerprint TEXT, risk TEXT, cmd TEXT, why TEXT, status TEXT, evidence TEXT, exit_code INTEGER, secs REAL, output_path TEXT, started INTEGER);
     CREATE INDEX IF NOT EXISTS runs_lookup ON runs(target_id,port,proto,rule_id);
     CREATE TABLE IF NOT EXISTS lessons(key TEXT, rule_id TEXT, runs INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, infos INTEGER DEFAULT 0, negs INTEGER DEFAULT 0, last_hit_target TEXT DEFAULT '', last_hit_evidence TEXT DEFAULT '', last_hit_ts INTEGER DEFAULT 0, PRIMARY KEY(key,rule_id));
     CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, key TEXT, note TEXT, created INTEGER);
     CREATE TABLE IF NOT EXISTS credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,secret));
     CREATE TABLE IF NOT EXISTS access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,level));";

impl Store {
    pub fn open() -> Result<Store, String> {
        let dir = data_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
        let conn = Connection::open(dir.join("beskar.db")).map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        Ok(Store { conn })
    }

    pub fn target_id(&self, host: &str) -> Result<i64, String> {
        let now = crate::ui::now();
        self.conn
            .execute(
                "INSERT INTO targets(host,first_seen,last_seen) VALUES(?1,?2,?2) ON CONFLICT(host) DO UPDATE SET last_seen=?2",
                params![host, now],
            )
            .map_err(|e| e.to_string())?;
        self.conn
            .query_row("SELECT id FROM targets WHERE host=?1", params![host], |r| r.get(0))
            .map_err(|e| e.to_string())
    }

    pub fn find_target(&self, host: &str) -> Option<i64> {
        self.conn.query_row("SELECT id FROM targets WHERE host=?1", params![host], |r| r.get(0)).ok()
    }

    pub fn authorized(&self, tid: i64) -> bool {
        self.conn
            .query_row("SELECT authorized_at FROM targets WHERE id=?1", params![tid], |r| r.get::<_, Option<i64>>(0))
            .ok()
            .flatten()
            .is_some()
    }

    pub fn authorize(&self, tid: i64) {
        let _ = self.conn.execute("UPDATE targets SET authorized_at=?2 WHERE id=?1", params![tid, crate::ui::now()]);
    }

    pub fn reset_services(&self, tid: i64) {
        let _ = self.conn.execute("UPDATE services SET state='gone' WHERE target_id=?1", params![tid]);
    }

    pub fn upsert_service(&self, tid: i64, s: &crate::scan::Svc, canon: &str, fp: &str) {
        let scripts: String = s.scripts.iter().map(|(i, o)| format!("[{}]\n{}", i, o)).collect::<Vec<_>>().join("\n");
        let _ = self.conn.execute(
            "INSERT INTO services(target_id,port,proto,state,name,canon,product,version,extra,tunnel,fingerprint,scripts,last_seen)
             VALUES(?1,?2,?3,'open',?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(target_id,port,proto) DO UPDATE SET state='open',name=?4,canon=?5,product=?6,version=?7,extra=?8,tunnel=?9,fingerprint=?10,scripts=?11,last_seen=?12",
            params![tid, s.port, s.proto, s.name, canon, s.product, s.version, s.extra, s.tunnel, fp, scripts, crate::ui::now()],
        );
    }

    /// Record a credential wbird's graph will read as a node later — same upsert-on-conflict
    /// shape as upsert_service, keyed so the same principal+secret seen twice is one row.
    /// `origin` is best-effort: a free-text match (secretsdump dump, phrase signal) genuinely
    /// has no single port/run to pin, and that's fine — pass `FactOrigin::default()`.
    pub fn upsert_credential(&self, tid: i64, principal: &str, secret: &str, kind: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        let _ = self.conn.execute(
            "INSERT INTO credentials(target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(target_id,principal,secret) DO UPDATE SET kind=?4,source_rule=?5,run_id=?6,port=?7,proto=?8,service=?9,evidence=?10,last_seen=?11",
            params![tid, principal, secret, kind, source_rule, origin.run_id, origin.port, origin.proto, origin.service, evidence, crate::ui::now()],
        );
    }

    /// Record a confirmed access level (admin, domain_admin, root, system, ...) for a principal.
    pub fn upsert_access_level(&self, tid: i64, principal: &str, level: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        let _ = self.conn.execute(
            "INSERT INTO access_levels(target_id,principal,level,source_rule,run_id,port,proto,service,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(target_id,principal,level) DO UPDATE SET source_rule=?4,run_id=?5,port=?6,proto=?7,service=?8,evidence=?9,last_seen=?10",
            params![tid, principal, level, source_rule, origin.run_id, origin.port, origin.proto, origin.service, evidence, crate::ui::now()],
        );
    }

    pub fn credentials_of(&self, tid: i64) -> Vec<CredRow> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT principal,secret,kind,source_rule,run_id,port,proto,service,evidence FROM credentials WHERE target_id=?1 ORDER BY principal") {
            if let Ok(rows) = st.query_map(params![tid], |r| {
                Ok(CredRow { principal: r.get(0)?, secret: r.get(1)?, kind: r.get(2)?, source_rule: r.get(3)?, run_id: r.get(4)?, port: r.get(5)?, proto: r.get(6)?, service: r.get(7)?, evidence: r.get(8)? })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn access_levels_of(&self, tid: i64) -> Vec<AccessRow> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT principal,level,source_rule,run_id,port,proto,service,evidence FROM access_levels WHERE target_id=?1 ORDER BY principal") {
            if let Ok(rows) = st.query_map(params![tid], |r| {
                Ok(AccessRow { principal: r.get(0)?, level: r.get(1)?, source_rule: r.get(2)?, run_id: r.get(3)?, port: r.get(4)?, proto: r.get(5)?, service: r.get(6)?, evidence: r.get(7)? })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    /// Latest run for this exact step+fingerprint that actually finished (found, info or negative).
    pub fn finished_run(&self, tid: i64, port: u16, proto: &str, rule_id: &str, fp: &str) -> Option<(String, String, i64)> {
        self.conn
            .query_row(
                "SELECT status,evidence,started FROM runs WHERE target_id=?1 AND port=?2 AND proto=?3 AND rule_id=?4 AND fingerprint=?5 AND status IN ('finding','info','negative') ORDER BY id DESC LIMIT 1",
                params![tid, port, proto, rule_id, fp],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok()
    }

    /// Returns the new row's id (0 if the insert itself failed) so a caller can pin a derived
    /// credential/access-level fact to the run that produced it, via `FactOrigin`.
    pub fn insert_run(&self, r: &RunRec) -> i64 {
        let ok = self.conn.execute(
            "INSERT INTO runs(target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![r.target_id, r.port, r.proto, r.rule_id, r.fingerprint, r.risk, r.cmd, r.why, r.status, r.evidence, r.exit_code, r.secs, r.output_path, r.started],
        ).is_ok();
        if ok { self.conn.last_insert_rowid() } else { 0 }
    }

    pub fn lessons_for(&self, canon: &str, product_lc: &str) -> HashMap<String, Lesson> {
        let mut out = HashMap::new();
        let keys: Vec<String> = if product_lc.is_empty() {
            vec![format!("{}|", canon)]
        } else {
            vec![format!("{}|", canon), format!("{}|{}", canon, product_lc)]
        };
        // broad key first, product-specific key overrides
        for key in keys {
            if let Ok(mut st) = self.conn.prepare("SELECT rule_id,runs,hits,infos,negs,last_hit_target,last_hit_evidence FROM lessons WHERE key=?1") {
                if let Ok(rows) = st.query_map(params![key], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        Lesson { runs: r.get(1)?, hits: r.get(2)?, infos: r.get(3)?, negs: r.get(4)?, last_hit_target: r.get(5)?, last_hit_evidence: r.get(6)? },
                    ))
                }) {
                    for row in rows.flatten() {
                        out.insert(row.0, row.1);
                    }
                }
            }
        }
        out
    }

    pub fn bump_lesson(&self, canon: &str, product_lc: &str, rule_id: &str, status: &str, target: &str, evidence: &str) {
        let mut keys = vec![format!("{}|", canon)];
        if !product_lc.is_empty() {
            keys.push(format!("{}|{}", canon, product_lc));
        }
        let (h, i, n) = match status {
            "finding" => (1, 0, 0),
            "info" => (0, 1, 0),
            "negative" => (0, 0, 1),
            _ => return,
        };
        for key in keys {
            let _ = self.conn.execute(
                "INSERT INTO lessons(key,rule_id,runs,hits,infos,negs) VALUES(?1,?2,1,?3,?4,?5)
                 ON CONFLICT(key,rule_id) DO UPDATE SET runs=runs+1,hits=hits+?3,infos=infos+?4,negs=negs+?5",
                params![key, rule_id, h, i, n],
            );
            if h == 1 {
                let _ = self.conn.execute(
                    "UPDATE lessons SET last_hit_target=?3,last_hit_evidence=?4,last_hit_ts=?5 WHERE key=?1 AND rule_id=?2",
                    params![key, rule_id, target, evidence, crate::ui::now()],
                );
            }
        }
    }

    pub fn notes_for(&self, haystack: &str) -> Vec<String> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT key,note FROM notes") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (k, n) in rows.flatten() {
                    if haystack.contains(&k) {
                        out.push(n);
                    }
                }
            }
        }
        out
    }

    pub fn add_note(&self, key: &str, note: &str) -> Result<(), String> {
        self.conn
            .execute("INSERT INTO notes(key,note,created) VALUES(?1,?2,?3)", params![key.to_lowercase(), note, crate::ui::now()])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn all_notes(&self) -> Vec<(String, String)> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT key,note FROM notes ORDER BY id") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn all_lessons(&self) -> Vec<(String, String, Lesson)> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT key,rule_id,runs,hits,infos,negs,last_hit_target,last_hit_evidence FROM lessons WHERE key LIKE '%|_%' ORDER BY hits DESC, runs DESC") {
            if let Ok(rows) = st.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, Lesson { runs: r.get(2)?, hits: r.get(3)?, infos: r.get(4)?, negs: r.get(5)?, last_hit_target: r.get(6)?, last_hit_evidence: r.get(7)? }))
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn targets(&self) -> Vec<(String, i64, i64, i64, i64)> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare(
            "SELECT t.host,t.last_seen,(SELECT COUNT(*) FROM services s WHERE s.target_id=t.id AND s.state='open'),
                    (SELECT COUNT(*) FROM runs r WHERE r.target_id=t.id),
                    (SELECT COUNT(*) FROM runs r WHERE r.target_id=t.id AND r.status='finding')
             FROM targets t ORDER BY t.last_seen DESC",
        ) {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn services_of(&self, tid: i64) -> Vec<SvcRow> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT port,proto,state,name,product,version FROM services WHERE target_id=?1 ORDER BY port") {
            if let Ok(rows) = st.query_map(params![tid], |r| {
                Ok(SvcRow { port: r.get(0)?, proto: r.get(1)?, state: r.get(2)?, name: r.get(3)?, product: r.get(4)?, version: r.get(5)? })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    /// Latest run of each (port, rule) pair.
    pub fn latest_runs(&self, tid: i64) -> Vec<RunRow> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare(
            "SELECT rule_id,port,proto,status,evidence,why,cmd,started,output_path FROM runs
             WHERE id IN (SELECT MAX(id) FROM runs WHERE target_id=?1 GROUP BY port,proto,rule_id) ORDER BY port,id",
        ) {
            if let Ok(rows) = st.query_map(params![tid], |r| {
                Ok(RunRow { rule_id: r.get(0)?, port: r.get(1)?, proto: r.get(2)?, status: r.get(3)?, evidence: r.get(4)?, why: r.get(5)?, cmd: r.get(6)?, started: r.get(7)?, output_path: r.get(8)? })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same schema `open()` would create on disk, so this never touches `BESKAR_HOME`/
    /// `~/.local/share/beskar`.
    fn mem_store() -> Store {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        Store { conn }
    }

    #[test]
    fn credentials_and_access_levels_round_trip() {
        let st = mem_store();
        let tid = st.target_id("10.10.11.5").unwrap();

        // free-text match (secretsdump/phrase style): no single port/run, FactOrigin::default()
        st.upsert_credential(tid, "CORP.LOCAL\\jsmith", "Passw0rd!", "password", "smb-netexec", FactOrigin::default(), "[+] CORP.LOCAL\\jsmith:Passw0rd! (Pwn3d!)");
        st.upsert_access_level(tid, "CORP.LOCAL\\jsmith", "admin", "smb-netexec", FactOrigin::default(), "[+] CORP.LOCAL\\jsmith:Passw0rd! (Pwn3d!)");
        // same principal+secret again should update in place, not duplicate
        st.upsert_credential(tid, "CORP.LOCAL\\jsmith", "Passw0rd!", "password", "smb-netexec", FactOrigin::default(), "seen again");

        // rule-declared match (hydra-style): has a real port/proto/service/run to pin to
        let run_id = st.insert_run(&RunRec {
            target_id: tid, port: 22, proto: "tcp".into(), rule_id: "ssh-hydra".into(), fingerprint: "ssh|OpenSSH|8.2|".into(),
            risk: "intrusive".into(), cmd: "hydra ...".into(), why: "credential guessing".into(), status: "finding".into(),
            evidence: "login: admin   password: hunter2".into(), exit_code: Some(0), secs: 4.2, output_path: "".into(), started: 1_700_000_000,
        });
        assert!(run_id > 0, "insert_run should return a positive row id");
        st.upsert_credential(tid, "admin", "hunter2", "password", "ssh-hydra", FactOrigin { run_id: Some(run_id), port: Some(22), proto: Some("tcp"), service: Some("ssh") }, "login: admin   password: hunter2");

        let creds = st.credentials_of(tid);
        assert_eq!(creds.len(), 2);
        let netexec = creds.iter().find(|c| c.principal == "CORP.LOCAL\\jsmith").expect("netexec credential");
        assert_eq!(netexec.secret, "Passw0rd!");
        assert_eq!(netexec.kind, "password");
        assert_eq!(netexec.evidence, "seen again");
        assert_eq!(netexec.run_id, None);
        let hydra = creds.iter().find(|c| c.principal == "admin").expect("hydra credential");
        assert_eq!(hydra.secret, "hunter2");
        assert_eq!(hydra.run_id, Some(run_id));
        assert_eq!(hydra.port, Some(22));
        assert_eq!(hydra.service.as_deref(), Some("ssh"));

        let lvls = st.access_levels_of(tid);
        assert_eq!(lvls.len(), 1);
        assert_eq!(lvls[0].principal, "CORP.LOCAL\\jsmith");
        assert_eq!(lvls[0].level, "admin");

        // a different target must not see these rows
        let other = st.target_id("10.10.11.9").unwrap();
        assert!(st.credentials_of(other).is_empty());
        assert!(st.access_levels_of(other).is_empty());
    }
}
