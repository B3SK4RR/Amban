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

impl Store {
    pub fn open() -> Result<Store, String> {
        let dir = data_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
        let conn = Connection::open(dir.join("beskar.db")).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, host TEXT UNIQUE NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER);
             CREATE TABLE IF NOT EXISTS services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id,port,proto));
             CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, proto TEXT, rule_id TEXT, fingerprint TEXT, risk TEXT, cmd TEXT, why TEXT, status TEXT, evidence TEXT, exit_code INTEGER, secs REAL, output_path TEXT, started INTEGER);
             CREATE INDEX IF NOT EXISTS runs_lookup ON runs(target_id,port,proto,rule_id);
             CREATE TABLE IF NOT EXISTS lessons(key TEXT, rule_id TEXT, runs INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, infos INTEGER DEFAULT 0, negs INTEGER DEFAULT 0, last_hit_target TEXT DEFAULT '', last_hit_evidence TEXT DEFAULT '', last_hit_ts INTEGER DEFAULT 0, PRIMARY KEY(key,rule_id));
             CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, key TEXT, note TEXT, created INTEGER);",
        )
        .map_err(|e| e.to_string())?;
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

    pub fn insert_run(&self, r: &RunRec) {
        let _ = self.conn.execute(
            "INSERT INTO runs(target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![r.target_id, r.port, r.proto, r.rule_id, r.fingerprint, r.risk, r.cmd, r.why, r.status, r.evidence, r.exit_code, r.secs, r.output_path, r.started],
        );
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
