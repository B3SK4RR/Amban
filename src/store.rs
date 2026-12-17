use crate::engagement::{is_stale, Facts};
use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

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

/// Path of the fact store inside `data_dir()`.
pub fn db_path() -> PathBuf {
    data_dir().join("beskar.db")
}

/// Bytes the fact store occupies on disk, including SQLite's WAL and shared-memory side files.
/// Loot directories are not counted: deleting an engagement from the store doesn't remove them.
pub fn db_bytes() -> u64 {
    let db = db_path();
    ["", "-wal", "-shm"].iter().map(|suffix| std::fs::metadata(format!("{}{}", db.display(), suffix)).map(|m| m.len()).unwrap_or(0)).sum()
}

/// Pre-engagement rows are folded into this engagement on first run after the upgrade.
pub const LEGACY_ENGAGEMENT_ID: i64 = 1;
pub const LEGACY_LABEL: &str = "legacy-pre-engagement-data";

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

/// One row of the `findings` table — an exploit candidate or scan hit wbird's graph reads as a node.
pub struct FindingRow {
    pub source: String,
    pub r#ref: String,
    pub name: String,
    pub cve: Option<String>,
    pub severity: String,
    pub source_rule: String,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub service: Option<String>,
    pub evidence: String,
}

/// One row of `beskar engagements` / the retention prompt.
#[derive(Clone, Debug)]
pub struct EngagementRow {
    pub id: i64,
    pub label: Option<String>,
    pub created: i64,
    pub last_touched: i64,
    pub targets: i64,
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
     CREATE TABLE IF NOT EXISTS engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER NOT NULL, last_touched INTEGER NOT NULL);
     CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id), host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
     CREATE TABLE IF NOT EXISTS services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id,port,proto));
     CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, proto TEXT, rule_id TEXT, fingerprint TEXT, risk TEXT, cmd TEXT, why TEXT, status TEXT, evidence TEXT, exit_code INTEGER, secs REAL, output_path TEXT, started INTEGER);
     CREATE INDEX IF NOT EXISTS runs_lookup ON runs(target_id,port,proto,rule_id);
     CREATE TABLE IF NOT EXISTS lessons(key TEXT, rule_id TEXT, runs INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, infos INTEGER DEFAULT 0, negs INTEGER DEFAULT 0, last_hit_target TEXT DEFAULT '', last_hit_evidence TEXT DEFAULT '', last_hit_ts INTEGER DEFAULT 0, PRIMARY KEY(key,rule_id));
     CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, key TEXT, note TEXT, created INTEGER);
     CREATE TABLE IF NOT EXISTS credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,secret));
     CREATE TABLE IF NOT EXISTS access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,level));
     CREATE TABLE IF NOT EXISTS findings(target_id INTEGER NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, cve TEXT, severity TEXT, port INTEGER, proto TEXT, service TEXT, source_rule TEXT, evidence TEXT, last_seen INTEGER NOT NULL, PRIMARY KEY(target_id,source,ref));";

fn es<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// Stores from before engagements had `targets(host UNIQUE)` and no engagement_id. Rebuilds the
/// table with the new shape, keeping every target id, so services/runs/credentials still point at
/// the same rows, and files all of them under the legacy engagement. Runs once; a no-op after that.
fn migrate_targets(conn: &Connection) -> Result<(), String> {
    let has_targets: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='targets'", [], |r| r.get(0)).map_err(es)?;
    if has_targets == 0 {
        return Ok(());
    }
    let has_engagement: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('targets') WHERE name='engagement_id'", [], |r| r.get(0)).map_err(es)?;
    if has_engagement > 0 {
        return Ok(());
    }
    let tx = conn.unchecked_transaction().map_err(es)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER NOT NULL, last_touched INTEGER NOT NULL);").map_err(es)?;
    tx.execute(
        "INSERT OR IGNORE INTO engagements(id,label,created,last_touched) VALUES(?1,?2,?3,?3)",
        params![LEGACY_ENGAGEMENT_ID, LEGACY_LABEL, crate::ui::now()],
    )
    .map_err(es)?;
    tx.execute_batch(&format!(
        "CREATE TABLE targets_v2(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id), host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
         INSERT INTO targets_v2(id,engagement_id,host,first_seen,last_seen,authorized_at) SELECT id,{},host,first_seen,last_seen,authorized_at FROM targets;
         DROP TABLE targets;
         ALTER TABLE targets_v2 RENAME TO targets;",
        LEGACY_ENGAGEMENT_ID
    ))
    .map_err(es)?;
    tx.commit().map_err(es)
}

impl Store {
    pub fn open() -> Result<Store, String> {
        let dir = data_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
        Store::open_at(&dir.join("beskar.db"))
    }

    pub fn open_at(path: &Path) -> Result<Store, String> {
        let conn = Connection::open(path).map_err(es)?;
        Store::init(conn)
    }

    fn init(conn: Connection) -> Result<Store, String> {
        migrate_targets(&conn)?;
        conn.execute_batch(SCHEMA).map_err(es)?;
        Ok(Store { conn })
    }

    /// Creates a new engagement row. Every hunt that isn't `--resume` starts one.
    pub fn create_engagement(&self, label: Option<&str>) -> Result<i64, String> {
        let now = crate::ui::now();
        self.conn.execute("INSERT INTO engagements(label,created,last_touched) VALUES(?1,?2,?2)", params![label, now]).map_err(es)?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn touch_engagement(&self, id: i64) {
        let _ = self.conn.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", params![id, crate::ui::now()]);
    }

    /// Resolves `--resume <id|label>`. A label must match exactly one engagement.
    pub fn resolve_engagement(&self, sel: &str) -> Result<i64, String> {
        if let Ok(id) = sel.parse::<i64>() {
            let exists: i64 = self.conn.query_row("SELECT COUNT(*) FROM engagements WHERE id=?1", params![id], |r| r.get(0)).map_err(es)?;
            return if exists > 0 { Ok(id) } else { Err(format!("no engagement #{}", id)) };
        }
        let mut st = self.conn.prepare("SELECT id FROM engagements WHERE label=?1 ORDER BY last_touched DESC").map_err(es)?;
        let ids: Vec<i64> = st.query_map(params![sel], |r| r.get(0)).map_err(es)?.flatten().collect();
        match ids.as_slice() {
            [] => Err(format!("no engagement labelled `{}`", sel)),
            [one] => Ok(*one),
            many => Err(format!("label `{}` is on {} engagements ({}); resume by id", sel, many.len(), many.iter().map(|i| format!("#{}", i)).collect::<Vec<_>>().join(", "))),
        }
    }

    /// Upserts the (engagement, host) row and returns its id. Every host gets a row, in every
    /// engagement, whatever its address space. The composite key is what keeps engagements apart.
    pub fn target_id(&self, engagement_id: i64, host: &str) -> Result<i64, String> {
        let now = crate::ui::now();
        self.conn
            .execute(
                "INSERT INTO targets(engagement_id,host,first_seen,last_seen) VALUES(?1,?2,?3,?3) ON CONFLICT(engagement_id,host) DO UPDATE SET last_seen=?3",
                params![engagement_id, host, now],
            )
            .map_err(es)?;
        self.conn.query_row("SELECT id FROM targets WHERE engagement_id=?1 AND host=?2", params![engagement_id, host], |r| r.get(0)).map_err(es)
    }

    /// The target row for (engagement, host), if this engagement has one. Never creates it.
    pub fn find_target(&self, engagement_id: i64, host: &str) -> Option<i64> {
        self.conn.query_row("SELECT id FROM targets WHERE engagement_id=?1 AND host=?2", params![engagement_id, host], |r| r.get(0)).ok()
    }

    /// Most recently seen (engagement, target) pair for a host, across all engagements.
    pub fn find_latest_target(&self, host: &str) -> Option<(i64, i64)> {
        self.conn
            .query_row("SELECT engagement_id, id FROM targets WHERE host=?1 ORDER BY last_seen DESC, id DESC LIMIT 1", params![host], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok()
    }

    pub fn authorized(&self, tid: i64) -> bool {
        self.conn
            .query_row("SELECT authorized_at FROM targets WHERE id=?1", params![tid], |r| r.get::<_, Option<i64>>(0))
            .ok()
            .flatten()
            .is_some()
    }

    pub fn authorize(&self, tid: i64) {
        let _ =self.conn.execute("UPDATE targets SET authorized_at=?2 WHERE id=?1", params![tid, crate::ui::now()]);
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
        let _ =self.conn.execute(
            "INSERT INTO credentials(target_id,principal,secret,kind,source_rule,run_id,port,proto,service,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(target_id,principal,secret) DO UPDATE SET kind=?4,source_rule=?5,run_id=?6,port=?7,proto=?8,service=?9,evidence=?10,last_seen=?11",
            params![tid, principal, secret, kind, source_rule, origin.run_id, origin.port, origin.proto, origin.service, evidence, crate::ui::now()],
        );
    }

    /// Record a confirmed access level (admin, domain_admin, root, system, ...) for a principal.
    pub fn upsert_access_level(&self, tid: i64, principal: &str, level: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        let _ =self.conn.execute(
            "INSERT INTO access_levels(target_id,principal,level,source_rule,run_id,port,proto,service,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(target_id,principal,level) DO UPDATE SET source_rule=?4,run_id=?5,port=?6,proto=?7,service=?8,evidence=?9,last_seen=?10",
            params![tid, principal, level, source_rule, origin.run_id, origin.port, origin.proto, origin.service, evidence, crate::ui::now()],
        );
    }

    /// Record a finding (exploit candidate, scan hit) wbird's graph reads as a node. Keyed on
    /// `(target_id, source, ref)` so the same hit seen twice is one row — same upsert-on-conflict
    /// shape as `upsert_credential`. `ref` is a stable id (edb path for searchsploit, template-id
    /// for nuclei); `cve` is the CVE when the source names one, else `None`.
    pub fn upsert_finding(&self, tid: i64, source: &str, r#ref: &str, name: &str, cve: Option<&str>, severity: &str, source_rule: &str, origin: FactOrigin, evidence: &str) {
        let _ = self.conn.execute(
            "INSERT INTO findings(target_id,source,ref,name,cve,severity,port,proto,service,source_rule,evidence,last_seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(target_id,source,ref) DO UPDATE SET name=?4,cve=?5,severity=?6,port=?7,proto=?8,service=?9,source_rule=?10,evidence=?11,last_seen=?12",
            params![tid, source, r#ref, name, cve, severity, origin.port, origin.proto, origin.service, source_rule, evidence, crate::ui::now()],
        );
    }

    pub fn findings_of(&self, tid: i64) -> Vec<FindingRow> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare("SELECT source,ref,name,cve,severity,source_rule,port,proto,service,evidence FROM findings WHERE target_id=?1 ORDER BY source,ref") {
            if let Ok(rows) = st.query_map(params![tid], |r| {
                Ok(FindingRow { source: r.get(0)?, r#ref: r.get(1)?, name: r.get(2)?, cve: r.get(3)?, severity: r.get(4)?, source_rule: r.get(5)?, port: r.get(6)?, proto: r.get(7)?, service: r.get(8)?, evidence: r.get(9)? })
            }) {
                out.extend(rows.flatten());
            }
        }
        out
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

    /// Every target row across engagements: (engagement id, host, last seen, open services, runs, findings).
    pub fn targets(&self) -> Vec<(i64, String, i64, i64, i64, i64)> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare(
            "SELECT t.engagement_id,t.host,t.last_seen,(SELECT COUNT(*) FROM services s WHERE s.target_id=t.id AND s.state='open'),
                    (SELECT COUNT(*) FROM runs r WHERE r.target_id=t.id),
                    (SELECT COUNT(*) FROM runs r WHERE r.target_id=t.id AND r.status='finding')
             FROM targets t ORDER BY t.last_seen DESC, t.id DESC",
        ) {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))) {
                out.extend(rows.flatten());
            }
        }
        out
    }

    pub fn engagements(&self) -> Vec<EngagementRow> {
        self.engagement_query("SELECT e.id,e.label,e.created,e.last_touched FROM engagements e ORDER BY e.last_touched DESC, e.id DESC", params![])
    }

    /// Engagements nobody has touched within the stale window, oldest first.
    pub fn stale_engagements(&self, now: i64) -> Vec<EngagementRow> {
        let cutoff = now - crate::engagement::STALE_AFTER_SECS;
        self.engagement_query("SELECT e.id,e.label,e.created,e.last_touched FROM engagements e WHERE e.last_touched < ?1 ORDER BY e.last_touched ASC, e.id ASC", params![cutoff])
            .into_iter()
            .filter(|e| is_stale(e.last_touched, now))
            .collect()
    }

    fn engagement_query(&self, sql: &str, p: &[&dyn rusqlite::ToSql]) -> Vec<EngagementRow> {
        let mut out = vec![];
        if let Ok(mut st) = self.conn.prepare(sql) {
            if let Ok(rows) = st.query_map(p, |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))) {
                for (id, label, created, last_touched) in rows.flatten() {
                    let targets: i64 = self.conn.query_row("SELECT COUNT(*) FROM targets WHERE engagement_id=?1", params![id], |r| r.get(0)).unwrap_or(0);
                    out.push(EngagementRow { id, label, created, last_touched, targets });
                }
            }
        }
        out
    }

    /// Removes one engagement and everything hanging off its targets, then compacts the file so
    /// the space is actually given back. Notes and lessons are not per-engagement and stay.
    pub fn delete_engagement(&self, id: i64) -> Result<(), String> {
        let tx = self.conn.unchecked_transaction().map_err(es)?;
        for table in ["services", "runs", "credentials", "access_levels"] {
            tx.execute(&format!("DELETE FROM {} WHERE target_id IN (SELECT id FROM targets WHERE engagement_id=?1)", table), params![id]).map_err(es)?;
        }
        tx.execute("DELETE FROM targets WHERE engagement_id=?1", params![id]).map_err(es)?;
        tx.execute("DELETE FROM engagements WHERE id=?1", params![id]).map_err(es)?;
        tx.commit().map_err(es)?;
        self.conn.execute_batch("VACUUM").map_err(es)
    }

    /// Everything one engagement holds, keyed by host so `beskar diff` can compare two of them.
    pub fn facts(&self, engagement_id: i64) -> Facts {
        let mut f = Facts::default();
        let q = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
            let mut out = vec![];
            if let Ok(mut st) = self.conn.prepare(sql) {
                let n = st.column_count();
                if let Ok(rows) = st.query_map(params![engagement_id], |r| (0..n).map(|i| r.get::<_, rusqlite::types::Value>(i)).collect()) {
                    out.extend(rows.flatten());
                }
            }
            out
        };
        let text = |v: &rusqlite::types::Value| -> String {
            match v {
                rusqlite::types::Value::Text(s) => s.clone(),
                rusqlite::types::Value::Integer(i) => i.to_string(),
                _ => String::new(),
            }
        };
        let int = |v: &rusqlite::types::Value| -> i64 {
            match v {
                rusqlite::types::Value::Integer(i) => *i,
                _ => 0,
            }
        };
        for row in q("SELECT t.host, t.authorized_at IS NOT NULL FROM targets t WHERE t.engagement_id=?1") {
            f.targets.insert(text(&row[0]), int(&row[1]) != 0);
        }
        for row in q("SELECT t.host, s.port, s.proto, s.name, s.product, s.version FROM services s JOIN targets t ON t.id=s.target_id WHERE t.engagement_id=?1 AND s.state='open'") {
            let desc = [text(&row[3]), text(&row[4]), text(&row[5])].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            f.services.insert((text(&row[0]), int(&row[1]), text(&row[2])), desc);
        }
        for row in q("SELECT t.host, c.principal, c.kind FROM credentials c JOIN targets t ON t.id=c.target_id WHERE t.engagement_id=?1") {
            f.credentials.insert((text(&row[0]), text(&row[1]), text(&row[2])));
        }
        for row in q("SELECT t.host, a.principal, a.level FROM access_levels a JOIN targets t ON t.id=a.target_id WHERE t.engagement_id=?1") {
            f.access_levels.insert((text(&row[0]), text(&row[1]), text(&row[2])));
        }
        f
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
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory store with the same init path `open()` takes, so nothing touches `BESKAR_HOME`.
    fn mem_store() -> Store {
        Store::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn svc(port: u16, name: &str) -> crate::scan::Svc {
        crate::scan::Svc { port, proto: "tcp".into(), name: name.into(), product: "prod".into(), version: "1.0".into(), extra: String::new(), tunnel: String::new(), scripts: vec![] }
    }

    #[test]
    fn credentials_and_access_levels_round_trip() {
        let st = mem_store();
        let eng = st.create_engagement(Some("roundtrip")).unwrap();
        let tid = st.target_id(eng, "203.0.113.5").unwrap();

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
        let other = st.target_id(eng, "203.0.113.9").unwrap();
        assert!(st.credentials_of(other).is_empty());
        assert!(st.access_levels_of(other).is_empty());
    }

    #[test]
    fn findings_round_trip_and_dedup() {
        let st = mem_store();
        let eng = st.create_engagement(Some("findings")).unwrap();
        let tid = st.target_id(eng, "10.10.11.5").unwrap();

        // searchsploit-style candidate: no CVE, pinned to the http service
        st.upsert_finding(tid, "searchsploit", "linux/remote/25775.rb", "Nginx 1.3.9 < 1.4.0 - Chunked Encoding Stack", None, "unknown", "wbird:searchsploit_lookup", FactOrigin { run_id: None, port: Some(443), proto: Some("tcp"), service: Some("http") }, "searchsploit nginx");
        // nuclei-style hit: has a CVE and severity
        st.upsert_finding(tid, "nuclei", "CVE-2021-23017", "nginx resolver off-by-one", Some("CVE-2021-23017"), "high", "wbird:nuclei_scan", FactOrigin::default(), "[CVE-2021-23017] [dns] [high]");
        // same (source,ref) again updates in place, not duplicate
        st.upsert_finding(tid, "nuclei", "CVE-2021-23017", "nginx resolver off-by-one (confirmed)", Some("CVE-2021-23017"), "critical", "wbird:nuclei_scan", FactOrigin::default(), "seen again");

        let found = st.findings_of(tid);
        assert_eq!(found.len(), 2, "two distinct (source,ref) findings");
        let ss = found.iter().find(|f| f.source == "searchsploit").expect("searchsploit finding");
        assert_eq!(ss.r#ref, "linux/remote/25775.rb");
        assert_eq!(ss.cve, None);
        assert_eq!(ss.port, Some(443));
        assert_eq!(ss.service.as_deref(), Some("http"));
        let nu = found.iter().find(|f| f.source == "nuclei").expect("nuclei finding");
        assert_eq!(nu.cve.as_deref(), Some("CVE-2021-23017"));
        assert_eq!(nu.severity, "critical", "the re-upsert updated severity in place");
        assert!(nu.name.contains("confirmed"));

        // a different target sees none of these
        let other = st.target_id(eng, "10.10.11.9").unwrap();
        assert!(st.findings_of(other).is_empty());
    }

    #[test]
    fn same_host_in_two_engagements_persists_independently() {
        let st = mem_store();
        let a = st.create_engagement(Some("client-a")).unwrap();
        let b = st.create_engagement(Some("client-b")).unwrap();
        let ta = st.target_id(a, "203.0.113.7").unwrap();
        let tb = st.target_id(b, "203.0.113.7").unwrap();
        // both are real rows, and they are different rows for the same host string
        assert!(ta > 0);
        assert_ne!(ta, tb);
        // re-upserting in the same engagement reuses the row, it does not duplicate it
        assert_eq!(st.target_id(a, "203.0.113.7").unwrap(), ta);

        st.upsert_service(ta, &svc(8080, "http"), "http", "fp-a");
        st.upsert_service(tb, &svc(3306, "mysql"), "mysql", "fp-b");
        st.upsert_credential(ta, "alice", "pw-a", "password", "r", FactOrigin::default(), "");
        st.upsert_credential(tb, "alice", "pw-b", "password", "r", FactOrigin::default(), "");

        let fa = st.facts(a);
        let fb = st.facts(b);
        assert_eq!(fa.services.keys().map(|k| k.1).collect::<Vec<_>>(), vec![8080]);
        assert_eq!(fb.services.keys().map(|k| k.1).collect::<Vec<_>>(), vec![3306]);
        assert_eq!(fa.credentials.len(), 1);
        assert_eq!(fb.credentials.len(), 1);
        assert_eq!(st.services_of(ta).len(), 1);
        assert_eq!(st.services_of(tb).len(), 1);
        assert_eq!(st.engagements().iter().map(|e| e.targets).collect::<Vec<_>>(), vec![1, 1]);
    }

    #[test]
    fn a_new_engagement_is_never_merged_with_an_old_one() {
        // the bug being fixed: re-hunting the same host string in a new engagement must not reuse
        // the old engagement's row, its history, or its authorization.
        let st = mem_store();
        let old = st.create_engagement(None).unwrap();
        let t_old = st.target_id(old, "homelab-router").unwrap();
        st.authorize(t_old);
        st.upsert_service(t_old, &svc(22, "ssh"), "ssh", "fp");
        let new = st.create_engagement(None).unwrap();
        let t_new = st.target_id(new, "homelab-router").unwrap();
        assert_ne!(t_old, t_new);
        assert!(!st.authorized(t_new), "authorization must not carry across engagements");
        assert!(st.services_of(t_new).is_empty());
    }

    #[test]
    fn private_range_hosts_get_real_rows_and_persist() {
        // no address space is special any more: RFC 1918, loopback and IPv6 ::1 all get a row
        let st = mem_store();
        let eng = st.create_engagement(None).unwrap();
        let hosts = ["192.168.1.1", "127.0.0.1", "10.0.0.5", "::1"];
        let ids: Vec<i64> = hosts.iter().map(|h| st.target_id(eng, h).unwrap()).collect();
        assert!(ids.iter().all(|&t| t > 0), "every private-range host must get a real row, got {:?}", ids);
        assert_eq!(ids.iter().collect::<std::collections::HashSet<_>>().len(), hosts.len());

        let tid = ids[0];
        st.upsert_service(tid, &svc(80, "http"), "http", "fp");
        st.upsert_credential(tid, "p", "s", "password", "r", FactOrigin::default(), "");
        st.upsert_access_level(tid, "p", "root", "r", FactOrigin::default(), "");
        let run = st.insert_run(&RunRec { target_id: tid, port: 80, proto: "tcp".into(), rule_id: "r".into(), fingerprint: "f".into(), risk: "safe".into(), cmd: "c".into(), why: "w".into(), status: "info".into(), evidence: "e".into(), exit_code: Some(0), secs: 0.1, output_path: String::new(), started: 1 });
        assert!(run > 0);
        st.authorize(tid);
        assert!(st.authorized(tid));
        assert_eq!(st.services_of(tid).len(), 1);
        assert_eq!(st.credentials_of(tid).len(), 1);
        assert_eq!(st.access_levels_of(tid).len(), 1);
        assert_eq!(st.engagements()[0].targets, hosts.len() as i64);
        // the facts view that `beskar diff` reads sees the private host too
        assert!(st.facts(eng).targets.contains_key("192.168.1.1"));
    }

    #[test]
    fn same_private_host_in_two_engagements_is_independent() {
        // the real requirement: a private IP seen in one engagement must neither skip nor merge
        // with the same string in another. Two rows, each with its own history and facts.
        let st = mem_store();
        let a = st.create_engagement(Some("client-a")).unwrap();
        let b = st.create_engagement(Some("client-b")).unwrap();
        let ta = st.target_id(a, "192.168.1.1").unwrap();
        let tb = st.target_id(b, "192.168.1.1").unwrap();
        assert!(ta > 0 && tb > 0);
        assert_ne!(ta, tb, "same host string in two engagements must be two rows");
        assert_eq!(st.target_id(a, "192.168.1.1").unwrap(), ta, "re-upsert in the same engagement reuses its row");

        st.upsert_service(ta, &svc(8080, "http"), "http", "fp-a");
        st.upsert_service(tb, &svc(3306, "mysql"), "mysql", "fp-b");
        st.authorize(ta);
        // authorization on one engagement's row does not leak to the other
        assert!(st.authorized(ta));
        assert!(!st.authorized(tb));
        assert!(st.find_target(a, "192.168.1.1") == Some(ta) && st.find_target(b, "192.168.1.1") == Some(tb));

        // each engagement is fully testable and diffable on its own
        let fa = st.facts(a);
        let fb = st.facts(b);
        assert_eq!(fa.services.keys().map(|k| k.1).collect::<Vec<_>>(), vec![8080]);
        assert_eq!(fb.services.keys().map(|k| k.1).collect::<Vec<_>>(), vec![3306]);
        assert_eq!(fa.targets.get("192.168.1.1"), Some(&true));
        assert_eq!(fb.targets.get("192.168.1.1"), Some(&false));
        assert_eq!(st.services_of(ta).len(), 1);
        assert_eq!(st.services_of(tb).len(), 1);

        // deleting one engagement leaves the other's copy of the host untouched
        st.delete_engagement(a).unwrap();
        assert_eq!(st.find_target(b, "192.168.1.1"), Some(tb));
        assert_eq!(st.services_of(tb).len(), 1);
    }

    #[test]
    fn resume_by_id_or_label_and_reject_ambiguous_labels() {
        let st = mem_store();
        let a = st.create_engagement(Some("acme")).unwrap();
        assert_eq!(st.resolve_engagement(&a.to_string()).unwrap(), a);
        assert_eq!(st.resolve_engagement("acme").unwrap(), a);
        assert!(st.resolve_engagement("nope").is_err());
        assert!(st.resolve_engagement("999").is_err());
        let _dup = st.create_engagement(Some("acme")).unwrap();
        let err = st.resolve_engagement("acme").unwrap_err();
        assert!(err.contains("resume by id"), "got: {}", err);
    }

    #[test]
    fn delete_removes_only_that_engagements_rows() {
        let st = mem_store();
        let a = st.create_engagement(Some("gone")).unwrap();
        let b = st.create_engagement(Some("keep")).unwrap();
        let ta = st.target_id(a, "host-a.example").unwrap();
        let tb = st.target_id(b, "host-b.example").unwrap();
        st.upsert_service(ta, &svc(80, "http"), "http", "fp");
        st.upsert_service(tb, &svc(443, "https"), "https", "fp");
        st.upsert_credential(ta, "u", "p", "password", "r", FactOrigin::default(), "");
        st.delete_engagement(a).unwrap();
        let ids: Vec<i64> = st.engagements().iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![b]);
        assert!(st.facts(a).targets.is_empty());
        assert_eq!(st.services_of(tb).len(), 1);
    }

    #[test]
    fn stale_engagements_are_found_by_last_touched() {
        let st = mem_store();
        let old = st.create_engagement(Some("old")).unwrap();
        let fresh = st.create_engagement(Some("fresh")).unwrap();
        let now = crate::ui::now();
        st.conn.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", params![old, now - crate::engagement::STALE_AFTER_SECS - 10]).unwrap();
        st.conn.execute("UPDATE engagements SET last_touched=?2 WHERE id=?1", params![fresh, now]).unwrap();
        let stale: Vec<i64> = st.stale_engagements(now).iter().map(|e| e.id).collect();
        assert_eq!(stale, vec![old]);
    }

    #[test]
    fn migrates_pre_engagement_store_into_legacy_engagement() {
        // a store as the previous release wrote it: targets(host UNIQUE), no engagements table
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE targets(id INTEGER PRIMARY KEY, host TEXT UNIQUE NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER);
             INSERT INTO targets(id,host,first_seen,last_seen,authorized_at) VALUES(7,'10.1.1.1',100,200,300),(9,'legacy.box',100,150,NULL);
             CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id,port,proto));
             INSERT INTO services(target_id,port,proto,state,name,product,version) VALUES(7,22,'tcp','open','ssh','','');",
        )
        .unwrap();
        let st = Store::init(conn).unwrap();

        // legacy engagement exists and owns both old rows, with their ids unchanged
        let legacy = st.engagements();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].id, LEGACY_ENGAGEMENT_ID);
        assert_eq!(legacy[0].label.as_deref(), Some(LEGACY_LABEL));
        assert_eq!(legacy[0].targets, 2);
        assert_eq!(st.find_latest_target("10.1.1.1"), Some((LEGACY_ENGAGEMENT_ID, 7)));
        assert!(st.authorized(7));
        assert_eq!(st.services_of(7).len(), 1, "services still point at the migrated target id");

        // a new engagement can reuse the host string without colliding with the legacy row
        let new = st.create_engagement(Some("new")).unwrap();
        let t_new = st.target_id(new, "legacy.box").unwrap();
        assert_ne!(t_new, 9);
        assert!(!st.authorized(t_new));

        // running the migration again is a no-op: same rows, no second legacy engagement
        migrate_targets(&st.conn).unwrap();
        assert_eq!(st.engagements().len(), 2);
        assert_eq!(st.find_latest_target("10.1.1.1"), Some((LEGACY_ENGAGEMENT_ID, 7)));
    }
}
