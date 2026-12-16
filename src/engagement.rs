//! Engagement-level helpers: what `beskar diff` compares, and the store-quota math behind the
//! retention prompt. Everything here is pure so it can be tested without a store or a terminal.

use std::collections::{BTreeMap, BTreeSet};

/// Default soft quota for `beskar.db`, in GiB. Override with `--quota-gb`.
pub const DEFAULT_QUOTA_GB: f64 = 10.0;
/// The prompt fires once the store reaches this fraction of the quota.
pub const WARN_FRACTION: f64 = 0.75;
/// "Older than 3 months", counted as 90 days.
pub const STALE_AFTER_SECS: i64 = 90 * 86_400;

/// Everything one engagement holds, keyed by host string so two engagements can be compared.
/// Only ever built from a single engagement's rows; nothing here pairs engagements on its own.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct Facts {
    /// host -> authorized?
    pub targets: BTreeMap<String, bool>,
    /// (host, port, proto) -> "name product version"
    pub services: BTreeMap<(String, i64, String), String>,
    /// (host, principal, kind). The secret is deliberately not part of the key or the output.
    pub credentials: BTreeSet<(String, String, String)>,
    /// (host, principal, level)
    pub access_levels: BTreeSet<(String, String, String)>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Change {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Diff {
    pub targets: Change,
    pub services: Change,
    pub credentials: Change,
    pub access_levels: Change,
}

/// What changed going from engagement `a` to engagement `b`.
pub fn diff(a: &Facts, b: &Facts) -> Diff {
    let mut d = Diff::default();

    for host in b.targets.keys().filter(|h| !a.targets.contains_key(*h)) {
        d.targets.added.push(host.clone());
    }
    for host in a.targets.keys().filter(|h| !b.targets.contains_key(*h)) {
        d.targets.removed.push(host.clone());
    }

    for (k, v) in &b.services {
        match a.services.get(k) {
            None => d.services.added.push(format!("{} {}/{} {}", k.0, k.1, k.2, v)),
            Some(old) if old != v => d.services.changed.push(format!("{} {}/{}: `{}` -> `{}`", k.0, k.1, k.2, old, v)),
            _ => {}
        }
    }
    for (k, v) in &a.services {
        if !b.services.contains_key(k) {
            d.services.removed.push(format!("{} {}/{} {}", k.0, k.1, k.2, v));
        }
    }

    for c in b.credentials.difference(&a.credentials) {
        d.credentials.added.push(format!("{} {} ({})", c.0, c.1, c.2));
    }
    for c in a.credentials.difference(&b.credentials) {
        d.credentials.removed.push(format!("{} {} ({})", c.0, c.1, c.2));
    }

    for l in b.access_levels.difference(&a.access_levels) {
        d.access_levels.added.push(format!("{} {} {}", l.0, l.1, l.2));
    }
    for l in a.access_levels.difference(&b.access_levels) {
        d.access_levels.removed.push(format!("{} {} {}", l.0, l.1, l.2));
    }

    d
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        [&self.targets, &self.services, &self.credentials, &self.access_levels].iter().all(|c| c.added.is_empty() && c.removed.is_empty() && c.changed.is_empty())
    }

    /// Plain-text rendering used by `beskar diff`. `a_label` and `b_label` name the two sides.
    pub fn render(&self, a_label: &str, b_label: &str) -> String {
        let mut out = format!("  diff: {} -> {}\n", a_label, b_label);
        if self.is_empty() {
            out.push_str("  no differences in targets, services, credentials or access levels.\n");
            return out;
        }
        let sections: [(&str, &Change); 4] = [("targets", &self.targets), ("services", &self.services), ("credentials", &self.credentials), ("access_levels", &self.access_levels)];
        for (name, c) in sections {
            if c.added.is_empty() && c.removed.is_empty() && c.changed.is_empty() {
                continue;
            }
            out.push_str(&format!("\n  {}\n", name));
            for x in &c.added {
                out.push_str(&format!("    + {}\n", x));
            }
            for x in &c.removed {
                out.push_str(&format!("    - {}\n", x));
            }
            for x in &c.changed {
                out.push_str(&format!("    ~ {}\n", x));
            }
        }
        out
    }
}

/// Quota in bytes for a GiB figure.
pub fn quota_bytes(gb: f64) -> u64 {
    (gb * 1024.0 * 1024.0 * 1024.0) as u64
}

/// True once the store has reached 75% of its quota.
pub fn over_threshold(used: u64, quota: u64) -> bool {
    used as f64 >= quota as f64 * WARN_FRACTION
}

/// True if an engagement hasn't been touched within the stale window as of `now`.
pub fn is_stale(last_touched: i64, now: i64) -> bool {
    last_touched < now - STALE_AFTER_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(host: &str) -> Facts {
        let mut f = Facts::default();
        f.targets.insert(host.into(), true);
        f
    }

    #[test]
    fn diff_reports_added_removed_and_changed() {
        let mut a = facts("10.0.0.5");
        a.targets.insert("gone.example".into(), true);
        a.services.insert(("10.0.0.5".into(), 22, "tcp".into()), "ssh OpenSSH 7.2".into());
        a.services.insert(("10.0.0.5".into(), 80, "tcp".into()), "http nginx 1.18".into());
        a.credentials.insert(("10.0.0.5".into(), "admin".into(), "password".into()));

        let mut b = facts("10.0.0.5");
        b.targets.insert("new.example".into(), false);
        b.services.insert(("10.0.0.5".into(), 22, "tcp".into()), "ssh OpenSSH 8.9".into()); // version bump
        b.services.insert(("10.0.0.5".into(), 443, "tcp".into()), "https Apache 2.4".into());
        b.credentials.insert(("10.0.0.5".into(), "admin".into(), "password".into())); // unchanged
        b.credentials.insert(("10.0.0.5".into(), "root".into(), "ntlm_hash".into()));
        b.access_levels.insert(("10.0.0.5".into(), "root".into(), "root".into()));

        let d = diff(&a, &b);
        assert_eq!(d.targets.added, vec!["new.example"]);
        assert_eq!(d.targets.removed, vec!["gone.example"]);
        assert_eq!(d.services.added, vec!["10.0.0.5 443/tcp https Apache 2.4"]);
        assert_eq!(d.services.removed, vec!["10.0.0.5 80/tcp http nginx 1.18"]);
        assert_eq!(d.services.changed, vec!["10.0.0.5 22/tcp: `ssh OpenSSH 7.2` -> `ssh OpenSSH 8.9`"]);
        assert_eq!(d.credentials.added, vec!["10.0.0.5 root (ntlm_hash)"]);
        assert!(d.credentials.removed.is_empty());
        assert_eq!(d.access_levels.added, vec!["10.0.0.5 root root"]);
        assert!(!d.is_empty());
    }

    #[test]
    fn diff_of_identical_engagements_is_empty() {
        let a = facts("10.0.0.5");
        let d = diff(&a, &a.clone());
        assert!(d.is_empty());
        assert!(d.render("#1", "#2").contains("no differences"));
    }

    #[test]
    fn same_host_in_two_engagements_is_compared_not_merged() {
        // the bug being fixed: 127.0.0.1 in two unrelated engagements. Each side keeps its own
        // services, and the diff reports what differs rather than treating them as one row.
        let mut a = facts("127.0.0.1");
        a.services.insert(("127.0.0.1".into(), 8080, "tcp".into()), "http Jetty 9".into());
        let mut b = facts("127.0.0.1");
        b.services.insert(("127.0.0.1".into(), 3306, "tcp".into()), "mysql MySQL 8".into());
        let d = diff(&a, &b);
        assert_eq!(d.services.added, vec!["127.0.0.1 3306/tcp mysql MySQL 8"]);
        assert_eq!(d.services.removed, vec!["127.0.0.1 8080/tcp http Jetty 9"]);
        assert!(d.targets.added.is_empty() && d.targets.removed.is_empty());
    }

    #[test]
    fn quota_threshold_fires_at_75_percent_and_not_below() {
        let quota = quota_bytes(DEFAULT_QUOTA_GB);
        assert_eq!(quota, 10 * 1024 * 1024 * 1024);
        let seventy_five = quota / 4 * 3; // exact: quota is a whole number of GiB
        assert!(over_threshold(seventy_five, quota));
        assert!(over_threshold(quota, quota));
        assert!(!over_threshold(seventy_five - 1, quota));
        assert!(!over_threshold(0, quota));
        // a smaller configured quota moves the threshold with it
        let two_gb = quota_bytes(2.0);
        assert!(over_threshold(quota_bytes(1.5), two_gb));
        assert!(!over_threshold(quota_bytes(1.4), two_gb));
    }

    #[test]
    fn stale_means_older_than_ninety_days() {
        let now = 1_800_000_000;
        assert!(is_stale(now - STALE_AFTER_SECS - 1, now));
        assert!(!is_stale(now - STALE_AFTER_SECS, now));
        assert!(!is_stale(now, now));
    }
}
