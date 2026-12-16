//! Out-of-scope filter for the fact store. Hosts that live in private, loopback or link-local
//! space (or that resolve into it) are never written to `beskar.db`, because those addresses are
//! reused across unrelated engagements and would otherwise merge them. This is a persistence-only
//! filter: scanning logic never looks at it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

/// True if `host` is an IP literal in an excluded range, or a hostname that resolves to one.
/// A hostname that fails to resolve is not excluded (nothing to match against).
pub fn excluded(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return ip_excluded(ip);
    }
    match (bare, 0u16).to_socket_addrs() {
        Ok(addrs) => addrs.into_iter().any(|a| ip_excluded(a.ip())),
        Err(_) => false,
    }
}

pub fn ip_excluded(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_excluded(v4),
        IpAddr::V6(v6) => {
            // ::ffff:10.0.0.1 is the same host as 10.0.0.1
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4_excluded(v4);
            }
            v6_excluded(v6)
        }
    }
}

fn v4_excluded(ip: Ipv4Addr) -> bool {
    let o = u32::from(ip);
    const RANGES: [(u32, u8); 5] = [
        (u32::from_be_bytes([10, 0, 0, 0]), 8),      // RFC 1918
        (u32::from_be_bytes([172, 16, 0, 0]), 12),   // RFC 1918
        (u32::from_be_bytes([192, 168, 0, 0]), 16),  // RFC 1918
        (u32::from_be_bytes([127, 0, 0, 0]), 8),     // loopback
        (u32::from_be_bytes([169, 254, 0, 0]), 16),  // link-local
    ];
    RANGES.iter().any(|&(net, bits)| {
        let mask = u32::MAX << (32 - bits as u32);
        o & mask == net & mask
    })
}

fn v6_excluded(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip == Ipv6Addr::LOCALHOST                 // ::1
        || first & 0xffc0 == 0xfe80           // fe80::/10 link-local
        || first & 0xfe00 == 0xfc00           // fc00::/7 unique local
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> bool {
        ip_excluded(s.parse().unwrap())
    }

    #[test]
    fn each_excluded_range_is_filtered() {
        // RFC 1918
        assert!(ip("10.0.0.1"));
        assert!(ip("10.255.255.254"));
        assert!(ip("172.16.0.1"));
        assert!(ip("172.31.255.255"));
        assert!(ip("192.168.1.10"));
        // loopback
        assert!(ip("127.0.0.1"));
        assert!(ip("127.200.3.4"));
        assert!(ip("::1"));
        // link-local
        assert!(ip("169.254.10.20"));
        assert!(ip("fe80::1"));
        assert!(ip("febf::1"));
        // IPv6 unique local
        assert!(ip("fc00::1"));
        assert!(ip("fd12:3456::1"));
        // IPv4-mapped IPv6 is the same host
        assert!(ip("::ffff:10.1.2.3"));
    }

    #[test]
    fn boundaries_and_in_scope_addresses_are_kept() {
        // one address either side of each excluded block
        assert!(!ip("11.0.0.1"));
        assert!(!ip("9.255.255.255"));
        assert!(!ip("172.15.255.255"));
        assert!(!ip("172.32.0.1"));
        assert!(!ip("192.167.255.255"));
        assert!(!ip("126.255.255.255"));
        assert!(!ip("128.0.0.1"));
        assert!(!ip("169.253.255.255"));
        assert!(!ip("fec0::1")); // site-local, deprecated, not in the list
        assert!(!ip("fe7f::1"));
        assert!(!ip("fbff::1"));
        // ordinary public addresses
        assert!(!ip("8.8.8.8"));
        assert!(!ip("2606:4700:4700::1111"));
    }

    #[test]
    fn hostnames_resolving_into_excluded_space_are_filtered() {
        // literal IPs go through the same path as hostnames, so check the bracketed form too
        assert!(excluded("[::1]"));
        assert!(excluded("192.168.0.1"));
        assert!(!excluded("8.8.4.4"));
        // localhost resolves to loopback on every box this runs on
        assert!(excluded("localhost"));
        // a name that cannot resolve is not excluded
        assert!(!excluded("no-such-host.invalid"));
    }
}
