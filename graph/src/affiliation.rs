//! Operator and network affiliation metadata for exit-independent relay selection.
//!
//! Each node can carry its on-chain Safe address, Safe owner addresses, and announced IPv4/IPv6
//! addresses. [`AffiliationConfig`] controls which signals are compared and at what prefix
//! granularity (defaulting to IPv4 `/16` and IPv6 `/32`, matching Tor's distinct-subnet rule).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hopr_api::{Address, Multiaddr, types::primitive::multiaddr::Protocol};

/// Default IPv4 prefix length used to group nodes on the same network (`/16`).
pub const DEFAULT_IPV4_PREFIX_LEN: u8 = 16;

/// Default IPv6 prefix length used to group nodes on the same network (`/32`).
pub const DEFAULT_IPV6_PREFIX_LEN: u8 = 32;

/// Policy governing relay exclusion based on operator and network affiliation.
///
/// Embedded inside [`ChannelGraphConfig`](crate::ChannelGraphConfig) so path exclusion is tuned
/// alongside edge penalties and starvation thresholds rather than hardcoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, smart_default::SmartDefault)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct AffiliationConfig {
    /// Master switch for exit-affiliation exclusion. When `false` (the default), exclusion checks are a no-op and
    /// path selection behaves as it did before this feature existed. Operators opt in.
    #[default(false)]
    pub enabled: bool,
    /// Exclude relays registered under the same on-chain Safe address.
    #[default(true)]
    pub match_safe: bool,
    /// Exclude relays whose Safe shares any owner address with the exit's (or an earlier relay's) Safe.
    #[default(true)]
    pub match_safe_owner: bool,
    /// IPv4 prefix length in `1..=32` for subnet exclusion; `None` disables IPv4 prefix matching.
    #[default(Some(DEFAULT_IPV4_PREFIX_LEN))]
    pub ipv4_prefix_len: Option<u8>,
    /// IPv6 prefix length in `1..=128` for subnet exclusion; `None` disables IPv6 prefix matching.
    #[default(Some(DEFAULT_IPV6_PREFIX_LEN))]
    pub ipv6_prefix_len: Option<u8>,
    /// Ignore non-global IPs (loopback, RFC1918, ULA, link-local, CGNAT, multicast, reserved)
    /// so local clusters and integration tests do not collapse all relays into one subnet.
    #[default(true)]
    pub ignore_non_global_ips: bool,
    /// Exclude relays affiliated with earlier relays already chosen on the same path (Tor-style
    /// pairwise distinctness across all hops in addition to the exit).
    #[default(true)]
    pub enforce_distinct_relays: bool,
    /// Whether callers (such as the path selector) should fall back to an unconstrained search
    /// when exclusion eliminates every candidate path. `false` enforces Tor-style hard exclusion.
    #[default(true)]
    pub fallback_when_exhausted: bool,
}

impl AffiliationConfig {
    /// Validates prefix lengths without silently clamping out-of-range values.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(len) = self.ipv4_prefix_len
            && !(1..=32).contains(&len)
        {
            return Err(format!("ipv4_prefix_len must be in 1..=32, got {len}"));
        }
        if let Some(len) = self.ipv6_prefix_len
            && !(1..=128).contains(&len)
        {
            return Err(format!("ipv6_prefix_len must be in 1..=128, got {len}"));
        }
        Ok(())
    }
}

/// Returns `true` for globally routable unicast IPv4 addresses.
///
/// Mirrors Rust's unstable `Ipv4Addr::is_global` so local clusters, Docker networks, CGNAT, and
/// RFC documentation ranges do not collapse distinct relays into one subnet.
fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    let is_this_network = a == 0; // 0.0.0.0/8 (RFC 1122)
    let is_cgnat = a == 100 && (64..=127).contains(&b); // 100.64.0.0/10 (RFC 6598)
    // 192.0.0.0/24 (RFC 6890), except the globally reachable PCP (.9) and TURN (.10) anycast addresses.
    let is_ietf_protocol = a == 192 && b == 0 && c == 0 && !matches!(d, 9 | 10);
    let is_6a44_anycast = ip == Ipv4Addr::new(192, 88, 99, 2); // 6a44 anycast 192.88.99.2/32 (RFC 6751), not globally reachable
    let is_benchmarking = a == 198 && (18..=19).contains(&b); // 198.18.0.0/15 (RFC 2544)
    let is_reserved = a >= 240; // 240.0.0.0/4

    !(is_this_network
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_cgnat
        || is_ietf_protocol
        || is_6a44_anycast
        || is_benchmarking
        || is_reserved)
}

/// Returns `true` for globally reachable unicast IPv6 addresses.
///
/// Mirrors Rust's unstable `Ipv6Addr::is_global`: every allocation the IANA IPv6 special-purpose
/// registry marks as not globally reachable (including the local-use NAT64 prefix `64:ff9b:1::/48`
/// and documentation ranges) is reusable across independent networks, so it must not match.
/// <https://www.iana.org/assignments/iana-ipv6-special-registry/>
fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let is_nat64_local_use = segs[..3] == [0x0064, 0xff9b, 0x0001]; // 64:ff9b:1::/48 (RFC 8215)
    let is_discard = segs[..4] == [0x0100, 0, 0, 0]; // 100::/64 (RFC 6666)
    let is_dummy_prefix = segs[..4] == [0x0100, 0, 0, 1]; // 100:0:0:1::/64 (RFC 9780)
    // 2001::/23 (RFC 2928) is not global except for the registry's globally reachable sub-allocations.
    let is_ietf_protocol = segs[0] == 0x2001
        && segs[1] < 0x0200
        && !(ip == Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1) // PCP anycast
            || ip == Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 2) // TURN anycast
            || ip == Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 3) // DNS-SD SRP anycast
            || segs[1] == 0x0003 // AMT 2001:3::/32
            || (segs[1] == 0x0004 && segs[2] == 0x0112) // AS112-v6 2001:4:112::/48
            || (0x0020..=0x003f).contains(&segs[1])); // ORCHIDv2 and drone remote ID 2001:20::/27
    let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 (RFC 3849)
        || (segs[0] == 0x3fff && segs[1] < 0x1000); // 3fff::/20 (RFC 9637)
    let is_srv6_sid = segs[0] == 0x5f00; // 5f00::/16 (RFC 9602)
    let is_ipv4_mapped = ip.to_ipv4_mapped().is_some();
    let is_site_local = segs[0] & 0xffc0 == 0xfec0; // fec0::/10 (deprecated, RFC 3879)

    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || is_nat64_local_use
        || is_discard
        || is_dummy_prefix
        || is_ietf_protocol
        || is_documentation
        || is_srv6_sid
        || is_ipv4_mapped
        || is_site_local)
}

/// Masks an IPv4 address down to its leading `prefix_len` bits (`1..=32`).
fn ipv4_prefix(ip: Ipv4Addr, prefix_len: u8) -> u32 {
    let shift = 32u32.saturating_sub(u32::from(prefix_len));
    let mask = if shift >= 32 { 0 } else { u32::MAX << shift };
    u32::from(ip) & mask
}

/// Masks an IPv6 address down to its leading `prefix_len` bits (`1..=128`).
fn ipv6_prefix(ip: Ipv6Addr, prefix_len: u8) -> u128 {
    let shift = 128u32.saturating_sub(u32::from(prefix_len));
    let mask = if shift >= 128 { 0 } else { u128::MAX << shift };
    u128::from(ip) & mask
}

/// Which affiliation signal caused two nodes to be treated as non-independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AffiliationMatch {
    /// Both nodes belong to the same on-chain Safe contract.
    SameSafe,
    /// Both nodes' Safes share at least one owner address.
    SameSafeOwner,
    /// Both nodes share an IPv4 network prefix at the configured prefix length.
    SameIpv4Prefix,
    /// Both nodes share an IPv6 network prefix at the configured prefix length.
    SameIpv6Prefix,
}

/// Operator and network affiliation attributes recorded for a graph node.
///
/// Missing fields are treated as unknown (fail-open): two nodes with empty or absent metadata
/// never match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NodeAffiliation {
    /// On-chain Safe address associated with the node, if known.
    pub safe: Option<Address>,
    /// Owners of the node's Safe contract (a Safe can have multiple owners).
    pub safe_owners: Vec<Address>,
    /// Announced IPv4 addresses for the node.
    pub ipv4_addrs: Vec<Ipv4Addr>,
    /// Announced IPv6 addresses for the node.
    pub ipv6_addrs: Vec<Ipv6Addr>,
}

impl NodeAffiliation {
    /// Sets the node's on-chain Safe address.
    pub fn with_safe(mut self, safe: Address) -> Self {
        self.safe = Some(safe);
        self
    }

    /// Appends Safe owner addresses, deduplicating entries.
    pub fn with_safe_owners(mut self, owners: impl IntoIterator<Item = Address>) -> Self {
        for owner in owners {
            if !self.safe_owners.contains(&owner) {
                self.safe_owners.push(owner);
            }
        }
        self
    }

    /// Appends IPv4 addresses, deduplicating entries.
    pub fn with_ipv4_addrs(mut self, addrs: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        for addr in addrs {
            if !self.ipv4_addrs.contains(&addr) {
                self.ipv4_addrs.push(addr);
            }
        }
        self
    }

    /// Appends IPv6 addresses, deduplicating entries.
    pub fn with_ipv6_addrs(mut self, addrs: impl IntoIterator<Item = Ipv6Addr>) -> Self {
        for addr in addrs {
            if !self.ipv6_addrs.contains(&addr) {
                self.ipv6_addrs.push(addr);
            }
        }
        self
    }

    /// Appends IPv4 and IPv6 addresses, deduplicating entries.
    pub fn with_ip_addrs(mut self, addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        for addr in addrs {
            match addr {
                IpAddr::V4(v4) => {
                    if !self.ipv4_addrs.contains(&v4) {
                        self.ipv4_addrs.push(v4);
                    }
                }
                IpAddr::V6(v6) => {
                    if !self.ipv6_addrs.contains(&v6) {
                        self.ipv6_addrs.push(v6);
                    }
                }
            }
        }
        self
    }

    /// Extracts all IPv4 and IPv6 addresses from announced multiaddresses, deduplicating entries.
    pub fn with_multiaddrs<'a>(mut self, addrs: impl IntoIterator<Item = &'a Multiaddr>) -> Self {
        for multiaddr in addrs {
            for protocol in multiaddr.iter() {
                match protocol {
                    Protocol::Ip4(v4) if !self.ipv4_addrs.contains(&v4) => {
                        self.ipv4_addrs.push(v4);
                    }
                    Protocol::Ip6(v6) if !self.ipv6_addrs.contains(&v6) => {
                        self.ipv6_addrs.push(v6);
                    }
                    _ => {}
                }
            }
        }
        self
    }

    /// Returns `true` when no affiliation signals are populated.
    pub fn is_empty(&self) -> bool {
        self.safe.is_none() && self.safe_owners.is_empty() && self.ipv4_addrs.is_empty() && self.ipv6_addrs.is_empty()
    }

    /// Returns the first configured affiliation signal shared by `self` and `other`, if any.
    pub fn match_reason(&self, other: &Self, config: &AffiliationConfig) -> Option<AffiliationMatch> {
        if !config.enabled {
            return None;
        }
        if config.match_safe
            && let (Some(a), Some(b)) = (self.safe, other.safe)
            && a == b
        {
            return Some(AffiliationMatch::SameSafe);
        }
        if config.match_safe_owner && self.safe_owners.iter().any(|owner| other.safe_owners.contains(owner)) {
            return Some(AffiliationMatch::SameSafeOwner);
        }
        if let Some(prefix_len) = config.ipv4_prefix_len {
            // IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) represent IPv4 endpoints and are
            // evaluated under the IPv4 prefix rule rather than IPv6 (which would otherwise either
            // evade matching against a raw IPv4 address or falsely collide all mapped addresses on
            // the shared `::ffff:0:0/96` prefix).
            let v4_eligible = |ip: Ipv4Addr| !config.ignore_non_global_ips || is_global_ipv4(ip);
            let self_v4 = || {
                self.ipv4_addrs
                    .iter()
                    .copied()
                    .chain(self.ipv6_addrs.iter().filter_map(|v6| v6.to_ipv4_mapped()))
                    .filter(|&ip| v4_eligible(ip))
            };
            let other_v4 = || {
                other
                    .ipv4_addrs
                    .iter()
                    .copied()
                    .chain(other.ipv6_addrs.iter().filter_map(|v6| v6.to_ipv4_mapped()))
                    .filter(|&ip| v4_eligible(ip))
            };
            let matched = self_v4().any(|a| {
                let p = ipv4_prefix(a, prefix_len);
                other_v4().any(|b| ipv4_prefix(b, prefix_len) == p)
            });
            if matched {
                return Some(AffiliationMatch::SameIpv4Prefix);
            }
        }
        if let Some(prefix_len) = config.ipv6_prefix_len {
            let v6_eligible =
                |ip: &Ipv6Addr| ip.to_ipv4_mapped().is_none() && (!config.ignore_non_global_ips || is_global_ipv6(*ip));
            let matched = self.ipv6_addrs.iter().filter(|ip| v6_eligible(ip)).any(|a| {
                let p = ipv6_prefix(*a, prefix_len);
                other
                    .ipv6_addrs
                    .iter()
                    .filter(|ip| v6_eligible(ip))
                    .any(|b| ipv6_prefix(*b, prefix_len) == p)
            });
            if matched {
                return Some(AffiliationMatch::SameIpv6Prefix);
            }
        }
        None
    }

    /// Returns `true` when `self` and `other` share at least one enabled affiliation signal.
    pub fn shares_affiliation_with(&self, other: &Self, config: &AffiliationConfig) -> bool {
        self.match_reason(other, config).is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hopr_api::{Address, Multiaddr, types::primitive::prelude::BytesRepresentable};

    use super::*;

    fn enabled() -> AffiliationConfig {
        AffiliationConfig {
            enabled: true,
            ..AffiliationConfig::default()
        }
    }

    fn addr(byte: u8) -> Address {
        Address::from([byte; Address::SIZE])
    }

    #[test]
    fn affiliation_config_should_validate_defaults_and_reject_out_of_range_prefixes() {
        let defaults = AffiliationConfig::default();
        assert!(!defaults.enabled);
        assert!(defaults.match_safe);
        assert!(defaults.match_safe_owner);
        assert_eq!(defaults.ipv4_prefix_len, Some(16));
        assert_eq!(defaults.ipv6_prefix_len, Some(32));
        assert!(defaults.ignore_non_global_ips);
        assert!(defaults.enforce_distinct_relays);
        assert!(defaults.fallback_when_exhausted);
        assert!(defaults.validate().is_ok());

        for bad_v4 in [0u8, 33, 255] {
            let cfg = AffiliationConfig {
                ipv4_prefix_len: Some(bad_v4),
                ..AffiliationConfig::default()
            };
            assert!(cfg.validate().is_err(), "ipv4 prefix /{bad_v4} must be rejected");
        }

        for bad_v6 in [0u8, 129, 255] {
            let cfg = AffiliationConfig {
                ipv6_prefix_len: Some(bad_v6),
                ..AffiliationConfig::default()
            };
            assert!(cfg.validate().is_err(), "ipv6 prefix /{bad_v6} must be rejected");
        }

        let disabled_prefixes = AffiliationConfig {
            ipv4_prefix_len: None,
            ipv6_prefix_len: None,
            ..AffiliationConfig::default()
        };
        assert!(disabled_prefixes.validate().is_ok());
    }

    #[test]
    fn affiliation_should_match_each_configured_signal_independently() {
        let cfg = enabled();

        // Safe match
        let a = NodeAffiliation::default().with_safe(addr(1));
        let b = NodeAffiliation::default().with_safe(addr(1));
        let c = NodeAffiliation::default().with_safe(addr(2));
        assert_eq!(a.match_reason(&b, &cfg), Some(AffiliationMatch::SameSafe));
        assert_eq!(a.match_reason(&c, &cfg), None);

        // Multi-owner Safe intersection
        let o1 = NodeAffiliation::default().with_safe_owners([addr(10), addr(11)]);
        let o2 = NodeAffiliation::default().with_safe_owners([addr(11), addr(12)]);
        let o3 = NodeAffiliation::default().with_safe_owners([addr(13)]);
        assert_eq!(o1.match_reason(&o2, &cfg), Some(AffiliationMatch::SameSafeOwner));
        assert_eq!(o1.match_reason(&o3, &cfg), None);

        // IPv4 /16 match (global addresses)
        let v4_a = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(198, 51, 10, 1)]);
        let v4_b = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(198, 51, 200, 9)]);
        let v4_c = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(198, 52, 10, 1)]);
        // 198.51.100.0/24 is TEST-NET-2 (documentation), so 198.51.10.1 and 198.51.200.9 are global.
        assert_eq!(v4_a.match_reason(&v4_b, &cfg), Some(AffiliationMatch::SameIpv4Prefix));
        assert_eq!(v4_a.match_reason(&v4_c, &cfg), None);

        // IPv6 /32 match (global addresses)
        let v6_a = NodeAffiliation::default().with_ipv6_addrs(["2a01:4f8:100::1".parse::<Ipv6Addr>().unwrap()]);
        let v6_b = NodeAffiliation::default().with_ipv6_addrs(["2a01:4f8:999::2".parse::<Ipv6Addr>().unwrap()]);
        let v6_c = NodeAffiliation::default().with_ipv6_addrs(["2a01:4f9:100::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(v6_a.match_reason(&v6_b, &cfg), Some(AffiliationMatch::SameIpv6Prefix));
        assert_eq!(v6_a.match_reason(&v6_c, &cfg), None);
    }

    #[test]
    fn affiliation_should_ignore_non_global_ips_by_default_and_respect_override() {
        let default_cfg = enabled();
        let include_local_cfg = AffiliationConfig {
            ignore_non_global_ips: false,
            ..enabled()
        };

        for (ip1, ip2) in [
            (Ipv4Addr::new(0, 1, 2, 3), Ipv4Addr::new(0, 1, 9, 9)),
            (Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 1, 2)),
            (Ipv4Addr::new(10, 0, 1, 1), Ipv4Addr::new(10, 0, 2, 2)),
            (Ipv4Addr::new(172, 17, 0, 1), Ipv4Addr::new(172, 17, 0, 2)),
            (Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 2, 2)),
            (Ipv4Addr::new(169, 254, 1, 1), Ipv4Addr::new(169, 254, 2, 2)),
            (Ipv4Addr::new(100, 64, 1, 1), Ipv4Addr::new(100, 64, 2, 2)),
            (Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2)),
            (Ipv4Addr::new(192, 0, 0, 8), Ipv4Addr::new(192, 0, 0, 1)),
        ] {
            let a = NodeAffiliation::default().with_ipv4_addrs([ip1]);
            let b = NodeAffiliation::default().with_ipv4_addrs([ip2]);
            assert_eq!(
                a.match_reason(&b, &default_cfg),
                None,
                "non-global pair ({ip1}, {ip2}) must be ignored by default"
            );
            assert_eq!(
                a.match_reason(&b, &include_local_cfg),
                Some(AffiliationMatch::SameIpv4Prefix),
                "non-global pair ({ip1}, {ip2}) must match when ignore_non_global_ips = false"
            );
        }

        // 192.0.0.9 (PCP anycast) and 192.0.0.10 (TURN anycast) are globally reachable exceptions inside 192.0.0.0/24.
        let pcp = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(192, 0, 0, 9)]);
        let turn = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(192, 0, 0, 10)]);
        assert_eq!(
            pcp.match_reason(&turn, &default_cfg),
            Some(AffiliationMatch::SameIpv4Prefix),
            "the globally reachable 192.0.0.9 and 192.0.0.10 must still match by default"
        );

        for (ip1, ip2) in [
            (
                "fd00:1234::1".parse::<Ipv6Addr>().unwrap(),
                "fd00:1234::2".parse().unwrap(),
            ),
            ("fe80::1".parse::<Ipv6Addr>().unwrap(), "fe80::2".parse().unwrap()),
            (
                "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ),
            // IANA special-purpose registry, not globally reachable: reusable across networks.
            (
                "64:ff9b:1::1".parse::<Ipv6Addr>().unwrap(),
                "64:ff9b:1::2".parse().unwrap(),
            ),
            ("3fff::1".parse::<Ipv6Addr>().unwrap(), "3fff::2".parse().unwrap()),
            // IPv6 Dummy Prefix (RFC 9780).
            (
                "100:0:0:1::1".parse::<Ipv6Addr>().unwrap(),
                "100:0:0:1::2".parse().unwrap(),
            ),
        ] {
            let a = NodeAffiliation::default().with_ipv6_addrs([ip1]);
            let b = NodeAffiliation::default().with_ipv6_addrs([ip2]);
            assert_eq!(a.match_reason(&b, &default_cfg), None);
            assert_eq!(
                a.match_reason(&b, &include_local_cfg),
                Some(AffiliationMatch::SameIpv6Prefix)
            );
        }
    }

    #[test]
    fn affiliation_should_respect_custom_prefix_lengths_and_toggles() -> anyhow::Result<()> {
        let a = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(1, 2, 3, 4)]);
        let b = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(1, 2, 99, 4)]);

        let slash_24 = AffiliationConfig {
            ipv4_prefix_len: Some(24),
            ..enabled()
        };
        let slash_16 = enabled();
        let disabled = AffiliationConfig {
            enabled: false,
            ..enabled()
        };

        assert_eq!(a.match_reason(&b, &slash_24), None);
        assert_eq!(a.match_reason(&b, &slash_16), Some(AffiliationMatch::SameIpv4Prefix));
        assert_eq!(a.match_reason(&b, &disabled), None);

        // Multiaddr extraction for multi-homed node (IPv4 + IPv6 + DNS ignored)
        let ma1: Multiaddr = "/ip4/1.2.3.4/tcp/9091".parse()?;
        let ma2: Multiaddr = "/ip6/2a01:4f8:100::1/udp/9091/quic-v1".parse()?;
        let ma3: Multiaddr = "/dns4/relay.example.org/tcp/9091".parse()?;
        let multi = NodeAffiliation::default().with_multiaddrs([&ma1, &ma2, &ma3]);
        assert_eq!(multi.ipv4_addrs, vec![Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!(multi.ipv6_addrs, vec!["2a01:4f8:100::1".parse::<Ipv6Addr>()?]);

        // Empty affiliations never match
        assert_eq!(
            NodeAffiliation::default().match_reason(&NodeAffiliation::default(), &slash_16),
            None
        );

        Ok(())
    }

    #[test]
    fn affiliation_should_treat_6a44_anycast_and_site_local_as_non_global() {
        let default_cfg = enabled();
        let include_local_cfg = AffiliationConfig {
            ignore_non_global_ips: false,
            ..enabled()
        };

        // 192.88.99.2 (6a44 anycast, RFC 6751) is not globally reachable.
        let a = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(192, 88, 99, 2)]);
        let b = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(192, 88, 99, 2)]);
        assert_eq!(a.match_reason(&b, &default_cfg), None);
        assert_eq!(
            a.match_reason(&b, &include_local_cfg),
            Some(AffiliationMatch::SameIpv4Prefix)
        );

        // fec0::/10 (deprecated site-local, RFC 3879) is not globally reachable.
        let a = NodeAffiliation::default().with_ipv6_addrs(["fec0::1".parse::<Ipv6Addr>().unwrap()]);
        let b = NodeAffiliation::default().with_ipv6_addrs(["fec0::2".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(a.match_reason(&b, &default_cfg), None);
        assert_eq!(
            a.match_reason(&b, &include_local_cfg),
            Some(AffiliationMatch::SameIpv6Prefix)
        );
    }

    #[test]
    fn affiliation_should_evaluate_ipv4_mapped_ipv6_under_ipv4_prefix_rules() -> anyhow::Result<()> {
        let default_cfg = enabled();
        let include_local_cfg = AffiliationConfig {
            ignore_non_global_ips: false,
            ..enabled()
        };

        // Global IPv4-mapped IPv6 must match a raw IPv4 in the same /16 (cannot evade via ::ffff:).
        let exit = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(8, 8, 4, 4)]);
        let mapped_same = NodeAffiliation::default().with_ipv6_addrs(["::ffff:8.8.8.8".parse::<Ipv6Addr>()?]);
        let mapped_other = NodeAffiliation::default().with_ipv6_addrs(["::ffff:1.1.1.1".parse::<Ipv6Addr>()?]);
        assert_eq!(
            exit.match_reason(&mapped_same, &default_cfg),
            Some(AffiliationMatch::SameIpv4Prefix)
        );
        assert_eq!(exit.match_reason(&mapped_other, &default_cfg), None);

        // Two unrelated global IPv4-mapped IPv6 addresses must NOT falsely collide on ::ffff:0:0/96
        // under IPv6 /32, even when `ignore_non_global_ips = false`.
        assert_eq!(mapped_same.match_reason(&mapped_other, &include_local_cfg), None);

        // Non-global IPv4-mapped IPv6 (e.g. loopback) remains ignored by default.
        let mapped_local_a = NodeAffiliation::default().with_ipv6_addrs(["::ffff:127.0.0.1".parse::<Ipv6Addr>()?]);
        let mapped_local_b = NodeAffiliation::default().with_ipv6_addrs(["::ffff:127.0.0.2".parse::<Ipv6Addr>()?]);
        assert_eq!(mapped_local_a.match_reason(&mapped_local_b, &default_cfg), None);
        assert_eq!(
            mapped_local_a.match_reason(&mapped_local_b, &include_local_cfg),
            Some(AffiliationMatch::SameIpv4Prefix)
        );

        // `ipv4_prefix_len = None` disables subnet comparison for raw and IPv4-mapped addresses alike.
        let no_v4_cfg = AffiliationConfig {
            ipv4_prefix_len: None,
            ..enabled()
        };
        let raw_same = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(8, 8, 8, 8)]);
        assert_eq!(exit.match_reason(&raw_same, &no_v4_cfg), None);
        assert_eq!(exit.match_reason(&mapped_same, &no_v4_cfg), None);
        Ok(())
    }

    #[test]
    fn affiliation_builders_should_deduplicate_ip_addrs_and_report_emptiness() -> anyhow::Result<()> {
        let v4 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let v6 = IpAddr::V6("2a01:4f8:100::1".parse::<Ipv6Addr>()?);
        let aff = NodeAffiliation::default().with_ip_addrs([v4, v4, v6, v6]);
        assert!(!aff.is_empty());
        assert_eq!(aff.ipv4_addrs, vec![Ipv4Addr::new(8, 8, 8, 8)]);
        assert_eq!(aff.ipv6_addrs, vec!["2a01:4f8:100::1".parse::<Ipv6Addr>()?]);

        let other = NodeAffiliation::default().with_ipv4_addrs([Ipv4Addr::new(8, 8, 9, 9)]);
        assert!(aff.shares_affiliation_with(&other, &enabled()));
        assert!(NodeAffiliation::default().is_empty());
        Ok(())
    }
}
