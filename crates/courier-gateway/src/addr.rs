//! Address filter of the consent check (Section 6.1, step 2).
//!
//! The filter is logic without I/O, so it lives here and has unit tests. The transport adapter
//! calls [`select`] with every address that DNS returns and connects only to an address from
//! the result, without a second resolution. This applies to every connection: consent, sync
//! and blobs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Largest number of addresses that [`select`] returns for one name. A DNS answer is untrusted
/// input.
pub const ADDRESSES_MAX: usize = 8;

// IANA IPv4 and IPv6 Special-Purpose Address Registries, read on 2026-12-23. The second value
// is the column "Globally Reachable". "N/A" and deprecated blocks count as not reachable. The
// longest matching prefix decides.
const V4: &[(Ipv4Addr, u8, bool)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8, false),
    (Ipv4Addr::new(10, 0, 0, 0), 8, false),
    (Ipv4Addr::new(100, 64, 0, 0), 10, false),
    (Ipv4Addr::new(127, 0, 0, 0), 8, false),
    (Ipv4Addr::new(169, 254, 0, 0), 16, false),
    (Ipv4Addr::new(172, 16, 0, 0), 12, false),
    (Ipv4Addr::new(192, 0, 0, 0), 24, false),
    (Ipv4Addr::new(192, 0, 0, 9), 32, true),
    (Ipv4Addr::new(192, 0, 0, 10), 32, true),
    (Ipv4Addr::new(192, 0, 2, 0), 24, false),
    (Ipv4Addr::new(192, 31, 196, 0), 24, true),
    (Ipv4Addr::new(192, 52, 193, 0), 24, true),
    (Ipv4Addr::new(192, 88, 99, 0), 24, false),
    (Ipv4Addr::new(192, 168, 0, 0), 16, false),
    (Ipv4Addr::new(192, 175, 48, 0), 24, true),
    (Ipv4Addr::new(198, 18, 0, 0), 15, false),
    (Ipv4Addr::new(198, 51, 100, 0), 24, false),
    (Ipv4Addr::new(203, 0, 113, 0), 24, false),
    // Multicast is in another registry. Section 6.1 names it separately.
    (Ipv4Addr::new(224, 0, 0, 0), 4, false),
    (Ipv4Addr::new(240, 0, 0, 0), 4, false),
];

const V6: &[(Ipv6Addr, u8, bool)] = &[
    // SPEC-GAP: the special-purpose registry does not list the space outside 2000::/3 that is
    // not assigned as global unicast. Section 6.1 gives no rule for it. It is refused. This
    // covers ::, ::1, IPv4-mapped, 64:ff9b:1::/48, 100::/64, 5f00::/16, fc00::/7, fe80::/10,
    // fec0::/10 and ff00::/8.
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 0, false),
    (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3, true),
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96, true),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23, false),
    (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1), 128, true),
    (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 2), 128, true),
    (Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 3), 128, true),
    (Ipv6Addr::new(0x2001, 3, 0, 0, 0, 0, 0, 0), 32, true),
    (Ipv6Addr::new(0x2001, 4, 0x112, 0, 0, 0, 0, 0), 48, true),
    (Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0), 28, true),
    (Ipv6Addr::new(0x2001, 0x30, 0, 0, 0, 0, 0, 0), 28, true),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32, false),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16, false),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20, false),
];

fn in_v4(a: Ipv4Addr, net: Ipv4Addr, len: u8) -> bool {
    let shift = 32 - u32::from(len.min(32));
    let (a, n) = (u64::from(a.to_bits()), u64::from(net.to_bits()));
    a >> shift == n >> shift
}

fn in_v6(a: Ipv6Addr, net: Ipv6Addr, len: u8) -> bool {
    match 128 - u32::from(len.min(128)) {
        128 => true,
        shift => a.to_bits() >> shift == net.to_bits() >> shift,
    }
}

/// The IPv4 address that an IPv4-mapped (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) address
/// reaches.
fn embedded_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let nat64 = in_v6(a, Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);
    (nat64 || a.to_ipv4_mapped().is_some()).then(|| Ipv4Addr::from_bits(a.to_bits() as u32))
}

fn v4_reachable(a: Ipv4Addr) -> bool {
    V4.iter()
        .filter(|(n, l, _)| in_v4(a, *n, *l))
        .max_by_key(|(_, l, _)| *l)
        .is_none_or(|e| e.2)
}

fn v6_reachable(a: Ipv6Addr) -> bool {
    let listed = V6
        .iter()
        .filter(|(n, l, _)| in_v6(a, *n, *l))
        .max_by_key(|(_, l, _)| *l);
    // SPEC-GAP: the registry lists 64:ff9b::/96 as globally reachable. A NAT64 gateway can
    // forward such an address to a private IPv4 address, so the embedded address must pass too.
    listed.is_some_and(|e| e.2) && embedded_v4(a).is_none_or(v4_reachable)
}

/// True if a gateway may connect to `addr`: the IANA special-purpose address registries do not
/// exclude the address from global reachability, it is no multicast address, and it is in no
/// prefix of the own interfaces (`own_prefixes`: address and prefix length).
pub fn may_connect(addr: IpAddr, own_prefixes: &[(IpAddr, u8)]) -> bool {
    let (reachable, v4) = match addr {
        IpAddr::V4(a) => (v4_reachable(a), Some(a)),
        IpAddr::V6(a) => (v6_reachable(a), embedded_v4(a)),
    };
    reachable
        && !own_prefixes.iter().any(|(net, len)| match (net, addr) {
            (IpAddr::V4(n), _) => v4.is_some_and(|a| in_v4(a, *n, *len)),
            (IpAddr::V6(n), IpAddr::V6(a)) => in_v6(a, *n, *len),
            (IpAddr::V6(_), IpAddr::V4(_)) => false,
        })
}

/// True if `addr` is in the own network of the operator: in a private range (RFC 1918, or
/// fc00::/7) or in a prefix of the own interfaces. Loopback, link-local, multicast, 0.0.0.0/8,
/// 240.0.0.0/4 and the shared range 100.64.0.0/10 are never part of it, also if an interface has
/// such an address.
fn in_own_network(addr: IpAddr, own_prefixes: &[(IpAddr, u8)]) -> bool {
    let v4 = |a, b, c, d| Ipv4Addr::new(a, b, c, d);
    let v6 = |first| Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0);
    match addr {
        IpAddr::V4(a) => {
            let never = [
                (v4(0, 0, 0, 0), 8),
                (v4(100, 64, 0, 0), 10),
                (v4(127, 0, 0, 0), 8),
                (v4(169, 254, 0, 0), 16),
                (v4(224, 0, 0, 0), 3),
            ];
            let private = [
                (v4(10, 0, 0, 0), 8),
                (v4(172, 16, 0, 0), 12),
                (v4(192, 168, 0, 0), 16),
            ];
            let own = own_prefixes.iter().filter_map(|(n, len)| match n {
                IpAddr::V4(n) => Some((*n, *len)),
                IpAddr::V6(_) => None,
            });
            !never.iter().any(|(n, len)| in_v4(a, *n, *len))
                && private
                    .into_iter()
                    .chain(own)
                    .any(|(n, len)| in_v4(a, n, len))
        }
        IpAddr::V6(a) => {
            // ::/8 has the unspecified address, loopback and the addresses that embed IPv4.
            let never = [(v6(0), 8), (v6(0xfe80), 10), (v6(0xff00), 8)];
            let own = own_prefixes.iter().filter_map(|(n, len)| match n {
                IpAddr::V6(n) => Some((*n, *len)),
                IpAddr::V4(_) => None,
            });
            !never.iter().any(|(n, len)| in_v6(a, *n, *len))
                && std::iter::once((v6(0xfc00), 7))
                    .chain(own)
                    .any(|(n, len)| in_v6(a, n, len))
        }
    }
}

/// As [`select`], for a server that the operator permits in the own network. The result also has
/// the addresses of private ranges and of the prefixes of the own interfaces. An IPv4-mapped
/// address counts as the IPv4 address.
pub fn select_in_own_network(
    resolved: impl IntoIterator<Item = IpAddr>,
    own_prefixes: &[(IpAddr, u8)],
) -> Vec<IpAddr> {
    let permitted = resolved
        .into_iter()
        .map(|a| a.to_canonical())
        .filter(|a| may_connect(*a, own_prefixes) || in_own_network(*a, own_prefixes));
    select(permitted, own_prefixes, true)
}

/// Applies the filter to the answer of a name resolution. Returns the addresses that the
/// transport may connect to, without duplicates and at most [`ADDRESSES_MAX`]. An empty result
/// is [`crate::NetError::Connect`]. `allow_private` is
/// [`crate::Config::allow_private_addresses`].
pub fn select(
    resolved: impl IntoIterator<Item = IpAddr>,
    own_prefixes: &[(IpAddr, u8)],
    allow_private: bool,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for a in resolved {
        if out.len() == ADDRESSES_MAX {
            break;
        }
        if (allow_private || may_connect(a, own_prefixes)) && !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(a: &str) -> bool {
        may_connect(a.parse().unwrap(), &[])
    }

    #[test]
    fn special_purpose_addresses_are_refused() {
        // First and last address of every block that is not globally reachable.
        for a in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.0",
            "169.254.169.254",
            "169.254.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.0.170",
            "192.0.0.171",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.255",
            "192.88.99.0",
            "192.88.99.2",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.255",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.0",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "::ffff:10.0.0.1",
            "::7f00:1",
            "64:ff9b:1::1",
            "100::1",
            "100:0:0:1::1",
            "2001::1",
            "2001:1::",
            "2001:1::4",
            "2001:2::1",
            "2001:10::1",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2002:a00:1::1",
            "2002:808:808::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "5f00::1",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
            "ff0e::1",
            "4000::1",
            "1fff::1",
        ] {
            assert!(!ok(a), "{a}");
        }
    }

    #[test]
    fn a_permitted_server_in_the_own_network() {
        let own: Vec<(IpAddr, u8)> = [
            ("127.0.0.1", 8),
            ("169.254.7.7", 16),
            ("100.64.0.7", 10),
            ("198.18.0.7", 24),
            ("93.184.216.7", 24),
            ("::1", 128),
            ("fe80::7", 64),
            ("2003:db:1::7", 64),
        ]
        .map(|(a, len)| (a.parse().unwrap(), len))
        .to_vec();
        let passes = |a: &str, own: &[(IpAddr, u8)]| {
            let a: IpAddr = a.parse().unwrap();
            let out = select_in_own_network([a], own);
            assert!(out.is_empty() || out == [a.to_canonical()]);
            !out.is_empty()
        };
        for a in [
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "fc00::1",
            "fdff::1",
            "::ffff:10.0.0.5",
            // Public addresses, as without the permission.
            "8.8.8.8",
            "2606:4700::1",
        ] {
            assert!(passes(a, &[]) && passes(a, &own), "{a}");
        }
        // In a prefix of an own interface. Without this interface the public ones pass, too.
        for a in [
            "198.18.0.9",
            "93.184.216.9",
            "2003:db:1::9",
            "::ffff:198.18.0.9",
        ] {
            assert!(passes(a, &own), "{a}");
        }
        assert!(!passes("198.18.0.9", &[]) && !passes("198.18.1.9", &own));
        // Never, also in a prefix of an own interface.
        for a in [
            "0.0.0.0",
            "0.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.0",
            "169.254.169.254",
            "169.254.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::7f00:1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.1",
            "::ffff:224.0.0.1",
            "64:ff9b::a00:1",
        ] {
            // The last list: an interface whose prefix covers everything, as some tunnels have.
            let all = ["0.0.0.0", "::"].map(|n| (n.parse().unwrap(), 0));
            for own in [&[][..], &own, &all] {
                assert!(!passes(a, own), "{a}");
            }
        }
        // Neighbours of the private ranges are public addresses and reach no own network.
        for a in ["172.15.255.255", "172.32.0.0", "192.169.0.0", "11.0.0.0"] {
            assert!(!in_own_network(a.parse().unwrap(), &[]), "{a}");
        }
    }

    #[test]
    fn global_addresses_pass() {
        // Neighbours of the blocks above, and the reachable exceptions of the registries.
        for a in [
            "1.0.0.0",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.0",
            "192.0.3.0",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "192.175.48.1",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "203.0.114.0",
            "223.255.255.255",
            "2000::1",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:3f:ffff::1",
            "2001:200::1",
            "2001:db7::1",
            "2001:db9::1",
            "2003::1",
            "2606:4700::1",
            "2620:4f:8000::1",
            "3fff:1000::1",
            "64:ff9b::8.8.8.8",
        ] {
            assert!(ok(a), "{a}");
        }
    }

    #[test]
    fn nat64_with_a_private_target_is_refused() {
        assert!(!ok("64:ff9b::10.0.0.1"));
        assert!(!ok("64:ff9b::127.0.0.1"));
        assert!(!ok("64:ff9b::169.254.169.254"));
    }

    #[test]
    fn own_prefixes_are_refused() {
        let own: Vec<(IpAddr, u8)> = vec![
            ("8.8.4.17".parse().unwrap(), 23),
            ("2606:4700:1:2::9".parse().unwrap(), 64),
        ];
        let ok = |a: &str| may_connect(a.parse().unwrap(), &own);
        assert!(!ok("8.8.4.0") && !ok("8.8.5.255") && ok("8.8.6.0") && ok("8.8.3.255"));
        assert!(!ok("64:ff9b::8.8.5.1") && ok("64:ff9b::8.8.6.1"));
        assert!(!ok("2606:4700:1:2:ffff::1") && ok("2606:4700:1:3::1"));
        // Edge values of the prefix length do not panic. Length 0 refuses the whole family.
        for len in [0u8, 1, 32, 33, 128, 129, 255] {
            let own = [
                ("8.8.8.8".parse().unwrap(), len),
                ("2606::1".parse().unwrap(), len),
            ];
            assert!(!may_connect("8.8.8.8".parse().unwrap(), &own));
            assert!(!may_connect("2606::1".parse().unwrap(), &own));
            assert_eq!(may_connect("9.9.9.9".parse().unwrap(), &own), len > 7);
        }
    }

    #[test]
    fn select_filters_bounds_and_has_an_operator_switch() {
        let a = |s: &str| s.parse::<IpAddr>().unwrap();
        let answer = [
            a("10.0.0.1"),
            a("8.8.8.8"),
            a("8.8.8.8"),
            a("fe80::1"),
            a("2606::1"),
        ];
        assert_eq!(select(answer, &[], false), [a("8.8.8.8"), a("2606::1")]);
        assert_eq!(
            select([a("192.168.1.1"), a("::1")], &[], false),
            Vec::<IpAddr>::new()
        );
        assert_eq!(select([a("192.168.1.1")], &[], true), [a("192.168.1.1")]);
        let many = (0..100u8).map(|i| IpAddr::V4(Ipv4Addr::new(8, 8, 8, i)));
        assert_eq!(select(many, &[], false).len(), ADDRESSES_MAX);
    }
}
