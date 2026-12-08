//! Destination address checks for CRL fetches.
//!
//! A CRL URL comes from a server certificate. A hostile certificate can name an
//! internal service, so the verifier checks each resolved address before it
//! connects.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Result, bail};

/// Rejects addresses that a CRL fetch must never reach.
///
/// Loopback, link-local (including the 169.254.169.254 metadata service and
/// `fe80::/10`), unspecified, multicast, broadcast, shared, reserved, documentation,
/// and benchmarking addresses are always rejected. Known IPv6 translation and
/// tunneling prefixes are rejected because they can hide a forbidden IPv4 destination.
/// RFC 1918 and unique local (`fc00::/7`) addresses require `allow_private`.
pub(crate) fn check_address(address: SocketAddr, allow_private: bool) -> Result<()> {
    let ip = address.ip().to_canonical();
    let reason = match ip {
        IpAddr::V4(v4) => {
            let [first, second, third, _] = v4.octets();
            if v4.is_loopback() {
                Some("loopback")
            } else if v4.is_link_local() {
                Some("link-local")
            } else if v4.is_unspecified() || v4.octets()[0] == 0 {
                Some("unspecified")
            } else if v4.is_multicast() {
                Some("multicast")
            } else if v4.is_broadcast() {
                Some("broadcast")
            } else if first == 100 && second & 0xc0 == 64 {
                Some("shared")
            } else if first >= 240
                || (first == 192 && second == 0 && third == 0 && !matches!(v4.octets()[3], 9 | 10))
                || (first == 192 && second == 88 && third == 99)
            {
                Some("reserved")
            } else if v4.is_documentation() {
                Some("documentation")
            } else if first == 198 && second & 0xfe == 18 {
                Some("benchmarking")
            } else if !allow_private && v4.is_private() {
                Some("private")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            let [first, second, third, fourth, ..] = segments;
            if v6.is_loopback() {
                Some("loopback")
            } else if first & 0xffc0 == 0xfe80 {
                Some("link-local")
            } else if v6.is_unspecified() {
                Some("unspecified")
            } else if v6.is_multicast() {
                Some("multicast")
            } else if segments[..6] == [0; 6]
                || segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                || segments[..3] == [0x64, 0xff9b, 1]
                || (first == 0x2001 && second == 0)
                || first == 0x2002
            {
                Some("translation or tunneling")
            } else if first & 0xffc0 == 0xfec0
                || (first == 0x100 && second == 0 && third == 0 && fourth <= 1)
                || (first == 0x2001 && second & 0xfff0 == 0x10)
                || first == 0x5f00
            {
                Some("reserved")
            } else if (first == 0x2001 && second == 0xdb8)
                || (first == 0x3fff && second & 0xf000 == 0)
            {
                Some("documentation")
            } else if first == 0x2001 && second == 2 && third == 0 {
                Some("benchmarking")
            } else if !allow_private && first & 0xfe00 == 0xfc00 {
                Some("private")
            } else {
                None
            }
        }
    };
    if let Some(reason) = reason {
        bail!("CRL fetches cannot use the {reason} address {ip}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &str, allow_private: bool) -> bool {
        check_address(SocketAddr::new(text.parse().unwrap(), 80), allow_private).is_ok()
    }

    #[test]
    fn rejects_internal_addresses() {
        for address in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(!check(address, true), "{address} must be rejected");
        }
    }

    #[test]
    fn private_addresses_need_permission() {
        for address in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!check(address, false), "{address} must be rejected");
            assert!(check(address, true), "{address} must be allowed");
        }
    }

    #[test]
    fn special_use_addresses_are_never_allowed() {
        for address in [
            "100.64.0.0",
            "100.127.255.255",
            "192.0.0.1",
            "192.0.0.170",
            "192.88.99.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.0",
            "198.19.255.255",
            "240.0.0.1",
            "255.255.255.254",
            "::127.0.0.1",
            "::169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::5db8:d822",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2002:7f00:1::",
            "2002:a9fe:a9fe::",
            "100::1",
            "100:0:0:1::1",
            "fec0::1",
            "2001:10::1",
            "2001:2::1",
            "2001:db8::1",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "5f00::1",
        ] {
            for allow_private in [false, true] {
                assert!(!check(address, allow_private), "{address} must be rejected");
                if let IpAddr::V4(ip) = address.parse().unwrap() {
                    let mapped = ip.to_ipv6_mapped().to_string();
                    assert!(!check(&mapped, allow_private), "{mapped} must be rejected");
                }
            }
        }
    }

    #[test]
    fn public_addresses_remain_allowed() {
        for address in [
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "192.0.0.9",
            "192.0.0.10",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "3ffe:ffff::1",
            "3fff:1000::1",
        ] {
            for allow_private in [false, true] {
                assert!(check(address, allow_private), "{address} must be allowed");
            }
        }
    }
}
