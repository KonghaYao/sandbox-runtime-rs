use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRange {
    pub address: IpAddr,
    pub prefix: u8,
}

pub fn parse_address(s: &str) -> Option<IpAddr> {
    s.split('%').next()?.parse().ok()
}
pub fn mapped_ipv4(s: &str) -> Option<Ipv4Addr> {
    match parse_address(s)? {
        IpAddr::V6(v) => v.to_ipv4_mapped(),
        _ => None,
    }
}
pub fn parse_range(s: &str) -> Option<AddressRange> {
    let (host, prefix) = s.split_once('/').map_or((s, None), |(h, p)| (h, Some(p)));
    let mut address = parse_address(host)?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    let mut prefix = match prefix {
        Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse::<u8>().ok()?
        }
        Some(_) => return None,
        None => max,
    };
    if prefix > max {
        return None;
    }
    if let IpAddr::V6(v) = address {
        if let Some(v4) = v.to_ipv4_mapped() {
            if prefix < 96 {
                return None;
            }
            address = v4.into();
            prefix -= 96;
        }
    }
    Some(AddressRange { address, prefix })
}
impl AddressRange {
    pub fn contains(&self, host: &str) -> bool {
        let Some(mut ip) = parse_address(host) else {
            return false;
        };
        if let IpAddr::V6(v) = ip {
            if let Some(v4) = v.to_ipv4_mapped() {
                ip = v4.into();
            }
        }
        // Node BlockList 用 mapped IPv6 表示 IPv4，再与 IPv6 子网比较。
        if self.address.is_ipv6() {
            if let IpAddr::V4(v4) = ip {
                ip = v4.to_ipv6_mapped().into();
            }
        }
        match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}
pub fn embedded_ipv4(s: &str) -> Option<Ipv4Addr> {
    let IpAddr::V6(v) = parse_address(s)? else {
        return None;
    };
    let g = v.segments();
    let pair = if g[0] == 0x2002 {
        (g[1], g[2])
    } else if (g[0] == 0x64 && g[1] == 0xff9b && g[2..6].iter().all(|x| *x == 0))
        || (g[..5].iter().all(|x| *x == 0) && (g[5] == 0 || g[5] == 0xffff))
        || (g[..4].iter().all(|x| *x == 0) && g[4] == 0xffff && g[5] == 0)
    {
        (g[6], g[7])
    } else {
        return None;
    };
    Some(Ipv4Addr::from(
        (u32::from(pair.0) << 16) | u32::from(pair.1),
    ))
}
pub fn is_loopback_address(s: &str) -> bool {
    ["127.0.0.0/8", "::1"]
        .iter()
        .any(|r| parse_range(r).unwrap().contains(s))
}
pub fn is_loopback_name(s: &str) -> bool {
    let h = s.to_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h);
    h == "localhost" || h.ends_with(".localhost")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn range_vectors() {
        for s in [
            "10.0.0.0/8",
            "fc00::/7",
            "fe80::1%en0",
            "::ffff:10.0.0.0/104",
        ] {
            assert!(parse_range(s).is_some(), "{s}");
        }
        for s in [
            "1.2.3.4/33",
            "::ffff:1.2.3.4/95",
            "[::1]",
            "1.2.3.4/-1",
            "01.2.3.4",
        ] {
            assert!(parse_range(s).is_none(), "{s}");
        }
        for (range, host, expected) in [
            ("::/0", "10.1.2.3", true),
            ("fc00::/0", "10.1.2.3", true),
            ("::/80", "10.1.2.3", true),
            ("::/81", "10.1.2.3", false),
            ("::/80", "::ffff:10.1.2.3", true),
            ("::/81", "::ffff:10.1.2.3", false),
            ("10.0.0.0/8", "::ffff:10.1.2.3", true),
            ("::ffff:10.0.0.0/104", "10.1.2.3", true),
            ("10.0.0.0/8", "::a01:203", false),
        ] {
            assert_eq!(
                parse_range(range).unwrap().contains(host),
                expected,
                "{range}: {host}"
            );
        }
        assert!(is_loopback_address("::ffff:127.0.0.1"));
        assert_eq!(
            embedded_ipv4("64:ff9b::c000:201"),
            Some(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert!(!is_loopback_address("128.0.0.1"));
    }
}
