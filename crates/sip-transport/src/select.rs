//! Multi-homing: the networks a listener sends to (`[[listen]] networks`).
//!
//! With several listeners of one transport, a message to a destination
//! leaves from the listener whose `networks` holds it most specifically;
//! without such a listener, from the one on the address the kernel routes
//! the destination from (Kamailio `mhomed`), else the first. The explicit
//! networks make the choice the same on every host, whatever its routing
//! table: an SBC's access and core sides, for example.

use std::net::IpAddr;

/// An IPv4 or IPv6 network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub len: u8,
}

impl Cidr {
    /// `10.0.0.0/8`, `2001:db8::/32`, or a single address.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, l) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
        let addr: IpAddr = a.trim().parse().map_err(|_| format!("{s:?}: not an IP network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match l {
            Some(l) => l.trim().parse::<u8>().ok().filter(|l| *l <= max).ok_or_else(|| format!("{s:?}: bad prefix length"))?,
            None => max,
        };
        Ok(Self { addr, len })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let m = u32::MAX.checked_shl(32u32.saturating_sub(u32::from(self.len))).unwrap_or(0);
                u32::from(n) & m == u32::from(a) & m
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let m = u128::MAX.checked_shl(128u32.saturating_sub(u32::from(self.len))).unwrap_or(0);
                u128::from(n) & m == u128::from(a) & m
            }
            _ => false,
        }
    }
}

/// The most specific of `networks` holding `ip` (its prefix length).
pub fn best_match(networks: &[Cidr], ip: IpAddr) -> Option<u8> {
    networks.iter().filter(|n| n.contains(ip)).map(|n| n.len).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn networks_parse_and_match() {
        let n = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(n.contains(ip("10.1.2.3")) && !n.contains(ip("11.0.0.1")) && !n.contains(ip("::1")));
        assert_eq!(Cidr::parse("192.0.2.7").unwrap().len, 32, "a single address");
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("203.0.113.9")), "everything");
        assert!(Cidr::parse("2001:db8::/32").unwrap().contains(ip("2001:db8::5")));
        assert!(Cidr::parse("10.0.0.0/33").is_err() && Cidr::parse("x/8").is_err() && Cidr::parse("::/129").is_err());
        let nets = [Cidr::parse("0.0.0.0/0").unwrap(), Cidr::parse("10.0.0.0/8").unwrap()];
        assert_eq!(best_match(&nets, ip("10.0.0.5")), Some(8), "the most specific");
        assert_eq!(best_match(&nets[1..], ip("192.0.2.1")), None);
    }
}
