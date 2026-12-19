//! Which address is the real client when requests can arrive through a reverse proxy.
//!
//! `X-Forwarded-For` / `X-Real-IP` are only believed when the TCP peer is one of the
//! configured trusted proxies; from anyone else they are ignored, so a client talking to
//! us directly cannot pick its own IP (and dodge the per-IP brute-force counters).

use axum::http::HeaderMap;
use std::{fmt, net::IpAddr, str::FromStr};

/// An address range like `10.0.0.5`, `172.18.0.0/16` or `fd00::/8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => mask_eq(&n.octets(), &a.octets(), self.prefix),
            (IpAddr::V6(n), IpAddr::V6(a)) => mask_eq(&n.octets(), &a.octets(), self.prefix),
            _ => false,
        }
    }
}

fn mask_eq(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let (full, rest) = ((prefix / 8) as usize, prefix % 8);
    if a[..full] != b[..full] {
        return false;
    }
    rest == 0 || (a[full] ^ b[full]) & (0xffu8 << (8 - rest)) == 0
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net = IpAddr::from_str(addr).map_err(|_| format!("not an IP address or CIDR: {s:?}"))?.to_canonical();
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| format!("bad prefix length in {s:?}"))?,
        };
        if prefix == 0 {
            // "trust everyone" would let any client choose its IP
            return Err(format!("{s:?} would trust every address"));
        }
        Ok(Cidr { net, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Vec<Cidr>);

impl TrustedProxies {
    /// Parse a list of IPs / CIDRs (config entries, or a comma-separated env value).
    pub fn parse<'a>(items: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut v = Vec::new();
        for it in items {
            for part in it.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                v.push(part.parse()?);
            }
        }
        Ok(TrustedProxies(v))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }
}

impl fmt::Display for TrustedProxies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v: Vec<String> = self.0.iter().map(Cidr::to_string).collect();
        f.write_str(&v.join(","))
    }
}

/// The client address for a request whose TCP peer is `peer`.
///
/// Peer not a trusted proxy: the peer itself (headers ignored).
/// Peer trusted: walk `X-Forwarded-For` from the right, skipping our own proxies, and take
/// the first address that is not one (entries further left were written by the client and
/// can be forged); with no `X-Forwarded-For`, use `X-Real-IP`. A malformed header falls back
/// to the peer, which errs towards counting more users together, never towards spoofing.
pub fn client_ip(h: &HeaderMap, peer: IpAddr, trusted: &TrustedProxies) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted.contains(peer) {
        return peer;
    }
    let xff: Vec<&str> = h
        .get_all("x-forwarded-for")
        .iter()
        .map(|v| v.to_str().unwrap_or("!"))
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !xff.is_empty() {
        for entry in xff.iter().rev() {
            match parse_ip(entry) {
                Some(ip) if trusted.contains(ip) => continue,
                Some(ip) => return ip,
                None => return peer,
            }
        }
        return peer; // every hop was one of our proxies
    }
    h.get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_ip(v.trim()))
        .unwrap_or(peer)
}

/// `1.2.3.4`, `::1`, also `1.2.3.4:5678` and `[::1]:5678` (some proxies append the port).
fn parse_ip(s: &str) -> Option<IpAddr> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
        return Some(sa.ip().to_canonical());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn cidr_parse_and_match() {
        let c: Cidr = "172.18.0.0/16".parse().unwrap();
        assert!(c.contains(ip("172.18.5.9")));
        assert!(!c.contains(ip("172.19.0.1")));
        let one: Cidr = "10.0.0.5".parse().unwrap();
        assert!(one.contains(ip("10.0.0.5")) && !one.contains(ip("10.0.0.6")));
        let odd: Cidr = "192.168.100.128/25".parse().unwrap();
        assert!(odd.contains(ip("192.168.100.200")) && !odd.contains(ip("192.168.100.127")));
        // IPv4-mapped IPv6 peers (dual-stack sockets) match IPv4 ranges
        assert!(c.contains(ip("::ffff:172.18.0.1")));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fd12::1")) && !v6.contains(ip("fe80::1")));
        assert!(!v6.contains(ip("10.0.0.1")));
    }

    #[test]
    fn cidr_rejects_bad_input() {
        for bad in ["", "nope", "10.0.0.0/33", "10.0.0.0/x", "0.0.0.0/0", "::/0", "1.2.3.4/"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn list_parsing_splits_commas() {
        let t = TrustedProxies::parse(["10.0.0.5, 172.18.0.0/16", "", " 192.168.1.1 "]).unwrap();
        assert!(t.contains(ip("172.18.9.9")) && t.contains(ip("192.168.1.1")) && !t.contains(ip("8.8.8.8")));
        assert_eq!(t.to_string(), "10.0.0.5/32,172.18.0.0/16,192.168.1.1/32");
        assert!(TrustedProxies::parse([""]).unwrap().is_empty());
        assert!(TrustedProxies::parse(["10.0.0.1,junk"]).is_err());
    }

    #[test]
    fn untrusted_peer_cannot_choose_its_ip() {
        let t = TrustedProxies::parse(["10.0.0.5"]).unwrap();
        let h = hdrs(&[("x-forwarded-for", "1.1.1.1"), ("x-real-ip", "2.2.2.2")]);
        assert_eq!(client_ip(&h, ip("203.0.113.7"), &t), ip("203.0.113.7"));
        // no proxies configured at all: headers never matter
        assert_eq!(client_ip(&h, ip("203.0.113.7"), &TrustedProxies::default()), ip("203.0.113.7"));
    }

    #[test]
    fn trusted_proxy_forwards_client() {
        let t = TrustedProxies::parse(["10.0.0.5"]).unwrap();
        let h = hdrs(&[("x-forwarded-for", "192.168.100.21")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("192.168.100.21"));
    }

    #[test]
    fn forged_left_entries_are_ignored() {
        // client sent "X-Forwarded-For: 6.6.6.6", nginx appended the real address
        let t = TrustedProxies::parse(["10.0.0.5"]).unwrap();
        let h = hdrs(&[("x-forwarded-for", "6.6.6.6, 192.168.100.21")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("192.168.100.21"));
    }

    #[test]
    fn chained_proxies_are_skipped() {
        // browser -> vite/nginx (172.18.0.3) -> second proxy (10.0.0.5) -> us
        let t = TrustedProxies::parse(["10.0.0.5", "172.18.0.0/16"]).unwrap();
        let h = hdrs(&[("x-forwarded-for", "192.168.100.21, 172.18.0.3")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("192.168.100.21"));
        // split across two header lines
        let h = hdrs(&[("x-forwarded-for", "192.168.100.21"), ("x-forwarded-for", "172.18.0.3")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("192.168.100.21"));
        // only proxies in the chain
        let h = hdrs(&[("x-forwarded-for", "172.18.0.3")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("10.0.0.5"));
    }

    #[test]
    fn real_ip_used_when_no_forwarded_for() {
        let t = TrustedProxies::parse(["10.0.0.5"]).unwrap();
        let h = hdrs(&[("x-real-ip", "192.168.100.30")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("192.168.100.30"));
        assert_eq!(client_ip(&HeaderMap::new(), ip("10.0.0.5"), &t), ip("10.0.0.5"));
    }

    #[test]
    fn ports_and_garbage() {
        let t = TrustedProxies::parse(["10.0.0.5"]).unwrap();
        let h = hdrs(&[("x-forwarded-for", "192.168.100.21:51234")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("192.168.100.21"));
        let h = hdrs(&[("x-forwarded-for", "[fd00::7]:443")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("fd00::7"));
        // malformed nearest hop: fall back to the proxy itself, never to a left entry
        let h = hdrs(&[("x-forwarded-for", "1.1.1.1, unknown")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("10.0.0.5"));
        let h = hdrs(&[("x-real-ip", "not-an-ip")]);
        assert_eq!(client_ip(&h, ip("10.0.0.5"), &t), ip("10.0.0.5"));
    }
}
