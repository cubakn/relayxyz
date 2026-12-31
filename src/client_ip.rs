use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hyper::HeaderMap;

/// The rightmost entry of a list is the one our proxy added. Entries to its left came
/// from the client and can be forged.
pub fn client_ip(headers: &HeaderMap, peer: SocketAddr, header: Option<&str>) -> IpAddr {
    header
        .and_then(|name| headers.get_all(name).iter().next_back())
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|entry| parse_ip(entry.trim()))
        .unwrap_or(peer.ip())
        .to_canonical()
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// One IPv6 subscriber usually gets a whole /64.
pub fn rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> SocketAddr {
        "127.0.0.1:5555".parse().unwrap()
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.append(*k, v.parse().unwrap());
        }
        map
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn client_ip_uses_peer_without_header_setting() {
        let h = headers(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(client_ip(&h, peer(), None), ip("127.0.0.1"));
    }

    #[test]
    fn client_ip_takes_rightmost_forwarded_entry() {
        let h = headers(&[("x-forwarded-for", "1.1.1.1, 2.2.2.2 , 203.0.113.9")]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("203.0.113.9")
        );
        let h = headers(&[
            ("x-forwarded-for", "1.1.1.1"),
            ("x-forwarded-for", "9.9.9.9"),
        ]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("9.9.9.9")
        );
    }

    #[test]
    fn client_ip_single_value_headers() {
        let h = headers(&[("cf-connecting-ip", "2001:db8::1")]);
        assert_eq!(
            client_ip(&h, peer(), Some("cf-connecting-ip")),
            ip("2001:db8::1")
        );
        let h = headers(&[("x-real-ip", "198.51.100.4:4433")]);
        assert_eq!(client_ip(&h, peer(), Some("x-real-ip")), ip("198.51.100.4"));
        let h = headers(&[("x-real-ip", "::ffff:198.51.100.4")]);
        assert_eq!(client_ip(&h, peer(), Some("x-real-ip")), ip("198.51.100.4"));
    }

    #[test]
    fn client_ip_falls_back_to_peer() {
        let h = headers(&[]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("127.0.0.1")
        );
        let h = headers(&[("x-forwarded-for", "not-an-ip")]);
        assert_eq!(
            client_ip(&h, peer(), Some("x-forwarded-for")),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn rate_limit_ip_groups_ipv6_by_64() {
        assert_eq!(rate_limit_ip(ip("203.0.113.9")), ip("203.0.113.9"));
        assert_eq!(
            rate_limit_ip(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            ip("2001:db8:1:2::")
        );
        assert_eq!(rate_limit_ip(ip("::1")), ip("::1"));
    }
}
