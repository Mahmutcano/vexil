//! Client address handling.

use std::net::{IpAddr, SocketAddr};

use hyper::HeaderMap;

/// Resolve the real client IP. `X-Forwarded-For` is honoured only when the TCP
/// peer is a configured trusted proxy; we then take the right-most address that
/// is not itself a trusted proxy (the left-most entries are client-controlled).
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    let peer_ip = canonical(peer.ip());
    if !trusted.contains(&peer_ip) {
        return peer_ip;
    }
    let mut chain: Vec<IpAddr> = Vec::new();
    for v in headers.get_all("x-forwarded-for") {
        if let Ok(s) = v.to_str() {
            for part in s.split(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    chain.push(canonical(ip));
                }
            }
        }
    }
    for ip in chain.iter().rev() {
        if !trusted.contains(ip) {
            return *ip;
        }
    }
    peer_ip
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Network prefix used to bind clearances: /24 for IPv4, /48 for IPv6.
/// Mobile users hop addresses inside a network; scrapers that share a
/// cookie across a proxy pool do not stay inside one.
pub fn network_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn xff_ignored_from_untrusted_peer() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        let peer: SocketAddr = "9.9.9.9:1000".parse().unwrap_or_else(|_| unreachable!());
        assert_eq!(client_ip(peer, &h, &[]).to_string(), "9.9.9.9");
    }

    #[test]
    fn xff_rightmost_untrusted() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 1.2.3.4, 10.0.0.1"),
        );
        let peer: SocketAddr = "10.0.0.2:1000".parse().unwrap_or_else(|_| unreachable!());
        let trusted: Vec<IpAddr> = vec![
            "10.0.0.1".parse().unwrap_or_else(|_| unreachable!()),
            "10.0.0.2".parse().unwrap_or_else(|_| unreachable!()),
        ];
        assert_eq!(client_ip(peer, &h, &trusted).to_string(), "1.2.3.4");
    }

    #[test]
    fn prefixes() {
        assert_eq!(
            network_prefix("1.2.3.4".parse().unwrap_or_else(|_| unreachable!())),
            "1.2.3.0/24"
        );
    }
}
