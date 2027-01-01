//! Exact endpoint authority shared by host bindings; no ambient networking.

use crate::{ErrorCode, Result, VfsError};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

const MAX_ENDPOINT_GRANTS: usize = 128;

/// Socket operations have separate authority even at the same endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkOperation {
    TcpConnect,
    TcpBind,
    UdpConnect,
    UdpBind,
    UdpSend,
}

/// Immutable authority derived from trusted deployment configuration.
///
/// This initial policy supports numeric TCP endpoints. UDP and DNS require
/// separate grants and implementations; neither follows from a TCP grant.
#[derive(Clone, Debug, Default)]
pub struct NetworkGrants {
    tcp_connect: BTreeSet<SocketAddr>,
    tcp_bind: BTreeSet<SocketAddr>,
}

impl NetworkGrants {
    pub fn new(tcp_connect: &[SocketAddr], tcp_bind: &[SocketAddr]) -> Result<Self> {
        if tcp_connect
            .len()
            .checked_add(tcp_bind.len())
            .is_none_or(|count| count > MAX_ENDPOINT_GRANTS)
            || tcp_connect
                .iter()
                .chain(tcp_bind)
                .any(|address| address.port() == 0 || address.ip().is_unspecified())
        {
            return Err(VfsError::new(
                ErrorCode::InvalidInput,
                "invalid or excessive network endpoint grants",
            ));
        }
        Ok(Self {
            tcp_connect: tcp_connect.iter().copied().collect(),
            tcp_bind: tcp_bind.iter().copied().collect(),
        })
    }

    /// Classify whether an IPv4 address belongs to an SSRF-sensitive, private,
    /// loopback, link-local / cloud IMDS, CGNAT, unspecified, multicast, or
    /// reserved/broadcast range (superset of ACL2 `ipv4-private-or-ssrf-p`,
    /// Theorems 20-21 in `proofs/acl2/security/tls_and_grpc_protocol.lisp`).
    pub const fn is_ssrf_or_private_ipv4(ip: Ipv4Addr) -> bool {
        let [a, b, c, _d] = ip.octets();
        a == 0 // 0.0.0.0/8 (unspecified / this network)
            || a == 10 // 10.0.0.0/8 (RFC 1918 private)
            || (a == 100 && b >= 64 && b <= 127) // 100.64.0.0/10 (RFC 6598 CGNAT)
            || a == 127 // 127.0.0.0/8 (loopback)
            || (a == 169 && b == 254) // 169.254.0.0/16 (link-local / cloud IMDS)
            || (a == 172 && b >= 16 && b <= 31) // 172.16.0.0/12 (RFC 1918 private)
            || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 (IETF protocol assignments)
            || (a == 192 && b == 168) // 192.168.0.0/16 (RFC 1918 private)
            || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 (RFC 2544 benchmarking)
            || a >= 224 // 224.0.0.0/4 (multicast) + 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    }

    /// Classify whether an IPv6 address is SSRF-sensitive, private, loopback,
    /// link-local (`fe80::/10`), ULA (`fc00::/7`, incl. AWS IMDS `fd00:ec2::254`),
    /// unspecified (`::`), multicast (`ff00::/8`), or wraps a blocked IPv4
    /// address via IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`),
    /// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), or Teredo
    /// (`2001::/32`).
    pub fn is_ssrf_or_private_ipv6(ip: Ipv6Addr) -> bool {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return Self::is_ssrf_or_private_ipv4(v4);
        }
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return true;
        }
        let s = ip.segments();
        // fc00::/7 — Unique Local Addresses (RFC 4193, includes AWS IPv6 IMDS fd00:ec2::254)
        if (s[0] & 0xfe00) == 0xfc00 {
            return true;
        }
        // fe80::/10 — Link-local unicast
        if (s[0] & 0xffc0) == 0xfe80 {
            return true;
        }
        // fec0::/10 — Deprecated site-local unicast
        if (s[0] & 0xffc0) == 0xfec0 {
            return true;
        }
        // 100::/64 — Discard-only (RFC 6666)
        if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
            return true;
        }
        // ::a.b.c.d — Deprecated IPv4-compatible IPv6 (non-global)
        if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
            return true;
        }
        // 64:ff9b::/96 — NAT64 well-known prefix (RFC 6052): check embedded IPv4
        if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
            let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
            return Self::is_ssrf_or_private_ipv4(v4);
        }
        // 64:ff9b:1::/48 — NAT64 local-use prefix (RFC 8215)
        if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
            return true;
        }
        // 2002::/16 — 6to4 (RFC 3056): check embedded IPv4
        if s[0] == 0x2002 {
            let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
            return Self::is_ssrf_or_private_ipv4(v4);
        }
        // 2001::/32 — Teredo (RFC 4380): check inverted embedded IPv4 client
        if s[0] == 0x2001 && s[1] == 0x0000 {
            let inv_hi = !s[6];
            let inv_lo = !s[7];
            let v4 = Ipv4Addr::new(
                (inv_hi >> 8) as u8,
                inv_hi as u8,
                (inv_lo >> 8) as u8,
                inv_lo as u8,
            );
            if Self::is_ssrf_or_private_ipv4(v4) {
                return true;
            }
        }
        false
    }

    /// Classify whether an IPv4 or IPv6 address is blocked by the default SSRF filter.
    pub fn is_ssrf_or_private_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => Self::is_ssrf_or_private_ipv4(v4),
            IpAddr::V6(v6) => Self::is_ssrf_or_private_ipv6(v6),
        }
    }

    /// Returns `true` strictly for native IPv4 (`127.0.0.0/8`) or IPv6 (`::1`)
    /// loopback addresses — explicitly excluding IPv4-mapped `::ffff:127.x` and
    /// NAT64/6to4/IPv4-compatible aliases.
    pub const fn is_native_loopback_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        }
    }

    /// Returns `true` for loopback IPv4/IPv6 addresses including IPv4-mapped
    /// (`::ffff:127.0.0.0/104`), IPv4-compatible, and NAT64 loopback aliases.
    pub fn is_loopback_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    return true;
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return v4.is_loopback();
                }
                let s = v6.segments();
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                    let v4 =
                        Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                    return v4.is_loopback();
                }
                if s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0
                {
                    let v4 =
                        Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                    return v4.is_loopback();
                }
                false
            }
        }
    }

    /// Evaluate whether a single post-DNS resolved IP address is authorized for
    /// outbound egress under SSRF/private/loopback policy (aligned with ACL2
    /// Theorems 20-21).
    pub fn permits_resolved_egress_ip(
        ip: IpAddr,
        allow_loopback: bool,
        allow_private_ips: bool,
        explicit_loopback_ip: Option<IpAddr>,
    ) -> bool {
        if ip.is_unspecified()
            || matches!(
                ip,
                IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
            )
        {
            return false;
        }
        if !Self::is_ssrf_or_private_ip(ip) {
            return true;
        }
        if allow_private_ips {
            return true;
        }
        if Self::is_native_loopback_ip(ip) {
            if allow_loopback {
                return true;
            }
            if let Some(lit) = explicit_loopback_ip
                && Self::is_native_loopback_ip(lit)
                && lit == ip
            {
                return true;
            }
        }
        false
    }

    /// Validate post-DNS resolved `SocketAddr`s against SSRF/private/loopback
    /// policy and construct an exact-endpoint [`NetworkGrants`] pinning ONLY
    /// the authorized addresses so callers connect strictly to pinned IPs
    /// without re-resolving DNS.
    ///
    /// Fails closed with [`ErrorCode::AccessDenied`] if ANY resolved address in
    /// `addrs` is disallowed (blocking split-horizon / mixed-record DNS
    /// rebinding) or [`ErrorCode::InvalidInput`] if `addrs` is empty.
    pub fn for_resolved_egress(
        addrs: &[SocketAddr],
        allow_loopback: bool,
        allow_private_ips: bool,
        explicit_loopback_ip: Option<IpAddr>,
    ) -> Result<(Self, Vec<SocketAddr>)> {
        if addrs.is_empty() {
            return Err(VfsError::new(
                ErrorCode::InvalidInput,
                "no resolved socket addresses for egress",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut pinned = Vec::with_capacity(addrs.len().min(MAX_ENDPOINT_GRANTS));
        for &addr in addrs {
            if addr.port() == 0
                || !Self::permits_resolved_egress_ip(
                    addr.ip(),
                    allow_loopback,
                    allow_private_ips,
                    explicit_loopback_ip,
                )
            {
                return Err(VfsError::new(
                    ErrorCode::AccessDenied,
                    format!("resolved egress endpoint {addr} denied by SSRF/network policy"),
                ));
            }
            if seen.insert(addr) && pinned.len() < MAX_ENDPOINT_GRANTS {
                pinned.push(addr);
            }
        }
        let grants = Self::new(&pinned, &[])?;
        Ok((grants, pinned))
    }

    pub fn permits(&self, address: SocketAddr, operation: NetworkOperation) -> bool {
        match operation {
            NetworkOperation::TcpConnect => self.tcp_connect.contains(&address),
            NetworkOperation::TcpBind => self.tcp_bind.contains(&address),
            NetworkOperation::UdpConnect
            | NetworkOperation::UdpBind
            | NetworkOperation::UdpSend => false,
        }
    }

    pub fn tcp_enabled(&self) -> bool {
        !self.tcp_connect.is_empty() || !self.tcp_bind.is_empty()
    }

    /// Allow the kernel to choose an outbound socket's local address and port.
    ///
    /// WASI checks this binding before checking the remote endpoint. Its callback
    /// also covers an explicit ephemeral bind, so listeners must independently
    /// require their own authority. No specific local endpoint can be selected.
    pub fn permits_outbound_local_binding(&self, address: SocketAddr) -> bool {
        address.port() == 0
            && address.ip().is_unspecified()
            && self
                .tcp_connect
                .iter()
                .any(|remote| remote.is_ipv4() == address.is_ipv4())
    }

    pub const fn udp_enabled(&self) -> bool {
        false
    }

    pub const fn name_lookup_enabled(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_endpoints_and_directions_preserve_separate_authority() {
        let connect = "127.0.0.1:8080".parse().unwrap();
        let bind = "[::1]:8080".parse().unwrap();
        let grants = NetworkGrants::new(&[connect], &[bind]).unwrap();
        assert!(grants.permits(connect, NetworkOperation::TcpConnect));
        assert!(grants.permits(bind, NetworkOperation::TcpBind));
        assert!(!grants.permits(connect, NetworkOperation::TcpBind));
        assert!(!grants.permits(bind, NetworkOperation::TcpConnect));
        for other in [
            "127.0.0.2:8080",
            "127.0.0.1:8081",
            "[::ffff:127.0.0.1]:8080",
        ] {
            assert!(!grants.permits(other.parse().unwrap(), NetworkOperation::TcpConnect));
        }
        assert!(grants.tcp_enabled());
    }

    #[test]
    fn tcp_never_grants_udp_or_name_lookup() {
        let address = "127.0.0.1:8080".parse().unwrap();
        let grants = NetworkGrants::new(&[address], &[address]).unwrap();
        for operation in [
            NetworkOperation::UdpConnect,
            NetworkOperation::UdpBind,
            NetworkOperation::UdpSend,
        ] {
            assert!(!grants.permits(address, operation));
        }
        assert!(!grants.udp_enabled());
        assert!(!grants.name_lookup_enabled());
        assert!(!NetworkGrants::default().tcp_enabled());
    }

    #[test]
    fn outbound_local_binding_requires_a_connect_grant_of_the_same_family() {
        let ipv4 = "127.0.0.1:8080".parse().unwrap();
        let ipv6 = "[::1]:8080".parse().unwrap();
        let local4 = "0.0.0.0:0".parse().unwrap();
        let local6 = "[::]:0".parse().unwrap();
        let grants = NetworkGrants::new(&[ipv4], &[]).unwrap();
        assert!(grants.permits_outbound_local_binding(local4));
        assert!(!grants.permits_outbound_local_binding(local6));
        assert!(!grants.permits_outbound_local_binding(ipv4));
        assert!(!grants.permits_outbound_local_binding("0.0.0.0:8080".parse().unwrap()));
        assert!(!grants.permits_outbound_local_binding("127.0.0.1:0".parse().unwrap()));
        assert!(!NetworkGrants::default().permits_outbound_local_binding(local4));
        assert!(
            !NetworkGrants::new(&[], &[ipv4])
                .unwrap()
                .permits_outbound_local_binding(local4)
        );
        let grants = NetworkGrants::new(&[ipv6], &[]).unwrap();
        assert!(grants.permits_outbound_local_binding(local6));
        assert!(!grants.permits_outbound_local_binding(local4));
    }

    #[test]
    fn wildcards_ephemeral_ports_and_aggregate_grant_exhaustion_rejected() {
        for endpoint in ["0.0.0.0:80", "[::]:80", "127.0.0.1:0", "[::1]:0"] {
            let address = endpoint.parse().unwrap();
            assert_eq!(
                NetworkGrants::new(&[address], &[]).unwrap_err().code(),
                ErrorCode::InvalidInput
            );
            assert!(NetworkGrants::new(&[], &[address]).is_err());
        }
        let address = "127.0.0.1:8080".parse().unwrap();
        assert!(NetworkGrants::new(&[address; 64], &[address; 64]).is_ok());
        assert!(NetworkGrants::new(&[address; 64], &[address; 65]).is_err());
    }

    #[test]
    fn ssrf_private_loopback_link_local_and_metadata_blocked_even_with_public_grant() {
        let public_api: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let grants = NetworkGrants::new(&[public_api], &[]).unwrap();
        assert!(grants.permits(public_api, NetworkOperation::TcpConnect));

        let ssrf_targets = [
            // Loopback IPv4 & IPv6
            "127.0.0.1:80",
            "127.0.0.1:443",
            "127.255.255.254:8080",
            "[::1]:80",
            "[::1]:443",
            // RFC 1918 private ranges
            "10.0.0.1:80",
            "10.255.255.254:443",
            "172.16.0.1:80",
            "172.31.255.254:443",
            "192.168.0.1:80",
            "192.168.1.1:8080",
            // Cloud IMDS / link-local metadata endpoints
            "169.254.169.254:80",
            "169.254.169.254:443",
            "169.254.170.2:80",
            "[fe80::1]:80",
            "[fd00:ec2::254]:80",
            // CGNAT, ULA, multicast, broadcast
            "100.64.0.1:80",
            "[fc00::1]:80",
            "[fd12:3456::1]:443",
            "224.0.0.1:80",
            "255.255.255.255:80",
        ];

        for target in ssrf_targets {
            let addr: SocketAddr = target.parse().unwrap();
            for op in [
                NetworkOperation::TcpConnect,
                NetworkOperation::TcpBind,
                NetworkOperation::UdpConnect,
                NetworkOperation::UdpBind,
                NetworkOperation::UdpSend,
            ] {
                assert!(
                    !grants.permits(addr, op),
                    "SSRF target {target} must be denied for {op:?}"
                );
            }
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_never_bypasses_exact_endpoint_allowlist() {
        let v4: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let v4_mapped: SocketAddr = "[::ffff:93.184.216.34]:443".parse().unwrap();

        let grants_v4 = NetworkGrants::new(&[v4], &[]).unwrap();
        assert!(grants_v4.permits(v4, NetworkOperation::TcpConnect));
        assert!(!grants_v4.permits(v4_mapped, NetworkOperation::TcpConnect));

        let grants_mapped = NetworkGrants::new(&[v4_mapped], &[]).unwrap();
        assert!(grants_mapped.permits(v4_mapped, NetworkOperation::TcpConnect));
        assert!(!grants_mapped.permits(v4, NetworkOperation::TcpConnect));

        let loop_v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let grants_loop = NetworkGrants::new(&[loop_v4], &[]).unwrap();
        assert!(!grants_loop.permits(
            "[::ffff:127.0.0.1]:8080".parse().unwrap(),
            NetworkOperation::TcpConnect
        ));
        assert!(!grants_loop.permits("[::1]:8080".parse().unwrap(), NetworkOperation::TcpConnect));
    }

    #[test]
    fn port_confinement_permits_only_exact_listed_ports() {
        let p443: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let p8443: SocketAddr = "93.184.216.34:8443".parse().unwrap();
        let grants = NetworkGrants::new(&[p443, p8443], &[]).unwrap();

        assert!(grants.permits(p443, NetworkOperation::TcpConnect));
        assert!(grants.permits(p8443, NetworkOperation::TcpConnect));
        for denied_port in [1u16, 22, 80, 442, 444, 8080, 8442, 8444, 65535] {
            let probe = SocketAddr::new(p443.ip(), denied_port);
            assert!(
                !grants.permits(probe, NetworkOperation::TcpConnect),
                "unlisted port {denied_port} must be denied"
            );
        }
    }

    #[test]
    fn protocol_confinement_bind_only_and_udp_dns_permanently_disabled() {
        let ep: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let bind_only = NetworkGrants::new(&[], &[ep]).unwrap();
        assert!(bind_only.tcp_enabled());
        assert!(!bind_only.udp_enabled());
        assert!(!bind_only.name_lookup_enabled());
        assert!(bind_only.permits(ep, NetworkOperation::TcpBind));
        assert!(!bind_only.permits(ep, NetworkOperation::TcpConnect));
        assert!(!bind_only.permits(ep, NetworkOperation::UdpBind));
        assert!(!bind_only.permits(ep, NetworkOperation::UdpConnect));
        assert!(!bind_only.permits(ep, NetworkOperation::UdpSend));
        assert!(!bind_only.permits_outbound_local_binding("0.0.0.0:0".parse().unwrap()));
    }

    #[test]
    fn grant_cap_of_128_counts_raw_entries_and_supports_128_distinct_endpoints() {
        let distinct: Vec<SocketAddr> = (1u16..=128)
            .map(|p| format!("93.184.216.34:{p}").parse().unwrap())
            .collect();
        let grants = NetworkGrants::new(&distinct, &[]).unwrap();
        for addr in &distinct {
            assert!(grants.permits(*addr, NetworkOperation::TcpConnect));
        }
        assert!(!grants.permits(
            "93.184.216.34:129".parse().unwrap(),
            NetworkOperation::TcpConnect
        ));

        let mut over = distinct;
        over.push("93.184.216.34:129".parse().unwrap());
        assert_eq!(
            NetworkGrants::new(&over, &[]).unwrap_err().code(),
            ErrorCode::InvalidInput
        );

        // Duplicates still count against MAX_ENDPOINT_GRANTS before BTreeSet insertion.
        let dup: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(NetworkGrants::new(&[dup; 128], &[]).is_ok());
        assert_eq!(
            NetworkGrants::new(&[dup; 129], &[]).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn outbound_local_binding_dual_stack_and_non_ephemeral_rejection() {
        let v4: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let dual = NetworkGrants::new(&[v4, v6], &[]).unwrap();

        assert!(dual.permits_outbound_local_binding("0.0.0.0:0".parse().unwrap()));
        assert!(dual.permits_outbound_local_binding("[::]:0".parse().unwrap()));

        for bad_local in [
            "0.0.0.0:1",
            "0.0.0.0:443",
            "[::]:1",
            "[::]:443",
            "10.0.0.1:0",
            "127.0.0.1:0",
            "[2001:db8::1]:0",
            "[::1]:0",
        ] {
            assert!(
                !dual.permits_outbound_local_binding(bad_local.parse().unwrap()),
                "non-wildcard or non-ephemeral local bind {bad_local} must be denied"
            );
        }
    }

    #[test]
    fn default_grants_fail_closed_for_all_operations_and_endpoints() {
        let empty = NetworkGrants::default();
        assert!(!empty.tcp_enabled());
        assert!(!empty.udp_enabled());
        assert!(!empty.name_lookup_enabled());
        assert!(!empty.permits_outbound_local_binding("0.0.0.0:0".parse().unwrap()));
        assert!(!empty.permits_outbound_local_binding("[::]:0".parse().unwrap()));
        for ep in [
            "127.0.0.1:80",
            "93.184.216.34:443",
            "[::1]:80",
            "[2001:db8::1]:443",
        ] {
            let addr: SocketAddr = ep.parse().unwrap();
            for op in [
                NetworkOperation::TcpConnect,
                NetworkOperation::TcpBind,
                NetworkOperation::UdpConnect,
                NetworkOperation::UdpBind,
                NetworkOperation::UdpSend,
            ] {
                assert!(!empty.permits(addr, op));
            }
        }
    }

    #[test]
    fn ipv6_canonical_equivalence_and_exact_host_port_isolation() {
        let expanded: SocketAddr = "[2001:0db8:0000:0000:0000:0000:0000:0001]:443"
            .parse()
            .unwrap();
        let compressed: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let grants = NetworkGrants::new(&[expanded], &[]).unwrap();

        assert!(grants.permits(compressed, NetworkOperation::TcpConnect));
        assert!(!grants.permits(
            "[2001:db8::2]:443".parse().unwrap(),
            NetworkOperation::TcpConnect
        ));
        assert!(!grants.permits(
            "[2001:db8::1]:80".parse().unwrap(),
            NetworkOperation::TcpConnect
        ));
        assert!(!grants.permits(compressed, NetworkOperation::TcpBind));
    }

    #[test]
    fn sec02_ssrf_ipv4_and_ipv6_classification_matches_acl2_theorems_20_21() {
        let blocked = [
            // Unspecified / "this network"
            "0.0.0.0",
            "0.255.255.255",
            "::",
            "::ffff:0.0.0.0",
            // Loopback IPv4 & IPv6 + IPv4-mapped + NAT64 + 6to4
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "2002:7f00:0001::1",
            // RFC 1918 private
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            // CGNAT 100.64.0.0/10
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:100.64.0.1",
            // Link-local & cloud IMDS
            "169.254.169.254",
            "169.254.170.2",
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "2002:a9fe:a9fe::1",
            "fe80::1",
            "febf::ffff",
            // ULA fc00::/7 (incl. AWS IPv6 IMDS fd00:ec2::254)
            "fc00::1",
            "fd00:ec2::254",
            "fdff::1",
            // Multicast, broadcast, reserved
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            "ff02::1",
            "100::1",
            "64:ff9b:1::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                NetworkGrants::is_ssrf_or_private_ip(ip),
                "expected SSRF/private block for {raw}"
            );
            assert!(
                !NetworkGrants::permits_resolved_egress_ip(ip, false, false, None),
                "default policy must deny {raw}"
            );
        }

        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
        ];
        for raw in public {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !NetworkGrants::is_ssrf_or_private_ip(ip),
                "expected public IP allowed for {raw}"
            );
            assert!(
                NetworkGrants::permits_resolved_egress_ip(ip, false, false, None),
                "default policy must permit public IP {raw}"
            );
        }
    }

    #[test]
    fn sec02_for_resolved_egress_pins_ips_and_enforces_loopback_and_poisoned_dns() {
        let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let imds: SocketAddr = "169.254.169.254:80".parse().unwrap();
        let v4_loop: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let v4_loop2: SocketAddr = "127.0.0.2:8080".parse().unwrap();
        let v6_loop: SocketAddr = "[::1]:8080".parse().unwrap();
        let v4_mapped_loop: SocketAddr = "[::ffff:127.0.0.1]:8080".parse().unwrap();

        // 1. Public IP resolves and pins strictly that exact SocketAddr.
        let (grants, pinned) =
            NetworkGrants::for_resolved_egress(&[public], false, false, None).expect("public ok");
        assert_eq!(pinned, vec![public]);
        assert!(grants.permits(public, NetworkOperation::TcpConnect));
        assert!(!grants.permits(imds, NetworkOperation::TcpConnect));
        assert!(!grants.permits(v4_loop, NetworkOperation::TcpConnect));

        // 2. Mixed poisoned DNS (public + IMDS or public + loopback) fails closed!
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[public, imds], false, false, None)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[public, v4_loop], false, false, None)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );

        // 3. Loopback denied by default, allowed with explicit allow_loopback (still blocks IMDS!).
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[v4_loop], false, false, None)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[v6_loop], false, false, None)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        let (lg, lp) = NetworkGrants::for_resolved_egress(&[v4_loop, v6_loop], true, false, None)
            .expect("allow_loopback permits native v4/v6 loopback");
        assert_eq!(lp, vec![v4_loop, v6_loop]);
        assert!(lg.permits(v4_loop, NetworkOperation::TcpConnect));
        assert!(lg.permits(v6_loop, NetworkOperation::TcpConnect));
        // allow_loopback NEVER unlocks IMDS or IPv4-mapped loopback!
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[imds], true, false, None)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[v4_mapped_loop], true, false, None)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );

        // 4. Explicit loopback literal grant allows ONLY that exact IP (never 127.0.0.2, ::1, or ::ffff:127.0.0.1).
        let lit = Some(v4_loop.ip());
        assert!(NetworkGrants::for_resolved_egress(&[v4_loop], false, false, lit).is_ok());
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[v4_loop2], false, false, lit)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[v6_loop], false, false, lit)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
        assert_eq!(
            NetworkGrants::for_resolved_egress(&[v4_mapped_loop], false, false, lit)
                .unwrap_err()
                .code(),
            ErrorCode::AccessDenied
        );
    }
}
