//! Validated, owner-reviewed RouterOS OpenVPN setup inputs.
//!
//! The setup flow only manages the portal's named pool, PPP profile, and OVPN
//! listener. It never changes firewall, routing, certificate, or RouterOS user
//! policy; those remain operator-controlled and are checked before apply.

use std::net::Ipv4Addr;

use serde::Serialize;
use thiserror::Error;

pub(crate) const SERVER_NAME: &str = "portal-ovpn";
pub(crate) const POOL_NAME: &str = "portal-ovpn-pool";
pub(crate) const PROFILE_NAME: &str = "portal-ovpn-default";
pub(crate) const MANAGED_COMMENT: &str = "Managed by mikrotik-openvpn-gui";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Settings {
    pub port: u16,
    pub protocol: Transport,
    pub certificate: String,
    pub tunnel: Ipv4Network,
    pub local_address: Ipv4Addr,
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    pub push_routes: Vec<Ipv4Network>,
}

pub(crate) struct SettingsInput<'a> {
    pub port: u16,
    pub protocol: &'a str,
    pub certificate: &'a str,
    pub tunnel_network: &'a str,
    pub local_address: &'a str,
    pub pool_start: &'a str,
    pub pool_end: &'a str,
    pub push_routes: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Ipv4Network {
    address: Ipv4Addr,
    prefix: u8,
    network: u32,
    broadcast: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum SettingsError {
    #[error("OpenVPN port must be between 1 and 65535")]
    InvalidPort,
    #[error("OpenVPN transport must be tcp or udp")]
    InvalidTransport,
    #[error("OpenVPN server certificate name is invalid")]
    InvalidCertificateName,
    #[error("OpenVPN tunnel network must be a valid IPv4 CIDR with prefix /16 through /30")]
    InvalidTunnelNetwork,
    #[error("OpenVPN local address must be a host address inside the tunnel network")]
    InvalidLocalAddress,
    #[error(
        "OpenVPN client pool must be an ascending range of host addresses inside the tunnel network"
    )]
    InvalidClientPool,
    #[error("OpenVPN client pool overlaps the local tunnel address")]
    PoolIncludesLocalAddress,
    #[error("Each pushed route must be a valid IPv4 CIDR and must not overlap the tunnel network")]
    InvalidPushRoute,
}

impl Ipv4Network {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let (address, prefix) = value.trim().split_once('/')?;
        let address = address.parse::<Ipv4Addr>().ok()?;
        let prefix = prefix.parse::<u8>().ok().filter(|prefix| *prefix <= 32)?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let raw_address = u32::from(address);
        let network = raw_address & mask;
        let broadcast = network | !mask;
        Some(Self {
            address: Ipv4Addr::from(network),
            prefix,
            network,
            broadcast,
        })
    }

    pub(crate) fn cidr(self) -> String {
        format!("{}/{}", self.address, self.prefix)
    }

    pub(crate) fn prefix(self) -> u8 {
        self.prefix
    }

    pub(crate) fn routeros_route(self) -> String {
        format!("{} {}", self.network_address(), self.netmask())
    }

    pub(crate) fn network_address(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub(crate) fn netmask(self) -> Ipv4Addr {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        Ipv4Addr::from(mask)
    }

    pub(crate) fn contains(self, address: Ipv4Addr) -> bool {
        let value = u32::from(address);
        self.network <= value && value <= self.broadcast
    }

    pub(crate) fn overlaps(self, other: Self) -> bool {
        self.network <= other.broadcast && other.network <= self.broadcast
    }

    pub(crate) fn contains_network(self, other: Self) -> bool {
        self.network <= other.network && other.broadcast <= self.broadcast
    }

    pub(crate) fn usable_host(self, address: Ipv4Addr) -> bool {
        self.prefix <= 30
            && self.contains(address)
            && u32::from(address) != self.network
            && u32::from(address) != self.broadcast
    }
}

impl Settings {
    pub(crate) fn new(input: SettingsInput<'_>) -> Result<Self, SettingsError> {
        let SettingsInput {
            port,
            protocol,
            certificate,
            tunnel_network,
            local_address,
            pool_start,
            pool_end,
            push_routes,
        } = input;
        if port == 0 {
            return Err(SettingsError::InvalidPort);
        }
        let protocol = match protocol.trim().to_ascii_lowercase().as_str() {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            _ => return Err(SettingsError::InvalidTransport),
        };
        if certificate.is_empty()
            || certificate.len() > 64
            || !certificate
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(SettingsError::InvalidCertificateName);
        }
        let tunnel = Ipv4Network::parse(tunnel_network)
            .filter(|network| (16..=30).contains(&network.prefix))
            .ok_or(SettingsError::InvalidTunnelNetwork)?;
        let local_address = local_address
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|address| tunnel.usable_host(*address))
            .ok_or(SettingsError::InvalidLocalAddress)?;
        let pool_start = pool_start
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|address| tunnel.usable_host(*address))
            .ok_or(SettingsError::InvalidClientPool)?;
        let pool_end = pool_end
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|address| tunnel.usable_host(*address))
            .ok_or(SettingsError::InvalidClientPool)?;
        if u32::from(pool_start) > u32::from(pool_end) {
            return Err(SettingsError::InvalidClientPool);
        }
        if tunnel.contains(local_address)
            && u32::from(local_address) >= u32::from(pool_start)
            && u32::from(local_address) <= u32::from(pool_end)
        {
            return Err(SettingsError::PoolIncludesLocalAddress);
        }
        let mut routes = Vec::new();
        for route in push_routes
            .split(',')
            .map(str::trim)
            .filter(|route| !route.is_empty())
        {
            let network = Ipv4Network::parse(route).ok_or(SettingsError::InvalidPushRoute)?;
            if network.overlaps(tunnel) {
                return Err(SettingsError::InvalidPushRoute);
            }
            if !routes.contains(&network) {
                routes.push(network);
            }
        }
        Ok(Self {
            port,
            protocol,
            certificate: certificate.to_owned(),
            tunnel,
            local_address,
            pool_start,
            pool_end,
            push_routes: routes,
        })
    }

    pub(crate) fn pool_ranges(&self) -> String {
        format!("{}-{}", self.pool_start, self.pool_end)
    }

    pub(crate) fn push_routes_routeros(&self) -> String {
        self.push_routes
            .iter()
            .map(|route| route.routeros_route())
            .collect::<Vec<_>>()
            .join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::{Ipv4Network, Settings, SettingsError, SettingsInput};

    #[test]
    fn validates_tunnel_pool_routes_and_routeros_encodings() {
        let settings = Settings::new(SettingsInput {
            port: 1194,
            protocol: "TCP",
            certificate: "server-cert",
            tunnel_network: "10.250.0.0/24",
            local_address: "10.250.0.1",
            pool_start: "10.250.0.2",
            pool_end: "10.250.0.254",
            push_routes: "10.10.10.0/24,192.168.10.0/24",
        })
        .unwrap();
        assert_eq!(settings.pool_ranges(), "10.250.0.2-10.250.0.254");
        assert_eq!(
            settings.push_routes_routeros(),
            "10.10.10.0 255.255.255.0,192.168.10.0 255.255.255.0"
        );
    }

    #[test]
    fn rejects_invalid_and_overlapping_addresses() {
        assert_eq!(
            Settings::new(SettingsInput {
                port: 0,
                protocol: "tcp",
                certificate: "server",
                tunnel_network: "10.0.0.0/24",
                local_address: "10.0.0.1",
                pool_start: "10.0.0.2",
                pool_end: "10.0.0.9",
                push_routes: "",
            }),
            Err(SettingsError::InvalidPort)
        );
        assert_eq!(
            Settings::new(SettingsInput {
                port: 1194,
                protocol: "tcp",
                certificate: "server",
                tunnel_network: "10.0.0.0/24",
                local_address: "10.0.0.1",
                pool_start: "10.0.0.1",
                pool_end: "10.0.0.9",
                push_routes: "",
            }),
            Err(SettingsError::PoolIncludesLocalAddress)
        );
        assert_eq!(
            Settings::new(SettingsInput {
                port: 1194,
                protocol: "tcp",
                certificate: "server",
                tunnel_network: "10.0.0.0/24",
                local_address: "10.0.0.1",
                pool_start: "10.0.0.2",
                pool_end: "10.0.0.9",
                push_routes: "10.0.0.0/24",
            }),
            Err(SettingsError::InvalidPushRoute)
        );
    }

    #[test]
    fn networks_normalize_host_bits_and_detect_overlap() {
        let left = Ipv4Network::parse("10.10.10.8/24").unwrap();
        let same = Ipv4Network::parse("10.10.10.0/24").unwrap();
        let other = Ipv4Network::parse("10.10.11.0/24").unwrap();
        assert_eq!(left.network_address().to_string(), "10.10.10.0");
        assert!(left.overlaps(same));
        assert!(!left.overlaps(other));
    }
}
