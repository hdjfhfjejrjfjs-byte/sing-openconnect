use crate::error::{OpenConnectError, Result};
use serde::{Deserialize, Serialize};
use sing::{Dialer, Logger};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// Required front headroom for CSTP / GPST / PPP / IF-T / oNCP / DTLS / ESP headers.
pub const PACKET_HEADROOM: usize = 64;
/// Required rear headroom for ESP CBC padding + padlen + next_header + 16-byte ICV / Adler-32.
pub const PACKET_REAR_HEADROOM: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Flavor {
    #[default]
    AnyConnect,
    #[serde(alias = "gp", alias = "globalprotect")]
    GlobalProtect,
    Fortinet,
    F5,
    Pulse,
    #[serde(alias = "nc", alias = "juniper")]
    JuniperNc,
}

impl Flavor {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "anyconnect" | "cisco" => Ok(Self::AnyConnect),
            "gp" | "globalprotect" | "pan" => Ok(Self::GlobalProtect),
            "fortinet" | "fortigate" | "fortissl" => Ok(Self::Fortinet),
            "f5" | "bigip" => Ok(Self::F5),
            "pulse" | "ivanti" => Ok(Self::Pulse),
            "nc" | "juniper" | "oncp" => Ok(Self::JuniperNc),
            other => Err(OpenConnectError::InvalidConfig(format!(
                "unsupported openconnect protocol flavor: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnyConnect => "anyconnect",
            Self::GlobalProtect => "gp",
            Self::Fortinet => "fortinet",
            Self::F5 => "f5",
            Self::Pulse => "pulse",
            Self::JuniperNc => "nc",
        }
    }
}

impl FromStr for Flavor {
    type Err = OpenConnectError;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Auto,
    TlsOnly,
    DatagramPreferred,
}

impl TransportMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "tls" | "tls_only" | "tcp" => Ok(Self::TlsOnly),
            "datagram" | "dtls" | "esp" | "udp" | "datagram_preferred" => {
                Ok(Self::DatagramPreferred)
            }
            other => Err(OpenConnectError::InvalidConfig(format!(
                "unsupported transport mode: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self> {
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(OpenConnectError::InvalidConfig(format!(
                "invalid prefix length {prefix_len} for {addr}"
            )));
        }
        Ok(Self { addr, prefix_len })
    }

    pub fn parse(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if let Some((ip_part, mask_or_bits)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().map_err(|e| {
                OpenConnectError::InvalidConfig(format!("invalid route IP {ip_part}: {e}"))
            })?;
            if let Ok(bits) = mask_or_bits.trim().parse::<u8>() {
                return Self::new(ip, bits);
            }
            if let (IpAddr::V4(_), Ok(mask_v4)) = (ip, mask_or_bits.trim().parse::<Ipv4Addr>()) {
                let bits = netmask_to_prefix_v4(mask_v4);
                return Self::new(ip, bits);
            }
            Err(OpenConnectError::InvalidConfig(format!(
                "invalid route prefix/netmask: {s}"
            )))
        } else {
            let ip: IpAddr = trimmed.parse().map_err(|e| {
                OpenConnectError::InvalidConfig(format!("invalid host route {trimmed}: {e}"))
            })?;
            let bits = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Self::new(ip, bits)
        }
    }
}

pub fn netmask_to_prefix_v4(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRoute {
    pub prefix: IpCidr,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsRule {
    pub domains: Vec<String>,
    pub servers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelConfigReason {
    #[default]
    Initial,
    Reestablishment,
    Update,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TunnelConfiguration {
    pub ipv4_address: Option<(Ipv4Addr, u8)>,
    pub ipv6_address: Option<(Ipv6Addr, u8)>,
    pub addresses: Vec<IpCidr>,
    pub dns_servers: Vec<IpAddr>,
    pub nbns_servers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
    pub split_dns: Vec<String>,
    pub split_dns_rules: Vec<SplitDnsRule>,
    pub split_includes: Vec<IpCidr>,
    pub split_excludes: Vec<IpCidr>,
    pub routes: Vec<TunnelRoute>,
    pub excluded_routes: Vec<TunnelRoute>,
    pub proxy_auto_config_url: String,
    pub banner: String,
    pub tunnel_all_dns: bool,
    pub client_bypass_protocol: bool,
    pub idle_timeout: Duration,
    pub remote_address: Option<IpAddr>,
    pub mtu: u16,
    pub gateway_ip: Option<IpAddr>,
}

impl TunnelConfiguration {
    pub fn normalized_mtu(&self) -> u16 {
        if self.mtu >= 576 { self.mtu } else { 1400 }
    }

    pub fn finalize_addresses_and_routes(&mut self) {
        if let Some((v4, pfx)) = self.ipv4_address {
            let cidr = IpCidr {
                addr: IpAddr::V4(v4),
                prefix_len: pfx,
            };
            if !self.addresses.contains(&cidr) {
                self.addresses.push(cidr);
            }
        }
        if let Some((v6, pfx)) = self.ipv6_address {
            let cidr = IpCidr {
                addr: IpAddr::V6(v6),
                prefix_len: pfx,
            };
            if !self.addresses.contains(&cidr) {
                self.addresses.push(cidr);
            }
        }
        for inc in &self.split_includes {
            if !self.routes.iter().any(|r| r.prefix == *inc) {
                self.routes.push(TunnelRoute {
                    prefix: *inc,
                    gateway: self.gateway_ip,
                    metric: 0,
                });
            }
        }
        for exc in &self.split_excludes {
            if !self.excluded_routes.iter().any(|r| r.prefix == *exc) {
                self.excluded_routes.push(TunnelRoute {
                    prefix: *exc,
                    gateway: None,
                    metric: 0,
                });
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfigurationEvent {
    pub generation: u64,
    pub reason: TunnelConfigReason,
    pub config: TunnelConfiguration,
    pub active_transport: String,
    pub cipher_suite: String,
    pub compression: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BrowserAuthRequest {
    pub url: String,
    pub final_url: String,
    pub cookie_names: Vec<String>,
    pub early_cookie_names: Vec<String>,
    pub header_names: Vec<String>,
    pub callback_url_prefixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthResponse {
    pub form_values: HashMap<String, String>,
    pub browser_final_url: String,
    pub browser_cookies: HashMap<String, String>,
    pub browser_headers: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FormEntry {
    pub form_id: String,
    pub submission_key: String,
    pub name: String,
    pub value: String,
    pub promote: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthFieldType {
    Text,
    Password,
    Select,
    Hidden,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFieldChoice {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthField {
    pub name: String,
    pub label: String,
    pub field_type: AuthFieldType,
    pub value: String,
    pub choices: Vec<AuthFieldChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthForm {
    pub id: String,
    pub title: String,
    pub message: String,
    pub error: String,
    pub action: String,
    pub method: String,
    pub auth_group_field: Option<String>,
    pub fields: Vec<AuthField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAuthChallenge {
    pub challenge_id: u64,
    pub id: String,
    pub flavor: Flavor,
    pub server: String,
    pub banner: String,
    pub message: String,
    pub error: String,
    pub form: Option<AuthForm>,
    pub browser: Option<BrowserAuthRequest>,
    pub sso_login_url: Option<String>,
    pub sso_token_cookie_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenMode {
    #[default]
    None,
    Totp,
    Hotp,
    Stoken,
    OidcBearer,
}

impl TokenMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "totp" | "oath" => Ok(Self::Totp),
            "hotp" => Ok(Self::Hotp),
            "stoken" | "rsa" | "securid" => Ok(Self::Stoken),
            "oidc" | "bearer" | "oidc_bearer" => Ok(Self::OidcBearer),
            other => Err(OpenConnectError::InvalidConfig(format!(
                "unsupported token mode: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    pub enabled: bool,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub max_retries: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(60),
            max_retries: 0,
        }
    }
}

#[derive(Clone)]
pub struct ClientOptions {
    pub flavor: Flavor,
    pub server: String,
    pub server_port: u16,
    pub url_path: String,
    pub username: String,
    pub password: String,
    pub secondary_password: String,
    pub auth_group: String,
    pub cookie: String,
    pub cookies: HashMap<String, String>,
    pub user_agent: String,
    pub os_platform: String,
    pub device_type: String,
    pub client_version: String,

    pub transport_mode: TransportMode,
    pub disable_ipv6: bool,
    pub requested_mtu: u16,
    pub enable_compression: bool,
    pub dpd_interval: Duration,
    pub keepalive_interval: Duration,

    // Token / MFA options
    pub token_mode: TokenMode,
    pub token_secret: String,
    pub token_pin: String,
    pub token_password: String,
    pub token_device_id: String,
    pub hotp_counter: u64,

    // TLS / Certificate / Pinning options
    pub server_name: String,
    pub insecure: bool,
    pub allow_insecure_crypto: bool,
    pub ca_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub mca_cert_pem: Vec<u8>,
    pub mca_key_pem: Vec<u8>,
    pub pinned_sha256_fingerprints: Vec<String>,

    // Hostscan / CSD / HIP / TNCC / Form options
    pub csd_wrapper: String,
    pub hip_report_enabled: bool,
    pub computer_name: String,
    pub host_id: String,
    pub dtls_local_port: u16,
    pub xmlpost_disabled: bool,
    pub form_entries: Vec<FormEntry>,

    pub auth_challenge_timeout: Duration,
    pub reconnect: ReconnectPolicy,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub logger: Option<Arc<dyn Logger>>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            flavor: Flavor::AnyConnect,
            server: String::new(),
            server_port: 443,
            url_path: String::new(),
            username: String::new(),
            password: String::new(),
            secondary_password: String::new(),
            auth_group: String::new(),
            cookie: String::new(),
            cookies: HashMap::new(),
            user_agent: "Open AnyConnect VPN Agent v9.12".to_string(),
            os_platform: default_os_platform().to_string(),
            device_type: "desktop".to_string(),
            client_version: "9.12.02006".to_string(),
            transport_mode: TransportMode::Auto,
            disable_ipv6: false,
            requested_mtu: 0,
            enable_compression: true,
            dpd_interval: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(20),
            token_mode: TokenMode::None,
            token_secret: String::new(),
            token_pin: String::new(),
            token_password: String::new(),
            token_device_id: String::new(),
            hotp_counter: 0,
            server_name: String::new(),
            insecure: false,
            allow_insecure_crypto: false,
            ca_pem: Vec::new(),
            client_cert_pem: Vec::new(),
            client_key_pem: Vec::new(),
            mca_cert_pem: Vec::new(),
            mca_key_pem: Vec::new(),
            pinned_sha256_fingerprints: Vec::new(),
            csd_wrapper: String::new(),
            hip_report_enabled: true,
            computer_name: "sing-box-host".to_string(),
            host_id: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            dtls_local_port: 0,
            xmlpost_disabled: false,
            form_entries: Vec::new(),
            auth_challenge_timeout: Duration::from_secs(180),
            reconnect: ReconnectPolicy::default(),
            dialer: None,
            logger: None,
        }
    }
}

fn default_os_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "mac-intel",
        "windows" => "win",
        "android" => "android",
        "ios" => "apple-ios",
        _ => "linux-64",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientStatus {
    pub state: String,
    pub flavor: Flavor,
    pub server: String,
    pub active_transport: String,
    pub cipher_suite: String,
    pub compression: String,
    pub generation: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub pending_challenge: Option<PendingAuthChallenge>,
}
