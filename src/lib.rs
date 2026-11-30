#![forbid(unsafe_code)]

pub mod anyconnect;
pub mod client;
pub mod compression;
pub mod dtls;
pub mod error;
pub mod esp;
pub mod f5;
pub mod fortinet;
pub mod gp;
pub mod nc;
pub mod options;
pub mod ppp;
pub mod pulse;
pub mod tls;
pub mod token;

pub use client::Client;
pub use error::{OpenConnectError, Result};
pub use options::{
    AuthField, AuthFieldChoice, AuthFieldType, AuthForm, AuthResponse, BrowserAuthRequest,
    ClientOptions, ClientStatus, Flavor, FormEntry, IpCidr, PACKET_HEADROOM, PACKET_REAR_HEADROOM,
    PendingAuthChallenge, ReconnectPolicy, SplitDnsRule, TokenMode, TransportMode,
    TunnelConfigReason, TunnelConfiguration, TunnelConfigurationEvent, TunnelRoute,
};
