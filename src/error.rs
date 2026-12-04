use thiserror::Error;

#[derive(Debug, Error)]
pub enum OpenConnectError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("tls error: {0}")]
    Tls(String),

    #[error("dtls error: {0}")]
    Dtls(String),

    #[error("esp error: {0}")]
    Esp(String),

    #[error("http error: {0}")]
    Http(String),

    #[error("xml parse error: {0}")]
    Xml(String),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("authentication failed: {message}")]
    RetryableAuth {
        message: String,
        clear_password_cache: bool,
    },

    #[error("authentication cancelled")]
    AuthCancelled,

    #[error("authentication challenge timed out")]
    AuthChallengeTimeout,

    #[error("certificate verification failed: {0}")]
    CertificateVerify(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("ppp error: {0}")]
    Ppp(String),

    #[error("token error: {0}")]
    Token(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("data channel not ready")]
    DataChannelNotReady,

    #[error("session closed: {0}")]
    SessionClosed(String),
}

impl OpenConnectError {
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::AuthFailed(_)
                | Self::AuthCancelled
                | Self::CertificateVerify(_)
                | Self::InvalidConfig(_)
                | Self::Token(_)
        )
    }
}

pub type Result<T> = std::result::Result<T, OpenConnectError>;
