use crate::error::{OpenConnectError, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rama_boring::pkey::PKey;
use rama_boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use rama_boring::x509::X509;
use rama_boring::x509::store::X509StoreBuilder;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sing::{AsyncStream, BoxStream, CancelToken, Dialer, Socksaddr};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(15);
pub const OPENCONNECT_PSK_EXPORTER_LABEL: &str = "EXPORTER-openconnect-psk";

#[derive(Debug, Clone)]
pub enum PeerFingerprint {
    CertSha1Hex(String),
    SpkiSha1Hex(String),
    SpkiSha256Hex(String),
    SpkiSha256Base64(String),
}

impl PeerFingerprint {
    pub fn parse(value: &str) -> Result<Self> {
        let trimmed = value.trim();
        if let Some(rest) = trimmed.strip_prefix("sha1:") {
            validate_hex_prefix(rest, 40, value)?;
            Ok(Self::SpkiSha1Hex(rest.to_ascii_lowercase()))
        } else if let Some(rest) = trimmed.strip_prefix("sha256:") {
            validate_hex_prefix(rest, 64, value)?;
            Ok(Self::SpkiSha256Hex(rest.to_ascii_lowercase()))
        } else if let Some(rest) = trimmed.strip_prefix("pin-sha256:") {
            if rest.len() < 4 || rest.len() > 44 {
                return Err(OpenConnectError::CertificateVerify(format!(
                    "invalid pin-sha256 fingerprint: {value}"
                )));
            }
            if rest.len() == 44 {
                let decoded = STANDARD.decode(rest).map_err(|_| {
                    OpenConnectError::CertificateVerify(format!(
                        "invalid pin-sha256 base64: {value}"
                    ))
                })?;
                if decoded.len() != 32 {
                    return Err(OpenConnectError::CertificateVerify(format!(
                        "invalid pin-sha256 length: {value}"
                    )));
                }
            }
            Ok(Self::SpkiSha256Base64(rest.to_string()))
        } else if trimmed.contains(':') {
            let no_colons: String = trimmed.chars().filter(|&c| c != ':').collect();
            validate_hex_prefix(&no_colons, 64, value)?;
            if no_colons.len() > 40 {
                Ok(Self::SpkiSha256Hex(no_colons.to_ascii_lowercase()))
            } else {
                Ok(Self::CertSha1Hex(no_colons.to_ascii_lowercase()))
            }
        } else {
            validate_hex_prefix(trimmed, 40, value)?;
            Ok(Self::CertSha1Hex(trimmed.to_ascii_lowercase()))
        }
    }

    pub fn matches_cert(&self, cert: &X509) -> Result<bool> {
        let cert_der = cert
            .to_der()
            .map_err(|e| OpenConnectError::Tls(format!("encode peer cert DER: {e}")))?;
        let spki_der = cert
            .public_key()
            .and_then(|pk| pk.public_key_to_der())
            .unwrap_or_default();

        let (actual, expected) = match self {
            Self::CertSha1Hex(exp) => (hex::encode(Sha1::digest(&cert_der)), exp.as_str()),
            Self::SpkiSha1Hex(exp) => (hex::encode(Sha1::digest(&spki_der)), exp.as_str()),
            Self::SpkiSha256Hex(exp) => (hex::encode(Sha256::digest(&spki_der)), exp.as_str()),
            Self::SpkiSha256Base64(exp) => (STANDARD.encode(Sha256::digest(&spki_der)), exp.as_str()),
        };

        if actual.len() < expected.len() {
            return Ok(false);
        }
        Ok(actual.as_bytes()[..expected.len()]
            .ct_eq(expected.as_bytes())
            .unwrap_u8()
            == 1)
    }
}

fn validate_hex_prefix(s: &str, max_len: usize, raw: &str) -> Result<()> {
    if s.len() < 4 || s.len() > max_len || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OpenConnectError::CertificateVerify(format!(
            "invalid certificate fingerprint: {raw}"
        )));
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct TlsConnectorConfig {
    pub server_name: String,
    pub insecure: bool,
    pub allow_insecure_crypto: bool,
    pub ca_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub fingerprints: Vec<PeerFingerprint>,
    pub handshake_timeout: Duration,
}

pub struct OpenConnectTlsConnector {
    config: TlsConnectorConfig,
    connector: SslConnector,
    configured_client_cert_der: Option<Vec<u8>>,
}

impl OpenConnectTlsConnector {
    pub fn new(mut config: TlsConnectorConfig) -> Result<Arc<Self>> {
        if config.handshake_timeout.is_zero() {
            config.handshake_timeout = DEFAULT_TLS_TIMEOUT;
        }
        let mut builder = SslConnector::builder(SslMethod::tls_client())
            .map_err(|e| OpenConnectError::Tls(format!("BoringSSL connector builder: {e}")))?;

        let min_ver = if config.allow_insecure_crypto {
            SslVersion::TLS1
        } else {
            SslVersion::TLS1_2
        };
        builder
            .set_min_proto_version(Some(min_ver))
            .map_err(|e| OpenConnectError::Tls(format!("set min TLS version: {e}")))?;

        if config.allow_insecure_crypto {
            let _ = builder.set_cipher_list("ALL:!aNULL:!eNULL");
        }

        if !config.ca_pem.is_empty() {
            let mut store_builder = X509StoreBuilder::new()
                .map_err(|e| OpenConnectError::Tls(format!("X509StoreBuilder: {e}")))?;
            let certs = X509::stack_from_pem(&config.ca_pem)
                .map_err(|e| OpenConnectError::Tls(format!("parse CA PEM: {e}")))?;
            if certs.is_empty() {
                return Err(OpenConnectError::Tls("no certificates in CA PEM".to_string()));
            }
            for cert in certs {
                store_builder
                    .add_cert(cert)
                    .map_err(|e| OpenConnectError::Tls(format!("add CA cert: {e}")))?;
            }
            builder.set_cert_store(store_builder.build());
        }

        let mut configured_client_cert_der = None;
        if !config.client_cert_pem.is_empty() || !config.client_key_pem.is_empty() {
            if config.client_cert_pem.is_empty() || config.client_key_pem.is_empty() {
                return Err(OpenConnectError::InvalidConfig(
                    "client certificate and key must both be provided".to_string(),
                ));
            }
            let chain = X509::stack_from_pem(&config.client_cert_pem)
                .map_err(|e| OpenConnectError::Tls(format!("parse client cert PEM: {e}")))?;
            if chain.is_empty() {
                return Err(OpenConnectError::Tls(
                    "client certificate PEM is empty".to_string(),
                ));
            }
            configured_client_cert_der = chain[0].to_der().ok();
            builder
                .set_certificate(&chain[0])
                .map_err(|e| OpenConnectError::Tls(format!("set client leaf cert: {e}")))?;
            for extra in chain.into_iter().skip(1) {
                builder
                    .add_extra_chain_cert(extra)
                    .map_err(|e| OpenConnectError::Tls(format!("add client chain cert: {e}")))?;
            }
            let pkey = PKey::private_key_from_pem(&config.client_key_pem)
                .map_err(|e| OpenConnectError::Tls(format!("parse client private key: {e}")))?;
            builder
                .set_private_key(&pkey)
                .map_err(|e| OpenConnectError::Tls(format!("set client private key: {e}")))?;
        }

        if config.insecure || !config.fingerprints.is_empty() {
            builder.set_verify(SslVerifyMode::NONE);
        } else {
            builder.set_verify(SslVerifyMode::PEER);
        }

        Ok(Arc::new(Self {
            config,
            connector: builder.build(),
            configured_client_cert_der,
        }))
    }

    pub async fn connect_dialer(
        &self,
        cancel: &CancelToken,
        dialer: &dyn Dialer,
        destination: &Socksaddr,
        sni_override: Option<&str>,
    ) -> Result<OpenConnectTlsStream> {
        let tcp = tokio::time::timeout(
            self.config.handshake_timeout,
            dialer.dial_stream(&cancel.child(), destination),
        )
        .await
        .map_err(|_| {
            OpenConnectError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP dial timed out",
            ))
        })??;
        self.connect_stream(cancel, tcp, sni_override).await
    }

    pub async fn connect_stream(
        &self,
        cancel: &CancelToken,
        stream: BoxStream,
        sni_override: Option<&str>,
    ) -> Result<OpenConnectTlsStream> {
        let mut ssl_cfg = self
            .connector
            .configure()
            .map_err(|e| OpenConnectError::Tls(format!("configure BoringSSL: {e}")))?;
        let sni = sni_override
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.server_name);
        if self.config.insecure || !self.config.fingerprints.is_empty() {
            ssl_cfg.set_verify_hostname(false);
        }
        let connect_fut = rama_boring_tokio::connect(ssl_cfg, Some(sni), stream);
        let tls_stream = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(OpenConnectError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "TLS handshake cancelled",
                )));
            }
            res = tokio::time::timeout(self.config.handshake_timeout, connect_fut) => {
                res.map_err(|_| OpenConnectError::Tls("TLS handshake timed out".to_string()))?
                    .map_err(|e| OpenConnectError::Tls(format!("TLS handshake failed: {e}")))?
            }
        };

        if !self.config.fingerprints.is_empty() {
            let peer_cert = tls_stream.ssl().peer_certificate().ok_or_else(|| {
                OpenConnectError::CertificateVerify(
                    "TLS peer did not provide a certificate".to_string(),
                )
            })?;
            let mut matched = false;
            for fp in &self.config.fingerprints {
                if fp.matches_cert(&peer_cert)? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(OpenConnectError::CertificateVerify(
                    "TLS peer certificate does not match any configured fingerprint".to_string(),
                ));
            }
        }

        Ok(OpenConnectTlsStream {
            inner: tls_stream,
            read_prefix: Vec::new(),
            prefix_pos: 0,
            configured_client_cert_der: self.configured_client_cert_der.clone(),
        })
    }
}

pub struct OpenConnectTlsStream {
    inner: rama_boring_tokio::SslStream<BoxStream>,
    read_prefix: Vec<u8>,
    prefix_pos: usize,
    configured_client_cert_der: Option<Vec<u8>>,
}

impl OpenConnectTlsStream {
    pub fn prepend_unread(&mut self, trailing: &[u8]) {
        if trailing.is_empty() {
            return;
        }
        let mut combined = Vec::with_capacity((self.read_prefix.len() - self.prefix_pos) + trailing.len());
        combined.extend_from_slice(trailing);
        combined.extend_from_slice(&self.read_prefix[self.prefix_pos..]);
        self.read_prefix = combined;
        self.prefix_pos = 0;
    }

    pub fn export_openconnect_psk(&self) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        self.inner
            .ssl()
            .export_keying_material(&mut out, OPENCONNECT_PSK_EXPORTER_LABEL, None)
            .map_err(|e| OpenConnectError::Tls(format!("export_keying_material: {e}")))?;
        Ok(out)
    }

    pub fn cipher_suite_name(&self) -> String {
        self.inner
            .ssl()
            .current_cipher()
            .map(|c| c.name().to_string())
            .unwrap_or_else(|| "TLS".to_string())
    }

    pub fn peer_certificate_der(&self) -> Option<Vec<u8>> {
        self.inner
            .ssl()
            .peer_certificate()
            .and_then(|c| c.to_der().ok())
    }

    pub fn selected_client_certificate_der(&self) -> Option<Vec<u8>> {
        self.configured_client_cert_der.clone()
    }
}

impl AsyncRead for OpenConnectTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pos < self.read_prefix.len() {
            let avail = &self.read_prefix[self.prefix_pos..];
            let n = buf.remaining().min(avail.len());
            buf.put_slice(&avail[..n]);
            self.prefix_pos += n;
            if self.prefix_pos == self.read_prefix.len() {
                self.read_prefix.clear();
                self.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for OpenConnectTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for OpenConnectTlsStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.get_ref().remote_addr()
    }
}

// ============================================================================
// Raw HTTP/1.1 Request / Response Engine for VPN Gateways
// ============================================================================

#[derive(Debug, Clone)]
pub struct GatewayHttpResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl GatewayHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn collect_cookies(&self, jar: &mut HashMap<String, String>) {
        for raw in self.header_values("Set-Cookie") {
            let first_pair = raw.split(';').next().unwrap_or("").trim();
            if let Some((k, v)) = first_pair.split_once('=') {
                let name = k.trim();
                let val = v.trim();
                if !name.is_empty() {
                    if val.is_empty() || val == "deleted" {
                        jar.remove(name);
                    } else {
                        jar.insert(name.to_string(), val.to_string());
                    }
                }
            }
        }
    }

    pub fn body_string_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub fn format_cookie_header(jar: &HashMap<String, String>) -> String {
    let mut pairs: Vec<(&String, &String)> = jar.iter().collect();
    pairs.sort_by_key(|(k, _)| k.as_str());
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Writes an HTTP/1.1 request and reads the HTTP/1.1 response headers (leaving any bytes after
/// `\r\n\r\n` prepended back onto `stream` via `prepend_unread` when `read_body` is `false`!).
pub async fn send_http1_headers_only<S>(
    stream: &mut S,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(GatewayHttpResponse, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = String::with_capacity(512);
    wire.push_str(method);
    wire.push(' ');
    wire.push_str(target);
    wire.push_str(" HTTP/1.1\r\n");
    for (k, v) in headers {
        wire.push_str(k);
        wire.push_str(": ");
        wire.push_str(v);
        wire.push_str("\r\n");
    }
    wire.push_str("\r\n");

    stream.write_all(wire.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(idx) = find_double_crlf(&raw) {
            break idx;
        }
        if raw.len() > 65536 {
            return Err(OpenConnectError::Http(
                "HTTP response headers exceed 64 KiB".to_string(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(OpenConnectError::Http(
                "unexpected EOF reading HTTP response headers".to_string(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let trailing = raw[hdr_end..].to_vec();
    let mut parsed_hdrs = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut parsed_hdrs);
    match resp.parse(&raw[..hdr_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        other => {
            return Err(OpenConnectError::Http(format!(
                "malformed HTTP response header: {other:?}"
            )));
        }
    }
    let status_code = resp.code.unwrap_or(0);
    let reason = resp.reason.unwrap_or("").to_string();
    let mut header_vec = Vec::with_capacity(resp.headers.len());
    for h in resp.headers.iter() {
        header_vec.push((
            h.name.to_string(),
            String::from_utf8_lossy(h.value).trim().to_string(),
        ));
    }

    Ok((
        GatewayHttpResponse {
            status_code,
            reason,
            headers: header_vec,
            body: Vec::new(),
        },
        trailing,
    ))
}

pub async fn send_http1_request<S>(
    stream: &mut S,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(GatewayHttpResponse, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut resp, mut buf) =
        send_http1_headers_only(stream, method, target, headers, body).await?;

    if method.eq_ignore_ascii_case("HEAD")
        || matches!(resp.status_code, 100..=199 | 204 | 304)
    {
        return Ok((resp, buf));
    }

    let is_chunked = resp
        .header("Transfer-Encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        let (decoded, leftover) = read_chunked_body(stream, &buf).await?;
        resp.body = decoded;
        return Ok((resp, leftover));
    }

    if let Some(cl_str) = resp.header("Content-Length")
        && let Ok(cl) = cl_str.parse::<usize>()
    {
        if cl > 16 * 1024 * 1024 {
            return Err(OpenConnectError::Http("HTTP body exceeds 16 MiB".to_string()));
        }
        while buf.len() < cl {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let split = cl.min(buf.len());
        let leftover = buf[split..].to_vec();
        buf.truncate(split);
        resp.body = buf;
        return Ok((resp, leftover));
    }

    // Connection: close or EOF-delimited body
    let mut tmp = [0u8; 4096];
    while buf.len() < 16 * 1024 * 1024 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    resp.body = buf;
    Ok((resp, Vec::new()))
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut raw = initial.to_vec();
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            let mut tmp = [0u8; 2048];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(OpenConnectError::Http(
                    "unexpected EOF in chunk size line".to_string(),
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| OpenConnectError::Http("invalid utf8 in chunk size".to_string()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|e| OpenConnectError::Http(format!("invalid chunk hex {hex_part}: {e}")))?;
        pos = line_end + 2;
        if chunk_len == 0 {
            while raw.len() < pos + 2 {
                let mut tmp = [0u8; 256];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            let leftover = if raw.len() >= pos + 2 {
                raw[pos + 2..].to_vec()
            } else {
                Vec::new()
            };
            return Ok((out, leftover));
        }
        while raw.len() < pos + chunk_len + 2 {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(OpenConnectError::Http(
                    "unexpected EOF in chunk payload".to_string(),
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

fn find_double_crlf(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}
