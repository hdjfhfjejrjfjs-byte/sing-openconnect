use crate::client::{SessionContext, form_urlencoded, parse_html_auth_form};
use crate::error::{OpenConnectError, Result};
use crate::esp::{
    ESP_IPV4_NEXT_HEADER, EspAuthentication, EspEncryption, EspKeyMaterial, EspKeySet,
    EspKeySetConfig,
};
use crate::options::{IpCidr, TransportMode, TunnelConfiguration, netmask_to_prefix_v4};
use crate::tls::{
    OpenConnectTlsStream, format_cookie_header, send_http1_headers_only, send_http1_request,
};
use rand::RngCore;
use sing::{ArcPacketConn, PacketBuf, Socksaddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const ONCP_KMP_HEADER_SIZE: usize = 20;
pub const ONCP_KMP_DATA: u16 = 300;
pub const ONCP_KMP_CONFIGURATION: u16 = 301;
pub const ONCP_KMP_ESP: u16 = 302;
pub const ONCP_KMP_CONTROL: u16 = 303;

const ONCP_AUTH_HEAD: [u8; 5] = [0x00, 0x04, 0x00, 0x00, 0x00];
const ONCP_AUTH_TAIL: [u8; 6] = [0xbb, 0x01, 0x00, 0x00, 0x00, 0x00];
const ONCP_KMP_HEAD: [u8; 6] = [0x00; 6];
const ONCP_KMP_TAIL_IN: [u8; 10] = [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const ONCP_KMP_TAIL_OUT: [u8; 10] = [0x01, 0, 0, 0, 0x01, 0, 0, 0, 0, 0];

struct NcEspState {
    keys: Arc<EspKeySet>,
    remote: Socksaddr,
    cipher_label: String,
    enc: EspEncryption,
    auth: EspAuthentication,
    replay: bool,
    dpd: Duration,
}

pub struct OncpStream {
    pub inner: OpenConnectTlsStream,
    pending: Vec<u8>,
}

impl OncpStream {
    pub fn new(inner: OpenConnectTlsStream, pending: Vec<u8>) -> Self {
        Self { inner, pending }
    }

    pub async fn read_record(&mut self) -> Result<Vec<u8>> {
        let mut len_b = [0u8; 2];
        self.inner.read_exact(&mut len_b).await?;
        let len = u16::from_le_bytes(len_b) as usize;
        if len == 0 {
            let mut reason = [0u8; 1];
            self.inner.read_exact(&mut reason).await?;
            return Err(OpenConnectError::SessionClosed(format!(
                "Juniper oNCP server terminated session with reason {}",
                reason[0]
            )));
        }
        let mut rec = vec![0u8; len];
        self.inner.read_exact(&mut rec).await?;
        Ok(rec)
    }

    pub async fn write_record(&mut self, content: &[u8]) -> Result<()> {
        if content.is_empty() || content.len() > u16::MAX as usize {
            return Err(OpenConnectError::Protocol(format!(
                "invalid oNCP record length {}",
                content.len()
            )));
        }
        let mut wire = Vec::with_capacity(2 + content.len());
        wire.extend_from_slice(&(content.len() as u16).to_le_bytes());
        wire.extend_from_slice(content);
        self.inner.write_all(&wire).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub async fn write_kmp(&mut self, msg_type: u16, payload: &[u8]) -> Result<()> {
        let kmp = encode_oncp_kmp(msg_type, payload)?;
        self.write_record(&kmp).await
    }

    pub async fn read_kmp(&mut self) -> Result<(u16, Vec<u8>)> {
        while self.pending.len() < ONCP_KMP_HEADER_SIZE {
            let rec = self.read_record().await?;
            self.pending.extend_from_slice(&rec);
        }
        let (mtype, plen) = parse_oncp_kmp_header(&self.pending[..ONCP_KMP_HEADER_SIZE])?;
        let total = ONCP_KMP_HEADER_SIZE + plen;
        while self.pending.len() < total {
            let rec = self.read_record().await?;
            self.pending.extend_from_slice(&rec);
        }
        let payload = self.pending[ONCP_KMP_HEADER_SIZE..total].to_vec();
        self.pending.drain(..total);
        Ok((mtype, payload))
    }
}

pub async fn run_nc_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    authenticate_nc(ctx).await?;
    let (mut oncp, tunnel_cfg, esp_state) = open_oncp_tunnel(ctx).await?;
    let tls_cipher = oncp.inner.cipher_suite_name();

    let mut esp_socket: Option<ArcPacketConn> = None;
    if ctx.options.transport_mode != TransportMode::TlsOnly
        && let Some(ref es) = esp_state
    {
        let bind_addr = if es.remote.ip().is_some_and(|ip| ip.is_ipv6()) {
            Socksaddr::from(std::net::SocketAddr::from((
                Ipv6Addr::UNSPECIFIED,
                ctx.options.dtls_local_port,
            )))
        } else {
            Socksaddr::from(std::net::SocketAddr::from((
                Ipv4Addr::UNSPECIFIED,
                ctx.options.dtls_local_port,
            )))
        };
        if let Ok(sock) = ctx.dialer.listen_packet(&ctx.cancel, &bind_addr).await {
            esp_socket = Some(sock);
        }
    }

    ctx.publish_configuration(tunnel_cfg, "oncp", &tls_cipher, "none");
    ctx.mark_ready(true);

    run_nc_dataplane(ctx, &mut oncp, &tls_cipher, esp_state, esp_socket).await
}

async fn authenticate_nc(ctx: &mut SessionContext<'_>) -> Result<()> {
    if !ctx.options.cookie.trim().is_empty() {
        let raw = ctx.options.cookie.trim();
        let dsid = raw.strip_prefix("DSID=").unwrap_or(raw).trim();
        ctx.cookies.insert("DSID".to_string(), dsid.to_string());
        return Ok(());
    }
    if let Some(dsid) = ctx.cookies.get("DSID")
        && !dsid.is_empty()
    {
        return Ok(());
    }

    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;
    let mut path = if ctx.url_path.is_empty() {
        "/dana-na/auth/url_default/welcome.cgi".to_string()
    } else {
        ctx.url_path.clone()
    };
    let mut method = "GET".to_string();
    let mut body = Vec::new();
    let pad = "0".repeat(32);

    for _round in 0..10 {
        let host = ctx.host_header();
        let cl = body.len().to_string();
        let cookie_hdr = format_cookie_header(&ctx.cookies);
        let mut hdrs = vec![
            ("Host", host.as_str()),
            ("User-Agent", ctx.options.user_agent.as_str()),
            ("Accept", "*/*"),
            ("X-Pad", pad.as_str()),
        ];
        if method == "POST" {
            hdrs.push(("Content-Type", "application/x-www-form-urlencoded"));
            hdrs.push(("Content-Length", cl.as_str()));
        }
        if !cookie_hdr.is_empty() {
            hdrs.push(("Cookie", cookie_hdr.as_str()));
        }

        let (resp, trailing) =
            send_http1_request(&mut tls_stream, &method, &path, &hdrs, &body).await?;
        tls_stream.prepend_unread(&trailing);
        resp.collect_cookies(&mut ctx.cookies);

        if let Some(dsid) = ctx.cookies.get("DSID")
            && !dsid.is_empty()
        {
            return Ok(());
        }

        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp.header("Location")
        {
            path = if loc.starts_with('/') {
                loc.to_string()
            } else if let Ok(u) = url::Url::parse(loc) {
                let mut p = u.path().to_string();
                if let Some(q) = u.query() {
                    p.push('?');
                    p.push_str(q);
                }
                p
            } else {
                "/dana-na/auth/url_default/welcome.cgi".to_string()
            };
            method = "GET".to_string();
            body.clear();
            continue;
        }

        let html = resp.body_string_lossy();
        let form = parse_html_auth_form(&html, "/dana-na/auth/url_default/login.cgi").ok_or_else(
            || OpenConnectError::AuthFailed("Juniper dana-na login form not found".to_string()),
        )?;
        let ans = ctx
            .resolve_challenge(Some(form.clone()), None, "", &form.message, &form.error)
            .await?;
        let pairs: Vec<(String, String)> = form
            .fields
            .iter()
            .map(|f| {
                let v = ans
                    .form_values
                    .get(&f.name)
                    .cloned()
                    .unwrap_or_else(|| f.value.clone());
                (f.name.clone(), v)
            })
            .collect();
        path = if form.action.starts_with('/') {
            form.action
        } else {
            format!("/dana-na/auth/url_default/{}", form.action)
        };
        method = form.method;
        body = form_urlencoded(&pairs).into_bytes();
    }

    Err(OpenConnectError::AuthFailed(
        "Juniper Network Connect authentication failed".to_string(),
    ))
}

async fn open_oncp_tunnel(
    ctx: &mut SessionContext<'_>,
) -> Result<(OncpStream, TunnelConfiguration, Option<NcEspState>)> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    // OpenConnect `oncp.c`: bodyless `POST /dana/js?prot=1&svc=4` declaring `Content-Length: 256`!
    let host = ctx.host_header();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let hdrs = [
        ("Connection", "close"),
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Cookie", cookie_hdr.as_str()),
        ("NCP-Version", "3"),
        ("Content-Length", "256"),
    ];
    let (resp, trailing) = send_http1_headers_only(
        &mut tls_stream,
        "POST",
        "/dana/js?prot=1&svc=4",
        &hdrs,
        &[],
    )
    .await?;
    resp.collect_cookies(&mut ctx.cookies);
    if resp.status_code != 200 {
        return Err(OpenConnectError::Protocol(format!(
            "Juniper oNCP /dana/js?prot=1&svc=4 returned HTTP {}",
            resp.status_code
        )));
    }
    tls_stream.prepend_unread(&trailing);

    let mut oncp = OncpStream::new(tls_stream, Vec::new());

    // Send oNCP hostname authentication record
    let host_bytes = ctx.options.computer_name.as_bytes();
    let mut auth_rec =
        Vec::with_capacity(ONCP_AUTH_HEAD.len() + 2 + host_bytes.len() + ONCP_AUTH_TAIL.len());
    auth_rec.extend_from_slice(&ONCP_AUTH_HEAD);
    auth_rec.extend_from_slice(&(host_bytes.len() as u16).to_le_bytes());
    auth_rec.extend_from_slice(host_bytes);
    auth_rec.extend_from_slice(&ONCP_AUTH_TAIL);
    oncp.write_record(&auth_rec).await?;

    // First server record starts with 1-byte status `0x00`, followed by KMP 301 config
    let first_rec = oncp.read_record().await?;
    if first_rec.is_empty() || first_rec[0] != 0 {
        return Err(OpenConnectError::Protocol(
            "Juniper oNCP hostname negotiation rejected".to_string(),
        ));
    }
    let mut cfg_buf = first_rec[1..].to_vec();
    let mut pending_data = Vec::new();
    let cfg_payload = loop {
        if cfg_buf.len() >= ONCP_KMP_HEADER_SIZE {
            let (mtype, plen) = parse_oncp_kmp_header(&cfg_buf[..ONCP_KMP_HEADER_SIZE])?;
            if mtype != ONCP_KMP_CONFIGURATION {
                return Err(OpenConnectError::Protocol(format!(
                    "expected oNCP KMP 301, got {mtype}"
                )));
            }
            if cfg_buf.len() >= ONCP_KMP_HEADER_SIZE + plen {
                let body = cfg_buf[ONCP_KMP_HEADER_SIZE..ONCP_KMP_HEADER_SIZE + plen].to_vec();
                pending_data.extend_from_slice(&cfg_buf[ONCP_KMP_HEADER_SIZE + plen..]);
                break body;
            }
        }
        let next_rec = oncp.read_record().await?;
        cfg_buf.extend_from_slice(&next_rec);
    };
    oncp.pending = pending_data;

    let (tunnel_cfg, esp_state, reply_record) =
        parse_oncp_config_and_build_reply(ctx, &cfg_payload)?;
    oncp.write_record(&reply_record).await?;

    Ok((oncp, tunnel_cfg, esp_state))
}

#[derive(Default)]
struct RawNcEsp {
    server_spi: u32,
    server_secret: Vec<u8>,
    enc: Option<EspEncryption>,
    auth: Option<EspAuthentication>,
    port: u16,
    dpd_secs: u64,
    replay: bool,
}

fn parse_oncp_config_and_build_reply(
    ctx: &SessionContext<'_>,
    payload: &[u8],
) -> Result<(TunnelConfiguration, Option<NcEspState>, Vec<u8>)> {
    let mut config = TunnelConfiguration {
        mtu: 1400,
        ..Default::default()
    };
    let mut v4_addr: Option<Ipv4Addr> = None;
    let mut v4_mask: Option<Ipv4Addr> = None;
    let mut raw_esp = RawNcEsp {
        port: 4500,
        dpd_secs: 60,
        ..Default::default()
    };

    parse_oncp_tlv_groups(
        payload,
        &mut config,
        &mut v4_addr,
        &mut v4_mask,
        &mut raw_esp,
    )?;

    let ip4 = v4_addr.ok_or_else(|| {
        OpenConnectError::Protocol("Juniper oNCP KMP 301 missing IPv4 address".to_string())
    })?;
    let pfx = v4_mask.map(netmask_to_prefix_v4).unwrap_or(32);
    config.ipv4_address = Some((ip4, pfx));
    if config.split_includes.is_empty() {
        config.split_includes.push(IpCidr {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        });
    }

    // Build KMP 303 MTU control reply
    let mtu_u32 = u32::from(config.normalized_mtu());
    let mtu_attr = encode_oncp_tlv(2, &mtu_u32.to_be_bytes());
    let mtu_grp = encode_oncp_tlv(6, &mtu_attr);
    let mut reply_bytes = encode_oncp_kmp(ONCP_KMP_CONTROL, &mtu_grp)?;

    let mut esp_state = None;
    if ctx.options.transport_mode != TransportMode::TlsOnly
        && let (Some(enc), Some(auth)) = (raw_esp.enc, raw_esp.auth)
        && raw_esp.server_spi != 0
        && raw_esp.server_secret.len() == 64
        && raw_esp.port > 0
    {
        let ek_len = enc.key_len();
        let ak_len = auth.key_len();
        let s_enc = raw_esp.server_secret[..ek_len].to_vec();
        let s_auth = raw_esp.server_secret[ek_len..ek_len + ak_len].to_vec();
        let mut c_enc = vec![0u8; ek_len];
        let mut c_auth = vec![0u8; ak_len];
        rand::thread_rng().fill_bytes(&mut c_enc);
        rand::thread_rng().fill_bytes(&mut c_auth);
        let mut spi_b = [0u8; 4];
        while u32::from_be_bytes(spi_b) == 0 {
            rand::thread_rng().fill_bytes(&mut spi_b);
        }
        let client_spi = u32::from_be_bytes(spi_b);

        if let Ok(keys) = EspKeySet::new(EspKeySetConfig {
            encryption: enc,
            authentication: auth,
            outbound: EspKeyMaterial {
                spi: raw_esp.server_spi,
                encryption_key: s_enc,
                authentication_key: s_auth,
            },
            inbound: EspKeyMaterial {
                spi: client_spi,
                encryption_key: c_enc.clone(),
                authentication_key: c_auth.clone(),
            },
            disable_replay_protection: !raw_esp.replay,
        }) {
            let remote = Socksaddr::parse(&format!("{}:{}", ctx.server_host, raw_esp.port));
            let kmp_esp = build_oncp_esp_kmp_302(client_spi, &c_enc, &c_auth)?;
            reply_bytes.extend_from_slice(&kmp_esp);
            esp_state = Some(NcEspState {
                keys: Arc::new(keys),
                remote,
                cipher_label: format!("ESP-{}-{}", enc.as_str(), auth.as_str()),
                enc,
                auth,
                replay: raw_esp.replay,
                dpd: Duration::from_secs(raw_esp.dpd_secs.max(10)),
            });
        }
    }

    Ok((config, esp_state, reply_bytes))
}

fn parse_oncp_tlv_groups(
    payload: &[u8],
    config: &mut TunnelConfiguration,
    v4_addr: &mut Option<Ipv4Addr>,
    v4_mask: &mut Option<Ipv4Addr>,
    raw_esp: &mut RawNcEsp,
) -> Result<()> {
    let mut offset = 0usize;
    while offset + 6 <= payload.len() {
        let group = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let glen = u32::from_be_bytes([
            payload[offset + 2],
            payload[offset + 3],
            payload[offset + 4],
            payload[offset + 5],
        ]) as usize;
        offset += 6;
        if offset + glen > payload.len() {
            return Err(OpenConnectError::Protocol(
                "truncated oNCP TLV group".to_string(),
            ));
        }
        let gend = offset + glen;
        while offset + 6 <= gend {
            let attr = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let alen = u32::from_be_bytes([
                payload[offset + 2],
                payload[offset + 3],
                payload[offset + 4],
                payload[offset + 5],
            ]) as usize;
            offset += 6;
            if offset + alen > gend {
                return Err(OpenConnectError::Protocol(
                    "truncated oNCP TLV attribute".to_string(),
                ));
            }
            let val = &payload[offset..offset + alen];
            match (group, attr) {
                (1, 1) if val.len() == 4 => {
                    *v4_addr = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                (1, 2) if val.len() == 4 => {
                    *v4_mask = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                (2, 1) if val.len() == 4 => {
                    let ip = IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                    if !config.dns_servers.contains(&ip) {
                        config.dns_servers.push(ip);
                    }
                }
                (2, 2) => {
                    let dom = String::from_utf8_lossy(val).trim().to_string();
                    if !dom.is_empty() {
                        config.search_domains.push(dom);
                    }
                }
                (3, 3) | (3, 4) if val.len() == 8 => {
                    let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                    let mask = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                    let cidr = IpCidr {
                        addr: IpAddr::V4(ip),
                        prefix_len: netmask_to_prefix_v4(mask),
                    };
                    if attr == 3 {
                        config.split_includes.push(cidr);
                    } else {
                        config.split_excludes.push(cidr);
                    }
                }
                (4, 1) if val.len() == 4 => {
                    let ip = IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                    if !config.nbns_servers.contains(&ip) {
                        config.nbns_servers.push(ip);
                    }
                }
                (6, 2) if val.len() == 4 => {
                    let m = u32::from_be_bytes([val[0], val[1], val[2], val[3]]) as u16;
                    if m >= 576 {
                        config.mtu = m;
                    }
                }
                (7, 1) if val.len() == 4 => {
                    raw_esp.server_spi = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                }
                (7, 2) if val.len() == 64 => {
                    raw_esp.server_secret = val.to_vec();
                }
                (8, 1) if val.len() == 1 => {
                    raw_esp.enc = match val[0] {
                        2 => Some(EspEncryption::Aes128Cbc),
                        5 => Some(EspEncryption::Aes256Cbc),
                        _ => None,
                    };
                }
                (8, 2) if val.len() == 1 => {
                    raw_esp.auth = match val[0] {
                        1 => Some(EspAuthentication::HmacMd5_96),
                        2 => Some(EspAuthentication::HmacSha1_96),
                        3 => Some(EspAuthentication::HmacSha256_128),
                        _ => None,
                    };
                }
                (8, 4) if val.len() == 2 => {
                    raw_esp.port = u16::from_be_bytes([val[0], val[1]]);
                }
                (8, 9) if val.len() == 4 => {
                    raw_esp.dpd_secs =
                        u64::from(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                }
                (8, 10) if val.len() == 4 => {
                    raw_esp.replay = u32::from_be_bytes([val[0], val[1], val[2], val[3]]) != 0;
                }
                _ => {}
            }
            offset += alen;
        }
    }
    Ok(())
}

async fn run_nc_dataplane(
    ctx: &mut SessionContext<'_>,
    oncp: &mut OncpStream,
    tls_cipher: &str,
    esp_state: Option<NcEspState>,
    esp_socket: Option<ArcPacketConn>,
) -> Result<()> {
    let mut esp_active = false;
    let mut last_esp_rx = Instant::now();

    if let (Some(sock), Some(es)) = (&esp_socket, &esp_state) {
        let _ = send_oncp_esp_control(oncp, true).await;
        if let Ok(wire) = es.keys.seal(&[0x00], ESP_IPV4_NEXT_HEADER) {
            let _ = sock.write_packet(PacketBuf::from(wire), &es.remote).await;
        }
    }

    let dpd = esp_state
        .as_ref()
        .map(|e| e.dpd)
        .unwrap_or(ctx.options.dpd_interval)
        .max(Duration::from_secs(10));
    let mut ticker = tokio::time::interval(dpd);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let has_esp = esp_socket.is_some() && esp_state.is_some();
        let sock_clone = esp_socket.clone();

        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                if let Some(ref es) = esp_state {
                    es.keys.destroy();
                }
                return Ok(());
            }
            kmp_res = oncp.read_kmp() => {
                let (mtype, payload) = kmp_res?;
                match mtype {
                    ONCP_KMP_DATA if !payload.is_empty() => {
                        ctx.deliver_inbound(&payload).await?;
                    }
                    ONCP_KMP_ESP => {
                        if let Some(ref es) = esp_state {
                            let _ = handle_nc_esp_rekey(oncp, es, &payload).await;
                        }
                    }
                    _ => {}
                }
            }
            esp_res = async {
                match sock_clone {
                    Some(ref s) => {
                        let mut buf = PacketBuf::with_size(65535);
                        let r = s.read_packet(&mut buf).await;
                        r.map(|_| buf)
                    }
                    None => std::future::pending().await,
                }
            }, if has_esp => {
                if let (Ok(buf), Some(es)) = (esp_res, &esp_state)
                    && let Ok((_nh, pt)) = es.keys.open(buf.bytes())
                {
                    last_esp_rx = Instant::now();
                    if !esp_active {
                        esp_active = true;
                        ctx.update_active_transport("esp", Some(&es.cipher_label));
                    }
                    if pt.len() >= 20 {
                        ctx.deliver_inbound(&pt).await?;
                    }
                }
            }
            out_opt = ctx.outbound_rx.recv() => {
                let Some(pkt) = out_opt else {
                    return Ok(());
                };
                if pkt.is_empty() {
                    continue;
                }
                ctx.record_tx(pkt.len());

                if esp_active
                    && let (Some(sock), Some(es)) = (&esp_socket, &esp_state)
                {
                    let mut esp_pkt = pkt.clone();
                    if es.keys.seal_packet_buf(&mut esp_pkt, 0).is_ok()
                        && sock.write_packet(esp_pkt, &es.remote).await.is_ok()
                    {
                        continue;
                    }
                    esp_active = false;
                    let _ = send_oncp_esp_control(oncp, false).await;
                    ctx.update_active_transport("oncp", Some(tls_cipher));
                }

                oncp.write_kmp(ONCP_KMP_DATA, pkt.bytes()).await?;
            }
            _ = ticker.tick() => {
                if let (Some(sock), Some(es)) = (&esp_socket, &esp_state) {
                    if esp_active && last_esp_rx.elapsed() >= dpd * 3 {
                        esp_active = false;
                        let _ = send_oncp_esp_control(oncp, false).await;
                        ctx.update_active_transport("oncp", Some(tls_cipher));
                    }
                    if let Ok(wire) = es.keys.seal(&[0x00], ESP_IPV4_NEXT_HEADER) {
                        let _ = sock.write_packet(PacketBuf::from(wire), &es.remote).await;
                    }
                }
            }
        }
    }
}

async fn handle_nc_esp_rekey(
    oncp: &mut OncpStream,
    es: &NcEspState,
    payload: &[u8],
) -> Result<()> {
    let mut dummy_cfg = TunnelConfiguration::default();
    let mut dummy_v4 = None;
    let mut dummy_mask = None;
    let mut raw_esp = RawNcEsp {
        enc: Some(es.enc),
        auth: Some(es.auth),
        replay: es.replay,
        ..Default::default()
    };
    parse_oncp_tlv_groups(
        payload,
        &mut dummy_cfg,
        &mut dummy_v4,
        &mut dummy_mask,
        &mut raw_esp,
    )?;
    if raw_esp.server_spi == 0 || raw_esp.server_secret.len() != 64 {
        return Err(OpenConnectError::Esp("incomplete oNCP KMP 302 rekey".to_string()));
    }
    let ek_len = es.enc.key_len();
    let ak_len = es.auth.key_len();
    let s_enc = raw_esp.server_secret[..ek_len].to_vec();
    let s_auth = raw_esp.server_secret[ek_len..ek_len + ak_len].to_vec();
    let mut c_enc = vec![0u8; ek_len];
    let mut c_auth = vec![0u8; ak_len];
    rand::thread_rng().fill_bytes(&mut c_enc);
    rand::thread_rng().fill_bytes(&mut c_auth);
    let mut spi_b = [0u8; 4];
    while u32::from_be_bytes(spi_b) == 0 {
        rand::thread_rng().fill_bytes(&mut spi_b);
    }
    let client_spi = u32::from_be_bytes(spi_b);

    es.keys.install(EspKeySetConfig {
        encryption: es.enc,
        authentication: es.auth,
        outbound: EspKeyMaterial {
            spi: raw_esp.server_spi,
            encryption_key: s_enc,
            authentication_key: s_auth,
        },
        inbound: EspKeyMaterial {
            spi: client_spi,
            encryption_key: c_enc.clone(),
            authentication_key: c_auth.clone(),
        },
        disable_replay_protection: !raw_esp.replay,
    })?;

    let kmp_esp = build_oncp_esp_kmp_302(client_spi, &c_enc, &c_auth)?;
    oncp.write_record(&kmp_esp).await
}

async fn send_oncp_esp_control(oncp: &mut OncpStream, enable: bool) -> Result<()> {
    let val = if enable { 1u8 } else { 0u8 };
    let attr = encode_oncp_tlv(1, &[val]);
    let grp = encode_oncp_tlv(6, &attr);
    oncp.write_kmp(ONCP_KMP_CONTROL, &grp).await
}

fn build_oncp_esp_kmp_302(
    client_spi: u32,
    client_enc: &[u8],
    client_auth: &[u8],
) -> Result<Vec<u8>> {
    let mut secret = [0u8; 64];
    secret[..client_enc.len()].copy_from_slice(client_enc);
    secret[client_enc.len()..client_enc.len() + client_auth.len()].copy_from_slice(client_auth);
    let mut attrs = encode_oncp_tlv(1, &client_spi.to_be_bytes());
    attrs.extend_from_slice(&encode_oncp_tlv(2, &secret));
    let grp = encode_oncp_tlv(7, &attrs);
    encode_oncp_kmp(ONCP_KMP_ESP, &grp)
}

pub fn encode_oncp_tlv(id: u16, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content);
    out
}

pub fn encode_oncp_kmp(msg_type: u16, payload: &[u8]) -> Result<Vec<u8>> {
    if ONCP_KMP_HEADER_SIZE + payload.len() > u16::MAX as usize {
        return Err(OpenConnectError::Protocol("oNCP KMP payload too large".to_string()));
    }
    let mut out = Vec::with_capacity(ONCP_KMP_HEADER_SIZE + payload.len());
    out.extend_from_slice(&ONCP_KMP_HEAD);
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&ONCP_KMP_TAIL_OUT);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn parse_oncp_kmp_header(hdr: &[u8]) -> Result<(u16, usize)> {
    if hdr.len() < ONCP_KMP_HEADER_SIZE || hdr[..6] != ONCP_KMP_HEAD {
        return Err(OpenConnectError::Protocol("invalid oNCP KMP head".to_string()));
    }
    let msg_type = u16::from_be_bytes([hdr[6], hdr[7]]);
    let valid_tail = hdr[8..18] == ONCP_KMP_TAIL_IN
        || (msg_type == ONCP_KMP_DATA && hdr[8] == 0 && hdr[9..18] == ONCP_KMP_TAIL_IN[1..]);
    if !valid_tail {
        return Err(OpenConnectError::Protocol("invalid oNCP KMP tail".to_string()));
    }
    let plen = u16::from_be_bytes([hdr[18], hdr[19]]) as usize;
    Ok((msg_type, plen))
}
