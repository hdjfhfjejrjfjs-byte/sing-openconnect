use crate::client::SessionContext;
use crate::error::{OpenConnectError, Result};
use crate::esp::{
    ESP_IPV4_NEXT_HEADER, ESP_IPV6_NEXT_HEADER, EspAuthentication, EspEncryption, EspKeyMaterial,
    EspKeySet, EspKeySetConfig,
};
use crate::options::{
    AuthField, AuthFieldType, AuthForm, IpCidr, TransportMode, TunnelConfiguration,
    netmask_to_prefix_v4,
};
use crate::tls::{OpenConnectTlsStream, format_cookie_header, send_http1_headers_only};
use rand::RngCore;
use sing::{ArcPacketConn, PacketBuf, Socksaddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const PULSE_VENDOR_TCG: u32 = 0x5597;
pub const PULSE_VENDOR_JUNIPER: u32 = 0x0a4c;
pub const PULSE_VENDOR_JUNIPER2: u32 = 0x0583;

pub const PULSE_IFT_VERSION_REQUEST: u32 = 1;
pub const PULSE_IFT_VERSION_RESPONSE: u32 = 2;
pub const PULSE_IFT_CLIENT_AUTH_CHALLENGE: u32 = 5;
pub const PULSE_IFT_CLIENT_AUTH_RESPONSE: u32 = 6;
pub const PULSE_IFT_CLIENT_AUTH_SUCCESS: u32 = 7;
pub const PULSE_IFT_HEADER_SIZE: usize = 16;

const PULSE_EAP_REQUEST: u8 = 1;
const PULSE_EAP_RESPONSE: u8 = 2;
const PULSE_EAP_SUCCESS: u8 = 3;
const PULSE_EAP_FAILURE: u8 = 4;
const PULSE_EAP_TYPE_IDENTITY: u8 = 1;
const PULSE_EAP_TYPE_GTC: u8 = 6;
const PULSE_EAP_TYPE_EXPANDED: u8 = 0xfe;

#[derive(Debug, Clone)]
pub struct PulseIftFrame {
    pub vendor: u32,
    pub frame_type: u32,
    pub sequence: u32,
    pub payload: Vec<u8>,
}

pub struct PulseIftStream {
    pub inner: OpenConnectTlsStream,
    pub next_seq: u32,
}

impl PulseIftStream {
    pub fn new(inner: OpenConnectTlsStream) -> Self {
        Self { inner, next_seq: 0 }
    }

    pub async fn read_frame(&mut self, max_len: usize) -> Result<PulseIftFrame> {
        let mut hdr = [0u8; PULSE_IFT_HEADER_SIZE];
        self.inner.read_exact(&mut hdr).await?;
        let vendor = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let frame_type = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let total_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let sequence = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        if total_len < PULSE_IFT_HEADER_SIZE || total_len > max_len {
            return Err(OpenConnectError::Protocol(format!(
                "invalid Pulse IF-T frame length {total_len}"
            )));
        }
        let payload_len = total_len - PULSE_IFT_HEADER_SIZE;
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.inner.read_exact(&mut payload).await?;
        }
        Ok(PulseIftFrame {
            vendor,
            frame_type,
            sequence,
            payload,
        })
    }

    pub async fn write_frame(
        &mut self,
        vendor: u32,
        frame_type: u32,
        payload: &[u8],
    ) -> Result<()> {
        let total_len = (PULSE_IFT_HEADER_SIZE + payload.len()) as u32;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut hdr = [0u8; PULSE_IFT_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&vendor.to_be_bytes());
        hdr[4..8].copy_from_slice(&frame_type.to_be_bytes());
        hdr[8..12].copy_from_slice(&total_len.to_be_bytes());
        hdr[12..16].copy_from_slice(&seq.to_be_bytes());
        self.inner.write_all(&hdr).await?;
        if !payload.is_empty() {
            self.inner.write_all(payload).await?;
        }
        self.inner.flush().await?;
        Ok(())
    }
}

struct PulseEspState {
    keys: Arc<EspKeySet>,
    remote: Socksaddr,
    probe_next_header: u8,
    cipher_label: String,
    enc: EspEncryption,
    auth: EspAuthentication,
    replay: bool,
}

struct PulseConfigAccum {
    config: TunnelConfiguration,
    ipv4_addr: Option<Ipv4Addr>,
    ipv4_mask: Option<Ipv4Addr>,
    esp_enc: Option<EspEncryption>,
    esp_auth: Option<EspAuthentication>,
    esp_port: u16,
    esp_replay: bool,
    main_seen: bool,
}

pub async fn run_pulse_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    let mut ift = connect_and_authenticate_pulse_ift(ctx).await?;
    let tls_cipher = ift.inner.cipher_suite_name();
    let (tunnel_cfg, esp_state) = read_pulse_tunnel_configuration(ctx, &mut ift).await?;

    let mut esp_socket: Option<ArcPacketConn> = None;
    if ctx.options.transport_mode != TransportMode::TlsOnly
        && let Some(ref esp_s) = esp_state
    {
        let bind_addr = if esp_s.remote.ip().is_some_and(|ip| ip.is_ipv6()) {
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

    ctx.publish_configuration(tunnel_cfg, "ift", &tls_cipher, "none");
    ctx.mark_ready(true);

    run_pulse_dataplane(ctx, &mut ift, &tls_cipher, esp_state, esp_socket).await
}

async fn connect_and_authenticate_pulse_ift(
    ctx: &mut SessionContext<'_>,
) -> Result<PulseIftStream> {
    if !ctx.options.cookie.trim().is_empty() {
        let raw = ctx.options.cookie.trim();
        let dsid = raw.strip_prefix("DSID=").unwrap_or(raw).trim();
        ctx.cookies.insert("DSID".to_string(), dsid.to_string());
    }

    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    let target = if ctx.url_path.is_empty() {
        "/"
    } else {
        ctx.url_path.as_str()
    };
    let host = ctx.host_header();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let mut hdrs = vec![
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Upgrade", "IF-T/TLS 1.0"),
        ("Content-Type", "application/octet-stream"),
        ("Content-Length", "0"),
    ];
    if !cookie_hdr.is_empty() {
        hdrs.push(("Cookie", cookie_hdr.as_str()));
    }

    let (resp, trailing) =
        send_http1_headers_only(&mut tls_stream, "GET", target, &hdrs, &[]).await?;
    if resp.status_code != 101 {
        return Err(OpenConnectError::Protocol(format!(
            "Pulse IF-T upgrade expected HTTP 101, got {} {}",
            resp.status_code, resp.reason
        )));
    }
    resp.collect_cookies(&mut ctx.cookies);
    tls_stream.prepend_unread(&trailing);

    let mut ift = PulseIftStream::new(tls_stream);
    // IF-T Version Request `[min=1, max=2, preferred=2]` -> `[0x00, 0x01, 0x02, 0x02]`
    ift.write_frame(
        PULSE_VENDOR_TCG,
        PULSE_IFT_VERSION_REQUEST,
        &[0x00, 0x01, 0x02, 0x02],
    )
    .await?;

    for _step in 0..64 {
        let frame = ift.read_frame(65536).await?;
        let low_vendor = frame.vendor & 0x00ff_ffff;
        if low_vendor == PULSE_VENDOR_TCG && frame.frame_type == PULSE_IFT_VERSION_RESPONSE {
            continue;
        }
        if low_vendor == PULSE_VENDOR_TCG && frame.frame_type == PULSE_IFT_CLIENT_AUTH_SUCCESS {
            return Ok(ift);
        }
        if low_vendor == PULSE_VENDOR_TCG && frame.frame_type == PULSE_IFT_CLIENT_AUTH_CHALLENGE {
            if frame.payload.len() < 8 {
                return Err(OpenConnectError::Protocol(
                    "short Pulse IF-T auth challenge".to_string(),
                ));
            }
            let eap = &frame.payload[4..];
            let eap_code = eap[0];
            let eap_id = eap[1];
            if eap_code == PULSE_EAP_SUCCESS {
                return Ok(ift);
            }
            if eap_code == PULSE_EAP_FAILURE {
                return Err(OpenConnectError::AuthFailed(
                    "Pulse EAP authentication failed".to_string(),
                ));
            }
            if eap_code != PULSE_EAP_REQUEST || eap.len() < 5 {
                continue;
            }
            let eap_type = eap[4];
            match eap_type {
                PULSE_EAP_TYPE_IDENTITY => {
                    let ident = if let Some(dsid) = ctx.cookies.get("DSID") {
                        format!("DSID={dsid}")
                    } else if !ctx.options.username.is_empty() {
                        ctx.options.username.clone()
                    } else {
                        "anonymous".to_string()
                    };
                    let resp_eap = build_eap_packet(
                        PULSE_EAP_RESPONSE,
                        eap_id,
                        PULSE_EAP_TYPE_IDENTITY,
                        0,
                        ident.as_bytes(),
                    );
                    ift.write_frame(
                        PULSE_VENDOR_TCG,
                        PULSE_IFT_CLIENT_AUTH_RESPONSE,
                        &wrap_juniper_auth(&resp_eap),
                    )
                    .await?;
                }
                PULSE_EAP_TYPE_GTC => {
                    let prompt = String::from_utf8_lossy(&eap[5..]).trim().to_string();
                    let form = AuthForm {
                        id: "pulse_gtc".to_string(),
                        title: "Pulse Secure Login".to_string(),
                        message: prompt.clone(),
                        error: String::new(),
                        action: "/".to_string(),
                        method: "EAP".to_string(),
                        auth_group_field: None,
                        fields: vec![AuthField {
                            name: "password".to_string(),
                            label: if prompt.is_empty() {
                                "Password".to_string()
                            } else {
                                prompt.clone()
                            },
                            field_type: AuthFieldType::Password,
                            value: String::new(),
                            choices: Vec::new(),
                        }],
                    };
                    let ans = ctx.resolve_challenge(Some(form), None, "", &prompt, "").await?;
                    let pw = ans
                        .form_values
                        .get("password")
                        .cloned()
                        .unwrap_or_default();
                    let resp_eap = build_eap_packet(
                        PULSE_EAP_RESPONSE,
                        eap_id,
                        PULSE_EAP_TYPE_GTC,
                        0,
                        pw.as_bytes(),
                    );
                    ift.write_frame(
                        PULSE_VENDOR_TCG,
                        PULSE_IFT_CLIENT_AUTH_RESPONSE,
                        &wrap_juniper_auth(&resp_eap),
                    )
                    .await?;
                }
                PULSE_EAP_TYPE_EXPANDED if eap.len() >= 12 => {
                    let subtype = u32::from_be_bytes([eap[8], eap[9], eap[10], eap[11]]);
                    let avp_bytes = &eap[12..];
                    let reply_avps = handle_pulse_juniper_avps(ctx, avp_bytes).await?;
                    let resp_eap = build_eap_packet(
                        PULSE_EAP_RESPONSE,
                        eap_id,
                        PULSE_EAP_TYPE_EXPANDED,
                        subtype,
                        &reply_avps,
                    );
                    ift.write_frame(
                        PULSE_VENDOR_TCG,
                        PULSE_IFT_CLIENT_AUTH_RESPONSE,
                        &wrap_juniper_auth(&resp_eap),
                    )
                    .await?;
                }
                _ => {
                    return Err(OpenConnectError::Protocol(format!(
                        "unsupported Pulse outer EAP type {eap_type:#04x}"
                    )));
                }
            }
        }
    }

    Err(OpenConnectError::AuthFailed(
        "Pulse IF-T authentication exceeded maximum steps".to_string(),
    ))
}

async fn handle_pulse_juniper_avps(
    ctx: &mut SessionContext<'_>,
    avp_stream: &[u8],
) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut prompt_msg = String::new();
    let mut saw_login_prompt = false;

    while pos + 8 <= avp_stream.len() {
        let code = u32::from_be_bytes([
            avp_stream[pos],
            avp_stream[pos + 1],
            avp_stream[pos + 2],
            avp_stream[pos + 3],
        ]);
        let flags = avp_stream[pos + 4];
        let len = (u32::from_be_bytes([
            avp_stream[pos + 4],
            avp_stream[pos + 5],
            avp_stream[pos + 6],
            avp_stream[pos + 7],
        ]) & 0x00ff_ffff) as usize;
        let hdr_len = if (flags & 0x80) != 0 { 12 } else { 8 };
        let aligned = (len + 3) & !3;
        if len < hdr_len || pos + aligned > avp_stream.len() {
            break;
        }
        let data = &avp_stream[pos + hdr_len..pos + len];
        match code {
            // `0xd53` = DSID cookie issued by Pulse gateway!
            0x0d53 => {
                let dsid = String::from_utf8_lossy(data)
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                if !dsid.is_empty() {
                    ctx.cookies.insert("DSID".to_string(), dsid);
                }
            }
            0x0d4f | 0x0d50 => {
                saw_login_prompt = true;
                prompt_msg = String::from_utf8_lossy(data)
                    .trim_end_matches('\0')
                    .to_string();
            }
            _ => {}
        }
        pos += aligned;
    }

    let mut out = Vec::new();
    if saw_login_prompt {
        let form = AuthForm {
            id: "pulse_avp_login".to_string(),
            title: "Pulse Secure Login".to_string(),
            message: prompt_msg.clone(),
            error: String::new(),
            action: "/".to_string(),
            method: "AVP".to_string(),
            auth_group_field: None,
            fields: vec![
                AuthField {
                    name: "username".to_string(),
                    label: "Username".to_string(),
                    field_type: AuthFieldType::Text,
                    value: ctx.options.username.clone(),
                    choices: Vec::new(),
                },
                AuthField {
                    name: "password".to_string(),
                    label: "Password".to_string(),
                    field_type: AuthFieldType::Password,
                    value: String::new(),
                    choices: Vec::new(),
                },
            ],
        };
        let ans = ctx
            .resolve_challenge(Some(form), None, "", &prompt_msg, "")
            .await?;
        let user = ans.form_values.get("username").cloned().unwrap_or_default();
        let pw = ans.form_values.get("password").cloned().unwrap_or_default();
        append_avp(&mut out, 0x0d4b, PULSE_VENDOR_JUNIPER2, user.as_bytes());
        append_avp(&mut out, 0x0d4c, PULSE_VENDOR_JUNIPER2, pw.as_bytes());
        if !ctx.options.auth_group.is_empty() {
            append_avp(
                &mut out,
                0x0d4d,
                PULSE_VENDOR_JUNIPER2,
                ctx.options.auth_group.as_bytes(),
            );
        }
    } else {
        // Client identification AVP (`0xd49`)
        append_avp(
            &mut out,
            0x0d49,
            PULSE_VENDOR_JUNIPER2,
            ctx.options.user_agent.as_bytes(),
        );
    }
    Ok(out)
}

async fn read_pulse_tunnel_configuration(
    ctx: &SessionContext<'_>,
    ift: &mut PulseIftStream,
) -> Result<(TunnelConfiguration, Option<PulseEspState>)> {
    let mut accum = PulseConfigAccum {
        config: TunnelConfiguration {
            mtu: 1400,
            ..Default::default()
        },
        ipv4_addr: None,
        ipv4_mask: None,
        esp_enc: None,
        esp_auth: None,
        esp_port: 4500,
        esp_replay: true,
        main_seen: false,
    };
    let mut esp_state: Option<PulseEspState> = None;

    loop {
        let frame = ift.read_frame(1024 * 1024).await?;
        if frame.vendor != PULSE_VENDOR_JUNIPER {
            continue;
        }
        if frame.frame_type == 0x8f {
            break;
        }
        if frame.frame_type != 1 || frame.payload.len() < 28 {
            continue;
        }
        let id = u32::from_be_bytes([
            frame.payload[16],
            frame.payload[17],
            frame.payload[18],
            frame.payload[19],
        ]);
        match id {
            0x2c20_f000 | 0x2e20_f000 => {
                parse_pulse_main_config(&frame.payload, &mut accum, ctx.options.disable_ipv6)?;
            }
            0x2120_2400 if ctx.options.transport_mode != TransportMode::TlsOnly => {
                if let Ok((new_esp, resp_payload)) =
                    build_pulse_esp_state_and_reply(ctx, &frame.payload, &accum)
                {
                    ift.write_frame(PULSE_VENDOR_JUNIPER, 1, &resp_payload).await?;
                    ift.write_frame(PULSE_VENDOR_JUNIPER, 5, b"ncmo=1\n\0").await?;
                    esp_state = Some(new_esp);
                }
            }
            _ => {}
        }
    }

    if !accum.main_seen {
        return Err(OpenConnectError::Protocol(
            "Pulse server finished config without main 0x2c20f000/0x2e20f000 block".to_string(),
        ));
    }
    if let Some(ip4) = accum.ipv4_addr {
        let pfx = accum.ipv4_mask.map(netmask_to_prefix_v4).unwrap_or(32);
        accum.config.ipv4_address = Some((ip4, pfx));
    }
    if accum.config.split_includes.is_empty() && accum.config.ipv4_address.is_some() {
        accum.config.split_includes.push(IpCidr {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        });
    }
    Ok((accum.config, esp_state))
}

fn parse_pulse_main_config(
    payload: &[u8],
    accum: &mut PulseConfigAccum,
    disable_ipv6: bool,
) -> Result<()> {
    let id = u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let section = &payload[28..];
    let mut offset = 0usize;
    if id == 0x2e20_f000 {
        loop {
            if section.len() - offset < 8 {
                return Err(OpenConnectError::Protocol(
                    "truncated Pulse leading attr block".to_string(),
                ));
            }
            let flag = u16::from_be_bytes([section[offset], section[offset + 1]]);
            let blk_len = u16::from_be_bytes([section[offset + 2], section[offset + 3]]) as usize;
            if blk_len < 8 || offset + blk_len > section.len() {
                return Err(OpenConnectError::Protocol(
                    "invalid Pulse leading attr len".to_string(),
                ));
            }
            parse_pulse_attr_block(&section[offset..offset + blk_len], accum, disable_ipv6)?;
            offset += blk_len;
            if flag == 0x2c00 {
                break;
            }
        }
    }
    if section.len() - offset < 8
        || u16::from_be_bytes([section[offset], section[offset + 1]]) != 0x2e00
    {
        return Err(OpenConnectError::Protocol(
            "missing Pulse 0x2e00 routing block".to_string(),
        ));
    }
    let route_blk_len = u16::from_be_bytes([section[offset + 2], section[offset + 3]]) as usize;
    let route_cnt = section[offset + 4] as usize;
    if route_blk_len != route_cnt * 16 + 8 || offset + route_blk_len > section.len() {
        return Err(OpenConnectError::Protocol(
            "invalid Pulse routing block".to_string(),
        ));
    }
    let mut rslice = &section[offset + 8..offset + route_blk_len];
    while rslice.len() >= 16 {
        let rtype = u32::from_be_bytes([rslice[0], rslice[1], rslice[2], rslice[3]]);
        let start = u32::from_be_bytes([rslice[8], rslice[9], rslice[10], rslice[11]]);
        let end = u32::from_be_bytes([rslice[12], rslice[13], rslice[14], rslice[15]]);
        let mask = !(start ^ end);
        let pfx = mask.leading_ones() as u8;
        let cidr = IpCidr {
            addr: IpAddr::V4(Ipv4Addr::from(start)),
            prefix_len: pfx,
        };
        if rtype == 0x0700_0010 {
            accum.config.split_includes.push(cidr);
        } else if rtype == 0xf100_0010 {
            accum.config.split_excludes.push(cidr);
        }
        rslice = &rslice[16..];
    }
    offset += route_blk_len;
    if section.len() - offset >= 8 {
        parse_pulse_attr_block(&section[offset..], accum, disable_ipv6)?;
    }
    accum.main_seen = true;
    Ok(())
}

fn parse_pulse_attr_block(
    block: &[u8],
    accum: &mut PulseConfigAccum,
    disable_ipv6: bool,
) -> Result<()> {
    if block.len() < 8
        || u32::from_be_bytes([block[4], block[5], block[6], block[7]]) != 0x0300_0000
    {
        return Err(OpenConnectError::Protocol(
            "invalid Pulse 0x03000000 attr header".to_string(),
        ));
    }
    let mut rem = &block[8..];
    while rem.len() >= 4 {
        let atype = u16::from_be_bytes([rem[0], rem[1]]);
        let alen = u16::from_be_bytes([rem[2], rem[3]]) as usize;
        if 4 + alen > rem.len() {
            break;
        }
        let val = &rem[4..4 + alen];
        match atype {
            0x0001 if val.len() == 4 => {
                accum.ipv4_addr = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            0x0002 if val.len() == 4 => {
                accum.ipv4_mask = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            0x0003 if val.len() == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                if !accum.config.dns_servers.contains(&ip) {
                    accum.config.dns_servers.push(ip);
                }
            }
            0x0004 if val.len() == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                if !accum.config.nbns_servers.contains(&ip) {
                    accum.config.nbns_servers.push(ip);
                }
            }
            0x0008 if !disable_ipv6 && val.len() == 17 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&val[..16]);
                accum.config.ipv6_address = Some((Ipv6Addr::from(oct), val[16]));
            }
            0x000a if !disable_ipv6 && val.len() == 16 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(val);
                let ip = IpAddr::V6(Ipv6Addr::from(oct));
                if !accum.config.dns_servers.contains(&ip) {
                    accum.config.dns_servers.push(ip);
                }
            }
            0x4005 if val.len() == 4 => {
                let m = u32::from_be_bytes([val[0], val[1], val[2], val[3]]) as u16;
                if m >= 576 {
                    accum.config.mtu = m;
                }
            }
            0x4006 if !val.is_empty() => {
                let d = String::from_utf8_lossy(val)
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                if !d.is_empty() {
                    accum.config.search_domains.push(d);
                }
            }
            0x4010 if val.len() == 2 => {
                accum.esp_enc = match u16::from_be_bytes([val[0], val[1]]) {
                    2 => Some(EspEncryption::Aes128Cbc),
                    5 => Some(EspEncryption::Aes256Cbc),
                    _ => None,
                };
            }
            0x4011 if val.len() == 2 => {
                accum.esp_auth = match u16::from_be_bytes([val[0], val[1]]) {
                    1 => Some(EspAuthentication::HmacMd5_96),
                    2 => Some(EspAuthentication::HmacSha1_96),
                    3 => Some(EspAuthentication::HmacSha256_128),
                    _ => None,
                };
            }
            0x4014 if val.len() == 4 => {
                accum.esp_replay = u32::from_be_bytes([val[0], val[1], val[2], val[3]]) != 0;
            }
            0x4016 if val.len() == 2 => {
                accum.esp_port = u16::from_be_bytes([val[0], val[1]]);
            }
            _ => {}
        }
        rem = &rem[4 + alen..];
    }
    Ok(())
}

fn build_pulse_esp_state_and_reply(
    ctx: &SessionContext<'_>,
    payload: &[u8],
    accum: &PulseConfigAccum,
) -> Result<(PulseEspState, Vec<u8>)> {
    if payload.len() < 106 {
        return Err(OpenConnectError::Esp("short Pulse 0x21202400 ESP frame".to_string()));
    }
    let enc = accum
        .esp_enc
        .ok_or_else(|| OpenConnectError::Esp("missing Pulse ESP cipher".to_string()))?;
    let auth = accum
        .esp_auth
        .ok_or_else(|| OpenConnectError::Esp("missing Pulse ESP HMAC".to_string()))?;

    // Pulse stores `server_spi` as LITTLE-ENDIAN in `0x21202400`!
    let server_spi = u32::from_le_bytes([payload[36], payload[37], payload[38], payload[39]]);
    let ek_len = enc.key_len();
    let ak_len = auth.key_len();
    let server_enc = payload[42..42 + ek_len].to_vec();
    let server_auth = payload[42 + ek_len..42 + ek_len + ak_len].to_vec();

    let mut client_enc = vec![0u8; ek_len];
    let mut client_auth = vec![0u8; ak_len];
    rand::thread_rng().fill_bytes(&mut client_enc);
    rand::thread_rng().fill_bytes(&mut client_auth);
    let mut spi_bytes = [0u8; 4];
    while u32::from_be_bytes(spi_bytes) == 0 {
        rand::thread_rng().fill_bytes(&mut spi_bytes);
    }
    let client_spi = u32::from_be_bytes(spi_bytes);

    let keys = EspKeySet::new(EspKeySetConfig {
        encryption: enc,
        authentication: auth,
        outbound: EspKeyMaterial {
            spi: server_spi,
            encryption_key: server_enc,
            authentication_key: server_auth,
        },
        inbound: EspKeyMaterial {
            spi: client_spi,
            encryption_key: client_enc.clone(),
            authentication_key: client_auth.clone(),
        },
        disable_replay_protection: !accum.esp_replay,
    })?;

    let mut response = [0u8; 0x34 + 2 * (64 + 6)];
    let resp_len = response.len();
    response[0x20..0x24].copy_from_slice(&0x2120_2400u32.to_be_bytes());
    response[0x28..0x2c].copy_from_slice(&((resp_len - 0x10) as u32).to_be_bytes());
    response[0x2c..0x30].copy_from_slice(&((resp_len - 0x2c) as u32).to_be_bytes());
    response[0x30..0x34].copy_from_slice(&0x0100_0000u32.to_be_bytes());
    response[0x34..0x38].copy_from_slice(&client_spi.to_le_bytes());
    response[0x38..0x3a].copy_from_slice(&64u16.to_be_bytes());
    response[0x3a..0x3a + ek_len].copy_from_slice(&client_enc);
    response[0x3a + ek_len..0x3a + ek_len + ak_len].copy_from_slice(&client_auth);
    response[0x3a + 64..].copy_from_slice(&payload[0x24..0x24 + 70]);

    let remote = Socksaddr::parse(&format!("{}:{}", ctx.server_host, accum.esp_port));
    let probe_next_header = if remote.ip().is_some_and(|ip| ip.is_ipv6()) {
        ESP_IPV6_NEXT_HEADER
    } else {
        ESP_IPV4_NEXT_HEADER
    };

    Ok((
        PulseEspState {
            keys: Arc::new(keys),
            remote,
            probe_next_header,
            cipher_label: format!("ESP-{}-{}", enc.as_str(), auth.as_str()),
            enc,
            auth,
            replay: accum.esp_replay,
        },
        response[16..].to_vec(),
    ))
}

async fn run_pulse_dataplane(
    ctx: &mut SessionContext<'_>,
    ift: &mut PulseIftStream,
    tls_cipher: &str,
    esp_state: Option<PulseEspState>,
    esp_socket: Option<ArcPacketConn>,
) -> Result<()> {
    let mut esp_active = false;
    let mut last_esp_rx = Instant::now();

    if let (Some(sock), Some(esp_s)) = (&esp_socket, &esp_state)
        && let Ok(wire) = esp_s.keys.seal(&[0x00], esp_s.probe_next_header)
    {
        let _ = sock.write_packet(PacketBuf::from(wire), &esp_s.remote).await;
    }

    let mut ticker = tokio::time::interval(ctx.options.dpd_interval.max(Duration::from_secs(10)));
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
            ift_res = ift.read_frame(65536) => {
                let frame = ift_res?;
                if frame.vendor == PULSE_VENDOR_JUNIPER {
                    match frame.frame_type {
                        4 if !frame.payload.is_empty() => {
                            ctx.deliver_inbound(&frame.payload).await?;
                        }
                        1 if frame.payload.len() >= 106
                            && u32::from_be_bytes([frame.payload[16], frame.payload[17], frame.payload[18], frame.payload[19]]) == 0x2120_2400 =>
                        {
                            if let Some(ref es) = esp_state {
                                let _ = handle_pulse_esp_rekey(ift, es, &frame.payload).await;
                            }
                        }
                        0x93 => {
                            return Err(OpenConnectError::SessionClosed("Pulse gateway sent fatal error 0x93".to_string()));
                        }
                        _ => {}
                    }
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
                    ctx.update_active_transport("ift", Some(tls_cipher));
                }

                ift.write_frame(PULSE_VENDOR_JUNIPER, 4, pkt.bytes()).await?;
            }
            _ = ticker.tick() => {
                if let (Some(sock), Some(es)) = (&esp_socket, &esp_state) {
                    if esp_active && !ctx.options.dpd_interval.is_zero() && last_esp_rx.elapsed() >= ctx.options.dpd_interval * 3 {
                        esp_active = false;
                        ctx.update_active_transport("ift", Some(tls_cipher));
                    }
                    if let Ok(wire) = es.keys.seal(&[0x00], es.probe_next_header) {
                        let _ = sock.write_packet(PacketBuf::from(wire), &es.remote).await;
                    }
                }
            }
        }
    }
}

async fn handle_pulse_esp_rekey(
    ift: &mut PulseIftStream,
    es: &PulseEspState,
    payload: &[u8],
) -> Result<()> {
    let server_spi = u32::from_le_bytes([payload[36], payload[37], payload[38], payload[39]]);
    let ek_len = es.enc.key_len();
    let ak_len = es.auth.key_len();
    let server_enc = payload[42..42 + ek_len].to_vec();
    let server_auth = payload[42 + ek_len..42 + ek_len + ak_len].to_vec();

    let mut client_enc = vec![0u8; ek_len];
    let mut client_auth = vec![0u8; ak_len];
    rand::thread_rng().fill_bytes(&mut client_enc);
    rand::thread_rng().fill_bytes(&mut client_auth);
    let mut spi_bytes = [0u8; 4];
    while u32::from_be_bytes(spi_bytes) == 0 {
        rand::thread_rng().fill_bytes(&mut spi_bytes);
    }
    let client_spi = u32::from_be_bytes(spi_bytes);

    es.keys.install(EspKeySetConfig {
        encryption: es.enc,
        authentication: es.auth,
        outbound: EspKeyMaterial {
            spi: server_spi,
            encryption_key: server_enc,
            authentication_key: server_auth,
        },
        inbound: EspKeyMaterial {
            spi: client_spi,
            encryption_key: client_enc.clone(),
            authentication_key: client_auth.clone(),
        },
        disable_replay_protection: !es.replay,
    })?;

    let mut response = [0u8; 0x34 + 2 * (64 + 6)];
    let resp_len = response.len();
    response[0x20..0x24].copy_from_slice(&0x2120_2400u32.to_be_bytes());
    response[0x28..0x2c].copy_from_slice(&((resp_len - 0x10) as u32).to_be_bytes());
    response[0x2c..0x30].copy_from_slice(&((resp_len - 0x2c) as u32).to_be_bytes());
    response[0x30..0x34].copy_from_slice(&0x0100_0000u32.to_be_bytes());
    response[0x34..0x38].copy_from_slice(&client_spi.to_le_bytes());
    response[0x38..0x3a].copy_from_slice(&64u16.to_be_bytes());
    response[0x3a..0x3a + ek_len].copy_from_slice(&client_enc);
    response[0x3a + ek_len..0x3a + ek_len + ak_len].copy_from_slice(&client_auth);
    response[0x3a + 64..].copy_from_slice(&payload[0x24..0x24 + 70]);

    ift.write_frame(PULSE_VENDOR_JUNIPER, 1, &response[16..])
        .await?;
    ift.write_frame(PULSE_VENDOR_JUNIPER, 5, b"ncmo=1\n\0").await
}

pub fn build_eap_packet(
    code: u8,
    id: u8,
    eap_type: u8,
    subtype: u32,
    payload: &[u8],
) -> Vec<u8> {
    let hdr_len = if eap_type == PULSE_EAP_TYPE_EXPANDED {
        12
    } else {
        5
    };
    let total = hdr_len + payload.len();
    let mut out = vec![0u8; total];
    out[0] = code;
    out[1] = id;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    if eap_type == PULSE_EAP_TYPE_EXPANDED {
        let exp = (u32::from(PULSE_EAP_TYPE_EXPANDED) << 24) | PULSE_VENDOR_JUNIPER;
        out[4..8].copy_from_slice(&exp.to_be_bytes());
        out[8..12].copy_from_slice(&subtype.to_be_bytes());
    } else {
        out[4] = eap_type;
    }
    out[hdr_len..].copy_from_slice(payload);
    out
}

pub fn wrap_juniper_auth(eap: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + eap.len());
    let auth_id = (PULSE_VENDOR_JUNIPER << 8) | 1;
    out.extend_from_slice(&auth_id.to_be_bytes());
    out.extend_from_slice(eap);
    out
}

pub fn append_avp(dst: &mut Vec<u8>, code: u32, vendor: u32, data: &[u8]) {
    let hdr_len = if vendor != 0 { 12 } else { 8 };
    let flags = if vendor != 0 { 0xc0u8 } else { 0x40u8 };
    let attr_len = hdr_len + data.len();
    let aligned_len = (attr_len + 3) & !3;
    let start = dst.len();
    dst.resize(start + aligned_len, 0);
    dst[start..start + 4].copy_from_slice(&code.to_be_bytes());
    let fl = (u32::from(flags) << 24) | (attr_len as u32);
    dst[start + 4..start + 8].copy_from_slice(&fl.to_be_bytes());
    if vendor != 0 {
        dst[start + 8..start + 12].copy_from_slice(&vendor.to_be_bytes());
    }
    dst[start + hdr_len..start + attr_len].copy_from_slice(data);
}
