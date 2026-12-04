use crate::client::{SessionContext, form_urlencoded};
use crate::dtls::{DtlsHandshakeMode, DtlsSession};
use crate::error::{OpenConnectError, Result};
use crate::options::{
    AuthField, AuthFieldType, AuthForm, BrowserAuthRequest, IpCidr, TransportMode,
    TunnelConfiguration, netmask_to_prefix_v4,
};
use crate::ppp::{
    LCP_ECHO_REPLY, LCP_ECHO_REQ, LCP_TERM_ACK, LCP_TERM_REQ, PPP_PROTO_IPV4, PPP_PROTO_IPV6,
    PPP_PROTO_LCP, PppFrame, PppFraming, build_control_pkt, decode_ppp_datagram, encode_ppp_wire,
    negotiate_ppp_session, read_ppp_stream_frame,
};
use crate::tls::{OpenConnectTlsStream, format_cookie_header, send_http1_request};
use regex::Regex;
use sing::Socksaddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct FortinetXmlConfig {
    tunnel_config: TunnelConfiguration,
    dtls_enabled: bool,
    echo_interval: Duration,
}

pub async fn run_fortinet_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    let svpn_cookie = authenticate_fortinet(ctx).await?;
    let mut xml_cfg = fetch_fortinet_xml_config(ctx).await?;

    let mut tls_stream = open_fortinet_ppp_tls(ctx).await?;
    negotiate_ppp_session(
        &mut tls_stream,
        PppFraming::Fortinet,
        &mut xml_cfg.tunnel_config,
        !ctx.options.disable_ipv6,
    )
    .await?;

    let tls_cipher = tls_stream.cipher_suite_name();
    let mut dtls_session: Option<Arc<DtlsSession>> = None;
    let mut initial_dtls_ppp: Option<Vec<u8>> = None;
    let mut active_transport = "ppp-tls".to_string();
    let mut active_cipher = tls_cipher.clone();

    if xml_cfg.dtls_enabled
        && ctx.options.transport_mode != TransportMode::TlsOnly
        && let Ok((sess, maybe_ppp)) = connect_fortinet_dtls(ctx, &svpn_cookie).await
    {
        active_transport = "ppp-dtls".to_string();
        active_cipher = sess.cipher_suite().as_str().to_string();
        dtls_session = Some(sess);
        initial_dtls_ppp = maybe_ppp;
    }

    ctx.publish_configuration(
        xml_cfg.tunnel_config.clone(),
        &active_transport,
        &active_cipher,
        "none",
    );
    ctx.mark_ready(true);

    if let Some(first_dgram) = initial_dtls_ppp
        && let Ok(frame) = decode_ppp_datagram(PppFraming::Fortinet, &first_dgram)
        && matches!(frame.protocol, PPP_PROTO_IPV4 | PPP_PROTO_IPV6)
    {
        ctx.deliver_inbound(&frame.payload).await?;
    }

    run_ppp_dataplane(
        ctx,
        &mut tls_stream,
        PppFraming::Fortinet,
        &tls_cipher,
        xml_cfg.echo_interval,
        dtls_session,
    )
    .await
}

async fn authenticate_fortinet(ctx: &mut SessionContext<'_>) -> Result<String> {
    if !ctx.options.cookie.trim().is_empty() {
        let raw = ctx.options.cookie.trim();
        let val = raw.strip_prefix("SVPNCOOKIE=").unwrap_or(raw).trim();
        ctx.cookies
            .insert("SVPNCOOKIE".to_string(), val.to_string());
        return Ok(val.to_string());
    }
    if let Some(existing) = ctx.cookies.get("SVPNCOOKIE").cloned()
        && !existing.is_empty()
    {
        return Ok(existing);
    }

    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    // Probe `/remote/login?lang=en` for SAML redirect or login page cookies
    let host = ctx.host_header();
    let init_hdrs = [
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Accept", "*/*"),
    ];
    let (init_resp, trailing) =
        send_http1_request(&mut tls_stream, "GET", "/remote/login?lang=en", &init_hdrs, &[])
            .await?;
    tls_stream.prepend_unread(&trailing);
    init_resp.collect_cookies(&mut ctx.cookies);

    if matches!(init_resp.status_code, 301 | 302 | 303 | 307 | 308)
        && let Some(loc) = init_resp.header("Location")
        && loc.contains("saml")
    {
        let saml_url = if loc.starts_with('/') {
            format!("https://{}{loc}", ctx.host_header())
        } else {
            loc.to_string()
        };
        let browser = BrowserAuthRequest {
            url: saml_url,
            final_url: String::new(),
            cookie_names: vec!["SVPNCOOKIE".to_string()],
            early_cookie_names: vec!["SVPNCOOKIE".to_string()],
            header_names: Vec::new(),
            callback_url_prefixes: Vec::new(),
        };
        let ans = ctx
            .resolve_challenge(None, Some(browser), "", "Fortinet SAML Login", "")
            .await?;
        if let Some(svpn) = ans.browser_cookies.get("SVPNCOOKIE")
            && !svpn.is_empty()
        {
            ctx.cookies.insert("SVPNCOOKIE".to_string(), svpn.clone());
            return Ok(svpn.clone());
        }
    }

    let form = AuthForm {
        id: "fortinet_login".to_string(),
        title: "FortiGate SSL-VPN Login".to_string(),
        message: String::new(),
        error: String::new(),
        action: "/remote/logincheck".to_string(),
        method: "POST".to_string(),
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
                name: "credential".to_string(),
                label: "Password".to_string(),
                field_type: AuthFieldType::Password,
                value: String::new(),
                choices: Vec::new(),
            },
        ],
    };
    let ans = ctx.resolve_challenge(Some(form), None, "", "", "").await?;
    let username = ans
        .form_values
        .get("username")
        .cloned()
        .unwrap_or_else(|| ctx.options.username.clone());
    let credential = ans
        .form_values
        .get("credential")
        .cloned()
        .or_else(|| ctx.cached_password())
        .unwrap_or_default();

    let mut login_pairs = vec![
        ("ajax".to_string(), "1".to_string()),
        ("username".to_string(), username.clone()),
        ("credential".to_string(), credential),
    ];
    if !ctx.options.auth_group.is_empty() {
        login_pairs.push(("realm".to_string(), ctx.options.auth_group.clone()));
    }

    for _round in 0..4 {
        let body = form_urlencoded(&login_pairs);
        let cl = body.len().to_string();
        let cookie_hdr = format_cookie_header(&ctx.cookies);
        let mut hdrs = vec![
            ("Host", host.as_str()),
            ("User-Agent", ctx.options.user_agent.as_str()),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Content-Length", cl.as_str()),
        ];
        if !cookie_hdr.is_empty() {
            hdrs.push(("Cookie", cookie_hdr.as_str()));
        }
        let (resp, trail) = send_http1_request(
            &mut tls_stream,
            "POST",
            "/remote/logincheck",
            &hdrs,
            body.as_bytes(),
        )
        .await?;
        tls_stream.prepend_unread(&trail);
        resp.collect_cookies(&mut ctx.cookies);

        if let Some(svpn) = ctx.cookies.get("SVPNCOOKIE").cloned()
            && !svpn.is_empty()
        {
            return Ok(svpn);
        }

        let resp_txt = resp.body_string_lossy();
        let kv = parse_fortinet_kv_response(&resp_txt);
        if kv.get("ret").map(String::as_str) == Some("6")
            || resp_txt.contains("tokeninfo")
            || resp_txt.contains("reqid=")
        {
            let msg = kv
                .get("tokeninfo")
                .cloned()
                .unwrap_or_else(|| "Enter two-factor token code".to_string());
            let otp_form = AuthForm {
                id: "fortinet_2fa".to_string(),
                title: "FortiToken 2FA".to_string(),
                message: msg.clone(),
                error: String::new(),
                action: "/remote/logincheck".to_string(),
                method: "POST".to_string(),
                auth_group_field: None,
                fields: vec![AuthField {
                    name: "code".to_string(),
                    label: "Token Code".to_string(),
                    field_type: AuthFieldType::Password,
                    value: String::new(),
                    choices: Vec::new(),
                }],
            };
            let otp_ans = ctx
                .resolve_challenge(Some(otp_form), None, "", &msg, "")
                .await?;
            let code = otp_ans.form_values.get("code").cloned().unwrap_or_default();
            login_pairs = vec![
                ("ajax".to_string(), "1".to_string()),
                ("username".to_string(), username.clone()),
                ("code".to_string(), code),
            ];
            for extra_key in ["magic", "reqid", "polid", "grp", "portal", "realm"] {
                if let Some(v) = kv.get(extra_key) {
                    login_pairs.push((extra_key.to_string(), v.clone()));
                }
            }
            continue;
        }

        let clear_password_cache = fortinet_logincheck_clears_password_cache(&resp.body);
        if clear_password_cache {
            ctx.clear_cached_password();
        }
        return Err(OpenConnectError::RetryableAuth {
            message: "logincheck returned neither SVPNCOOKIE nor a challenge".to_string(),
            clear_password_cache,
        });
    }

    Err(OpenConnectError::AuthFailed(
        "Fortinet authentication exceeded maximum steps".to_string(),
    ))
}

async fn fetch_fortinet_xml_config(ctx: &mut SessionContext<'_>) -> Result<FortinetXmlConfig> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;
    let path = if ctx.options.disable_ipv6 {
        "/remote/fortisslvpn_xml"
    } else {
        "/remote/fortisslvpn_xml?dual_stack=1"
    };
    let host = ctx.host_header();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let hdrs = [
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Accept-Encoding", "identity"),
        ("Cookie", cookie_hdr.as_str()),
    ];
    let (resp, trailing) = send_http1_request(&mut tls_stream, "GET", path, &hdrs, &[]).await?;
    tls_stream.prepend_unread(&trailing);
    resp.collect_cookies(&mut ctx.cookies);

    if resp.status_code != 200 {
        return Err(OpenConnectError::Protocol(format!(
            "Fortinet /remote/fortisslvpn_xml returned HTTP {}",
            resp.status_code
        )));
    }

    let xml = resp.body_string_lossy();
    let doc = roxmltree::Document::parse(&xml)
        .map_err(|e| OpenConnectError::Xml(format!("parse Fortinet XML config: {e}")))?;
    let root = doc.root_element();
    if !root.has_tag_name("sslvpn-tunnel") {
        return Err(OpenConnectError::Xml(
            "Fortinet XML root is not <sslvpn-tunnel>".to_string(),
        ));
    }

    let mut config = TunnelConfiguration {
        mtu: 1400,
        ..Default::default()
    };
    let mut dtls_enabled = false;
    let mut echo_interval = ctx.options.dpd_interval;

    for node in root.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "assigned-addr" => {
                if let Some(v4) = node.attribute("ipv4").and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                    config.ipv4_address = Some((v4, 32));
                }
                if !ctx.options.disable_ipv6
                    && let Some(v6) = node.attribute("ipv6").and_then(|s| s.parse::<Ipv6Addr>().ok())
                {
                    let pfx = node
                        .attribute("prefix-len")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(128);
                    config.ipv6_address = Some((v6, pfx));
                }
            }
            "dns" => {
                if let Some(ip) = node
                    .attribute("ip")
                    .or_else(|| node.attribute("ipv6"))
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    && !config.dns_servers.contains(&ip)
                {
                    config.dns_servers.push(ip);
                }
                if let Some(dom) = node.attribute("domain").map(str::trim).filter(|s| !s.is_empty())
                {
                    config.search_domains.push(dom.to_string());
                }
            }
            "addr" => {
                let is_exclude = node
                    .parent()
                    .and_then(|p| p.attribute("negate"))
                    .is_some_and(|n| n == "1");
                if let Some(ip_s) = node.attribute("ip")
                    && let Ok(ip4) = ip_s.parse::<Ipv4Addr>()
                {
                    let pfx = node
                        .attribute("mask")
                        .and_then(|m| m.parse::<Ipv4Addr>().ok())
                        .map(netmask_to_prefix_v4)
                        .unwrap_or(32);
                    let cidr = IpCidr {
                        addr: IpAddr::V4(ip4),
                        prefix_len: pfx,
                    };
                    if is_exclude {
                        config.split_excludes.push(cidr);
                    } else {
                        config.split_includes.push(cidr);
                    }
                } else if !ctx.options.disable_ipv6
                    && let Some(ip6_s) = node.attribute("ipv6")
                    && let Ok(cidr) = IpCidr::parse(ip6_s)
                {
                    if is_exclude {
                        config.split_excludes.push(cidr);
                    } else {
                        config.split_includes.push(cidr);
                    }
                }
            }
            "dtls-config" => {
                dtls_enabled = true;
                if let Some(hb) = node
                    .attribute("heartbeat-interval")
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&v| v > 0)
                {
                    echo_interval = Duration::from_secs(hb);
                }
            }
            _ => {}
        }
    }

    if config.split_includes.is_empty() && config.ipv4_address.is_some() {
        config.split_includes.push(IpCidr {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        });
    }

    Ok(FortinetXmlConfig {
        tunnel_config: config,
        dtls_enabled,
        echo_interval,
    })
}

async fn open_fortinet_ppp_tls(ctx: &SessionContext<'_>) -> Result<OpenConnectTlsStream> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;
    let host = ctx.host_header();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let req = format!(
        "GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nCookie: {cookie_hdr}\r\n\r\n",
        ctx.options.user_agent
    );
    tls_stream.write_all(req.as_bytes()).await?;
    tls_stream.flush().await?;

    // Fortinet `/remote/sslvpn-tunnel` is response-less on success (immediately PPP `[len, "PP", ...]`),
    // or returns `"HTTP/1.1 401..."` on failure. Classify cleanly with a brief peek:
    let mut peek = [0u8; 4];
    if let Ok(res) =
        tokio::time::timeout(Duration::from_millis(250), tls_stream.read_exact(&mut peek)).await
    {
        res?;
        if &peek == b"HTTP" {
            return Err(OpenConnectError::AuthFailed(
                "Fortinet /remote/sslvpn-tunnel rejected session with HTTP error".to_string(),
            ));
        }
        tls_stream.prepend_unread(&peek);
    }
    Ok(tls_stream)
}

async fn connect_fortinet_dtls(
    ctx: &SessionContext<'_>,
    svpn_cookie: &str,
) -> Result<(Arc<DtlsSession>, Option<Vec<u8>>)> {
    let bind_addr = if ctx.destination.ip().is_some_and(|ip| ip.is_ipv6()) {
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
    let sock = ctx.dialer.listen_packet(&ctx.cancel, &bind_addr).await?;
    let sess = DtlsSession::connect(
        &ctx.cancel,
        sock,
        ctx.destination.clone(),
        DtlsHandshakeMode::CertificateEcdhe12,
    )
    .await?;

    let prefix = b"GFtype\x00clthello\x00SVPNCOOKIE\x00";
    let total_len = 2 + prefix.len() + svpn_cookie.len() + 1;
    let mut hello = vec![0u8; total_len];
    hello[0..2].copy_from_slice(&(total_len as u16).to_be_bytes());
    hello[2..2 + prefix.len()].copy_from_slice(prefix);
    hello[2 + prefix.len()..2 + prefix.len() + svpn_cookie.len()]
        .copy_from_slice(svpn_cookie.as_bytes());

    for _ in 0..3 {
        sess.send_app_data(&hello).await?;
        if let Ok(Ok(resp)) =
            tokio::time::timeout(Duration::from_secs(1), sess.recv_app_data(&ctx.cancel)).await
        {
            let svr_prefix = b"GFtype\x00svrhello\x00handshake\x00";
            if resp.len() >= 2 + svr_prefix.len() + 2
                && &resp[2..2 + svr_prefix.len()] == svr_prefix
                && resp[2 + svr_prefix.len()..].starts_with(b"ok")
            {
                return Ok((sess, None));
            }
            if resp.len() >= 6 && &resp[2..4] == b"PP" {
                return Ok((sess, Some(resp)));
            }
        }
    }

    Err(OpenConnectError::Dtls(
        "Fortinet DTLS svrhello handshake timed out".to_string(),
    ))
}

pub(crate) async fn run_ppp_dataplane(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    framing: PppFraming,
    tls_cipher: &str,
    echo_interval: Duration,
    mut dtls_session: Option<Arc<DtlsSession>>,
) -> Result<()> {
    let tick_dur = echo_interval.max(Duration::from_secs(10));
    let mut ticker = tokio::time::interval(tick_dur);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut echo_id = 1u8;
    let mut last_rx = Instant::now();

    loop {
        let has_dtls = dtls_session.is_some();
        let dtls_clone = dtls_session.clone();

        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                let term = PppFrame {
                    protocol: PPP_PROTO_LCP,
                    payload: build_control_pkt(LCP_TERM_REQ, 1, &[]),
                };
                let _ = tls_stream.write_all(&encode_ppp_wire(framing, &term)).await;
                return Ok(());
            }
            tls_res = read_ppp_stream_frame(tls_stream, framing) => {
                let frame = tls_res?;
                last_rx = Instant::now();
                handle_inbound_ppp_frame(ctx, tls_stream, framing, &dtls_session, frame).await?;
            }
            dtls_res = async {
                match dtls_clone {
                    Some(ref s) => s.recv_app_data(&ctx.cancel).await,
                    None => std::future::pending().await,
                }
            }, if has_dtls => {
                match dtls_res {
                    Ok(dgram) => {
                        if let Ok(frame) = decode_ppp_datagram(framing, &dgram) {
                            last_rx = Instant::now();
                            handle_inbound_ppp_frame(ctx, tls_stream, framing, &dtls_session, frame).await?;
                        }
                    }
                    Err(_) => {
                        dtls_session = None;
                        ctx.update_active_transport("ppp-tls", Some(tls_cipher));
                    }
                }
            }
            out_opt = ctx.outbound_rx.recv() => {
                let Some(pkt) = out_opt else {
                    return Ok(());
                };
                let raw_ip = pkt.bytes();
                if raw_ip.is_empty() {
                    continue;
                }
                let proto = match raw_ip[0] >> 4 {
                    4 => PPP_PROTO_IPV4,
                    6 => PPP_PROTO_IPV6,
                    _ => continue,
                };
                ctx.record_tx(raw_ip.len());
                let wire = encode_ppp_wire(framing, &PppFrame {
                    protocol: proto,
                    payload: raw_ip.to_vec(),
                });

                if let Some(ref dtls) = dtls_session {
                    if dtls.send_app_data(&wire).await.is_ok() {
                        continue;
                    }
                    dtls_session = None;
                    ctx.update_active_transport("ppp-tls", Some(tls_cipher));
                }
                tls_stream.write_all(&wire).await?;
                tls_stream.flush().await?;
            }
            _ = ticker.tick() => {
                if !echo_interval.is_zero() && last_rx.elapsed() >= echo_interval * 3 {
                    return Err(OpenConnectError::SessionClosed("PPP LCP Echo timed out".to_string()));
                }
                echo_id = echo_id.wrapping_add(1);
                let echo_req = PppFrame {
                    protocol: PPP_PROTO_LCP,
                    payload: build_control_pkt(LCP_ECHO_REQ, echo_id, &0x51a9_bc37u32.to_be_bytes()),
                };
                let wire = encode_ppp_wire(framing, &echo_req);
                if let Some(ref dtls) = dtls_session {
                    let _ = dtls.send_app_data(&wire).await;
                } else {
                    tls_stream.write_all(&wire).await?;
                    tls_stream.flush().await?;
                }
            }
        }
    }
}

async fn handle_inbound_ppp_frame(
    ctx: &SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    framing: PppFraming,
    dtls_session: &Option<Arc<DtlsSession>>,
    frame: PppFrame,
) -> Result<()> {
    match frame.protocol {
        PPP_PROTO_IPV4 | PPP_PROTO_IPV6 => {
            ctx.deliver_inbound(&frame.payload).await?;
        }
        PPP_PROTO_LCP if frame.payload.len() >= 4 => {
            let code = frame.payload[0];
            let id = frame.payload[1];
            match code {
                LCP_ECHO_REQ => {
                    let reply = PppFrame {
                        protocol: PPP_PROTO_LCP,
                        payload: build_control_pkt(LCP_ECHO_REPLY, id, &0x51a9_bc37u32.to_be_bytes()),
                    };
                    let wire = encode_ppp_wire(framing, &reply);
                    if let Some(dtls) = dtls_session {
                        let _ = dtls.send_app_data(&wire).await;
                    } else {
                        tls_stream.write_all(&wire).await?;
                        tls_stream.flush().await?;
                    }
                }
                LCP_TERM_REQ => {
                    let ack = PppFrame {
                        protocol: PPP_PROTO_LCP,
                        payload: build_control_pkt(LCP_TERM_ACK, id, &[]),
                    };
                    let _ = tls_stream.write_all(&encode_ppp_wire(framing, &ack)).await;
                    return Err(OpenConnectError::SessionClosed(
                        "peer sent PPP LCP Terminate-Request".to_string(),
                    ));
                }
                _ => {}
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_fortinet_kv_response(body: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let re = Regex::new(r"([a-zA-Z0-9_]+)=([^,&\r\n]+)").unwrap();
    for cap in re.captures_iter(body) {
        out.insert(cap[1].to_string(), cap[2].trim().to_string());
    }
    out
}

/// Extracts `sslvpnerrmsgkey` from HTML comments (`<!-- ... -->`) in Fortinet `/remote/logincheck`
/// responses (`parseFortinetHTMLErrorKey` parity).
pub fn parse_fortinet_html_error_key(content: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(content);
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("<!--") {
        let after_open = &rest[start + 4..];
        let (comment, next_rest) = match after_open.find("-->") {
            Some(end) => (&after_open[..end], &after_open[end + 3..]),
            None => (after_open, ""),
        };
        for line in comment.split('\n') {
            if let Some((name, value)) = line.trim().split_once('=')
                && name.trim().eq_ignore_ascii_case("sslvpnerrmsgkey")
            {
                let trimmed_val = value.trim();
                if !trimmed_val.is_empty() {
                    return Some(trimmed_val.to_string());
                }
            }
        }
        rest = next_rest;
    }
    None
}

/// Returns `true` only when Fortinet explicitly rejected the credentials with
/// `(sslvpn_login_)permission_denied` or `(sslvpn_login_)unknown_user`, preserving cached
/// passwords across transient gateway/logincheck failures (`a72ef1d` parity).
pub fn fortinet_logincheck_clears_password_cache(content: &[u8]) -> bool {
    let Some(raw_key) = parse_fortinet_html_error_key(content) else {
        return false;
    };
    let lower = raw_key.to_ascii_lowercase();
    let normalized = lower.strip_prefix("sslvpn_login_").unwrap_or(lower.as_str());
    matches!(normalized, "permission_denied" | "unknown_user")
}
