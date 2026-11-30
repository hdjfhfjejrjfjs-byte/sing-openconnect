use crate::client::{SessionContext, form_urlencoded, parse_html_auth_form};
use crate::dtls::{DtlsHandshakeMode, DtlsSession};
use crate::error::{OpenConnectError, Result};
use crate::fortinet::run_ppp_dataplane;
use crate::options::{IpCidr, TransportMode, TunnelConfiguration};
use crate::ppp::{PppFraming, negotiate_ppp_session};
use crate::tls::{
    OpenConnectTlsStream, format_cookie_header, send_http1_headers_only, send_http1_request,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sing::Socksaddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

struct F5Config {
    tunnel_config: TunnelConfiguration,
    session_id: String,
    ur_z: String,
    want_ipv4: bool,
    want_ipv6: bool,
    hdlc: bool,
    dtls_enabled: bool,
    dtls_port: u16,
    connect_request: Vec<u8>,
}

pub async fn run_f5_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    authenticate_f5(ctx).await?;
    let mut f5_cfg = fetch_f5_configuration(ctx).await?;

    let mut tls_stream = open_f5_ppp_tls(ctx, &mut f5_cfg).await?;
    let framing = if f5_cfg.hdlc {
        PppFraming::Hdlc
    } else {
        PppFraming::F5Fast
    };
    negotiate_ppp_session(
        &mut tls_stream,
        framing,
        &mut f5_cfg.tunnel_config,
        f5_cfg.want_ipv6 && !ctx.options.disable_ipv6,
    )
    .await?;

    let tls_cipher = tls_stream.cipher_suite_name();
    let mut dtls_session: Option<Arc<DtlsSession>> = None;
    let mut active_transport = "ppp-tls".to_string();
    let mut active_cipher = tls_cipher.clone();

    if f5_cfg.dtls_enabled
        && !f5_cfg.hdlc
        && ctx.options.transport_mode != TransportMode::TlsOnly
        && let Ok(sess) = connect_f5_dtls(ctx, &f5_cfg).await
    {
        active_transport = "ppp-dtls".to_string();
        active_cipher = sess.cipher_suite().as_str().to_string();
        dtls_session = Some(sess);
    }

    ctx.publish_configuration(
        f5_cfg.tunnel_config,
        &active_transport,
        &active_cipher,
        "none",
    );
    ctx.mark_ready(true);

    run_ppp_dataplane(
        ctx,
        &mut tls_stream,
        framing,
        &tls_cipher,
        ctx.options.dpd_interval,
        dtls_session,
    )
    .await
}

async fn authenticate_f5(ctx: &mut SessionContext<'_>) -> Result<()> {
    if !ctx.options.cookie.trim().is_empty() {
        let raw = ctx.options.cookie.trim();
        let val = raw.strip_prefix("MRHSession=").unwrap_or(raw).trim();
        ctx.cookies
            .insert("MRHSession".to_string(), val.to_string());
        return Ok(());
    }
    if ctx.cookies.contains_key("MRHSession") && ctx.cookies.contains_key("F5_ST") {
        return Ok(());
    }

    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;
    let mut path = if ctx.url_path.is_empty() {
        "/my.policy".to_string()
    } else {
        ctx.url_path.clone()
    };
    let mut method = "GET".to_string();
    let mut body = Vec::new();

    for _round in 0..10 {
        let host = ctx.host_header();
        let cl = body.len().to_string();
        let cookie_hdr = format_cookie_header(&ctx.cookies);
        let mut hdrs = vec![
            ("Host", host.as_str()),
            ("User-Agent", ctx.options.user_agent.as_str()),
            ("Accept", "*/*"),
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

        if ctx.cookies.contains_key("MRHSession") && ctx.cookies.contains_key("F5_ST") {
            return Ok(());
        }

        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp.header("Location")
        {
            if (loc.contains("/vdesk/webtop") || loc.contains("/vdesk/vpn"))
                && ctx.cookies.contains_key("MRHSession")
            {
                return Ok(());
            }
            path = if loc.starts_with('/') {
                loc.to_string()
            } else {
                "/my.policy".to_string()
            };
            method = "GET".to_string();
            body.clear();
            continue;
        }

        let html = resp.body_string_lossy();
        let form = parse_html_auth_form(&html, "/my.policy").ok_or_else(|| {
            OpenConnectError::AuthFailed("F5 BIG-IP /my.policy returned no login form".to_string())
        })?;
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
            format!("/{}", form.action)
        };
        method = form.method;
        body = form_urlencoded(&pairs).into_bytes();
    }

    Err(OpenConnectError::AuthFailed(
        "F5 BIG-IP authentication failed".to_string(),
    ))
}

async fn fetch_f5_configuration(ctx: &mut SessionContext<'_>) -> Result<F5Config> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;
    let host = ctx.host_header();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let hdrs = [
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Accept", "*/*"),
        ("Accept-Encoding", "identity"),
        ("Cookie", cookie_hdr.as_str()),
    ];

    let (prof_resp, trail1) = send_http1_request(
        &mut tls_stream,
        "GET",
        "/vdesk/vpn/index.php3?outform=xml&client_version=2.0",
        &hdrs,
        &[],
    )
    .await?;
    tls_stream.prepend_unread(&trail1);
    prof_resp.collect_cookies(&mut ctx.cookies);
    if prof_resp.status_code != 200 {
        return Err(OpenConnectError::Protocol(format!(
            "F5 profile index.php3 returned HTTP {}",
            prof_resp.status_code
        )));
    }

    let prof_xml = prof_resp.body_string_lossy();
    let prof_doc = roxmltree::Document::parse(&prof_xml)
        .map_err(|e| OpenConnectError::Xml(format!("parse F5 profile XML: {e}")))?;
    let params = prof_doc
        .descendants()
        .find(|n| n.is_element() && n.has_tag_name("params"))
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OpenConnectError::Xml("F5 profile XML missing <params>".to_string()))?;

    let cookie_hdr2 = format_cookie_header(&ctx.cookies);
    let hdrs2 = [
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Accept", "*/*"),
        ("Accept-Encoding", "identity"),
        ("Cookie", cookie_hdr2.as_str()),
    ];
    let opt_target = format!("/vdesk/vpn/connect.php3?{params}&outform=xml&client_version=2.0");
    let (opt_resp, trail2) =
        send_http1_request(&mut tls_stream, "GET", &opt_target, &hdrs2, &[]).await?;
    tls_stream.prepend_unread(&trail2);
    if opt_resp.status_code != 200 {
        return Err(OpenConnectError::Protocol(format!(
            "F5 connect.php3 returned HTTP {}",
            opt_resp.status_code
        )));
    }

    let opt_xml = opt_resp.body_string_lossy();
    let opt_doc = roxmltree::Document::parse(&opt_xml)
        .map_err(|e| OpenConnectError::Xml(format!("parse F5 options XML: {e}")))?;
    let obj = opt_doc
        .descendants()
        .find(|n| n.is_element() && n.has_tag_name("object"))
        .ok_or_else(|| OpenConnectError::Xml("F5 options XML missing <object>".to_string()))?;

    let mut config = TunnelConfiguration {
        mtu: 1400,
        ..Default::default()
    };
    let mut ur_z = String::new();
    let mut session_id = ctx.cookies.get("MRHSession").cloned().unwrap_or_default();
    let mut want_ipv4 = true;
    let mut want_ipv6 = false;
    let mut hdlc = false;
    let mut dtls_enabled = false;
    let mut dtls_port = 4433u16;

    for field in obj.children().filter(|n| n.is_element()) {
        let name = field.tag_name().name();
        let val = field.text().unwrap_or("").trim();
        match name {
            "ur_Z" => ur_z = val.to_string(),
            "Session_ID" if !val.is_empty() => session_id = val.to_string(),
            "IPV4_0" => want_ipv4 = parse_f5_bool(val),
            "IPV6_0" => want_ipv6 = parse_f5_bool(val) && !ctx.options.disable_ipv6,
            "HDLC_framing" => hdlc = parse_f5_bool(val),
            "DTLS" => dtls_enabled = parse_f5_bool(val),
            "DTLS_Port" => {
                if let Ok(p) = val.parse::<u16>()
                    && p > 0
                {
                    dtls_port = p;
                }
            }
            "MTU" => {
                if let Ok(m) = val.parse::<u16>()
                    && m >= 576
                {
                    config.mtu = m;
                }
            }
            "DOMAINS" | "DNSSuffix0" => {
                for dom in val.split([',', ' ']) {
                    let d = dom.trim();
                    if !d.is_empty() {
                        config.search_domains.push(d.to_string());
                    }
                }
            }
            _ if name.starts_with("DNS") => {
                for tok in val.split([',', ' ']) {
                    if let Ok(ip) = tok.trim().parse::<IpAddr>()
                        && !config.dns_servers.contains(&ip)
                    {
                        config.dns_servers.push(ip);
                    }
                }
            }
            _ if name.starts_with("LAN") => {
                for tok in val.split_whitespace() {
                    if let Ok(cidr) = IpCidr::parse(tok) {
                        config.split_includes.push(cidr);
                    }
                }
            }
            _ if name.starts_with("EXCLUDE_SUBNET") => {
                for tok in val.split_whitespace() {
                    if let Ok(cidr) = IpCidr::parse(tok) {
                        config.split_excludes.push(cidr);
                    }
                }
            }
            _ => {}
        }
    }

    if config.split_includes.is_empty() && want_ipv4 {
        config.split_includes.push(IpCidr {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        });
    }

    let hdlc_s = if hdlc { "yes" } else { "no" };
    let v4_s = if want_ipv4 { "yes" } else { "no" };
    let v6_s = if want_ipv6 { "yes" } else { "no" };
    let host_b64 = STANDARD.encode(ctx.options.computer_name.as_bytes());
    let connect_request = format!(
        "GET /myvpn?sess={session_id}&hdlc_framing={hdlc_s}&ipv4={v4_s}&ipv6={v6_s}&Z={ur_z}&hostname={host_b64} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\n\r\n",
        ctx.options.user_agent
    )
    .into_bytes();

    Ok(F5Config {
        tunnel_config: config,
        session_id,
        ur_z,
        want_ipv4,
        want_ipv6,
        hdlc,
        dtls_enabled,
        dtls_port,
        connect_request,
    })
}

async fn open_f5_ppp_tls(
    ctx: &SessionContext<'_>,
    f5_cfg: &mut F5Config,
) -> Result<OpenConnectTlsStream> {
    let _ = (&f5_cfg.session_id, &f5_cfg.ur_z, f5_cfg.want_ipv4);
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    let req_str = String::from_utf8_lossy(&f5_cfg.connect_request);
    let first_line = req_str.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("/myvpn");
    let host = ctx.host_header();
    let hdrs = [
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
    ];
    let (resp, trailing) = send_http1_headers_only(&mut tls_stream, "GET", target, &hdrs, &[]).await?;
    if resp.status_code != 200 && resp.status_code != 201 {
        return Err(OpenConnectError::Protocol(format!(
            "F5 /myvpn tunnel returned HTTP {}",
            resp.status_code
        )));
    }
    if let Some(ip4_s) = resp.header("X-VPN-client-IP")
        && let Ok(ip4) = ip4_s.trim().parse::<Ipv4Addr>()
    {
        f5_cfg.tunnel_config.ipv4_address = Some((ip4, 32));
    }
    if !ctx.options.disable_ipv6
        && let Some(ip6_s) = resp.header("X-VPN-client-IPv6")
        && let Ok(ip6) = ip6_s.trim().parse::<Ipv6Addr>()
    {
        f5_cfg.tunnel_config.ipv6_address = Some((ip6, 64));
    }
    tls_stream.prepend_unread(&trailing);
    Ok(tls_stream)
}

async fn connect_f5_dtls(
    ctx: &SessionContext<'_>,
    f5_cfg: &F5Config,
) -> Result<Arc<DtlsSession>> {
    let remote = Socksaddr::parse(&format!("{}:{}", ctx.server_host, f5_cfg.dtls_port));
    let bind_addr = if remote.ip().is_some_and(|ip| ip.is_ipv6()) {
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
        remote,
        DtlsHandshakeMode::CertificateEcdhe12,
    )
    .await?;

    for _ in 0..3 {
        sess.send_app_data(&f5_cfg.connect_request).await?;
        if let Ok(Ok(resp_bytes)) =
            tokio::time::timeout(Duration::from_secs(1), sess.recv_app_data(&ctx.cancel)).await
            && resp_bytes.starts_with(b"HTTP/1.")
            && String::from_utf8_lossy(&resp_bytes).contains(" 200")
        {
            return Ok(sess);
        }
    }
    Err(OpenConnectError::Dtls(
        "F5 DTLS /myvpn probe failed".to_string(),
    ))
}

fn parse_f5_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on"
    )
}
