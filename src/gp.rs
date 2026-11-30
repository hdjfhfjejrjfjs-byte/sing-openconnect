use crate::client::{SessionContext, form_urlencoded, xml_escape};
use crate::error::{OpenConnectError, Result};
use crate::esp::{
    EspAuthentication, EspEncryption, EspKeyMaterial, EspKeySet, EspKeySetConfig,
    build_gp_esp_probe_packet, is_gp_esp_probe_reply,
};
use crate::options::{
    AuthField, AuthFieldType, AuthForm, BrowserAuthRequest, IpCidr, TransportMode,
    TunnelConfiguration, netmask_to_prefix_v4,
};
use crate::tls::{OpenConnectTlsStream, format_cookie_header, send_http1_request};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use md5::{Digest as Md5Digest, Md5};
use regex::Regex;
use sing::{ArcPacketConn, PacketBuf, Socksaddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const GPST_FRAME_HEADER_SIZE: usize = 16;
pub const GPST_FRAME_MAGIC: u32 = 0x1a2b_3c4d;
pub const GPST_IPV4_ETHERTYPE: u16 = 0x0800;
pub const GPST_IPV6_ETHERTYPE: u16 = 0x86dd;
pub const GPST_START_MARKER: &[u8; 12] = b"START_TUNNEL";

struct GpAuthenticatedSession {
    user: String,
    authcookie: String,
    portal: String,
    domain: String,
    preferred_ip: String,
}

struct GpEspParams {
    keys: Arc<EspKeySet>,
    remote: Socksaddr,
    magic_ip: Ipv4Addr,
    cipher_label: String,
}

struct GpGatewayConfig {
    tunnel_config: TunnelConfiguration,
    tunnel_path: String,
    dpd: Duration,
    keepalive: Duration,
    hip_required: bool,
    esp: Option<GpEspParams>,
}

pub async fn run_gp_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    let auth = authenticate_gp(ctx).await?;
    let gw_cfg = fetch_gp_gateway_config_and_hip(ctx, &auth).await?;

    let mut gpst_stream = open_gpst_tunnel(ctx, &auth, &gw_cfg.tunnel_path).await?;
    let tls_cipher = gpst_stream.cipher_suite_name();

    let mut esp_socket: Option<ArcPacketConn> = None;
    if ctx.options.transport_mode != TransportMode::TlsOnly
        && let Some(ref esp_params) = gw_cfg.esp
    {
        let bind_addr = if esp_params.remote.ip().is_some_and(|ip| ip.is_ipv6()) {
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

    ctx.publish_configuration(
        gw_cfg.tunnel_config.clone(),
        "gpst",
        &tls_cipher,
        "none",
    );
    ctx.mark_ready(true);

    run_gp_dataplane(ctx, &mut gpst_stream, &tls_cipher, gw_cfg, esp_socket).await
}

async fn authenticate_gp(ctx: &mut SessionContext<'_>) -> Result<GpAuthenticatedSession> {
    if !ctx.options.cookie.trim().is_empty() {
        let mut user = ctx.options.username.clone();
        let mut authcookie = String::new();
        let mut portal = "gateway".to_string();
        let mut domain = "empty".to_string();
        let mut preferred_ip = String::new();
        for (k, v) in url::form_urlencoded::parse(ctx.options.cookie.trim().as_bytes()) {
            match k.as_ref() {
                "user" => user = v.into_owned(),
                "authcookie" => authcookie = v.into_owned(),
                "portal" => portal = v.into_owned(),
                "domain" => domain = v.into_owned(),
                "preferred-ip" => preferred_ip = v.into_owned(),
                _ => {}
            }
        }
        if authcookie.is_empty() && !ctx.options.cookie.contains('=') {
            authcookie = ctx.options.cookie.trim().to_string();
        }
        if !authcookie.is_empty() {
            return Ok(GpAuthenticatedSession {
                user,
                authcookie,
                portal,
                domain,
                preferred_ip,
            });
        }
    }

    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    let wants_portal = ctx.url_path.to_ascii_lowercase().contains("portal")
        || ctx.options.auth_group.eq_ignore_ascii_case("portal");
    let mut portal_userauthcookie = String::new();
    let mut prelogin_cookie = String::new();

    if wants_portal
        && let Some((gw_host, gw_port, pcookie)) =
            authenticate_gp_portal(ctx, &mut tls_stream).await?
    {
        portal_userauthcookie = pcookie;
        if !gw_host.eq_ignore_ascii_case(&ctx.server_host) || gw_port != ctx.server_port {
            ctx.server_host = gw_host.clone();
            ctx.server_port = gw_port;
            ctx.destination = Socksaddr::parse(&format!("{gw_host}:{gw_port}"));
            tls_stream = ctx
                .tls_connector
                .connect_dialer(
                    &ctx.cancel,
                    ctx.dialer.as_ref(),
                    &ctx.destination,
                    Some(&gw_host),
                )
                .await?;
        }
    }

    // Gateway prelogin
    let pre_xml = gp_http_post_form(
        ctx,
        &mut tls_stream,
        "/ssl-vpn/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Linux",
        &[],
    )
    .await?;

    let mut username = ctx.options.username.clone();
    if let Ok(doc) = roxmltree::Document::parse(&pre_xml) {
        let root = doc.root_element();
        if let Some(saml_method) = gp_child_text(root, "saml-auth-method")
            && !saml_method.is_empty()
            && let Some(saml_req_b64) = gp_child_text(root, "saml-request")
        {
            let decoded_url = STANDARD
                .decode(saml_req_b64.trim())
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| saml_req_b64.trim().to_string());
            let browser = BrowserAuthRequest {
                url: decoded_url,
                final_url: String::new(),
                cookie_names: vec![
                    "prelogin-cookie".to_string(),
                    "portal-userauthcookie".to_string(),
                ],
                early_cookie_names: Vec::new(),
                header_names: vec![
                    "prelogin-cookie".to_string(),
                    "saml-username".to_string(),
                ],
                callback_url_prefixes: vec!["globalprotectcallback:".to_string()],
            };
            let ans = ctx
                .resolve_challenge(None, Some(browser), "", "GlobalProtect SAML Login", "")
                .await?;
            if let Some(pc) = ans
                .browser_cookies
                .get("prelogin-cookie")
                .cloned()
                .or_else(|| {
                    ans.browser_headers
                        .get("prelogin-cookie")
                        .and_then(|v| v.first().cloned())
                })
            {
                prelogin_cookie = pc;
            }
            if let Some(su) = ans
                .browser_headers
                .get("saml-username")
                .and_then(|v| v.first().cloned())
                .or_else(|| ans.browser_cookies.get("saml-username").cloned())
            {
                username = su;
            }
        }
    }

    let mut input_str = String::new();
    let mut prompt_message = gp_extract_tag(&pre_xml, "msg").unwrap_or_default();
    let mut error_msg = String::new();

    for _round in 0..8 {
        let passwd = if !prelogin_cookie.is_empty() {
            String::new()
        } else {
            let form = AuthForm {
                id: if input_str.is_empty() {
                    "gp_login".to_string()
                } else {
                    "gp_challenge".to_string()
                },
                title: "GlobalProtect Login".to_string(),
                message: prompt_message.clone(),
                error: error_msg.clone(),
                action: "/ssl-vpn/login.esp".to_string(),
                method: "POST".to_string(),
                auth_group_field: None,
                fields: if input_str.is_empty() {
                    vec![
                        AuthField {
                            name: "user".to_string(),
                            label: "Username".to_string(),
                            field_type: AuthFieldType::Text,
                            value: username.clone(),
                            choices: Vec::new(),
                        },
                        AuthField {
                            name: "passwd".to_string(),
                            label: "Password".to_string(),
                            field_type: AuthFieldType::Password,
                            value: String::new(),
                            choices: Vec::new(),
                        },
                    ]
                } else {
                    vec![AuthField {
                        name: "otp".to_string(),
                        label: "Challenge Code".to_string(),
                        field_type: AuthFieldType::Password,
                        value: String::new(),
                        choices: Vec::new(),
                    }]
                },
            };
            let ans = ctx
                .resolve_challenge(Some(form), None, "", &prompt_message, &error_msg)
                .await?;
            if let Some(u) = ans.form_values.get("user") {
                username = u.clone();
            }
            ans.form_values
                .get("otp")
                .or_else(|| ans.form_values.get("passwd"))
                .cloned()
                .unwrap_or_default()
        };

        let host_hdr = ctx.host_header();
        let mut pairs = vec![
            ("prot".to_string(), "https:".to_string()),
            ("server".to_string(), host_hdr),
            ("inputStr".to_string(), input_str.clone()),
            ("jnlpReady".to_string(), "jnlpReady".to_string()),
            ("user".to_string(), username.clone()),
            ("passwd".to_string(), passwd),
            ("computer".to_string(), ctx.options.computer_name.clone()),
            ("ok".to_string(), "Login".to_string()),
            ("direct".to_string(), "yes".to_string()),
            ("clientVer".to_string(), "4100".to_string()),
            ("os-version".to_string(), gp_os_name(&ctx.options.os_platform).to_string()),
        ];
        if !prelogin_cookie.is_empty() {
            pairs.push(("prelogin-cookie".to_string(), prelogin_cookie.clone()));
            prelogin_cookie.clear();
        }
        if !portal_userauthcookie.is_empty() {
            pairs.push((
                "portal-userauthcookie".to_string(),
                portal_userauthcookie.clone(),
            ));
        }

        let login_resp = gp_http_post_form(ctx, &mut tls_stream, "/ssl-vpn/login.esp", &pairs).await?;

        if login_resp.contains("<jnlp")
            && let Ok(doc) = roxmltree::Document::parse(&login_resp)
        {
            let args: Vec<String> = doc
                .descendants()
                .filter(|n| n.is_element() && n.has_tag_name("argument"))
                .map(|n| n.text().unwrap_or("").trim().to_string())
                .collect();
            let authcookie = args.get(1).cloned().unwrap_or_default();
            if !authcookie.is_empty() {
                let portal = args.get(3).cloned().unwrap_or_else(|| "gateway".to_string());
                let user_out = args
                    .get(4)
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or(username);
                let domain = args.get(7).cloned().unwrap_or_else(|| "empty".to_string());
                let preferred_ip = args
                    .get(15)
                    .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                    .or_else(|| args.get(14).filter(|s| s.parse::<Ipv4Addr>().is_ok()))
                    .cloned()
                    .unwrap_or_default();
                return Ok(GpAuthenticatedSession {
                    user: user_out,
                    authcookie,
                    portal,
                    domain,
                    preferred_ip,
                });
            }
        }

        // Check JavaScript or XML 2FA Challenge (`respStatus = "Challenge"`)
        if let Some((msg, next_input)) = parse_gp_challenge(&login_resp) {
            prompt_message = msg;
            input_str = next_input;
            error_msg.clear();
            continue;
        }

        let reason = gp_extract_js_var(&login_resp, "respMsg")
            .unwrap_or_else(|| "GlobalProtect gateway login rejected".to_string());
        return Err(OpenConnectError::AuthFailed(reason));
    }

    Err(OpenConnectError::AuthFailed(
        "GlobalProtect exceeded maximum challenge attempts".to_string(),
    ))
}

async fn authenticate_gp_portal(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
) -> Result<Option<(String, u16, String)>> {
    let _ = gp_http_post_form(
        ctx,
        tls_stream,
        "/global-protect/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Linux",
        &[],
    )
    .await;

    let form = AuthForm {
        id: "gp_portal".to_string(),
        title: "GlobalProtect Portal".to_string(),
        message: String::new(),
        error: String::new(),
        action: "/global-protect/getconfig.esp".to_string(),
        method: "POST".to_string(),
        auth_group_field: None,
        fields: vec![
            AuthField {
                name: "user".to_string(),
                label: "Username".to_string(),
                field_type: AuthFieldType::Text,
                value: ctx.options.username.clone(),
                choices: Vec::new(),
            },
            AuthField {
                name: "passwd".to_string(),
                label: "Password".to_string(),
                field_type: AuthFieldType::Password,
                value: String::new(),
                choices: Vec::new(),
            },
        ],
    };
    let ans = ctx.resolve_challenge(Some(form), None, "", "", "").await?;
    let user = ans.form_values.get("user").cloned().unwrap_or_default();
    let pw = ans.form_values.get("passwd").cloned().unwrap_or_default();

    let pairs = vec![
        ("jnlpReady".to_string(), "jnlpReady".to_string()),
        ("ok".to_string(), "Login".to_string()),
        ("direct".to_string(), "yes".to_string()),
        ("clientVer".to_string(), "4100".to_string()),
        ("prot".to_string(), "https:".to_string()),
        ("server".to_string(), ctx.host_header()),
        ("computer".to_string(), ctx.options.computer_name.clone()),
        ("user".to_string(), user),
        ("passwd".to_string(), pw),
    ];
    let xml = gp_http_post_form(ctx, tls_stream, "/global-protect/getconfig.esp", &pairs).await?;
    let Ok(doc) = roxmltree::Document::parse(&xml) else {
        return Ok(None);
    };
    let pcookie = doc
        .descendants()
        .find(|n| n.is_element() && n.has_tag_name("portal-userauthcookie"))
        .and_then(|n| n.text())
        .unwrap_or("")
        .trim()
        .to_string();

    let gw_entry = doc
        .descendants()
        .find(|n| {
            n.is_element()
                && n.has_tag_name("entry")
                && n.parent()
                    .and_then(|p| p.parent())
                    .is_some_and(|gp| gp.has_tag_name("external"))
        })
        .and_then(|n| n.attribute("name"));

    if let Some(raw_gw) = gw_entry {
        let (h, p) = if let Some((host_s, port_s)) = raw_gw.rsplit_once(':')
            && let Ok(port) = port_s.parse::<u16>()
        {
            (host_s.to_string(), port)
        } else {
            (raw_gw.to_string(), 443)
        };
        return Ok(Some((h, p, pcookie)));
    }
    Ok(None)
}

async fn fetch_gp_gateway_config_and_hip(
    ctx: &mut SessionContext<'_>,
    auth: &GpAuthenticatedSession,
) -> Result<GpGatewayConfig> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    let mut pairs = vec![
        ("jnlpReady".to_string(), "jnlpReady".to_string()),
        ("ok".to_string(), "Login".to_string()),
        ("direct".to_string(), "yes".to_string()),
        ("clientVer".to_string(), "4100".to_string()),
        ("clientos".to_string(), gp_os_name(&ctx.options.os_platform).to_string()),
        ("os-version".to_string(), gp_os_name(&ctx.options.os_platform).to_string()),
        ("server".to_string(), ctx.host_header()),
        ("computer".to_string(), ctx.options.computer_name.clone()),
        ("client-type".to_string(), "1".to_string()),
        ("protocol-version".to_string(), "p1".to_string()),
        ("app-version".to_string(), "5.1.5-8".to_string()),
        ("hmac-algo".to_string(), "sha1,md5,sha256".to_string()),
        ("enc-algo".to_string(), "aes-128-cbc,aes-256-cbc".to_string()),
        ("authcookie".to_string(), auth.authcookie.clone()),
        ("portal".to_string(), auth.portal.clone()),
        ("user".to_string(), auth.user.clone()),
        ("domain".to_string(), auth.domain.clone()),
    ];
    if !auth.preferred_ip.is_empty() {
        pairs.push(("preferred-ip".to_string(), auth.preferred_ip.clone()));
    }
    if !ctx.options.disable_ipv6 {
        pairs.push(("ipv6-support".to_string(), "yes".to_string()));
    }

    let xml = gp_http_post_form(ctx, &mut tls_stream, "/ssl-vpn/getconfig.esp", &pairs).await?;
    let doc = roxmltree::Document::parse(&xml)
        .map_err(|e| OpenConnectError::Xml(format!("parse GP getconfig.esp XML: {e}")))?;
    let root = doc.root_element();

    let mut config = TunnelConfiguration::default();
    let v4_addr = gp_child_text(root, "ip-address").and_then(|s| s.parse::<Ipv4Addr>().ok());
    let v4_mask = gp_child_text(root, "netmask")
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .map(netmask_to_prefix_v4)
        .unwrap_or(32);
    if let Some(ip4) = v4_addr {
        config.ipv4_address = Some((ip4, v4_mask));
    }
    if !ctx.options.disable_ipv6
        && let Some(v6_raw) = gp_child_text(root, "ip-address-v6")
    {
        if let Some((a, p)) = v6_raw.split_once('/') {
            if let (Ok(ip6), Ok(pfx)) = (a.trim().parse::<Ipv6Addr>(), p.trim().parse::<u8>()) {
                config.ipv6_address = Some((ip6, pfx));
            }
        } else if let Ok(ip6) = v6_raw.trim().parse::<Ipv6Addr>() {
            config.ipv6_address = Some((ip6, 128));
        }
    }

    let gw_ip = gp_child_text(root, "gw-address").and_then(|s| s.parse::<Ipv4Addr>().ok());
    if let Some(gw) = gw_ip {
        config.gateway_ip = Some(IpAddr::V4(gw));
    }

    if let Some(dns_node) = root.children().find(|n| n.is_element() && n.has_tag_name("dns")) {
        for m in dns_node.children().filter(|n| n.is_element() && n.has_tag_name("member")) {
            if let Some(ip) = m.text().and_then(|t| t.trim().parse::<IpAddr>().ok())
                && !config.dns_servers.contains(&ip)
            {
                config.dns_servers.push(ip);
            }
        }
    }
    if let Some(sfx_node) = root
        .children()
        .find(|n| n.is_element() && n.has_tag_name("dns-suffix"))
    {
        for m in sfx_node.children().filter(|n| n.is_element() && n.has_tag_name("member")) {
            if let Some(d) = m.text().map(str::trim).filter(|s| !s.is_empty()) {
                config.search_domains.push(d.to_string());
            }
        }
    }
    if let Some(inc_node) = root
        .children()
        .find(|n| n.is_element() && n.has_tag_name("access-routes"))
    {
        for m in inc_node.children().filter(|n| n.is_element() && n.has_tag_name("member")) {
            if let Some(cidr) = m.text().and_then(|t| IpCidr::parse(t).ok()) {
                config.split_includes.push(cidr);
            }
        }
    }
    if let Some(exc_node) = root
        .children()
        .find(|n| n.is_element() && n.has_tag_name("exclude-access-routes"))
    {
        for m in exc_node.children().filter(|n| n.is_element() && n.has_tag_name("member")) {
            if let Some(cidr) = m.text().and_then(|t| IpCidr::parse(t).ok()) {
                config.split_excludes.push(cidr);
            }
        }
    }
    if config.split_includes.is_empty() && config.ipv4_address.is_some() {
        config.split_includes.push(IpCidr {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 0,
        });
    }
    if let Some(mtu) = gp_child_text(root, "mtu").and_then(|s| s.parse::<u16>().ok()) {
        config.mtu = mtu;
    }

    let tunnel_path = gp_child_text(root, "ssl-tunnel-url")
        .filter(|s| s.starts_with('/'))
        .unwrap_or_else(|| "/ssl-tunnel-connect.sslvpn".to_string());
    let dpd = gp_child_text(root, "gw-tunnel-monitor-interval")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(ctx.options.dpd_interval);
    let keepalive = gp_child_text(root, "ssl-tunnel-keep-alive")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(ctx.options.keepalive_interval);

    let hip_required = root
        .children()
        .any(|n| n.is_element() && n.has_tag_name("hip-collection"));

    // Parse `<ipsec>` ESP keys if present
    let esp = parse_gp_ipsec_esp(ctx, root, gw_ip);

    if hip_required
        && ctx.options.hip_report_enabled
        && let Some((client_ip, _)) = config.ipv4_address
    {
        let _ = submit_gp_hip_report(ctx, &mut tls_stream, auth, client_ip).await;
    }

    Ok(GpGatewayConfig {
        tunnel_config: config,
        tunnel_path,
        dpd,
        keepalive,
        hip_required,
        esp,
    })
}

fn parse_gp_ipsec_esp(
    ctx: &SessionContext<'_>,
    root: roxmltree::Node<'_, '_>,
    gw_ip: Option<Ipv4Addr>,
) -> Option<GpEspParams> {
    let ipsec = root
        .children()
        .find(|n| n.is_element() && n.has_tag_name("ipsec"))?;
    let enc = EspEncryption::parse(&gp_child_text(ipsec, "enc-algo")?).ok()?;
    let auth = EspAuthentication::parse(&gp_child_text(ipsec, "hmac-algo")?).ok()?;
    let udp_port = gp_child_text(ipsec, "udp-port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(4501);

    let c2s = ipsec
        .children()
        .find(|n| n.is_element() && n.has_tag_name("c2s"))?;
    let s2c = ipsec
        .children()
        .find(|n| n.is_element() && n.has_tag_name("s2c"))?;

    let c2s_spi = parse_hex_u32(&gp_child_text(c2s, "spi")?)?;
    let s2c_spi = parse_hex_u32(&gp_child_text(s2c, "spi")?)?;
    let c2s_ekey = parse_gp_key_val(c2s, "ekey", enc.key_len())?;
    let c2s_akey = parse_gp_key_val(c2s, "akey", auth.key_len())?;
    let s2c_ekey = parse_gp_key_val(s2c, "ekey", enc.key_len())?;
    let s2c_akey = parse_gp_key_val(s2c, "akey", auth.key_len())?;

    let magic_ip = gp_child_text(ipsec, "gp-magic-ip")
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .or(gw_ip)?;

    let keys = EspKeySet::new(EspKeySetConfig {
        encryption: enc,
        authentication: auth,
        outbound: EspKeyMaterial {
            spi: c2s_spi,
            encryption_key: c2s_ekey,
            authentication_key: c2s_akey,
        },
        inbound: EspKeyMaterial {
            spi: s2c_spi,
            encryption_key: s2c_ekey,
            authentication_key: s2c_akey,
        },
        disable_replay_protection: false,
    })
    .ok()?;

    let remote = Socksaddr::parse(&format!("{}:{udp_port}", ctx.server_host));
    let cipher_label = format!("ESP-{}-{}", enc.as_str(), auth.as_str());

    Some(GpEspParams {
        keys: Arc::new(keys),
        remote,
        magic_ip,
        cipher_label,
    })
}

async fn submit_gp_hip_report(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    auth: &GpAuthenticatedSession,
    client_ip: Ipv4Addr,
) -> Result<()> {
    let report_xml = format!(
        "<hip-report name=\"hip-report\">\n  <md5-sum></md5-sum>\n  <user-name>{}</user-name>\n  <domain>{}</domain>\n  <host-name>{}</host-name>\n  <host-id>{}</host-id>\n  <ip-address>{}</ip-address>\n</hip-report>",
        xml_escape(&auth.user),
        xml_escape(&auth.domain),
        xml_escape(&ctx.options.computer_name),
        xml_escape(&ctx.options.host_id),
        client_ip,
    );
    let md5_hex = hex::encode(Md5::digest(report_xml.as_bytes()));
    let check_pairs = vec![
        ("client-role".to_string(), "global-protect-full".to_string()),
        ("authcookie".to_string(), auth.authcookie.clone()),
        ("portal".to_string(), auth.portal.clone()),
        ("user".to_string(), auth.user.clone()),
        ("domain".to_string(), auth.domain.clone()),
        ("computer".to_string(), ctx.options.computer_name.clone()),
        ("md5".to_string(), md5_hex.clone()),
        ("ip-address".to_string(), client_ip.to_string()),
        ("host-id".to_string(), ctx.options.host_id.clone()),
    ];
    let check_resp = gp_http_post_form(
        ctx,
        tls_stream,
        "/ssl-vpn/hipreportcheck.esp",
        &check_pairs,
    )
    .await?;
    if check_resp.contains("<hip-report-needed>yes</hip-report-needed>") {
        let mut submit_pairs = check_pairs;
        submit_pairs.push(("report".to_string(), report_xml));
        let _ = gp_http_post_form(ctx, tls_stream, "/ssl-vpn/hipreport.esp", &submit_pairs).await?;
    }
    Ok(())
}

async fn open_gpst_tunnel(
    ctx: &SessionContext<'_>,
    auth: &GpAuthenticatedSession,
    tunnel_path: &str,
) -> Result<OpenConnectTlsStream> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    let query = form_urlencoded(&[
        ("user".to_string(), auth.user.clone()),
        ("authcookie".to_string(), auth.authcookie.clone()),
    ]);
    let req = format!("GET {tunnel_path}?{query} HTTP/1.1\r\n\r\n");
    tls_stream.write_all(req.as_bytes()).await?;
    tls_stream.flush().await?;

    let mut marker = [0u8; 12];
    tls_stream.read_exact(&mut marker).await?;
    if &marker == GPST_START_MARKER {
        return Ok(tls_stream);
    }

    let prefix_str = String::from_utf8_lossy(&marker);
    Err(OpenConnectError::Protocol(format!(
        "GPST tunnel rejected (expected START_TUNNEL, got {prefix_str:?})"
    )))
}

async fn run_gp_dataplane(
    ctx: &mut SessionContext<'_>,
    gpst_stream: &mut OpenConnectTlsStream,
    tls_cipher: &str,
    gw_cfg: GpGatewayConfig,
    esp_socket: Option<ArcPacketConn>,
) -> Result<()> {
    let _ = gw_cfg.hip_required;
    let client_ipv4 = gw_cfg
        .tunnel_config
        .ipv4_address
        .map(|(ip, _)| ip)
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 2));

    let mut esp_active = false;
    let mut probe_seq = 1u16;
    let probe_id = 0x5041u16;
    let mut last_esp_rx = Instant::now();
    let mut last_gpst_rx = Instant::now();

    // Send initial Ping-over-ESP probe immediately if ESP was negotiated
    if let (Some(sock), Some(esp_p)) = (&esp_socket, &gw_cfg.esp) {
        let probe_ip = build_gp_esp_probe_packet(client_ipv4, esp_p.magic_ip, probe_id, probe_seq);
        probe_seq = probe_seq.wrapping_add(1);
        if let Ok(wire) = esp_p.keys.seal(&probe_ip, 0) {
            let _ = sock.write_packet(PacketBuf::from(wire), &esp_p.remote).await;
        }
    }

    let tick_dur = gw_cfg
        .keepalive
        .min(gw_cfg.dpd)
        .max(Duration::from_secs(5));
    let mut ticker = tokio::time::interval(tick_dur);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let has_esp = esp_socket.is_some() && gw_cfg.esp.is_some();
        let sock_clone = esp_socket.clone();

        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                if let Some(ref esp_p) = gw_cfg.esp {
                    esp_p.keys.destroy();
                }
                return Ok(());
            }
            gpst_res = read_gpst_frame(gpst_stream) => {
                let (ethertype, payload) = gpst_res?;
                last_gpst_rx = Instant::now();
                match ethertype {
                    GPST_IPV4_ETHERTYPE | GPST_IPV6_ETHERTYPE => {
                        ctx.deliver_inbound(&payload).await?;
                    }
                    0 => {}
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
                if let (Ok(buf), Some(esp_p)) = (esp_res, &gw_cfg.esp)
                    && let Ok((_nh, pt)) = esp_p.keys.open(buf.bytes())
                {
                    last_esp_rx = Instant::now();
                    if !esp_active {
                        esp_active = true;
                        ctx.update_active_transport("esp", Some(&esp_p.cipher_label));
                    }
                    if !is_gp_esp_probe_reply(&pt, esp_p.magic_ip) {
                        ctx.deliver_inbound(&pt).await?;
                    }
                }
            }
            out_opt = ctx.outbound_rx.recv() => {
                let Some(mut pkt) = out_opt else {
                    return Ok(());
                };
                if pkt.is_empty() {
                    continue;
                }
                ctx.record_tx(pkt.len());

                if esp_active
                    && let (Some(sock), Some(esp_p)) = (&esp_socket, &gw_cfg.esp)
                {
                    let mut esp_pkt = pkt.clone();
                    if esp_p.keys.seal_packet_buf(&mut esp_pkt, 0).is_ok()
                        && sock.write_packet(esp_pkt, &esp_p.remote).await.is_ok()
                    {
                        continue;
                    }
                    esp_active = false;
                    ctx.update_active_transport("gpst", Some(tls_cipher));
                }

                write_gpst_data_packet(gpst_stream, &mut pkt).await?;
            }
            _ = ticker.tick() => {
                if !gw_cfg.dpd.is_zero() && last_gpst_rx.elapsed() >= gw_cfg.dpd * 3 && !esp_active {
                    return Err(OpenConnectError::SessionClosed("GPST DPD timed out".to_string()));
                }
                write_gpst_keepalive(gpst_stream).await?;

                if let (Some(sock), Some(esp_p)) = (&esp_socket, &gw_cfg.esp) {
                    if esp_active && !gw_cfg.dpd.is_zero() && last_esp_rx.elapsed() >= gw_cfg.dpd * 3 {
                        esp_active = false;
                        ctx.update_active_transport("gpst", Some(tls_cipher));
                    }
                    let probe_ip = build_gp_esp_probe_packet(
                        client_ipv4,
                        esp_p.magic_ip,
                        probe_id,
                        probe_seq,
                    );
                    probe_seq = probe_seq.wrapping_add(1);
                    if let Ok(wire) = esp_p.keys.seal(&probe_ip, 0) {
                        let _ = sock.write_packet(PacketBuf::from(wire), &esp_p.remote).await;
                    }
                }
            }
        }
    }
}

pub async fn write_gpst_data_packet<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    pkt: &mut PacketBuf,
) -> Result<()> {
    let payload_len = pkt.len();
    let ethertype = match pkt.bytes()[0] >> 4 {
        4 => GPST_IPV4_ETHERTYPE,
        6 => GPST_IPV6_ETHERTYPE,
        _ => {
            return Err(OpenConnectError::Protocol(
                "unknown IP version in GPST packet".to_string(),
            ));
        }
    };
    if pkt.front_headroom() < GPST_FRAME_HEADER_SIZE {
        *pkt = PacketBuf::from_slice_with_headroom(GPST_FRAME_HEADER_SIZE, pkt.bytes(), 0);
    }
    let hdr = pkt.extend_header(GPST_FRAME_HEADER_SIZE);
    hdr[0..4].copy_from_slice(&GPST_FRAME_MAGIC.to_be_bytes());
    hdr[4..6].copy_from_slice(&ethertype.to_be_bytes());
    hdr[6..8].copy_from_slice(&(payload_len as u16).to_be_bytes());
    hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
    hdr[12..16].fill(0);
    writer.write_all(pkt.bytes()).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_gpst_keepalive<W: AsyncWriteExt + Unpin>(writer: &mut W) -> Result<()> {
    let mut hdr = [0u8; GPST_FRAME_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&GPST_FRAME_MAGIC.to_be_bytes());
    writer.write_all(&hdr).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_gpst_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<(u16, Vec<u8>)> {
    let mut hdr = [0u8; GPST_FRAME_HEADER_SIZE];
    reader.read_exact(&mut hdr).await?;
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != GPST_FRAME_MAGIC {
        return Err(OpenConnectError::Protocol(format!(
            "invalid GPST frame magic {magic:#010x}"
        )));
    }
    let ethertype = u16::from_be_bytes([hdr[4], hdr[5]]);
    let len = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((ethertype, payload))
}

async fn gp_http_post_form(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    path: &str,
    pairs: &[(String, String)],
) -> Result<String> {
    let body = form_urlencoded(pairs);
    let host = ctx.host_header();
    let cl = body.len().to_string();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let mut hdrs = vec![
        ("Host", host.as_str()),
        ("User-Agent", "PAN GlobalProtect"),
        ("Accept", "*/*"),
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Content-Length", cl.as_str()),
    ];
    if !cookie_hdr.is_empty() {
        hdrs.push(("Cookie", cookie_hdr.as_str()));
    }
    let (resp, trailing) =
        send_http1_request(tls_stream, "POST", path, &hdrs, body.as_bytes()).await?;
    tls_stream.prepend_unread(&trailing);
    resp.collect_cookies(&mut ctx.cookies);
    if resp.status_code == 512 || resp.status_code == 401 || resp.status_code == 403 {
        let msg = resp
            .header("X-Private-Pan-Globalprotect")
            .map(|v| {
                percent_encoding::percent_decode_str(v)
                    .decode_utf8_lossy()
                    .into_owned()
            })
            .unwrap_or_else(|| format!("HTTP {}", resp.status_code));
        return Err(OpenConnectError::AuthFailed(msg));
    }
    Ok(resp.body_string_lossy())
}

fn gp_os_name(os_platform: &str) -> &'static str {
    let l = os_platform.to_ascii_lowercase();
    if l.contains("mac") {
        "Mac"
    } else if l.contains("win") {
        "Windows"
    } else {
        "Linux"
    }
}

fn gp_child_text(node: roxmltree::Node<'_, '_>, tag: &str) -> Option<String> {
    node.children()
        .find(|n| n.is_element() && n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
}

fn gp_extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn parse_gp_challenge(body: &str) -> Option<(String, String)> {
    if let Some(status) = gp_extract_js_var(body, "respStatus")
        && status.eq_ignore_ascii_case("Challenge")
    {
        let msg = gp_extract_js_var(body, "respMsg").unwrap_or_default();
        let inp = gp_extract_js_var(body, "inputStr").unwrap_or_default();
        return Some((msg, inp));
    }
    if body.contains("<challenge>")
        && let Ok(doc) = roxmltree::Document::parse(body)
    {
        let root = doc.root_element();
        let msg = gp_child_text(root, "respmsg").unwrap_or_default();
        let inp = gp_child_text(root, "inputstr").unwrap_or_default();
        return Some((msg, inp));
    }
    None
}

fn gp_extract_js_var(body: &str, var_name: &str) -> Option<String> {
    let pattern = format!(r#"var\s+{var_name}\s*=\s*"([^"]*)""#);
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(body)?;
    Some(caps.get(1)?.as_str().to_string())
}

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u32::from_str_radix(trimmed, 16).ok()
}

fn parse_gp_key_val(
    parent: roxmltree::Node<'_, '_>,
    tag: &str,
    expected_len: usize,
) -> Option<Vec<u8>> {
    let key_node = parent
        .children()
        .find(|n| n.is_element() && n.has_tag_name(tag))?;
    let val_txt = gp_child_text(key_node, "val")?;
    let bytes = hex::decode(val_txt.trim()).ok()?;
    if bytes.len() < expected_len {
        return None;
    }
    Some(bytes[..expected_len].to_vec())
}
