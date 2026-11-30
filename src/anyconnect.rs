use crate::client::{
    SessionContext, form_urlencoded, parse_html_auth_form, xml_escape,
};
use crate::compression::{
    CompressionKind, DeflateState, compress_stateless_packet, decompress_stateless_packet,
};
use crate::dtls::{DtlsCipherSuite, DtlsHandshakeMode, DtlsSession};
use crate::error::{OpenConnectError, Result};
use crate::options::{
    AuthField, AuthFieldChoice, AuthFieldType, AuthForm, BrowserAuthRequest, IpCidr, TokenMode,
    TransportMode, TunnelConfiguration, netmask_to_prefix_v4,
};
use crate::tls::{
    GatewayHttpResponse, OpenConnectTlsStream, format_cookie_header, send_http1_headers_only,
    send_http1_request,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rama_boring::hash::MessageDigest;
use rama_boring::pkey::PKey;
use rama_boring::sign::Signer;
use sing::Socksaddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

pub const CSTP_PKT_DATA: u8 = 0x00;
pub const CSTP_PKT_DPD_REQ: u8 = 0x03;
pub const CSTP_PKT_DPD_RESP: u8 = 0x04;
pub const CSTP_PKT_DISCONNECT: u8 = 0x05;
pub const CSTP_PKT_KEEPALIVE: u8 = 0x07;
pub const CSTP_PKT_COMPRESSED: u8 = 0x08;

struct AnyConnectNegotiated {
    config: TunnelConfiguration,
    cstp_compression: CompressionKind,
    cstp_dpd: Duration,
    cstp_keepalive: Duration,
    dtls_session_id: Option<Vec<u8>>,
    dtls_port: u16,
    dtls_cipher: Option<String>,
    dtls_is_12: bool,
    dtls_compression: CompressionKind,
    dtls_dpd: Duration,
    dtls_keepalive: Duration,
    dtls_master_secret: [u8; 48],
    exported_psk: Option<[u8; 32]>,
    tls_cipher_name: String,
}

pub async fn run_anyconnect_session(ctx: &mut SessionContext<'_>) -> Result<()> {
    let mut tls_stream = authenticate_and_open_cstp(ctx).await?;
    let negotiated = establish_cstp_tunnel(ctx, &mut tls_stream).await?;

    let mut dtls_session: Option<Arc<DtlsSession>> = None;
    let mut active_transport = "cstp".to_string();
    let mut active_cipher = negotiated.tls_cipher_name.clone();
    let mut active_comp = negotiated.cstp_compression.as_str().to_string();

    if ctx.options.transport_mode != TransportMode::TlsOnly {
        match try_connect_anyconnect_dtls(ctx, &negotiated).await {
            Ok(Some(sess)) => {
                active_transport = "dtls".to_string();
                active_cipher = sess.cipher_suite().as_str().to_string();
                active_comp = negotiated.dtls_compression.as_str().to_string();
                dtls_session = Some(sess);
            }
            Ok(None) => {}
            Err(err) => {
                // Non-fatal in Auto / DatagramPreferred mode: fall back to CSTP over TLS
                let _ = err;
            }
        }
    }

    ctx.publish_configuration(
        negotiated.config.clone(),
        &active_transport,
        &active_cipher,
        &active_comp,
    );
    ctx.mark_ready(true);

    run_cstp_dtls_dataplane(ctx, &mut tls_stream, negotiated, dtls_session).await
}

async fn authenticate_and_open_cstp(
    ctx: &mut SessionContext<'_>,
) -> Result<OpenConnectTlsStream> {
    if !ctx.options.cookie.trim().is_empty() {
        let raw_cookie = ctx.options.cookie.trim();
        if let Some((k, v)) = raw_cookie.split_once('=') {
            ctx.cookies.insert(k.trim().to_string(), v.trim().to_string());
        } else {
            ctx.cookies
                .insert("webvpn".to_string(), raw_cookie.to_string());
        }
        return ctx
            .tls_connector
            .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
            .await;
    }

    if ctx.cookies.contains_key("webvpn") {
        return ctx
            .tls_connector
            .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
            .await;
    }

    if !ctx.options.xmlpost_disabled {
        match authenticate_xmlpost(ctx).await {
            Ok(stream) => return Ok(stream),
            Err(OpenConnectError::Xml(_)) | Err(OpenConnectError::Http(_)) => {
                // Fall back to legacy HTML / HTTP form login
            }
            Err(other) => return Err(other),
        }
    }

    authenticate_html_fallback(ctx).await
}

async fn authenticate_xmlpost(ctx: &mut SessionContext<'_>) -> Result<OpenConnectTlsStream> {
    let mut target_path = if ctx.url_path.is_empty() {
        "/".to_string()
    } else {
        ctx.url_path.clone()
    };
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;

    let mut current_group = ctx.options.auth_group.clone();
    let mut current_body = build_xmlpost_init_body(ctx, &target_path, &current_group);

    for _round in 0..16 {
        let resp = send_anyconnect_xml_post(
            ctx,
            &mut tls_stream,
            &target_path,
            current_body.as_bytes(),
        )
        .await?;
        resp.collect_cookies(&mut ctx.cookies);

        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp.header("Location")
        {
            target_path = resolve_redirect_target(ctx, &mut tls_stream, loc).await?;
            current_body = build_xmlpost_init_body(ctx, &target_path, &current_group);
            continue;
        }

        if let Some(tok) = ctx.cookies.get("webvpn")
            && !tok.is_empty()
            && resp.body.is_empty()
        {
            return Ok(tls_stream);
        }

        let xml_text = resp.body_string_lossy();
        if !xml_text.trim_start().starts_with('<') {
            return Err(OpenConnectError::Xml(
                "non-XML response to AnyConnect XMLPOST".to_string(),
            ));
        }

        let doc = roxmltree::Document::parse(&xml_text)
            .map_err(|e| OpenConnectError::Xml(format!("parse AnyConnect XML: {e}")))?;
        let root = doc.root_element();
        if !root.has_tag_name("config-auth") {
            return Err(OpenConnectError::Xml(format!(
                "unexpected XML root <{}>",
                root.tag_name().name()
            )));
        }

        let auth_type = root.attribute("type").unwrap_or("");
        if let Some(session_token) = find_child_text(root, "session-token")
            && !session_token.trim().is_empty()
        {
            ctx.cookies
                .insert("webvpn".to_string(), session_token.trim().to_string());
            return Ok(tls_stream);
        }
        if auth_type == "complete"
            && let Some(tok) = ctx.cookies.get("webvpn")
            && !tok.is_empty()
        {
            return Ok(tls_stream);
        }

        // CSD / HostScan handling (`<csd ...>` or `<host-scan ...>`)
        if let Some(csd_node) = root
            .children()
            .find(|n| n.is_element() && (n.has_tag_name("csd") || n.has_tag_name("host-scan")))
        {
            perform_anyconnect_csd(ctx, &mut tls_stream, csd_node).await?;
            current_body = build_xmlpost_init_body(ctx, &target_path, &current_group);
            continue;
        }

        let opaque_xml = root
            .children()
            .find(|n| n.is_element() && n.has_tag_name("opaque"))
            .map(|n| xml_text[n.range()].to_string())
            .unwrap_or_default();

        let auth_node = root
            .children()
            .find(|n| n.is_element() && n.has_tag_name("auth"))
            .ok_or_else(|| {
                OpenConnectError::AuthFailed("AnyConnect XML missing <auth> element".to_string())
            })?;

        let auth_id = auth_node.attribute("id").unwrap_or("main");
        let title = find_child_text(auth_node, "title").unwrap_or_default();
        let message = find_child_text(auth_node, "message").unwrap_or_default();
        let banner = find_child_text(auth_node, "banner").unwrap_or_default();
        let error_msg = find_child_text(auth_node, "error").unwrap_or_default();

        if auth_id.eq_ignore_ascii_case("failure") || auth_type.eq_ignore_ascii_case("logout") {
            let reason = if !error_msg.is_empty() {
                error_msg
            } else if !message.is_empty() {
                message
            } else {
                "authentication rejected by server".to_string()
            };
            return Err(OpenConnectError::AuthFailed(reason));
        }

        // Check SSO v2 external browser authentication
        if let Some(sso_login) = find_child_text(auth_node, "sso-v2-login")
            && !sso_login.trim().is_empty()
        {
            let final_url = find_child_text(auth_node, "sso-v2-login-final").unwrap_or_default();
            let token_cookie = find_child_text(auth_node, "sso-v2-token-cookie-name")
                .unwrap_or_else(|| "acSamlv2Token".to_string());
            let browser_req = BrowserAuthRequest {
                url: sso_login.trim().to_string(),
                final_url: final_url.trim().to_string(),
                cookie_names: vec![token_cookie.trim().to_string()],
                early_cookie_names: Vec::new(),
                header_names: Vec::new(),
                callback_url_prefixes: Vec::new(),
            };
            let ans = ctx
                .resolve_challenge(None, Some(browser_req), &banner, &message, &error_msg)
                .await?;
            let sso_tok = ans
                .browser_cookies
                .get(token_cookie.trim())
                .or_else(|| ans.form_values.get("sso-token"))
                .cloned()
                .ok_or_else(|| {
                    OpenConnectError::AuthFailed(format!(
                        "SSO v2 browser response missing cookie {}",
                        token_cookie.trim()
                    ))
                })?;

            let mut fields = vec![("sso-token".to_string(), sso_tok)];
            if let Some(mca_sig) = try_sign_mca_challenge(ctx, root)? {
                fields.push(("mca-signature".to_string(), mca_sig));
            }
            current_body = build_xmlpost_auth_reply(
                ctx,
                &opaque_xml,
                &current_group,
                &fields,
            );
            continue;
        }

        // Parse `<form>` inside `<auth>`
        let form = parse_anyconnect_xml_form(auth_node, auth_id, &title, &message, &error_msg);
        let ans = ctx
            .resolve_challenge(Some(form.clone()), None, &banner, &message, &error_msg)
            .await?;

        if let Some(ref gf) = form.auth_group_field
            && let Some(selected_group) = ans.form_values.get(gf)
            && !selected_group.is_empty()
            && *selected_group != current_group
        {
            current_group = selected_group.clone();
        }

        let mut reply_fields = Vec::new();
        for f in &form.fields {
            if form.auth_group_field.as_deref() == Some(f.name.as_str()) {
                continue;
            }
            if let Some(val) = ans.form_values.get(&f.name) {
                reply_fields.push((f.name.clone(), val.clone()));
            }
        }
        if let Some(mca_sig) = try_sign_mca_challenge(ctx, root)? {
            reply_fields.push(("mca-signature".to_string(), mca_sig));
        }

        current_body = build_xmlpost_auth_reply(ctx, &opaque_xml, &current_group, &reply_fields);
    }

    Err(OpenConnectError::AuthFailed(
        "AnyConnect XMLPOST exceeded maximum authentication rounds".to_string(),
    ))
}

async fn authenticate_html_fallback(ctx: &mut SessionContext<'_>) -> Result<OpenConnectTlsStream> {
    let mut tls_stream = ctx
        .tls_connector
        .connect_dialer(&ctx.cancel, ctx.dialer.as_ref(), &ctx.destination, None)
        .await?;
    let mut path = if ctx.url_path.is_empty() {
        "/".to_string()
    } else {
        ctx.url_path.clone()
    };
    let mut method = "GET".to_string();
    let mut body = Vec::new();

    for _ in 0..10 {
        let host = ctx.host_header();
        let cookie_hdr = format_cookie_header(&ctx.cookies);
        let cl = body.len().to_string();
        let mut hdrs = vec![
            ("Host", host.as_str()),
            ("User-Agent", ctx.options.user_agent.as_str()),
            ("Accept", "*/*"),
            ("X-Transcend-Version", "1"),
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

        if let Some(tok) = ctx.cookies.get("webvpn")
            && !tok.is_empty()
        {
            return Ok(tls_stream);
        }

        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp.header("Location")
        {
            path = resolve_redirect_target(ctx, &mut tls_stream, loc).await?;
            method = "GET".to_string();
            body.clear();
            continue;
        }

        let html = resp.body_string_lossy();
        let form = parse_html_auth_form(&html, &path).ok_or_else(|| {
            OpenConnectError::AuthFailed("AnyConnect HTML fallback found no login form".to_string())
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
        "AnyConnect HTML authentication failed".to_string(),
    ))
}

async fn perform_anyconnect_csd(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    csd_node: roxmltree::Node<'_, '_>,
) -> Result<()> {
    let token = csd_node
        .attribute("token")
        .or_else(|| find_child_text_ref(csd_node, "token"))
        .unwrap_or("");
    if token.is_empty() {
        return Ok(());
    }

    if !ctx.options.csd_wrapper.trim().is_empty() {
        let status = tokio::process::Command::new(&ctx.options.csd_wrapper)
            .arg("-ticket")
            .arg(csd_node.attribute("ticket").unwrap_or(""))
            .arg("-stub")
            .arg("0")
            .arg("-certhash")
            .arg("")
            .arg("-url")
            .arg(format!("https://{}", ctx.host_header()))
            .arg("-token")
            .arg(token)
            .status()
            .await
            .map_err(|e| OpenConnectError::AuthFailed(format!("CSD wrapper exec failed: {e}")))?;
        if !status.success() {
            return Err(OpenConnectError::AuthFailed(format!(
                "CSD wrapper exited with {status}"
            )));
        }
        return Ok(());
    }

    // Built-in safe HostScan XML report (`/+CSCOE+/sdesktop/scan.xml?reusebrowser=1`)
    let scan_xml = format!(
        "<endpoint-info>\n  <host><name>{}</name><os>{}</os><version>{}</version></host>\n</endpoint-info>\n",
        xml_escape(&ctx.options.computer_name),
        xml_escape(&ctx.options.os_platform),
        xml_escape(&ctx.options.client_version),
    );
    let host = ctx.host_header();
    let mut jar = ctx.cookies.clone();
    jar.insert("sdesktop".to_string(), token.to_string());
    let cookie_hdr = format_cookie_header(&jar);
    let cl = scan_xml.len().to_string();
    let hdrs = [
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Content-Type", "text/xml"),
        ("Content-Length", cl.as_str()),
        ("Cookie", cookie_hdr.as_str()),
    ];
    let (resp, trailing) = send_http1_request(
        tls_stream,
        "POST",
        "/+CSCOE+/sdesktop/scan.xml?reusebrowser=1",
        &hdrs,
        scan_xml.as_bytes(),
    )
    .await?;
    tls_stream.prepend_unread(&trailing);
    resp.collect_cookies(&mut ctx.cookies);
    Ok(())
}

fn try_sign_mca_challenge(
    ctx: &SessionContext<'_>,
    root: roxmltree::Node<'_, '_>,
) -> Result<Option<String>> {
    if ctx.options.mca_key_pem.is_empty() {
        return Ok(None);
    }
    let Some(chal_b64) = find_child_text(root, "client-cert-challenge")
        .or_else(|| find_child_text(root, "mca-challenge"))
    else {
        return Ok(None);
    };
    let chal_bytes = STANDARD
        .decode(chal_b64.trim())
        .unwrap_or_else(|_| chal_b64.trim().as_bytes().to_vec());
    let pkey = PKey::private_key_from_pem(&ctx.options.mca_key_pem)
        .map_err(|e| OpenConnectError::Tls(format!("parse MCA private key: {e}")))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|e| OpenConnectError::Tls(format!("MCA signer init: {e}")))?;
    signer
        .update(&chal_bytes)
        .map_err(|e| OpenConnectError::Tls(format!("MCA signer update: {e}")))?;
    let sig = signer
        .sign_to_vec()
        .map_err(|e| OpenConnectError::Tls(format!("MCA sign: {e}")))?;
    Ok(Some(STANDARD.encode(sig)))
}

async fn establish_cstp_tunnel(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
) -> Result<AnyConnectNegotiated> {
    let dtls_master_secret = DtlsSession::generate_master_secret(true);
    let master_secret_hex = hex::encode(dtls_master_secret);
    let exported_psk = tls_stream.export_openconnect_psk().ok();

    let mut dtls12_suites = Vec::new();
    if exported_psk.is_some() {
        dtls12_suites.push("PSK-NEGOTIATE");
    }
    dtls12_suites.extend_from_slice(&[
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "AES256-GCM-SHA384",
        "AES128-GCM-SHA256",
        "AES256-SHA",
        "AES128-SHA",
    ]);
    let dtls12_hdr = dtls12_suites.join(":");
    let dtls09_hdr = if ctx.options.allow_insecure_crypto {
        "AES256-SHA:AES128-SHA:DHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA:DES-CBC3-SHA"
    } else {
        "AES256-SHA:AES128-SHA:DHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA"
    };

    let host = ctx.host_header();
    let addr_type = if ctx.options.disable_ipv6 {
        "IPv4"
    } else {
        "IPv6,IPv4"
    };
    let mtu_str = ctx.options.requested_mtu.max(1400).to_string();
    let cookie_hdr = format_cookie_header(&ctx.cookies);

    let mut hdrs = vec![
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("X-CSTP-Version", "1"),
        ("X-CSTP-Hostname", ctx.options.computer_name.as_str()),
        ("X-CSTP-MTU", mtu_str.as_str()),
        ("X-CSTP-Base-MTU", "1492"),
        ("X-CSTP-Address-Type", addr_type),
        ("X-DTLS-Master-Secret", master_secret_hex.as_str()),
        ("X-DTLS12-CipherSuite", dtls12_hdr.as_str()),
        ("X-DTLS-CipherSuite", dtls09_hdr),
    ];
    if ctx.options.enable_compression {
        hdrs.push(("X-CSTP-Accept-Encoding", "oc-lz4,lzs,deflate"));
        hdrs.push(("X-DTLS-Accept-Encoding", "oc-lz4,lzs"));
    }
    if !cookie_hdr.is_empty() {
        hdrs.push(("Cookie", cookie_hdr.as_str()));
    }

    let (resp, trailing) =
        send_http1_headers_only(tls_stream, "CONNECT", "/CSCOSSLC/tunnel", &hdrs, &[]).await?;
    if resp.status_code != 200 {
        return Err(OpenConnectError::Protocol(format!(
            "AnyConnect CONNECT /CSCOSSLC/tunnel failed: HTTP {} {}",
            resp.status_code, resp.reason
        )));
    }
    tls_stream.prepend_unread(&trailing);

    let mut config = TunnelConfiguration::default();
    let mut ipv4_addr: Option<Ipv4Addr> = None;
    let mut ipv4_mask: Option<Ipv4Addr> = None;
    let mut ipv6_addr: Option<Ipv6Addr> = None;
    let mut ipv6_pfx: Option<u8> = None;

    for (k, v) in &resp.headers {
        let lk = k.to_ascii_lowercase();
        match lk.as_str() {
            "x-cstp-address" => {
                if let Ok(ip) = v.parse::<Ipv4Addr>() {
                    ipv4_addr = Some(ip);
                } else if let Ok(ip6) = v.parse::<Ipv6Addr>() {
                    ipv6_addr = Some(ip6);
                }
            }
            "x-cstp-netmask" => {
                if let Ok(m) = v.parse::<Ipv4Addr>() {
                    ipv4_mask = Some(m);
                }
            }
            "x-cstp-address-ip6" => {
                if let Some((ip_s, pfx_s)) = v.split_once('/') {
                    if let (Ok(ip6), Ok(p)) = (ip_s.trim().parse::<Ipv6Addr>(), pfx_s.trim().parse::<u8>()) {
                        ipv6_addr = Some(ip6);
                        ipv6_pfx = Some(p);
                    }
                } else if let Ok(ip6) = v.parse::<Ipv6Addr>() {
                    ipv6_addr = Some(ip6);
                }
            }
            "x-cstp-netmask6" => {
                if let Ok(p) = v.trim_start_matches('/').parse::<u8>() {
                    ipv6_pfx = Some(p);
                }
            }
            "x-cstp-dns" => {
                if let Ok(ip) = v.parse::<IpAddr>()
                    && !config.dns_servers.contains(&ip)
                {
                    config.dns_servers.push(ip);
                }
            }
            "x-cstp-nbns" => {
                if let Ok(ip) = v.parse::<IpAddr>()
                    && !config.nbns_servers.contains(&ip)
                {
                    config.nbns_servers.push(ip);
                }
            }
            "x-cstp-default-domain" => {
                for dom in v.split([' ', ',']) {
                    let d = dom.trim();
                    if !d.is_empty() && !config.search_domains.iter().any(|x| x == d) {
                        config.search_domains.push(d.to_string());
                    }
                }
            }
            "x-cstp-split-dns" => {
                let d = v.trim();
                if !d.is_empty() && !config.split_dns.iter().any(|x| x == d) {
                    config.split_dns.push(d.to_string());
                }
            }
            "x-cstp-split-include" | "x-cstp-split-include-ip6" => {
                if let Ok(cidr) = IpCidr::parse(v) {
                    config.split_includes.push(cidr);
                }
            }
            "x-cstp-split-exclude" | "x-cstp-split-exclude-ip6" => {
                if let Ok(cidr) = IpCidr::parse(v) {
                    config.split_excludes.push(cidr);
                }
            }
            "x-cstp-mtu" => {
                if let Ok(m) = v.parse::<u16>() {
                    config.mtu = m;
                }
            }
            "x-cstp-banner" => {
                config.banner = percent_encoding::percent_decode_str(v)
                    .decode_utf8_lossy()
                    .into_owned();
            }
            "x-cstp-msie-proxy-pac-url" => {
                config.proxy_auto_config_url = v.clone();
            }
            "x-cstp-tunnel-all-dns" => {
                config.tunnel_all_dns = v.eq_ignore_ascii_case("true") || v == "1";
            }
            "x-cstp-idle-timeout" => {
                if let Ok(secs) = v.parse::<u64>() {
                    config.idle_timeout = Duration::from_secs(secs);
                }
            }
            _ => {}
        }
    }

    if let Some(v4) = ipv4_addr {
        let pfx = ipv4_mask.map(netmask_to_prefix_v4).unwrap_or(32);
        config.ipv4_address = Some((v4, pfx));
    }
    if let Some(v6) = ipv6_addr {
        config.ipv6_address = Some((v6, ipv6_pfx.unwrap_or(128)));
    }
    if config.split_includes.is_empty() {
        if config.ipv4_address.is_some() {
            config.split_includes.push(IpCidr {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            });
        }
        if config.ipv6_address.is_some() && !ctx.options.disable_ipv6 {
            config.split_includes.push(IpCidr {
                addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix_len: 0,
            });
        }
    }

    let cstp_comp_raw = resp
        .header("X-CSTP-Content-Encoding")
        .or_else(|| resp.header("X-CSTP-Accept-Encoding"))
        .unwrap_or("");
    let cstp_compression =
        CompressionKind::parse_anyconnect(cstp_comp_raw, ctx.options.enable_compression, true)?;

    let dtls_comp_raw = resp
        .header("X-DTLS-Content-Encoding")
        .or_else(|| resp.header("X-DTLS-Accept-Encoding"))
        .unwrap_or("");
    let dtls_compression =
        CompressionKind::parse_anyconnect(dtls_comp_raw, ctx.options.enable_compression, false)
            .unwrap_or(CompressionKind::None);

    let cstp_dpd = resp
        .header("X-CSTP-DPD")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(ctx.options.dpd_interval);
    let cstp_keepalive = resp
        .header("X-CSTP-Keepalive")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(ctx.options.keepalive_interval);

    let dtls_session_id = resp
        .header("X-DTLS-Session-ID")
        .or_else(|| resp.header("X-DTLS-App-ID"))
        .and_then(|h| hex::decode(h.trim()).ok());
    let dtls_port = resp
        .header("X-DTLS-Port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(ctx.server_port);

    let (dtls_cipher, dtls_is_12) = if let Some(c12) = resp.header("X-DTLS12-CipherSuite") {
        (Some(c12.to_string()), true)
    } else if let Some(c09) = resp.header("X-DTLS-CipherSuite") {
        (Some(c09.to_string()), false)
    } else {
        (None, false)
    };

    let dtls_dpd = resp
        .header("X-DTLS-DPD")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(cstp_dpd);
    let dtls_keepalive = resp
        .header("X-DTLS-Keepalive")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(cstp_keepalive);

    Ok(AnyConnectNegotiated {
        config,
        cstp_compression,
        cstp_dpd,
        cstp_keepalive,
        dtls_session_id,
        dtls_port,
        dtls_cipher,
        dtls_is_12,
        dtls_compression,
        dtls_dpd,
        dtls_keepalive,
        dtls_master_secret,
        exported_psk,
        tls_cipher_name: tls_stream.cipher_suite_name(),
    })
}

async fn try_connect_anyconnect_dtls(
    ctx: &SessionContext<'_>,
    neg: &AnyConnectNegotiated,
) -> Result<Option<Arc<DtlsSession>>> {
    let Some(ref cipher_name) = neg.dtls_cipher else {
        return Ok(None);
    };
    let Some(ref raw_sid) = neg.dtls_session_id else {
        return Ok(None);
    };

    let mode = if cipher_name.eq_ignore_ascii_case("PSK-NEGOTIATE") {
        let Some(psk) = neg.exported_psk else {
            return Ok(None);
        };
        DtlsHandshakeMode::CiscoPsk12 {
            psk,
            app_id: raw_sid.clone(),
        }
    } else {
        if raw_sid.len() != 32 {
            return Ok(None);
        }
        let mut sid32 = [0u8; 32];
        sid32.copy_from_slice(raw_sid);
        let (wire_ver, suite) = DtlsCipherSuite::parse_cisco_name(cipher_name, neg.dtls_is_12)?;
        let mut ms = neg.dtls_master_secret;
        ms[0..2].copy_from_slice(&wire_ver.to_be_bytes());
        if neg.dtls_is_12 {
            DtlsHandshakeMode::CiscoResume12 {
                session_id: sid32,
                master_secret: ms,
                suite,
            }
        } else {
            DtlsHandshakeMode::CiscoLegacy09 {
                session_id: sid32,
                master_secret: ms,
                suite,
            }
        }
    };

    let remote = Socksaddr::parse(&format!("{}:{}", ctx.server_host, neg.dtls_port));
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

    let udp_sock = ctx.dialer.listen_packet(&ctx.cancel, &bind_addr).await?;
    let session = DtlsSession::connect(&ctx.cancel, udp_sock, remote, mode).await?;
    Ok(Some(session))
}

async fn run_cstp_dtls_dataplane(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    neg: AnyConnectNegotiated,
    mut dtls_session: Option<Arc<DtlsSession>>,
) -> Result<()> {
    let mut deflate_state = if neg.cstp_compression == CompressionKind::Deflate {
        Some(DeflateState::new())
    } else {
        None
    };

    let tick_period = neg
        .cstp_keepalive
        .min(neg.cstp_dpd)
        .min(neg.dtls_dpd)
        .min(neg.dtls_keepalive)
        .max(Duration::from_secs(5));
    let mut ticker = tokio::time::interval(tick_period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut last_cstp_rx = Instant::now();
    let mut last_dtls_rx = Instant::now();

    loop {
        let has_dtls = dtls_session.is_some();
        let dtls_clone = dtls_session.clone();

        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                let _ = write_cstp_frame(tls_stream, CSTP_PKT_DISCONNECT, &[0xb0]).await;
                return Ok(());
            }
            cstp_res = read_cstp_frame(tls_stream) => {
                let (pkt_type, payload) = cstp_res?;
                last_cstp_rx = Instant::now();
                match pkt_type {
                    CSTP_PKT_DATA => {
                        ctx.deliver_inbound(&payload).await?;
                    }
                    CSTP_PKT_COMPRESSED => {
                        let decomp = if let Some(ref mut def) = deflate_state {
                            def.decompress(&payload, 65535)?
                        } else {
                            decompress_stateless_packet(neg.cstp_compression, &payload, 65535)?
                        };
                        ctx.deliver_inbound(&decomp).await?;
                    }
                    CSTP_PKT_DPD_REQ => {
                        write_cstp_frame(tls_stream, CSTP_PKT_DPD_RESP, &payload).await?;
                    }
                    CSTP_PKT_DPD_RESP | CSTP_PKT_KEEPALIVE => {}
                    CSTP_PKT_DISCONNECT => {
                        let msg = if payload.len() > 1 {
                            String::from_utf8_lossy(&payload[1..]).trim().to_string()
                        } else {
                            "peer sent CSTP DISCONNECT".to_string()
                        };
                        return Err(OpenConnectError::SessionClosed(msg));
                    }
                    _ => {}
                }
            }
            dtls_res = async {
                match dtls_clone {
                    Some(ref s) => s.recv_app_data(&ctx.cancel).await,
                    None => std::future::pending().await,
                }
            }, if has_dtls => {
                match dtls_res {
                    Ok(app) if !app.is_empty() => {
                        last_dtls_rx = Instant::now();
                        match app[0] {
                            CSTP_PKT_DATA => {
                                ctx.deliver_inbound(&app[1..]).await?;
                            }
                            CSTP_PKT_COMPRESSED => {
                                let decomp = decompress_stateless_packet(
                                    neg.dtls_compression,
                                    &app[1..],
                                    65535,
                                )?;
                                ctx.deliver_inbound(&decomp).await?;
                            }
                            CSTP_PKT_DPD_REQ => {
                                if let Some(ref s) = dtls_session {
                                    let mut resp = Vec::with_capacity(app.len());
                                    resp.push(CSTP_PKT_DPD_RESP);
                                    resp.extend_from_slice(&app[1..]);
                                    let _ = s.send_app_data(&resp).await;
                                }
                            }
                            CSTP_PKT_DISCONNECT => {
                                dtls_session = None;
                                ctx.update_active_transport("cstp", Some(&neg.tls_cipher_name));
                            }
                            _ => {}
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        dtls_session = None;
                        ctx.update_active_transport("cstp", Some(&neg.tls_cipher_name));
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
                ctx.record_tx(raw_ip.len());

                if let Some(ref dtls) = dtls_session {
                    let mut wire = Vec::with_capacity(1 + raw_ip.len());
                    if let Some(comp) = compress_stateless_packet(neg.dtls_compression, raw_ip) {
                        wire.push(CSTP_PKT_COMPRESSED);
                        wire.extend_from_slice(&comp);
                    } else {
                        wire.push(CSTP_PKT_DATA);
                        wire.extend_from_slice(raw_ip);
                    }
                    if dtls.send_app_data(&wire).await.is_ok() {
                        continue;
                    }
                    dtls_session = None;
                    ctx.update_active_transport("cstp", Some(&neg.tls_cipher_name));
                }

                if let Some(ref mut def) = deflate_state {
                    let comp = def.compress(raw_ip)?;
                    write_cstp_frame(tls_stream, CSTP_PKT_COMPRESSED, &comp).await?;
                } else if let Some(comp) = compress_stateless_packet(neg.cstp_compression, raw_ip) {
                    write_cstp_frame(tls_stream, CSTP_PKT_COMPRESSED, &comp).await?;
                } else {
                    write_cstp_frame(tls_stream, CSTP_PKT_DATA, raw_ip).await?;
                }
            }
            _ = ticker.tick() => {
                if !neg.cstp_dpd.is_zero() && last_cstp_rx.elapsed() >= neg.cstp_dpd {
                    if last_cstp_rx.elapsed() >= neg.cstp_dpd * 3 {
                        return Err(OpenConnectError::SessionClosed("CSTP DPD timed out".to_string()));
                    }
                    write_cstp_frame(tls_stream, CSTP_PKT_DPD_REQ, &[]).await?;
                } else {
                    write_cstp_frame(tls_stream, CSTP_PKT_KEEPALIVE, &[]).await?;
                }

                if let Some(ref dtls) = dtls_session {
                    if !neg.dtls_dpd.is_zero() && last_dtls_rx.elapsed() >= neg.dtls_dpd * 3 {
                        dtls_session = None;
                        ctx.update_active_transport("cstp", Some(&neg.tls_cipher_name));
                    } else {
                        let _ = dtls.send_app_data(&[CSTP_PKT_DPD_REQ]).await;
                    }
                }
            }
        }
    }
}

pub async fn write_cstp_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    pkt_type: u8,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(OpenConnectError::Protocol("CSTP payload exceeds 65535".to_string()));
    }
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(b"STF\x01");
    hdr[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    hdr[6] = pkt_type;
    hdr[7] = 0;
    writer.write_all(&hdr).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn read_cstp_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 8];
    reader.read_exact(&mut hdr).await?;
    if &hdr[0..4] != b"STF\x01" {
        return Err(OpenConnectError::Protocol(format!(
            "invalid CSTP frame magic: {:02x?}",
            &hdr[0..4]
        )));
    }
    let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    let pkt_type = hdr[6];
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((pkt_type, payload))
}

async fn send_anyconnect_xml_post(
    ctx: &SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    target_path: &str,
    body: &[u8],
) -> Result<GatewayHttpResponse> {
    let host = ctx.host_header();
    let cl = body.len().to_string();
    let cookie_hdr = format_cookie_header(&ctx.cookies);
    let bearer_hdr = if ctx.options.token_mode == TokenMode::OidcBearer
        && !ctx.options.token_secret.is_empty()
    {
        format!("Bearer {}", ctx.options.token_secret.trim())
    } else {
        String::new()
    };

    // Pad request length to a 64-byte boundary via `X-Pad`
    let pad_zeros = "0".repeat(32);
    let mut hdrs = vec![
        ("Host", host.as_str()),
        ("User-Agent", ctx.options.user_agent.as_str()),
        ("Accept", "*/*"),
        ("Accept-Encoding", "identity"),
        ("X-Transcend-Version", "1"),
        ("X-Aggregate-Auth", "1"),
        ("X-Support-HTTP-Auth", "true"),
        ("X-AnyConnect-Platform", ctx.options.os_platform.as_str()),
        ("Content-Type", "application/xml; charset=utf-8"),
        ("Content-Length", cl.as_str()),
        ("X-Pad", pad_zeros.as_str()),
    ];
    if !cookie_hdr.is_empty() {
        hdrs.push(("Cookie", cookie_hdr.as_str()));
    }
    if !bearer_hdr.is_empty() {
        hdrs.push(("Authorization", bearer_hdr.as_str()));
    }

    let (resp, trailing) =
        send_http1_request(tls_stream, "POST", target_path, &hdrs, body).await?;
    tls_stream.prepend_unread(&trailing);
    Ok(resp)
}

async fn resolve_redirect_target(
    ctx: &mut SessionContext<'_>,
    tls_stream: &mut OpenConnectTlsStream,
    location: &str,
) -> Result<String> {
    if location.starts_with('/') {
        return Ok(location.to_string());
    }
    let parsed = Url::parse(location)
        .map_err(|e| OpenConnectError::Http(format!("invalid redirect Location {location}: {e}")))?;
    if let Some(new_host) = parsed.host_str() {
        let new_port = parsed.port().unwrap_or(443);
        if !new_host.eq_ignore_ascii_case(&ctx.server_host) || new_port != ctx.server_port {
            ctx.server_host = new_host.to_string();
            ctx.server_port = new_port;
            ctx.destination = Socksaddr::parse(&format!("{new_host}:{new_port}"));
            *tls_stream = ctx
                .tls_connector
                .connect_dialer(
                    &ctx.cancel,
                    ctx.dialer.as_ref(),
                    &ctx.destination,
                    Some(new_host),
                )
                .await?;
        }
    }
    let mut p = parsed.path().to_string();
    if p.is_empty() {
        p.push('/');
    }
    if let Some(q) = parsed.query() {
        p.push('?');
        p.push_str(q);
    }
    Ok(p)
}

fn build_xmlpost_init_body(
    ctx: &SessionContext<'_>,
    target_path: &str,
    auth_group: &str,
) -> String {
    let mut xml = String::with_capacity(512);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">\n");
    xml.push_str(&format!(
        "  <version who=\"vpn\">{}</version>\n",
        xml_escape(&ctx.options.client_version)
    ));
    xml.push_str(&format!(
        "  <device-id>{}</device-id>\n",
        xml_escape(&ctx.options.os_platform)
    ));
    xml.push_str("  <capabilities>\n");
    xml.push_str("    <auth-method>single-sign-on-v2</auth-method>\n");
    xml.push_str("    <auth-method>single-sign-on-external-browser</auth-method>\n");
    xml.push_str("  </capabilities>\n");
    if !auth_group.is_empty() {
        xml.push_str(&format!(
            "  <group-select>{}</group-select>\n",
            xml_escape(auth_group)
        ));
    }
    xml.push_str(&format!(
        "  <group-access>https://{}{}</group-access>\n",
        xml_escape(&ctx.host_header()),
        xml_escape(target_path)
    ));
    xml.push_str("</config-auth>\n");
    xml
}

fn build_xmlpost_auth_reply(
    ctx: &SessionContext<'_>,
    opaque_xml: &str,
    auth_group: &str,
    fields: &[(String, String)],
) -> String {
    let mut xml = String::with_capacity(640);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">\n");
    xml.push_str(&format!(
        "  <version who=\"vpn\">{}</version>\n",
        xml_escape(&ctx.options.client_version)
    ));
    xml.push_str(&format!(
        "  <device-id>{}</device-id>\n",
        xml_escape(&ctx.options.os_platform)
    ));
    if !opaque_xml.is_empty() {
        xml.push_str("  ");
        xml.push_str(opaque_xml);
        xml.push('\n');
    }
    if !auth_group.is_empty() {
        xml.push_str(&format!(
            "  <group-select>{}</group-select>\n",
            xml_escape(auth_group)
        ));
    }
    xml.push_str("  <auth>\n");
    for (k, v) in fields {
        let safe_tag = sanitize_xml_tag(k);
        xml.push_str(&format!("    <{safe_tag}>{}</{safe_tag}>\n", xml_escape(v)));
    }
    xml.push_str("  </auth>\n");
    xml.push_str("</config-auth>\n");
    xml
}

fn sanitize_xml_tag(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || (i > 0 && ch == '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "field".to_string()
    } else {
        out
    }
}

fn parse_anyconnect_xml_form(
    auth_node: roxmltree::Node<'_, '_>,
    auth_id: &str,
    title: &str,
    message: &str,
    error_msg: &str,
) -> AuthForm {
    let mut fields = Vec::new();
    let mut auth_group_field = None;

    if let Some(form_node) = auth_node
        .children()
        .find(|n| n.is_element() && n.has_tag_name("form"))
    {
        for child in form_node.children().filter(|n| n.is_element()) {
            if child.has_tag_name("select") {
                let Some(name) = child.attribute("name").map(str::to_string) else {
                    continue;
                };
                let label = child.attribute("label").unwrap_or(&name).to_string();
                let mut choices = Vec::new();
                let mut selected_val = String::new();
                for opt in child
                    .children()
                    .filter(|n| n.is_element() && n.has_tag_name("option"))
                {
                    let label_txt = opt.text().unwrap_or("").trim().to_string();
                    let val = opt
                        .attribute("value")
                        .map(str::to_string)
                        .unwrap_or_else(|| label_txt.clone());
                    if opt.attribute("selected").is_some() {
                        selected_val = val.clone();
                    }
                    choices.push(AuthFieldChoice {
                        value: val,
                        label: label_txt,
                    });
                }
                if selected_val.is_empty()
                    && let Some(first) = choices.first()
                {
                    selected_val = first.value.clone();
                }
                if name == "group_list" || name.contains("group") {
                    auth_group_field = Some(name.clone());
                }
                fields.push(AuthField {
                    name,
                    label,
                    field_type: AuthFieldType::Select,
                    value: selected_val,
                    choices,
                });
            } else if child.has_tag_name("input") {
                let Some(name) = child.attribute("name").map(str::to_string) else {
                    continue;
                };
                let itype = child.attribute("type").unwrap_or("text").to_ascii_lowercase();
                if itype == "submit" || itype == "reset" {
                    continue;
                }
                let field_type = match itype.as_str() {
                    "password" => AuthFieldType::Password,
                    "hidden" => AuthFieldType::Hidden,
                    _ => AuthFieldType::Text,
                };
                let label = child.attribute("label").unwrap_or(&name).to_string();
                let value = child.attribute("value").unwrap_or("").to_string();
                fields.push(AuthField {
                    name,
                    label,
                    field_type,
                    value,
                    choices: Vec::new(),
                });
            }
        }
    }

    AuthForm {
        id: auth_id.to_string(),
        title: if title.is_empty() {
            "AnyConnect Login".to_string()
        } else {
            title.to_string()
        },
        message: message.to_string(),
        error: error_msg.to_string(),
        action: "/".to_string(),
        method: "POST".to_string(),
        auth_group_field,
        fields,
    }
}

fn find_child_text(node: roxmltree::Node<'_, '_>, tag: &str) -> Option<String> {
    find_child_text_ref(node, tag).map(str::to_string)
}

fn find_child_text_ref<'a>(node: roxmltree::Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.is_element() && n.has_tag_name(tag))
        .and_then(|n| n.text())
}
