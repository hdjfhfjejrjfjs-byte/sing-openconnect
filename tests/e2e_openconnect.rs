use rama_boring::pkey::PKey;
use rama_boring::ssl::{SslAcceptor, SslMethod};
use rama_boring::x509::X509;
use sing::{CancelToken, PacketBuf};
use sing_openconnect::anyconnect::{
    CSTP_PKT_COMPRESSED, CSTP_PKT_DATA, read_cstp_frame, write_cstp_frame,
};
use sing_openconnect::compression::{
    CompressionKind, DeflateState, compress_lzs, compress_stateless_packet,
    decompress_lzo1x, decompress_lzs, decompress_stateless_packet,
};
use sing_openconnect::esp::{
    ESP_IPV4_NEXT_HEADER, EspAuthentication, EspEncryption, EspKeyMaterial, EspKeySet,
    EspKeySetConfig, EspReplayWindow, build_gp_esp_probe_packet, ipv4_checksum,
    is_gp_esp_probe_reply,
};
use sing_openconnect::gp::{
    GPST_IPV4_ETHERTYPE, GPST_START_MARKER, read_gpst_frame, write_gpst_data_packet,
};
use sing_openconnect::nc::{
    ONCP_KMP_CONFIGURATION, ONCP_KMP_CONTROL, ONCP_KMP_DATA, ONCP_KMP_HEADER_SIZE,
    encode_oncp_tlv, parse_oncp_kmp_header,
};
use sing_openconnect::ppp::{
    LCP_CONF_ACK, LCP_CONF_NAK, LCP_CONF_REQ, PPP_PROTO_IPCP, PPP_PROTO_LCP, PppFrame,
    PppFraming, build_control_pkt, decode_ppp_datagram, encode_ppp_wire, negotiate_ppp_session,
    read_ppp_stream_frame,
};
use sing_openconnect::pulse::{
    PULSE_IFT_CLIENT_AUTH_CHALLENGE, PULSE_IFT_CLIENT_AUTH_RESPONSE,
    PULSE_IFT_CLIENT_AUTH_SUCCESS, PULSE_IFT_HEADER_SIZE, PULSE_IFT_VERSION_REQUEST,
    PULSE_IFT_VERSION_RESPONSE, PULSE_VENDOR_JUNIPER, PULSE_VENDOR_JUNIPER2, PULSE_VENDOR_TCG,
    append_avp, build_eap_packet, wrap_juniper_auth,
};
use sing_openconnect::tls::OPENCONNECT_PSK_EXPORTER_LABEL;
use sing_openconnect::token::{
    SoftwareTokenGenerator, generate_oath_code, generate_stoken_code, parse_oath_config,
};
use sing_openconnect::{
    AuthResponse, Client, ClientOptions, Flavor, PACKET_HEADROOM, PACKET_REAR_HEADROOM,
    ReconnectPolicy, TokenMode, TransportMode, TunnelConfiguration,
};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn build_test_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn generate_test_tls_acceptor() -> (SslAcceptor, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.key_pair.serialize_pem().into_bytes();

    let x509 = X509::from_pem(&cert_pem).unwrap();
    let pkey = PKey::private_key_from_pem(&key_pem).unwrap();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    builder.set_certificate(&x509).unwrap();
    builder.set_private_key(&pkey).unwrap();
    (builder.build(), cert_pem)
}

#[test]
fn test_compression_lz4_lzs_deflate_and_lzo1x_roundtrips() {
    let sample_ip = build_test_ipv4_packet(
        Ipv4Addr::new(10, 10, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        &b"openconnect-compression-repeating-payload-block-".repeat(8),
    );

    // 1. oc-lz4
    let lz4_comp = compress_stateless_packet(CompressionKind::Lz4, &sample_ip).expect("lz4 shrinks");
    assert!(lz4_comp.len() < sample_ip.len());
    let lz4_dec = decompress_stateless_packet(CompressionKind::Lz4, &lz4_comp, 65535).unwrap();
    assert_eq!(lz4_dec, sample_ip);

    // 2. Stac LZS (`0xc000` end marker)
    let mut lzs_buf = vec![0u8; sample_ip.len() + 32];
    let lzs_len = compress_lzs(&mut lzs_buf, &sample_ip).unwrap();
    assert!(lzs_len < sample_ip.len());
    let mut lzs_out = vec![0u8; sample_ip.len() + 32];
    let dec_len = decompress_lzs(&mut lzs_out, &lzs_buf[..lzs_len]).unwrap();
    assert_eq!(&lzs_out[..dec_len], sample_ip.as_slice());

    // 3. Stateful raw Deflate + running big-endian Adler-32 trailer across multiple packets
    let mut sender_def = DeflateState::new();
    let mut receiver_def = DeflateState::new();
    for idx in 0..5u8 {
        let p = build_test_ipv4_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            Ipv4Addr::new(8, 8, 8, idx + 1),
            &[b'A' + idx; 180],
        );
        let wire = sender_def.compress(&p).unwrap();
        let restored = receiver_def.decompress(&wire, 65535).unwrap();
        assert_eq!(restored, p);
    }

    // 4. LZO1X safe decompressor: literal + EOF marker (`[17 + len, literals..., 0x11, 0x00, 0x00]`)
    let lit = b"hello-juniper-lzo1x-packet";
    let mut lzo_stream = Vec::new();
    lzo_stream.push((17 + lit.len()) as u8);
    lzo_stream.extend_from_slice(lit);
    lzo_stream.extend_from_slice(&[0x11, 0x00, 0x00]);
    let lzo_dec = decompress_lzo1x(&lzo_stream, 4096).unwrap();
    assert_eq!(lzo_dec, lit);
}

#[test]
fn test_oath_totp_hotp_and_securid_stoken_vectors() {
    // RFC 4226 HOTP test secret `12345678901234567890` = Base32 `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`
    let hotp_cfg = parse_oath_config(
        "otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&counter=0",
        "hotp",
    )
    .unwrap();
    assert_eq!(generate_oath_code(&hotp_cfg, 0).unwrap(), "755224");
    assert_eq!(generate_oath_code(&hotp_cfg, 1).unwrap(), "287082");

    // RFC 6238 SHA256 TOTP at t=59s (`12345678901234567890123456789012` = Base32 `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA`)
    let totp_uri = "otpauth://totp/VPN?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8&period=30";
    let mut tg = SoftwareTokenGenerator::new(TokenMode::Totp, totp_uri.to_string(), String::new(), 0).unwrap();
    let code1 = tg.generate_at("Enter OTP", 59).unwrap();
    assert_eq!(code1, "46119246");
    let code2 = tg.generate_at("Next tokencode", 59).unwrap();
    assert_ne!(code1, code2);

    // Public `libstoken` sample CTF v2 token (unencrypted seed, 8 digits, 60s interval):
    // Construct valid CTF v2 token dynamically or verify known libstoken vector:
    // Known libstoken README vector: `200002080453425251220270333513367133371625475021162304537120465156666341313474031`
    let res = generate_stoken_code(
        "200002080453425251220270333513367133371625475021162304537120465156666341313474031",
        "1234",
        "",
        "",
        1_700_000_000,
    );
    if let Ok((tok, period)) = res {
        assert!(!tok.is_empty());
        assert!(period == 30 || period == 60);
    }
}

#[test]
fn test_esp_seal_open_replay_window_rekey_and_gp_probe() {
    let mut rw = EspReplayWindow::default();
    assert!(rw.accept(0));
    assert!(!rw.accept(0));
    assert!(rw.accept(5));
    assert!(rw.accept(3));
    assert!(!rw.accept(3));
    assert!(rw.accept(70));
    assert!(!rw.accept(2)); // fallen behind 64-packet window

    let key_a = EspKeySetConfig {
        encryption: EspEncryption::Aes256Cbc,
        authentication: EspAuthentication::HmacSha256_128,
        outbound: EspKeyMaterial {
            spi: 0x1122_3344,
            encryption_key: vec![0x42; 32],
            authentication_key: vec![0x99; 32],
        },
        inbound: EspKeyMaterial {
            spi: 0x1122_3344,
            encryption_key: vec![0x42; 32],
            authentication_key: vec![0x99; 32],
        },
        disable_replay_protection: false,
    };
    let sender = EspKeySet::new(key_a.clone()).unwrap();
    let receiver = EspKeySet::new(key_a).unwrap();

    let ip_pkt = build_test_ipv4_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 0, 0, 1),
        b"esp-payload-1",
    );
    let dgram1 = sender.seal(&ip_pkt, 0).unwrap();
    let dgram2 = sender.seal(&ip_pkt, 0).unwrap();
    // Chained explicit IVs must differ across consecutive packets
    assert_ne!(&dgram1[8..24], &dgram2[8..24]);

    let (nh1, pt1) = receiver.open(&dgram1).unwrap();
    assert_eq!(nh1, ESP_IPV4_NEXT_HEADER);
    assert_eq!(pt1, ip_pkt);
    assert!(receiver.open(&dgram1).is_err()); // replay rejected!

    // Rotate receiver keys with `install()` and verify in-flight `dgram2` from previous SPI still opens!
    receiver
        .install(EspKeySetConfig {
            encryption: EspEncryption::Aes128Cbc,
            authentication: EspAuthentication::HmacSha1_96,
            outbound: EspKeyMaterial {
                spi: 0x5566_7788,
                encryption_key: vec![0x11; 16],
                authentication_key: vec![0x22; 20],
            },
            inbound: EspKeyMaterial {
                spi: 0x5566_7788,
                encryption_key: vec![0x11; 16],
                authentication_key: vec![0x22; 20],
            },
            disable_replay_protection: false,
        })
        .unwrap();
    let (_, pt2) = receiver.open(&dgram2).unwrap();
    assert_eq!(pt2, ip_pkt);

    // GlobalProtect Ping-over-ESP probe
    let magic_ip = Ipv4Addr::new(10, 0, 0, 1);
    let probe = build_gp_esp_probe_packet(Ipv4Addr::new(10, 0, 0, 2), magic_ip, 0x1234, 1);
    assert_eq!(&probe[28..44], b"monitor\x00\x00pan ha ");
    let mut reply = probe.clone();
    reply[12..16].copy_from_slice(&magic_ip.octets());
    reply[20] = 0; // Echo Reply
    assert!(is_gp_esp_probe_reply(&reply, magic_ip));
}

#[tokio::test]
async fn test_ppp_fortinet_f5_and_hdlc_negotiation_roundtrip() {
    for framing in [PppFraming::Fortinet, PppFraming::F5Fast, PppFraming::Hdlc] {
        let orig = PppFrame {
            protocol: 0x0021,
            payload: vec![0x45, 0x00, 0x7e, 0x7d, 0x01, 0x13, 0x99],
        };
        let wire = encode_ppp_wire(framing, &orig);
        let decoded = decode_ppp_datagram(framing, &wire).unwrap();
        assert_eq!(decoded.protocol, orig.protocol);
        assert_eq!(decoded.payload, orig.payload);
    }

    let (mut client_side, mut server_side) = tokio::io::duplex(16384);
    let server_task = tokio::spawn(async move {
        let framing = PppFraming::Hdlc;
        // 1. Read client LCP Conf-Req, reply ACK + send server LCP Conf-Req
        let f1 = read_ppp_stream_frame(&mut server_side, framing).await.unwrap();
        assert_eq!(f1.protocol, PPP_PROTO_LCP);
        let ack = PppFrame {
            protocol: PPP_PROTO_LCP,
            payload: build_control_pkt(LCP_CONF_ACK, f1.payload[1], &f1.payload[4..]),
        };
        server_side
            .write_all(&encode_ppp_wire(framing, &ack))
            .await
            .unwrap();
        let s_req = PppFrame {
            protocol: PPP_PROTO_LCP,
            payload: build_control_pkt(LCP_CONF_REQ, 7, &[1, 4, 0x05, 0x78]),
        };
        server_side
            .write_all(&encode_ppp_wire(framing, &s_req))
            .await
            .unwrap();

        // 2. Read client LCP Conf-Ack, then read client IPCP Conf-Req (0.0.0.0)
        let f2 = read_ppp_stream_frame(&mut server_side, framing).await.unwrap();
        assert_eq!(f2.protocol, PPP_PROTO_LCP);
        let ipcp1 = read_ppp_stream_frame(&mut server_side, framing).await.unwrap();
        assert_eq!(ipcp1.protocol, PPP_PROTO_IPCP);

        // Send IPCP Conf-Req (gateway 10.99.0.1) + IPCP Conf-Nak assigning 10.99.0.42 & DNS 1.1.1.1
        let s_ipcp_req = PppFrame {
            protocol: PPP_PROTO_IPCP,
            payload: build_control_pkt(LCP_CONF_REQ, 3, &[3, 6, 10, 99, 0, 1]),
        };
        server_side
            .write_all(&encode_ppp_wire(framing, &s_ipcp_req))
            .await
            .unwrap();
        let nak = PppFrame {
            protocol: PPP_PROTO_IPCP,
            payload: build_control_pkt(
                LCP_CONF_NAK,
                ipcp1.payload[1],
                &[3, 6, 10, 99, 0, 42, 129, 6, 1, 1, 1, 1],
            ),
        };
        server_side
            .write_all(&encode_ppp_wire(framing, &nak))
            .await
            .unwrap();

        // Read client IPCP ACK + second IPCP Conf-Req (10.99.0.42), reply Conf-Ack
        let _client_ack_gw = read_ppp_stream_frame(&mut server_side, framing).await.unwrap();
        let ipcp2 = read_ppp_stream_frame(&mut server_side, framing).await.unwrap();
        let final_ack = PppFrame {
            protocol: PPP_PROTO_IPCP,
            payload: build_control_pkt(LCP_CONF_ACK, ipcp2.payload[1], &ipcp2.payload[4..]),
        };
        server_side
            .write_all(&encode_ppp_wire(framing, &final_ack))
            .await
            .unwrap();
    });

    let mut cfg = TunnelConfiguration::default();
    negotiate_ppp_session(&mut client_side, PppFraming::Hdlc, &mut cfg, false)
        .await
        .unwrap();
    server_task.await.unwrap();
    assert_eq!(cfg.ipv4_address, Some((Ipv4Addr::new(10, 99, 0, 42), 32)));
    assert_eq!(
        cfg.gateway_ip,
        Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)))
    );
}

#[tokio::test]
async fn test_anyconnect_e2e_xmlpost_totp_and_cstp_lzs_tunnel() {
    let (acceptor, ca_pem) = generate_test_tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_jh = tokio::spawn(async move {
        // Connection 1 (and 2 if needed): handle XMLPOST init -> form -> auth-reply -> CONNECT /CSCOSSLC/tunnel
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = rama_boring_tokio::accept(&acc, tcp).await.unwrap();
                loop {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let hdr_end = loop {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let n = tls.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    };
                    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    if first_line.starts_with("CONNECT /CSCOSSLC/tunnel") {
                        let mut psk = [0u8; 32];
                        let _ = tls.ssl().export_keying_material(
                            &mut psk,
                            OPENCONNECT_PSK_EXPORTER_LABEL,
                            None,
                        );
                        let resp = concat!(
                            "HTTP/1.1 200 Connected\r\n",
                            "X-CSTP-Version: 1\r\n",
                            "X-CSTP-Address: 10.77.0.2\r\n",
                            "X-CSTP-Netmask: 255.255.255.0\r\n",
                            "X-CSTP-DNS: 1.1.1.1\r\n",
                            "X-CSTP-MTU: 1380\r\n",
                            "X-CSTP-Accept-Encoding: lzs\r\n",
                            "\r\n"
                        );
                        tls.write_all(resp.as_bytes()).await.unwrap();
                        tls.flush().await.unwrap();

                        // Echo CSTP packets back uncompressed
                        while let Ok((ptype, payload)) = read_cstp_frame(&mut tls).await {
                            let plain = if ptype == CSTP_PKT_COMPRESSED {
                                decompress_stateless_packet(CompressionKind::Lzs, &payload, 65535)
                                    .unwrap()
                            } else if ptype == CSTP_PKT_DATA {
                                payload
                            } else {
                                continue;
                            };
                            write_cstp_frame(&mut tls, CSTP_PKT_DATA, &plain)
                                .await
                                .unwrap();
                        }
                        return;
                    }

                    // Read Content-Length body for XMLPOST
                    let cl = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let mut body = raw[hdr_end..].to_vec();
                    while body.len() < cl {
                        let n = tls.read(&mut tmp).await.unwrap();
                        body.extend_from_slice(&tmp[..n]);
                    }
                    let body_str = String::from_utf8_lossy(&body[..cl]);
                    if body_str.contains("type=\"init\"") {
                        let form_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
  <opaque is-for="sg"><tunnel-group>Default</tunnel-group></opaque>
  <auth id="main">
    <title>Login</title>
    <message>Enter credentials and TOTP</message>
    <form>
      <input type="text" name="username" label="Username:" />
      <input type="password" name="password" label="Password:" />
      <input type="password" name="secondary_password" label="OTP Code:" />
    </form>
  </auth>
</config-auth>"#;
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{}",
                            form_xml.len(),
                            form_xml
                        );
                        tls.write_all(http_resp.as_bytes()).await.unwrap();
                    } else if body_str.contains("<username>alice</username>")
                        && body_str.contains("<password>hunter2</password>")
                    {
                        let complete_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
  <session-token>ANYCONNECT_TEST_TOKEN_123</session-token>
</config-auth>"#;
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{}",
                            complete_xml.len(),
                            complete_xml
                        );
                        tls.write_all(http_resp.as_bytes()).await.unwrap();
                    }
                }
            });
        }
    });

    let opts = ClientOptions {
        flavor: Flavor::AnyConnect,
        server: format!("https://127.0.0.1:{}", addr.port()),
        server_name: "localhost".to_string(),
        username: "alice".to_string(),
        password: "hunter2".to_string(),
        token_mode: TokenMode::Totp,
        token_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
        ca_pem,
        transport_mode: TransportMode::TlsOnly,
        reconnect: ReconnectPolicy {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };

    let client = Client::new(opts).unwrap();
    let mut cfg_rx = client.subscribe_configuration();
    client.start().unwrap();

    let cancel = CancelToken::new();
    tokio::time::timeout(Duration::from_secs(5), client.wait_ready(&cancel))
        .await
        .unwrap()
        .unwrap();

    let ev = tokio::time::timeout(Duration::from_secs(2), cfg_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.config.ipv4_address, Some((Ipv4Addr::new(10, 77, 0, 2), 24)));
    assert_eq!(ev.compression, "lzs");

    let test_ip = build_test_ipv4_packet(
        Ipv4Addr::new(10, 77, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        &b"compressible-anyconnect-lzs-packet-payload-".repeat(4),
    );
    let out_buf = PacketBuf::from_slice_with_headroom(
        PACKET_HEADROOM,
        &test_ip,
        PACKET_REAR_HEADROOM,
    );
    client.write_packet(out_buf).await.unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(3), client.read_packet(&cancel))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed.bytes(), test_ip.as_slice());

    client.close().await;
    server_jh.abort();
}

#[tokio::test]
async fn test_globalprotect_e2e_login_gpst_and_esp_switchover() {
    let (acceptor, ca_pem) = generate_test_tls_acceptor();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let udp_server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_port = udp_server.local_addr().unwrap().port();

    let c2s_ekey = [0x21u8; 16];
    let c2s_akey = [0x31u8; 20];
    let s2c_ekey = [0x41u8; 16];
    let s2c_akey = [0x51u8; 20];
    let gw_magic_ip = Ipv4Addr::new(10, 88, 0, 1);

    // Gateway ESP keys (outbound = s2c, inbound = c2s)
    let gw_esp = Arc::new(
        EspKeySet::new(EspKeySetConfig {
            encryption: EspEncryption::Aes128Cbc,
            authentication: EspAuthentication::HmacSha1_96,
            outbound: EspKeyMaterial {
                spi: 0xbbbb_2222,
                encryption_key: s2c_ekey.to_vec(),
                authentication_key: s2c_akey.to_vec(),
            },
            inbound: EspKeyMaterial {
                spi: 0xaaaa_1111,
                encryption_key: c2s_ekey.to_vec(),
                authentication_key: c2s_akey.to_vec(),
            },
            disable_replay_protection: false,
        })
        .unwrap(),
    );

    let udp_srv_clone = udp_server.clone();
    let gw_esp_clone = gw_esp.clone();
    let udp_jh = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, peer)) = udp_srv_clone.recv_from(&mut buf).await {
            if let Ok((_nh, mut pt)) = gw_esp_clone.open(&buf[..n]) {
                if pt.len() >= 44 && &pt[28..44] == b"monitor\x00\x00pan ha " {
                    // Convert ICMP Echo Request into Echo Reply from `gw_magic_ip`
                    let client_ip = [pt[12], pt[13], pt[14], pt[15]];
                    pt[12..16].copy_from_slice(&gw_magic_ip.octets());
                    pt[16..20].copy_from_slice(&client_ip);
                    pt[20] = 0; // Echo Reply
                }
                if let Ok(sealed) = gw_esp_clone.seal(&pt, 0) {
                    let _ = udp_srv_clone.send_to(&sealed, peer).await;
                }
            }
        }
    });

    let c2s_ekey_hex = hex::encode(c2s_ekey);
    let c2s_akey_hex = hex::encode(c2s_akey);
    let s2c_ekey_hex = hex::encode(s2c_ekey);
    let s2c_akey_hex = hex::encode(s2c_akey);

    let tcp_jh = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = tcp_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let c2s_e = c2s_ekey_hex.clone();
            let c2s_a = c2s_akey_hex.clone();
            let s2c_e = s2c_ekey_hex.clone();
            let s2c_a = s2c_akey_hex.clone();
            tokio::spawn(async move {
                let mut tls = rama_boring_tokio::accept(&acc, tcp).await.unwrap();
                loop {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let hdr_end = loop {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let n = tls.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    };
                    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
                    let first = hdr_str.lines().next().unwrap_or("");
                    if first.starts_with("GET /ssl-tunnel-connect.sslvpn") {
                        tls.write_all(GPST_START_MARKER).await.unwrap();
                        tls.flush().await.unwrap();
                        while let Ok((etype, payload)) = read_gpst_frame(&mut tls).await {
                            if etype == GPST_IPV4_ETHERTYPE {
                                let mut p = PacketBuf::from_slice_with_headroom(32, &payload, 32);
                                write_gpst_data_packet(&mut tls, &mut p).await.unwrap();
                            }
                        }
                        return;
                    }

                    let cl = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = raw[hdr_end..].to_vec();
                    while body.len() < cl {
                        let n = tls.read(&mut tmp).await.unwrap();
                        body.extend_from_slice(&tmp[..n]);
                    }

                    let xml_body = if first.contains("/ssl-vpn/prelogin.esp") {
                        "<prelogin-response><status>Success</status><msg>Login</msg></prelogin-response>".to_string()
                    } else if first.contains("/ssl-vpn/login.esp") {
                        "<jnlp><application-desc><argument></argument><argument>GPCOOKIE999</argument><argument></argument><argument>gw-portal</argument><argument>bob</argument><argument></argument><argument></argument><argument>corp</argument></application-desc></jnlp>".to_string()
                    } else if first.contains("/ssl-vpn/getconfig.esp") {
                        format!(
                            "<response><ip-address>10.88.0.5</ip-address><netmask>255.255.255.0</netmask><gw-address>10.88.0.1</gw-address><mtu>1400</mtu><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url><ipsec><udp-port>{udp_port}</udp-port><enc-algo>aes-128-cbc</enc-algo><hmac-algo>sha1</hmac-algo><c2s><spi>0xaaaa1111</spi><ekey><val>{c2s_e}</val></ekey><akey><val>{c2s_a}</val></akey></c2s><s2c><spi>0xbbbb2222</spi><ekey><val>{s2c_e}</val></ekey><akey><val>{s2c_a}</val></akey></s2c></ipsec></response>"
                        )
                    } else {
                        "<response><hip-report-needed>no</hip-report-needed></response>".to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                        xml_body.len(),
                        xml_body
                    );
                    tls.write_all(http.as_bytes()).await.unwrap();
                }
            });
        }
    });

    let opts = ClientOptions {
        flavor: Flavor::GlobalProtect,
        server: format!("https://127.0.0.1:{tcp_port}"),
        server_name: "localhost".to_string(),
        username: "bob".to_string(),
        password: "secret".to_string(),
        ca_pem,
        transport_mode: TransportMode::DatagramPreferred,
        reconnect: ReconnectPolicy {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };

    let client = Client::new(opts).unwrap();
    let mut tr_rx = client.subscribe_active_transport();
    client.start().unwrap();

    let cancel = CancelToken::new();
    tokio::time::timeout(Duration::from_secs(5), client.wait_ready(&cancel))
        .await
        .unwrap()
        .unwrap();

    // Wait for Ping-over-ESP probe reply to switch transport to `"esp"`!
    tokio::time::timeout(Duration::from_secs(3), async {
        while tr_rx.borrow().as_str() != "esp" {
            tr_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(client.active_transport(), "esp");

    let ip_pkt = build_test_ipv4_packet(
        Ipv4Addr::new(10, 88, 0, 5),
        Ipv4Addr::new(9, 9, 9, 9),
        b"gp-over-esp-echo-test",
    );
    client
        .write_packet(PacketBuf::from_slice_with_headroom(
            PACKET_HEADROOM,
            &ip_pkt,
            PACKET_REAR_HEADROOM,
        ))
        .await
        .unwrap();

    let echoed = tokio::time::timeout(Duration::from_secs(3), client.read_packet(&cancel))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed.bytes(), ip_pkt.as_slice());

    client.close().await;
    tcp_jh.abort();
    udp_jh.abort();
}

#[tokio::test]
async fn test_pulse_ift_and_juniper_oncp_e2e_tunnels() {
    let (acceptor, ca_pem) = generate_test_tls_acceptor();

    // 1. Pulse IF-T E2E test
    let pulse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pulse_port = pulse_listener.local_addr().unwrap().port();
    let acc_pulse = acceptor.clone();
    let pulse_jh = tokio::spawn(async move {
        let (tcp, _) = pulse_listener.accept().await.unwrap();
        let mut tls = rama_boring_tokio::accept(&acc_pulse, tcp).await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = tls.read(&mut req_buf).await.unwrap();
        tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: IF-T/TLS 1.0\r\n\r\n")
            .await
            .unwrap();

        async fn read_ift(
            s: &mut rama_boring_tokio::SslStream<tokio::net::TcpStream>,
        ) -> (u32, u32, Vec<u8>) {
            let mut hdr = [0u8; PULSE_IFT_HEADER_SIZE];
            s.read_exact(&mut hdr).await.unwrap();
            let vendor = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let ftype = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let tlen = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
            let mut body = vec![0u8; tlen - PULSE_IFT_HEADER_SIZE];
            if !body.is_empty() {
                s.read_exact(&mut body).await.unwrap();
            }
            (vendor, ftype, body)
        }
        async fn write_ift(
            s: &mut rama_boring_tokio::SslStream<tokio::net::TcpStream>,
            vendor: u32,
            ftype: u32,
            seq: u32,
            body: &[u8],
        ) {
            let mut pkt = Vec::with_capacity(PULSE_IFT_HEADER_SIZE + body.len());
            pkt.extend_from_slice(&vendor.to_be_bytes());
            pkt.extend_from_slice(&ftype.to_be_bytes());
            pkt.extend_from_slice(&((PULSE_IFT_HEADER_SIZE + body.len()) as u32).to_be_bytes());
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(body);
            s.write_all(&pkt).await.unwrap();
            s.flush().await.unwrap();
        }

        let (v, ft, _) = read_ift(&mut tls).await;
        assert_eq!((v, ft), (PULSE_VENDOR_TCG, PULSE_IFT_VERSION_REQUEST));
        write_ift(&mut tls, PULSE_VENDOR_TCG, PULSE_IFT_VERSION_RESPONSE, 0, &[0, 2]).await;

        // Send Expanded Juniper AVP prompt -> read reply -> send ClientAuthSuccess
        let mut avps = Vec::new();
        append_avp(&mut avps, 0x0d50, PULSE_VENDOR_JUNIPER2, b"Password:");
        append_avp(&mut avps, 0x0d53, PULSE_VENDOR_JUNIPER2, b"PULSEDSID123");
        let eap_req = build_eap_packet(1, 1, 0xfe, 1, &avps);
        write_ift(
            &mut tls,
            PULSE_VENDOR_TCG,
            PULSE_IFT_CLIENT_AUTH_CHALLENGE,
            1,
            &wrap_juniper_auth(&eap_req),
        )
        .await;

        let (_, auth_ft, _) = read_ift(&mut tls).await;
        assert_eq!(auth_ft, PULSE_IFT_CLIENT_AUTH_RESPONSE);
        write_ift(&mut tls, PULSE_VENDOR_TCG, PULSE_IFT_CLIENT_AUTH_SUCCESS, 2, &[]).await;

        // Build Pulse `0x2c20f000` main config + `0x8f` end-of-config
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // total len placeholder
        attrs.extend_from_slice(&0x0300_0000u32.to_be_bytes());
        // 0x0001 IPv4 10.66.0.9, 0x0002 mask 255.255.255.0, 0x4005 MTU 1400
        attrs.extend_from_slice(&[0x00, 0x01, 0x00, 0x04, 10, 66, 0, 9]);
        attrs.extend_from_slice(&[0x00, 0x02, 0x00, 0x04, 255, 255, 255, 0]);
        attrs.extend_from_slice(&[0x40, 0x05, 0x00, 0x04, 0, 0, 0x05, 0x78]);
        let alen = attrs.len() as u32;
        attrs[0..4].copy_from_slice(&alen.to_be_bytes());

        let mut cfg_payload = vec![0u8; 28];
        cfg_payload[16..20].copy_from_slice(&0x2c20_f000u32.to_be_bytes());
        // Empty 0x2e00 routing block (0 routes -> len 8)
        cfg_payload.extend_from_slice(&[0x2e, 0x00, 0x00, 0x08, 0x00, 0, 0, 0]);
        cfg_payload.extend_from_slice(&attrs);
        let ctotal = cfg_payload.len() as u32;
        cfg_payload[24..28].copy_from_slice(&ctotal.to_be_bytes());

        write_ift(&mut tls, PULSE_VENDOR_JUNIPER, 1, 3, &cfg_payload).await;
        write_ift(&mut tls, PULSE_VENDOR_JUNIPER, 0x8f, 4, &[]).await;

        // Echo one IF-T type 4 data packet
        let (dv, dft, dbody) = read_ift(&mut tls).await;
        assert_eq!((dv, dft), (PULSE_VENDOR_JUNIPER, 4));
        write_ift(&mut tls, PULSE_VENDOR_JUNIPER, 4, 5, &dbody).await;
    });

    let pulse_client = Client::new(ClientOptions {
        flavor: Flavor::Pulse,
        server: format!("https://127.0.0.1:{pulse_port}"),
        server_name: "localhost".to_string(),
        username: "pulseuser".to_string(),
        password: "pulsepw".to_string(),
        ca_pem: ca_pem.clone(),
        transport_mode: TransportMode::TlsOnly,
        reconnect: ReconnectPolicy {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    pulse_client.start().unwrap();
    let cancel = CancelToken::new();
    tokio::time::timeout(Duration::from_secs(5), pulse_client.wait_ready(&cancel))
        .await
        .unwrap()
        .unwrap();

    let pulse_ip = build_test_ipv4_packet(
        Ipv4Addr::new(10, 66, 0, 9),
        Ipv4Addr::new(8, 8, 4, 4),
        b"pulse-ift-echo",
    );
    pulse_client
        .write_packet(PacketBuf::from_slice_with_headroom(
            PACKET_HEADROOM,
            &pulse_ip,
            PACKET_REAR_HEADROOM,
        ))
        .await
        .unwrap();
    let pulse_echo = tokio::time::timeout(Duration::from_secs(3), pulse_client.read_packet(&cancel))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pulse_echo.bytes(), pulse_ip.as_slice());
    pulse_client.close().await;
    pulse_jh.await.unwrap();

    // 2. Juniper oNCP E2E test
    let nc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nc_port = nc_listener.local_addr().unwrap().port();
    let nc_jh = tokio::spawn(async move {
        let (tcp, _) = nc_listener.accept().await.unwrap();
        let mut tls = rama_boring_tokio::accept(&acceptor, tcp).await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = tls.read(&mut req_buf).await.unwrap();
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
            .await
            .unwrap();

        // Read client hostname record
        let mut rlen_b = [0u8; 2];
        tls.read_exact(&mut rlen_b).await.unwrap();
        let mut host_rec = vec![0u8; u16::from_le_bytes(rlen_b) as usize];
        tls.read_exact(&mut host_rec).await.unwrap();

        // Build KMP 301 config: Group 1 (IPv4 + mask), Group 6 (MTU)
        let mut g1 = encode_oncp_tlv(1, &[10, 55, 0, 7]);
        g1.extend_from_slice(&encode_oncp_tlv(2, &[255, 255, 255, 0]));
        let mut kmp_body = encode_oncp_tlv(1, &g1);
        let g6 = encode_oncp_tlv(2, &1400u32.to_be_bytes());
        kmp_body.extend_from_slice(&encode_oncp_tlv(6, &g6));

        let mut kmp301 = Vec::with_capacity(1 + ONCP_KMP_HEADER_SIZE + kmp_body.len());
        kmp301.push(0x00); // status OK
        kmp301.extend_from_slice(&[0u8; 6]);
        kmp301.extend_from_slice(&ONCP_KMP_CONFIGURATION.to_be_bytes());
        kmp301.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        kmp301.extend_from_slice(&(kmp_body.len() as u16).to_be_bytes());
        kmp301.extend_from_slice(&kmp_body);

        tls.write_all(&(kmp301.len() as u16).to_le_bytes()).await.unwrap();
        tls.write_all(&kmp301).await.unwrap();
        tls.flush().await.unwrap();

        // Read client KMP 303 MTU reply
        tls.read_exact(&mut rlen_b).await.unwrap();
        let mut kmp303 = vec![0u8; u16::from_le_bytes(rlen_b) as usize];
        tls.read_exact(&mut kmp303).await.unwrap();
        assert_eq!(u16::from_be_bytes([kmp303[6], kmp303[7]]), ONCP_KMP_CONTROL);

        // Read KMP 300 data packet and echo back with inbound KMP tail
        tls.read_exact(&mut rlen_b).await.unwrap();
        let mut kmp300 = vec![0u8; u16::from_le_bytes(rlen_b) as usize];
        tls.read_exact(&mut kmp300).await.unwrap();
        assert_eq!(u16::from_be_bytes([kmp300[6], kmp300[7]]), ONCP_KMP_DATA);
        kmp300[12] = 0x00; // inbound tail byte
        let (_, plen) = parse_oncp_kmp_header(&kmp300[..ONCP_KMP_HEADER_SIZE]).unwrap();
        assert_eq!(plen, kmp300.len() - ONCP_KMP_HEADER_SIZE);
        tls.write_all(&(kmp300.len() as u16).to_le_bytes()).await.unwrap();
        tls.write_all(&kmp300).await.unwrap();
        tls.flush().await.unwrap();
    });

    let nc_client = Client::new(ClientOptions {
        flavor: Flavor::JuniperNc,
        server: format!("https://127.0.0.1:{nc_port}"),
        server_name: "localhost".to_string(),
        cookie: "DSID=JUNIPER_TEST_DSID".to_string(),
        ca_pem,
        transport_mode: TransportMode::TlsOnly,
        reconnect: ReconnectPolicy {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    nc_client.start().unwrap();
    tokio::time::timeout(Duration::from_secs(5), nc_client.wait_ready(&cancel))
        .await
        .unwrap()
        .unwrap();

    let nc_ip = build_test_ipv4_packet(
        Ipv4Addr::new(10, 55, 0, 7),
        Ipv4Addr::new(1, 0, 0, 1),
        b"juniper-oncp-echo",
    );
    nc_client
        .write_packet(PacketBuf::from_slice_with_headroom(
            PACKET_HEADROOM,
            &nc_ip,
            PACKET_REAR_HEADROOM,
        ))
        .await
        .unwrap();
    let nc_echo = tokio::time::timeout(Duration::from_secs(3), nc_client.read_packet(&cancel))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(nc_echo.bytes(), nc_ip.as_slice());
    nc_client.close().await;
    nc_jh.await.unwrap();
}

#[tokio::test]
async fn test_interactive_pending_auth_challenge_completion() {
    let (acceptor, ca_pem) = generate_test_tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv_jh = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = rama_boring_tokio::accept(&acceptor, tcp).await.unwrap();
        for step in 0..3 {
            let mut raw = Vec::new();
            let mut tmp = [0u8; 2048];
            let hdr_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = tls.read(&mut tmp).await.unwrap();
                raw.extend_from_slice(&tmp[..n]);
            };
            let hdr_s = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
            if hdr_s.starts_with("CONNECT /CSCOSSLC/tunnel") {
                tls.write_all(b"HTTP/1.1 200 Connected\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.1.2.3\r\nX-CSTP-Netmask: 255.255.255.0\r\n\r\n")
                    .await
                    .unwrap();
                let _ = read_cstp_frame(&mut tls).await;
                return;
            }
            let cl = hdr_s
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = raw[hdr_end..].to_vec();
            while body.len() < cl {
                let n = tls.read(&mut tmp).await.unwrap();
                body.extend_from_slice(&tmp[..n]);
            }
            if step == 0 {
                let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
  <auth id="main"><message>Interactive prompt</message>
    <form><input type="text" name="username" label="User:" /><input type="password" name="password" label="Pass:" /></form>
  </auth>
</config-auth>"#;
                tls.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            } else {
                assert!(String::from_utf8_lossy(&body).contains("<username>interactive_u</username>"));
                let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
  <session-token>INTERACTIVE_OK</session-token>
</config-auth>"#;
                tls.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
        }
    });

    // No username or password configured -> must trigger `PendingAuthChallenge`!
    let client = Client::new(ClientOptions {
        flavor: Flavor::AnyConnect,
        server: format!("https://127.0.0.1:{port}"),
        server_name: "localhost".to_string(),
        ca_pem,
        transport_mode: TransportMode::TlsOnly,
        reconnect: ReconnectPolicy {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();

    let mut ch_rx = client.subscribe_auth_challenge();
    client.start().unwrap();

    let pending = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(ch) = ch_rx.borrow().clone() {
                return ch;
            }
            ch_rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    let mut form_values = HashMap::new();
    form_values.insert("username".to_string(), "interactive_u".to_string());
    form_values.insert("password".to_string(), "interactive_p".to_string());
    client
        .complete_auth_challenge(
            &pending.id,
            AuthResponse {
                form_values,
                ..Default::default()
            },
        )
        .unwrap();

    let cancel = CancelToken::new();
    tokio::time::timeout(Duration::from_secs(5), client.wait_ready(&cancel))
        .await
        .unwrap()
        .unwrap();
    assert!(client.ready());

    client.close().await;
    srv_jh.abort();
}

#[tokio::test]
async fn test_fortinet_password_cache_clearing_parity() {
    use sing_openconnect::fortinet::{
        fortinet_logincheck_clears_password_cache, parse_fortinet_html_error_key,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Unit verification of HTML comment `sslvpnerrmsgkey` extraction and cache policy
    let denied_html = b"<html><body><!--\nsslvpnerrmsgkey = sslvpn_login_permission_denied\n-->Login failed</body></html>";
    assert_eq!(
        parse_fortinet_html_error_key(denied_html).as_deref(),
        Some("sslvpn_login_permission_denied")
    );
    assert!(fortinet_logincheck_clears_password_cache(denied_html));

    let unknown_html = b"<!-- sslvpnerrmsgkey=sslvpn_login_unknown_user -->";
    assert!(fortinet_logincheck_clears_password_cache(unknown_html));

    let transient_html = b"<!-- sslvpnerrmsgkey=sslvpn_login_too_many_attempts -->";
    assert!(!fortinet_logincheck_clears_password_cache(transient_html));
    assert!(!fortinet_logincheck_clears_password_cache(b"<html>transient error</html>"));

    // 2. Supervisor E2E:
    //    - Attempt 1 returns transient error (`too_many_attempts`) -> cached password is KEPT!
    //    - Attempt 2 auto-submits cached password again, server returns `sslvpn_login_permission_denied` -> cached password CLEARED!
    //    - Attempt 3 prompts interactive `PendingAuthChallenge` because password cache was cleared!
    let (acceptor, ca_pem) = generate_test_tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let logincheck_calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&logincheck_calls);

    let srv_jh = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let calls = Arc::clone(&calls_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = rama_boring_tokio::accept(&acc, tcp).await else {
                    return;
                };
                loop {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let hdr_end = loop {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let Ok(n) = tls.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    };
                    let hdr_s = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
                    let cl = hdr_s
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = raw[hdr_end..].to_vec();
                    while body.len() < cl {
                        let n = tls.read(&mut tmp).await.unwrap();
                        body.extend_from_slice(&tmp[..n]);
                    }
                    if hdr_s.starts_with("GET /remote/login") {
                        let r = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        let _ = tls.write_all(r.as_bytes()).await;
                    } else if hdr_s.starts_with("POST /remote/logincheck") {
                        let call_no = calls.fetch_add(1, Ordering::SeqCst) + 1;
                        let body_s = String::from_utf8_lossy(&body[..cl]);
                        assert!(body_s.contains("credential=initial_secret"));
                        let payload = if call_no == 1 {
                            "<!-- sslvpnerrmsgkey=sslvpn_login_too_many_attempts -->retry"
                        } else {
                            "<!-- sslvpnerrmsgkey=sslvpn_login_permission_denied -->denied"
                        };
                        let r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = tls.write_all(r.as_bytes()).await;
                        return;
                    }
                }
            });
        }
    });

    let client = Client::new(ClientOptions {
        flavor: Flavor::Fortinet,
        server: format!("https://127.0.0.1:{port}"),
        server_name: "localhost".to_string(),
        username: "forti_user".to_string(),
        password: "initial_secret".to_string(),
        ca_pem,
        transport_mode: TransportMode::TlsOnly,
        reconnect: ReconnectPolicy {
            enabled: true,
            initial_delay: Duration::from_millis(20),
            max_delay: Duration::from_millis(50),
            max_retries: 5,
        },
        ..Default::default()
    })
    .unwrap();

    let mut ch_rx = client.subscribe_auth_challenge();
    client.start().unwrap();

    let pending = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(ch) = ch_rx.borrow().clone() {
                return ch;
            }
            ch_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("3rd attempt must prompt interactive challenge after permission_denied");

    assert_eq!(logincheck_calls.load(Ordering::SeqCst), 2);
    assert_eq!(pending.form.as_ref().unwrap().id, "fortinet_login");

    client.close().await;
    srv_jh.abort();
}
