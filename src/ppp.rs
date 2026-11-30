use crate::error::{OpenConnectError, Result};
use crate::options::TunnelConfiguration;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PPP_PROTO_IPV4: u16 = 0x0021;
pub const PPP_PROTO_IPV6: u16 = 0x0057;
pub const PPP_PROTO_IPCP: u16 = 0x8021;
pub const PPP_PROTO_IPV6CP: u16 = 0x8057;
pub const PPP_PROTO_CCP: u16 = 0x80fd;
pub const PPP_PROTO_ECP: u16 = 0x8053;
pub const PPP_PROTO_LCP: u16 = 0xc021;

pub const LCP_CONF_REQ: u8 = 1;
pub const LCP_CONF_ACK: u8 = 2;
pub const LCP_CONF_NAK: u8 = 3;
pub const LCP_CONF_REJ: u8 = 4;
pub const LCP_TERM_REQ: u8 = 5;
pub const LCP_TERM_ACK: u8 = 6;
pub const LCP_PROTO_REJ: u8 = 8;
pub const LCP_ECHO_REQ: u8 = 9;
pub const LCP_ECHO_REPLY: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PppFraming {
    /// Fortinet SSL-VPN framing: `[be16 total_len, 0x50, 0x50, be16 payload_len, ppp_frame...]`
    Fortinet,
    /// F5 fast binary framing: `[0xf5, 0x00, be16 payload_len, ppp_frame...]`
    F5Fast,
    /// RFC 1662 async HDLC `0x7e` + `0x7d`/`^0x20` escaping + `[0xff, 0x03]` + FCS-16 (`0x8408`)
    Hdlc,
}

#[derive(Debug, Clone)]
pub struct PppFrame {
    pub protocol: u16,
    pub payload: Vec<u8>,
}

pub fn encode_ppp_wire(framing: PppFraming, frame: &PppFrame) -> Vec<u8> {
    match framing {
        PppFraming::Fortinet => {
            // Fortinet inner payload is `[be16 proto, payload...]`
            let inner_len = 2 + frame.payload.len();
            let total_len = 6 + inner_len;
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&(total_len as u16).to_be_bytes());
            out.extend_from_slice(b"PP");
            out.extend_from_slice(&(inner_len as u16).to_be_bytes());
            out.extend_from_slice(&frame.protocol.to_be_bytes());
            out.extend_from_slice(&frame.payload);
            out
        }
        PppFraming::F5Fast => {
            let inner_len = 2 + frame.payload.len();
            let mut out = Vec::with_capacity(4 + inner_len);
            out.extend_from_slice(&[0xf5, 0x00]);
            out.extend_from_slice(&(inner_len as u16).to_be_bytes());
            out.extend_from_slice(&frame.protocol.to_be_bytes());
            out.extend_from_slice(&frame.payload);
            out
        }
        PppFraming::Hdlc => {
            let mut raw = Vec::with_capacity(4 + frame.payload.len() + 2);
            raw.extend_from_slice(&[0xff, 0x03]);
            raw.extend_from_slice(&frame.protocol.to_be_bytes());
            raw.extend_from_slice(&frame.payload);
            let fcs = ppp_fcs16(&raw);
            raw.extend_from_slice(&fcs.to_le_bytes());

            let mut out = Vec::with_capacity(raw.len() * 2 + 2);
            out.push(0x7e);
            for b in raw {
                if b < 0x20 || b == 0x7d || b == 0x7e {
                    out.push(0x7d);
                    out.push(b ^ 0x20);
                } else {
                    out.push(b);
                }
            }
            out.push(0x7e);
            out
        }
    }
}

pub fn decode_ppp_datagram(framing: PppFraming, data: &[u8]) -> Result<PppFrame> {
    match framing {
        PppFraming::Fortinet => {
            if data.len() < 8 || &data[2..4] != b"PP" {
                return Err(OpenConnectError::Ppp(
                    "invalid Fortinet PPP datagram header".to_string(),
                ));
            }
            let inner_len = u16::from_be_bytes([data[4], data[5]]) as usize;
            if inner_len < 2 || data.len() < 6 + inner_len {
                return Err(OpenConnectError::Ppp(
                    "truncated Fortinet PPP datagram".to_string(),
                ));
            }
            parse_ppp_protocol_and_payload(&data[6..6 + inner_len])
        }
        PppFraming::F5Fast => {
            if data.len() >= 6 && data[0] == 0xf5 && data[1] == 0x00 {
                let inner_len = u16::from_be_bytes([data[2], data[3]]) as usize;
                if inner_len < 2 || data.len() < 4 + inner_len {
                    return Err(OpenConnectError::Ppp("truncated F5 fast PPP".to_string()));
                }
                parse_ppp_protocol_and_payload(&data[4..4 + inner_len])
            } else {
                decode_hdlc_frame(data)
            }
        }
        PppFraming::Hdlc => decode_hdlc_frame(data),
    }
}

pub async fn read_ppp_stream_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    framing: PppFraming,
) -> Result<PppFrame> {
    match framing {
        PppFraming::Fortinet => {
            let mut hdr = [0u8; 6];
            reader.read_exact(&mut hdr).await?;
            if &hdr[2..4] != b"PP" {
                return Err(OpenConnectError::Ppp(
                    "invalid Fortinet PPP stream magic".to_string(),
                ));
            }
            let inner_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
            if inner_len < 2 {
                return Err(OpenConnectError::Ppp(
                    "invalid Fortinet PPP payload length".to_string(),
                ));
            }
            let mut buf = vec![0u8; inner_len];
            reader.read_exact(&mut buf).await?;
            parse_ppp_protocol_and_payload(&buf)
        }
        PppFraming::F5Fast => {
            let b0 = reader.read_u8().await?;
            if b0 == 0xf5 {
                let b1 = reader.read_u8().await?;
                if b1 != 0x00 {
                    return Err(OpenConnectError::Ppp("invalid F5 PPP magic".to_string()));
                }
                let inner_len = reader.read_u16().await? as usize;
                if inner_len < 2 {
                    return Err(OpenConnectError::Ppp("short F5 PPP frame".to_string()));
                }
                let mut buf = vec![0u8; inner_len];
                reader.read_exact(&mut buf).await?;
                parse_ppp_protocol_and_payload(&buf)
            } else if b0 == 0x7e {
                read_hdlc_after_start_flag(reader).await
            } else {
                Err(OpenConnectError::Ppp(format!(
                    "unexpected F5 PPP frame byte: {b0:#04x}"
                )))
            }
        }
        PppFraming::Hdlc => {
            loop {
                let b = reader.read_u8().await?;
                if b == 0x7e {
                    break;
                }
            }
            read_hdlc_after_start_flag(reader).await
        }
    }
}

async fn read_hdlc_after_start_flag<R: AsyncRead + Unpin>(reader: &mut R) -> Result<PppFrame> {
    let mut escaped = Vec::with_capacity(1600);
    loop {
        let b = reader.read_u8().await?;
        if b == 0x7e {
            if escaped.is_empty() {
                continue;
            }
            break;
        }
        escaped.push(b);
        if escaped.len() > 32768 {
            return Err(OpenConnectError::Ppp("HDLC frame too large".to_string()));
        }
    }
    decode_hdlc_unescape_and_verify(&escaped)
}

fn decode_hdlc_frame(data: &[u8]) -> Result<PppFrame> {
    let trimmed = data
        .strip_prefix(&[0x7e])
        .unwrap_or(data)
        .strip_suffix(&[0x7e])
        .unwrap_or(data);
    decode_hdlc_unescape_and_verify(trimmed)
}

fn decode_hdlc_unescape_and_verify(escaped: &[u8]) -> Result<PppFrame> {
    let mut raw = Vec::with_capacity(escaped.len());
    let mut i = 0usize;
    while i < escaped.len() {
        if escaped[i] == 0x7d {
            i += 1;
            if i >= escaped.len() {
                return Err(OpenConnectError::Ppp("dangling HDLC escape".to_string()));
            }
            raw.push(escaped[i] ^ 0x20);
        } else {
            raw.push(escaped[i]);
        }
        i += 1;
    }
    if raw.len() < 4 {
        return Err(OpenConnectError::Ppp("HDLC frame too short".to_string()));
    }
    let expected_fcs = u16::from_le_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]);
    let computed_fcs = ppp_fcs16(&raw[..raw.len() - 2]);
    if expected_fcs != computed_fcs {
        return Err(OpenConnectError::Ppp("HDLC FCS-16 mismatch".to_string()));
    }
    let mut body = &raw[..raw.len() - 2];
    if body.len() >= 2 && body[0] == 0xff && body[1] == 0x03 {
        body = &body[2..];
    }
    parse_ppp_protocol_and_payload(body)
}

fn parse_ppp_protocol_and_payload(body: &[u8]) -> Result<PppFrame> {
    if body.is_empty() {
        return Err(OpenConnectError::Ppp("empty PPP frame".to_string()));
    }
    if (body[0] & 0x01) != 0 {
        Ok(PppFrame {
            protocol: u16::from(body[0]),
            payload: body[1..].to_vec(),
        })
    } else {
        if body.len() < 2 {
            return Err(OpenConnectError::Ppp("truncated PPP protocol".to_string()));
        }
        Ok(PppFrame {
            protocol: u16::from_be_bytes([body[0], body[1]]),
            payload: body[2..].to_vec(),
        })
    }
}

/// RFC 1662 FCS-16 (`0x8408` reflected polynomial).
pub fn ppp_fcs16(bytes: &[u8]) -> u16 {
    let mut fcs = 0xffffu16;
    for &b in bytes {
        let mut x = (fcs ^ u16::from(b)) & 0xff;
        for _ in 0..8 {
            if (x & 1) != 0 {
                x = (x >> 1) ^ 0x8408;
            } else {
                x >>= 1;
            }
        }
        fcs = (fcs >> 8) ^ x;
    }
    !fcs
}

pub fn build_control_pkt(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let len = (4 + data.len()) as u16;
    let mut out = Vec::with_capacity(len as usize);
    out.push(code);
    out.push(id);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Runs LCP + IPCP (+ optional IPv6CP) negotiation over a framed PPP stream until IPv4/IPv6 is ready.
pub async fn negotiate_ppp_session<S>(
    stream: &mut S,
    framing: PppFraming,
    initial_cfg: &mut TunnelConfiguration,
    enable_ipv6: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let magic: u32 = 0x51a9_bc37;
    // Send initial LCP Configure-Request (MRU + Magic-Number)
    let mut lcp_opts = Vec::new();
    let mru = initial_cfg.normalized_mtu();
    lcp_opts.extend_from_slice(&[1, 4]);
    lcp_opts.extend_from_slice(&mru.to_be_bytes());
    lcp_opts.extend_from_slice(&[5, 6]);
    lcp_opts.extend_from_slice(&magic.to_be_bytes());
    let lcp_req = PppFrame {
        protocol: PPP_PROTO_LCP,
        payload: build_control_pkt(LCP_CONF_REQ, 1, &lcp_opts),
    };
    stream.write_all(&encode_ppp_wire(framing, &lcp_req)).await?;
    stream.flush().await?;

    let mut lcp_our_acked = false;
    let mut lcp_peer_acked = false;
    let mut ipcp_sent = false;
    let mut ipcp_id = 1u8;
    let mut ipv4 = initial_cfg
        .ipv4_address
        .map(|(ip, _)| ip)
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut ipcp_done = false;
    let mut ipv6cp_sent = false;
    let mut local_iid: [u8; 8] = [0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55];

    for _ in 0..64 {
        let frame = read_ppp_stream_frame(stream, framing).await?;
        match frame.protocol {
            PPP_PROTO_LCP => {
                if frame.payload.len() < 4 {
                    continue;
                }
                let code = frame.payload[0];
                let id = frame.payload[1];
                let len = u16::from_be_bytes([frame.payload[2], frame.payload[3]]) as usize;
                let data = &frame.payload[4..len.min(frame.payload.len())];
                match code {
                    LCP_CONF_REQ => {
                        // Reject authentication option (type 3), ACK benign LCP options
                        let mut rej_opts = Vec::new();
                        let mut pos = 0;
                        while pos + 2 <= data.len() {
                            let otype = data[pos];
                            let olen = (data[pos + 1] as usize).max(2);
                            if pos + olen > data.len() {
                                break;
                            }
                            if otype == 3 {
                                rej_opts.extend_from_slice(&data[pos..pos + olen]);
                            }
                            pos += olen;
                        }
                        let reply = if rej_opts.is_empty() {
                            lcp_peer_acked = true;
                            build_control_pkt(LCP_CONF_ACK, id, data)
                        } else {
                            build_control_pkt(LCP_CONF_REJ, id, &rej_opts)
                        };
                        let wf = PppFrame {
                            protocol: PPP_PROTO_LCP,
                            payload: reply,
                        };
                        stream.write_all(&encode_ppp_wire(framing, &wf)).await?;
                        stream.flush().await?;
                    }
                    LCP_CONF_ACK => {
                        lcp_our_acked = true;
                    }
                    LCP_ECHO_REQ => {
                        let mut echo_data = Vec::with_capacity(data.len().max(4));
                        echo_data.extend_from_slice(&magic.to_be_bytes());
                        if data.len() > 4 {
                            echo_data.extend_from_slice(&data[4..]);
                        }
                        let wf = PppFrame {
                            protocol: PPP_PROTO_LCP,
                            payload: build_control_pkt(LCP_ECHO_REPLY, id, &echo_data),
                        };
                        stream.write_all(&encode_ppp_wire(framing, &wf)).await?;
                        stream.flush().await?;
                    }
                    LCP_TERM_REQ => {
                        let wf = PppFrame {
                            protocol: PPP_PROTO_LCP,
                            payload: build_control_pkt(LCP_TERM_ACK, id, &[]),
                        };
                        let _ = stream.write_all(&encode_ppp_wire(framing, &wf)).await;
                        return Err(OpenConnectError::Ppp("peer sent LCP Terminate".to_string()));
                    }
                    _ => {}
                }

                if lcp_our_acked && lcp_peer_acked && !ipcp_sent {
                    ipcp_sent = true;
                    send_ipcp_conf_req(stream, framing, ipcp_id, ipv4).await?;
                    if enable_ipv6 && !ipv6cp_sent {
                        ipv6cp_sent = true;
                        let mut opt = Vec::with_capacity(10);
                        opt.extend_from_slice(&[1, 10]);
                        opt.extend_from_slice(&local_iid);
                        let v6f = PppFrame {
                            protocol: PPP_PROTO_IPV6CP,
                            payload: build_control_pkt(LCP_CONF_REQ, 1, &opt),
                        };
                        stream.write_all(&encode_ppp_wire(framing, &v6f)).await?;
                        stream.flush().await?;
                    }
                }
            }
            PPP_PROTO_IPCP => {
                if frame.payload.len() < 4 {
                    continue;
                }
                let code = frame.payload[0];
                let id = frame.payload[1];
                let len = u16::from_be_bytes([frame.payload[2], frame.payload[3]]) as usize;
                let data = &frame.payload[4..len.min(frame.payload.len())];
                match code {
                    LCP_CONF_REQ => {
                        // Extract peer gateway IP if option 3 is present, ACK
                        let mut pos = 0;
                        while pos + 2 <= data.len() {
                            let otype = data[pos];
                            let olen = (data[pos + 1] as usize).max(2);
                            if pos + olen > data.len() {
                                break;
                            }
                            if otype == 3 && olen == 6 {
                                let gw = Ipv4Addr::new(
                                    data[pos + 2],
                                    data[pos + 3],
                                    data[pos + 4],
                                    data[pos + 5],
                                );
                                if !gw.is_unspecified() {
                                    initial_cfg.gateway_ip = Some(IpAddr::V4(gw));
                                }
                            }
                            pos += olen;
                        }
                        let ack = PppFrame {
                            protocol: PPP_PROTO_IPCP,
                            payload: build_control_pkt(LCP_CONF_ACK, id, data),
                        };
                        stream.write_all(&encode_ppp_wire(framing, &ack)).await?;
                        stream.flush().await?;
                    }
                    LCP_CONF_NAK => {
                        let mut pos = 0;
                        while pos + 2 <= data.len() {
                            let otype = data[pos];
                            let olen = (data[pos + 1] as usize).max(2);
                            if pos + olen > data.len() {
                                break;
                            }
                            if olen == 6 {
                                let ip = Ipv4Addr::new(
                                    data[pos + 2],
                                    data[pos + 3],
                                    data[pos + 4],
                                    data[pos + 5],
                                );
                                match otype {
                                    3 => ipv4 = ip,
                                    129 | 131 if !ip.is_unspecified() => {
                                        let addr = IpAddr::V4(ip);
                                        if !initial_cfg.dns_servers.contains(&addr) {
                                            initial_cfg.dns_servers.push(addr);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            pos += olen;
                        }
                        ipcp_id = ipcp_id.wrapping_add(1);
                        send_ipcp_conf_req(stream, framing, ipcp_id, ipv4).await?;
                    }
                    LCP_CONF_ACK => {
                        let mut pos = 0;
                        while pos + 2 <= data.len() {
                            let otype = data[pos];
                            let olen = (data[pos + 1] as usize).max(2);
                            if pos + olen > data.len() {
                                break;
                            }
                            if otype == 3 && olen == 6 {
                                ipv4 = Ipv4Addr::new(
                                    data[pos + 2],
                                    data[pos + 3],
                                    data[pos + 4],
                                    data[pos + 5],
                                );
                            }
                            pos += olen;
                        }
                        if !ipv4.is_unspecified() {
                            let pfx = initial_cfg.ipv4_address.map(|(_, p)| p).unwrap_or(32);
                            initial_cfg.ipv4_address = Some((ipv4, pfx));
                            ipcp_done = true;
                        }
                    }
                    _ => {}
                }
            }
            PPP_PROTO_IPV6CP => {
                if frame.payload.len() < 4 {
                    continue;
                }
                let code = frame.payload[0];
                let id = frame.payload[1];
                let len = u16::from_be_bytes([frame.payload[2], frame.payload[3]]) as usize;
                let data = &frame.payload[4..len.min(frame.payload.len())];
                match code {
                    LCP_CONF_REQ => {
                        let ack = PppFrame {
                            protocol: PPP_PROTO_IPV6CP,
                            payload: build_control_pkt(LCP_CONF_ACK, id, data),
                        };
                        stream.write_all(&encode_ppp_wire(framing, &ack)).await?;
                        stream.flush().await?;
                    }
                    LCP_CONF_NAK if data.len() >= 10 && data[0] == 1 && data[1] == 10 => {
                        local_iid.copy_from_slice(&data[2..10]);
                        let mut opt = Vec::with_capacity(10);
                        opt.extend_from_slice(&[1, 10]);
                        opt.extend_from_slice(&local_iid);
                        let v6f = PppFrame {
                            protocol: PPP_PROTO_IPV6CP,
                            payload: build_control_pkt(LCP_CONF_REQ, id.wrapping_add(1), &opt),
                        };
                        stream.write_all(&encode_ppp_wire(framing, &v6f)).await?;
                        stream.flush().await?;
                    }
                    LCP_CONF_ACK if initial_cfg.ipv6_address.is_none() => {
                        let mut octets = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                        octets[8..16].copy_from_slice(&local_iid);
                        initial_cfg.ipv6_address = Some((Ipv6Addr::from(octets), 64));
                    }
                    _ => {}
                }
            }
            PPP_PROTO_CCP | PPP_PROTO_ECP => {
                let mut rej_data = Vec::with_capacity(2 + frame.payload.len());
                rej_data.extend_from_slice(&frame.protocol.to_be_bytes());
                rej_data.extend_from_slice(&frame.payload);
                let rej = PppFrame {
                    protocol: PPP_PROTO_LCP,
                    payload: build_control_pkt(LCP_PROTO_REJ, 99, &rej_data),
                };
                stream.write_all(&encode_ppp_wire(framing, &rej)).await?;
                stream.flush().await?;
            }
            _ => {}
        }

        if ipcp_done {
            return Ok(());
        }
    }

    Err(OpenConnectError::Ppp(
        "PPP LCP/IPCP negotiation exceeded maximum steps".to_string(),
    ))
}

async fn send_ipcp_conf_req<S: AsyncWrite + Unpin>(
    stream: &mut S,
    framing: PppFraming,
    id: u8,
    ipv4: Ipv4Addr,
) -> Result<()> {
    let mut opts = Vec::with_capacity(18);
    // Option 3: IP-Address
    opts.extend_from_slice(&[3, 6]);
    opts.extend_from_slice(&ipv4.octets());
    // Option 129: Primary DNS, Option 131: Secondary DNS
    opts.extend_from_slice(&[129, 6, 0, 0, 0, 0]);
    opts.extend_from_slice(&[131, 6, 0, 0, 0, 0]);
    let req = PppFrame {
        protocol: PPP_PROTO_IPCP,
        payload: build_control_pkt(LCP_CONF_REQ, id, &opts),
    };
    stream.write_all(&encode_ppp_wire(framing, &req)).await?;
    stream.flush().await?;
    Ok(())
}
