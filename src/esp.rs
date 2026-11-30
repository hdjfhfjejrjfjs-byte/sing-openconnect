use crate::compression::decompress_lzo1x;
use crate::error::{OpenConnectError, Result};
use aes::{Aes128, Aes256};
use cbc::{Decryptor, Encryptor};
use cipher::generic_array::GenericArray;
use cipher::{BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use hmac::{Hmac, Mac};
use md5::Md5;
use parking_lot::Mutex;
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha256;
use sing::PacketBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const ESP_FIXED_HEADER_SIZE: usize = 8 + 16;
pub const ESP_MAXIMUM_TRAILER_SIZE: usize = 15 + 2 + 16;
pub const ESP_IPV4_NEXT_HEADER: u8 = 4;
pub const ESP_LZO_NEXT_HEADER: u8 = 5;
pub const ESP_IPV6_NEXT_HEADER: u8 = 41;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspEncryption {
    Aes128Cbc,
    Aes256Cbc,
}

impl EspEncryption {
    pub fn parse(raw: &str) -> Result<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "aes-128-cbc" | "aes128" | "aes-128" | "encr_aes_cbc_128" => Ok(Self::Aes128Cbc),
            "aes-256-cbc" | "aes256" | "aes-256" | "encr_aes_cbc_256" => Ok(Self::Aes256Cbc),
            other => Err(OpenConnectError::Esp(format!(
                "unsupported ESP encryption: {other}"
            ))),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc => 16,
            Self::Aes256Cbc => 32,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Cbc => "AES-128-CBC",
            Self::Aes256Cbc => "AES-256-CBC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspAuthentication {
    HmacMd5_96,
    HmacSha1_96,
    HmacSha256_128,
}

impl EspAuthentication {
    pub fn parse(raw: &str) -> Result<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "md5" | "hmac-md5-96" | "hmac-md5" => Ok(Self::HmacMd5_96),
            "sha1" | "sha-1" | "hmac-sha1-96" | "hmac-sha1" => Ok(Self::HmacSha1_96),
            "sha256" | "sha-256" | "hmac-sha256-128" | "hmac-sha-256-128" => {
                Ok(Self::HmacSha256_128)
            }
            other => Err(OpenConnectError::Esp(format!(
                "unsupported ESP authentication: {other}"
            ))),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::HmacMd5_96 => 16,
            Self::HmacSha1_96 => 20,
            Self::HmacSha256_128 => 32,
        }
    }

    pub fn icv_len(self) -> usize {
        match self {
            Self::HmacMd5_96 | Self::HmacSha1_96 => 12,
            Self::HmacSha256_128 => 16,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HmacMd5_96 => "HMAC-MD5-96",
            Self::HmacSha1_96 => "HMAC-SHA1-96",
            Self::HmacSha256_128 => "HMAC-SHA256-128",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EspKeyMaterial {
    pub spi: u32,
    pub encryption_key: Vec<u8>,
    pub authentication_key: Vec<u8>,
}

impl Drop for EspKeyMaterial {
    fn drop(&mut self) {
        self.encryption_key.zeroize();
        self.authentication_key.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct EspKeySetConfig {
    pub encryption: EspEncryption,
    pub authentication: EspAuthentication,
    pub outbound: EspKeyMaterial,
    pub inbound: EspKeyMaterial,
    pub disable_replay_protection: bool,
}

/// Exact OpenConnect `esp-seqno.c` 64-packet sliding anti-replay window (`missing` bitmask).
#[derive(Debug, Clone, Default)]
pub struct EspReplayWindow {
    pub next_sequence: u64,
    missing: u64,
}

impl EspReplayWindow {
    pub fn accept(&mut self, seq: u32) -> bool {
        let seq64 = u64::from(seq);
        if seq64 >= self.next_sequence {
            let delta = seq64 - self.next_sequence;
            if delta >= 64 {
                self.missing = !1u64;
            } else {
                self.missing = (self.missing << (delta + 1)) | ((1u64 << delta) - 1);
            }
            self.next_sequence = seq64 + 1;
            true
        } else {
            let age = self.next_sequence - 1 - seq64;
            if age >= 64 {
                return false;
            }
            let mask = 1u64 << age;
            if (self.missing & mask) == 0 {
                return false;
            }
            self.missing &= !mask;
            true
        }
    }
}

struct EspSa {
    encryption: EspEncryption,
    authentication: EspAuthentication,
    spi: u32,
    enc_key: Vec<u8>,
    auth_key: Vec<u8>,
    sequence: u64,
    replay: EspReplayWindow,
    iv: [u8; 16],
}

impl Drop for EspSa {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.auth_key.zeroize();
        self.iv.zeroize();
    }
}

impl EspSa {
    fn new(
        encryption: EspEncryption,
        authentication: EspAuthentication,
        material: EspKeyMaterial,
        outbound: bool,
    ) -> Result<Self> {
        if material.spi == 0 {
            return Err(OpenConnectError::Esp("ESP SPI cannot be zero".to_string()));
        }
        if material.encryption_key.len() != encryption.key_len() {
            return Err(OpenConnectError::Esp(format!(
                "invalid ESP encryption key len: {} != {}",
                material.encryption_key.len(),
                encryption.key_len()
            )));
        }
        if material.authentication_key.len() != authentication.key_len() {
            return Err(OpenConnectError::Esp(format!(
                "invalid ESP auth key len: {} != {}",
                material.authentication_key.len(),
                authentication.key_len()
            )));
        }
        let mut iv = [0u8; 16];
        if outbound {
            rand::thread_rng().fill_bytes(&mut iv);
        }
        Ok(Self {
            encryption,
            authentication,
            spi: material.spi,
            enc_key: material.encryption_key.clone(),
            auth_key: material.authentication_key.clone(),
            sequence: 0,
            replay: EspReplayWindow::default(),
            iv,
        })
    }

    fn compute_full_hmac(&self, data: &[u8]) -> Vec<u8> {
        match self.authentication {
            EspAuthentication::HmacMd5_96 => {
                let mut mac = <Hmac<Md5> as Mac>::new_from_slice(&self.auth_key).expect("MD5 key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            EspAuthentication::HmacSha1_96 => {
                let mut mac =
                    <Hmac<Sha1> as Mac>::new_from_slice(&self.auth_key).expect("SHA1 key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            EspAuthentication::HmacSha256_128 => {
                let mut mac =
                    <Hmac<Sha256> as Mac>::new_from_slice(&self.auth_key).expect("SHA256 key");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }

    fn cbc_encrypt_in_place(&self, iv: &[u8; 16], blocks: &mut [u8]) {
        match self.encryption {
            EspEncryption::Aes128Cbc => {
                let mut enc = Encryptor::<Aes128>::new_from_slices(&self.enc_key, iv).unwrap();
                for chunk in blocks.chunks_exact_mut(16) {
                    enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
                }
            }
            EspEncryption::Aes256Cbc => {
                let mut enc = Encryptor::<Aes256>::new_from_slices(&self.enc_key, iv).unwrap();
                for chunk in blocks.chunks_exact_mut(16) {
                    enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
                }
            }
        }
    }

    fn ecb_encrypt_block(&self, block: &mut [u8; 16]) {
        let ga = GenericArray::from_mut_slice(block);
        match self.encryption {
            EspEncryption::Aes128Cbc => {
                Aes128::new(GenericArray::from_slice(&self.enc_key)).encrypt_block(ga);
            }
            EspEncryption::Aes256Cbc => {
                Aes256::new(GenericArray::from_slice(&self.enc_key)).encrypt_block(ga);
            }
        }
    }

    fn cbc_decrypt_in_place(&self, iv: &[u8], blocks: &mut [u8]) {
        match self.encryption {
            EspEncryption::Aes128Cbc => {
                let mut dec = Decryptor::<Aes128>::new_from_slices(&self.enc_key, iv).unwrap();
                for chunk in blocks.chunks_exact_mut(16) {
                    dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
                }
            }
            EspEncryption::Aes256Cbc => {
                let mut dec = Decryptor::<Aes256>::new_from_slices(&self.enc_key, iv).unwrap();
                for chunk in blocks.chunks_exact_mut(16) {
                    dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
                }
            }
        }
    }
}

struct EspInboundState {
    current: EspSa,
    previous: Option<EspSa>,
    previous_limit: u64,
    disable_replay: bool,
}

pub struct EspKeySet {
    outbound: Mutex<Option<EspSa>>,
    inbound: Mutex<Option<EspInboundState>>,
}

impl EspKeySet {
    pub fn new(config: EspKeySetConfig) -> Result<Self> {
        let out_sa = EspSa::new(config.encryption, config.authentication, config.outbound, true)?;
        let in_sa = EspSa::new(config.encryption, config.authentication, config.inbound, false)?;
        Ok(Self {
            outbound: Mutex::new(Some(out_sa)),
            inbound: Mutex::new(Some(EspInboundState {
                current: in_sa,
                previous: None,
                previous_limit: 0,
                disable_replay: config.disable_replay_protection,
            })),
        })
    }

    pub fn install(&self, config: EspKeySetConfig) -> Result<()> {
        let new_out = EspSa::new(config.encryption, config.authentication, config.outbound, true)?;
        let new_in = EspSa::new(config.encryption, config.authentication, config.inbound, false)?;
        let mut out_guard = self.outbound.lock();
        let mut in_guard = self.inbound.lock();
        if out_guard.is_none() || in_guard.is_none() {
            return Err(OpenConnectError::Esp("ESP keys are destroyed".to_string()));
        }
        *out_guard = Some(new_out);
        if let Some(in_state) = in_guard.as_mut() {
            let prev_limit = in_state.current.replay.next_sequence + 32;
            let old_cur = std::mem::replace(&mut in_state.current, new_in);
            in_state.previous = Some(old_cur);
            in_state.previous_limit = prev_limit;
            in_state.disable_replay = config.disable_replay_protection;
        }
        Ok(())
    }

    pub fn seal(&self, payload: &[u8], mut next_header: u8) -> Result<Vec<u8>> {
        let mut pkt = PacketBuf::from_slice_with_headroom(
            ESP_FIXED_HEADER_SIZE,
            payload,
            ESP_MAXIMUM_TRAILER_SIZE,
        );
        self.seal_packet_buf(&mut pkt, next_header)?;
        next_header.zeroize();
        Ok(pkt.bytes().to_vec())
    }

    pub fn seal_packet_buf(&self, pkt: &mut PacketBuf, mut next_header: u8) -> Result<()> {
        let mut guard = self.outbound.lock();
        let sa = guard
            .as_mut()
            .ok_or_else(|| OpenConnectError::Esp("ESP keys are destroyed".to_string()))?;

        let payload_len = pkt.len();
        if next_header == 0 {
            if payload_len == 0 {
                return Err(OpenConnectError::Esp("empty ESP payload".to_string()));
            }
            next_header = match pkt.bytes()[0] >> 4 {
                4 => ESP_IPV4_NEXT_HEADER,
                6 => ESP_IPV6_NEXT_HEADER,
                _ => {
                    return Err(OpenConnectError::Esp(
                        "unknown inner IP version".to_string(),
                    ));
                }
            };
        }
        if !matches!(
            next_header,
            ESP_IPV4_NEXT_HEADER | ESP_IPV6_NEXT_HEADER | ESP_LZO_NEXT_HEADER
        ) {
            return Err(OpenConnectError::Esp(format!(
                "unsupported ESP next_header: {next_header}"
            )));
        }
        if sa.sequence > u64::from(u32::MAX) {
            return Err(OpenConnectError::Esp("ESP sequence exhausted".to_string()));
        }

        let icv_len = sa.authentication.icv_len();
        let pad_len = 15 - ((payload_len + 1) % 16);
        let ciphertext_len = payload_len + pad_len + 2;
        let trailer_total = pad_len + 2 + icv_len;

        pkt.ensure_headroom(ESP_FIXED_HEADER_SIZE, trailer_total);
        if pkt.free_len() < trailer_total {
            let reclaim = (trailer_total - pkt.free_len()).min(pkt.rear_reserved());
            pkt.over_cap(reclaim);
        }

        let hdr = pkt.extend_header(ESP_FIXED_HEADER_SIZE);
        hdr[0..4].copy_from_slice(&sa.spi.to_be_bytes());
        hdr[4..8].copy_from_slice(&(sa.sequence as u32).to_be_bytes());
        sa.sequence += 1;
        hdr[8..24].copy_from_slice(&sa.iv);

        let trailer = pkt.extend(pad_len + 2);
        for (i, slot) in trailer[..pad_len].iter_mut().enumerate() {
            *slot = (i + 1) as u8;
        }
        trailer[pad_len] = pad_len as u8;
        trailer[pad_len + 1] = next_header;

        let iv_copy = sa.iv;
        {
            let full = pkt.bytes_mut();
            sa.cbc_encrypt_in_place(&iv_copy, &mut full[ESP_FIXED_HEADER_SIZE..ESP_FIXED_HEADER_SIZE + ciphertext_len]);
        }

        let full_hmac = sa.compute_full_hmac(&pkt.bytes()[..ESP_FIXED_HEADER_SIZE + ciphertext_len]);
        pkt.extend(icv_len).copy_from_slice(&full_hmac[..icv_len]);

        // OpenConnect `openssl-esp.c`: next explicit IV = AES_ECB(key, full_hmac[end-16..] ^ last_ciphertext_block)
        let mut next_iv = [0u8; 16];
        let chain_hmac = &full_hmac[full_hmac.len() - 16..];
        let ctext_end = ESP_FIXED_HEADER_SIZE + ciphertext_len;
        let last_ctext = &pkt.bytes()[ctext_end - 16..ctext_end];
        for i in 0..16 {
            next_iv[i] = chain_hmac[i] ^ last_ctext[i];
        }
        sa.ecb_encrypt_block(&mut next_iv);
        sa.iv = next_iv;
        Ok(())
    }

    pub fn open(&self, datagram: &[u8]) -> Result<(u8, Vec<u8>)> {
        let mut guard = self.inbound.lock();
        let state = guard
            .as_mut()
            .ok_or_else(|| OpenConnectError::Esp("ESP keys are destroyed".to_string()))?;

        if datagram.len() < 8 {
            return Err(OpenConnectError::Esp("ESP datagram too short".to_string()));
        }
        let spi = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        let seq = u32::from_be_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
        let disable_replay = state.disable_replay;

        let sa: &mut EspSa = if spi == state.current.spi {
            &mut state.current
        } else {
            let cur_next = state.current.replay.next_sequence;
            let prev_limit = state.previous_limit;
            match state.previous.as_mut() {
                Some(prev)
                    if spi == prev.spi && u64::from(seq) + cur_next < prev_limit =>
                {
                    prev
                }
                _ => {
                    return Err(OpenConnectError::Esp("ESP unknown SPI".to_string()));
                }
            }
        };

        let icv_len = sa.authentication.icv_len();
        if datagram.len() < ESP_FIXED_HEADER_SIZE + 16 + icv_len {
            return Err(OpenConnectError::Esp("ESP datagram shorter than min".to_string()));
        }
        let ctext_len = datagram.len() - ESP_FIXED_HEADER_SIZE - icv_len;
        if !ctext_len.is_multiple_of(16) {
            return Err(OpenConnectError::Esp(
                "ESP ciphertext not AES block aligned".to_string(),
            ));
        }

        let full_hmac = sa.compute_full_hmac(&datagram[..datagram.len() - icv_len]);
        if full_hmac[..icv_len]
            .ct_eq(&datagram[datagram.len() - icv_len..])
            .unwrap_u8()
            != 1
        {
            return Err(OpenConnectError::Esp("ESP authentication failed".to_string()));
        }

        let replay_ok = sa.replay.accept(seq);
        if !replay_ok && !disable_replay {
            return Err(OpenConnectError::Esp("ESP replay rejected".to_string()));
        }

        let mut ptext =
            datagram[ESP_FIXED_HEADER_SIZE..ESP_FIXED_HEADER_SIZE + ctext_len].to_vec();
        sa.cbc_decrypt_in_place(&datagram[8..24], &mut ptext);

        let pad_len = ptext[ptext.len() - 2] as usize;
        let next_header = ptext[ptext.len() - 1];
        if ptext.len() <= pad_len + 2 {
            ptext.zeroize();
            return Err(OpenConnectError::Esp("invalid ESP pad length".to_string()));
        }
        let payload_len = ptext.len() - pad_len - 2;
        for i in 0..pad_len {
            if ptext[payload_len + i] != (i + 1) as u8 {
                ptext.zeroize();
                return Err(OpenConnectError::Esp("invalid ESP pad bytes".to_string()));
            }
        }
        if !matches!(
            next_header,
            ESP_IPV4_NEXT_HEADER | ESP_IPV6_NEXT_HEADER | ESP_LZO_NEXT_HEADER
        ) {
            ptext.zeroize();
            return Err(OpenConnectError::Esp(format!(
                "invalid ESP next_header: {next_header}"
            )));
        }
        ptext.truncate(payload_len);
        if next_header == ESP_LZO_NEXT_HEADER {
            let decompressed = decompress_lzo1x(&ptext, 65536)?;
            return Ok((next_header, decompressed));
        }
        Ok((next_header, ptext))
    }

    pub fn destroy(&self) {
        *self.outbound.lock() = None;
        *self.inbound.lock() = None;
    }
}

/// Builds a GlobalProtect Ping-over-ESP probe IPv4 ICMP Echo Request packet
/// (`magic = b"monitor\x00\x00pan ha "`).
pub fn build_gp_esp_probe_packet(
    client_ipv4: std::net::Ipv4Addr,
    magic_destination: std::net::Ipv4Addr,
    identifier: u16,
    sequence: u16,
) -> Vec<u8> {
    const GP_PROBE_MAGIC: &[u8; 16] = b"monitor\x00\x00pan ha ";
    let mut pkt = vec![0u8; 20 + 8 + 32];
    let pkt_len = pkt.len() as u16;
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&pkt_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&identifier.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&client_ipv4.octets());
    pkt[16..20].copy_from_slice(&magic_destination.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20] = 8; // Echo Request
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&identifier.to_be_bytes());
    pkt[26..28].copy_from_slice(&sequence.to_be_bytes());
    pkt[28..44].copy_from_slice(GP_PROBE_MAGIC);
    let icmp_csum = ipv4_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

pub fn is_gp_esp_probe_reply(
    packet: &[u8],
    magic_source: std::net::Ipv4Addr,
) -> bool {
    if packet.len() < 28 || (packet[0] >> 4) != 4 || packet[9] != 1 {
        return false;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if packet.len() < ihl + 8 {
        return false;
    }
    let src = std::net::Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    src == magic_source && packet[ihl] == 0 && packet[ihl + 1] == 0
}

pub fn ipv4_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [rem] = chunks.remainder() {
        sum += u32::from(*rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
