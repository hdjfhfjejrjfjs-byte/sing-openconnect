use crate::error::{OpenConnectError, Result};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{AeadInPlace, KeyInit as AeadKeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use cbc::{Decryptor, Encryptor};
use chacha20poly1305::ChaCha20Poly1305;
use cipher::generic_array::GenericArray;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use md5::Md5;
use p256::elliptic_curve::sec1::ToEncodedPoint as P256ToEncodedPoint;
use rand::RngCore;
use sha1::Sha1;
use sha2::{Sha256, Sha384};
use sing::{ArcPacketConn, CancelToken, PacketBuf, Socksaddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const DTLS_VERSION_CISCO_0_9: u16 = 0x0100;
pub const DTLS_VERSION_1_0: u16 = 0xfeff;
pub const DTLS_VERSION_1_2: u16 = 0xfefd;

pub const DTLS_CONTENT_CCS: u8 = 20;
pub const DTLS_CONTENT_ALERT: u8 = 21;
pub const DTLS_CONTENT_HANDSHAKE: u8 = 22;
pub const DTLS_CONTENT_APP_DATA: u8 = 23;

const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_HELLO_VERIFY_REQUEST: u8 = 3;
const HANDSHAKE_CERTIFICATE: u8 = 11;
const HANDSHAKE_SERVER_KEY_EXCHANGE: u8 = 12;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 14;
const HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 16;
const HANDSHAKE_FINISHED: u8 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsCipherSuite {
    // PSK suites (PSK-NEGOTIATE)
    PskAes128GcmSha256,      // 0x00a8
    PskAes256GcmSha384,      // 0x00a9
    PskChaCha20Poly1305,     // 0xccab
    // Standard / Cisco hybrid suites
    EcdheRsaAes128GcmSha256,       // 0xc02f
    EcdheEcdsaAes128GcmSha256,     // 0xc02b
    EcdheRsaAes256GcmSha384,       // 0xc030
    EcdheEcdsaAes256GcmSha384,     // 0xc02c
    EcdheRsaChaCha20Poly1305,      // 0xcca8
    EcdheEcdsaChaCha20Poly1305,    // 0xcca9
    RsaAes128GcmSha256,            // 0x009c
    RsaAes256GcmSha384,            // 0x009d
    Aes128CbcSha,                  // 0x002f (DHE: 0x0033)
    DheRsaAes128CbcSha,            // 0x0033
    Aes256CbcSha,                  // 0x0035 (DHE: 0x0039)
    DheRsaAes256CbcSha,            // 0x0039
    DesCbc3Sha,                    // 0x000a
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrfHash {
    Tls10Md5Sha1,
    Sha256,
    Sha384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordProtection {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128CbcSha1,
    Aes256CbcSha1,
    Des3CbcSha1,
}

impl DtlsCipherSuite {
    pub fn id(self) -> u16 {
        match self {
            Self::PskAes128GcmSha256 => 0x00a8,
            Self::PskAes256GcmSha384 => 0x00a9,
            Self::PskChaCha20Poly1305 => 0xccab,
            Self::EcdheRsaAes128GcmSha256 => 0xc02f,
            Self::EcdheEcdsaAes128GcmSha256 => 0xc02b,
            Self::EcdheRsaAes256GcmSha384 => 0xc030,
            Self::EcdheEcdsaAes256GcmSha384 => 0xc02c,
            Self::EcdheRsaChaCha20Poly1305 => 0xcca8,
            Self::EcdheEcdsaChaCha20Poly1305 => 0xcca9,
            Self::RsaAes128GcmSha256 => 0x009c,
            Self::RsaAes256GcmSha384 => 0x009d,
            Self::Aes128CbcSha => 0x002f,
            Self::DheRsaAes128CbcSha => 0x0033,
            Self::Aes256CbcSha => 0x0035,
            Self::DheRsaAes256CbcSha => 0x0039,
            Self::DesCbc3Sha => 0x000a,
        }
    }

    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x00a8 => Some(Self::PskAes128GcmSha256),
            0x00a9 => Some(Self::PskAes256GcmSha384),
            0xccab => Some(Self::PskChaCha20Poly1305),
            0xc02f => Some(Self::EcdheRsaAes128GcmSha256),
            0xc02b => Some(Self::EcdheEcdsaAes128GcmSha256),
            0xc030 => Some(Self::EcdheRsaAes256GcmSha384),
            0xc02c => Some(Self::EcdheEcdsaAes256GcmSha384),
            0xcca8 => Some(Self::EcdheRsaChaCha20Poly1305),
            0xcca9 => Some(Self::EcdheEcdsaChaCha20Poly1305),
            0x009c => Some(Self::RsaAes128GcmSha256),
            0x009d => Some(Self::RsaAes256GcmSha384),
            0x002f => Some(Self::Aes128CbcSha),
            0x0033 => Some(Self::DheRsaAes128CbcSha),
            0x0035 => Some(Self::Aes256CbcSha),
            0x0039 => Some(Self::DheRsaAes256CbcSha),
            0x000a => Some(Self::DesCbc3Sha),
            _ => None,
        }
    }

    pub fn parse_cisco_name(name: &str, dtls12: bool) -> Result<(u16, Self)> {
        let trimmed = name.trim();
        match trimmed {
            "PSK-NEGOTIATE" => Ok((DTLS_VERSION_1_2, Self::PskAes128GcmSha256)),
            "ECDHE-RSA-AES128-GCM-SHA256" => Ok((DTLS_VERSION_1_2, Self::EcdheRsaAes128GcmSha256)),
            "ECDHE-ECDSA-AES128-GCM-SHA256" => {
                Ok((DTLS_VERSION_1_2, Self::EcdheEcdsaAes128GcmSha256))
            }
            "ECDHE-RSA-AES256-GCM-SHA384" => Ok((DTLS_VERSION_1_2, Self::EcdheRsaAes256GcmSha384)),
            "ECDHE-ECDSA-AES256-GCM-SHA384" => {
                Ok((DTLS_VERSION_1_2, Self::EcdheEcdsaAes256GcmSha384))
            }
            "AES128-GCM-SHA256" => Ok((DTLS_VERSION_1_2, Self::RsaAes128GcmSha256)),
            "AES256-GCM-SHA384" => Ok((DTLS_VERSION_1_2, Self::RsaAes256GcmSha384)),
            "AES128-SHA" => Ok((
                if dtls12 { DTLS_VERSION_1_2 } else { DTLS_VERSION_CISCO_0_9 },
                Self::Aes128CbcSha,
            )),
            "DHE-RSA-AES128-SHA" => Ok((
                if dtls12 { DTLS_VERSION_1_2 } else { DTLS_VERSION_CISCO_0_9 },
                Self::DheRsaAes128CbcSha,
            )),
            "AES256-SHA" => Ok((
                if dtls12 { DTLS_VERSION_1_2 } else { DTLS_VERSION_CISCO_0_9 },
                Self::Aes256CbcSha,
            )),
            "DHE-RSA-AES256-SHA" => Ok((
                if dtls12 { DTLS_VERSION_1_2 } else { DTLS_VERSION_CISCO_0_9 },
                Self::DheRsaAes256CbcSha,
            )),
            "DES-CBC3-SHA" => Ok((
                if dtls12 { DTLS_VERSION_1_2 } else { DTLS_VERSION_CISCO_0_9 },
                Self::DesCbc3Sha,
            )),
            other => Err(OpenConnectError::Dtls(format!(
                "unsupported DTLS cipher suite: {other}"
            ))),
        }
    }

    fn prf(self, wire_version: u16) -> PrfHash {
        if wire_version != DTLS_VERSION_1_2 {
            return PrfHash::Tls10Md5Sha1;
        }
        match self {
            Self::PskAes256GcmSha384
            | Self::EcdheRsaAes256GcmSha384
            | Self::EcdheEcdsaAes256GcmSha384
            | Self::RsaAes256GcmSha384 => PrfHash::Sha384,
            _ => PrfHash::Sha256,
        }
    }

    fn protection(self) -> RecordProtection {
        match self {
            Self::PskAes128GcmSha256
            | Self::EcdheRsaAes128GcmSha256
            | Self::EcdheEcdsaAes128GcmSha256
            | Self::RsaAes128GcmSha256 => RecordProtection::Aes128Gcm,
            Self::PskAes256GcmSha384
            | Self::EcdheRsaAes256GcmSha384
            | Self::EcdheEcdsaAes256GcmSha384
            | Self::RsaAes256GcmSha384 => RecordProtection::Aes256Gcm,
            Self::PskChaCha20Poly1305
            | Self::EcdheRsaChaCha20Poly1305
            | Self::EcdheEcdsaChaCha20Poly1305 => RecordProtection::ChaCha20Poly1305,
            Self::Aes128CbcSha | Self::DheRsaAes128CbcSha => RecordProtection::Aes128CbcSha1,
            Self::Aes256CbcSha | Self::DheRsaAes256CbcSha => RecordProtection::Aes256CbcSha1,
            Self::DesCbc3Sha => RecordProtection::Des3CbcSha1,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PskAes128GcmSha256 => "PSK-AES128-GCM-SHA256",
            Self::PskAes256GcmSha384 => "PSK-AES256-GCM-SHA384",
            Self::PskChaCha20Poly1305 => "PSK-CHACHA20-POLY1305",
            Self::EcdheRsaAes128GcmSha256 => "ECDHE-RSA-AES128-GCM-SHA256",
            Self::EcdheEcdsaAes128GcmSha256 => "ECDHE-ECDSA-AES128-GCM-SHA256",
            Self::EcdheRsaAes256GcmSha384 => "ECDHE-RSA-AES256-GCM-SHA384",
            Self::EcdheEcdsaAes256GcmSha384 => "ECDHE-ECDSA-AES256-GCM-SHA384",
            Self::EcdheRsaChaCha20Poly1305 => "ECDHE-RSA-CHACHA20-POLY1305",
            Self::EcdheEcdsaChaCha20Poly1305 => "ECDHE-ECDSA-CHACHA20-POLY1305",
            Self::RsaAes128GcmSha256 => "AES128-GCM-SHA256",
            Self::RsaAes256GcmSha384 => "AES256-GCM-SHA384",
            Self::Aes128CbcSha => "AES128-SHA",
            Self::DheRsaAes128CbcSha => "DHE-RSA-AES128-SHA",
            Self::Aes256CbcSha => "AES256-SHA",
            Self::DheRsaAes256CbcSha => "DHE-RSA-AES256-SHA",
            Self::DesCbc3Sha => "DES-CBC3-SHA",
        }
    }
}

#[derive(Debug, Clone)]
pub enum DtlsHandshakeMode {
    /// Cisco DTLS 0.9 (`0x0100`) abbreviated resume with 32B SessionID + 48B MasterSecret.
    CiscoLegacy09 {
        session_id: [u8; 32],
        master_secret: [u8; 48],
        suite: DtlsCipherSuite,
    },
    /// Cisco DTLS 1.2 (`0xfefd`) `PSK-NEGOTIATE` using RFC 5705 `EXPORTER-openconnect-psk`.
    CiscoPsk12 {
        psk: [u8; 32],
        app_id: Vec<u8>,
    },
    /// Cisco DTLS 1.2 (`0xfefd`) injected abbreviated session resumption.
    CiscoResume12 {
        session_id: [u8; 32],
        master_secret: [u8; 48],
        suite: DtlsCipherSuite,
    },
    /// Standard Certificate ECDHE DTLS 1.2 (`0xfefd`) for Fortinet & F5.
    CertificateEcdhe12,
}

#[derive(Clone)]
struct DtlsKeys {
    client_mac: Vec<u8>,
    server_mac: Vec<u8>,
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_iv: Vec<u8>,
    server_iv: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DtlsRecord {
    pub content_type: u8,
    pub version: u16,
    pub epoch: u16,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

pub struct DtlsSession {
    socket: ArcPacketConn,
    remote: Socksaddr,
    wire_version: u16,
    suite: DtlsCipherSuite,
    keys: DtlsKeys,
    write_seq: AtomicU64,
    read_lock: tokio::sync::Mutex<Vec<Vec<u8>>>,
    write_lock: tokio::sync::Mutex<()>,
}

impl DtlsSession {
    pub fn cipher_suite(&self) -> DtlsCipherSuite {
        self.suite
    }

    pub fn wire_version(&self) -> u16 {
        self.wire_version
    }

    pub async fn connect(
        cancel: &CancelToken,
        socket: ArcPacketConn,
        remote: Socksaddr,
        mode: DtlsHandshakeMode,
    ) -> Result<Arc<Self>> {
        match mode {
            DtlsHandshakeMode::CiscoLegacy09 {
                session_id,
                master_secret,
                suite,
            } => {
                Self::connect_cisco_legacy_09(
                    cancel,
                    socket,
                    remote,
                    &session_id,
                    &master_secret,
                    suite,
                )
                .await
            }
            DtlsHandshakeMode::CiscoPsk12 { psk, app_id } => {
                Self::connect_dtls12_psk(cancel, socket, remote, &psk, &app_id).await
            }
            DtlsHandshakeMode::CiscoResume12 {
                session_id,
                master_secret,
                suite,
            } => {
                Self::connect_dtls12_resume(
                    cancel,
                    socket,
                    remote,
                    &session_id,
                    &master_secret,
                    suite,
                )
                .await
            }
            DtlsHandshakeMode::CertificateEcdhe12 => {
                Self::connect_dtls12_ecdhe(cancel, socket, remote).await
            }
        }
    }

    /// Generates the 48-byte `X-DTLS-Master-Secret` (`[ver_hi, ver_lo, 46 random bytes]`).
    pub fn generate_master_secret(dtls12: bool) -> [u8; 48] {
        let mut ms = [0u8; 48];
        let ver = if dtls12 {
            DTLS_VERSION_1_2
        } else {
            DTLS_VERSION_CISCO_0_9
        };
        ms[0..2].copy_from_slice(&ver.to_be_bytes());
        rand::thread_rng().fill_bytes(&mut ms[2..]);
        ms
    }

    pub async fn send_app_data(&self, plaintext: &[u8]) -> Result<()> {
        let seq = self.write_seq.fetch_add(1, Ordering::AcqRel);
        let record = encrypt_dtls_record(
            DTLS_CONTENT_APP_DATA,
            self.wire_version,
            1,
            seq,
            plaintext,
            self.suite.protection(),
            &self.keys.client_key,
            &self.keys.client_mac,
            &self.keys.client_iv,
        )?;
        let _guard = self.write_lock.lock().await;
        self.socket
            .write_packet(PacketBuf::from(record), &self.remote)
            .await?;
        Ok(())
    }

    pub async fn recv_app_data(&self, cancel: &CancelToken) -> Result<Vec<u8>> {
        let mut pending = self.read_lock.lock().await;
        loop {
            if !pending.is_empty() {
                return Ok(pending.remove(0));
            }
            let mut buf = PacketBuf::with_size(65535);
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(OpenConnectError::SessionClosed("DTLS cancelled".to_string()));
                }
                res = self.socket.read_packet(&mut buf) => {
                    let _ = res?;
                }
            }
            let records = parse_dtls_records(buf.bytes())?;
            for rec in records {
                if rec.epoch != 1 || rec.content_type != DTLS_CONTENT_APP_DATA {
                    continue;
                }
                if let Ok(pt) = decrypt_dtls_record(
                    &rec,
                    self.suite.protection(),
                    &self.keys.server_key,
                    &self.keys.server_mac,
                    &self.keys.server_iv,
                ) {
                    pending.push(pt);
                }
            }
        }
    }

    async fn connect_cisco_legacy_09(
        cancel: &CancelToken,
        socket: ArcPacketConn,
        remote: Socksaddr,
        session_id: &[u8; 32],
        master_secret: &[u8; 48],
        suite: DtlsCipherSuite,
    ) -> Result<Arc<Self>> {
        let mut client_random = [0u8; 32];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        client_random[..4].copy_from_slice(&now.to_be_bytes());
        rand::thread_rng().fill_bytes(&mut client_random[4..]);

        let (ch0_pkt, _) = build_client_hello_record(
            DTLS_VERSION_CISCO_0_9,
            &client_random,
            session_id,
            &[],
            &[suite.id()],
            &[],
            0,
            0,
        );

        let mut cookie = Vec::new();
        let mut initial_server_records = Vec::new();
        let mut retry_ms = 250u64;
        for _ in 0..6 {
            socket
                .write_packet(PacketBuf::from(ch0_pkt.clone()), &remote)
                .await?;
            let mut rbuf = PacketBuf::with_size(65535);
            let recv_res = tokio::select! {
                _ = cancel.cancelled() => return Err(OpenConnectError::Dtls("cancelled".to_string())),
                r = tokio::time::timeout(Duration::from_millis(retry_ms), socket.read_packet(&mut rbuf)) => r,
            };
            let Ok(Ok(_)) = recv_res else {
                retry_ms = (retry_ms * 2).min(2000);
                continue;
            };
            let recs = parse_dtls_records(rbuf.bytes())?;
            let mut got_response = false;
            for r in &recs {
                if r.content_type == DTLS_CONTENT_HANDSHAKE && r.epoch == 0 {
                    let (msg_type, _seq, body) = parse_handshake_msg(&r.payload)?;
                    if msg_type == HANDSHAKE_HELLO_VERIFY_REQUEST {
                        cookie = parse_hello_verify_cookie(&body, DTLS_VERSION_CISCO_0_9)?;
                        got_response = true;
                        break;
                    } else if msg_type == HANDSHAKE_SERVER_HELLO {
                        initial_server_records = recs.clone();
                        got_response = true;
                        break;
                    }
                }
            }
            if got_response {
                break;
            }
        }

        let sh_seq = if initial_server_records.is_empty() {
            1u16
        } else {
            0u16
        };
        let mut next_rec_seq = if initial_server_records.is_empty() {
            1u64
        } else {
            0u64
        };
        let (ch_pkt, ch_body) = build_client_hello_record(
            DTLS_VERSION_CISCO_0_9,
            &client_random,
            session_id,
            &cookie,
            &[suite.id()],
            &[],
            next_rec_seq,
            sh_seq,
        );
        if initial_server_records.is_empty() {
            next_rec_seq += 1;
            socket.write_packet(PacketBuf::from(ch_pkt), &remote).await?;
        }

        let mut sh_body = Vec::new();
        let mut keys_opt: Option<DtlsKeys> = None;
        let mut ccs_seen = false;
        let mut server_fin_verify = Vec::new();

        let mut batches = Vec::new();
        if !initial_server_records.is_empty() {
            batches.push(initial_server_records);
        }

        for _ in 0..8 {
            if batches.is_empty() {
                let mut rbuf = PacketBuf::with_size(65535);
                let r = tokio::time::timeout(Duration::from_secs(2), socket.read_packet(&mut rbuf))
                    .await
                    .map_err(|_| OpenConnectError::Dtls("DTLS 0.9 server flight timeout".to_string()))??;
                let _ = r;
                batches.push(parse_dtls_records(rbuf.bytes())?);
            }
            for recs in batches.drain(..) {
                for rec in recs {
                    match (rec.content_type, rec.epoch) {
                        (DTLS_CONTENT_HANDSHAKE, 0) => {
                            let (mtype, _mseq, body) = parse_handshake_msg(&rec.payload)?;
                            if mtype == HANDSHAKE_SERVER_HELLO {
                                let (srand, sel_cipher, sid) =
                                    parse_server_hello(&body, DTLS_VERSION_CISCO_0_9)?;
                                if sid.as_slice() != session_id || sel_cipher != suite.id() {
                                    return Err(OpenConnectError::Dtls(
                                        "DTLS 0.9 ServerHello rejected session/cipher".to_string(),
                                    ));
                                }
                                sh_body = body;
                                keys_opt = Some(derive_dtls_keys(
                                    PrfHash::Tls10Md5Sha1,
                                    suite.protection(),
                                    master_secret,
                                    &client_random,
                                    &srand,
                                ));
                            }
                        }
                        (DTLS_CONTENT_CCS, 0) => {
                            let expected_ccs =
                                [1u8, ((sh_seq + 1) >> 8) as u8, (sh_seq + 1) as u8];
                            if rec.payload != expected_ccs {
                                return Err(OpenConnectError::Dtls(
                                    "invalid Cisco DTLS 0.9 3-byte CCS".to_string(),
                                ));
                            }
                            ccs_seen = true;
                        }
                        (DTLS_CONTENT_HANDSHAKE, 1) => {
                            let keys = keys_opt.as_ref().ok_or_else(|| {
                                OpenConnectError::Dtls("DTLS 0.9 Finished before keys".to_string())
                            })?;
                            let pt = decrypt_dtls_record(
                                &rec,
                                suite.protection(),
                                &keys.server_key,
                                &keys.server_mac,
                                &keys.server_iv,
                            )?;
                            let (mtype, _mseq, body) = parse_handshake_msg(&pt)?;
                            if mtype != HANDSHAKE_FINISHED || body.len() != 12 {
                                return Err(OpenConnectError::Dtls(
                                    "invalid Cisco DTLS 0.9 Finished".to_string(),
                                ));
                            }
                            // Cisco DTLS 0.9 hashes BODY-ONLY (`ch_body || sh_body`)!
                            let mut transcript = Vec::with_capacity(ch_body.len() + sh_body.len());
                            transcript.extend_from_slice(&ch_body);
                            transcript.extend_from_slice(&sh_body);
                            let expected = compute_finished_verify_data(
                                PrfHash::Tls10Md5Sha1,
                                master_secret,
                                b"server finished",
                                &transcript,
                            );
                            if body.ct_eq(&expected).unwrap_u8() != 1 {
                                return Err(OpenConnectError::Dtls(
                                    "Cisco DTLS 0.9 server Finished mismatch".to_string(),
                                ));
                            }
                            server_fin_verify = body;
                        }
                        _ => {}
                    }
                }
            }
            if keys_opt.is_some() && ccs_seen && server_fin_verify.len() == 12 {
                break;
            }
        }

        let keys = keys_opt.ok_or_else(|| {
            OpenConnectError::Dtls("Cisco DTLS 0.9 handshake incomplete".to_string())
        })?;
        let mut client_transcript =
            Vec::with_capacity(ch_body.len() + sh_body.len() + server_fin_verify.len());
        client_transcript.extend_from_slice(&ch_body);
        client_transcript.extend_from_slice(&sh_body);
        client_transcript.extend_from_slice(&server_fin_verify);
        let client_verify = compute_finished_verify_data(
            PrfHash::Tls10Md5Sha1,
            master_secret,
            b"client finished",
            &client_transcript,
        );

        let ccs_record = marshal_plaintext_record(
            DTLS_CONTENT_CCS,
            DTLS_VERSION_CISCO_0_9,
            0,
            next_rec_seq,
            &[1u8, ((sh_seq + 1) >> 8) as u8, (sh_seq + 1) as u8],
        );
        let fin_msg = build_handshake_msg(HANDSHAKE_FINISHED, sh_seq + 2, &client_verify);
        let fin_record = encrypt_dtls_record(
            DTLS_CONTENT_HANDSHAKE,
            DTLS_VERSION_CISCO_0_9,
            1,
            0,
            &fin_msg,
            suite.protection(),
            &keys.client_key,
            &keys.client_mac,
            &keys.client_iv,
        )?;
        let mut flight = ccs_record;
        flight.extend_from_slice(&fin_record);
        socket.write_packet(PacketBuf::from(flight), &remote).await?;

        Ok(Arc::new(Self {
            socket,
            remote,
            wire_version: DTLS_VERSION_CISCO_0_9,
            suite,
            keys,
            write_seq: AtomicU64::new(1),
            read_lock: tokio::sync::Mutex::new(Vec::new()),
            write_lock: tokio::sync::Mutex::new(()),
        }))
    }

    async fn connect_dtls12_psk(
        cancel: &CancelToken,
        socket: ArcPacketConn,
        remote: Socksaddr,
        psk: &[u8; 32],
        app_id: &[u8],
    ) -> Result<Arc<Self>> {
        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let offered = [
            DtlsCipherSuite::PskAes128GcmSha256.id(),
            DtlsCipherSuite::PskAes256GcmSha384.id(),
            DtlsCipherSuite::PskChaCha20Poly1305.id(),
        ];

        let (cookie, mut next_rec_seq, mut msg_seq, initial_recs) =
            dtls12_exchange_hello_verify(
                cancel,
                &socket,
                &remote,
                &client_random,
                app_id,
                &offered,
                &[],
            )
            .await?;

        let (ch_pkt, ch_body) = build_client_hello_record(
            DTLS_VERSION_1_2,
            &client_random,
            app_id,
            &cookie,
            &offered,
            &[],
            next_rec_seq,
            msg_seq,
        );
        let ch_hs = build_handshake_msg(HANDSHAKE_CLIENT_HELLO, msg_seq, &ch_body);
        msg_seq += 1;
        if initial_recs.is_empty() {
            next_rec_seq += 1;
            socket.write_packet(PacketBuf::from(ch_pkt), &remote).await?;
        }

        let mut transcript = ch_hs;
        let mut server_random = [0u8; 32];
        let mut selected_suite = None;
        let mut shd_seen = false;
        let mut batches = Vec::new();
        if !initial_recs.is_empty() {
            batches.push(initial_recs);
        }

        while !shd_seen {
            if batches.is_empty() {
                let mut rbuf = PacketBuf::with_size(65535);
                tokio::time::timeout(Duration::from_secs(3), socket.read_packet(&mut rbuf))
                    .await
                    .map_err(|_| OpenConnectError::Dtls("DTLS 1.2 PSK timeout".to_string()))??;
                batches.push(parse_dtls_records(rbuf.bytes())?);
            }
            for recs in batches.drain(..) {
                for rec in recs {
                    if rec.content_type == DTLS_CONTENT_HANDSHAKE && rec.epoch == 0 {
                        let (mtype, _mseq, body) = parse_handshake_msg(&rec.payload)?;
                        if mtype == HANDSHAKE_HELLO_VERIFY_REQUEST {
                            continue;
                        }
                        transcript.extend_from_slice(&rec.payload);
                        match mtype {
                            HANDSHAKE_SERVER_HELLO => {
                                let (srand, cid, _) = parse_server_hello(&body, DTLS_VERSION_1_2)?;
                                server_random = srand;
                                selected_suite = DtlsCipherSuite::from_id(cid);
                            }
                            HANDSHAKE_SERVER_HELLO_DONE => {
                                shd_seen = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        let suite = selected_suite.ok_or_else(|| {
            OpenConnectError::Dtls("DTLS 1.2 PSK server selected unknown suite".to_string())
        })?;
        // RFC 4279 PSK premaster secret: `[uint16(N)=0x0020, 32 zero bytes, uint16(N)=0x0020, 32B PSK]`
        let mut pms = Vec::with_capacity(2 + psk.len() + 2 + psk.len());
        pms.extend_from_slice(&(psk.len() as u16).to_be_bytes());
        pms.resize(2 + psk.len(), 0);
        pms.extend_from_slice(&(psk.len() as u16).to_be_bytes());
        pms.extend_from_slice(psk);

        let prf = suite.prf(DTLS_VERSION_1_2);
        let mut seed_ms = Vec::with_capacity(64);
        seed_ms.extend_from_slice(&client_random);
        seed_ms.extend_from_slice(&server_random);
        let master_secret = tls_prf(prf, &pms, b"master secret", &seed_ms, 48);
        let keys = derive_dtls_keys(
            prf,
            suite.protection(),
            &master_secret,
            &client_random,
            &server_random,
        );

        // ClientKeyExchange: `[0x00, 0x03, 'p', 's', 'k']`
        let cke_body = [0x00u8, 0x03, b'p', b's', b'k'];
        let cke_hs = build_handshake_msg(HANDSHAKE_CLIENT_KEY_EXCHANGE, msg_seq, &cke_body);
        msg_seq += 1;
        transcript.extend_from_slice(&cke_hs);
        let cke_rec = marshal_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            DTLS_VERSION_1_2,
            0,
            next_rec_seq,
            &cke_hs,
        );
        next_rec_seq += 1;

        let ccs_rec =
            marshal_plaintext_record(DTLS_CONTENT_CCS, DTLS_VERSION_1_2, 0, next_rec_seq, &[1u8]);
        let client_verify =
            compute_finished_verify_data(prf, &master_secret, b"client finished", &transcript);
        let fin_hs = build_handshake_msg(HANDSHAKE_FINISHED, msg_seq, &client_verify);
        transcript.extend_from_slice(&fin_hs);
        let fin_rec = encrypt_dtls_record(
            DTLS_CONTENT_HANDSHAKE,
            DTLS_VERSION_1_2,
            1,
            0,
            &fin_hs,
            suite.protection(),
            &keys.client_key,
            &keys.client_mac,
            &keys.client_iv,
        )?;

        let mut flight = cke_rec;
        flight.extend_from_slice(&ccs_rec);
        flight.extend_from_slice(&fin_rec);
        socket.write_packet(PacketBuf::from(flight), &remote).await?;

        dtls12_wait_server_finished(&socket, suite, prf, &keys, &master_secret, &transcript)
            .await?;

        Ok(Arc::new(Self {
            socket,
            remote,
            wire_version: DTLS_VERSION_1_2,
            suite,
            keys,
            write_seq: AtomicU64::new(1),
            read_lock: tokio::sync::Mutex::new(Vec::new()),
            write_lock: tokio::sync::Mutex::new(()),
        }))
    }

    async fn connect_dtls12_resume(
        cancel: &CancelToken,
        socket: ArcPacketConn,
        remote: Socksaddr,
        session_id: &[u8; 32],
        master_secret: &[u8; 48],
        suite: DtlsCipherSuite,
    ) -> Result<Arc<Self>> {
        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let offered = [suite.id()];

        let (cookie, mut next_rec_seq, msg_seq, initial_recs) = dtls12_exchange_hello_verify(
            cancel,
            &socket,
            &remote,
            &client_random,
            session_id,
            &offered,
            &[],
        )
        .await?;

        let (ch_pkt, ch_body) = build_client_hello_record(
            DTLS_VERSION_1_2,
            &client_random,
            session_id,
            &cookie,
            &offered,
            &[],
            next_rec_seq,
            msg_seq,
        );
        let ch_hs = build_handshake_msg(HANDSHAKE_CLIENT_HELLO, msg_seq, &ch_body);
        if initial_recs.is_empty() {
            next_rec_seq += 1;
            socket.write_packet(PacketBuf::from(ch_pkt), &remote).await?;
        }

        let prf = suite.prf(DTLS_VERSION_1_2);
        let mut transcript = ch_hs;
        let mut keys_opt: Option<DtlsKeys> = None;
        let mut fin_ok = false;
        let mut server_sh_seq = msg_seq;

        let mut batches = Vec::new();
        if !initial_recs.is_empty() {
            batches.push(initial_recs);
        }

        while !fin_ok {
            if batches.is_empty() {
                let mut rbuf = PacketBuf::with_size(65535);
                tokio::time::timeout(Duration::from_secs(3), socket.read_packet(&mut rbuf))
                    .await
                    .map_err(|_| OpenConnectError::Dtls("DTLS 1.2 resume timeout".to_string()))??;
                batches.push(parse_dtls_records(rbuf.bytes())?);
            }
            for recs in batches.drain(..) {
                for rec in recs {
                    match (rec.content_type, rec.epoch) {
                        (DTLS_CONTENT_HANDSHAKE, 0) => {
                            let (mtype, mseq, body) = parse_handshake_msg(&rec.payload)?;
                            if mtype == HANDSHAKE_SERVER_HELLO {
                                server_sh_seq = mseq;
                                let (srand, cid, sid) = parse_server_hello(&body, DTLS_VERSION_1_2)?;
                                if sid.as_slice() != session_id || cid != suite.id() {
                                    return Err(OpenConnectError::Dtls(
                                        "DTLS 1.2 resume ServerHello mismatch".to_string(),
                                    ));
                                }
                                transcript.extend_from_slice(&rec.payload);
                                keys_opt = Some(derive_dtls_keys(
                                    prf,
                                    suite.protection(),
                                    master_secret,
                                    &client_random,
                                    &srand,
                                ));
                            }
                        }
                        (DTLS_CONTENT_HANDSHAKE, 1) => {
                            let keys = keys_opt.as_ref().ok_or_else(|| {
                                OpenConnectError::Dtls("DTLS 1.2 Finished before SH".to_string())
                            })?;
                            let pt = decrypt_dtls_record(
                                &rec,
                                suite.protection(),
                                &keys.server_key,
                                &keys.server_mac,
                                &keys.server_iv,
                            )?;
                            let (mtype, _, body) = parse_handshake_msg(&pt)?;
                            if mtype != HANDSHAKE_FINISHED {
                                return Err(OpenConnectError::Dtls(
                                    "expected DTLS 1.2 Server Finished".to_string(),
                                ));
                            }
                            let expected = compute_finished_verify_data(
                                prf,
                                master_secret,
                                b"server finished",
                                &transcript,
                            );
                            if body.ct_eq(&expected).unwrap_u8() != 1 {
                                return Err(OpenConnectError::Dtls(
                                    "DTLS 1.2 resume Server Finished mismatch".to_string(),
                                ));
                            }
                            transcript.extend_from_slice(&pt);
                            fin_ok = true;
                        }
                        _ => {}
                    }
                }
            }
        }

        let keys = keys_opt.expect("keys");
        let client_verify =
            compute_finished_verify_data(prf, master_secret, b"client finished", &transcript);
        let ccs_rec =
            marshal_plaintext_record(DTLS_CONTENT_CCS, DTLS_VERSION_1_2, 0, next_rec_seq, &[1u8]);
        let fin_hs = build_handshake_msg(HANDSHAKE_FINISHED, server_sh_seq + 1, &client_verify);
        let fin_rec = encrypt_dtls_record(
            DTLS_CONTENT_HANDSHAKE,
            DTLS_VERSION_1_2,
            1,
            0,
            &fin_hs,
            suite.protection(),
            &keys.client_key,
            &keys.client_mac,
            &keys.client_iv,
        )?;
        let mut flight = ccs_rec;
        flight.extend_from_slice(&fin_rec);
        socket.write_packet(PacketBuf::from(flight), &remote).await?;

        Ok(Arc::new(Self {
            socket,
            remote,
            wire_version: DTLS_VERSION_1_2,
            suite,
            keys,
            write_seq: AtomicU64::new(1),
            read_lock: tokio::sync::Mutex::new(Vec::new()),
            write_lock: tokio::sync::Mutex::new(()),
        }))
    }

    async fn connect_dtls12_ecdhe(
        cancel: &CancelToken,
        socket: ArcPacketConn,
        remote: Socksaddr,
    ) -> Result<Arc<Self>> {
        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let offered = [
            DtlsCipherSuite::EcdheEcdsaAes128GcmSha256.id(),
            DtlsCipherSuite::EcdheRsaAes128GcmSha256.id(),
            DtlsCipherSuite::EcdheEcdsaAes256GcmSha384.id(),
            DtlsCipherSuite::EcdheRsaAes256GcmSha384.id(),
            DtlsCipherSuite::EcdheEcdsaChaCha20Poly1305.id(),
            DtlsCipherSuite::EcdheRsaChaCha20Poly1305.id(),
        ];
        // Supported Groups (X25519 = 0x001d, secp256r1 = 0x0017) + EC Point Formats + SigAlgs
        let exts = build_ecdhe_extensions();

        let (cookie, mut next_rec_seq, mut msg_seq, initial_recs) = dtls12_exchange_hello_verify(
            cancel,
            &socket,
            &remote,
            &client_random,
            &[],
            &offered,
            &exts,
        )
        .await?;

        let (ch_pkt, ch_body) = build_client_hello_record(
            DTLS_VERSION_1_2,
            &client_random,
            &[],
            &cookie,
            &offered,
            &exts,
            next_rec_seq,
            msg_seq,
        );
        let ch_hs = build_handshake_msg(HANDSHAKE_CLIENT_HELLO, msg_seq, &ch_body);
        msg_seq += 1;
        if initial_recs.is_empty() {
            next_rec_seq += 1;
            socket.write_packet(PacketBuf::from(ch_pkt), &remote).await?;
        }

        let mut transcript = ch_hs;
        let mut server_random = [0u8; 32];
        let mut selected_suite = None;
        let mut server_curve = 0u16;
        let mut server_ecdh_pub = Vec::new();
        let mut shd_seen = false;

        let mut batches = Vec::new();
        if !initial_recs.is_empty() {
            batches.push(initial_recs);
        }

        while !shd_seen {
            if batches.is_empty() {
                let mut rbuf = PacketBuf::with_size(65535);
                tokio::time::timeout(Duration::from_secs(3), socket.read_packet(&mut rbuf))
                    .await
                    .map_err(|_| OpenConnectError::Dtls("DTLS 1.2 ECDHE timeout".to_string()))??;
                batches.push(parse_dtls_records(rbuf.bytes())?);
            }
            for recs in batches.drain(..) {
                for rec in recs {
                    if rec.content_type == DTLS_CONTENT_HANDSHAKE && rec.epoch == 0 {
                        let (mtype, _, body) = parse_handshake_msg(&rec.payload)?;
                        if mtype == HANDSHAKE_HELLO_VERIFY_REQUEST {
                            continue;
                        }
                        transcript.extend_from_slice(&rec.payload);
                        match mtype {
                            HANDSHAKE_SERVER_HELLO => {
                                let (srand, cid, _) = parse_server_hello(&body, DTLS_VERSION_1_2)?;
                                server_random = srand;
                                selected_suite = DtlsCipherSuite::from_id(cid);
                            }
                            HANDSHAKE_CERTIFICATE => {}
                            HANDSHAKE_SERVER_KEY_EXCHANGE => {
                                if body.len() < 4 || body[0] != 3 {
                                    return Err(OpenConnectError::Dtls(
                                        "invalid ECDHE ServerKeyExchange".to_string(),
                                    ));
                                }
                                server_curve = u16::from_be_bytes([body[1], body[2]]);
                                let pub_len = body[3] as usize;
                                if body.len() < 4 + pub_len {
                                    return Err(OpenConnectError::Dtls(
                                        "truncated ECDHE public key".to_string(),
                                    ));
                                }
                                server_ecdh_pub = body[4..4 + pub_len].to_vec();
                            }
                            HANDSHAKE_SERVER_HELLO_DONE => {
                                shd_seen = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        let suite = selected_suite
            .ok_or_else(|| OpenConnectError::Dtls("unknown ECDHE cipher suite".to_string()))?;
        let (client_pub, pms) = compute_ecdhe_shared(server_curve, &server_ecdh_pub)?;

        let prf = suite.prf(DTLS_VERSION_1_2);
        let mut seed_ms = Vec::with_capacity(64);
        seed_ms.extend_from_slice(&client_random);
        seed_ms.extend_from_slice(&server_random);
        let master_secret = tls_prf(prf, &pms, b"master secret", &seed_ms, 48);
        let keys = derive_dtls_keys(
            prf,
            suite.protection(),
            &master_secret,
            &client_random,
            &server_random,
        );

        let mut cke_body = Vec::with_capacity(1 + client_pub.len());
        cke_body.push(client_pub.len() as u8);
        cke_body.extend_from_slice(&client_pub);
        let cke_hs = build_handshake_msg(HANDSHAKE_CLIENT_KEY_EXCHANGE, msg_seq, &cke_body);
        msg_seq += 1;
        transcript.extend_from_slice(&cke_hs);
        let cke_rec = marshal_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            DTLS_VERSION_1_2,
            0,
            next_rec_seq,
            &cke_hs,
        );
        next_rec_seq += 1;

        let ccs_rec =
            marshal_plaintext_record(DTLS_CONTENT_CCS, DTLS_VERSION_1_2, 0, next_rec_seq, &[1u8]);
        let client_verify =
            compute_finished_verify_data(prf, &master_secret, b"client finished", &transcript);
        let fin_hs = build_handshake_msg(HANDSHAKE_FINISHED, msg_seq, &client_verify);
        transcript.extend_from_slice(&fin_hs);
        let fin_rec = encrypt_dtls_record(
            DTLS_CONTENT_HANDSHAKE,
            DTLS_VERSION_1_2,
            1,
            0,
            &fin_hs,
            suite.protection(),
            &keys.client_key,
            &keys.client_mac,
            &keys.client_iv,
        )?;

        let mut flight = cke_rec;
        flight.extend_from_slice(&ccs_rec);
        flight.extend_from_slice(&fin_rec);
        socket.write_packet(PacketBuf::from(flight), &remote).await?;

        dtls12_wait_server_finished(&socket, suite, prf, &keys, &master_secret, &transcript)
            .await?;

        Ok(Arc::new(Self {
            socket,
            remote,
            wire_version: DTLS_VERSION_1_2,
            suite,
            keys,
            write_seq: AtomicU64::new(1),
            read_lock: tokio::sync::Mutex::new(Vec::new()),
            write_lock: tokio::sync::Mutex::new(()),
        }))
    }
}

/// Binary-search DTLS path-MTU discovery using CSTP DPD Request (`0x03`) / DPD Response (`0x04`).
pub async fn detect_anyconnect_dtls_mtu(
    cancel: &CancelToken,
    session: &DtlsSession,
    min_mtu: u16,
    target_mtu: u16,
) -> Result<u16> {
    if target_mtu == 0 || min_mtu >= target_mtu {
        return Ok(target_mtu.max(min_mtu));
    }
    let mut lo = min_mtu;
    let mut hi = target_mtu;
    let mut best = min_mtu;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let mut probe = vec![0u8; 1 + usize::from(mid)];
        probe[0] = 0x03; // CSTP DPD Request
        session.send_app_data(&probe).await?;
        let echoed = tokio::time::timeout(
            Duration::from_millis(400),
            session.recv_app_data(cancel),
        )
        .await;
        match echoed {
            Ok(Ok(pkt)) if !pkt.is_empty() && pkt[0] == 0x04 => {
                best = mid;
                if mid == u16::MAX {
                    break;
                }
                lo = mid + 1;
            }
            _ => {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
    }
    Ok(best)
}

async fn dtls12_exchange_hello_verify(
    cancel: &CancelToken,
    socket: &ArcPacketConn,
    remote: &Socksaddr,
    client_random: &[u8; 32],
    session_id: &[u8],
    ciphers: &[u16],
    exts: &[u8],
) -> Result<(Vec<u8>, u64, u16, Vec<DtlsRecord>)> {
    let (ch0, _) = build_client_hello_record(
        DTLS_VERSION_1_2,
        client_random,
        session_id,
        &[],
        ciphers,
        exts,
        0,
        0,
    );
    let mut retry_ms = 250u64;
    for _ in 0..5 {
        socket
            .write_packet(PacketBuf::from(ch0.clone()), remote)
            .await?;
        let mut rbuf = PacketBuf::with_size(65535);
        let res = tokio::select! {
            _ = cancel.cancelled() => return Err(OpenConnectError::Dtls("cancelled".to_string())),
            r = tokio::time::timeout(Duration::from_millis(retry_ms), socket.read_packet(&mut rbuf)) => r,
        };
        let Ok(Ok(_)) = res else {
            retry_ms = (retry_ms * 2).min(2000);
            continue;
        };
        let recs = parse_dtls_records(rbuf.bytes())?;
        for r in &recs {
            if r.content_type == DTLS_CONTENT_HANDSHAKE && r.epoch == 0 {
                let (mtype, _, body) = parse_handshake_msg(&r.payload)?;
                if mtype == HANDSHAKE_HELLO_VERIFY_REQUEST {
                    let cookie = parse_hello_verify_cookie(&body, DTLS_VERSION_1_2)?;
                    return Ok((cookie, 1, 1, Vec::new()));
                } else if mtype == HANDSHAKE_SERVER_HELLO {
                    return Ok((Vec::new(), 1, 0, recs));
                }
            }
        }
    }
    Err(OpenConnectError::Dtls(
        "DTLS 1.2 peer did not respond to ClientHello".to_string(),
    ))
}

async fn dtls12_wait_server_finished(
    socket: &ArcPacketConn,
    suite: DtlsCipherSuite,
    prf: PrfHash,
    keys: &DtlsKeys,
    master_secret: &[u8],
    transcript: &[u8],
) -> Result<()> {
    for _ in 0..8 {
        let mut rbuf = PacketBuf::with_size(65535);
        tokio::time::timeout(Duration::from_secs(3), socket.read_packet(&mut rbuf))
            .await
            .map_err(|_| OpenConnectError::Dtls("DTLS 1.2 Server Finished timeout".to_string()))??;
        let recs = parse_dtls_records(rbuf.bytes())?;
        for rec in recs {
            if rec.content_type == DTLS_CONTENT_HANDSHAKE && rec.epoch == 1 {
                let pt = decrypt_dtls_record(
                    &rec,
                    suite.protection(),
                    &keys.server_key,
                    &keys.server_mac,
                    &keys.server_iv,
                )?;
                let (mtype, _, body) = parse_handshake_msg(&pt)?;
                if mtype == HANDSHAKE_FINISHED {
                    let expected = compute_finished_verify_data(
                        prf,
                        master_secret,
                        b"server finished",
                        transcript,
                    );
                    if body.ct_eq(&expected).unwrap_u8() != 1 {
                        return Err(OpenConnectError::Dtls(
                            "DTLS 1.2 Server Finished verification failed".to_string(),
                        ));
                    }
                    return Ok(());
                }
            }
        }
    }
    Err(OpenConnectError::Dtls(
        "did not receive DTLS 1.2 Server Finished".to_string(),
    ))
}

fn build_ecdhe_extensions() -> Vec<u8> {
    let mut exts = Vec::new();
    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // ec_point_formats (0x000b): uncompressed (0)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
    ]);
    exts
}

fn compute_ecdhe_shared(curve: u16, peer_pub: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    match curve {
        0x001d => {
            if peer_pub.len() != 32 {
                return Err(OpenConnectError::Dtls(
                    "invalid X25519 ServerKeyExchange length".to_string(),
                ));
            }
            let mut peer_arr = [0u8; 32];
            peer_arr.copy_from_slice(peer_pub);
            let secret = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
            let my_pub = x25519_dalek::PublicKey::from(&secret);
            let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_arr));
            Ok((my_pub.as_bytes().to_vec(), shared.as_bytes().to_vec()))
        }
        0x0017 => {
            let peer_pk = p256::PublicKey::from_sec1_bytes(peer_pub)
                .map_err(|e| OpenConnectError::Dtls(format!("invalid P-256 server key: {e}")))?;
            let secret = p256::ecdh::EphemeralSecret::random(&mut rand::thread_rng());
            let my_pub = p256::PublicKey::from(&secret).to_encoded_point(false);
            let shared = secret.diffie_hellman(&peer_pk);
            Ok((
                my_pub.as_bytes().to_vec(),
                shared.raw_secret_bytes().to_vec(),
            ))
        }
        other => Err(OpenConnectError::Dtls(format!(
            "unsupported ECDHE named curve: {other:#06x}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_client_hello_record(
    version: u16,
    client_random: &[u8; 32],
    session_id: &[u8],
    cookie: &[u8],
    cipher_suites: &[u16],
    extensions: &[u8],
    record_seq: u64,
    handshake_seq: u16,
) -> (Vec<u8>, Vec<u8>) {
    let mut body = Vec::with_capacity(64 + session_id.len() + cookie.len() + extensions.len());
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(client_random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.push(cookie.len() as u8);
    body.extend_from_slice(cookie);
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for &cs in cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // null compression
    if version == DTLS_VERSION_CISCO_0_9 || !extensions.is_empty() {
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
    }
    let hs = build_handshake_msg(HANDSHAKE_CLIENT_HELLO, handshake_seq, &body);
    let pkt = marshal_plaintext_record(DTLS_CONTENT_HANDSHAKE, version, 0, record_seq, &hs);
    (pkt, body)
}

pub fn build_handshake_msg(msg_type: u8, seq: u16, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(12 + len);
    out.push(msg_type);
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0]); // fragment_offset = 0
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    out.extend_from_slice(body);
    out
}

pub fn parse_handshake_msg(payload: &[u8]) -> Result<(u8, u16, Vec<u8>)> {
    if payload.len() < 12 {
        return Err(OpenConnectError::Dtls(
            "DTLS handshake header too short".to_string(),
        ));
    }
    let mtype = payload[0];
    let total_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let seq = u16::from_be_bytes([payload[4], payload[5]]);
    let frag_len =
        ((payload[9] as usize) << 16) | ((payload[10] as usize) << 8) | (payload[11] as usize);
    if payload.len() < 12 + frag_len || frag_len > total_len {
        return Err(OpenConnectError::Dtls(
            "truncated DTLS handshake message".to_string(),
        ));
    }
    Ok((mtype, seq, payload[12..12 + frag_len].to_vec()))
}

fn parse_hello_verify_cookie(body: &[u8], _expected_ver: u16) -> Result<Vec<u8>> {
    if body.len() < 3 {
        return Err(OpenConnectError::Dtls("short HelloVerifyRequest".to_string()));
    }
    let clen = body[2] as usize;
    if clen == 0 || body.len() < 3 + clen {
        return Err(OpenConnectError::Dtls("invalid HelloVerify cookie".to_string()));
    }
    Ok(body[3..3 + clen].to_vec())
}

fn parse_server_hello(body: &[u8], expected_ver: u16) -> Result<([u8; 32], u16, Vec<u8>)> {
    if body.len() < 38 {
        return Err(OpenConnectError::Dtls("short ServerHello".to_string()));
    }
    let ver = u16::from_be_bytes([body[0], body[1]]);
    if ver != expected_ver {
        return Err(OpenConnectError::Dtls(format!(
            "unexpected ServerHello version {ver:#06x}"
        )));
    }
    let mut srand = [0u8; 32];
    srand.copy_from_slice(&body[2..34]);
    let sid_len = body[34] as usize;
    if body.len() < 35 + sid_len + 3 {
        return Err(OpenConnectError::Dtls("truncated ServerHello session".to_string()));
    }
    let sid = body[35..35 + sid_len].to_vec();
    let pos = 35 + sid_len;
    let cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
    Ok((srand, cipher, sid))
}

pub fn marshal_plaintext_record(
    content_type: u8,
    version: u16,
    epoch: u16,
    sequence: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes()[2..8]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn parse_dtls_records(mut datagram: &[u8]) -> Result<Vec<DtlsRecord>> {
    let mut out = Vec::new();
    while !datagram.is_empty() {
        if datagram.len() < 13 {
            return Err(OpenConnectError::Dtls("truncated DTLS record header".to_string()));
        }
        let content_type = datagram[0];
        let version = u16::from_be_bytes([datagram[1], datagram[2]]);
        let epoch = u16::from_be_bytes([datagram[3], datagram[4]]);
        let mut seq_bytes = [0u8; 8];
        seq_bytes[2..8].copy_from_slice(&datagram[5..11]);
        let sequence = u64::from_be_bytes(seq_bytes);
        let len = u16::from_be_bytes([datagram[11], datagram[12]]) as usize;
        if datagram.len() < 13 + len {
            return Err(OpenConnectError::Dtls("truncated DTLS record body".to_string()));
        }
        out.push(DtlsRecord {
            content_type,
            version,
            epoch,
            sequence,
            payload: datagram[13..13 + len].to_vec(),
        });
        datagram = &datagram[13 + len..];
    }
    Ok(out)
}

fn derive_dtls_keys(
    prf: PrfHash,
    prot: RecordProtection,
    master_secret: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> DtlsKeys {
    let (mac_len, key_len, iv_len) = match prot {
        RecordProtection::Aes128Gcm => (0, 16, 4),
        RecordProtection::Aes256Gcm => (0, 32, 4),
        RecordProtection::ChaCha20Poly1305 => (0, 32, 12),
        RecordProtection::Aes128CbcSha1 => (20, 16, 0),
        RecordProtection::Aes256CbcSha1 => (20, 32, 0),
        RecordProtection::Des3CbcSha1 => (20, 24, 0),
    };
    let total = 2 * (mac_len + key_len + iv_len);
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let kb = tls_prf(prf, master_secret, b"key expansion", &seed, total);
    let mut p = 0;
    let client_mac = kb[p..p + mac_len].to_vec();
    p += mac_len;
    let server_mac = kb[p..p + mac_len].to_vec();
    p += mac_len;
    let client_key = kb[p..p + key_len].to_vec();
    p += key_len;
    let server_key = kb[p..p + key_len].to_vec();
    p += key_len;
    let client_iv = kb[p..p + iv_len].to_vec();
    p += iv_len;
    let server_iv = kb[p..p + iv_len].to_vec();
    DtlsKeys {
        client_mac,
        server_mac,
        client_key,
        server_key,
        client_iv,
        server_iv,
    }
}

#[allow(clippy::too_many_arguments)]
fn encrypt_dtls_record(
    content_type: u8,
    version: u16,
    epoch: u16,
    sequence: u64,
    plaintext: &[u8],
    prot: RecordProtection,
    key: &[u8],
    mac_key: &[u8],
    fixed_iv: &[u8],
) -> Result<Vec<u8>> {
    let mut seq_epoch = [0u8; 8];
    seq_epoch[0..2].copy_from_slice(&epoch.to_be_bytes());
    seq_epoch[2..8].copy_from_slice(&sequence.to_be_bytes()[2..8]);

    let mut aad = [0u8; 13];
    aad[0..8].copy_from_slice(&seq_epoch);
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&version.to_be_bytes());
    aad[11..13].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());

    let body = match prot {
        RecordProtection::Aes128Gcm => {
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&fixed_iv[..4]);
            nonce[4..12].copy_from_slice(&seq_epoch);
            let mut buf = plaintext.to_vec();
            let cipher = Aes128Gcm::new_from_slice(key).unwrap();
            let tag = cipher
                .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut buf)
                .map_err(|_| OpenConnectError::Dtls("AES-128-GCM encrypt failed".to_string()))?;
            let mut out = Vec::with_capacity(8 + buf.len() + 16);
            out.extend_from_slice(&seq_epoch);
            out.extend_from_slice(&buf);
            out.extend_from_slice(&tag);
            out
        }
        RecordProtection::Aes256Gcm => {
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&fixed_iv[..4]);
            nonce[4..12].copy_from_slice(&seq_epoch);
            let mut buf = plaintext.to_vec();
            let cipher = Aes256Gcm::new_from_slice(key).unwrap();
            let tag = cipher
                .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut buf)
                .map_err(|_| OpenConnectError::Dtls("AES-256-GCM encrypt failed".to_string()))?;
            let mut out = Vec::with_capacity(8 + buf.len() + 16);
            out.extend_from_slice(&seq_epoch);
            out.extend_from_slice(&buf);
            out.extend_from_slice(&tag);
            out
        }
        RecordProtection::ChaCha20Poly1305 => {
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&fixed_iv[..12]);
            for i in 0..8 {
                nonce[4 + i] ^= seq_epoch[i];
            }
            let mut buf = plaintext.to_vec();
            let cipher = ChaCha20Poly1305::new_from_slice(key).unwrap();
            let tag = cipher
                .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut buf)
                .map_err(|_| OpenConnectError::Dtls("ChaCha20 encrypt failed".to_string()))?;
            buf.extend_from_slice(&tag);
            buf
        }
        RecordProtection::Aes128CbcSha1
        | RecordProtection::Aes256CbcSha1
        | RecordProtection::Des3CbcSha1 => {
            let block_sz = if prot == RecordProtection::Des3CbcSha1 {
                8
            } else {
                16
            };
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(mac_key).unwrap();
            mac.update(&aad);
            mac.update(plaintext);
            let tag = mac.finalize().into_bytes();

            let mut iv = vec![0u8; block_sz];
            rand::thread_rng().fill_bytes(&mut iv);

            let unpadded_len = plaintext.len() + 20;
            let pad_byte_len = block_sz - (unpadded_len % block_sz);
            let pad_val = (pad_byte_len - 1) as u8;
            let mut cbc_buf = Vec::with_capacity(unpadded_len + pad_byte_len);
            cbc_buf.extend_from_slice(plaintext);
            cbc_buf.extend_from_slice(&tag);
            cbc_buf.resize(unpadded_len + pad_byte_len, pad_val);

            match prot {
                RecordProtection::Aes128CbcSha1 => {
                    let mut enc = Encryptor::<Aes128>::new_from_slices(key, &iv).unwrap();
                    for chunk in cbc_buf.as_chunks_mut::<16>().0 {
                        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
                    }
                }
                RecordProtection::Aes256CbcSha1 => {
                    let mut enc = Encryptor::<Aes256>::new_from_slices(key, &iv).unwrap();
                    for chunk in cbc_buf.as_chunks_mut::<16>().0 {
                        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
                    }
                }
                RecordProtection::Des3CbcSha1 => {
                    let mut enc = Encryptor::<TdesEde3>::new_from_slices(key, &iv).unwrap();
                    for chunk in cbc_buf.as_chunks_mut::<8>().0 {
                        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
                    }
                }
                _ => unreachable!(),
            }
            let mut out = iv;
            out.extend_from_slice(&cbc_buf);
            out
        }
    };

    Ok(marshal_plaintext_record(
        content_type,
        version,
        epoch,
        sequence,
        &body,
    ))
}

fn decrypt_dtls_record(
    rec: &DtlsRecord,
    prot: RecordProtection,
    key: &[u8],
    mac_key: &[u8],
    fixed_iv: &[u8],
) -> Result<Vec<u8>> {
    let mut seq_epoch = [0u8; 8];
    seq_epoch[0..2].copy_from_slice(&rec.epoch.to_be_bytes());
    seq_epoch[2..8].copy_from_slice(&rec.sequence.to_be_bytes()[2..8]);

    match prot {
        RecordProtection::Aes128Gcm | RecordProtection::Aes256Gcm => {
            if rec.payload.len() < 8 + 16 {
                return Err(OpenConnectError::Dtls("short GCM DTLS record".to_string()));
            }
            let pt_len = rec.payload.len() - 8 - 16;
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&fixed_iv[..4]);
            nonce[4..12].copy_from_slice(&rec.payload[..8]);
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq_epoch);
            aad[8] = rec.content_type;
            aad[9..11].copy_from_slice(&rec.version.to_be_bytes());
            aad[11..13].copy_from_slice(&(pt_len as u16).to_be_bytes());

            let mut buf = rec.payload[8..8 + pt_len].to_vec();
            let tag = GenericArray::from_slice(&rec.payload[8 + pt_len..]);
            if prot == RecordProtection::Aes128Gcm {
                Aes128Gcm::new_from_slice(key)
                    .unwrap()
                    .decrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut buf, tag)
                    .map_err(|_| OpenConnectError::Dtls("AES-128-GCM auth failed".to_string()))?;
            } else {
                Aes256Gcm::new_from_slice(key)
                    .unwrap()
                    .decrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut buf, tag)
                    .map_err(|_| OpenConnectError::Dtls("AES-256-GCM auth failed".to_string()))?;
            }
            Ok(buf)
        }
        RecordProtection::ChaCha20Poly1305 => {
            if rec.payload.len() < 16 {
                return Err(OpenConnectError::Dtls("short ChaCha DTLS record".to_string()));
            }
            let pt_len = rec.payload.len() - 16;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&fixed_iv[..12]);
            for i in 0..8 {
                nonce[4 + i] ^= seq_epoch[i];
            }
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq_epoch);
            aad[8] = rec.content_type;
            aad[9..11].copy_from_slice(&rec.version.to_be_bytes());
            aad[11..13].copy_from_slice(&(pt_len as u16).to_be_bytes());

            let mut buf = rec.payload[..pt_len].to_vec();
            let tag = GenericArray::from_slice(&rec.payload[pt_len..]);
            ChaCha20Poly1305::new_from_slice(key)
                .unwrap()
                .decrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut buf, tag)
                .map_err(|_| OpenConnectError::Dtls("ChaCha20 auth failed".to_string()))?;
            Ok(buf)
        }
        RecordProtection::Aes128CbcSha1
        | RecordProtection::Aes256CbcSha1
        | RecordProtection::Des3CbcSha1 => {
            let block_sz = if prot == RecordProtection::Des3CbcSha1 {
                8
            } else {
                16
            };
            if rec.payload.len() < 2 * block_sz || !rec.payload.len().is_multiple_of(block_sz) {
                return Err(OpenConnectError::Dtls("invalid CBC DTLS record len".to_string()));
            }
            let iv = &rec.payload[..block_sz];
            let mut buf = rec.payload[block_sz..].to_vec();
            match prot {
                RecordProtection::Aes128CbcSha1 => {
                    let mut dec = Decryptor::<Aes128>::new_from_slices(key, iv).unwrap();
                    for chunk in buf.as_chunks_mut::<16>().0 {
                        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
                    }
                }
                RecordProtection::Aes256CbcSha1 => {
                    let mut dec = Decryptor::<Aes256>::new_from_slices(key, iv).unwrap();
                    for chunk in buf.as_chunks_mut::<16>().0 {
                        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
                    }
                }
                RecordProtection::Des3CbcSha1 => {
                    let mut dec = Decryptor::<TdesEde3>::new_from_slices(key, iv).unwrap();
                    for chunk in buf.as_chunks_mut::<8>().0 {
                        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
                    }
                }
                _ => unreachable!(),
            }
            let pad_val = buf[buf.len() - 1] as usize;
            let pad_total = pad_val + 1;
            if buf.len() < 20 + pad_total {
                return Err(OpenConnectError::Dtls("invalid CBC padding length".to_string()));
            }
            for &b in &buf[buf.len() - pad_total..] {
                if usize::from(b) != pad_val {
                    return Err(OpenConnectError::Dtls("invalid CBC padding bytes".to_string()));
                }
            }
            let pt_len = buf.len() - 20 - pad_total;
            let got_mac = &buf[pt_len..pt_len + 20];
            let mut aad = [0u8; 13];
            aad[0..8].copy_from_slice(&seq_epoch);
            aad[8] = rec.content_type;
            aad[9..11].copy_from_slice(&rec.version.to_be_bytes());
            aad[11..13].copy_from_slice(&(pt_len as u16).to_be_bytes());

            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(mac_key).unwrap();
            mac.update(&aad);
            mac.update(&buf[..pt_len]);
            let exp_mac = mac.finalize().into_bytes();
            if exp_mac.as_slice().ct_eq(got_mac).unwrap_u8() != 1 {
                return Err(OpenConnectError::Dtls("DTLS CBC HMAC failed".to_string()));
            }
            buf.truncate(pt_len);
            Ok(buf)
        }
    }
}

fn compute_finished_verify_data(
    prf: PrfHash,
    master_secret: &[u8],
    label: &[u8],
    transcript: &[u8],
) -> Vec<u8> {
    use sha2::Digest;
    match prf {
        PrfHash::Tls10Md5Sha1 => {
            let mut seed = [0u8; 36];
            seed[..16].copy_from_slice(&Md5::digest(transcript));
            seed[16..36].copy_from_slice(&Sha1::digest(transcript));
            tls_prf(prf, master_secret, label, &seed, 12)
        }
        PrfHash::Sha256 => {
            let h = Sha256::digest(transcript);
            tls_prf(prf, master_secret, label, &h, 12)
        }
        PrfHash::Sha384 => {
            let h = Sha384::digest(transcript);
            tls_prf(prf, master_secret, label, &h, 12)
        }
    }
}

macro_rules! tls_p_hash {
    ($digest:ty, $secret:expr, $seed:expr, $out_len:expr) => {{
        let secret: &[u8] = $secret;
        let seed: &[u8] = $seed;
        let out_len: usize = $out_len;
        let mut out = Vec::with_capacity(out_len + 64);
        let mut mac_a = <Hmac<$digest> as Mac>::new_from_slice(secret).unwrap();
        mac_a.update(seed);
        let mut a = mac_a.finalize().into_bytes().to_vec();

        while out.len() < out_len {
            let mut mac_out = <Hmac<$digest> as Mac>::new_from_slice(secret).unwrap();
            mac_out.update(&a);
            mac_out.update(seed);
            out.extend_from_slice(&mac_out.finalize().into_bytes());

            let mut mac_next = <Hmac<$digest> as Mac>::new_from_slice(secret).unwrap();
            mac_next.update(&a);
            a = mac_next.finalize().into_bytes().to_vec();
        }
        out.truncate(out_len);
        out
    }};
}

fn tls_prf(prf: PrfHash, secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);
    match prf {
        PrfHash::Tls10Md5Sha1 => {
            let half = secret.len().div_ceil(2);
            let s1 = &secret[..half];
            let s2 = &secret[secret.len() - half..];
            let p_md5 = tls_p_hash!(Md5, s1, &label_seed, out_len);
            let p_sha1 = tls_p_hash!(Sha1, s2, &label_seed, out_len);
            p_md5.into_iter().zip(p_sha1).map(|(a, b)| a ^ b).collect()
        }
        PrfHash::Sha256 => tls_p_hash!(Sha256, secret, &label_seed, out_len),
        PrfHash::Sha384 => tls_p_hash!(Sha384, secret, &label_seed, out_len),
    }
}
