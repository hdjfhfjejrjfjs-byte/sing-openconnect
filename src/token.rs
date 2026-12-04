use crate::error::{OpenConnectError, Result};
use crate::options::TokenMode;
use aes::Aes128;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use cbc::Decryptor;
use cipher::generic_array::GenericArray;
use cipher::{BlockDecrypt, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use url::Url;

const SECURID_PASSWORD_PROTECTION: u16 = 1 << 13;
const SECURID_DEVICE_PROTECTION: u16 = 1 << 12;
const SECURID_TIME_DERIVED_SEEDS: u16 = 1 << 9;
const SECURID_DIGIT_SHIFT: u16 = 6;
const SECURID_DIGIT_MASK: u16 = 0x07 << SECURID_DIGIT_SHIFT;
const SECURID_PIN_MODE_SHIFT: u16 = 3;
const SECURID_PIN_MODE_MASK: u16 = 0x03 << SECURID_PIN_MODE_SHIFT;
const SECURID_INTERVAL_MASK: u16 = 0x03;
const SECURID_128_BIT: u16 = 1 << 14;
const SECURID_V3_ADD_PIN_OFF: u8 = 0x1f;

const SECURID_V3_KEY0: [u8; 16] = [
    0xd0, 0x14, 0x43, 0x3c, 0x6d, 0x17, 0x9f, 0xeb, 0xda, 0x09, 0xab, 0xfc, 0x32, 0x49, 0x63, 0x4c,
];
const SECURID_V3_KEY1: [u8; 16] = [
    0x3b, 0xaf, 0xff, 0x4d, 0x91, 0x8d, 0x89, 0xb6, 0x81, 0x60, 0xde, 0x44, 0x4e, 0x05, 0xc0, 0xdd,
];
const SECURID_V2_MAGIC: [u8; 6] = [0xd8, 0xf5, 0x32, 0x53, 0x82, 0x89];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OathAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone)]
pub struct OathConfig {
    pub secret: Vec<u8>,
    pub algorithm: OathAlgorithm,
    pub digits: usize,
    pub period: u64,
    pub counter: u64,
    pub has_counter: bool,
}

pub struct SoftwareTokenGenerator {
    mode: TokenMode,
    secret: String,
    pin: String,
    password: String,
    device_id: String,
    counter: u64,
    attempts: usize,
    token_unix_time: i64,
    period: u64,
}

impl SoftwareTokenGenerator {
    pub fn new(mode: TokenMode, secret: String, pin: String, counter: u64) -> Option<Self> {
        if matches!(mode, TokenMode::None | TokenMode::OidcBearer) || secret.trim().is_empty() {
            return None;
        }
        Some(Self {
            mode,
            secret,
            pin,
            password: String::new(),
            device_id: String::new(),
            counter,
            attempts: 0,
            token_unix_time: 0,
            period: 30,
        })
    }

    pub fn with_unlock(mut self, password: String, device_id: String) -> Self {
        self.password = password;
        self.device_id = device_id;
        self
    }

    pub fn can_generate(&self, message: &str) -> bool {
        if self.attempts == 0 {
            return true;
        }
        if self.attempts != 1 {
            return false;
        }
        match self.mode {
            TokenMode::Totp | TokenMode::Hotp => true,
            TokenMode::Stoken => message.to_ascii_lowercase().contains("next tokencode"),
            _ => false,
        }
    }

    pub fn generate(&mut self, message: &str) -> Result<String> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.generate_at(message, now_secs)
    }

    pub fn generate_at(&mut self, message: &str, unix_secs: i64) -> Result<String> {
        if !self.can_generate(message) {
            return Err(OpenConnectError::Token(
                "automatic software token attempt limit reached".to_string(),
            ));
        }
        match self.mode {
            TokenMode::Totp => {
                let cfg = parse_oath_config(&self.secret, "totp")?;
                let gen_time = if self.attempts == 0 {
                    unix_secs
                } else {
                    self.token_unix_time + (cfg.period as i64)
                };
                let code = generate_oath_code(&cfg, (gen_time.max(0) as u64) / cfg.period)?;
                if self.attempts == 0 {
                    self.token_unix_time = gen_time;
                    self.period = cfg.period;
                }
                self.attempts += 1;
                Ok(code)
            }
            TokenMode::Hotp => {
                let cfg = parse_oath_config(&self.secret, "hotp")?;
                let current_counter = if self.counter == 0 && cfg.has_counter {
                    cfg.counter
                } else {
                    self.counter
                };
                let code = generate_oath_code(&cfg, current_counter)?;
                self.counter = current_counter
                    .checked_add(1)
                    .ok_or_else(|| OpenConnectError::Token("HOTP counter exhausted".to_string()))?;
                self.attempts += 1;
                Ok(code)
            }
            TokenMode::Stoken => {
                let gen_time = if self.attempts == 0 {
                    unix_secs
                } else {
                    self.token_unix_time + (self.period as i64)
                };
                let (code, period) = generate_stoken_code(
                    &self.secret,
                    &self.pin,
                    &self.password,
                    &self.device_id,
                    gen_time,
                )?;
                if self.attempts == 0 {
                    self.token_unix_time = gen_time;
                    self.period = period;
                }
                self.attempts += 1;
                Ok(code)
            }
            other => Err(OpenConnectError::Token(format!(
                "unsupported software token mode: {other:?}"
            ))),
        }
    }
}

pub fn parse_oath_config(secret: &str, expected_mode: &str) -> Result<OathConfig> {
    let trimmed = secret.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed)
            .map_err(|e| OpenConnectError::Token(format!("parse otpauth URI: {e}")))?;
        let uri_mode = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        if uri_mode != expected_mode {
            return Err(OpenConnectError::Token(format!(
                "otpauth type {uri_mode} does not match expected {expected_mode}"
            )));
        }
        let mut raw_secret = String::new();
        let mut algorithm = OathAlgorithm::Sha1;
        let mut digits = 6usize;
        let mut period = 30u64;
        let mut counter = 0u64;
        let mut has_counter = false;

        for (k, v) in parsed.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => raw_secret = v.into_owned(),
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => OathAlgorithm::Sha1,
                        "SHA256" => OathAlgorithm::Sha256,
                        "SHA512" => OathAlgorithm::Sha512,
                        other => {
                            return Err(OpenConnectError::Token(format!(
                                "unsupported otpauth HMAC algorithm: {other}"
                            )));
                        }
                    };
                }
                "digits" => {
                    digits = v
                        .parse()
                        .map_err(|e| OpenConnectError::Token(format!("invalid digits: {e}")))?;
                    if digits != 6 && digits != 8 {
                        return Err(OpenConnectError::Token(format!(
                            "unsupported otpauth digit count: {digits}"
                        )));
                    }
                }
                "period" => {
                    period = v
                        .parse()
                        .map_err(|e| OpenConnectError::Token(format!("invalid period: {e}")))?;
                    if period == 0 {
                        return Err(OpenConnectError::Token("period must be > 0".to_string()));
                    }
                }
                "counter" => {
                    counter = v
                        .parse()
                        .map_err(|e| OpenConnectError::Token(format!("invalid counter: {e}")))?;
                    has_counter = true;
                }
                _ => {}
            }
        }

        Ok(OathConfig {
            secret: decode_base32_secret(&raw_secret)?,
            algorithm,
            digits,
            period,
            counter,
            has_counter,
        })
    } else {
        Ok(OathConfig {
            secret: decode_base32_secret(trimmed)?,
            algorithm: OathAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            has_counter: false,
        })
    }
}

pub fn decode_base32_secret(raw: &str) -> Result<Vec<u8>> {
    let mut s = raw.trim();
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("base32:") {
        s = &s[7..];
    }
    let cleaned: Vec<u8> = s
        .trim()
        .trim_end_matches('=')
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(OpenConnectError::Token(
            "OATH software token requires a non-empty base32 secret".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for b in cleaned {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => {
                return Err(OpenConnectError::Token(format!(
                    "invalid base32 character: {}",
                    b as char
                )));
            }
        };
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err(OpenConnectError::Token("decoded base32 secret is empty".to_string()));
    }
    Ok(out)
}

pub fn generate_oath_code(cfg: &OathConfig, counter: u64) -> Result<String> {
    let msg = counter.to_be_bytes();
    let digest: Vec<u8> = match cfg.algorithm {
        OathAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&cfg.secret)
                .map_err(|e| OpenConnectError::Token(e.to_string()))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        OathAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&cfg.secret)
                .map_err(|e| OpenConnectError::Token(e.to_string()))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        OathAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&cfg.secret)
                .map_err(|e| OpenConnectError::Token(e.to_string()))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin_code = u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7fff_ffff;
    let modulus = 10u32.pow(cfg.digits as u32);
    let val = bin_code % modulus;
    Ok(format!("{val:0width$}", width = cfg.digits))
}

// ============================================================================
// RSA SecurID (`libstoken` CTF v1/v2/v3/v4 parity)
// ============================================================================

struct SecurIdV3Token {
    version: u8,
    password_locked: u8,
    device_locked: u8,
    nonce_device_hash: [u8; 32],
    nonce_device_password_hash: [u8; 32],
    nonce: [u8; 16],
    encrypted_payload: [u8; 176],
    mac: [u8; 32],
}

struct SecurIdToken {
    version: u8,
    serial: String,
    flags: u16,
    smartphone: bool,
    encrypted_seed: [u8; 16],
    decrypted_seed: [u8; 16],
    decrypted_seed_hash: u16,
    device_id_hash: u16,
    v3: Option<Box<SecurIdV3Token>>,
}

pub fn generate_stoken_code(
    secret: &str,
    pin: &str,
    password: &str,
    device_id: &str,
    unix_secs: i64,
) -> Result<(String, u64)> {
    let mut token = parse_securid_token(secret)?;
    decrypt_securid_token(&mut token, password, device_id)?;
    let uses_pin = ((token.flags & SECURID_PIN_MODE_MASK) >> SECURID_PIN_MODE_SHIFT) >= 2;
    if uses_pin {
        validate_securid_pin(pin)?;
    }
    let mut code = compute_securid_token_code(&token, pin, uses_pin, unix_secs)?;
    if !uses_pin && !pin.is_empty() {
        code = format!("{pin}{code}");
    }
    let period = if (token.flags & SECURID_INTERVAL_MASK) == 0 {
        30
    } else {
        60
    };
    Ok((code, period))
}

fn parse_securid_token(secret: &str) -> Result<SecurIdToken> {
    let trimmed = secret.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("<?xml") {
        return Err(OpenConnectError::Token(
            "RSA SecurID SDTID/XML is not supported; provide CTF string".to_string(),
        ));
    }
    let mut token_text = trimmed;
    if let Some(idx) = lower.find("ctfdata=3d") {
        token_text = &trimmed[idx + 10..];
    } else if let Some(idx) = lower.find("ctfdata=") {
        token_text = &trimmed[idx + 8..];
    }
    if let Some((before_amp, _)) = token_text.split_once('&') {
        token_text = before_amp;
    }
    let decoded = percent_encoding::percent_decode_str(token_text.trim())
        .decode_utf8()
        .map_err(|e| OpenConnectError::Token(format!("invalid percent encoding in stoken: {e}")))?
        .into_owned();
    if decoded.is_empty() {
        return Err(OpenConnectError::Token("RSA SecurID token string is empty".to_string()));
    }
    let smartphone = lower.starts_with("com.rsa.securid.iphone://ctf")
        || lower.starts_with("com.rsa.securid://ctf")
        || lower.starts_with("http://127.0.0.1/securid/ctf");
    match decoded.as_bytes()[0] {
        b'1' | b'2' => parse_securid_v2_token(&decoded, smartphone),
        b'A' | b'B' => parse_securid_v3_token(&decoded),
        _ => Err(OpenConnectError::Token(
            "unsupported RSA SecurID CTF token format".to_string(),
        )),
    }
}

fn parse_securid_v2_token(text: &str, smartphone: bool) -> Result<SecurIdToken> {
    let mut numeric = Vec::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_digit() {
            numeric.push(b);
        } else if b == b'-' {
            continue;
        } else {
            break;
        }
    }
    if !(81..=85).contains(&numeric.len()) {
        return Err(OpenConnectError::Token(format!(
            "invalid RSA SecurID v1/v2 token length: {}",
            numeric.len()
        )));
    }
    let csum_bits = decode_securid_numeric_bits(&numeric[numeric.len() - 5..], 15)?;
    let provided_csum = read_securid_bits(&csum_bits, 0, 15) as u16;
    let computed_csum = compute_securid_short_mac(&numeric[..numeric.len() - 5]);
    if provided_csum != computed_csum {
        return Err(OpenConnectError::Token(
            "RSA SecurID v1/v2 checksum verification failed".to_string(),
        ));
    }
    let payload_bits = decode_securid_numeric_bits(&numeric[13..76], 189)?;
    let mut encrypted_seed = [0u8; 16];
    encrypted_seed.copy_from_slice(&payload_bits[..16]);
    Ok(SecurIdToken {
        version: numeric[0] - b'0',
        serial: String::from_utf8(numeric[1..13].to_vec()).expect("digits"),
        flags: read_securid_bits(&payload_bits, 128, 16) as u16,
        smartphone,
        encrypted_seed,
        decrypted_seed: [0u8; 16],
        decrypted_seed_hash: read_securid_bits(&payload_bits, 159, 15) as u16,
        device_id_hash: read_securid_bits(&payload_bits, 174, 15) as u16,
        v3: None,
    })
}

fn parse_securid_v3_token(text: &str) -> Result<SecurIdToken> {
    let decoded = STANDARD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text))
        .map_err(|e| OpenConnectError::Token(format!("decode SecurID v3/v4 base64: {e}")))?;
    if decoded.len() != 291 {
        return Err(OpenConnectError::Token(format!(
            "invalid SecurID v3/v4 decoded length: {}",
            decoded.len()
        )));
    }
    if decoded[0] != 3 && decoded[0] != 4 {
        return Err(OpenConnectError::Token(format!(
            "unsupported SecurID CTF version: {}",
            decoded[0]
        )));
    }
    let mut nonce_device_hash = [0u8; 32];
    nonce_device_hash.copy_from_slice(&decoded[3..35]);
    let mut nonce_device_password_hash = [0u8; 32];
    nonce_device_password_hash.copy_from_slice(&decoded[35..67]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&decoded[67..83]);
    let mut encrypted_payload = [0u8; 176];
    encrypted_payload.copy_from_slice(&decoded[83..259]);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&decoded[259..291]);

    let mut flags = 0u16;
    if decoded[1] != 0 {
        flags |= SECURID_PASSWORD_PROTECTION;
    }
    if decoded[2] != 0 {
        flags |= SECURID_DEVICE_PROTECTION;
    }

    Ok(SecurIdToken {
        version: decoded[0],
        serial: String::new(),
        flags,
        smartphone: false,
        encrypted_seed: [0u8; 16],
        decrypted_seed: [0u8; 16],
        decrypted_seed_hash: 0,
        device_id_hash: 0,
        v3: Some(Box::new(SecurIdV3Token {
            version: decoded[0],
            password_locked: decoded[1],
            device_locked: decoded[2],
            nonce_device_hash,
            nonce_device_password_hash,
            nonce,
            encrypted_payload,
            mac,
        })),
    })
}

fn decrypt_securid_token(token: &mut SecurIdToken, password: &str, device_id: &str) -> Result<()> {
    let pw = if (token.flags & SECURID_PASSWORD_PROTECTION) != 0 {
        if password.is_empty() {
            return Err(OpenConnectError::Token(
                "RSA SecurID token requires a password".to_string(),
            ));
        }
        if password.len() > 40 {
            return Err(OpenConnectError::Token(
                "RSA SecurID password exceeds 40 bytes".to_string(),
            ));
        }
        password
    } else {
        ""
    };
    let dev = if (token.flags & SECURID_DEVICE_PROTECTION) != 0 {
        if device_id.is_empty() {
            return Err(OpenConnectError::Token(
                "RSA SecurID token requires a device ID".to_string(),
            ));
        }
        device_id
    } else {
        ""
    };

    if token.v3.is_some() {
        decrypt_securid_v3_token(token, pw, dev)
    } else {
        decrypt_securid_v2_token(token, pw, dev)
    }
}

fn decrypt_securid_v2_token(token: &mut SecurIdToken, password: &str, device_id: &str) -> Result<()> {
    let dev_len = if token.smartphone { 40 } else { 32 };
    let mut key_material = [0u8; 87];
    let pw_bytes = password.as_bytes();
    key_material[..pw_bytes.len()].copy_from_slice(pw_bytes);
    let mut pos = pw_bytes.len();
    let dev_start = pos;
    let mut consumed = 0usize;
    for b in device_id.bytes() {
        consumed += 1;
        if consumed > dev_len {
            break;
        }
        if token.version == 1 && b.is_ascii_digit() {
            continue;
        }
        if token.version >= 2 && !b.is_ascii_hexdigit() {
            continue;
        }
        key_material[pos] = b.to_ascii_uppercase();
        pos += 1;
    }
    let computed_dev_hash = compute_securid_short_mac(&key_material[dev_start..dev_start + dev_len]);
    if (token.flags & SECURID_DEVICE_PROTECTION) != 0 && computed_dev_hash != token.device_id_hash {
        return Err(OpenConnectError::Token(
            "RSA SecurID device ID verification failed".to_string(),
        ));
    }
    key_material[pos..pos + 6].copy_from_slice(&SECURID_V2_MAGIC);
    let key_hash = compute_securid_mac(&key_material[..pos + 6]);
    let cipher = Aes128::new(GenericArray::from_slice(&key_hash));
    let mut block = GenericArray::clone_from_slice(&token.encrypted_seed);
    cipher.decrypt_block(&mut block);
    token.decrypted_seed.copy_from_slice(&block);
    let seed_hash = compute_securid_short_mac(&token.decrypted_seed);
    if seed_hash != token.decrypted_seed_hash {
        return Err(OpenConnectError::Token(
            "RSA SecurID password or device ID verification failed".to_string(),
        ));
    }
    Ok(())
}

fn decrypt_securid_v3_token(token: &mut SecurIdToken, password: &str, raw_dev: &str) -> Result<()> {
    let v3 = token.v3.as_ref().expect("v3 token");
    let scrubbed: String = raw_dev
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .take(48)
        .map(|b| b.to_ascii_uppercase() as char)
        .collect();

    let dev_hash = compute_securid_v3_hash("", &scrubbed, &v3.nonce);
    if dev_hash.ct_eq(&v3.nonce_device_hash).unwrap_u8() != 1 {
        return Err(OpenConnectError::Token(
            "RSA SecurID v3/v4 device ID verification failed".to_string(),
        ));
    }
    let pw_hash = compute_securid_v3_hash(password, &scrubbed, &v3.nonce);
    if pw_hash.ct_eq(&v3.nonce_device_password_hash).unwrap_u8() != 1 {
        return Err(OpenConnectError::Token(
            "RSA SecurID v3/v4 password verification failed".to_string(),
        ));
    }

    let mac_key = derive_securid_v3_key(password, &scrubbed, &v3.nonce, &SECURID_V3_KEY0, v3.version);
    let mut serialized = [0u8; 259];
    serialized[0] = v3.version;
    serialized[1] = v3.password_locked;
    serialized[2] = v3.device_locked;
    serialized[3..35].copy_from_slice(&v3.nonce_device_hash);
    serialized[35..67].copy_from_slice(&v3.nonce_device_password_hash);
    serialized[67..83].copy_from_slice(&v3.nonce);
    serialized[83..259].copy_from_slice(&v3.encrypted_payload);

    let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key)
        .map_err(|e| OpenConnectError::Token(e.to_string()))?;
    hmac.update(&serialized);
    let computed_mac = hmac.finalize().into_bytes();
    if computed_mac.as_slice().ct_eq(&v3.mac).unwrap_u8() != 1 {
        return Err(OpenConnectError::Token(
            "RSA SecurID v3/v4 integrity MAC failed".to_string(),
        ));
    }

    let dec_key = derive_securid_v3_key(password, &scrubbed, &v3.nonce, &SECURID_V3_KEY1, v3.version);
    let mut payload = v3.encrypted_payload;
    let mut dec = Decryptor::<Aes128>::new_from_slices(&dec_key, &v3.nonce)
        .map_err(|e| OpenConnectError::Token(e.to_string()))?;
    for chunk in payload.as_chunks_mut::<16>().0 {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }

    if payload[12] != 0 || !payload[..12].iter().all(|b| b.is_ascii_digit()) {
        return Err(OpenConnectError::Token(
            "invalid RSA SecurID v3/v4 serial number".to_string(),
        ));
    }
    if !(1..=8).contains(&payload[35]) {
        return Err(OpenConnectError::Token(format!(
            "invalid RSA SecurID v3/v4 digit count: {}",
            payload[35]
        )));
    }
    let add_pin = payload[36] != SECURID_V3_ADD_PIN_OFF;
    let is_60s = payload[37] == 60;
    let digits_minus_one = u16::from(payload[35] - 1);
    let serial = String::from_utf8(payload[..12].to_vec()).expect("digits");
    let mut seed = [0u8; 16];
    seed.copy_from_slice(&payload[16..32]);

    token.serial = serial;
    token.decrypted_seed = seed;
    token.flags |= SECURID_TIME_DERIVED_SEEDS | SECURID_128_BIT;
    token.flags |= digits_minus_one << SECURID_DIGIT_SHIFT;
    if add_pin {
        token.flags |= 2 << SECURID_PIN_MODE_SHIFT;
    }
    if is_60s {
        token.flags |= 1;
    }
    Ok(())
}

fn compute_securid_v3_hash(password: &str, device_id: &str, nonce: &[u8; 16]) -> [u8; 32] {
    let mut input = vec![0u8; 16 + 48 + password.len()];
    input[..16].copy_from_slice(nonce);
    let dev_bytes = device_id.as_bytes();
    let copy_len = dev_bytes.len().min(48);
    input[16..16 + copy_len].copy_from_slice(&dev_bytes[..copy_len]);
    input[64..].copy_from_slice(password.as_bytes());
    Sha256::digest(&input).into()
}

fn derive_securid_v3_key(
    password: &str,
    device_id: &str,
    nonce: &[u8; 16],
    key_id: &[u8; 16],
    version: u8,
) -> [u8; 16] {
    let pw = password.as_bytes();
    let mut input = vec![0u8; pw.len() + 48 + 16 + 16];
    input[..pw.len()].copy_from_slice(pw);
    let dev_bytes = device_id.as_bytes();
    let copy_len = dev_bytes.len().min(48);
    input[pw.len()..pw.len() + copy_len].copy_from_slice(&dev_bytes[..copy_len]);
    input[pw.len() + 48..pw.len() + 64].copy_from_slice(key_id);
    input[pw.len() + 64..].copy_from_slice(nonce);
    if version == 3 {
        let mut halved = Vec::with_capacity(input.len() / 2);
        let mut i = 1usize;
        while i < input.len() {
            halved.push(input[i]);
            i += 2;
        }
        input = halved;
    }
    let dk = pbkdf2_hmac_sha256_32(&input, nonce, 1000);
    let mut key16 = [0u8; 16];
    key16.copy_from_slice(&dk[..16]);
    key16
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;
    for _ in 1..iterations {
        let mut mac_i = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC key");
        mac_i.update(&u);
        u = mac_i.finalize().into_bytes().into();
        for j in 0..32 {
            out[j] ^= u[j];
        }
    }
    out
}

fn compute_securid_token_code(
    token: &SecurIdToken,
    pin: &str,
    apply_pin: bool,
    unix_secs: i64,
) -> Result<String> {
    let (year, month, day, hour, minute, second) = civil_utc_from_unix(unix_secs);
    let mut bcd = [0u8; 8];
    write_securid_bcd(&mut bcd[0..2], year);
    write_securid_bcd(&mut bcd[2..3], month);
    write_securid_bcd(&mut bcd[3..4], day);
    write_securid_bcd(&mut bcd[4..5], hour);
    let interval = if (token.flags & SECURID_INTERVAL_MASK) == 0 {
        30
    } else {
        60
    };
    let minute_mask = if interval == 30 { 1 } else { 3 };
    write_securid_bcd(&mut bcd[5..6], minute & !minute_mask);

    let k0_init = build_securid_time_key(&bcd[..2], &token.serial);
    let mut state = encrypt_securid_block(&token.decrypted_seed, &k0_init);
    let k1 = build_securid_time_key(&bcd[..3], &token.serial);
    state = encrypt_securid_block(&state, &k1);
    let k2 = build_securid_time_key(&bcd[..4], &token.serial);
    state = encrypt_securid_block(&state, &k2);
    let k3 = build_securid_time_key(&bcd[..5], &token.serial);
    state = encrypt_securid_block(&state, &k3);
    let k4 = build_securid_time_key(&bcd[..8], &token.serial);
    state = encrypt_securid_block(&state, &k4);

    let offset = if interval == 30 {
        (((minute & 1) << 3) | if second >= 30 { 4 } else { 0 }) as usize
    } else {
        ((minute & 3) << 2) as usize
    };

    let mut code_val = u32::from_be_bytes([
        state[offset],
        state[offset + 1],
        state[offset + 2],
        state[offset + 3],
    ]);
    let digits = (((token.flags & SECURID_DIGIT_MASK) >> SECURID_DIGIT_SHIFT) + 1) as usize;
    let mut code = vec![b'0'; digits];
    let pin_bytes = pin.as_bytes();
    for i in (0..digits).rev() {
        let mut d = (code_val % 10) as u8;
        code_val /= 10;
        let pin_off = digits - 1 - i;
        if apply_pin && pin_off < pin_bytes.len() {
            d += pin_bytes[pin_bytes.len() - 1 - pin_off] - b'0';
        }
        code[i] = (d % 10) + b'0';
    }
    Ok(String::from_utf8(code).expect("digits"))
}

fn build_securid_time_key(bcd_prefix: &[u8], serial: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..8].fill(0xaa);
    key[..bcd_prefix.len()].copy_from_slice(bcd_prefix);
    key[12..16].fill(0xbb);
    let sb = serial.as_bytes();
    let mut i = 4usize;
    while i + 1 < 12 && i + 1 < sb.len() {
        key[8 + (i - 4) / 2] = ((sb[i] - b'0') << 4) | (sb[i + 1] - b'0');
        i += 2;
    }
    key
}

fn write_securid_bcd(dst: &mut [u8], mut val: u32) {
    for slot in dst.iter_mut().rev() {
        let low = (val % 10) as u8;
        val /= 10;
        let high = (val % 10) as u8;
        val /= 10;
        *slot = (high << 4) | low;
    }
}

fn encrypt_securid_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(input);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

fn encrypt_securid_then_xor(key: &[u8; 16], work: &mut [u8; 16]) {
    let enc = encrypt_securid_block(key, work);
    for i in 0..16 {
        work[i] ^= enc[i];
    }
}

fn compute_securid_mac(input: &[u8]) -> [u8; 16] {
    let mut work = [0xffu8; 16];
    let mut padding = [0u8; 16];
    let mut bit_len = (input.len() as u64) * 8;
    for slot in padding.iter_mut().rev() {
        if bit_len == 0 {
            break;
        }
        *slot = (bit_len & 0xff) as u8;
        bit_len >>= 8;
    }
    let mut rem = input;
    let mut odd = false;
    while rem.len() > 16 {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&rem[..16]);
        encrypt_securid_then_xor(&blk, &mut work);
        rem = &rem[16..];
        odd = !odd;
    }
    let mut last = [0u8; 16];
    last[..rem.len()].copy_from_slice(rem);
    encrypt_securid_then_xor(&last, &mut work);
    if odd {
        encrypt_securid_then_xor(&[0u8; 16], &mut work);
    }
    encrypt_securid_then_xor(&padding, &mut work);
    let mut result = work;
    let key_copy = work;
    encrypt_securid_then_xor(&key_copy, &mut result);
    result
}

fn compute_securid_short_mac(input: &[u8]) -> u16 {
    let mac = compute_securid_mac(input);
    (u16::from(mac[0]) << 7) | (u16::from(mac[1]) >> 1)
}

fn decode_securid_numeric_bits(input: &[u8], bit_count: usize) -> Result<Vec<u8>> {
    if input.len() * 3 < bit_count {
        return Err(OpenConnectError::Token(
            "RSA SecurID numeric token too short".to_string(),
        ));
    }
    let mut out = vec![0u8; bit_count.div_ceil(8)];
    for bit_pos in 0..bit_count {
        let d = input[bit_pos / 3];
        if !d.is_ascii_digit() {
            return Err(OpenConnectError::Token(
                "invalid digit in SecurID numeric token".to_string(),
            ));
        }
        let val = (d - b'0') & 0x07;
        let val_bit = 2 - (bit_pos % 3);
        if (val & (1 << val_bit)) != 0 {
            out[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
        }
    }
    Ok(out)
}

fn read_securid_bits(input: &[u8], start: usize, bit_count: usize) -> u32 {
    let mut val = 0u32;
    for bit_pos in start..start + bit_count {
        val <<= 1;
        if (input[bit_pos / 8] & (1 << (7 - (bit_pos % 8)))) != 0 {
            val |= 1;
        }
    }
    val
}

fn validate_securid_pin(pin: &str) -> Result<()> {
    if !(4..=8).contains(&pin.len()) || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OpenConnectError::Token(
            "RSA SecurID PIN must contain 4 to 8 digits".to_string(),
        ));
    }
    Ok(())
}

/// Howard Hinnant's exact civil-from-days UTC decomposition.
fn civil_utc_from_unix(unix_secs: i64) -> (u32, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86400);
    let secs_of_day = unix_secs.rem_euclid(86400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (if m <= 2 { y + 1 } else { y }).max(0) as u32;
    (year, m, d, hour, minute, second)
}
