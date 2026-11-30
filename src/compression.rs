use crate::error::{OpenConnectError, Result};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};

pub const ANYCONNECT_MIN_COMPRESSION_SIZE: usize = 40;
pub const ANYCONNECT_DEFLATE_WINDOW_BITS: u8 = 12;
pub const CSTP_MAX_PAYLOAD_SIZE: usize = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionKind {
    #[default]
    None,
    Lz4,
    Lzs,
    Deflate,
    Lzo,
}

impl CompressionKind {
    pub fn parse_anyconnect(value: &str, enabled: bool, allow_deflate: bool) -> Result<Self> {
        if value.is_empty() || value.eq_ignore_ascii_case("none") {
            return Ok(Self::None);
        }
        if !enabled {
            return Err(OpenConnectError::Protocol(format!(
                "server selected compression while disabled: {value}"
            )));
        }
        match value {
            "oc-lz4" => Ok(Self::Lz4),
            "lzs" => Ok(Self::Lzs),
            "deflate" if allow_deflate => Ok(Self::Deflate),
            other => Err(OpenConnectError::Protocol(format!(
                "unsupported compression: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4 => "oc-lz4",
            Self::Lzs => "lzs",
            Self::Deflate => "deflate",
            Self::Lzo => "lzo",
        }
    }
}

pub fn compress_stateless_packet(kind: CompressionKind, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < ANYCONNECT_MIN_COMPRESSION_SIZE {
        return None;
    }
    match kind {
        CompressionKind::Lz4 => {
            let compressed = lz4_flex::block::compress(payload);
            if !compressed.is_empty() && compressed.len() < payload.len() {
                Some(compressed)
            } else {
                None
            }
        }
        CompressionKind::Lzs => {
            let mut out = vec![0u8; payload.len() + 16];
            let written = compress_lzs(&mut out, payload).ok()?;
            if written > 0 && written < payload.len() {
                out.truncate(written);
                Some(out)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn decompress_stateless_packet(
    kind: CompressionKind,
    payload: &[u8],
    max_output: usize,
) -> Result<Vec<u8>> {
    match kind {
        CompressionKind::Lz4 => {
            let out = lz4_flex::block::decompress(payload, max_output)
                .map_err(|e| OpenConnectError::Compression(format!("lz4 decompress: {e}")))?;
            if out.is_empty() {
                return Err(OpenConnectError::Compression(
                    "decompressed oc-lz4 packet is empty".to_string(),
                ));
            }
            Ok(out)
        }
        CompressionKind::Lzs => {
            let mut out = vec![0u8; max_output];
            let written = decompress_lzs(&mut out, payload)?;
            if written == 0 {
                return Err(OpenConnectError::Compression(
                    "decompressed lzs packet is empty".to_string(),
                ));
            }
            out.truncate(written);
            Ok(out)
        }
        CompressionKind::Lzo => decompress_lzo1x(payload, max_output),
        other => Err(OpenConnectError::Compression(format!(
            "unsupported stateless compression: {}",
            other.as_str()
        ))),
    }
}

pub struct DeflateState {
    compressor: Compress,
    outgoing_checksum: u32,
    decompressor: Decompress,
    incoming_pending: Vec<u8>,
    incoming_checksum: u32,
}

impl DeflateState {
    pub fn new() -> Self {
        Self {
            compressor: Compress::new(Compression::default(), false),
            outgoing_checksum: 1,
            decompressor: Decompress::new(false),
            incoming_pending: Vec::new(),
            incoming_checksum: 1,
        }
    }

    pub fn compress(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; payload.len() + 64];
        let before_in = self.compressor.total_in();
        let before_out = self.compressor.total_out();
        self.compressor
            .compress(payload, &mut out, FlushCompress::Sync)
            .map_err(|e| OpenConnectError::Compression(format!("deflate compress: {e}")))?;
        let consumed = (self.compressor.total_in() - before_in) as usize;
        if consumed != payload.len() {
            return Err(OpenConnectError::Compression(
                "deflate compressor did not consume full packet".to_string(),
            ));
        }
        let produced = (self.compressor.total_out() - before_out) as usize;
        out.truncate(produced);
        self.outgoing_checksum = update_adler32(self.outgoing_checksum, payload);
        out.extend_from_slice(&self.outgoing_checksum.to_be_bytes());
        if out.len() > CSTP_MAX_PAYLOAD_SIZE {
            return Err(OpenConnectError::Compression(format!(
                "compressed deflate packet exceeds CSTP wire limit: {}",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decompress(&mut self, payload: &[u8], max_output: usize) -> Result<Vec<u8>> {
        if payload.len() < 4 {
            return Err(OpenConnectError::Compression(
                "deflate packet missing 4-byte Adler-32 trailer".to_string(),
            ));
        }
        let expected_checksum = u32::from_be_bytes([
            payload[payload.len() - 4],
            payload[payload.len() - 3],
            payload[payload.len() - 2],
            payload[payload.len() - 1],
        ]);
        self.incoming_pending
            .extend_from_slice(&payload[..payload.len() - 4]);

        let mut out = vec![0u8; max_output + 1];
        let mut out_len = 0usize;
        let mut expected_ip_len = 0usize;

        while expected_ip_len == 0 || out_len < expected_ip_len {
            if self.incoming_pending.is_empty() {
                return Err(OpenConnectError::Compression(
                    "truncated deflate packet".to_string(),
                ));
            }
            let max_write = if expected_ip_len > 0 {
                expected_ip_len - out_len
            } else {
                out.len() - out_len
            };
            let before_in = self.decompressor.total_in();
            let before_out = self.decompressor.total_out();
            self.decompressor
                .decompress(
                    &self.incoming_pending,
                    &mut out[out_len..out_len + max_write],
                    FlushDecompress::Sync,
                )
                .map_err(|e| OpenConnectError::Compression(format!("deflate decompress: {e}")))?;
            let consumed = (self.decompressor.total_in() - before_in) as usize;
            let produced = (self.decompressor.total_out() - before_out) as usize;
            self.incoming_pending.drain(..consumed);
            out_len += produced;
            if produced == 0 && consumed == 0 {
                return Err(OpenConnectError::Compression(
                    "deflate decompressor made no progress".to_string(),
                ));
            }
            if expected_ip_len == 0 {
                expected_ip_len = ip_packet_expected_size(&out[..out_len])?;
                if expected_ip_len > max_output {
                    return Err(OpenConnectError::Compression(format!(
                        "decompressed deflate packet exceeds limit: {expected_ip_len}"
                    )));
                }
            }
        }

        out.truncate(out_len);
        self.incoming_checksum = update_adler32(self.incoming_checksum, &out);
        if self.incoming_checksum != expected_checksum {
            return Err(OpenConnectError::Compression(format!(
                "deflate Adler-32 mismatch: expected {expected_checksum:#010x}, got {:#010x}",
                self.incoming_checksum
            )));
        }
        Ok(out)
    }
}

impl Default for DeflateState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn update_adler32(checksum: u32, mut payload: &[u8]) -> u32 {
    const MODULUS: u32 = 65521;
    let mut low = checksum & 0xffff;
    let mut high = checksum >> 16;
    while !payload.is_empty() {
        let block = payload.len().min(5552);
        for &b in &payload[..block] {
            low += u32::from(b);
            high += low;
        }
        low %= MODULUS;
        high %= MODULUS;
        payload = &payload[block..];
    }
    (high << 16) | low
}

pub fn ip_packet_expected_size(payload: &[u8]) -> Result<usize> {
    if payload.is_empty() {
        return Ok(0);
    }
    match payload[0] >> 4 {
        4 => {
            if payload.len() < 4 {
                return Ok(0);
            }
            let sz = u16::from_be_bytes([payload[2], payload[3]]) as usize;
            if sz < 20 {
                return Err(OpenConnectError::Compression(format!(
                    "invalid IPv4 packet length: {sz}"
                )));
            }
            Ok(sz)
        }
        6 => {
            if payload.len() < 6 {
                return Ok(0);
            }
            let sz = 40 + u16::from_be_bytes([payload[4], payload[5]]) as usize;
            Ok(sz)
        }
        v => Err(OpenConnectError::Compression(format!(
            "invalid decompressed IP version: {v}"
        ))),
    }
}

// ============================================================================
// Stac LZS Compressor & Decompressor (OpenConnect `lzs.c` / `lzs.go` parity)
// ============================================================================

const LZS_HASH_TABLE_SIZE: usize = 1 << 16;
const LZS_MAX_HISTORY: usize = 1 << 11;
const LZS_INVALID_OFFSET: u16 = 0xffff;
const LZS_MAX_INPUT_SIZE: usize = 65536;

struct LzsBitWriter<'a> {
    dst: &'a mut [u8],
    bit_offset: usize,
}

impl<'a> LzsBitWriter<'a> {
    fn write(&mut self, value: u32, bit_count: usize) -> Result<()> {
        if bit_count > 32 || self.bit_offset + bit_count > self.dst.len() * 8 {
            return Err(OpenConnectError::Compression(
                "LZS output exceeds destination capacity".to_string(),
            ));
        }
        for i in (0..bit_count).rev() {
            let byte_idx = self.bit_offset / 8;
            let bit_idx = 7 - (self.bit_offset % 8);
            let mask = 1u8 << bit_idx;
            if (value & (1u32 << i)) != 0 {
                self.dst[byte_idx] |= mask;
            } else {
                self.dst[byte_idx] &= !mask;
            }
            self.bit_offset += 1;
        }
        Ok(())
    }
}

struct LzsBitReader<'a> {
    src: &'a [u8],
    bit_offset: usize,
}

impl<'a> LzsBitReader<'a> {
    fn read(&mut self, bit_count: usize) -> Result<u32> {
        if bit_count > 32 || self.bit_offset + bit_count > self.src.len() * 8 {
            return Err(OpenConnectError::Compression(
                "truncated LZS bitstream".to_string(),
            ));
        }
        let mut val = 0u32;
        for _ in 0..bit_count {
            let byte_idx = self.bit_offset / 8;
            let bit_idx = 7 - (self.bit_offset % 8);
            val = (val << 1) | u32::from((self.src[byte_idx] >> bit_idx) & 1);
            self.bit_offset += 1;
        }
        Ok(val)
    }
}

#[inline]
fn lzs_hash(src: &[u8], pos: usize) -> usize {
    ((src[pos] as usize) << 8) | (src[pos + 1] as usize)
}

fn write_lzs_match(writer: &mut LzsBitWriter<'_>, offset: usize, length: usize) -> Result<()> {
    if offset < 0x80 {
        writer.write(0x180 | (offset as u32), 9)?;
    } else {
        writer.write(0x1000 | (offset as u32), 13)?;
    }
    if length < 5 {
        return writer.write((length - 2) as u32, 2);
    }
    if length < 8 {
        return writer.write((length + 7) as u32, 4);
    }
    let mut rem = length + 7;
    while rem >= 30 {
        writer.write(0xff, 8)?;
        rem -= 30;
    }
    if rem >= 15 {
        writer.write((0xf0 + rem - 15) as u32, 8)
    } else {
        writer.write(rem as u32, 4)
    }
}

pub fn compress_lzs(destination: &mut [u8], source: &[u8]) -> Result<usize> {
    if source.len() > LZS_MAX_INPUT_SIZE {
        return Err(OpenConnectError::Compression(
            "LZS input exceeds 65536 bytes".to_string(),
        ));
    }
    let mut hash_table = vec![LZS_INVALID_OFFSET; LZS_HASH_TABLE_SIZE];
    let mut hash_chain = [0u16; LZS_MAX_HISTORY];
    let mut writer = LzsBitWriter {
        dst: destination,
        bit_offset: 0,
    };

    let mut pos = 0usize;
    while pos + 2 < source.len() {
        let h = lzs_hash(source, pos);
        let mut cand = hash_table[h];
        hash_chain[pos & (LZS_MAX_HISTORY - 1)] = cand;
        hash_table[h] = pos as u16;
        if cand == LZS_INVALID_OFFSET || (cand as usize) + LZS_MAX_HISTORY <= pos {
            writer.write(u32::from(source[pos]), 9)?;
            pos += 1;
            continue;
        }

        let mut longest_len = 2usize;
        let mut longest_pos = cand as usize;
        while cand != LZS_INVALID_OFFSET && (cand as usize) + LZS_MAX_HISTORY > pos {
            let cpos = cand as usize;
            let cur_end = pos + longest_len + 1;
            let cand_end = cpos + longest_len + 1;
            if cur_end <= source.len()
                && cand_end <= source.len()
                && source[cpos + 2..cand_end] == source[pos + 2..cur_end]
            {
                longest_pos = cpos;
                let mut mlen = longest_len + 1;
                while pos + mlen < source.len() && source[pos + mlen] == source[cpos + mlen] {
                    mlen += 1;
                }
                longest_len = mlen;
                if pos + longest_len == source.len() {
                    break;
                }
            }
            cand = hash_chain[cpos & (LZS_MAX_HISTORY - 1)];
        }

        write_lzs_match(&mut writer, pos - longest_pos, longest_len)?;
        if pos + longest_len + 2 >= source.len() {
            pos += longest_len;
            break;
        }
        pos += 1;
        for _ in 0..(longest_len - 1) {
            let h2 = lzs_hash(source, pos);
            hash_chain[pos & (LZS_MAX_HISTORY - 1)] = hash_table[h2];
            hash_table[h2] = pos as u16;
            pos += 1;
        }
    }

    if pos + 2 == source.len() {
        let h = lzs_hash(source, pos);
        let cand = hash_table[h];
        if cand != LZS_INVALID_OFFSET && (cand as usize) + LZS_MAX_HISTORY > pos {
            write_lzs_match(&mut writer, pos - (cand as usize), 2)?;
        } else {
            writer.write(u32::from(source[pos]), 9)?;
            writer.write(u32::from(source[pos + 1]), 9)?;
        }
    } else if pos + 1 == source.len() {
        writer.write(u32::from(source[pos]), 9)?;
    }

    writer.write(0xc000, 16)?;
    Ok(writer.bit_offset / 8)
}

pub fn decompress_lzs(destination: &mut [u8], source: &[u8]) -> Result<usize> {
    let mut reader = LzsBitReader {
        src: source,
        bit_offset: 0,
    };
    let mut written = 0usize;
    loop {
        let code = reader.read(9)?;
        if code < 0x100 {
            if written >= destination.len() {
                return Err(OpenConnectError::Compression(
                    "LZS output exceeds destination capacity".to_string(),
                ));
            }
            destination[written] = code as u8;
            written += 1;
            continue;
        }
        if code == 0x180 {
            return Ok(written);
        }
        let mut offset = (code & 0x7f) as usize;
        if code < 0x180 {
            let low = reader.read(4)? as usize;
            offset = (offset << 4) | low;
        }
        if offset == 0 || offset > written {
            return Err(OpenConnectError::Compression(
                "invalid LZS match offset".to_string(),
            ));
        }

        let mut len_code = reader.read(2)? as usize;
        let mut length = len_code + 2;
        if len_code == 3 {
            len_code = reader.read(2)? as usize;
            length = len_code + 5;
            if len_code == 3 {
                length = 8;
                loop {
                    let add = reader.read(4)? as usize;
                    if add > destination.len().saturating_sub(written + length) {
                        return Err(OpenConnectError::Compression(
                            "LZS output exceeds destination capacity".to_string(),
                        ));
                    }
                    length += add;
                    if add != 15 {
                        break;
                    }
                }
            }
        }
        if length > destination.len().saturating_sub(written) {
            return Err(OpenConnectError::Compression(
                "LZS output exceeds destination capacity".to_string(),
            ));
        }
        for _ in 0..length {
            let b = destination[written - offset];
            destination[written] = b;
            written += 1;
        }
    }
}

// ============================================================================
// Pure-Rust Safe LZO1X Decompressor (Pulse / Juniper oNCP ESP nextHeader=5)
// ============================================================================

pub fn decompress_lzo1x(src: &[u8], max_output: usize) -> Result<Vec<u8>> {
    if src.is_empty() {
        return Err(OpenConnectError::Compression("empty LZO1X input".to_string()));
    }
    let mut out = Vec::with_capacity(src.len().saturating_mul(2).min(max_output));
    let mut ip = 0usize;

    let copy_match = |out: &mut Vec<u8>, dist: usize, len: usize, max_out: usize| -> Result<()> {
        if dist == 0 || dist > out.len() || out.len() + len > max_out {
            return Err(OpenConnectError::Compression(
                "invalid LZO1X match bounds".to_string(),
            ));
        }
        for _ in 0..len {
            let b = out[out.len() - dist];
            out.push(b);
        }
        Ok(())
    };

    let mut t = src[ip] as usize;
    let mut skip_first_literal_loop = false;
    if t > 17 {
        ip += 1;
        t -= 17;
        if ip + t > src.len() || out.len() + t > max_output {
            return Err(OpenConnectError::Compression("truncated LZO1X header".to_string()));
        }
        out.extend_from_slice(&src[ip..ip + t]);
        ip += t;
        if ip >= src.len() {
            return Err(OpenConnectError::Compression("truncated LZO1X stream".to_string()));
        }
        t = src[ip] as usize;
        ip += 1;
        if t >= 16 {
            skip_first_literal_loop = true;
        } else {
            if ip >= src.len() {
                return Err(OpenConnectError::Compression("truncated LZO1X M1".to_string()));
            }
            let m_pos_dist = 1 + 0x0800 + (t >> 2) + ((src[ip] as usize) << 2);
            ip += 1;
            copy_match(&mut out, m_pos_dist, 3, max_output)?;
            let trailing = t & 3;
            if trailing > 0 {
                if ip + trailing > src.len() || out.len() + trailing > max_output {
                    return Err(OpenConnectError::Compression("truncated LZO1X literal".to_string()));
                }
                out.extend_from_slice(&src[ip..ip + trailing]);
                ip += trailing;
                if ip >= src.len() {
                    return Err(OpenConnectError::Compression("truncated LZO1X token".to_string()));
                }
                t = src[ip] as usize;
                ip += 1;
                skip_first_literal_loop = true;
            }
        }
    }

    loop {
        if !skip_first_literal_loop {
            if ip >= src.len() {
                return Err(OpenConnectError::Compression("truncated LZO1X literal token".to_string()));
            }
            t = src[ip] as usize;
            ip += 1;
            if t < 16 {
                let mut lit_len = t;
                if lit_len == 0 {
                    lit_len = 15;
                    while ip < src.len() && src[ip] == 0 {
                        lit_len = lit_len.checked_add(255).ok_or_else(|| {
                            OpenConnectError::Compression("LZO1X literal overflow".to_string())
                        })?;
                        ip += 1;
                    }
                    if ip >= src.len() {
                        return Err(OpenConnectError::Compression("truncated LZO1X literal len".to_string()));
                    }
                    lit_len += src[ip] as usize;
                    ip += 1;
                }
                lit_len += 3;
                if ip + lit_len > src.len() || out.len() + lit_len > max_output {
                    return Err(OpenConnectError::Compression("LZO1X literal out of bounds".to_string()));
                }
                out.extend_from_slice(&src[ip..ip + lit_len]);
                ip += lit_len;
                if ip >= src.len() {
                    return Err(OpenConnectError::Compression("truncated LZO1X post-literal".to_string()));
                }
                t = src[ip] as usize;
                ip += 1;
                if t < 16 {
                    if ip >= src.len() {
                        return Err(OpenConnectError::Compression("truncated LZO1X M2".to_string()));
                    }
                    let dist = 1 + 0x0800 + (t >> 2) + ((src[ip] as usize) << 2);
                    ip += 1;
                    copy_match(&mut out, dist, 3, max_output)?;
                    let trailing = t & 3;
                    if trailing == 0 {
                        continue;
                    }
                    if ip + trailing > src.len() || out.len() + trailing > max_output {
                        return Err(OpenConnectError::Compression("LZO1X trailing literal".to_string()));
                    }
                    out.extend_from_slice(&src[ip..ip + trailing]);
                    ip += trailing;
                    if ip >= src.len() {
                        return Err(OpenConnectError::Compression("truncated LZO1X next".to_string()));
                    }
                    t = src[ip] as usize;
                    ip += 1;
                }
            }
        }
        skip_first_literal_loop = false;

        loop {
            let (dist, match_len, low_bits) = if t >= 64 {
                if ip >= src.len() {
                    return Err(OpenConnectError::Compression("truncated LZO1X M2>=64".to_string()));
                }
                let d = 1 + ((t >> 2) & 7) + ((src[ip] as usize) << 3);
                ip += 1;
                let mlen = (t >> 5) + 1;
                (d, mlen, t & 3)
            } else if t >= 32 {
                let mut mlen = t & 31;
                if mlen == 0 {
                    mlen = 31;
                    while ip < src.len() && src[ip] == 0 {
                        mlen = mlen.checked_add(255).ok_or_else(|| {
                            OpenConnectError::Compression("LZO1X M3 len overflow".to_string())
                        })?;
                        ip += 1;
                    }
                    if ip >= src.len() {
                        return Err(OpenConnectError::Compression("truncated LZO1X M3 len".to_string()));
                    }
                    mlen += src[ip] as usize;
                    ip += 1;
                }
                mlen += 2;
                if ip + 2 > src.len() {
                    return Err(OpenConnectError::Compression("truncated LZO1X M3 offset".to_string()));
                }
                let low = src[ip] as usize;
                let high = src[ip + 1] as usize;
                ip += 2;
                let d = 1 + (low >> 2) + (high << 6);
                (d, mlen, low & 3)
            } else if t >= 16 {
                let mut d = (t & 8) << 11;
                let mut mlen = t & 7;
                if mlen == 0 {
                    mlen = 7;
                    while ip < src.len() && src[ip] == 0 {
                        mlen = mlen.checked_add(255).ok_or_else(|| {
                            OpenConnectError::Compression("LZO1X M4 len overflow".to_string())
                        })?;
                        ip += 1;
                    }
                    if ip >= src.len() {
                        return Err(OpenConnectError::Compression("truncated LZO1X M4 len".to_string()));
                    }
                    mlen += src[ip] as usize;
                    ip += 1;
                }
                mlen += 2;
                if ip + 2 > src.len() {
                    return Err(OpenConnectError::Compression("truncated LZO1X M4 offset".to_string()));
                }
                let low = src[ip] as usize;
                let high = src[ip + 1] as usize;
                ip += 2;
                d += (low >> 2) + (high << 6);
                if d == 0 {
                    if mlen != 3 {
                        return Err(OpenConnectError::Compression("invalid LZO1X EOF marker".to_string()));
                    }
                    return Ok(out);
                }
                (d + 0x4000, mlen, low & 3)
            } else {
                if ip >= src.len() {
                    return Err(OpenConnectError::Compression("truncated LZO1X M1 inner".to_string()));
                }
                let d = 1 + (t >> 2) + ((src[ip] as usize) << 2);
                ip += 1;
                (d, 2, t & 3)
            };

            copy_match(&mut out, dist, match_len, max_output)?;
            if low_bits == 0 {
                break;
            }
            if ip + low_bits > src.len() || out.len() + low_bits > max_output {
                return Err(OpenConnectError::Compression("LZO1X match trailing literal".to_string()));
            }
            out.extend_from_slice(&src[ip..ip + low_bits]);
            ip += low_bits;
            if ip >= src.len() {
                return Err(OpenConnectError::Compression("truncated LZO1X match next".to_string()));
            }
            t = src[ip] as usize;
            ip += 1;
        }
    }
}
