// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! YUBICO OTP's block, as `common/crypto.js` opens it (#1955 P5): modhex,
//! one AES-128-ECB block without padding, and the CRC-16 inside it.
//!
//! This decrypts and checks the CRC and nothing else. Whose public identity
//! it is, whether the counter was seen and whether the mechanism is offered
//! are `sts-credentials`' questions. There is no call to YubiCloud: the key
//! never leaves this process.

use openssl::base64;
use openssl::symm::{Cipher, Crypter, Mode};

/// Yubico's modhex alphabet, one character per nibble.
const MODHEX: &[u8; 16] = b"cbdefghijklnrtuv";
/// What the CRC leaves over a whole genuine block.
const CRC_RESIDUAL: u16 = 0xf0b8;
/// The length of a block and of its AES-128 key.
pub const BLOCK_BYTES: usize = 16;

/// `yubiotpModhexDecode()`: none for a text that is empty, odd or holds
/// another character.
// Hot path (asked of every one-time code presented): no span.
pub fn modhex_decode(text: &str) -> Option<Vec<u8>> {
    let nibble = |c: &u8| MODHEX.iter().position(|m| m == c);
    if text.is_empty() || text.len() % 2 != 0 {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some((nibble(&pair[0])? << 4 | nibble(&pair[1])?) as u8))
        .collect()
}

/// `yubiotpModhexEncode()`.
// Hot path (pure, a few bytes): no span.
pub fn modhex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 0x0f])
        .map(|n| MODHEX[usize::from(n)] as char)
        .collect()
}

/// `yubiotpCrc16()`: polynomial 0x8408, initialised to 0xffff.
// Hot path (pure, a few bytes): no span.
pub fn crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0xffff_u16;
    for b in bytes {
        crc ^= u16::from(*b);
        for _ in 0..8 {
            let low = crc & 1;
            crc >>= 1;
            if low == 1 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// The plaintext block's fields. `crc_ok` is reported and not refused, as in
/// Node, so a caller can tell the checks apart.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub private_id: [u8; 6],
    /// The use counter as sent, its Caps Lock flag (0x8000) included.
    pub use_counter: u16,
    pub session: u8,
    pub timestamp_low: u16,
    pub timestamp_high: u8,
    pub random: u16,
    pub crc: u16,
    pub crc_ok: bool,
}

/// One AES-128-ECB block, no padding.
fn aes(key: &[u8], block: &[u8], mode: Mode) -> Option<[u8; BLOCK_BYTES]> {
    if key.len() != BLOCK_BYTES || block.len() != BLOCK_BYTES {
        return None;
    }
    let mut c = Crypter::new(Cipher::aes_128_ecb(), mode, key, None).ok()?;
    c.pad(false);
    let mut out = [0; BLOCK_BYTES * 2];
    let n = c.update(block, &mut out).ok()?;
    let n = n + c.finalize(&mut out[n..]).ok()?;
    out[..n].try_into().ok()
}

/// `yubiotpDecrypt()`: none for a key or a block of another length.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decrypt(key: &[u8], block: &[u8]) -> Option<Block> {
    let p = aes(key, block, Mode::Decrypt)?;
    let word = |at: usize| u16::from_le_bytes([p[at], p[at + 1]]);
    Some(Block {
        private_id: [p[0], p[1], p[2], p[3], p[4], p[5]],
        use_counter: word(6),
        timestamp_low: word(8),
        timestamp_high: p[10],
        session: p[11],
        random: word(12),
        crc: word(14),
        crc_ok: crc16(&p) == CRC_RESIDUAL,
    })
}

/// `yubiotpEncrypt()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encrypt(key: &[u8], plain: &[u8]) -> Option<[u8; BLOCK_BYTES]> {
    aes(key, plain, Mode::Encrypt)
}

/// A YK-VAL client's key as its operator is given it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_key(bytes: &[u8]) -> String {
    base64::encode_block(bytes)
}

/// `yubiotpHmacSha1()`: the signature of YK-VAL 2.0, whose algorithm the
/// protocol fixes, under a client's key. `None` for a key that is not
/// base64 or is empty: what an empty key signs, anybody can sign.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hmac_sha1(key: &str, message: &str) -> Option<String> {
    let key = base64::decode_block(key)
        .map_err(|e| tracing::debug!("a client's key did not decode: {e}"))
        .ok()?;
    let signed = crate::krb5::hmac("SHA-1", &key, message.as_bytes());
    signed.ok().map(|mac| base64::encode_block(&mac))
}
