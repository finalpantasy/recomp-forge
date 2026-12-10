//! NCA header decryption with a user-supplied keys file, and section table listing.
//!
//! Only the header (AES-128-XTS) is handled. Section data needs key-area keys the user must
//! derive themselves; this crate neither ships nor derives any key.

use crate::{rd_u32, rd_u64};
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use std::collections::HashMap;

/// Parse hactool-style `name = hex` lines (`#` and `;` start comments).
pub fn parse_keys(text: &str) -> HashMap<String, Vec<u8>> {
    let mut m = HashMap::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            if let Some(b) = crate::unhex(v) {
                m.insert(k.trim().to_ascii_lowercase(), b);
            }
        }
    }
    m
}

fn mul_alpha(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for b in t.iter_mut() {
        let c = *b >> 7;
        *b = (*b << 1) | carry;
        carry = c;
    }
    if carry != 0 {
        t[0] ^= 0x87;
    }
}

/// AES-128-XTS over `data` (a multiple of 16 bytes) with Nintendo's big-endian sector tweak.
/// `key` is 32 bytes: data key then tweak key. `sector` is the index of the first 0x200 sector.
pub fn xts(key: &[u8], data: &mut [u8], sector: u128, encrypt: bool) -> Result<()> {
    ensure!(key.len() == 32, "XTS key must be 32 bytes");
    ensure!(data.len() % 16 == 0, "XTS data must be a multiple of 16 bytes");
    let k1 = Aes128::new(GenericArray::from_slice(&key[..16]));
    let k2 = Aes128::new(GenericArray::from_slice(&key[16..]));
    for (si, sec) in data.chunks_mut(0x200).enumerate() {
        let mut t: [u8; 16] = (sector + si as u128).to_be_bytes();
        k2.encrypt_block(GenericArray::from_mut_slice(&mut t));
        for blk in sec.chunks_mut(16) {
            for (b, x) in blk.iter_mut().zip(&t) {
                *b ^= x;
            }
            let g = GenericArray::from_mut_slice(blk);
            if encrypt {
                k1.encrypt_block(g)
            } else {
                k1.decrypt_block(g)
            }
            for (b, x) in blk.iter_mut().zip(&t) {
                *b ^= x;
            }
            mul_alpha(&mut t);
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct NcaSection {
    pub index: usize,
    pub offset: u64,
    pub size: u64,
    pub fs_type: u8,
    pub hash_type: u8,
    /// 1 none, 2 XTS, 3 CTR, 4 BKTR.
    pub encryption_type: u8,
}

#[derive(Debug, Serialize)]
pub struct NcaInfo {
    pub magic: String,
    pub distribution: u8,
    pub content_type: u8,
    pub content_size: u64,
    pub program_id: String,
    pub key_generation: u8,
    pub rights_id: String,
    pub sections: Vec<NcaSection>,
}

/// Decrypt the 0xC00-byte header with `header_key` (32 bytes) and parse it.
pub fn parse_header(file: &[u8], header_key: &[u8]) -> Result<NcaInfo> {
    ensure!(file.len() >= 0xC00, "file shorter than an NCA header");
    let mut h = file[..0xC00].to_vec();
    xts(header_key, &mut h[..0x400], 0, false)?;
    let magic: [u8; 4] = h[0x200..0x204].try_into().unwrap();
    match &magic {
        b"NCA3" => xts(header_key, &mut h[0x400..], 2, false)?,
        b"NCA2" => {
            for i in 0..4 {
                let r = 0x400 + i * 0x200..0x600 + i * 0x200;
                xts(header_key, &mut h[r], 0, false)?;
            }
        }
        _ => bail!("header magic is not NCA2/NCA3 after decryption (wrong header_key, or NCA0)"),
    }
    let mut sections = Vec::new();
    for i in 0..4 {
        let p = 0x240 + 0x10 * i;
        let (s, e) = (rd_u32(&h, p).unwrap() as u64, rd_u32(&h, p + 4).unwrap() as u64);
        if e <= s {
            continue;
        }
        let f = 0x400 + 0x200 * i;
        sections.push(NcaSection {
            index: i,
            offset: s * 0x200,
            size: (e - s) * 0x200,
            fs_type: h[f + 2],
            hash_type: h[f + 3],
            encryption_type: h[f + 4],
        });
    }
    Ok(NcaInfo {
        magic: String::from_utf8_lossy(&magic).into_owned(),
        distribution: h[0x204],
        content_type: h[0x205],
        content_size: rd_u64(&h, 0x208).unwrap(),
        program_id: format!("{:016x}", rd_u64(&h, 0x210).unwrap()),
        key_generation: h[0x206].max(h[0x220]),
        rights_id: crate::hex(&h[0x230..0x240]),
        sections,
    })
}

pub fn header_key_from(keys: &HashMap<String, Vec<u8>>) -> Result<&[u8]> {
    keys.get("header_key").map(|v| v.as_slice()).filter(|v| v.len() == 32).context("keys file has no 32-byte header_key")
}
