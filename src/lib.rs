use std::time::{SystemTime, UNIX_EPOCH};

// Epoch de référence : 1er janvier 2026 à 00:00:00 UTC
pub const EPOCH_2026: u64 = 1767225600;
pub const SECONDS_PER_DAY: u64 = 86400;

// Alphabet Base58 (sans 0, O, I, l)
pub const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Debug, PartialEq, Eq)]
pub enum PolyLicenseError {
    InvalidFormat,
    InvalidChecksum,
    WrongProductOrTampered,
    Expired,
}

/// Vérifie la validité d'une licence et retourne le nombre de jours restants
pub fn verify_poly_serial(
    serial: &str,
    expected_product_id: &str,
    salt1: &[u8],
    salt2: &[u8]
) -> Result<u16, PolyLicenseError> {
    let cleaned: String = serial
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect();

    let mut raw = decode_base58(&cleaned).ok_or(PolyLicenseError::InvalidFormat)?;
    if raw.len() != 14 {
        return Err(PolyLicenseError::InvalidFormat);
    }

    // 1. Contrôle immédiat de l'intégrité de saisie (CRC16 global)
    let expected_crc = u16::from_be_bytes([raw[12], raw[13]]);
    if crc16_ccitt(&raw[0..12]) != expected_crc {
        return Err(PolyLicenseError::InvalidChecksum);
    }

    // 2. Extraction du nonce et dé-brouillage XOR
    let nonce = u16::from_be_bytes([raw[0], raw[1]]);
    let mask = derive_xor_mask(nonce);
    for i in 0..10 {
        raw[2 + i] ^= mask[i];
    }

    let exp_days = u16::from_be_bytes([raw[2], raw[3]]);
    let sig1 = u32::from_be_bytes(raw[4..8].try_into().unwrap());
    let sig2 = u32::from_be_bytes(raw[8..12].try_into().unwrap());

    // 3. Vérification des signatures polynomiales pour ce logiciel
    let (calc_sig1, calc_sig2) = compute_signatures(expected_product_id, nonce, exp_days, salt1, salt2);
    if sig1 != calc_sig1 || sig2 != calc_sig2 {
        return Err(PolyLicenseError::WrongProductOrTampered);
    }

    // 4. Vérification de la date d'expiration
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let today_days = unix_to_days_2026(now_ts);

    if today_days > exp_days {
        return Err(PolyLicenseError::Expired);
    }

    Ok(exp_days - today_days)
}

// --- Primitives partagées avec le générateur ---

pub fn compute_signatures(product_id: &str, nonce: u16, exp_days: u16, salt1: &[u8], salt2: &[u8]) -> (u32, u32) {
    let mut buf1 = Vec::new();
    buf1.extend_from_slice(&nonce.to_le_bytes());
    buf1.extend_from_slice(&salt1);
    buf1.extend_from_slice(product_id.as_bytes());
    buf1.extend_from_slice(&exp_days.to_be_bytes());
    let sig1 = crc32_ieee(&buf1);

    let mut buf2 = Vec::new();
    buf2.extend_from_slice(&exp_days.to_le_bytes());
    buf2.extend_from_slice(product_id.as_bytes());
    buf2.extend_from_slice(&salt2);
    buf2.extend_from_slice(&nonce.to_be_bytes());
    let crc16 = crc16_ccitt(&buf2) as u32;
    let fnv16 = (fnv1a_32(&buf2) >> 16) as u32;
    let sig2 = (crc16 << 16) | fnv16;

    (sig1, sig2)
}

pub fn derive_xor_mask(nonce: u16) -> [u8; 10] {
    let mut z = (nonce as u64).wrapping_add(0x9E3779B97F4A7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    let b1 = (z ^ (z >> 31)).to_le_bytes();
    let b2 = z.wrapping_mul(0x517CC1B727220A95).to_le_bytes();

    let mut mask = [0u8; 10];
    mask[0..8].copy_from_slice(&b1);
    mask[8..10].copy_from_slice(&b2[0..2]);
    mask
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFFFFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB88320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C9DC5;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

pub fn unix_to_days_2026(ts: u64) -> u16 {
    (ts.saturating_sub(EPOCH_2026) / SECONDS_PER_DAY) as u16
}

fn decode_base58(input: &str) -> Option<Vec<u8>> {
    let zeros = input
        .bytes()
        .take_while(|&b| b == BASE58_ALPHABET[0])
        .count();
    let mut buf = vec![0u8; input.len() * 733 / 1000 + 1];
    for b in input.bytes() {
        let val = BASE58_ALPHABET.iter().position(|&c| c == b)? as u32;
        let mut carry = val;
        for digit in buf.iter_mut().rev() {
            carry += (*digit as u32) * 58;
            *digit = (carry & 0xFF) as u8;
            carry >>= 8;
        }
    }
    let it = buf.iter().skip_while(|&&d| d == 0);
    let mut out = vec![0u8; zeros];
    out.extend(it);
    Some(out)
}
