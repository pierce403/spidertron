//! Decoder operations that take parameters or need more than a byte-to-byte table:
//! ROT13/ROT47, Base32 (RFC 4648), Z85 (ZeroMQ RFC 32), AES-CBC and Hashids.

use crate::codec::CodecError;
use serde::{Deserialize, Serialize};

/// Rotate ASCII letters by 13; every other byte is unchanged. ROT13 is its own inverse.
pub fn rot13(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&b| match b {
            b'a'..=b'z' => (b - b'a' + 13) % 26 + b'a',
            b'A'..=b'Z' => (b - b'A' + 13) % 26 + b'A',
            other => other,
        })
        .collect()
}

/// Rotate printable ASCII (`!` to `~`) by 47; every other byte is unchanged. Its own inverse.
pub fn rot47(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&b| if (33..=126).contains(&b) { 33 + (b - 33 + 47) % 94 } else { b })
        .collect()
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 Base32 with `=` padding.
pub fn base32_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().div_ceil(5) * 8);
    for chunk in input.chunks(5) {
        let mut block = [0u8; 5];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes([0, 0, 0, block[0], block[1], block[2], block[3], block[4]]);
        let symbols = (chunk.len() * 8).div_ceil(5);
        for i in 0..8 {
            if i < symbols {
                out.push(BASE32_ALPHABET[((bits >> (35 - i * 5)) & 31) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// RFC 4648 Base32. Letters may be either case, padding may be missing, and ASCII whitespace
/// is ignored; any other character outside the alphabet is an error.
pub fn base32_decode(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut symbols = Vec::with_capacity(input.len());
    let mut padding_seen = false;
    for (offset, &b) in input.iter().enumerate() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            padding_seen = true;
            continue;
        }
        if padding_seen {
            return Err(CodecError::Decode(format!("base32: data after padding at offset {offset}")));
        }
        let value = match b.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => {
                return Err(CodecError::Decode(format!(
                    "base32: byte 0x{b:02x} at offset {offset} is not in the RFC 4648 alphabet"
                )))
            }
        };
        symbols.push(value);
    }
    if matches!(symbols.len() % 8, 1 | 3 | 6) {
        return Err(CodecError::Decode(format!(
            "base32: {} symbols cannot end a group (a final group has 2, 4, 5, 7 or 8)",
            symbols.len()
        )));
    }
    let mut out = Vec::with_capacity(symbols.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for value in symbols {
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

const Z85_ALPHABET: &[u8; 85] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

/// ZeroMQ Z85 (RFC 32). The input length must be a multiple of 4.
pub fn z85_encode(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    if input.len() % 4 != 0 {
        return Err(CodecError::Decode(format!(
            "z85: input is {} bytes; Z85 encodes whole 4-byte blocks only",
            input.len()
        )));
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 5);
    for block in input.chunks(4) {
        let mut value = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
        let mut chars = [0u8; 5];
        for slot in chars.iter_mut().rev() {
            *slot = Z85_ALPHABET[(value % 85) as usize];
            value /= 85;
        }
        out.extend_from_slice(&chars);
    }
    Ok(out)
}

/// ZeroMQ Z85 (RFC 32). ASCII whitespace is ignored; the remaining length must be a multiple of 5.
pub fn z85_decode(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let symbols: Vec<u8> = input.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    if symbols.len() % 5 != 0 {
        return Err(CodecError::Decode(format!(
            "z85: input is {} characters; Z85 decodes whole 5-character groups only",
            symbols.len()
        )));
    }
    let mut out = Vec::with_capacity(symbols.len() / 5 * 4);
    for (group, chunk) in symbols.chunks(5).enumerate() {
        let mut value: u64 = 0;
        for &c in chunk {
            let digit = Z85_ALPHABET.iter().position(|&a| a == c).ok_or_else(|| {
                CodecError::Decode(format!("z85: byte 0x{c:02x} in group {group} is not in the Z85 alphabet"))
            })?;
            value = value * 85 + digit as u64;
        }
        if value > u64::from(u32::MAX) {
            return Err(CodecError::Decode(format!("z85: group {group} encodes a value larger than 32 bits")));
        }
        out.extend_from_slice(&(value as u32).to_be_bytes());
    }
    Ok(out)
}

/// Block padding for AES-CBC.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CbcPadding {
    #[default]
    Pkcs7,
    None,
}

fn aes_key_iv(key: &[u8], iv: &[u8]) -> Result<(), CodecError> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(CodecError::Decode(format!(
            "aes-cbc: the key is {} bytes; AES needs 16, 24 or 32",
            key.len()
        )));
    }
    if iv.len() != 16 {
        return Err(CodecError::Decode(format!("aes-cbc: the IV is {} bytes; it must be 16", iv.len())));
    }
    Ok(())
}

/// AES-CBC decryption. Errors never contain the key, the IV or any decrypted bytes.
pub fn aes_cbc_decrypt(input: &[u8], key: &[u8], iv: &[u8], padding: CbcPadding) -> Result<Vec<u8>, CodecError> {
    use cbc::cipher::block_padding::{NoPadding, Pkcs7};
    use cbc::cipher::{BlockDecryptMut, KeyIvInit};
    aes_key_iv(key, iv)?;
    if input.is_empty() || input.len() % 16 != 0 {
        return Err(CodecError::Decode(format!(
            "aes-cbc: the ciphertext is {} bytes; it must be a nonzero multiple of 16",
            input.len()
        )));
    }
    let bad_padding = || CodecError::Decode("aes-cbc: the padding is not valid PKCS#7 (wrong key or IV, or not padded)".into());
    macro_rules! run {
        ($cipher:ty) => {{
            let dec = cbc::Decryptor::<$cipher>::new_from_slices(key, iv).map_err(|_| CodecError::Decode("aes-cbc: bad key or IV length".into()))?;
            match padding {
                CbcPadding::Pkcs7 => dec.decrypt_padded_vec_mut::<Pkcs7>(input).map_err(|_| bad_padding()),
                CbcPadding::None => dec.decrypt_padded_vec_mut::<NoPadding>(input).map_err(|_| bad_padding()),
            }
        }};
    }
    match key.len() {
        16 => run!(aes::Aes128),
        24 => run!(aes::Aes192),
        _ => run!(aes::Aes256),
    }
}

/// AES-CBC encryption. Without padding the input must be whole 16-byte blocks.
pub fn aes_cbc_encrypt(input: &[u8], key: &[u8], iv: &[u8], padding: CbcPadding) -> Result<Vec<u8>, CodecError> {
    use cbc::cipher::block_padding::{NoPadding, Pkcs7};
    use cbc::cipher::{BlockEncryptMut, KeyIvInit};
    aes_key_iv(key, iv)?;
    if padding == CbcPadding::None && input.len() % 16 != 0 {
        return Err(CodecError::Decode(format!(
            "aes-cbc: the input is {} bytes; without padding it must be a multiple of 16",
            input.len()
        )));
    }
    macro_rules! run {
        ($cipher:ty) => {{
            let enc = cbc::Encryptor::<$cipher>::new_from_slices(key, iv).map_err(|_| CodecError::Decode("aes-cbc: bad key or IV length".into()))?;
            Ok(match padding {
                CbcPadding::Pkcs7 => enc.encrypt_padded_vec_mut::<Pkcs7>(input),
                CbcPadding::None => enc.encrypt_padded_vec_mut::<NoPadding>(input),
            })
        }};
    }
    match key.len() {
        16 => run!(aes::Aes128),
        24 => run!(aes::Aes192),
        _ => run!(aes::Aes256),
    }
}

pub const HASHIDS_DEFAULT_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
const HASHIDS_SEPARATORS: &str = "cfhistuCFHISTU";

/// A configured Hashids codec, following the reference algorithm (hashids.js 1.x / hashids.org).
#[derive(Debug, Clone)]
pub struct Hashids {
    salt: Vec<char>,
    min_length: usize,
    alphabet: Vec<char>,
    seps: Vec<char>,
    guards: Vec<char>,
}

fn consistent_shuffle(alphabet: &mut [char], salt: &[char]) {
    if salt.is_empty() || alphabet.len() < 2 {
        return;
    }
    let mut v = 0usize;
    let mut p = 0usize;
    for i in (1..alphabet.len()).rev() {
        v %= salt.len();
        let integer = salt[v] as usize;
        p += integer;
        let j = (integer + v + p) % i;
        alphabet.swap(i, j);
        v += 1;
    }
}

impl Hashids {
    pub fn new(salt: &str, min_length: usize, alphabet: &str) -> Result<Self, CodecError> {
        if min_length > 1024 {
            return Err(CodecError::Decode("hashids: min_length above 1024 is not supported".into()));
        }
        let mut unique: Vec<char> = Vec::new();
        for c in alphabet.chars() {
            if !unique.contains(&c) {
                unique.push(c);
            }
        }
        if unique.len() < 16 {
            return Err(CodecError::Decode("hashids: the alphabet needs at least 16 unique characters".into()));
        }
        if unique.iter().any(|c| c.is_whitespace()) {
            return Err(CodecError::Decode("hashids: the alphabet cannot contain spaces".into()));
        }
        let salt: Vec<char> = salt.chars().collect();
        let mut seps: Vec<char> = HASHIDS_SEPARATORS.chars().filter(|c| unique.contains(c)).collect();
        let mut alphabet: Vec<char> = unique.into_iter().filter(|c| !seps.contains(c)).collect();
        consistent_shuffle(&mut seps, &salt);
        if seps.is_empty() || alphabet.len() as f64 / seps.len() as f64 > 3.5 {
            let mut seps_len = (alphabet.len() as f64 / 3.5).ceil() as usize;
            if seps_len == 1 {
                seps_len += 1;
            }
            if seps_len > seps.len() {
                let diff = (seps_len - seps.len()).min(alphabet.len());
                seps.extend(alphabet.drain(..diff));
            } else {
                seps.truncate(seps_len);
            }
        }
        consistent_shuffle(&mut alphabet, &salt);
        let guard_count = (alphabet.len() as f64 / 12.0).ceil() as usize;
        let guards: Vec<char> = if alphabet.len() < 3 {
            seps.drain(..guard_count.min(seps.len())).collect()
        } else {
            alphabet.drain(..guard_count).collect()
        };
        Ok(Self { salt, min_length, alphabet, seps, guards })
    }

    fn to_alphabet(mut number: u64, alphabet: &[char]) -> Vec<char> {
        let base = alphabet.len() as u64;
        let mut out = Vec::new();
        loop {
            out.push(alphabet[(number % base) as usize]);
            number /= base;
            if number == 0 {
                break;
            }
        }
        out.reverse();
        out
    }

    fn from_alphabet(input: &[char], alphabet: &[char]) -> Option<u64> {
        let base = alphabet.len() as u64;
        input.iter().try_fold(0u64, |acc, c| {
            let digit = alphabet.iter().position(|a| a == c)? as u64;
            acc.checked_mul(base)?.checked_add(digit)
        })
    }

    pub fn encode(&self, numbers: &[u64]) -> String {
        if numbers.is_empty() {
            return String::new();
        }
        let mut alphabet = self.alphabet.clone();
        let ids_int: u64 = numbers
            .iter()
            .enumerate()
            .fold(0u64, |acc, (i, n)| acc.wrapping_add(n % (i as u64 + 100)));
        let lottery = alphabet[(ids_int % alphabet.len() as u64) as usize];
        let mut ret = vec![lottery];
        for (i, &number) in numbers.iter().enumerate() {
            let mut buffer = vec![lottery];
            buffer.extend_from_slice(&self.salt);
            buffer.extend_from_slice(&alphabet);
            buffer.truncate(alphabet.len());
            consistent_shuffle(&mut alphabet, &buffer);
            let last = Self::to_alphabet(number, &alphabet);
            ret.extend_from_slice(&last);
            if i + 1 < numbers.len() {
                let reduced = number % (last[0] as u64 + i as u64);
                ret.push(self.seps[(reduced % self.seps.len() as u64) as usize]);
            }
        }
        if ret.len() < self.min_length && !self.guards.is_empty() {
            let index = (ids_int.wrapping_add(ret[0] as u64) % self.guards.len() as u64) as usize;
            ret.insert(0, self.guards[index]);
            if ret.len() < self.min_length {
                let index = (ids_int.wrapping_add(ret[2] as u64) % self.guards.len() as u64) as usize;
                ret.push(self.guards[index]);
            }
        }
        let half = alphabet.len() / 2;
        while ret.len() < self.min_length {
            let key = alphabet.clone();
            consistent_shuffle(&mut alphabet, &key);
            let mut grown: Vec<char> = alphabet[half..].to_vec();
            grown.extend_from_slice(&ret);
            grown.extend_from_slice(&alphabet[..half]);
            ret = grown;
            let excess = ret.len().saturating_sub(self.min_length);
            if excess > 0 {
                let start = excess / 2;
                ret = ret[start..start + self.min_length].to_vec();
            }
        }
        ret.into_iter().collect()
    }

    /// Decode a hash. A hash that does not re-encode to itself decodes to nothing, as in the
    /// reference implementation.
    pub fn decode(&self, hash: &str) -> Vec<u64> {
        let chars: Vec<char> = hash.chars().collect();
        if chars.is_empty() || chars.len() > 4096 {
            return Vec::new();
        }
        let parts: Vec<&[char]> = chars.split(|c| self.guards.contains(c)).collect();
        let core = if parts.len() == 2 || parts.len() == 3 { parts[1] } else { parts[0] };
        let Some((&lottery, rest)) = core.split_first() else {
            return Vec::new();
        };
        let mut alphabet = self.alphabet.clone();
        let mut numbers = Vec::new();
        for sub in rest.split(|c| self.seps.contains(c)) {
            let mut buffer = vec![lottery];
            buffer.extend_from_slice(&self.salt);
            buffer.extend_from_slice(&alphabet);
            buffer.truncate(alphabet.len());
            consistent_shuffle(&mut alphabet, &buffer);
            match Self::from_alphabet(sub, &alphabet) {
                Some(n) => numbers.push(n),
                None => return Vec::new(),
            }
        }
        if self.encode(&numbers) != hash {
            return Vec::new();
        }
        numbers
    }
}

/// Parse a list of non-negative integers separated by commas, spaces or newlines.
pub fn parse_number_list(input: &[u8]) -> Result<Vec<u64>, CodecError> {
    let text = std::str::from_utf8(input).map_err(|_| CodecError::Decode("hashids: the number list is not text".into()))?;
    let numbers: Result<Vec<u64>, _> = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>())
        .collect();
    let numbers = numbers.map_err(|_| CodecError::Decode("hashids: give non-negative integers separated by commas or spaces".into()))?;
    if numbers.is_empty() {
        return Err(CodecError::Decode("hashids: no numbers to encode".into()));
    }
    if numbers.len() > 1024 {
        return Err(CodecError::Decode("hashids: more than 1024 numbers".into()));
    }
    Ok(numbers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot_ciphers_are_self_inverse() {
        assert_eq!(rot13(b"Hello, World! 123"), b"Uryyb, Jbeyq! 123");
        assert_eq!(rot13(&rot13(b"\x00\xffAbZz")), b"\x00\xffAbZz");
        assert_eq!(rot47(b"Hello"), b"w6==@");
        assert_eq!(rot47(&rot47(b"The ~ Quick! \xff")), b"The ~ Quick! \xff");
    }

    #[test]
    fn base32_matches_rfc4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "MY======"),
            ("fo", "MZXQ===="),
            ("foo", "MZXW6==="),
            ("foob", "MZXW6YQ="),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI======"),
        ] {
            assert_eq!(base32_encode(plain.as_bytes()), encoded.as_bytes());
            assert_eq!(base32_decode(encoded.as_bytes()).unwrap(), plain.as_bytes());
        }
        assert_eq!(base32_decode(b"mzxw6ytboi").unwrap(), b"foobar");
        assert!(base32_decode(b"MZXW6YT1").is_err());
        assert!(base32_decode(b"MZX").is_err());
        assert!(base32_decode(b"MY==MY==").is_err());
    }

    #[test]
    fn z85_matches_the_rfc32_vector_and_rejects_bad_lengths() {
        let bytes = [0x86, 0x4F, 0xD2, 0x6F, 0xB5, 0x59, 0xF7, 0x5B];
        assert_eq!(z85_encode(&bytes).unwrap(), b"HelloWorld");
        assert_eq!(z85_decode(b"HelloWorld").unwrap(), bytes);
        let all: Vec<u8> = (0u8..=255).collect();
        assert_eq!(z85_decode(&z85_encode(&all).unwrap()).unwrap(), all);
        assert!(z85_encode(b"abc").is_err());
        assert!(z85_decode(b"Hello").is_ok());
        assert!(z85_decode(b"Hell").is_err());
        assert!(z85_decode(b"Hell~").is_err());
        assert!(z85_decode(b"#####").is_err(), "a group above 2^32 - 1");
    }

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn aes_cbc_matches_nist_sp800_38a() {
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        // F.2.1 / F.2.2 (AES-128), first two blocks.
        let k128 = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let c128 = hex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2");
        assert_eq!(aes_cbc_encrypt(&plain, &k128, &iv, CbcPadding::None).unwrap(), c128);
        assert_eq!(aes_cbc_decrypt(&c128, &k128, &iv, CbcPadding::None).unwrap(), plain);
        // F.2.5 / F.2.6 (AES-256), first two blocks.
        let k256 = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let c256 = hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
        assert_eq!(aes_cbc_encrypt(&plain, &k256, &iv, CbcPadding::None).unwrap(), c256);
        assert_eq!(aes_cbc_decrypt(&c256, &k256, &iv, CbcPadding::None).unwrap(), plain);
    }

    #[test]
    fn aes_cbc_pkcs7_matches_openssl() {
        // printf 'attack at dawn' | openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f \
        //   -iv 0f0e0d0c0b0a09080706050403020100 | xxd -p
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let iv = hex("0f0e0d0c0b0a09080706050403020100");
        let expected = hex(OPENSSL_PKCS7_VECTOR);
        assert_eq!(aes_cbc_encrypt(b"attack at dawn", &key, &iv, CbcPadding::Pkcs7).unwrap(), expected);
        assert_eq!(aes_cbc_decrypt(&expected, &key, &iv, CbcPadding::Pkcs7).unwrap(), b"attack at dawn");
        let wrong = hex("ffffffffffffffffffffffffffffffff");
        let err = aes_cbc_decrypt(&expected, &wrong, &iv, CbcPadding::Pkcs7).unwrap_err().to_string();
        assert!(err.contains("padding") && !err.contains("ffff"), "{err}");
        assert!(aes_cbc_decrypt(&expected[..15], &key, &iv, CbcPadding::Pkcs7).is_err());
        assert!(aes_cbc_decrypt(&expected, &key[..15], &iv, CbcPadding::Pkcs7).is_err());
        assert!(aes_cbc_encrypt(b"short", &key, &iv, CbcPadding::None).is_err());
    }

    const OPENSSL_PKCS7_VECTOR: &str = "400a07a976bd97776e4d3e6b1749dc50";

    #[test]
    fn hashids_match_the_published_examples() {
        let h = Hashids::new("this is my salt", 0, HASHIDS_DEFAULT_ALPHABET).unwrap();
        assert_eq!(h.encode(&[12345]), "NkK9");
        assert_eq!(h.decode("NkK9"), vec![12345]);
        assert_eq!(h.encode(&[1, 2, 3]), "laHquq");
        assert_eq!(h.decode("laHquq"), vec![1, 2, 3]);
        let padded = Hashids::new("this is my salt", 8, HASHIDS_DEFAULT_ALPHABET).unwrap();
        assert_eq!(padded.encode(&[1]), "gB0NV05e");
        assert_eq!(padded.decode("gB0NV05e"), vec![1]);
        let hexish = Hashids::new("this is my salt", 0, "0123456789abcdef").unwrap();
        assert_eq!(hexish.encode(&[1234567]), "b332db5");
        assert_eq!(h.decode("NkK8"), Vec::<u64>::new(), "a hash that does not re-encode decodes to nothing");
        assert!(Hashids::new("", 0, "abc").is_err());
        assert!(Hashids::new("", 0, "abcdefghijklmno p").is_err());
    }

    #[test]
    fn hashids_match_the_reference_package() {
        for (salt, min, alphabet, numbers, hash) in HASHIDS_REFERENCE {
            let h = Hashids::new(salt, *min, alphabet).unwrap();
            assert_eq!(h.encode(numbers), *hash, "salt {salt:?} min {min} numbers {numbers:?}");
            assert_eq!(h.decode(hash), numbers.to_vec());
        }
    }

    // Generated with the `hashids` Python package 1.3: `Hashids(salt, min_length, alphabet).encode(*numbers)`.
    const HASHIDS_REFERENCE: &[(&str, usize, &str, &[u64], &str)] = &[
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[0], "5x"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[1], "NV"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[99], "kKg"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[4294967296], "D54yen6"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[1, 2, 3], "laHquq"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[0, 0, 0], "5xUEUK"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[123456789, 987654321], "YVrYbkca9LlRa"),
        ("this is my salt", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[9007199254740992], "262mm1m4J9Z"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[0], "gY"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[1], "jR"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[99], "wjR"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[4294967296], "qExOgK7"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[1, 2, 3], "o2fXhV"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[0, 0, 0], "gYcxcr"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[123456789, 987654321], "Mr0NDZt6n7Eq6"),
        ("", 0, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[9007199254740992], "mNWyy8yjQYE"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[0], "5v8nEoRmgokZ"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[1], "R376bkDQB1WV"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[99], "k4y0QnrYQOdn"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[4294967296], "qobp5JzLaGQV"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[1, 2, 3], "p9EyBH5trbea"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[0, 0, 0], "MVEoRFzF9mgX"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[123456789, 987654321], "0Zl1j2sJBXgZJ"),
        ("pepper", 12, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", &[9007199254740992], "Q9oyllrl4wNR"),
        ("x", 30, "0123456789abcdef", &[0], "d7bda2be76592b434e3a8de765489e"),
        ("x", 30, "0123456789abcdef", &[1], "ae65e42adb8ae623e93d475997b86d"),
        ("x", 30, "0123456789abcdef", &[99], "7bda2be76592b434ae3a8de765489e"),
        ("x", 30, "0123456789abcdef", &[4294967296], "54b2e28a7d359b655562253b695487"),
        ("x", 30, "0123456789abcdef", &[1, 2, 3], "6a29875b9a4d389c20937268eb5ed4"),
        ("x", 30, "0123456789abcdef", &[0, 0, 0], "9eb756ad9b2434ef4fb38567ed8a24"),
        ("x", 30, "0123456789abcdef", &[123456789, 987654321], "26ebd3e28b2e6571482a8674a3a498"),
        ("x", 30, "0123456789abcdef", &[9007199254740992], "de5b2739ad4e948726ddaba739a486"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[0], "9VLP0"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[1], "80XO0"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[99], "V192Y"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[4294967296], "L9XWWZ1O"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[1, 2, 3], "E8S1IQ"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[0, 0, 0], "LPFQFG"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[123456789, 987654321], "8Q3EZLRFRGZ68DE"),
        ("salt!", 5, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", &[9007199254740992], "JZDQ7M96ZO758"),
    ];
}

#[cfg(test)]
mod differential {
    /// Compares against a corpus generated by the reference `hashids` Python package.
    /// Run with SPIDERTRON_HASHIDS_CORPUS=<file of salt\tmin\talphabet\tnumbers\thash lines>.
    #[test]
    fn hashids_corpus_when_configured() {
        let Ok(path) = std::env::var("SPIDERTRON_HASHIDS_CORPUS") else { return };
        let text = std::fs::read_to_string(path).unwrap();
        let mut count = 0;
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let h = super::Hashids::new(f[0], f[1].parse().unwrap(), f[2]).unwrap();
            let numbers: Vec<u64> = f[3].split(',').map(|n| n.parse().unwrap()).collect();
            assert_eq!(h.encode(&numbers), f[4], "{line}");
            assert_eq!(h.decode(f[4]), numbers, "{line}");
            count += 1;
        }
        eprintln!("hashids corpus: {count} cases agree");
    }
}
