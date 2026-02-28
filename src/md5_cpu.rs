const A0: u32 = 0x67452301;
const B0: u32 = 0xefcdab89;
const C0: u32 = 0x98badcfe;
const D0: u32 = 0x10325476;

const K_TABLE: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
    0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
    0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
    0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
    0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
    0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
    0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
];

const SHIFT_AMTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
    9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
    15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

pub fn md5(input: &[u8]) -> [u8; 16] {
    let orig_len_bits = (input.len() as u64) * 8;

    // Preprocessing: pad message
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    // Append original length in bits as 64-bit little-endian
    msg.extend_from_slice(&orig_len_bits.to_le_bytes());

    let mut a0 = A0;
    let mut b0 = B0;
    let mut c0 = C0;
    let mut d0 = D0;

    // Process each 512-bit (64-byte) chunk
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;

        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };

            let f = f.wrapping_add(a).wrapping_add(K_TABLE[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(SHIFT_AMTS[i]));
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut result = [0u8; 16];
    result[0..4].copy_from_slice(&a0.to_le_bytes());
    result[4..8].copy_from_slice(&b0.to_le_bytes());
    result[8..12].copy_from_slice(&c0.to_le_bytes());
    result[12..16].copy_from_slice(&d0.to_le_bytes());
    result
}

// MD5-crypt ($1$) implementation following crypt(3)

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn md5_crypt(password: &[u8], salt: &[u8]) -> [u8; 16] {
    let magic = b"$1$";

    // Digest B = MD5(password + salt + password)
    let mut b_input = Vec::new();
    b_input.extend_from_slice(password);
    b_input.extend_from_slice(salt);
    b_input.extend_from_slice(password);
    let digest_b = md5(&b_input);

    // Digest A = MD5(password + "$1$" + salt + [pw_len bytes from B] + bit manipulation)
    let mut a_input = Vec::new();
    a_input.extend_from_slice(password);
    a_input.extend_from_slice(magic);
    a_input.extend_from_slice(salt);

    // Append pw_len bytes from digest B (cycling if needed)
    let pw_len = password.len();
    let mut remaining = pw_len;
    while remaining > 0 {
        let take = remaining.min(16);
        a_input.extend_from_slice(&digest_b[..take]);
        remaining -= take;
    }

    // Bit manipulation: for each bit of pw_len (LSB first)
    // if bit is 1: append NUL byte; if bit is 0: append password[0]
    let mut n = pw_len;
    while n > 0 {
        if n & 1 != 0 {
            a_input.push(0u8);
        } else {
            a_input.push(password[0]);
        }
        n >>= 1;
    }

    let mut digest = md5(&a_input);

    // 1000 rounds
    for i in 0u32..1000 {
        let mut c_input = Vec::new();

        if i & 1 != 0 {
            c_input.extend_from_slice(password);
        } else {
            c_input.extend_from_slice(&digest);
        }

        if i % 3 != 0 {
            c_input.extend_from_slice(salt);
        }

        if i % 7 != 0 {
            c_input.extend_from_slice(password);
        }

        if i & 1 != 0 {
            c_input.extend_from_slice(&digest);
        } else {
            c_input.extend_from_slice(password);
        }

        digest = md5(&c_input);
    }

    digest
}

/// Encode 16-byte MD5-crypt hash to 22-char custom base64 string
#[cfg(test)]
pub fn crypt_base64_encode(hash: &[u8; 16]) -> String {
    let b = hash;
    let mut out = String::with_capacity(22);

    // 5 groups of 3 bytes → 4 chars each
    let groups: [(usize, usize, usize); 5] = [
        (0, 6, 12),
        (1, 7, 13),
        (2, 8, 14),
        (3, 9, 15),
        (4, 10, 5),
    ];

    for (i, j, k) in groups {
        let v = (b[i] as u32) << 16 | (b[j] as u32) << 8 | (b[k] as u32);
        for shift in 0..4 {
            out.push(CRYPT_B64[((v >> (shift * 6)) & 0x3f) as usize] as char);
        }
    }

    // Last byte (b[11]) → 2 chars
    let v = b[11] as u32;
    for shift in 0..2 {
        out.push(CRYPT_B64[((v >> (shift * 6)) & 0x3f) as usize] as char);
    }

    out
}

/// Decode 22-char custom base64 MD5-crypt hash to 16 bytes
pub fn crypt_base64_decode(encoded: &str) -> Option<[u8; 16]> {
    if encoded.len() != 22 {
        return None;
    }

    let chars: Vec<u8> = encoded.bytes().collect();
    let mut hash = [0u8; 16];

    let decode_char = |c: u8| -> Option<u32> {
        CRYPT_B64.iter().position(|&x| x == c).map(|p| p as u32)
    };

    let groups: [(usize, usize, usize); 5] = [
        (0, 6, 12),
        (1, 7, 13),
        (2, 8, 14),
        (3, 9, 15),
        (4, 10, 5),
    ];

    for (gi, &(i, j, k)) in groups.iter().enumerate() {
        let base = gi * 4;
        let v = decode_char(chars[base])?
            | (decode_char(chars[base + 1])? << 6)
            | (decode_char(chars[base + 2])? << 12)
            | (decode_char(chars[base + 3])? << 18);
        hash[i] = ((v >> 16) & 0xff) as u8;
        hash[j] = ((v >> 8) & 0xff) as u8;
        hash[k] = (v & 0xff) as u8;
    }

    // Last 2 chars → b[11]
    let v = decode_char(chars[20])? | (decode_char(chars[21])? << 6);
    hash[11] = (v & 0xff) as u8;

    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty() {
        let hash = md5(b"");
        assert_eq!(hex::encode(hash), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_hello() {
        let hash = md5(b"hello");
        assert_eq!(hex::encode(hash), "5d41402abc4b2a76b9719d911017c592");
    }

    #[test]
    fn test_heartbreaker07() {
        let hash = md5(b"heartbreaker07");
        assert_eq!(hex::encode(hash), "b24aefc835df9ff09ef4dddc4f817737");
    }

    #[test]
    fn test_crypt_base64_roundtrip() {
        let hash: [u8; 16] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                               0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
        let encoded = crypt_base64_encode(&hash);
        assert_eq!(encoded.len(), 22);
        let decoded = crypt_base64_decode(&encoded).unwrap();
        assert_eq!(decoded, hash);
    }

    #[test]
    fn test_md5_crypt_hello_test() {
        // openssl passwd -1 -salt test hello → $1$test$M9erorcvF.jJgcRU6F4.F1
        let hash = md5_crypt(b"hello", b"test");
        let encoded = crypt_base64_encode(&hash);
        assert_eq!(encoded, "M9erorcvF.jJgcRU6F4.F1");
    }

    #[test]
    fn test_md5_crypt_password_saltsalt() {
        // openssl passwd -1 -salt saltsalt password → $1$saltsalt$qjXMvbEw8oaL.CzflDtaK/
        let hash = md5_crypt(b"password", b"saltsalt");
        let encoded = crypt_base64_encode(&hash);
        assert_eq!(encoded, "qjXMvbEw8oaL.CzflDtaK/");
    }

    #[test]
    fn test_crypt_base64_decode_known() {
        // Decode the known hash and re-encode
        let decoded = crypt_base64_decode("M9erorcvF.jJgcRU6F4.F1").unwrap();
        let re_encoded = crypt_base64_encode(&decoded);
        assert_eq!(re_encoded, "M9erorcvF.jJgcRU6F4.F1");
    }

    #[test]
    fn test_crypt_base64_decode_invalid_length() {
        assert!(crypt_base64_decode("short").is_none());
        assert!(crypt_base64_decode("toolongstringforbase64!!").is_none());
    }
}
