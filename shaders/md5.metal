#include <metal_stdlib>
using namespace metal;

inline uint rotl(uint x, uint n) {
    return (x << n) | (x >> (32 - n));
}

constant uint K_TABLE[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

constant uint SHIFT_AMTS[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

kernel void md5_crack(
    device const uint8_t* words       [[buffer(0)]],
    device const uint*    offsets      [[buffer(1)]],
    device const uint*    lengths      [[buffer(2)]],
    device const uint*    target_hash  [[buffer(3)]],  // 4 x uint32 (a0,b0,c0,d0)
    device atomic_int*    result       [[buffer(4)]],  // result index (-1 = not found)
    device const uint*    num_words    [[buffer(5)]],
    uint tid [[thread_position_in_grid]])
{
    if (tid >= num_words[0]) return;

    uint offset = offsets[tid];
    uint length = lengths[tid];

    // --- MD5 Preprocessing ---
    // We support words up to 55 bytes (fits in single 64-byte block)
    uint8_t block[64];
    for (uint i = 0; i < 64; i++) block[i] = 0;
    for (uint i = 0; i < length; i++) {
        block[i] = words[offset + i];
    }
    block[length] = 0x80;
    // Length in bits as little-endian uint64 at bytes 56-63
    uint bit_len = length * 8;
    block[56] = bit_len & 0xff;
    block[57] = (bit_len >> 8) & 0xff;
    block[58] = (bit_len >> 16) & 0xff;
    block[59] = (bit_len >> 24) & 0xff;
    // bytes 60-63 stay 0 (length < 2^32 bits)

    // Parse block into 16 uint32 words (little-endian)
    uint M[16];
    for (uint i = 0; i < 16; i++) {
        M[i] = (uint)block[i*4]
             | ((uint)block[i*4+1] << 8)
             | ((uint)block[i*4+2] << 16)
             | ((uint)block[i*4+3] << 24);
    }

    // --- MD5 Computation ---
    uint a = 0x67452301;
    uint b = 0xefcdab89;
    uint c = 0x98badcfe;
    uint d = 0x10325476;

    for (uint i = 0; i < 64; i++) {
        uint f, g;
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | ((~d) & c);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | (~d));
            g = (7 * i) % 16;
        }

        f = f + a + K_TABLE[i] + M[g];
        a = d;
        d = c;
        c = b;
        b = b + rotl(f, SHIFT_AMTS[i]);
    }

    a += 0x67452301;
    b += 0xefcdab89;
    c += 0x98badcfe;
    d += 0x10325476;

    // --- Compare with target hash ---
    if (a == target_hash[0] && b == target_hash[1] &&
        c == target_hash[2] && d == target_hash[3]) {
        atomic_store_explicit(result, (int)tid, memory_order_relaxed);
    }
}

// --- General-purpose MD5 for arbitrary-length input (up to ~180 bytes / 3 blocks) ---

void md5_compute(thread uint8_t* buf, uint len, thread uint* out) {
    uint bit_len = len * 8;

    // Pad in place
    buf[len] = 0x80;
    // Find which block boundary we need
    uint padded_len = len + 1;
    // Pad to 56 mod 64
    uint target_len;
    if (padded_len <= 56) {
        target_len = 56;
    } else if (padded_len <= 120) {
        target_len = 120;
    } else {
        target_len = 184;
    }
    for (uint i = padded_len; i < target_len; i++) {
        buf[i] = 0;
    }
    // Append length in bits as little-endian u64
    buf[target_len]     = bit_len & 0xff;
    buf[target_len + 1] = (bit_len >> 8) & 0xff;
    buf[target_len + 2] = (bit_len >> 16) & 0xff;
    buf[target_len + 3] = (bit_len >> 24) & 0xff;
    buf[target_len + 4] = 0;
    buf[target_len + 5] = 0;
    buf[target_len + 6] = 0;
    buf[target_len + 7] = 0;
    uint total_len = target_len + 8;

    uint a0 = 0x67452301;
    uint b0 = 0xefcdab89;
    uint c0 = 0x98badcfe;
    uint d0 = 0x10325476;

    uint num_blocks = total_len / 64;
    for (uint blk = 0; blk < num_blocks; blk++) {
        uint base = blk * 64;
        uint M[16];
        for (uint i = 0; i < 16; i++) {
            M[i] = (uint)buf[base + i*4]
                 | ((uint)buf[base + i*4+1] << 8)
                 | ((uint)buf[base + i*4+2] << 16)
                 | ((uint)buf[base + i*4+3] << 24);
        }

        uint a = a0, b = b0, c = c0, d = d0;

        for (uint i = 0; i < 64; i++) {
            uint f, g;
            if (i < 16) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32) {
                f = (d & b) | ((~d) & c);
                g = (5 * i + 1) % 16;
            } else if (i < 48) {
                f = b ^ c ^ d;
                g = (3 * i + 5) % 16;
            } else {
                f = c ^ (b | (~d));
                g = (7 * i) % 16;
            }
            f = f + a + K_TABLE[i] + M[g];
            a = d;
            d = c;
            c = b;
            b = b + rotl(f, SHIFT_AMTS[i]);
        }

        a0 += a;
        b0 += b;
        c0 += c;
        d0 += d;
    }

    out[0] = a0;
    out[1] = b0;
    out[2] = c0;
    out[3] = d0;
}

// Helper: write u32 as little-endian bytes into buffer
inline void write_le32(thread uint8_t* dst, uint v) {
    dst[0] = v & 0xff;
    dst[1] = (v >> 8) & 0xff;
    dst[2] = (v >> 16) & 0xff;
    dst[3] = (v >> 24) & 0xff;
}

kernel void md5_crypt_crack(
    device const uint8_t* words       [[buffer(0)]],
    device const uint*    offsets      [[buffer(1)]],
    device const uint*    lengths      [[buffer(2)]],
    device const uint8_t* salt_bytes   [[buffer(3)]],
    device const uint*    salt_len_buf [[buffer(4)]],
    device const uint*    target_hash  [[buffer(5)]],  // 4 x uint32
    device atomic_int*    result       [[buffer(6)]],  // -1 = not found
    device const uint*    num_words    [[buffer(7)]],
    uint tid [[thread_position_in_grid]])
{
    if (tid >= num_words[0]) return;

    uint pw_offset = offsets[tid];
    uint pw_len = lengths[tid];
    uint s_len = salt_len_buf[0];

    // Skip passwords > 55 bytes
    if (pw_len > 55) return;

    // Copy password and salt to thread-local storage
    uint8_t pw[56];
    for (uint i = 0; i < pw_len; i++) pw[i] = words[pw_offset + i];

    uint8_t salt[8];
    for (uint i = 0; i < s_len; i++) salt[i] = salt_bytes[i];

    uint8_t buf[192];
    uint hash_out[4];

    // --- Digest B = MD5(password + salt + password) ---
    uint blen = 0;
    for (uint i = 0; i < pw_len; i++) buf[blen++] = pw[i];
    for (uint i = 0; i < s_len; i++) buf[blen++] = salt[i];
    for (uint i = 0; i < pw_len; i++) buf[blen++] = pw[i];
    md5_compute(buf, blen, hash_out);
    uint8_t digest_b[16];
    write_le32(digest_b, hash_out[0]);
    write_le32(digest_b + 4, hash_out[1]);
    write_le32(digest_b + 8, hash_out[2]);
    write_le32(digest_b + 12, hash_out[3]);

    // --- Digest A = MD5(password + "$1$" + salt + [pw_len bytes from B] + bit manipulation) ---
    uint alen = 0;
    for (uint i = 0; i < pw_len; i++) buf[alen++] = pw[i];
    buf[alen++] = '$'; buf[alen++] = '1'; buf[alen++] = '$';
    for (uint i = 0; i < s_len; i++) buf[alen++] = salt[i];

    // Append pw_len bytes from digest_b (cycling)
    uint remaining = pw_len;
    while (remaining > 0) {
        uint take = remaining < 16 ? remaining : 16;
        for (uint i = 0; i < take; i++) buf[alen++] = digest_b[i];
        remaining -= take;
    }

    // Bit manipulation
    uint n = pw_len;
    while (n > 0) {
        if (n & 1) {
            buf[alen++] = 0;
        } else {
            buf[alen++] = pw[0];
        }
        n >>= 1;
    }

    md5_compute(buf, alen, hash_out);
    uint8_t digest[16];
    write_le32(digest, hash_out[0]);
    write_le32(digest + 4, hash_out[1]);
    write_le32(digest + 8, hash_out[2]);
    write_le32(digest + 12, hash_out[3]);

    // --- 1000 rounds ---
    for (uint i = 0; i < 1000; i++) {
        uint clen = 0;

        if (i & 1) {
            for (uint j = 0; j < pw_len; j++) buf[clen++] = pw[j];
        } else {
            for (uint j = 0; j < 16; j++) buf[clen++] = digest[j];
        }

        if (i % 3 != 0) {
            for (uint j = 0; j < s_len; j++) buf[clen++] = salt[j];
        }

        if (i % 7 != 0) {
            for (uint j = 0; j < pw_len; j++) buf[clen++] = pw[j];
        }

        if (i & 1) {
            for (uint j = 0; j < 16; j++) buf[clen++] = digest[j];
        } else {
            for (uint j = 0; j < pw_len; j++) buf[clen++] = pw[j];
        }

        md5_compute(buf, clen, hash_out);
        write_le32(digest, hash_out[0]);
        write_le32(digest + 4, hash_out[1]);
        write_le32(digest + 8, hash_out[2]);
        write_le32(digest + 12, hash_out[3]);
    }

    // Compare result (as 4 x u32 little-endian)
    uint a = (uint)digest[0] | ((uint)digest[1] << 8) | ((uint)digest[2] << 16) | ((uint)digest[3] << 24);
    uint b = (uint)digest[4] | ((uint)digest[5] << 8) | ((uint)digest[6] << 16) | ((uint)digest[7] << 24);
    uint c = (uint)digest[8] | ((uint)digest[9] << 8) | ((uint)digest[10] << 16) | ((uint)digest[11] << 24);
    uint d = (uint)digest[12] | ((uint)digest[13] << 8) | ((uint)digest[14] << 16) | ((uint)digest[15] << 24);

    if (a == target_hash[0] && b == target_hash[1] &&
        c == target_hash[2] && d == target_hash[3]) {
        atomic_store_explicit(result, (int)tid, memory_order_relaxed);
    }
}
