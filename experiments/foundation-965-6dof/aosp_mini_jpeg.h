#pragma once
// Compact, dependency-free baseline YCbCr 4:2:0 JFIF JPEG encoder (Annex K Huffman + quant tables).
// Operates directly on NV21/NV12 semi-planar YUV without RGB conversion or external libjpeg ABI risk.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <vector>

namespace aosp_jpeg {

static constexpr uint8_t kZigZag[64] = {
     0,  1,  5,  6, 14, 15, 27, 28,
     2,  4,  7, 13, 16, 26, 29, 42,
     3,  8, 12, 17, 25, 30, 41, 43,
     9, 11, 18, 24, 31, 40, 44, 53,
    10, 19, 23, 32, 39, 45, 52, 54,
    20, 22, 33, 38, 46, 51, 55, 60,
    21, 34, 37, 47, 50, 56, 59, 61,
    35, 36, 48, 49, 57, 58, 62, 63,
};

static constexpr uint8_t kStdLumQuant[64] = {
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68,109,103, 77,
    24, 35, 55, 64, 81,104,113, 92,
    49, 64, 78, 87,103,121,120,101,
    72, 92, 95, 98,112,100,103, 99,
};

static constexpr uint8_t kStdChrQuant[64] = {
    17, 18, 24, 47, 99, 99, 99, 99,
    18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
};

static constexpr uint8_t kDcLumBits[16] = {0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0};
static constexpr uint8_t kDcLumVals[12] = {0,1,2,3,4,5,6,7,8,9,10,11};
static constexpr uint8_t kDcChrBits[16] = {0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0};
static constexpr uint8_t kDcChrVals[12] = {0,1,2,3,4,5,6,7,8,9,10,11};

static constexpr uint8_t kAcLumBits[16] = {0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,0x7d};
static constexpr uint8_t kAcLumVals[162] = {
    0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,
    0x22,0x71,0x14,0x32,0x81,0x91,0xa1,0x08,0x23,0x42,0xb1,0xc1,0x15,0x52,0xd1,0xf0,
    0x24,0x33,0x62,0x72,0x82,0x09,0x0a,0x16,0x17,0x18,0x19,0x1a,0x25,0x26,0x27,0x28,
    0x29,0x2a,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
    0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
    0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
    0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
    0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,
    0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xe1,0xe2,
    0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
    0xf9,0xfa,
};

static constexpr uint8_t kAcChrBits[16] = {0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,0x77};
static constexpr uint8_t kAcChrVals[162] = {
    0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,
    0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,0xa1,0xb1,0xc1,0x09,0x23,0x33,0x52,0xf0,
    0x15,0x62,0x72,0xd1,0x0a,0x16,0x24,0x34,0xe1,0x25,0xf1,0x17,0x18,0x19,0x1a,0x26,
    0x27,0x28,0x29,0x2a,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,
    0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,
    0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x82,0x83,0x84,0x85,0x86,0x87,
    0x88,0x89,0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,
    0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,
    0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,
    0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
    0xf9,0xfa,
};

struct HuffTable {
    uint16_t code[256]{};
    uint8_t  len[256]{};
    void build(const uint8_t bits[16], const uint8_t* vals) {
        int k = 0;
        uint16_t c = 0;
        for (int b = 1; b <= 16; ++b) {
            for (int j = 0; j < bits[b - 1]; ++j) {
                uint8_t sym = vals[k++];
                code[sym] = c++;
                len[sym] = static_cast<uint8_t>(b);
            }
            c <<= 1;
        }
    }
};

struct BitWriter {
    std::vector<uint8_t>& out;
    uint32_t bitbuf = 0;
    int bitcnt = 0;

    void put_bits(uint32_t bits, int n) {
        bitbuf = (bitbuf << n) | (bits & ((1U << n) - 1U));
        bitcnt += n;
        while (bitcnt >= 8) {
            bitcnt -= 8;
            uint8_t byte = static_cast<uint8_t>((bitbuf >> bitcnt) & 0xFFU);
            out.push_back(byte);
            if (byte == 0xFFU) out.push_back(0x00U);
        }
    }
    void flush() {
        if (bitcnt > 0) {
            put_bits((1U << (8 - bitcnt)) - 1U, 8 - bitcnt);
        }
    }
};

static inline void fdct_8x8(float d[64]) {
    // AAN / separable 1D 8-point DCT (fast & accurate for 8-bit baseline JPEG).
    static bool init = false;
    static float cos_tbl[8][8];
    if (!init) {
        constexpr float kPi = 3.14159265358979323846f;
        for (int u = 0; u < 8; ++u) {
            float cu = (u == 0) ? 0.35355339059f : 0.5f;
            for (int x = 0; x < 8; ++x) {
                cos_tbl[u][x] = cu * std::cos((2.0f * x + 1.0f) * u * kPi / 16.0f);
            }
        }
        init = true;
    }
    float tmp[64];
    for (int y = 0; y < 8; ++y) {
        const float* row = d + y * 8;
        float* trow = tmp + y * 8;
        for (int u = 0; u < 8; ++u) {
            float s = 0.0f;
            for (int x = 0; x < 8; ++x) s += row[x] * cos_tbl[u][x];
            trow[u] = s;
        }
    }
    for (int x = 0; x < 8; ++x) {
        for (int v = 0; v < 8; ++v) {
            float s = 0.0f;
            for (int y = 0; y < 8; ++y) s += tmp[y * 8 + x] * cos_tbl[v][y];
            d[v * 8 + x] = s;
        }
    }
}

static inline void encode_block(BitWriter& bw, float block[64], const float inv_q[64],
                                int& prev_dc, const HuffTable& dc_ht, const HuffTable& ac_ht) {
    fdct_8x8(block);
    int zz[64];
    for (int i = 0; i < 64; ++i) {
        float v = block[i] * inv_q[i];
        zz[kZigZag[i]] = static_cast<int>(v >= 0.0f ? (v + 0.5f) : (v - 0.5f));
    }
    auto bit_size = [](int v) -> int {
        int av = v < 0 ? -v : v;
        int n = 0;
        while (av > 0) { av >>= 1; n++; }
        return n;
    };
    int diff = zz[0] - prev_dc;
    prev_dc = zz[0];
    int nbits = bit_size(diff);
    if (nbits > 11) nbits = 11;
    bw.put_bits(dc_ht.code[nbits], dc_ht.len[nbits]);
    if (nbits > 0) {
        uint32_t val = (diff < 0) ? static_cast<uint32_t>(diff + (1 << nbits) - 1) : static_cast<uint32_t>(diff);
        bw.put_bits(val, nbits);
    }

    int last_nz = 63;
    while (last_nz > 0 && zz[last_nz] == 0) last_nz--;
    for (int i = 1; i <= last_nz; ++i) {
        int run = 0;
        while (i <= last_nz && zz[i] == 0) { run++; i++; }
        while (run >= 16) {
            bw.put_bits(ac_ht.code[0xF0], ac_ht.len[0xF0]);
            run -= 16;
        }
        int ac = zz[i];
        int sz = bit_size(ac);
        if (sz > 10) sz = 10;
        uint8_t sym = static_cast<uint8_t>((run << 4) | sz);
        bw.put_bits(ac_ht.code[sym], ac_ht.len[sym]);
        uint32_t val = (ac < 0) ? static_cast<uint32_t>(ac + (1 << sz) - 1) : static_cast<uint32_t>(ac);
        bw.put_bits(val, sz);
    }
    if (last_nz < 63) {
        bw.put_bits(ac_ht.code[0x00], ac_ht.len[0x00]); // EOB
    }
}

// Encode tight src_w x src_h NV21/NV12 into baseline 4:2:0 JFIF JPEG at dst_w x dst_h.
static inline bool encode_nv21_to_jpeg(
    const uint8_t* src, int src_w, int src_h, bool src_is_nv12,
    int dst_w, int dst_h, int quality, std::vector<uint8_t>& out)
{
    if (!src || src_w < 2 || src_h < 2 || dst_w < 16 || dst_h < 16) return false;
    quality = std::clamp(quality, 10, 98);
    int scale = (quality < 50) ? (5000 / quality) : (200 - quality * 2);

    uint8_t q_lum[64], q_chr[64];
    float inv_q_lum[64], inv_q_chr[64];
    for (int i = 0; i < 64; ++i) {
        int ql = std::clamp((kStdLumQuant[i] * scale + 50) / 100, 1, 255);
        int qc = std::clamp((kStdChrQuant[i] * scale + 50) / 100, 1, 255);
        q_lum[kZigZag[i]] = static_cast<uint8_t>(ql);
        q_chr[kZigZag[i]] = static_cast<uint8_t>(qc);
        inv_q_lum[i] = 1.0f / static_cast<float>(ql);
        inv_q_chr[i] = 1.0f / static_cast<float>(qc);
    }

    HuffTable dc_lum, ac_lum, dc_chr, ac_chr;
    dc_lum.build(kDcLumBits, kDcLumVals);
    ac_lum.build(kAcLumBits, kAcLumVals);
    dc_chr.build(kDcChrBits, kDcChrVals);
    ac_chr.build(kAcChrBits, kAcChrVals);

    out.clear();
    out.reserve(static_cast<size_t>(dst_w) * static_cast<size_t>(dst_h) / 4U);
    auto w8 = [&](uint8_t v) { out.push_back(v); };
    auto w16 = [&](uint16_t v) { out.push_back(static_cast<uint8_t>(v >> 8)); out.push_back(static_cast<uint8_t>(v & 0xFFU)); };

    // SOI + APP0 (JFIF 1.01)
    w16(0xFFD8);
    w16(0xFFE0); w16(16);
    w8('J'); w8('F'); w8('I'); w8('F'); w8(0);
    w8(1); w8(1); w8(0); w16(1); w16(1); w8(0); w8(0);

    // DQT (0 = Y, 1 = CbCr)
    w16(0xFFDB); w16(2 + 1 + 64); w8(0);
    for (int i = 0; i < 64; ++i) w8(q_lum[i]);
    w16(0xFFDB); w16(2 + 1 + 64); w8(1);
    for (int i = 0; i < 64; ++i) w8(q_chr[i]);

    // SOF0 (Baseline DCT, 4:2:0: Y=2x2, Cb=1x1, Cr=1x1)
    w16(0xFFC0); w16(8 + 3 * 3); w8(8); w16(static_cast<uint16_t>(dst_h)); w16(static_cast<uint16_t>(dst_w)); w8(3);
    w8(1); w8(0x22); w8(0);
    w8(2); w8(0x11); w8(1);
    w8(3); w8(0x11); w8(1);

    // DHT
    auto emit_dht = [&](uint8_t tc_th, const uint8_t bits[16], const uint8_t* vals, int nvals) {
        w16(0xFFC4); w16(static_cast<uint16_t>(2 + 1 + 16 + nvals)); w8(tc_th);
        for (int i = 0; i < 16; ++i) w8(bits[i]);
        for (int i = 0; i < nvals; ++i) w8(vals[i]);
    };
    emit_dht(0x00, kDcLumBits, kDcLumVals, 12);
    emit_dht(0x10, kAcLumBits, kAcLumVals, 162);
    emit_dht(0x01, kDcChrBits, kDcChrVals, 12);
    emit_dht(0x11, kAcChrBits, kAcChrVals, 162);

    // SOS
    w16(0xFFDA); w16(6 + 2 * 3); w8(3);
    w8(1); w8(0x00);
    w8(2); w8(0x11);
    w8(3); w8(0x11);
    w8(0); w8(63); w8(0);

    const uint8_t* src_uv = src + static_cast<size_t>(src_w) * static_cast<size_t>(src_h);
    const int src_cw = src_w / 2;
    const int src_ch = src_h / 2;

    BitWriter bw{out};
    int dc_y = 0, dc_cb = 0, dc_cr = 0;
    float yb[64], cbb[64], crb[64];

    for (int my = 0; my < dst_h; my += 16) {
        for (int mx = 0; mx < dst_w; mx += 16) {
            // 4 luminance 8x8 blocks (TL, TR, BL, BR)
            for (int by = 0; by < 2; ++by) {
                for (int bx = 0; bx < 2; ++bx) {
                    for (int y = 0; y < 8; ++y) {
                        int dy = std::min(my + by * 8 + y, dst_h - 1);
                        int sy = (dy * src_h) / dst_h;
                        const uint8_t* yr = src + static_cast<size_t>(sy) * static_cast<size_t>(src_w);
                        for (int x = 0; x < 8; ++x) {
                            int dx = std::min(mx + bx * 8 + x, dst_w - 1);
                            int sx = (dx * src_w) / dst_w;
                            yb[y * 8 + x] = static_cast<float>(yr[sx]) - 128.0f;
                        }
                    }
                    encode_block(bw, yb, inv_q_lum, dc_y, dc_lum, ac_lum);
                }
            }
            // Cb and Cr 8x8 blocks (subsampled 2x2)
            for (int y = 0; y < 8; ++y) {
                int dy = std::min(my + y * 2, dst_h - 1);
                int scy = std::min(((dy >> 1) * src_ch) / (dst_h >> 1), src_ch - 1);
                const uint8_t* uvr = src_uv + static_cast<size_t>(scy) * static_cast<size_t>(src_w);
                for (int x = 0; x < 8; ++x) {
                    int dx = std::min(mx + x * 2, dst_w - 1);
                    int scx = std::min(((dx >> 1) * src_cw) / (dst_w >> 1), src_cw - 1);
                    uint8_t b0 = uvr[scx * 2 + 0];
                    uint8_t b1 = uvr[scx * 2 + 1];
                    cbb[y * 8 + x] = static_cast<float>(src_is_nv12 ? b0 : b1) - 128.0f;
                    crb[y * 8 + x] = static_cast<float>(src_is_nv12 ? b1 : b0) - 128.0f;
                }
            }
            encode_block(bw, cbb, inv_q_chr, dc_cb, dc_chr, ac_chr);
            encode_block(bw, crb, inv_q_chr, dc_cr, dc_chr, ac_chr);
        }
    }
    bw.flush();
    // EOI
    w16(0xFFD9);
    return true;
}

} // namespace aosp_jpeg
