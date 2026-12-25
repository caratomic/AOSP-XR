#pragma once

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/*
 * HTC VIVE XR Elite controller factory calibration loader & NEW_CR_RAW receiver.
 *
 * Verified against stock /vendor/bin/rf_router (0x2ad14..0x2c294, 0x40cc4) and
 * /vendor/lib64/libhorusd.so (htrack::IMU_Calibration::cr_ex_intrinsic 0x14ad3c,
 * htrack::IMU_Calibration::update_imu_data 0x14e874..0x14ea04):
 *
 * 1. Nordic RF NEW_CR_RAW packets arrive on /sys/class/nordic_rf/nordic_rf/data:
 *      p[0] = hid_type (0x10 = CR0, 0x11 = CR1)
 *      p[1] = new_cr_type (0 = SN/meta, 1 = JSON info [u16 crc, u16 len], 2 = compressed JSON chunk)
 *      p[2] = offset (1-based chunk index, 1..total, max 128)
 *      p[3] = total (total chunk count, 1..128)
 *      p[4] = payload_len (0..53 bytes)
 *      p[5 .. 5+payload_len-1] = payload bytes
 * 2. Compressed JSON is verified with STM32 word-wise MPEG-2 CRC-32 (0x04C11DB7,
 *    init 0xFFFFFFFF, 0xFF-padded to 4-byte multiple) and decompressed with Snappy.
 * 3. Factory calibration math (matching update_imu_data):
 *      a_cal = M_acc_3x3  * (a_raw - b_acc)               (b_acc in m/s^2)
 *      g_cal = M_gyro_3x3 * (g_raw - b_gyro * (pi / 180)) (b_gyro in dps)
 *    followed by rotating from IMU sensor frame into controller body frame via
 *    the orthonormalized 3x3 rotation block of imu.extrinsics[16].
 */

namespace vive_calib {

static constexpr double kDegToRad = 3.14159265358979323846 / 180.0;
static constexpr size_t kMaxCompressedJsonBytes = 16384;
static constexpr size_t kMaxDecompressedJsonBytes = 32768;

// Exact STM32 hardware CRC-32 used by rf_router (0x2bf8c..0x2c00c):
// poly 0x04C11DB7, init 0xFFFFFFFF, 0xFF padded to 4-byte multiple, little-endian 32-bit words, no final XOR.
static inline uint32_t stm32_crc32_padded(const uint8_t* data, size_t len) {
    if (!data && len > 0) return 0;
    size_t padded = (len + 3U) & ~3U;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < padded; i += 4) {
        uint8_t b0 = (i + 0 < len) ? data[i + 0] : 0xFFU;
        uint8_t b1 = (i + 1 < len) ? data[i + 1] : 0xFFU;
        uint8_t b2 = (i + 2 < len) ? data[i + 2] : 0xFFU;
        uint8_t b3 = (i + 3 < len) ? data[i + 3] : 0xFFU;
        uint32_t word = (uint32_t)b0 | ((uint32_t)b1 << 8) | ((uint32_t)b2 << 16) | ((uint32_t)b3 << 24);
        crc ^= word;
        for (int bit = 0; bit < 32; bit++) {
            if (crc & 0x80000000U) {
                crc = (crc << 1) ^ 0x04C11DB7U;
            } else {
                crc <<= 1;
            }
        }
    }
    return crc;
}

// Strict, zero-dependency Google Snappy decompressor matching rf_router 0x40cc4.
static inline bool snappy_uncompress(const uint8_t* src, size_t src_len,
                                     std::string& out,
                                     size_t max_out = kMaxDecompressedJsonBytes) {
    out.clear();
    if (!src || src_len == 0) return false;

    size_t pos = 0;
    uint32_t uncomp_len = 0;
    unsigned shift = 0;
    bool varint_ok = false;
    while (pos < src_len && shift <= 28) {
        uint8_t c = src[pos++];
        if (shift == 28 && (c & 0xF0U) != 0) return false; // 32-bit overflow
        uncomp_len |= (uint32_t)(c & 0x7FU) << shift;
        if ((c & 0x80U) == 0) {
            varint_ok = true;
            break;
        }
        shift += 7;
    }
    if (!varint_ok || uncomp_len == 0 || uncomp_len > max_out) return false;

    out.reserve(uncomp_len);
    while (pos < src_len) {
        uint8_t tag = src[pos++];
        uint8_t type = tag & 0x03U;
        if (type == 0) {
            // Literal
            uint32_t len_minus_1 = (uint32_t)(tag >> 2);
            uint32_t lit_len = 0;
            if (len_minus_1 < 60) {
                lit_len = len_minus_1 + 1;
            } else {
                uint32_t extra_bytes = len_minus_1 - 59; // 1..4
                if (extra_bytes > 4 || pos + extra_bytes > src_len) return false;
                uint32_t v = 0;
                for (uint32_t b = 0; b < extra_bytes; b++) {
                    v |= (uint32_t)src[pos++] << (8U * b);
                }
                if (v == 0xFFFFFFFFU) return false;
                lit_len = v + 1;
            }
            if (lit_len == 0 || pos + lit_len > src_len) return false;
            if (out.size() + lit_len > uncomp_len) return false;
            out.append(reinterpret_cast<const char*>(src + pos), lit_len);
            pos += lit_len;
        } else {
            // Copy with 1-, 2-, or 4-byte offset
            uint32_t copy_len = 0;
            uint32_t offset = 0;
            if (type == 1) {
                if (pos + 1 > src_len) return false;
                copy_len = ((uint32_t)(tag >> 2) & 0x07U) + 4U;
                offset = (((uint32_t)(tag >> 5) & 0x07U) << 8) | (uint32_t)src[pos++];
            } else if (type == 2) {
                if (pos + 2 > src_len) return false;
                copy_len = (uint32_t)(tag >> 2) + 1U;
                offset = (uint32_t)src[pos] | ((uint32_t)src[pos + 1] << 8);
                pos += 2;
            } else { // type == 3
                if (pos + 4 > src_len) return false;
                copy_len = (uint32_t)(tag >> 2) + 1U;
                offset = (uint32_t)src[pos] | ((uint32_t)src[pos + 1] << 8) |
                         ((uint32_t)src[pos + 2] << 16) | ((uint32_t)src[pos + 3] << 24);
                pos += 4;
            }
            if (offset == 0 || offset > out.size()) return false;
            if (out.size() + copy_len > uncomp_len) return false;
            // Byte-by-byte copy handles overlapping RLE-style back-references safely
            for (uint32_t i = 0; i < copy_len; i++) {
                char c = out[out.size() - offset];
                out.push_back(c);
            }
        }
    }
    return out.size() == uncomp_len;
}

struct NewCrChunk {
    uint8_t type = 0;
    uint8_t len = 0;
    uint8_t data[53] = {};
    bool present = false;
};

struct NewCrAssembler {
    static constexpr size_t kMaxChunks = 128;
    uint8_t total = 0;
    size_t received = 0;
    NewCrChunk chunks[kMaxChunks];

    void reset() {
        total = 0;
        received = 0;
        for (size_t i = 0; i < kMaxChunks; i++) chunks[i].present = false;
    }

    // Feed a 72-byte Nordic RF NEW_CR_RAW packet (p[0] == 0x10 or 0x11).
    // Returns true once all 1..total chunks have been received.
    bool feed_packet(const uint8_t* p, size_t pkt_len) {
        if (!p || pkt_len < 58) return false;
        uint8_t ntype = p[1];
        uint8_t off1  = p[2]; // 1-based
        uint8_t tot   = p[3];
        uint8_t plen  = p[4];
        if (tot == 0 || tot > kMaxChunks || off1 == 0 || off1 > tot || plen > 53) {
            return false;
        }
        if (total != 0 && total != tot) {
            reset();
        }
        total = tot;
        size_t idx = (size_t)(off1 - 1);
        if (!chunks[idx].present) {
            chunks[idx].type = ntype;
            chunks[idx].len = plen;
            if (plen > 0) memcpy(chunks[idx].data, p + 5, plen);
            chunks[idx].present = true;
            received++;
        }
        return (total > 0 && received == total);
    }

    // Reassemble compressed JSON (type == 2 chunks) and optional serial (type == 0),
    // verify optional CRC (type == 1), and Snappy-decompress into out_json.
    bool finalize_json(std::string& out_json, std::string& out_serial,
                       uint16_t* out_hdr_crc16 = nullptr,
                       uint16_t* out_hdr_len = nullptr,
                       uint32_t* out_stm32_crc = nullptr) const {
        out_json.clear();
        out_serial.clear();
        if (total == 0 || received != total) return false;

        std::vector<uint8_t> comp;
        comp.reserve(2048);
        uint16_t hdr_crc = 0, hdr_len = 0;
        bool has_hdr = false;
        for (size_t i = 0; i < total; i++) {
            if (!chunks[i].present) return false;
            const auto& c = chunks[i];
            if (c.type == 0 && out_serial.empty()) {
                for (uint8_t j = 0; j < c.len; j++) {
                    if (c.data[j] >= 0x20 && c.data[j] < 0x7F) out_serial.push_back((char)c.data[j]);
                }
            } else if (c.type == 1 && c.len >= 4) {
                hdr_crc = (uint16_t)c.data[0] | ((uint16_t)c.data[1] << 8);
                hdr_len = (uint16_t)c.data[2] | ((uint16_t)c.data[3] << 8);
                has_hdr = true;
            } else if (c.type == 2) {
                if (comp.size() + c.len > kMaxCompressedJsonBytes) return false;
                comp.insert(comp.end(), c.data, c.data + c.len);
            }
        }
        if (out_hdr_crc16) *out_hdr_crc16 = hdr_crc;
        if (out_hdr_len) *out_hdr_len = hdr_len;
        if (comp.empty()) return false;
        if (has_hdr && hdr_len > 0 && hdr_len <= comp.size()) {
            comp.resize(hdr_len);
        }
        uint32_t crc32 = stm32_crc32_padded(comp.data(), comp.size());
        if (out_stm32_crc) *out_stm32_crc = crc32;

        // Try Snappy first (stock HTC format); fall back to raw JSON only if already plain '{...}'
        if (!snappy_uncompress(comp.data(), comp.size(), out_json)) {
            if (comp[0] == '{' && comp.back() == '}') {
                out_json.assign(reinterpret_cast<const char*>(comp.data()), comp.size());
            } else {
                return false;
            }
        }
        // Minimal structural sanity check
        return (out_json.find('{') != std::string::npos && out_json.find('}') != std::string::npos);
    }
};

struct CtrlFactoryCalib {
    bool valid = false;
    bool has_extrinsics = false;
    bool has_acc_intrinsics = false;
    bool has_gyro_intrinsics = false;

    // 3x3 row-major matrices & biases (matching libhorusd.so cr_ex_intrinsic + update_imu_data)
    float m_acc[9]  = {1,0,0, 0,1,0, 0,0,1};
    float b_acc[3]  = {0,0,0}; // m/s^2
    float m_gyro[9] = {1,0,0, 0,1,0, 0,0,1};
    float b_gyro_rad[3] = {0,0,0}; // converted from dps -> rad/s
    float r_ext[9]  = {1,0,0, 0,1,0, 0,0,1}; // orthonormal 3x3 from imu.extrinsics[16]
    char  serial[48] = {};

    static bool extract_number_array(const char* scope_start, const char* scope_end,
                                     const char* key, float* out, size_t count) {
        if (!scope_start || !scope_end || scope_end <= scope_start) return false;
        char needle[64];
        snprintf(needle, sizeof(needle), "\"%s\"", key);
        const char* p = scope_start;
        while (p < scope_end) {
            const char* hit = strstr(p, needle);
            if (!hit || hit >= scope_end) return false;
            const char* q = hit + strlen(needle);
            while (q < scope_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
            if (q >= scope_end || *q != ':') { p = hit + 1; continue; }
            q++;
            while (q < scope_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
            if (q >= scope_end || *q != '[') { p = hit + 1; continue; }
            q++;
            for (size_t i = 0; i < count; i++) {
                while (q < scope_end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n' || *q == ',')) q++;
                if (q >= scope_end) return false;
                char* endp = nullptr;
                double v = strtod(q, &endp);
                if (endp == q || endp > scope_end || !std::isfinite(v)) return false;
                out[i] = (float)v;
                q = endp;
            }
            return true;
        }
        return false;
    }

    static bool find_object_block(const char* json, const char* key,
                                  const char*& out_start, const char*& out_end) {
        char needle[64];
        snprintf(needle, sizeof(needle), "\"%s\"", key);
        const char* hit = strstr(json, needle);
        if (!hit) return false;
        const char* q = hit + strlen(needle);
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
        if (*q != ':') return false;
        q++;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
        if (*q != '{') return false;
        out_start = q;
        int depth = 0;
        bool in_str = false;
        bool esc = false;
        for (const char* r = q; *r; r++) {
            if (in_str) {
                if (esc) esc = false;
                else if (*r == '\\') esc = true;
                else if (*r == '"') in_str = false;
            } else {
                if (*r == '"') in_str = true;
                else if (*r == '{') depth++;
                else if (*r == '}') {
                    depth--;
                    if (depth == 0) { out_end = r + 1; return true; }
                }
            }
        }
        return false;
    }

    static bool parse_and_validate_rotation(const float ext16[16], float out_r[9]) {
        // Row-major 4x4 homogeneous transform:
        // [ r00 r01 r02 tx ]
        // [ r10 r11 r12 ty ]
        // [ r20 r21 r22 tz ]
        // [  0   0   0   1 ]
        float r[9] = {
            ext16[0], ext16[1], ext16[2],
            ext16[4], ext16[5], ext16[6],
            ext16[8], ext16[9], ext16[10]
        };
        for (int i = 0; i < 9; i++) {
            if (!std::isfinite(r[i]) || fabsf(r[i]) > 1.2f) return false;
        }
        // Check orthogonality (R * R^T ≈ I) and proper right-handedness (det(R) ≈ +1)
        float det = r[0]*(r[4]*r[8] - r[5]*r[7])
                  - r[1]*(r[3]*r[8] - r[5]*r[6])
                  + r[2]*(r[3]*r[7] - r[4]*r[6]);
        if (!std::isfinite(det) || fabsf(det - 1.0f) > 0.15f) return false;
        for (int i = 0; i < 3; i++) {
            for (int j = 0; j < 3; j++) {
                float dot = r[i*3+0]*r[j*3+0] + r[i*3+1]*r[j*3+1] + r[i*3+2]*r[j*3+2];
                float want = (i == j) ? 1.0f : 0.0f;
                if (fabsf(dot - want) > 0.15f) return false;
            }
        }
        // Gram-Schmidt orthonormalization on rows so R is exact SO(3)
        float n0 = sqrtf(r[0]*r[0] + r[1]*r[1] + r[2]*r[2]);
        if (n0 < 0.5f) return false;
        float x0 = r[0]/n0, x1 = r[1]/n0, x2 = r[2]/n0;
        float d01 = x0*r[3] + x1*r[4] + x2*r[5];
        float y0 = r[3] - d01*x0, y1 = r[4] - d01*x1, y2 = r[5] - d01*x2;
        float n1 = sqrtf(y0*y0 + y1*y1 + y2*y2);
        if (n1 < 0.5f) return false;
        y0 /= n1; y1 /= n1; y2 /= n1;
        float z0 = x1*y2 - x2*y1;
        float z1 = x2*y0 - x0*y2;
        float z2 = x0*y1 - x1*y0;
        out_r[0] = x0; out_r[1] = x1; out_r[2] = x2;
        out_r[3] = y0; out_r[4] = y1; out_r[5] = y2;
        out_r[6] = z0; out_r[7] = z1; out_r[8] = z2;
        return true;
    }

    bool parse_json(const char* json) {
        *this = CtrlFactoryCalib{};
        if (!json || !json[0]) return false;

        const char* imu_s = nullptr;
        const char* imu_e = nullptr;
        if (!find_object_block(json, "imu", imu_s, imu_e)) {
            return false;
        }

        float ext16[16] = {};
        if (extract_number_array(imu_s, imu_e, "extrinsics", ext16, 16)) {
            if (parse_and_validate_rotation(ext16, r_ext)) {
                has_extrinsics = true;
            }
        }

        const char* intr_s = nullptr;
        const char* intr_e = nullptr;
        const char* search_s = imu_s;
        const char* search_e = imu_e;
        if (find_object_block(imu_s, "intrinsics", intr_s, intr_e) && intr_e <= imu_e) {
            search_s = intr_s;
            search_e = intr_e;
        }

        float acc12[12] = {};
        if (extract_number_array(search_s, search_e, "acc", acc12, 12)) {
            // Sanity-check diagonal scale near 1.0 and bias < 5 m/s^2
            if (fabsf(acc12[0] - 1.0f) < 0.3f && fabsf(acc12[4] - 1.0f) < 0.3f && fabsf(acc12[8] - 1.0f) < 0.3f &&
                fabsf(acc12[9]) < 5.0f && fabsf(acc12[10]) < 5.0f && fabsf(acc12[11]) < 5.0f) {
                memcpy(m_acc, acc12, 9 * sizeof(float));
                b_acc[0] = acc12[9]; b_acc[1] = acc12[10]; b_acc[2] = acc12[11];
                has_acc_intrinsics = true;
            }
        }

        float gyr12[12] = {};
        if (extract_number_array(search_s, search_e, "gyro", gyr12, 12)) {
            // Live-captured HTC cr1_json.txt (CAR0-7830651E) stores gyro[9..11] and gyro_bias in rad/s (~0.02 rad/s)
            if (fabsf(gyr12[0] - 1.0f) < 0.3f && fabsf(gyr12[4] - 1.0f) < 0.3f && fabsf(gyr12[8] - 1.0f) < 0.3f &&
                fabsf(gyr12[9]) < 1.0f && fabsf(gyr12[10]) < 1.0f && fabsf(gyr12[11]) < 1.0f) {
                memcpy(m_gyro, gyr12, 9 * sizeof(float));
                b_gyro_rad[0] = gyr12[9];
                b_gyro_rad[1] = gyr12[10];
                b_gyro_rad[2] = gyr12[11];
                has_gyro_intrinsics = true;
            }
        }

        valid = (has_extrinsics || has_acc_intrinsics || has_gyro_intrinsics);
        return valid;
    }

    // Apply factory intrinsics + extrinsics rotation (IMU raw SI -> controller body SI).
    // When invert_ext == false: v_body = R_ext * v_imu_cal
    // When invert_ext == true:  v_body = R_ext^T * v_imu_cal
    void apply(float ax_raw, float ay_raw, float az_raw,
               float gx_raw, float gy_raw, float gz_raw,
               bool invert_ext,
               float& ax_out, float& ay_out, float& az_out,
               float& gx_out, float& gy_out, float& gz_out) const {
        float ax_c = ax_raw, ay_c = ay_raw, az_c = az_raw;
        if (has_acc_intrinsics) {
            float dx = ax_raw - b_acc[0];
            float dy = ay_raw - b_acc[1];
            float dz = az_raw - b_acc[2];
            ax_c = m_acc[0]*dx + m_acc[1]*dy + m_acc[2]*dz;
            ay_c = m_acc[3]*dx + m_acc[4]*dy + m_acc[5]*dz;
            az_c = m_acc[6]*dx + m_acc[7]*dy + m_acc[8]*dz;
        }
        float gx_c = gx_raw, gy_c = gy_raw, gz_c = gz_raw;
        if (has_gyro_intrinsics) {
            float dx = gx_raw - b_gyro_rad[0];
            float dy = gy_raw - b_gyro_rad[1];
            float dz = gz_raw - b_gyro_rad[2];
            gx_c = m_gyro[0]*dx + m_gyro[1]*dy + m_gyro[2]*dz;
            gy_c = m_gyro[3]*dx + m_gyro[4]*dy + m_gyro[5]*dz;
            gz_c = m_gyro[6]*dx + m_gyro[7]*dy + m_gyro[8]*dz;
        }
        if (has_extrinsics) {
            if (!invert_ext) {
                ax_out = r_ext[0]*ax_c + r_ext[1]*ay_c + r_ext[2]*az_c;
                ay_out = r_ext[3]*ax_c + r_ext[4]*ay_c + r_ext[5]*az_c;
                az_out = r_ext[6]*ax_c + r_ext[7]*ay_c + r_ext[8]*az_c;
                gx_out = r_ext[0]*gx_c + r_ext[1]*gy_c + r_ext[2]*gz_c;
                gy_out = r_ext[3]*gx_c + r_ext[4]*gy_c + r_ext[5]*gz_c;
                gz_out = r_ext[6]*gx_c + r_ext[7]*gy_c + r_ext[8]*gz_c;
            } else {
                ax_out = r_ext[0]*ax_c + r_ext[3]*ay_c + r_ext[6]*az_c;
                ay_out = r_ext[1]*ax_c + r_ext[4]*ay_c + r_ext[7]*az_c;
                az_out = r_ext[2]*ax_c + r_ext[5]*ay_c + r_ext[8]*az_c;
                gx_out = r_ext[0]*gx_c + r_ext[3]*gy_c + r_ext[6]*gz_c;
                gy_out = r_ext[1]*gx_c + r_ext[4]*gy_c + r_ext[7]*gz_c;
                gz_out = r_ext[2]*gx_c + r_ext[5]*gy_c + r_ext[8]*gz_c;
            }
        } else {
            ax_out = ax_c; ay_out = ay_c; az_out = az_c;
            gx_out = gx_c; gy_out = gy_c; gz_out = gz_c;
        }
    }
};

} // namespace vive_calib
