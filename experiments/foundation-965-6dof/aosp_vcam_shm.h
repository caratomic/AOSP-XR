#pragma once
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace aosp_vcam {

static constexpr const char* kVcamShmPath = "/data/vendor/camera/aosp_vcam.shm";
static constexpr uint64_t kVcamShmMagic   = 0x414F53505643414DULL; // "AOSPVCAM"
static constexpr uint32_t kVcamShmVersion = 1U;

static constexpr int kVcamWidth  = 1280;
static constexpr int kVcamHeight = 960;
static constexpr size_t kVcamYBytes  = static_cast<size_t>(kVcamWidth) * static_cast<size_t>(kVcamHeight);
static constexpr size_t kVcamUVBytes = kVcamYBytes / 2U;
static constexpr size_t kVcamNv21Bytes = kVcamYBytes + kVcamUVBytes; // 1,843,200 bytes
static constexpr int kVcamNumSlots = 2;

static inline bool vcam_frame_is_fresh(int64_t frame_mono_ns, int64_t now_mono_ns,
                                      int64_t max_age_ns = 500000000LL) {
    return frame_mono_ns > 0 && now_mono_ns >= frame_mono_ns &&
           now_mono_ns - frame_mono_ns <= max_age_ns;
}

struct VcamFrameSlot {
    std::atomic<uint64_t> seq; // odd while writing, even when complete
    int64_t  mono_ns;
    uint32_t width;
    uint32_t height;
    uint32_t uv_is_nv12; // 0 = NV21 (VU), 1 = NV12 (UV)
    uint32_t reserved;
    uint8_t  data[kVcamNv21Bytes];
};

struct VcamShm {
    uint64_t magic;
    uint32_t version;
    uint32_t reserved0;
    std::atomic<uint32_t> latest_slot;        // 0 or 1
    std::atomic<uint32_t> frames_written;
    std::atomic<int32_t>  active_clients;     // >0 while Camera2 HAL has device open
    std::atomic<int64_t>  last_client_mono_ns;// updated by Camera2 HAL during capture
    VcamFrameSlot slots[kVcamNumSlots];
};

static inline void init_vcam_shm(VcamShm* shm) {
    if (!shm) return;
    std::memset(shm, 0, sizeof(VcamShm));
    shm->magic = kVcamShmMagic;
    shm->version = kVcamShmVersion;
    shm->latest_slot.store(0U, std::memory_order_release);
    shm->frames_written.store(0U, std::memory_order_release);
    shm->active_clients.store(0, std::memory_order_release);
    shm->last_client_mono_ns.store(0, std::memory_order_release);
    for (int i = 0; i < kVcamNumSlots; ++i) {
        shm->slots[i].seq.store(0ULL, std::memory_order_release);
        shm->slots[i].width = kVcamWidth;
        shm->slots[i].height = kVcamHeight;
    }
}

static inline bool vcam_has_active_reader(const VcamShm* shm, int64_t now_mono_ns,
                                          int64_t stale_timeout_ns = 3000000000LL) {
    if (!shm || shm->magic != kVcamShmMagic || shm->version != kVcamShmVersion) return false;
    if (shm->active_clients.load(std::memory_order_acquire) > 0) return true;
    int64_t last_ns = shm->last_client_mono_ns.load(std::memory_order_acquire);
    return (last_ns > 0 && now_mono_ns >= last_ns && (now_mono_ns - last_ns) <= stale_timeout_ns);
}

// Begin writing into the non-latest slot so concurrent readers see a stable buffer.
static inline uint32_t vcam_begin_write_slot(VcamShm* shm) {
    uint32_t cur = shm->latest_slot.load(std::memory_order_acquire);
    uint32_t next = (cur == 0U) ? 1U : 0U;
    VcamFrameSlot& slot = shm->slots[next];
    uint64_t s = slot.seq.load(std::memory_order_relaxed);
    if ((s & 1ULL) != 0ULL) s++; // recover to even before bumping to odd
    slot.seq.store(s + 1ULL, std::memory_order_release);
    return next;
}

static inline void vcam_commit_write_slot(VcamShm* shm, uint32_t idx, int64_t mono_ns,
                                          uint32_t width, uint32_t height, bool uv_is_nv12) {
    if (!shm || idx >= static_cast<uint32_t>(kVcamNumSlots)) return;
    VcamFrameSlot& slot = shm->slots[idx];
    slot.mono_ns = mono_ns;
    slot.width = width;
    slot.height = height;
    slot.uv_is_nv12 = uv_is_nv12 ? 1U : 0U;
    uint64_t s = slot.seq.load(std::memory_order_relaxed);
    slot.seq.store((s | 1ULL) + 1ULL, std::memory_order_release);
    shm->latest_slot.store(idx, std::memory_order_release);
    shm->frames_written.fetch_add(1U, std::memory_order_release);
}

// Lock-free consistent copy of the latest published NV21/NV12 frame.
static inline bool vcam_read_latest_frame(const VcamShm* shm, uint8_t* dst_nv21,
                                          int64_t* out_mono_ns, uint32_t* out_w,
                                          uint32_t* out_h, bool* out_uv_is_nv12) {
    if (!shm || !dst_nv21 || shm->magic != kVcamShmMagic || shm->version != kVcamShmVersion) return false;
    if (shm->frames_written.load(std::memory_order_acquire) == 0U) return false;
    for (int attempt = 0; attempt < 4; ++attempt) {
        uint32_t idx = shm->latest_slot.load(std::memory_order_acquire);
        if (idx >= static_cast<uint32_t>(kVcamNumSlots)) return false;
        const VcamFrameSlot& slot = shm->slots[idx];
        uint64_t s0 = slot.seq.load(std::memory_order_acquire);
        if ((s0 & 1ULL) != 0ULL || s0 == 0ULL) continue;
        int64_t ts = slot.mono_ns;
        uint32_t w = slot.width;
        uint32_t h = slot.height;
        bool is_nv12 = (slot.uv_is_nv12 != 0U);
        if (w != static_cast<uint32_t>(kVcamWidth) || h != static_cast<uint32_t>(kVcamHeight)) continue;
        std::memcpy(dst_nv21, slot.data, kVcamNv21Bytes);
        std::atomic_thread_fence(std::memory_order_acquire);
        uint64_t s1 = slot.seq.load(std::memory_order_acquire);
        if (s0 == s1) {
            if (out_mono_ns) *out_mono_ns = ts;
            if (out_w) *out_w = w;
            if (out_h) *out_h = h;
            if (out_uv_is_nv12) *out_uv_is_nv12 = is_nv12;
            return true;
        }
    }
    return false;
}

// Scale a tight kVcamWidth x kVcamHeight semi-planar 4:2:0 frame (NV21 or NV12)
// into arbitrary planar/semi-planar Y, Cb(U), Cr(V) output planes.
static inline void scale_yuv420_sp_to_planes(
    const uint8_t* src, int src_w, int src_h, bool src_is_nv12,
    uint8_t* dst_y, int dst_y_stride,
    uint8_t* dst_u, int dst_u_stride, int dst_u_pstride,
    uint8_t* dst_v, int dst_v_stride, int dst_v_pstride,
    int dst_w, int dst_h)
{
    if (!src || !dst_y || src_w < 2 || src_h < 2 || dst_w <= 0 || dst_h <= 0) return;
    const uint8_t* src_uv = src + static_cast<size_t>(src_w) * static_cast<size_t>(src_h);
    const int src_cw = src_w / 2;
    const int src_ch = src_h / 2;

    if (src_w == dst_w && src_h == dst_h) {
        for (int y = 0; y < dst_h; ++y) {
            std::memcpy(dst_y + static_cast<size_t>(y) * static_cast<size_t>(dst_y_stride),
                        src + static_cast<size_t>(y) * static_cast<size_t>(src_w),
                        static_cast<size_t>(dst_w));
        }
    } else {
        for (int dy = 0; dy < dst_h; ++dy) {
            const int sy = (dy * src_h) / dst_h;
            const uint8_t* sr = src + static_cast<size_t>(sy) * static_cast<size_t>(src_w);
            uint8_t* dr = dst_y + static_cast<size_t>(dy) * static_cast<size_t>(dst_y_stride);
            for (int dx = 0; dx < dst_w; ++dx) {
                dr[dx] = sr[(dx * src_w) / dst_w];
            }
        }
    }

    if (dst_u && dst_v) {
        const int dst_cw = dst_w / 2;
        const int dst_ch = dst_h / 2;
        for (int cy = 0; cy < dst_ch; ++cy) {
            const int scy = (cy * src_ch) / dst_ch;
            const uint8_t* suv = src_uv + static_cast<size_t>(scy) * static_cast<size_t>(src_w);
            uint8_t* du = dst_u + static_cast<size_t>(cy) * static_cast<size_t>(dst_u_stride);
            uint8_t* dv = dst_v + static_cast<size_t>(cy) * static_cast<size_t>(dst_v_stride);
            for (int cx = 0; cx < dst_cw; ++cx) {
                const int scx = (cx * src_cw) / dst_cw;
                const uint8_t b0 = suv[scx * 2];
                const uint8_t b1 = suv[scx * 2 + 1];
                const uint8_t u = src_is_nv12 ? b0 : b1;
                const uint8_t v = src_is_nv12 ? b1 : b0;
                du[cx * dst_u_pstride] = u;
                dv[cx * dst_v_pstride] = v;
            }
        }
    }
}

// Convert one scaled row of tight src_w x src_h NV21/NV12 to packed RGB24 (for libjpeg).
static inline void yuv420_sp_row_to_rgb24(
    const uint8_t* src, int src_w, int src_h, bool src_is_nv12,
    int dst_w, int dst_h, int dst_y, uint8_t* out_rgb24)
{
    if (!src || !out_rgb24 || src_w < 2 || src_h < 2 || dst_w <= 0 || dst_h <= 0 || dst_y < 0 || dst_y >= dst_h) {
        return;
    }
    const int sy = (dst_y * src_h) / dst_h;
    const uint8_t* yr = src + static_cast<size_t>(sy) * static_cast<size_t>(src_w);
    const uint8_t* uvr = src + static_cast<size_t>(src_w) * static_cast<size_t>(src_h)
                             + static_cast<size_t>(sy >> 1) * static_cast<size_t>(src_w);
    for (int dx = 0; dx < dst_w; ++dx) {
        const int sx = (dx * src_w) / dst_w;
        const int yv = static_cast<int>(yr[sx]);
        const int uv_off = (sx & ~1);
        const int b0 = static_cast<int>(uvr[uv_off]);
        const int b1 = static_cast<int>(uvr[uv_off + 1]);
        const int u = (src_is_nv12 ? b0 : b1) - 128;
        const int v = (src_is_nv12 ? b1 : b0) - 128;
        int r = yv + ((359 * v) >> 8);
        int g = yv - ((88 * u + 183 * v) >> 8);
        int b = yv + ((454 * u) >> 8);
        out_rgb24[dx * 3 + 0] = static_cast<uint8_t>(std::clamp(r, 0, 255));
        out_rgb24[dx * 3 + 1] = static_cast<uint8_t>(std::clamp(g, 0, 255));
        out_rgb24[dx * 3 + 2] = static_cast<uint8_t>(std::clamp(b, 0, 255));
    }
}

// Exact AOSP Camera3Device::getJpegBufferSize() formula (frameworks/av Camera3Device.cpp)
// matching GraphicBuffer::getWidth() where Image_getJpegSize() expects the 8-byte trailer.
static inline size_t compute_aosp_jpeg_blob_size(uint32_t w, uint32_t h,
                                                 uint32_t max_w, uint32_t max_h,
                                                 size_t max_jpeg_size) {
    static constexpr size_t kMinJpegBufferSize = 256U * 1024U + 8U;
    if (max_jpeg_size <= kMinJpegBufferSize) return max_jpeg_size;
    if (max_w == 0U || max_h == 0U) return kMinJpegBufferSize;
    const float scale = static_cast<float>(static_cast<uint64_t>(w) * static_cast<uint64_t>(h)) /
                        static_cast<float>(static_cast<uint64_t>(max_w) * static_cast<uint64_t>(max_h));
    const double raw = static_cast<double>(scale) *
                       static_cast<double>(max_jpeg_size - kMinJpegBufferSize) +
                       static_cast<double>(kMinJpegBufferSize);
    if (raw >= static_cast<double>(max_jpeg_size)) return max_jpeg_size;
    if (raw <= static_cast<double>(kMinJpegBufferSize)) return kMinJpegBufferSize;
    return static_cast<size_t>(raw);
}

// Write Android HAL3 camera3_jpeg_blob_t trailer at the tail of a HAL_PIXEL_FORMAT_BLOB buffer.
static inline bool write_jpeg_blob_trailer(uint8_t* blob_buf, size_t blob_capacity,
                                           const uint8_t* jpeg_data, size_t jpeg_size) {
    static constexpr size_t kTrailerBytes = 8U;
    if (!blob_buf || !jpeg_data || blob_capacity < kTrailerBytes || jpeg_size == 0U ||
        jpeg_size > blob_capacity - kTrailerBytes) {
        return false;
    }
    std::memcpy(blob_buf, jpeg_data, jpeg_size);
    uint8_t* tail = blob_buf + (blob_capacity - kTrailerBytes);
    uint16_t id = 0x00FFU;
    uint16_t pad = 0U;
    uint32_t sz = static_cast<uint32_t>(jpeg_size);
    std::memcpy(tail + 0, &id, sizeof(id));
    std::memcpy(tail + 2, &pad, sizeof(pad));
    std::memcpy(tail + 4, &sz, sizeof(sz));
    return true;
}

} // namespace aosp_vcam
