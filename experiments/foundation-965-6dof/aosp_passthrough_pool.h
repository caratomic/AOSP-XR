#pragma once
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>

namespace aosp_pt {

static constexpr int kNumBuffers = 6;
static constexpr uint64_t kBaseBufferId = 0x5649564500000101ULL;

// SpaceFlinger wire values. Its debug formatter aborts on any byte outside -1..6.
enum PassthroughCameraState : int8_t {
    PT_UNKNOWN      = -1,
    PT_DISCONNECTED = 0,
    PT_INITIALISING = 1,
    PT_READY        = 2,
    PT_STARTING     = 3,
    PT_STARTED      = 4,
    PT_STOPPING     = 5,
    PT_ERROR        = 6,
};

// Caller holds notify_mu across state changes and queue publication.
// The supervisor does not restart a failed producer in this process.
inline void queue_camera_state(std::atomic<int8_t>& current, std::deque<int8_t>& queue,
                               int8_t requested, bool replay = false) {
    const int8_t old = current.load(std::memory_order_acquire);
    if (replay) {
        queue.push_back(old);
        return;
    }
    if (old == PT_ERROR) return;
    if (requested == PT_ERROR) queue.clear();
    current.store(requested, std::memory_order_release);
    queue.push_back(requested);
}

static inline int find_slot_index_strict(uint64_t id, const uint64_t slot_ids[kNumBuffers]) {
    if (id == 0) return -1;
    for (int i = 0; i < kNumBuffers; i++) {
        if (slot_ids[i] == id) return i;
    }
    return -1;
}

struct PassthroughPool {
    uint64_t slot_ids[kNumBuffers]{};
    uint64_t wire_slot_buf_id[3] = {0, 0, 0};
    uint64_t prev_reader_buf_id = 0;
    uint64_t last_seen_reader_buf_id = 0;
    int      next_rr = 0;
    uint64_t frames_published = 0;

    void init_ids() {
        for (int i = 0; i < kNumBuffers; i++) {
            slot_ids[i] = kBaseBufferId + (uint64_t)i;
        }
        wire_slot_buf_id[0] = wire_slot_buf_id[1] = wire_slot_buf_id[2] = 0;
        prev_reader_buf_id = 0;
        last_seen_reader_buf_id = 0;
        next_rr = 0;
        frames_published = 0;
    }

    static void init_ashmem_channel(uint8_t* ashmem_base) {
        memset(ashmem_base, 0, 4096);
        *(uint32_t*)(ashmem_base + 0x340) = 0;
        *(uint32_t*)(ashmem_base + 0x300) = 0x201u;
    }

    int acquire_free_buffer(const uint8_t* ashmem_base) {
        uint32_t st = 0x201u;
        if (ashmem_base) {
            auto* st_atom = reinterpret_cast<const std::atomic<uint32_t>*>(ashmem_base + 0x300);
            st = st_atom->load(std::memory_order_acquire);
        }
        uint32_t latest_slot = st & 0xffu;
        uint32_t reader_slot = (st >> 8) & 0xffu;

        uint64_t reader_id = (reader_slot < 3u) ? wire_slot_buf_id[reader_slot] : 0ULL;
        uint64_t latest_id = (latest_slot < 3u) ? wire_slot_buf_id[latest_slot] : 0ULL;

        if (reader_id != 0ULL && reader_id != last_seen_reader_buf_id) {
            prev_reader_buf_id = last_seen_reader_buf_id;
            last_seen_reader_buf_id = reader_id;
        }

        for (int attempt = 0; attempt < kNumBuffers; attempt++) {
            int idx = (next_rr + attempt) % kNumBuffers;
            uint64_t cand = slot_ids[idx];
            if (cand != reader_id && cand != latest_id && cand != prev_reader_buf_id) {
                next_rr = (idx + 1) % kNumBuffers;
                return idx;
            }
        }
        return -1;
    }

    uint32_t publish_wire(uint8_t* ashmem_base, uint64_t buf_id, int64_t now_ns) {
        if (!ashmem_base || buf_id == 0) return 0;
        uint32_t w = *(uint32_t*)(ashmem_base + 0x340);
        if (w > 2u) w = 0u;
        uint8_t* slot = ashmem_base + (w << 8);
        memset(slot, 0, 0x100);
        *(int64_t*)(slot + 0x00)  = now_ns;
        *(uint64_t*)(slot + 0x08) = buf_id;
        *(uint64_t*)(slot + 0x30) = buf_id;
        *(int64_t*)(slot + 0x58)  = now_ns - 5000000LL;
        *(int64_t*)(slot + 0x60)  = 9000000LL;
        *(int64_t*)(slot + 0x68)  = 10000000LL;
        *(int64_t*)(slot + 0x70)  = now_ns + 25000000LL;
        *(int32_t*)(slot + 0x78)  = 100;

        wire_slot_buf_id[w] = buf_id;

        auto* state = reinterpret_cast<std::atomic<uint32_t>*>(ashmem_base + 0x300);
        uint32_t old_val = state->load(std::memory_order_relaxed);
        while (!state->compare_exchange_weak(old_val, (old_val & 0xff00u) | w,
                                             std::memory_order_release,
                                             std::memory_order_relaxed)) {
        }
        uint32_t reader = (old_val >> 8) & 0xffu;
        uint32_t next_w = 3u - (w + reader);
        if (next_w > 2u || next_w == reader || next_w == w) {
            for (uint32_t c = 0; c < 3u; c++) {
                if (c != reader && c != w) { next_w = c; break; }
            }
        }
        *(uint32_t*)(ashmem_base + 0x340) = next_w;
        frames_published++;
        return w;
    }
};

// Monotonic session gate preventing stale frames from publishing after stop() or across stop/start.
// Callers must serialize start()/stop()/can_publish() under the same mutex (pt_pub_mu).
struct PassthroughSessionGate {
    std::atomic<bool> running{false};
    std::atomic<uint64_t> session_gen{0};

    // Call under pt_pub_mu on PT RPC start(). Returns true if transitioning stopped -> running.
    bool start_locked() {
        bool already = running.exchange(true, std::memory_order_acq_rel);
        if (!already) {
            session_gen.fetch_add(1, std::memory_order_acq_rel);
        }
        return !already;
    }

    // Call under pt_pub_mu on PT RPC stop(). Returns true if transitioning running -> stopped.
    bool stop_locked() {
        bool was = running.exchange(false, std::memory_order_acq_rel);
        session_gen.fetch_add(1, std::memory_order_acq_rel);
        return was;
    }

    // Snapshot session generation at the very entry of the camera callback (before reading frame data).
    // Reads generation before and after running check so an entry racing with stop/start is rejected.
    bool snapshot_at_entry(uint64_t& out_gen) const {
        uint64_t g0 = session_gen.load(std::memory_order_acquire);
        if (!running.load(std::memory_order_acquire)) return false;
        uint64_t g1 = session_gen.load(std::memory_order_acquire);
        if (g0 != g1) return false;
        out_gen = g0;
        return true;
    }

    // Check before staging a frame tagged with the entry_gen captured at callback entry.
    bool can_stage(uint64_t entry_gen) const {
        return running.load(std::memory_order_acquire) &&
               session_gen.load(std::memory_order_acquire) == entry_gen;
    }

    // Check under pt_pub_mu before publishing a frame tagged with frame_gen.
    bool can_publish_locked(uint64_t frame_gen) const {
        return running.load(std::memory_order_acquire) &&
               session_gen.load(std::memory_order_acquire) == frame_gen;
    }
};

} // namespace aosp_pt
