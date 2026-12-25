#ifndef VIVE_WEAR_FILTER_H
#define VIVE_WEAR_FILTER_H

#include <errno.h>
#include <poll.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace vive_wear {

// Android HAL sensor_t (64-bit, exact 104-byte ABI verified against sensors@2.0-impl.so)
struct ViveSensorT {
    const char* name;
    const char* vendor;
    int32_t version;
    int32_t handle;
    int32_t type;
    float maxRange;
    float resolution;
    float power;
    int32_t minDelay;
    uint32_t fifoReservedEventCount;
    uint32_t fifoMaxEventCount;
    const char* stringType;
    const char* requiredPermission;
    int64_t maxDelay;
    uint64_t flags;
    void* reserved[2];
};
static_assert(sizeof(ViveSensorT) == 104, "sensor_t must be 104 bytes on aarch64");
static_assert(offsetof(ViveSensorT, handle) == 20, "handle offset");
static_assert(offsetof(ViveSensorT, type) == 24, "type offset");
static_assert(offsetof(ViveSensorT, stringType) == 56, "stringType offset");
static_assert(offsetof(ViveSensorT, maxDelay) == 72, "maxDelay offset");
static_assert(offsetof(ViveSensorT, flags) == 80, "flags offset");

// Android HIDL sensors@1.0::Event (exact 80-byte ABI verified against sensors.ssc.so)
struct ViveSensorEvent {
    int64_t timestamp;
    int32_t sensorHandle;
    int32_t sensorType;
    union {
        float scalar;
        uint32_t meta_what;
        uint8_t raw[64];
    } u;
};
static_assert(sizeof(ViveSensorEvent) == 80, "HIDL Event must be 80 bytes");
static_assert(offsetof(ViveSensorEvent, timestamp) == 0, "timestamp offset");
static_assert(offsetof(ViveSensorEvent, sensorHandle) == 8, "sensorHandle offset");
static_assert(offsetof(ViveSensorEvent, sensorType) == 12, "sensorType offset");
static_assert(offsetof(ViveSensorEvent, u) == 16, "payload offset");

// Exact layout of android::hardware::MessageQueue<Event, kSynchronizedReadWrite>
// Verified against /vendor/lib64/sensors.ssc.so sensor::submit() (0x32770..0x329a0)
struct FmqGrantorDescriptor {
    uint32_t flags;
    uint32_t fdIndex;
    uint32_t offset;
    uint32_t pad;
    uint64_t extent;
};
struct FmqDescriptorLayout {
    FmqGrantorDescriptor* grantors; // hidl_vec<GrantorDescriptor>::mBuffer (grantor[2].extent at +64)
    uint32_t grantors_size;
    uint8_t grantors_owns;
    uint8_t pad0[3];
    void* handle;
    int32_t quantum;
    uint32_t flags;
};
struct FmqQueueLayout {
    FmqDescriptorLayout* mDesc;       // +0x00
    uint8_t* mRing;                   // +0x08
    std::atomic<uint64_t>* mReadPtr;  // +0x10
    std::atomic<uint64_t>* mWritePtr; // +0x18
    std::atomic<uint32_t>* mEvFlag;   // +0x20
};
static_assert(offsetof(FmqQueueLayout, mDesc) == 0, "mDesc offset");
static_assert(offsetof(FmqQueueLayout, mRing) == 8, "mRing offset");
static_assert(offsetof(FmqQueueLayout, mReadPtr) == 16, "mReadPtr offset");
static_assert(offsetof(FmqQueueLayout, mWritePtr) == 24, "mWritePtr offset");

inline bool fmq_write_one_event(FmqQueueLayout* q, const ViveSensorEvent& ev) {
    if (!q || !q->mDesc || !q->mDesc->grantors || !q->mRing || !q->mReadPtr || !q->mWritePtr) {
        return false;
    }
    if (q->mDesc->grantors_size < 3 || q->mDesc->quantum != static_cast<int32_t>(sizeof(ViveSensorEvent))) {
        return false;
    }
    const uint64_t ring_bytes = q->mDesc->grantors[2].extent;
    constexpr uint64_t kEvSize = sizeof(ViveSensorEvent);
    if (ring_bytes < kEvSize || (ring_bytes % kEvSize) != 0) {
        return false;
    }
    const uint64_t r = q->mReadPtr->load(std::memory_order_acquire);
    const uint64_t w = q->mWritePtr->load(std::memory_order_relaxed);
    if (w < r) {
        return false;
    }
    const uint64_t used = w - r;
    if (used > ring_bytes || (ring_bytes - used) < kEvSize) {
        return false;
    }
    const uint64_t off = w % ring_bytes;
    std::memcpy(q->mRing + off, &ev, kEvSize);
    q->mWritePtr->store(w + kEvSize, std::memory_order_release);
    return true;
}

// Parsed UCS148C1 proximity sample from SLPI/SSC sns_proximity_event (msg_id = 769)
// or one-shot initial hardware register snapshot (msg_id = 780 / 1034).
struct ProxSample {
    bool valid = false;
    bool near = false;       // true = NEAR (worn), false = FAR (removed)
    uint32_t raw_adc = 0;
    uint32_t status = 0;     // 0=UNRELIABLE, 1=LOW, 2=MED, 3=HIGH
};

// Parsed sns_proximity_registry_read_event (msg_id = 1034, verified from /vendor/lib64/libssc.so)
struct ProxRegReadEvent {
    bool valid = false;
    uint32_t reg_address = 0;
    uint32_t reg_value = 0;
    uint32_t status = 1; // 0 = SNS_PROXIMITY_REGISTRY_READ_STATUS_SUCCESS
};

inline bool read_varint(const uint8_t* p, size_t n, size_t& o, uint64_t& out) {
    uint64_t v = 0;
    int sh = 0;
    while (o < n && sh < 64) {
        uint8_t c = p[o++];
        v |= static_cast<uint64_t>(c & 0x7fu) << sh;
        if ((c & 0x80u) == 0) {
            out = v;
            return true;
        }
        sh += 7;
    }
    return false;
}

inline bool skip_pb_field(const uint8_t* p, size_t n, size_t& o, uint32_t wt) {
    uint64_t tmp = 0;
    if (wt == 0) return read_varint(p, n, o, tmp);
    if (wt == 1) { if (o + 8 > n) return false; o += 8; return true; }
    if (wt == 5) { if (o + 4 > n) return false; o += 4; return true; }
    if (wt == 2) {
        if (!read_varint(p, n, o, tmp) || tmp > n - o) return false;
        o += static_cast<size_t>(tmp);
        return true;
    }
    return false;
}

// Parse sns_proximity_event protobuf payload.
// Fail-closed: rejects malformed wire data, unknown enum values (>1), or status==0 (UNRELIABLE).
inline ProxSample parse_sns_proximity_event(const uint8_t* buf, size_t len) {
    ProxSample s{};
    if (!buf || len == 0) return s;
    bool has_type = false;
    bool has_status = false;
    uint64_t ev_type = 0;
    uint64_t adc = 0;
    uint64_t st = 0;
    size_t o = 0;
    while (o < len) {
        uint64_t tag = 0;
        if (!read_varint(buf, len, o, tag)) return ProxSample{};
        uint32_t fn = static_cast<uint32_t>(tag >> 3);
        uint32_t wt = static_cast<uint32_t>(tag & 7u);
        if (fn == 1 && wt == 0) {
            if (!read_varint(buf, len, o, ev_type)) return ProxSample{};
            has_type = true;
        } else if (fn == 2 && wt == 0) {
            if (!read_varint(buf, len, o, adc)) return ProxSample{};
        } else if (fn == 3 && wt == 0) {
            if (!read_varint(buf, len, o, st)) return ProxSample{};
            has_status = true;
        } else {
            if (!skip_pb_field(buf, len, o, wt)) return ProxSample{};
        }
    }
    if (!has_status || st == 0 || st > 3) return ProxSample{};
    if (has_type && ev_type > 1) return ProxSample{};
    s.valid = true;
    s.near = (ev_type == 1);
    s.raw_adc = static_cast<uint32_t>(adc);
    s.status = static_cast<uint32_t>(st);
    return s;
}

// Parse sns_proximity_registry_read_event (msg_id = 1034):
//   required fixed32 reg_address = 1; (wt=5)
//   required fixed32 reg_value = 2;   (wt=5)
//   required enum    status = 3;      (wt=0, 0=SUCCESS)
// Fail-closed on truncated wire data, missing fields, or non-zero status.
inline ProxRegReadEvent parse_sns_proximity_reg_read_event(const uint8_t* buf, size_t len) {
    ProxRegReadEvent ev{};
    if (!buf || len == 0) return ev;
    bool has_addr = false;
    bool has_val = false;
    bool has_status = false;
    uint32_t addr = 0;
    uint32_t val = 0;
    uint64_t st = 1;
    size_t o = 0;
    while (o < len) {
        uint64_t tag = 0;
        if (!read_varint(buf, len, o, tag)) return ProxRegReadEvent{};
        uint32_t fn = static_cast<uint32_t>(tag >> 3);
        uint32_t wt = static_cast<uint32_t>(tag & 7u);
        if (fn == 1 && wt == 5) {
            if (o + 4 > len) return ProxRegReadEvent{};
            std::memcpy(&addr, buf + o, 4);
            o += 4;
            has_addr = true;
        } else if (fn == 2 && wt == 5) {
            if (o + 4 > len) return ProxRegReadEvent{};
            std::memcpy(&val, buf + o, 4);
            o += 4;
            has_val = true;
        } else if (fn == 3 && wt == 0) {
            if (!read_varint(buf, len, o, st)) return ProxRegReadEvent{};
            has_status = true;
        } else {
            if (!skip_pb_field(buf, len, o, wt)) return ProxRegReadEvent{};
        }
    }
    if (!has_addr || !has_val || !has_status || st != 0) return ProxRegReadEvent{};
    ev.valid = true;
    ev.reg_address = addr;
    ev.reg_value = val;
    ev.status = static_cast<uint32_t>(st);
    return ev;
}

// Convert a verified one-shot UCS148C1 hardware register snapshot into a ProxSample.
// Strictly fail-closed:
// - requires WHO_AM_I (0xBD) == 0x16
// - requires SYS_CTRL (0x00) bit 1 (PS_EN) set
// - requires 12-bit thresholds (1 <= thdl <= thdh <= 4095) and 12-bit ps_data (<= 4095)
// - if thdl < thdh and ps_data falls inside the hysteresis band [thdl, thdh), returns invalid (UNKNOWN).
inline ProxSample evaluate_initial_ucs148c1_regs(uint32_t who_am_i,
                                                 uint32_t sys_ctrl,
                                                 uint32_t thdl,
                                                 uint32_t thdh,
                                                 uint32_t ps_data) {
    ProxSample s{};
    if (who_am_i != 0x16u) return s;
    if ((sys_ctrl & 0x02u) == 0u) return s;
    if (thdl == 0u || thdh == 0u || thdl > 0x0FFFu || thdh > 0x0FFFu || thdl > thdh) return s;
    if (ps_data > 0x0FFFu) return s;
    if (ps_data >= thdh) {
        s.valid = true;
        s.near = true;
        s.raw_adc = ps_data;
        s.status = 3;
        return s;
    }
    if (ps_data < thdl) {
        s.valid = true;
        s.near = false;
        s.raw_adc = ps_data;
        s.status = 3;
        return s;
    }
    // Inside hysteresis deadband [thdl, thdh): fail closed (UNKNOWN) rather than guessing.
    return s;
}

// Double-read MSB coherency wrapper for UCS148C1 12-bit PS_DATA (0x19 -> 0x18 -> 0x19).
// Rejects torn 16-bit reads across concurrent near/far transitions (fail-closed UNKNOWN).
inline ProxSample evaluate_initial_ucs148c1_regs_coherent(uint32_t who_am_i,
                                                          uint32_t sys_ctrl,
                                                          uint32_t thdl,
                                                          uint32_t thdh,
                                                          uint32_t ps_hi1,
                                                          uint32_t ps_lo,
                                                          uint32_t ps_hi2) {
    if (ps_hi1 != ps_hi2 || ps_hi1 > 0x0Fu || ps_lo > 0xFFu) {
        return ProxSample{};
    }
    const uint32_t ps_data = (ps_hi1 << 8) | ps_lo;
    return evaluate_initial_ucs148c1_regs(who_am_i, sys_ctrl, thdl, thdh, ps_data);
}

enum class WearState : int32_t {
    UNKNOWN = -1,
    REMOVED = 0,
    WORN = 1,
};

struct WearEmitDecision {
    bool emit = false;
    float value = 0.0f; // 1.0f = WORN (on-body), 0.0f = REMOVED (off-body)
    WearState state = WearState::UNKNOWN;
    uint64_t connection_gen = 0;
};

// Debounced, fail-closed, delivery-tracked wear state machine for Android Type 34
// (LOW_LATENCY_OFFBODY_DETECT).
class WearStateMachine {
public:
    explicit WearStateMachine(int64_t don_debounce_ns = 150LL * 1000000LL,
                              int64_t doff_debounce_ns = 350LL * 1000000LL,
                              int64_t delivery_retry_ns = 50LL * 1000000LL)
        : don_debounce_ns_(don_debounce_ns),
          doff_debounce_ns_(doff_debounce_ns),
          delivery_retry_ns_(delivery_retry_ns) {}

    WearState committed() const { return committed_; }
    uint64_t connection_gen() const { return connection_gen_; }
    bool has_pending() const { return pending_ != WearState::UNKNOWN; }
    bool needs_delivery() const { return delivery_needed_ && committed_ != WearState::UNKNOWN; }

    int64_t pending_deadline_ns() const {
        if (pending_ == WearState::UNKNOWN) return -1;
        return pending_since_ns_ + (pending_ == WearState::WORN ? don_debounce_ns_ : doff_debounce_ns_);
    }

    int64_t delivery_deadline_ns() const {
        if (!needs_delivery()) return -1;
        return delivery_retry_at_ns_;
    }

    int64_t next_deadline_ns() const {
        const int64_t pd = pending_deadline_ns();
        const int64_t dd = delivery_deadline_ns();
        if (pd < 0) return dd;
        if (dd < 0) return pd;
        return (pd < dd) ? pd : dd;
    }

    void on_disconnect() {
        committed_ = WearState::UNKNOWN;
        pending_ = WearState::UNKNOWN;
        pending_since_ns_ = 0;
        delivery_needed_ = false;
        delivery_retry_at_ns_ = -1;
        connection_gen_++;
    }

    void request_reemit(int64_t now_ns) {
        if (committed_ == WearState::UNKNOWN) return;
        delivery_needed_ = true;
        delivery_retry_at_ns_ = now_ns;
    }

    void on_delivery_succeeded(uint64_t gen, WearState st) {
        if (gen == connection_gen_ && st == committed_ && st != WearState::UNKNOWN) {
            delivery_needed_ = false;
            delivery_retry_at_ns_ = -1;
        }
    }

    void on_delivery_failed(uint64_t gen, int64_t now_ns, int64_t backoff_ns = -1) {
        if (gen == connection_gen_ && committed_ != WearState::UNKNOWN) {
            const int64_t wait_ns = (backoff_ns >= 0) ? backoff_ns : delivery_retry_ns_;
            delivery_needed_ = true;
            delivery_retry_at_ns_ = now_ns + wait_ns;
        }
    }

    WearEmitDecision on_sample(const ProxSample& sample, int64_t now_ns) {
        WearEmitDecision d{};
        if (!sample.valid) {
            pending_ = WearState::UNKNOWN;
            pending_since_ns_ = 0;
            return d;
        }
        const WearState observed = sample.near ? WearState::WORN : WearState::REMOVED;
        if (committed_ == WearState::UNKNOWN) {
            return commit_state(observed, now_ns);
        }
        if (observed == committed_) {
            pending_ = WearState::UNKNOWN;
            pending_since_ns_ = 0;
            if (delivery_needed_ && now_ns >= delivery_retry_at_ns_) {
                return make_emit_decision(now_ns);
            }
            return d;
        }
        const int64_t req = (observed == WearState::WORN) ? don_debounce_ns_ : doff_debounce_ns_;
        if (req <= 0) {
            return commit_state(observed, now_ns);
        }
        if (pending_ != observed) {
            pending_ = observed;
            pending_since_ns_ = now_ns;
            return d;
        }
        return poll(now_ns);
    }

    WearEmitDecision poll(int64_t now_ns) {
        if (pending_ != WearState::UNKNOWN) {
            const int64_t req = (pending_ == WearState::WORN) ? don_debounce_ns_ : doff_debounce_ns_;
            if (now_ns - pending_since_ns_ >= req) {
                return commit_state(pending_, now_ns);
            }
        }
        if (delivery_needed_ && committed_ != WearState::UNKNOWN && now_ns >= delivery_retry_at_ns_) {
            return make_emit_decision(now_ns);
        }
        return WearEmitDecision{};
    }

private:
    WearEmitDecision commit_state(WearState st, int64_t now_ns) {
        committed_ = st;
        pending_ = WearState::UNKNOWN;
        pending_since_ns_ = 0;
        delivery_needed_ = true;
        delivery_retry_at_ns_ = now_ns;
        return make_emit_decision(now_ns);
    }

    WearEmitDecision make_emit_decision(int64_t now_ns) {
        delivery_retry_at_ns_ = now_ns + delivery_retry_ns_;
        WearEmitDecision d{};
        d.emit = true;
        d.state = committed_;
        d.value = (committed_ == WearState::WORN) ? 1.0f : 0.0f;
        d.connection_gen = connection_gen_;
        return d;
    }

    int64_t don_debounce_ns_;
    int64_t doff_debounce_ns_;
    int64_t delivery_retry_ns_;
    WearState committed_ = WearState::UNKNOWN;
    WearState pending_ = WearState::UNKNOWN;
    int64_t pending_since_ns_ = 0;
    bool delivery_needed_ = false;
    int64_t delivery_retry_at_ns_ = -1;
    uint64_t connection_gen_ = 1;
};

// Pure deadline helper for the worker poll() loop.
// Always recomputed AFTER ensure_connected() so a newly established quiet connection
// NEVER misses its initial probe deadline and sleeps forever in poll(..., -1)!
inline int compute_worker_poll_timeout_ms(int64_t now_ns,
                                          int64_t filter_deadline_ns,
                                          bool need_initial_probe,
                                          int64_t initial_probe_at_ns,
                                          int max_ms = 5000) {
    int64_t earliest_ns = filter_deadline_ns;
    if (need_initial_probe && initial_probe_at_ns >= 0) {
        if (earliest_ns < 0 || initial_probe_at_ns < earliest_ns) {
            earliest_ns = initial_probe_at_ns;
        }
    }
    if (earliest_ns < 0) return -1;
    int64_t rem_ns = earliest_ns - now_ns;
    if (rem_ns <= 0) return 0;
    int64_t ms = (rem_ns + 999999LL) / 1000000LL;
    return (ms > max_ms) ? max_ms : static_cast<int>(ms);
}

// Reusable worker loop shared identically between production sensors_hal::worker_loop()
// and host ASan/UBSan worker scheduling tests (with real poll() + quiet socketpair).
// Ops must provide:
//   bool should_stop() const;
//   int wake_fd() const;
//   void drain_wake_fd();
//   int64_t now_ns() const;
//   int64_t initial_probe_delay_ns() const;
//   int reconnect_backoff_ms() const;
//   void snapshot_state(bool& active, bool& do_flush, int64_t& next_dl_ns, WearState& committed);
//   void handle_flush();
//   int connected_fd() const;       // >= 0 if connected & subscribed, -1 otherwise
//   bool ensure_connected();        // establishes connection; returns true if connected
//   void close_connection();        // closes socket + calls filter.on_disconnect()
//   bool on_source_readable();      // reads & dispatches socket; returns false on error/disconnect
//   bool probe_initial(ProxSample& out_sample, bool& fatal_err);
//   void submit_sample(const ProxSample& s, int64_t now, const char* why);
//   void poll_filter_and_deliver(int64_t now);
//   void on_poll_timeout_computed(int timeout_ms); // telemetry/test hook (no-op in prod)
template <typename Ops>
inline void run_wear_worker_loop(Ops& ops) {
    bool initial_probe_done = false;
    int64_t initial_probe_at_ns = -1;

    auto reset_connection = [&]() {
        ops.close_connection();
        initial_probe_done = false;
        initial_probe_at_ns = -1;
    };

    while (!ops.should_stop()) {
        bool is_active = false;
        bool do_flush = false;
        int64_t next_dl_ns = -1;
        WearState committed = WearState::UNKNOWN;
        ops.snapshot_state(is_active, do_flush, next_dl_ns, committed);

        if (do_flush) {
            ops.handle_flush();
        }

        if (!is_active) {
            if (ops.connected_fd() >= 0) reset_connection();
            pollfd pfd{ops.wake_fd(), POLLIN, 0};
            poll(&pfd, 1, -1);
            if (pfd.revents & POLLIN) {
                ops.drain_wake_fd();
            }
            continue;
        }

        const bool was_connected = (ops.connected_fd() >= 0);
        if (!ops.ensure_connected()) {
            initial_probe_done = false;
            initial_probe_at_ns = -1;
            pollfd pfd{ops.wake_fd(), POLLIN, 0};
            poll(&pfd, 1, ops.reconnect_backoff_ms());
            if (pfd.revents & POLLIN) {
                ops.drain_wake_fd();
            }
            continue;
        }

        // Arm the one-shot initial probe deadline immediately when transitioning
        // disconnected -> connected, AND recompute need_initial_probe + filter
        // deadline AFTER ensure_connected() so cold-start quiet connections NEVER
        // fall through to poll(..., -1)!
        if (!was_connected) {
            initial_probe_done = false;
            initial_probe_at_ns = ops.now_ns() + ops.initial_probe_delay_ns();
        }

        {
            bool dummy_active = false, dummy_flush = false;
            ops.snapshot_state(dummy_active, dummy_flush, next_dl_ns, committed);
        }
        const bool need_initial_probe =
            (!initial_probe_done && committed == WearState::UNKNOWN && initial_probe_at_ns >= 0);

        if (need_initial_probe && ops.now_ns() >= initial_probe_at_ns) {
            initial_probe_done = true;
            initial_probe_at_ns = -1;
            bool fatal_err = false;
            ProxSample snap{};
            ops.probe_initial(snap, fatal_err);
            if (fatal_err) {
                reset_connection();
                continue;
            }
            if (snap.valid) {
                ops.submit_sample(snap, ops.now_ns(), "initial-reg-snapshot");
            }
            continue;
        }

        const int timeout_ms = compute_worker_poll_timeout_ms(
            ops.now_ns(), next_dl_ns, need_initial_probe, initial_probe_at_ns);
        ops.on_poll_timeout_computed(timeout_ms);

        pollfd pfds[2] = {
            {ops.wake_fd(), POLLIN, 0},
            {ops.connected_fd(), POLLIN, 0},
        };
        int pr = poll(pfds, 2, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            reset_connection();
            continue;
        }

        if (pfds[0].revents & POLLIN) {
            ops.drain_wake_fd();
        }

        if (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            reset_connection();
            continue;
        }

        if (pfds[1].revents & POLLIN) {
            if (!ops.on_source_readable()) {
                reset_connection();
                continue;
            }
        }

        ops.poll_filter_and_deliver(ops.now_ns());
    }
    reset_connection();
}

} // namespace vive_wear

#endif // VIVE_WEAR_FILTER_H
