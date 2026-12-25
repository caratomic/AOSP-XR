// Standalone MultiHAL 2.0 SubHAL exposing ONLY the HTC VIVE XR Elite UCS148C1
// face-presence sensor (SLPI/SSC "proximity" over pure AF_QIPCRTR) as Android Type 34:
//   SENSOR_TYPE_LOW_LATENCY_OFFBODY_DETECT (WAKE_UP | ON_CHANGE)
//   NEAR (1) -> 1.0f (WORN), FAR (0) -> 0.0f (REMOVED)
// Loaded alongside stock /vendor/lib64/sensors.ssc.so via /vendor/etc/sensors/hals.conf
// so all 6 native sensors remain untouched.

#include "vive_wear_filter.h"

#include <V2_0/SubHal.h>
#include <android/log.h>
#include <errno.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#define LOG_TAG "ViveWearSubHal"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

namespace {

using ::android::sp;
using ::android::hardware::hidl_handle;
using ::android::hardware::hidl_string;
using ::android::hardware::hidl_vec;
using ::android::hardware::Return;
using ::android::hardware::Void;
using ::android::hardware::sensors::V1_0::Event;
using ::android::hardware::sensors::V1_0::MetaDataEventType;
using ::android::hardware::sensors::V1_0::OperationMode;
using ::android::hardware::sensors::V1_0::RateLevel;
using ::android::hardware::sensors::V1_0::Result;
using ::android::hardware::sensors::V1_0::SensorFlagBits;
using ::android::hardware::sensors::V1_0::SensorInfo;
using ::android::hardware::sensors::V1_0::SensorStatus;
using ::android::hardware::sensors::V1_0::SensorType;
using ::android::hardware::sensors::V1_0::SharedMemInfo;
using ::android::hardware::sensors::V2_0::implementation::IHalProxyCallback;
using ::android::hardware::sensors::V2_0::implementation::ISensorsSubHal;
using ::android::hardware::sensors::V2_0::implementation::ScopedWakelock;

struct sockaddr_qrtr {
    uint16_t sq_family;
    uint32_t sq_node;
    uint32_t sq_port;
};

struct qrtr_ctrl_pkt {
    uint32_t cmd;
    uint32_t service;
    uint32_t instance;
    uint32_t node;
    uint32_t port;
};

constexpr uint32_t kQrtrPortCtrl = 0xfffffffeU;
constexpr uint32_t kQrtrTypeNewServer = 4;
constexpr uint32_t kQrtrTypeNewLookup = 10;
constexpr uint32_t kSnsServiceId = 400;

constexpr uint32_t kSnsMsgIdProxEvent = 769;
constexpr uint32_t kSnsMsgIdProxRegReadReq = 780;
constexpr uint32_t kSnsMsgIdProxRegReadEvent = 1034;

constexpr int32_t kWearHandle = 1;

static int64_t boottime_ns() {
    struct timespec ts {};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

static void pb_varint(std::vector<uint8_t>& b, uint64_t v) {
    while (v >= 0x80u) {
        b.push_back(static_cast<uint8_t>((v & 0x7fu) | 0x80u));
        v >>= 7;
    }
    b.push_back(static_cast<uint8_t>(v));
}
static void pb_tag(std::vector<uint8_t>& b, uint32_t f, uint32_t wt) { pb_varint(b, (f << 3) | wt); }
static void pb_fixed32(std::vector<uint8_t>& b, uint32_t f, uint32_t v) {
    pb_tag(b, f, 5);
    for (int i = 0; i < 4; i++) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}
static void pb_fixed64(std::vector<uint8_t>& b, uint32_t f, uint64_t v) {
    pb_tag(b, f, 1);
    for (int i = 0; i < 8; i++) b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}
static void pb_bytes(std::vector<uint8_t>& b, uint32_t f, const void* d, size_t n) {
    pb_tag(b, f, 2);
    pb_varint(b, n);
    auto p = static_cast<const uint8_t*>(d);
    b.insert(b.end(), p, p + n);
}

static std::vector<uint8_t> mk_sns_req(uint64_t lo, uint64_t hi, uint32_t mid,
                                       const std::vector<uint8_t>& pay, bool wakeup) {
    std::vector<uint8_t> suid, susp, sreq, req;
    pb_fixed64(suid, 1, lo);
    pb_fixed64(suid, 2, hi);
    pb_tag(susp, 1, 0); pb_varint(susp, 1);              // SNS_STD_CLIENT_PROCESSOR_APSS
    pb_tag(susp, 2, 0); pb_varint(susp, wakeup ? 0 : 1); // 0=SNS_CLIENT_DELIVERY_WAKEUP
    if (!pay.empty()) pb_bytes(sreq, 2, pay.data(), pay.size());
    pb_bytes(req, 1, suid.data(), suid.size());
    pb_fixed32(req, 2, mid);
    pb_bytes(req, 3, susp.data(), susp.size());
    pb_bytes(req, 4, sreq.data(), sreq.size());
    return req;
}

static std::vector<uint8_t> mk_prox_reg_read_payload(uint32_t reg_addr, uint32_t bytes_to_read) {
    std::vector<uint8_t> pay;
    pb_fixed32(pay, 1, reg_addr);
    pb_fixed32(pay, 2, bytes_to_read);
    return pay;
}

static bool send_qmi(int fd, sockaddr_qrtr dst, uint16_t txn, const std::vector<uint8_t>& pb) {
    if (pb.size() > 65000) return false;
    uint16_t pl = static_cast<uint16_t>(pb.size());
    uint16_t tl1 = static_cast<uint16_t>(pl + 2);
    uint16_t tot = static_cast<uint16_t>(3 + tl1);
    std::vector<uint8_t> pkt = {
        0x00, static_cast<uint8_t>(txn & 0xffu), static_cast<uint8_t>(txn >> 8),
        0x20, 0x00, static_cast<uint8_t>(tot & 0xffu), static_cast<uint8_t>(tot >> 8),
        0x01, static_cast<uint8_t>(tl1 & 0xffu), static_cast<uint8_t>(tl1 >> 8),
        static_cast<uint8_t>(pl & 0xffu), static_cast<uint8_t>(pl >> 8)
    };
    pkt.insert(pkt.end(), pb.begin(), pb.end());
    return sendto(fd, pkt.data(), pkt.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) ==
           static_cast<ssize_t>(pkt.size());
}

template <typename Callback>
static void for_each_qmi_sns_event(const uint8_t* buf, size_t n, Callback&& cb) {
    if (n < 7 || buf[0] != 0x04) return;
    uint16_t tl = static_cast<uint16_t>(buf[5] | (buf[6] << 8));
    size_t o = 7;
    while (o + 3 <= n && o < static_cast<size_t>(7 + tl)) {
        uint8_t t = buf[o];
        uint16_t l = static_cast<uint16_t>(buf[o + 1] | (buf[o + 2] << 8));
        o += 3;
        if (o + l > n) break;
        if (t == 0x02 && l >= 2) {
            uint16_t pl = static_cast<uint16_t>(buf[o] | (buf[o + 1] << 8));
            const uint8_t* pp = buf + o + 2;
            size_t pn = (pl <= l - 2) ? pl : (l - 2);
            size_t po = 0;
            while (po < pn) {
                uint64_t tg = 0;
                if (!vive_wear::read_varint(pp, pn, po, tg)) break;
                uint32_t fn = static_cast<uint32_t>(tg >> 3), wt = static_cast<uint32_t>(tg & 7u);
                if (fn == 2 && wt == 2) {
                    uint64_t el = 0;
                    if (!vive_wear::read_varint(pp, pn, po, el) || el > pn - po) break;
                    size_t eo = po, ee = po + static_cast<size_t>(el);
                    po = ee;
                    uint32_t mid = 0;
                    const uint8_t* ep = nullptr;
                    size_t epn = 0;
                    while (eo < ee) {
                        uint64_t t2 = 0;
                        if (!vive_wear::read_varint(pp, ee, eo, t2)) break;
                        uint32_t f2 = static_cast<uint32_t>(t2 >> 3), w2 = static_cast<uint32_t>(t2 & 7u);
                        if (f2 == 1 && w2 == 5 && eo + 4 <= ee) {
                            std::memcpy(&mid, pp + eo, 4);
                            eo += 4;
                        } else if (f2 == 3 && w2 == 2) {
                            uint64_t sl = 0;
                            if (!vive_wear::read_varint(pp, ee, eo, sl) || sl > ee - eo) break;
                            ep = pp + eo;
                            epn = static_cast<size_t>(sl);
                            eo += epn;
                        } else if (!vive_wear::skip_pb_field(pp, ee, eo, w2)) {
                            break;
                        }
                    }
                    if (ep) cb(mid, ep, epn);
                } else if (!vive_wear::skip_pb_field(pp, pn, po, wt)) {
                    break;
                }
            }
        }
        o += l;
    }
}

static bool lookup_sns_qrtr(sockaddr_qrtr& out_dst) {
    int fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    timeval tv{2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_qrtr me{};
    socklen_t sl = sizeof(me);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&me), &sl) != 0 || me.sq_family != AF_QIPCRTR) {
        close(fd);
        return false;
    }
    sockaddr_qrtr ctrl{AF_QIPCRTR, me.sq_node, kQrtrPortCtrl};
    qrtr_ctrl_pkt req{kQrtrTypeNewLookup, kSnsServiceId, 0, 0, 0};
    if (sendto(fd, &req, sizeof(req), 0, reinterpret_cast<sockaddr*>(&ctrl), sizeof(ctrl)) !=
        static_cast<ssize_t>(sizeof(req))) {
        close(fd);
        return false;
    }
    bool found = false;
    for (int i = 0; i < 16; i++) {
        qrtr_ctrl_pkt rsp{};
        ssize_t n = recv(fd, &rsp, sizeof(rsp), 0);
        if (n < static_cast<ssize_t>(sizeof(rsp))) break;
        if (rsp.cmd == kQrtrTypeNewServer) {
            if (rsp.node == 0 && rsp.port == 0) break;
            if (rsp.service == kSnsServiceId && rsp.port != 0) {
                out_dst = sockaddr_qrtr{AF_QIPCRTR, rsp.node, rsp.port};
                found = true;
            }
        }
    }
    close(fd);
    return found;
}

static bool lookup_proximity_suid(int fd, sockaddr_qrtr dst, uint16_t& txn,
                                  uint64_t& suid_lo, uint64_t& suid_hi) {
    std::vector<uint8_t> p;
    pb_bytes(p, 1, "proximity", 9);
    if (!send_qmi(fd, dst, ++txn, mk_sns_req(0xababababababababULL, 0xababababababababULL, 512, p, true))) {
        return false;
    }
    std::vector<uint8_t> buf(8192);
    for (int iter = 0; iter < 12; iter++) {
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, 1500) <= 0) break;
        ssize_t n = recv(fd, buf.data(), buf.size(), 0);
        if (n < 7) continue;
        bool found = false;
        for_each_qmi_sns_event(buf.data(), static_cast<size_t>(n), [&](uint32_t mid, const uint8_t* ep, size_t epn) {
            if (found || mid != 768) return;
            size_t so = 0;
            while (so < epn) {
                uint64_t t3 = 0;
                if (!vive_wear::read_varint(ep, epn, so, t3)) break;
                uint32_t f3 = static_cast<uint32_t>(t3 >> 3), w3 = static_cast<uint32_t>(t3 & 7u);
                if (f3 == 2 && w3 == 2) {
                    uint64_t sl = 0;
                    if (!vive_wear::read_varint(ep, epn, so, sl) || sl > epn - so) break;
                    size_t uo = so, ue = so + static_cast<size_t>(sl);
                    so = ue;
                    uint64_t lo = 0, hi = 0;
                    while (uo < ue) {
                        uint64_t t4 = 0;
                        if (!vive_wear::read_varint(ep, ue, uo, t4)) break;
                        uint32_t f4 = static_cast<uint32_t>(t4 >> 3), w4 = static_cast<uint32_t>(t4 & 7u);
                        if (f4 == 1 && w4 == 1 && uo + 8 <= ue) {
                            std::memcpy(&lo, ep + uo, 8);
                            uo += 8;
                        } else if (f4 == 2 && w4 == 1 && uo + 8 <= ue) {
                            std::memcpy(&hi, ep + uo, 8);
                            uo += 8;
                        } else if (!vive_wear::skip_pb_field(ep, ue, uo, w4)) {
                            break;
                        }
                    }
                    if (lo != 0 || hi != 0) {
                        suid_lo = lo;
                        suid_hi = hi;
                        found = true;
                        return;
                    }
                } else if (!vive_wear::skip_pb_field(ep, epn, so, w3)) {
                    break;
                }
            }
        });
        if (found) return true;
    }
    return false;
}

static bool read_one_ucs148c1_reg(int qfd, sockaddr_qrtr dst, uint16_t& txn,
                                  uint64_t prox_lo, uint64_t prox_hi,
                                  uint32_t reg_addr, int64_t deadline_ns,
                                  std::vector<uint8_t>& buf, uint32_t& out_val,
                                  vive_wear::ProxSample& live_event, bool& qrtr_error) {
    auto pay = mk_prox_reg_read_payload(reg_addr, 1u);
    if (!send_qmi(qfd, dst, ++txn, mk_sns_req(prox_lo, prox_hi, kSnsMsgIdProxRegReadReq, pay, true))) {
        qrtr_error = true;
        return false;
    }
    while (true) {
        int64_t rem_ns = deadline_ns - boottime_ns();
        if (rem_ns <= 0) return false;
        int wait_ms = static_cast<int>((rem_ns + 999999LL) / 1000000LL);
        pollfd pfd{qfd, POLLIN, 0};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            qrtr_error = true;
            return false;
        }
        ssize_t n = recv(qfd, buf.data(), buf.size(), 0);
        if (n <= 0) {
            qrtr_error = true;
            return false;
        }
        bool got_reg = false;
        for_each_qmi_sns_event(buf.data(), static_cast<size_t>(n), [&](uint32_t mid, const uint8_t* ep, size_t epn) {
            if (mid == kSnsMsgIdProxEvent) {
                auto s = vive_wear::parse_sns_proximity_event(ep, epn);
                if (s.valid) live_event = s;
            } else if (mid == kSnsMsgIdProxRegReadEvent) {
                auto re = vive_wear::parse_sns_proximity_reg_read_event(ep, epn);
                if (re.valid && re.reg_address == reg_addr && re.reg_value <= 0xFFu) {
                    out_val = re.reg_value;
                    got_reg = true;
                }
            }
        });
        if (live_event.valid || got_reg) return true;
    }
}

static vive_wear::ProxSample probe_initial_ucs148c1_snapshot(int qfd, sockaddr_qrtr dst,
                                                             uint16_t& txn, uint64_t prox_lo,
                                                             uint64_t prox_hi, bool& qrtr_error) {
    static constexpr uint32_t kSeqRegs[9] = {0xBD, 0x00, 0x10, 0x11, 0x12, 0x13, 0x19, 0x18, 0x19};
    uint32_t vals[9]{};
    std::vector<uint8_t> buf(8192);
    const int64_t deadline = boottime_ns() + 600LL * 1000000LL;
    vive_wear::ProxSample live_event{};
    for (size_t i = 0; i < 9; i++) {
        if (!read_one_ucs148c1_reg(qfd, dst, txn, prox_lo, prox_hi, kSeqRegs[i],
                                   deadline, buf, vals[i], live_event, qrtr_error)) {
            return vive_wear::ProxSample{};
        }
        if (live_event.valid) return live_event;
    }
    return vive_wear::evaluate_initial_ucs148c1_regs_coherent(
        vals[0], vals[1], (vals[3] << 8) | vals[2], (vals[5] << 8) | vals[4],
        vals[6], vals[7], vals[8]);
}

class ViveWearSubHal : public ISensorsSubHal {
public:
    ViveWearSubHal() {
        efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        worker_ = std::thread(&ViveWearSubHal::worker_loop, this);
        LOGI("ViveWearSubHal constructed (efd=%d)", efd_);
    }

    ~ViveWearSubHal() override {
        stop_.store(true, std::memory_order_release);
        wake_worker();
        if (worker_.joinable()) worker_.join();
        if (efd_ >= 0) close(efd_);
    }

    Return<void> getSensorsList(getSensorsList_cb _hidl_cb) override {
        SensorInfo s{};
        s.sensorHandle = kWearHandle;
        s.name = "HTC VIVE UCS148C1 Wear Detect";
        s.vendor = "HTC / VIVE";
        s.version = 1;
        s.type = SensorType::LOW_LATENCY_OFFBODY_DETECT;
        s.typeAsString = "android.sensor.low_latency_offbody_detect";
        s.maxRange = 1.0f;
        s.resolution = 1.0f;
        s.power = 0.5f;
        s.minDelay = 0;
        s.fifoReservedEventCount = 0;
        s.fifoMaxEventCount = 0;
        s.requiredPermission = "";
        s.maxDelay = 0;
        s.flags = static_cast<uint32_t>(SensorFlagBits::WAKE_UP) |
                  static_cast<uint32_t>(SensorFlagBits::ON_CHANGE_MODE);
        hidl_vec<SensorInfo> list(1);
        list[0] = s;
        _hidl_cb(list);
        return Void();
    }

    Return<Result> setOperationMode(OperationMode mode) override {
        return (mode == OperationMode::NORMAL) ? Result::OK : Result::BAD_VALUE;
    }

    Return<Result> activate(int32_t sensorHandle, bool enabled) override {
        if (sensorHandle != kWearHandle) return Result::BAD_VALUE;
        bool need_wake = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (active_ != enabled) {
                active_ = enabled;
                if (enabled) {
                    filter_.request_reemit(boottime_ns());
                } else {
                    pending_flush_ = false;
                    filter_.on_disconnect();
                }
                need_wake = true;
                LOGI("activate(handle=%d, enabled=%d)", sensorHandle, enabled ? 1 : 0);
            }
        }
        if (need_wake) wake_worker();
        return Result::OK;
    }

    Return<Result> batch(int32_t sensorHandle, int64_t /*samplingPeriodNs*/,
                         int64_t /*maxReportLatencyNs*/) override {
        return (sensorHandle == kWearHandle) ? Result::OK : Result::BAD_VALUE;
    }

    Return<Result> flush(int32_t sensorHandle) override {
        if (sensorHandle != kWearHandle) return Result::BAD_VALUE;
        sp<IHalProxyCallback> cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!active_) return Result::BAD_VALUE;
            cb = callback_;
        }
        if (cb != nullptr) {
            Event ev{};
            ev.timestamp = boottime_ns();
            ev.sensorHandle = kWearHandle;
            ev.sensorType = SensorType::META_DATA;
            ev.u.meta.what = MetaDataEventType::META_DATA_FLUSH_COMPLETE;
            std::vector<Event> vec(1, ev);
            ScopedWakelock wl = cb->createScopedWakelock(false);
            cb->postEvents(vec, std::move(wl));
        }
        return Result::OK;
    }

    Return<Result> injectSensorData(const Event& /*event*/) override {
        return Result::INVALID_OPERATION;
    }

    Return<void> registerDirectChannel(const SharedMemInfo& /*mem*/,
                                       registerDirectChannel_cb _hidl_cb) override {
        _hidl_cb(Result::INVALID_OPERATION, -1);
        return Void();
    }

    Return<Result> unregisterDirectChannel(int32_t /*channelHandle*/) override {
        return Result::INVALID_OPERATION;
    }

    Return<void> configDirectReport(int32_t /*sensorHandle*/, int32_t /*channelHandle*/,
                                    RateLevel /*rate*/, configDirectReport_cb _hidl_cb) override {
        _hidl_cb(Result::INVALID_OPERATION, 0);
        return Void();
    }

    Return<void> debug(const hidl_handle& /*fd*/, const hidl_vec<hidl_string>& /*args*/) override {
        return Void();
    }

    const std::string getName() override { return "ViveWearSubHal"; }

    Return<Result> initialize(const sp<IHalProxyCallback>& halProxyCallback) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            callback_ = halProxyCallback;
            active_ = false;
            pending_flush_ = false;
            filter_.on_disconnect();
        }
        wake_worker();
        LOGI("initialize(callback=%p)", halProxyCallback.get());
        return Result::OK;
    }

private:
    void wake_worker() {
        if (efd_ >= 0) {
            uint64_t one = 1;
            (void)write(efd_, &one, sizeof(one));
        }
    }

    void deliver_decision(const vive_wear::WearEmitDecision& dec, int64_t ts_ns, const char* why) {
        if (!dec.emit || dec.state == vive_wear::WearState::UNKNOWN) return;
        sp<IHalProxyCallback> cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            cb = callback_;
            if (!active_ || cb == nullptr) return;
            if (dec.connection_gen != filter_.connection_gen() || dec.state != filter_.committed()) return;
        }
        Event ev{};
        ev.timestamp = ts_ns;
        ev.sensorHandle = kWearHandle;
        ev.sensorType = SensorType::LOW_LATENCY_OFFBODY_DETECT;
        ev.u.scalar = dec.value;
        std::vector<Event> vec(1, ev);
        ScopedWakelock wl = cb->createScopedWakelock(true);
        cb->postEvents(vec, std::move(wakelock_ref(wl)));
        {
            std::lock_guard<std::mutex> lk(mu_);
            filter_.on_delivery_succeeded(dec.connection_gen, dec.state);
        }
        LOGI("Delivered Type 34 (%s): state=%s value=%.1f ts=%lld",
             why, (dec.state == vive_wear::WearState::WORN ? "WORN" : "REMOVED"),
             ev.u.scalar, static_cast<long long>(ts_ns));
    }

    static ScopedWakelock&& wakelock_ref(ScopedWakelock& wl) { return std::move(wl); }

    void worker_loop() {
        struct SubHalWorkerOps {
            ViveWearSubHal* self;
            int qfd = -1;
            bool subscribed = false;
            sockaddr_qrtr sns_dst{};
            uint16_t txn = 0;
            uint64_t prox_lo = 0, prox_hi = 0;
            std::vector<uint8_t> buf{std::vector<uint8_t>(8192)};

            int wake_fd() const { return self->efd_; }
            void drain_wake_fd() {
                uint64_t v = 0;
                ssize_t r = read(self->efd_, &v, sizeof(v));
                (void)r;
            }
            bool should_stop() const { return self->stop_.load(std::memory_order_acquire); }
            int64_t now_ns() const { return boottime_ns(); }
            int64_t initial_probe_delay_ns() const { return 250LL * 1000000LL; }
            int reconnect_backoff_ms() const { return 1000; }
            void snapshot_state(bool& active, bool& do_flush, int64_t& next_dl_ns,
                                vive_wear::WearState& committed) {
                std::lock_guard<std::mutex> lk(self->mu_);
                active = self->active_;
                do_flush = self->pending_flush_;
                self->pending_flush_ = false;
                next_dl_ns = self->filter_.next_deadline_ns();
                committed = self->filter_.committed();
            }
            void handle_flush() { (void)self->flush(kWearHandle); }
            int connected_fd() const { return (qfd >= 0 && subscribed) ? qfd : -1; }
            void close_connection() {
                if (qfd >= 0) {
                    close(qfd);
                    qfd = -1;
                }
                subscribed = false;
                std::lock_guard<std::mutex> lk(self->mu_);
                self->filter_.on_disconnect();
            }
            bool ensure_connected() {
                if (qfd >= 0 && subscribed) return true;
                close_connection();
                if (!lookup_sns_qrtr(sns_dst)) return false;
                qfd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if (qfd < 0) return false;
                if (!lookup_proximity_suid(qfd, sns_dst, txn, prox_lo, prox_hi)) {
                    close_connection();
                    return false;
                }
                if (!send_qmi(qfd, sns_dst, ++txn, mk_sns_req(prox_lo, prox_hi, 514, {}, true))) {
                    close_connection();
                    return false;
                }
                subscribed = true;
                LOGI("Subscribed to UCS148C1 SUID lo=0x%016llx hi=0x%016llx",
                     static_cast<unsigned long long>(prox_lo),
                     static_cast<unsigned long long>(prox_hi));
                return true;
            }
            bool on_source_readable() {
                ssize_t n = recv(qfd, buf.data(), buf.size(), 0);
                if (n <= 0) return false;
                if (buf[0] != 0x04) {
                    LOGI("UCS148C1 non-indication pkt type=0x%02x len=%zd b7..15=%02x %02x %02x %02x %02x %02x %02x %02x %02x",
                         buf[0], n,
                         n > 7 ? buf[7] : 0, n > 8 ? buf[8] : 0, n > 9 ? buf[9] : 0,
                         n > 10 ? buf[10] : 0, n > 11 ? buf[11] : 0, n > 12 ? buf[12] : 0,
                         n > 13 ? buf[13] : 0, n > 14 ? buf[14] : 0, n > 15 ? buf[15] : 0);
                    return true;
                }
                for_each_qmi_sns_event(buf.data(), static_cast<size_t>(n),
                    [&](uint32_t mid, const uint8_t* ep, size_t epn) {
                        if (mid == kSnsMsgIdProxEvent) {
                            auto sample = vive_wear::parse_sns_proximity_event(ep, epn);
                            int64_t now = boottime_ns();
                            LOGI("UCS148C1 raw sample: valid=%d near=%d adc=%u status=%u",
                                 sample.valid ? 1 : 0, sample.near ? 1 : 0,
                                 sample.raw_adc, sample.status);
                            submit_sample(sample, now, "hw-sample");
                        } else {
                            LOGI("UCS148C1 event mid=%u len=%zu", mid, epn);
                        }
                    });
                return true;
            }
            bool probe_initial(vive_wear::ProxSample& out_sample, bool& fatal_err) {
                int pq = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if (pq >= 0) {
                    uint16_t ptxn = 0;
                    out_sample = probe_initial_ucs148c1_snapshot(pq, sns_dst, ptxn, prox_lo, prox_hi, fatal_err);
                    close(pq);
                    fatal_err = false;
                } else {
                    out_sample = probe_initial_ucs148c1_snapshot(qfd, sns_dst, txn, prox_lo, prox_hi, fatal_err);
                }
                LOGI("probe_initial: valid=%d near=%d adc=%u status=%u fatal=%d",
                     out_sample.valid ? 1 : 0, out_sample.near ? 1 : 0,
                     out_sample.raw_adc, out_sample.status, fatal_err ? 1 : 0);
                return out_sample.valid;
            }
            void submit_sample(const vive_wear::ProxSample& s, int64_t now, const char* why) {
                vive_wear::WearEmitDecision dec{};
                {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    dec = self->filter_.on_sample(s, now);
                }
                if (dec.emit) self->deliver_decision(dec, now, why);
            }
            void poll_filter_and_deliver(int64_t now) {
                vive_wear::WearEmitDecision dec{};
                bool was_debounce = false;
                {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    was_debounce = self->filter_.has_pending();
                    dec = self->filter_.poll(now);
                }
                if (dec.emit) {
                    self->deliver_decision(dec, now, was_debounce ? "debounce-commit" : "delivery-retry");
                }
            }
            void on_poll_timeout_computed(int /*timeout_ms*/) {}
        };
        SubHalWorkerOps ops{this};
        vive_wear::run_wear_worker_loop(ops);
    }

    std::mutex mu_;
    sp<IHalProxyCallback> callback_;
    vive_wear::WearStateMachine filter_;
    bool active_ = false;
    bool pending_flush_ = false;
    std::atomic<bool> stop_{false};
    int efd_ = -1;
    std::thread worker_;
};

} // namespace

extern "C" __attribute__((visibility("default"))) ISensorsSubHal* sensorsHalGetSubHal(uint32_t* version) {
    static ViveWearSubHal instance;
    if (version) *version = SUB_HAL_2_0_VERSION;
    return &instance;
}
