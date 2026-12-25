#include "htc_boundary_perception_core.h"
#include "../foundation-965-6dof/vive_head_pose_shm.h"

#ifdef HTC_HOST_TEST
#define LOGI(...) do {} while (0)
#define LOGW(...) do {} while (0)
#else
#include <android/log.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "HtcOpxScenePlanes", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "HtcOpxScenePlanes", __VA_ARGS__)
#endif

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(HTC_HOST_TEST) && !defined(CLOCK_BOOTTIME)
#define CLOCK_BOOTTIME CLOCK_MONOTONIC
#endif

using namespace htc_boundary;

namespace {

static const char* shm_path() {
#ifdef HTC_HOST_TEST
    const char* env = std::getenv("HTC_HEAD_SHM_PATH");
    if (env && env[0]) return env;
#endif
    return VIVE_POSE_SHM_PATH;
}

static int64_t read_boottime_ns() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

struct HtcScenePlanesClient {
    Opx_ScenePlaneInterface_t base{};
    bool tracking_enabled = false;
    int shm_fd = -1;
    const ViveHeadPoseShm* shm = nullptr;

    void close_shm() {
        if (shm) {
            munmap(const_cast<ViveHeadPoseShm*>(shm), 4096);
            shm = nullptr;
        }
        if (shm_fd >= 0) {
            close(shm_fd);
            shm_fd = -1;
        }
    }

    void try_open_shm() {
        if (shm) return;
        int fd = open(shm_path(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(ViveHeadPoseShm))) {
            close(fd);
            return;
        }
        void* p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            close(fd);
            return;
        }
        shm_fd = fd;
        shm = reinterpret_cast<const ViveHeadPoseShm*>(p);
    }

    HorusRoomSnapshot read_snapshot() {
        HorusRoomSnapshot snap{};
        snap.boot_ns = read_boottime_ns();
        if (!shm) try_open_shm();
        if (!shm || shm->magic != VIVE_POSE_MAGIC || shm->version != VIVE_POSE_VERSION) {
            return snap;
        }
        for (int tries = 0; tries < 32; ++tries) {
            uint64_t s1 = shm->seq.load(std::memory_order_acquire);
            if (s1 == 0 || (s1 & 1ULL)) {
                sched_yield();
                continue;
            }
            HorusRoomSnapshot tmp{};
            tmp.pose_valid = (shm->sample_count > 0 && shm->generation > 0);
            tmp.sixdof_valid = (shm->flags & VIVE_POSE_FLAG_6DOF_VALID) != 0;
            tmp.boot_ns = (shm->boot_ns > 0) ? shm->boot_ns : snap.boot_ns;
            tmp.head_x = shm->px;
            tmp.head_y = shm->py;
            tmp.head_z = shm->pz;
            if (shm->htc_room_magic == HTC_ROOM_TELEM_MAGIC) {
                tmp.room_telem_present = true;
                tmp.map_id = shm->horus_map_id;
                tmp.map_status = shm->horus_map_status;
                tmp.map_localized = (shm->horus_map_localized != 0);
                tmp.floor_valid = (shm->horus_floor_valid != 0);
                tmp.floor_height_m = shm->horus_floor_height_m;
            }
            std::atomic_thread_fence(std::memory_order_acquire);
            uint64_t s2 = shm->seq.load(std::memory_order_acquire);
            if (s1 == s2) {
                return tmp;
            }
        }
        return snap;
    }
};

static int32_t set_tracking_mode_impl(Opx_ScenePlaneInterface_t* iface, bool enabled) {
    if (!iface) return kOpxStatusInvalidArg;
    auto* self = reinterpret_cast<HtcScenePlanesClient*>(iface);
    self->tracking_enabled = enabled;
    LOGI("setTrackingMode(%d)", enabled ? 1 : 0);
    return kOpxStatusOk;
}

// Verified against stock libgg_emu_scene_planes_client.so (0x10674): the 2nd int32_t
// argument is an unused mode enum (not a buffer capacity); callers query count with
// out_planes == nullptr first and then pass a buffer sized to *out_num_planes.
static int32_t get_scene_planes_impl(Opx_ScenePlaneInterface_t* iface,
                                     int32_t /*mode*/,
                                     Opx_ScenePlane_t* out_planes,
                                     int32_t* out_num_planes) {
    if (!iface || !out_num_planes) return kOpxStatusInvalidArg;
    auto* self = reinterpret_cast<HtcScenePlanesClient*>(iface);
    if (!self->tracking_enabled) {
        *out_num_planes = 0;
        return kOpxStatusOk;
    }
    HorusRoomSnapshot snap = self->read_snapshot();
    if (out_planes) {
        build_floor_scene_plane(snap, &out_planes[0]);
    }
    *out_num_planes = 1;
    return kOpxStatusOk;
}

static int32_t get_scene_plane_by_id_impl(Opx_ScenePlaneInterface_t* iface,
                                          int32_t plane_id,
                                          Opx_ScenePlane_t* out_plane) {
    if (!iface || !out_plane) return kOpxStatusInvalidArg;
    auto* self = reinterpret_cast<HtcScenePlanesClient*>(iface);
    if (!self->tracking_enabled || plane_id != 1) return kOpxStatusNotFound;
    HorusRoomSnapshot snap = self->read_snapshot();
    build_floor_scene_plane(snap, out_plane);
    return kOpxStatusOk;
}

static int32_t get_occupancy_grid_impl(Opx_ScenePlaneInterface_t* iface,
                                       int32_t /*plane_id*/,
                                       void* /*cells*/,
                                       int32_t* num_cells,
                                       uint8_t* resolution,
                                       Opx_TrackedPose_t* pose) {
    if (!iface || !num_cells || !resolution || !pose) return kOpxStatusInvalidArg;
    *num_cells = 0;
    *resolution = 0;
    std::memset(pose, 0, sizeof(*pose));
    return kOpxStatusOk;
}

} // namespace

extern "C" __attribute__((visibility("default")))
int32_t GoogleClient_CreateInstance(Opx_InterfaceIdentifier_t id,
                                    void* /*host_interface*/,
                                    Opx_Client_t** out_client) {
    if (!out_client) return kOpxStatusInvalidArg;
    if (id.namespace_id != kOpxNamespaceGoogle || id.interface_id != kOpxInterfaceScenePlanes) {
        return kOpxStatusNotSupported;
    }
    auto* client = new HtcScenePlanesClient();
    client->base.client.interface_id = id;
    client->base.client.major_interface_version = 0;
    client->base.client.minor_interface_version = 0;
    client->base.setTrackingMode = set_tracking_mode_impl;
    client->base.getScenePlanes = get_scene_planes_impl;
    client->base.getScenePlaneById = get_scene_plane_by_id_impl;
    client->base.getOccupancyGridRelativeToPlane = get_occupancy_grid_impl;
    client->try_open_shm();
    *out_client = &client->base.client;
    LOGI("Created VIVE Horus Opx_ScenePlanes client (1, 4)");
    return kOpxStatusOk;
}

extern "C" __attribute__((visibility("default")))
int32_t GoogleClient_DestroyInstance(Opx_Client_t* client) {
    if (!client) return kOpxStatusInvalidArg;
    if (client->interface_id.namespace_id != kOpxNamespaceGoogle ||
        client->interface_id.interface_id != kOpxInterfaceScenePlanes) {
        return kOpxStatusInvalidArg;
    }
    auto* self = reinterpret_cast<HtcScenePlanesClient*>(client);
    self->close_shm();
    delete self;
    return kOpxStatusOk;
}
