#include "htc_boundary_perception_core.h"
#include "../foundation-965-6dof/vive_head_pose_shm.h"

#ifdef HTC_HOST_TEST
#define LOGI(...) do {} while (0)
#define LOGW(...) do {} while (0)
#else
#include <android/log.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "HtcOpxMapAnnot", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "HtcOpxMapAnnot", __VA_ARGS__)
#endif

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace htc_boundary;

namespace {

static const char* shm_path() {
#ifdef HTC_HOST_TEST
    const char* env = std::getenv("HTC_HEAD_SHM_PATH");
    if (env && env[0]) return env;
#endif
    return VIVE_POSE_SHM_PATH;
}

struct HtcMapAnnotationsClient {
    Opx_MapAnnotationManager_t base{};
    bool active = false;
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
            if (shm->htc_room_magic == HTC_ROOM_TELEM_MAGIC) {
                tmp.room_telem_present = true;
                tmp.map_id = shm->horus_map_id;
                tmp.map_status = shm->horus_map_status;
                tmp.map_localized = (shm->horus_map_localized != 0);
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

static int32_t set_state_impl(Opx_MapAnnotationManager_t* mgr, bool enabled) {
    if (!mgr) return kOpxStatusInvalidArg;
    reinterpret_cast<HtcMapAnnotationsClient*>(mgr)->active = enabled;
    LOGI("setState(%d)", enabled ? 1 : 0);
    return kOpxStatusOk;
}

static int32_t acquire_near_pose_impl(Opx_MapAnnotationManager_t* mgr,
                                      Opx_Uuid_t /*space*/,
                                      const Opx_Pose_t* /*pose*/,
                                      Opx_Uuid_t* out_uuid,
                                      Opx_Pose_t* out_pose) {
    if (!mgr) return kOpxStatusInvalidArg;
    auto* self = reinterpret_cast<HtcMapAnnotationsClient*>(mgr);
    HorusRoomSnapshot snap = self->read_snapshot();
    int32_t rc = room_acquire_annotation(snap, out_uuid, out_pose);
    LOGI("acquireMapAnnotationNearPose(map_id=%d loc=%d) -> %d",
         snap.map_id, snap.map_localized ? 1 : 0, rc);
    return rc;
}

static int32_t query_impl(Opx_MapAnnotationManager_t* mgr,
                          const Opx_Uuid_t* uuid,
                          Opx_Uuid_t* out_space,
                          Opx_Pose_t* out_pose) {
    if (!mgr) return kOpxStatusInvalidArg;
    auto* self = reinterpret_cast<HtcMapAnnotationsClient*>(mgr);
    HorusRoomSnapshot snap = self->read_snapshot();
    return room_query_annotation(snap, uuid, out_space, out_pose);
}

static int32_t validate_uuid_impl(Opx_MapAnnotationManager_t* mgr, const Opx_Uuid_t* uuid) {
    if (!mgr || !uuid) return kOpxStatusInvalidArg;
    int32_t map_id = -1;
    return decode_htc_map_annot_uuid(uuid, &map_id) ? kOpxStatusOk : kOpxStatusNotFound;
}

static int32_t query_persist_state_impl(Opx_MapAnnotationManager_t* mgr,
                                        const Opx_Uuid_t* uuid,
                                        uint8_t* out_state) {
    if (!mgr || !uuid || !out_state) return kOpxStatusInvalidArg;
    int32_t map_id = -1;
    if (!decode_htc_map_annot_uuid(uuid, &map_id)) return kOpxStatusNotFound;
    *out_state = kOpxAnnotationPersisted;
    return kOpxStatusOk;
}

static int32_t import_bundle_impl(Opx_MapAnnotationManager_t*, const void*) {
    return kOpxStatusNotImplemented;
}

static int32_t export_bundle_impl(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*, void*) {
    return kOpxStatusNotImplemented;
}

static void delete_bundle_impl(Opx_MapAnnotationManager_t*, void*) {}

} // namespace

extern "C" __attribute__((visibility("default")))
int32_t GoogleClient_CreateInstance(Opx_InterfaceIdentifier_t id,
                                    void* /*host_interface*/,
                                    Opx_Client_t** out_client) {
    if (!out_client) return kOpxStatusInvalidArg;
    if (id.namespace_id != kOpxNamespaceGoogle || id.interface_id != kOpxInterfaceMapAnnotations) {
        return kOpxStatusNotSupported;
    }
    auto* client = new HtcMapAnnotationsClient();
    client->base.client.interface_id = id;
    client->base.client.major_interface_version = 0;
    client->base.client.minor_interface_version = 0;
    client->base.setState = set_state_impl;
    client->base.acquireMapAnnotationNearPose = acquire_near_pose_impl;
    client->base.queryMapAnnotation = query_impl;
    client->base.releaseMapAnnotation = validate_uuid_impl;
    client->base.persistMapAnnotation = validate_uuid_impl;
    client->base.unpersistMapAnnotation = validate_uuid_impl;
    client->base.acquireMapAnnotationByPersistedId = validate_uuid_impl;
    client->base.queryMapAnnotationPersistState = query_persist_state_impl;
    client->base.importMapAndAnnotationBundle = import_bundle_impl;
    client->base.exportMapAndAnnotationBundle = export_bundle_impl;
    client->base.deleteMapAnnotationBundle = delete_bundle_impl;
    client->try_open_shm();
    *out_client = &client->base.client;
    LOGI("Created VIVE Horus Opx_MapAnnotationManager client (1, 5)");
    return kOpxStatusOk;
}

extern "C" __attribute__((visibility("default")))
int32_t GoogleClient_DestroyInstance(Opx_Client_t* client) {
    if (!client) return kOpxStatusInvalidArg;
    if (client->interface_id.namespace_id != kOpxNamespaceGoogle ||
        client->interface_id.interface_id != kOpxInterfaceMapAnnotations) {
        return kOpxStatusInvalidArg;
    }
    auto* self = reinterpret_cast<HtcMapAnnotationsClient*>(client);
    self->close_shm();
    delete self;
    return kOpxStatusOk;
}
