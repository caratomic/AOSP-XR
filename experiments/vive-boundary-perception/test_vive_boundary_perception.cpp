#include "htc_boundary_perception_core.h"
#include "../foundation-965-6dof/vive_head_pose_shm.h"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

using namespace htc_boundary;

using fn_create_t = int32_t (*)(Opx_InterfaceIdentifier_t, void*, Opx_Client_t**);
using fn_destroy_t = int32_t (*)(Opx_Client_t*);

static void write_shm(ViveHeadPoseShm* shm, float px, float py, float pz,
                      int32_t map_id, bool localized, bool floor_valid, float floor_h) {
    uint64_t s = shm->seq.load(std::memory_order_relaxed);
    shm->seq.store(s + 1, std::memory_order_relaxed);
    shm->magic = VIVE_POSE_MAGIC;
    shm->version = VIVE_POSE_VERSION;
    shm->generation = 1;
    shm->boot_ns = 123456789LL;
    shm->px = px;
    shm->py = py;
    shm->pz = pz;
    shm->sample_count++;
    shm->flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT | VIVE_POSE_FLAG_6DOF_VALID;
    shm->htc_room_magic = HTC_ROOM_TELEM_MAGIC;
    shm->horus_map_id = map_id;
    shm->horus_map_status = localized ? 6 : 1;
    shm->horus_map_localized = localized ? 1U : 0U;
    shm->horus_floor_height_m = floor_h;
    shm->horus_floor_valid = floor_valid ? 1U : 0U;
    shm->seq.store(s + 2, std::memory_order_release);
}

int main() {
    // 1. Pure core math & UUID unit checks.
    HorusRoomSnapshot snap{};
    snap.head_x = 0.4f;
    snap.head_y = 0.2f;
    snap.head_z = -0.3f;
    assert(std::fabs(compute_floor_y_meters(snap) - (0.2f - 1.45f)) < 1e-4f);

    snap.floor_valid = true;
    snap.floor_height_m = 1.62f; // Positive Horus auto-floor height -> -1.62 m
    assert(std::fabs(compute_floor_y_meters(snap) - (-1.62f)) < 1e-4f);

    snap.floor_height_m = -1.55f; // Negative world Y -> -1.55 m
    assert(std::fabs(compute_floor_y_meters(snap) - (-1.55f)) < 1e-4f);

    snap.floor_height_m = -100.0f; // Horus timeout sentinel -> fallback
    assert(std::fabs(compute_floor_y_meters(snap) - (0.2f - 1.45f)) < 1e-4f);

    Opx_Uuid_t u1{}, u2{};
    int32_t decoded = -1;
    assert(encode_htc_map_annot_uuid(1, &u1));
    assert(decode_htc_map_annot_uuid(&u1, &decoded) && decoded == 1);
    assert(encode_htc_map_annot_uuid(2, &u2));
    assert(std::memcmp(u1.data, u2.data, 16) != 0);
    assert(!encode_htc_map_annot_uuid(-1, &u1));

    // 2. End-to-end dlopen tests against real SHM file for both plugins.
    char tmpl[] = "/tmp/htc_boundary_shm_XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    assert(ftruncate(fd, 4096) == 0);
    auto* shm = reinterpret_cast<ViveHeadPoseShm*>(
        mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    assert(shm != MAP_FAILED);
    std::memset(shm, 0, 4096);
    setenv("HTC_HEAD_SHM_PATH", tmpl, 1);

    const char* sp_path = std::getenv("HTC_TEST_SCENE_PLANES_SO");
    const char* ma_path = std::getenv("HTC_TEST_MAP_ANNOT_SO");
    assert(sp_path && ma_path);

    // --- Scene Planes plugin (1, 4) ---
    void* hsp = dlopen(sp_path, RTLD_NOW);
    assert(hsp != nullptr);
    auto sp_create = reinterpret_cast<fn_create_t>(dlsym(hsp, "GoogleClient_CreateInstance"));
    auto sp_destroy = reinterpret_cast<fn_destroy_t>(dlsym(hsp, "GoogleClient_DestroyInstance"));
    assert(sp_create && sp_destroy);

    Opx_Client_t* sp_client = nullptr;
    assert(sp_create({1, 99}, nullptr, &sp_client) == kOpxStatusNotSupported);
    assert(sp_create({1, 4}, nullptr, &sp_client) == kOpxStatusOk && sp_client != nullptr);
    auto* sp = reinterpret_cast<Opx_ScenePlaneInterface_t*>(sp_client);

    int32_t count = -1;
    assert(sp->getScenePlanes(sp, 0, nullptr, &count) == kOpxStatusOk && count == 0);

    write_shm(shm, 1.0f, 0.1f, -2.0f, 1, true, true, 1.50f);
    assert(sp->setTrackingMode(sp, true) == kOpxStatusOk);
    Opx_ScenePlane_t planes[4];
    assert(sp->getScenePlanes(sp, 0, planes, &count) == kOpxStatusOk && count == 1);
    assert(planes[0].id == 1 && planes[0].subsumed_by_id == -1);
    assert(planes[0].plane_type == kOpxPlaneTypeHorizontalUpward);
    assert(planes[0].plane_label == kOpxPlaneLabelFloor);
    assert(planes[0].num_polygon_vertices == 4);
    assert(std::fabs(planes[0].pose.pose.translation[1] - (-1.50f)) < 1e-4f);
    assert(std::memcmp(planes[0].pose.frame.data, kHtcWorldFrameUuid, 16) == 0);

    Opx_ScenePlane_t by_id{};
    assert(sp->getScenePlaneById(sp, 1, &by_id) == kOpxStatusOk && by_id.id == 1);
    assert(sp->getScenePlaneById(sp, 99, &by_id) == kOpxStatusNotFound);

    int32_t occ_n = 7;
    uint8_t occ_res = 7;
    Opx_TrackedPose_t occ_pose{};
    assert(sp->getOccupancyGridRelativeToPlane(sp, 1, nullptr, &occ_n, &occ_res, &occ_pose) == kOpxStatusOk);
    assert(occ_n == 0);
    assert(sp_destroy(sp_client) == kOpxStatusOk);

    // --- Map Annotations plugin (1, 5) ---
    void* hma = dlopen(ma_path, RTLD_NOW);
    assert(hma != nullptr);
    auto ma_create = reinterpret_cast<fn_create_t>(dlsym(hma, "GoogleClient_CreateInstance"));
    auto ma_destroy = reinterpret_cast<fn_destroy_t>(dlsym(hma, "GoogleClient_DestroyInstance"));
    assert(ma_create && ma_destroy);

    Opx_Client_t* ma_client = nullptr;
    assert(ma_create({1, 5}, nullptr, &ma_client) == kOpxStatusOk && ma_client != nullptr);
    auto* ma = reinterpret_cast<Opx_MapAnnotationManager_t*>(ma_client);
    assert(ma->setState(ma, true) == kOpxStatusOk);

    // Unlocalized VO (-1) -> acquire must fail honestly (no bogus VO anchor)
    write_shm(shm, 0.0f, 0.0f, 0.0f, -1, false, false, 0.0f);
    Opx_Uuid_t world_space{}, room1_uuid{};
    std::memcpy(world_space.data, kHtcWorldFrameUuid, 16);
    Opx_Pose_t req_pose{}, out_pose{};
    assert(ma->acquireMapAnnotationNearPose(ma, world_space, &req_pose, &room1_uuid, &out_pose) == kOpxStatusNotFound);

    // Localized in room 1 -> acquire, persist, query persist state, query pose succeed
    write_shm(shm, 0.0f, 0.0f, 0.0f, 1, true, true, 1.50f);
    assert(ma->acquireMapAnnotationNearPose(ma, world_space, &req_pose, &room1_uuid, &out_pose) == kOpxStatusOk);
    assert(ma->persistMapAnnotation(ma, &room1_uuid) == kOpxStatusOk);
    uint8_t pstate = 99;
    assert(ma->queryMapAnnotationPersistState(ma, &room1_uuid, &pstate) == kOpxStatusOk && pstate == kOpxAnnotationPersisted);
    assert(ma->acquireMapAnnotationByPersistedId(ma, &room1_uuid) == kOpxStatusOk);

    Opx_Uuid_t queried_space{};
    assert(ma->queryMapAnnotation(ma, &room1_uuid, &queried_space, &out_pose) == kOpxStatusOk);
    assert(std::memcmp(queried_space.data, kHtcWorldFrameUuid, 16) == 0);

    // Move to room 2 -> room 1's persisted anchor MUST NOT falsely localize!
    write_shm(shm, 0.0f, 0.0f, 0.0f, 2, true, true, 1.50f);
    assert(ma->queryMapAnnotation(ma, &room1_uuid, &queried_space, &out_pose) == kOpxStatusNotFound);

    // Return to room 1 -> room 1's persisted anchor restores cleanly!
    write_shm(shm, 0.0f, 0.0f, 0.0f, 1, true, true, 1.50f);
    assert(ma->queryMapAnnotation(ma, &room1_uuid, &queried_space, &out_pose) == kOpxStatusOk);

    assert(ma_destroy(ma_client) == kOpxStatusOk);

    // 4. Test (1, 3) Opx_Spaces plugin via dlopen against live SHM
    const char* sp_so_path = std::getenv("HTC_TEST_SPACES_SO");
    assert(sp_so_path != nullptr);
    void* sp_dl = dlopen(sp_so_path, RTLD_NOW);
    assert(sp_dl != nullptr);
    auto spc_create = reinterpret_cast<fn_create_t>(dlsym(sp_dl, "GoogleClient_CreateInstance"));
    auto spc_destroy = reinterpret_cast<fn_destroy_t>(dlsym(sp_dl, "GoogleClient_DestroyInstance"));
    assert(spc_create && spc_destroy);

    Opx_Client_t* spc_client = nullptr;
    assert(spc_create({kOpxNamespaceGoogle, kOpxInterfaceSpaces}, nullptr, &spc_client) == kOpxStatusOk);
    auto* sm = reinterpret_cast<Opx_SpaceManager_t*>(spc_client);
    Opx_Uuid_t r1_frame{}, r2_frame{};
    assert(encode_htc_room_frame_uuid(1, &r1_frame));
    assert(encode_htc_room_frame_uuid(2, &r2_frame));
    Opx_Pose_t rel_pose{};
    // Currently localized in room 1: room1 <-> world OK, room1 <-> room2 NOT_FOUND
    assert(sm->getRelativePose(sm, r1_frame, world_space, 0, &rel_pose) == kOpxStatusOk);
    assert(sm->getRelativePose(sm, r1_frame, r2_frame, 0, &rel_pose) == kOpxStatusNotFound);
    assert(sm->getRelativePose(sm, r2_frame, world_space, 0, &rel_pose) == kOpxStatusNotFound);
    float grav[3]{};
    assert(sm->getGravity(sm, world_space, 0, grav) == kOpxStatusOk);
    assert(std::fabs(grav[1] + 9.80665f) < 1e-4f);
    assert(spc_destroy(spc_client) == kOpxStatusOk);

    munmap(shm, 4096);
    close(fd);
    unlink(tmpl);
    std::printf("ALL_VIVE_BOUNDARY_PERCEPTION_TESTS_PASS\n");
    return 0;
}
