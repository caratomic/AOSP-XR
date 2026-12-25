#pragma once
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

// Exact DWARF-verified Android XR OpenPX C ABI for:
//   - (1, 4) Opx_ScenePlaneInterface (hardware/interfaces/perception/include/opx/opx_scene_planes.h)
//   - (1, 5) Opx_MapAnnotationManager (hardware/interfaces/perception/include/opx/opx_map_annotations.h)
// Shared by libhtc_scene_planes_client.so and libhtc_map_annotations_client.so.

namespace htc_boundary {

static constexpr uint16_t kOpxNamespaceGoogle = 1;
static constexpr uint16_t kOpxInterfaceSpaces = 3;
static constexpr uint16_t kOpxInterfaceScenePlanes = 4;
static constexpr uint16_t kOpxInterfaceMapAnnotations = 5;

static constexpr int32_t kOpxStatusOk = 0;
static constexpr int32_t kOpxStatusNotSupported = 1;
static constexpr int32_t kOpxStatusNotImplemented = 2;
static constexpr int32_t kOpxStatusInvalidArg = 3;
static constexpr int32_t kOpxStatusNotFound = 8;

static constexpr uint8_t kOpxTrackingModeNotTracking = 0;
static constexpr uint8_t kOpxTrackingModeRotation = 1;
static constexpr uint8_t kOpxTrackingModeRigid = 2;

static constexpr int32_t kOpxPlaneTypeHorizontalUpward = 0;
static constexpr int32_t kOpxPlaneLabelFloor = 2;

// Verified from DWARF opx_types.h:279: OPX_ANNOTATION_PERSISTED = 0.
static constexpr uint8_t kOpxAnnotationPersisted = 0;

static constexpr float kDefaultFallbackFloorOffsetMeters = 1.45f;
static constexpr float kDefaultFloorExtentMeters = 10.0f;

// Matches libvivexr_imu_head_tracking_client.cpp kFrameUuid so head poses,
// floor planes, and map annotations share one coherent OpenXR world frame.
static constexpr uint8_t kHtcWorldFrameUuid[16] = {
    0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
};

struct Opx_InterfaceIdentifier_t {
    uint16_t namespace_id;
    uint16_t interface_id;
};

struct Opx_Client_t {
    Opx_InterfaceIdentifier_t interface_id;
    uint32_t major_interface_version;
    uint32_t minor_interface_version;
};

struct Opx_Uuid_t {
    uint8_t data[16];
};

struct Opx_Pose_t {
    float rotation[3];    // Rodrigues axis-angle (rad)
    float translation[3]; // meters
};

struct Opx_TrackedPose_t {
    Opx_Uuid_t frame;                  // +0x00
    Opx_Pose_t pose;                   // +0x10
    uint8_t    tracking_mode;          // +0x28
    uint8_t    failure_reason;         // +0x29
    uint8_t    moving_platform_status; // +0x2a
    uint8_t    pad[5];                 // +0x2b..+0x2f
    int64_t    timestamp;              // +0x30
};

struct Opx_ScenePlane_t {
    int32_t           id;                   // +0x000
    int32_t           subsumed_by_id;       // +0x004
    Opx_TrackedPose_t pose;                 // +0x008
    int32_t           plane_type;           // +0x040
    int32_t           plane_label;          // +0x044
    float             polygon[200];         // +0x048
    int32_t           num_polygon_vertices; // +0x368
    float             extent_x;             // +0x36c
    float             extent_z;             // +0x370
    uint32_t          pad;                  // +0x374
};

struct Opx_SpaceManager_t {
    Opx_Client_t client; // +0x00 (12 B + 4 B pad)
    int32_t (*getRelativePose)(Opx_SpaceManager_t*, Opx_Uuid_t, Opx_Uuid_t, int64_t, Opx_Pose_t*); // +0x10
    int32_t (*getGravity)(Opx_SpaceManager_t*, Opx_Uuid_t, int64_t, float*);                       // +0x18
};

struct Opx_ScenePlaneInterface_t {
    Opx_Client_t client; // +0x00 (12 B + 4 B pad)
    int32_t (*setTrackingMode)(Opx_ScenePlaneInterface_t*, bool);                                                // +0x10
    int32_t (*getScenePlanes)(Opx_ScenePlaneInterface_t*, int32_t, Opx_ScenePlane_t*, int32_t*);                 // +0x18
    int32_t (*getScenePlaneById)(Opx_ScenePlaneInterface_t*, int32_t, Opx_ScenePlane_t*);                        // +0x20
    int32_t (*getOccupancyGridRelativeToPlane)(Opx_ScenePlaneInterface_t*, int32_t, void*, int32_t*, uint8_t*, Opx_TrackedPose_t*); // +0x28
};

struct Opx_MapAnnotationManager_t {
    Opx_Client_t client; // +0x00 (12 B + 4 B pad)
    int32_t (*setState)(Opx_MapAnnotationManager_t*, bool);                                                      // +0x10
    int32_t (*acquireMapAnnotationNearPose)(Opx_MapAnnotationManager_t*, Opx_Uuid_t, const Opx_Pose_t*, Opx_Uuid_t*, Opx_Pose_t*); // +0x18
    int32_t (*queryMapAnnotation)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*, Opx_Uuid_t*, Opx_Pose_t*);     // +0x20
    int32_t (*releaseMapAnnotation)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*);                             // +0x28
    int32_t (*persistMapAnnotation)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*);                             // +0x30
    int32_t (*unpersistMapAnnotation)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*);                           // +0x38
    int32_t (*acquireMapAnnotationByPersistedId)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*);                // +0x40
    int32_t (*queryMapAnnotationPersistState)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*, uint8_t*);         // +0x48
    int32_t (*importMapAndAnnotationBundle)(Opx_MapAnnotationManager_t*, const void*);                           // +0x50
    int32_t (*exportMapAndAnnotationBundle)(Opx_MapAnnotationManager_t*, const Opx_Uuid_t*, void*);              // +0x58
    void    (*deleteMapAnnotationBundle)(Opx_MapAnnotationManager_t*, void*);                                    // +0x60
};

static_assert(sizeof(Opx_Client_t) == 12, "Opx_Client_t ABI mismatch");
static_assert(sizeof(Opx_Pose_t) == 24, "Opx_Pose_t ABI mismatch");
static_assert(sizeof(Opx_TrackedPose_t) == 56, "Opx_TrackedPose_t ABI mismatch");
static_assert(sizeof(Opx_ScenePlane_t) == 0x378, "Opx_ScenePlane_t ABI mismatch");
static_assert(offsetof(Opx_ScenePlane_t, pose) == 0x08, "Opx_ScenePlane_t.pose offset");
static_assert(offsetof(Opx_ScenePlane_t, plane_type) == 0x40, "Opx_ScenePlane_t.plane_type offset");
static_assert(offsetof(Opx_ScenePlane_t, plane_label) == 0x44, "Opx_ScenePlane_t.plane_label offset");
static_assert(offsetof(Opx_ScenePlane_t, polygon) == 0x48, "Opx_ScenePlane_t.polygon offset");
static_assert(offsetof(Opx_ScenePlane_t, num_polygon_vertices) == 0x368, "Opx_ScenePlane_t.num_polygon_vertices offset");
static_assert(offsetof(Opx_ScenePlane_t, extent_x) == 0x36c, "Opx_ScenePlane_t.extent_x offset");
static_assert(offsetof(Opx_ScenePlane_t, extent_z) == 0x370, "Opx_ScenePlane_t.extent_z offset");
static_assert(sizeof(Opx_SpaceManager_t) == 0x20, "Opx_SpaceManager_t ABI mismatch");
static_assert(offsetof(Opx_SpaceManager_t, getRelativePose) == 0x10, "getRelativePose offset");
static_assert(offsetof(Opx_SpaceManager_t, getGravity) == 0x18, "getGravity offset");
static_assert(sizeof(Opx_ScenePlaneInterface_t) == 0x30, "Opx_ScenePlaneInterface_t ABI mismatch");
static_assert(offsetof(Opx_ScenePlaneInterface_t, setTrackingMode) == 0x10, "setTrackingMode offset");
static_assert(offsetof(Opx_ScenePlaneInterface_t, getOccupancyGridRelativeToPlane) == 0x28, "getOccupancyGrid offset");
static_assert(sizeof(Opx_MapAnnotationManager_t) == 0x68, "Opx_MapAnnotationManager_t ABI mismatch");
static_assert(offsetof(Opx_MapAnnotationManager_t, acquireMapAnnotationNearPose) == 0x18, "acquire offset");
static_assert(offsetof(Opx_MapAnnotationManager_t, queryMapAnnotationPersistState) == 0x48, "persistState offset");
static_assert(offsetof(Opx_MapAnnotationManager_t, deleteMapAnnotationBundle) == 0x60, "deleteBundle offset");

struct HorusRoomSnapshot {
    bool     pose_valid = false;
    bool     sixdof_valid = false;
    int64_t  boot_ns = 0;
    float    head_x = 0.0f;
    float    head_y = 0.0f;
    float    head_z = 0.0f;
    bool     room_telem_present = false;
    int32_t  map_id = -1;
    int32_t  map_status = 0;
    bool     map_localized = false;
    bool     floor_valid = false;
    float    floor_height_m = 0.0f;
};

// Compute OpenXR Y-up floor coordinate in meters from Horus auto-floor telemetry
// (positive height above floor -> floor Y = -height, negative Y -> direct Y),
// falling back cleanly to head_y - 1.45 m until Horus floor detection converges.
static inline float compute_floor_y_meters(const HorusRoomSnapshot& snap) {
    float head_y = std::isfinite(snap.head_y) ? snap.head_y : 0.0f;
    if (snap.floor_valid && std::isfinite(snap.floor_height_m)) {
        if (snap.floor_height_m >= 0.25f && snap.floor_height_m <= 3.0f) {
            return -snap.floor_height_m;
        }
        if (snap.floor_height_m <= -0.25f && snap.floor_height_m >= -3.0f) {
            return snap.floor_height_m;
        }
    }
    return head_y - kDefaultFallbackFloorOffsetMeters;
}

// Synthesize a 10 m x 10 m floor plane intentionally centered under the user's
// current (head_x, head_z) in world space so floor-height queries stay valid across a room.
static inline void build_floor_scene_plane(const HorusRoomSnapshot& snap, Opx_ScenePlane_t* out) {
    std::memset(out, 0, sizeof(*out));
    out->id = 1;
    out->subsumed_by_id = -1;
    std::memcpy(out->pose.frame.data, kHtcWorldFrameUuid, sizeof(kHtcWorldFrameUuid));
    out->pose.pose.rotation[0] = 0.0f;
    out->pose.pose.rotation[1] = 0.0f;
    out->pose.pose.rotation[2] = 0.0f;
    out->pose.pose.translation[0] = std::isfinite(snap.head_x) ? snap.head_x : 0.0f;
    out->pose.pose.translation[1] = compute_floor_y_meters(snap);
    out->pose.pose.translation[2] = std::isfinite(snap.head_z) ? snap.head_z : 0.0f;
    out->pose.tracking_mode = kOpxTrackingModeRigid;
    out->pose.failure_reason = 0;
    out->pose.moving_platform_status = 0;
    out->pose.timestamp = snap.boot_ns;
    out->plane_type = kOpxPlaneTypeHorizontalUpward;
    out->plane_label = kOpxPlaneLabelFloor;
    const float half = kDefaultFloorExtentMeters * 0.5f;
    // 4-vertex convex square polygon in plane-local (x, z) coordinates.
    out->polygon[0] = -half; out->polygon[1] = -half;
    out->polygon[2] = -half; out->polygon[3] =  half;
    out->polygon[4] =  half; out->polygon[5] =  half;
    out->polygon[6] =  half; out->polygon[7] = -half;
    out->num_polygon_vertices = 4;
    out->extent_x = kDefaultFloorExtentMeters;
    out->extent_z = kDefaultFloorExtentMeters;
}

// Deterministic per-room 16-byte map annotation UUID: "HTC_MAP_ANNOT_" + big-endian uint16 map_id.
// Because XRAnchorManagerService persists mapAnnotationToAnchor in cpm_anchormanager.db,
// mapping each Horus room map_id to a stable origin annotation enables multi-room boundary
// restoration across reboots with zero extra files or SELinux policy edits.
static constexpr char kHtcMapAnnotPrefix[14] = {
    'H','T','C','_','M','A','P','_','A','N','N','O','T','_'
};

static inline bool encode_htc_map_annot_uuid(int32_t map_id, Opx_Uuid_t* out) {
    if (!out || map_id < 0 || map_id > 0xffff) return false;
    std::memcpy(out->data, kHtcMapAnnotPrefix, sizeof(kHtcMapAnnotPrefix));
    out->data[14] = static_cast<uint8_t>((map_id >> 8) & 0xff);
    out->data[15] = static_cast<uint8_t>(map_id & 0xff);
    return true;
}

static inline bool decode_htc_map_annot_uuid(const Opx_Uuid_t* uuid, int32_t* out_map_id) {
    if (!uuid || !out_map_id) return false;
    if (std::memcmp(uuid->data, kHtcMapAnnotPrefix, sizeof(kHtcMapAnnotPrefix)) != 0) return false;
    *out_map_id = (static_cast<int32_t>(uuid->data[14]) << 8) | static_cast<int32_t>(uuid->data[15]);
    return true;
}

static inline int32_t room_acquire_annotation(const HorusRoomSnapshot& snap,
                                              Opx_Uuid_t* out_uuid,
                                              Opx_Pose_t* out_pose) {
    if (!out_uuid || !out_pose) return kOpxStatusInvalidArg;
    if (!snap.map_localized || snap.map_id < 0) return kOpxStatusNotFound;
    if (!encode_htc_map_annot_uuid(snap.map_id, out_uuid)) return kOpxStatusNotFound;
    std::memset(out_pose, 0, sizeof(*out_pose));
    return kOpxStatusOk;
}

static inline int32_t room_query_annotation(const HorusRoomSnapshot& snap,
                                            const Opx_Uuid_t* uuid,
                                            Opx_Uuid_t* out_space,
                                            Opx_Pose_t* out_pose) {
    if (!uuid || !out_space || !out_pose) return kOpxStatusInvalidArg;
    int32_t saved_map_id = -1;
    if (!decode_htc_map_annot_uuid(uuid, &saved_map_id)) return kOpxStatusNotFound;
    if (!snap.map_localized || snap.map_id != saved_map_id) return kOpxStatusNotFound;
    std::memcpy(out_space->data, kHtcWorldFrameUuid, sizeof(kHtcWorldFrameUuid));
    std::memset(out_pose, 0, sizeof(*out_pose));
    return kOpxStatusOk;
}

static inline bool uuid_equals(const Opx_Uuid_t& a, const Opx_Uuid_t& b) {
    return std::memcmp(a.data, b.data, sizeof(a.data)) == 0;
}

static constexpr char kHtcRoomFramePrefix[14] = {
    'H','T','C','_','R','O','O','M','_','F','R','A','M','E'
};

static inline bool encode_htc_room_frame_uuid(int32_t map_id, Opx_Uuid_t* out) {
    if (!out || map_id < 0 || map_id > 0xffff) return false;
    std::memcpy(out->data, kHtcRoomFramePrefix, sizeof(kHtcRoomFramePrefix));
    out->data[14] = static_cast<uint8_t>((map_id >> 8) & 0xff);
    out->data[15] = static_cast<uint8_t>(map_id & 0xff);
    return true;
}

static inline bool decode_htc_room_frame_uuid(const Opx_Uuid_t& uuid, int32_t* out_map_id) {
    if (!out_map_id) return false;
    if (std::memcmp(uuid.data, kHtcRoomFramePrefix, sizeof(kHtcRoomFramePrefix)) != 0) return false;
    *out_map_id = (static_cast<int32_t>(uuid.data[14]) << 8) | static_cast<int32_t>(uuid.data[15]);
    return true;
}

// Resolve relative pose between two OpenPX spaces in Horus's active room frame:
// - Identical spaces always succeed with identity pose.
// - Two distinct persistent room frames (map_id_a != map_id_b) are disconnected -> NOT_FOUND
//   so XrSystemUI / XRAnchorManager cleanly triggers room change / new-boundary setup with zero teleport.
// - Current world frame <-> active localized room frame succeeds with identity pose.
static inline int32_t resolve_space_relative_pose(const HorusRoomSnapshot& snap,
                                                  const Opx_Uuid_t& from_space,
                                                  const Opx_Uuid_t& to_space,
                                                  Opx_Pose_t* out_pose) {
    if (!out_pose) return kOpxStatusInvalidArg;
    if (uuid_equals(from_space, to_space)) {
        std::memset(out_pose, 0, sizeof(*out_pose));
        return kOpxStatusOk;
    }
    int32_t from_map = -1;
    int32_t to_map = -1;
    const bool from_is_room = decode_htc_room_frame_uuid(from_space, &from_map);
    const bool to_is_room = decode_htc_room_frame_uuid(to_space, &to_map);
    Opx_Uuid_t world{};
    std::memcpy(world.data, kHtcWorldFrameUuid, sizeof(kHtcWorldFrameUuid));
    const bool from_is_world = uuid_equals(from_space, world);
    const bool to_is_world = uuid_equals(to_space, world);

    if (from_is_room && to_is_room && from_map != to_map) {
        return kOpxStatusNotFound;
    }
    if ((from_is_room && to_is_world) || (to_is_room && from_is_world)) {
        const int32_t target_map = from_is_room ? from_map : to_map;
        if (!snap.map_localized || snap.map_id != target_map) {
            return kOpxStatusNotFound;
        }
        std::memset(out_pose, 0, sizeof(*out_pose));
        return kOpxStatusOk;
    }
    // Preserve compatibility with any internal spaceflinger base UUIDs when both are non-room frames.
    if (!from_is_room && !to_is_room) {
        std::memset(out_pose, 0, sizeof(*out_pose));
        return kOpxStatusOk;
    }
    return kOpxStatusNotFound;
}

} // namespace htc_boundary
