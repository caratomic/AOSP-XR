#include "aosp_android_cam3_abi.h"
#include "aosp_mini_jpeg.h"
#include "aosp_vcam_shm.h"

#include <android/hardware_buffer.h>
#include <android/log.h>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#define VLOGI(...) __android_log_print(ANDROID_LOG_INFO,  "AospVcamHal3", __VA_ARGS__)
#define VLOGW(...) __android_log_print(ANDROID_LOG_WARN,  "AospVcamHal3", __VA_ARGS__)
#define VLOGE(...) __android_log_print(ANDROID_LOG_ERROR, "AospVcamHal3", __VA_ARGS__)

using namespace aosp_vcam;

namespace {

static constexpr int32_t kJpegMaxSize = 2 * 1024 * 1024;
static constexpr int64_t kMinFrameDurationNs = 33333333LL; // 30 FPS
// AOSP frameworks/native/libs/nativewindow/include/vndk/hardware_buffer.h:
// AHARDWAREBUFFER_CREATE_FROM_HANDLE_METHOD_REGISTER = 2,
// AHARDWAREBUFFER_CREATE_FROM_HANDLE_METHOD_CLONE    = 3.
static constexpr int32_t kAhbCreateFromHandleClone = 3;

// VNDK-30 libcamera_metadata.so + LLNDK libnativewindow.so dynamic loaders (zero hard VNDK DT_NEEDED).
struct MetaApi {
    camera_metadata_t* (*allocate)(size_t entry_cap, size_t data_cap) = nullptr;
    int (*add_entry)(camera_metadata_t* dst, uint32_t tag, const void* data, size_t data_count) = nullptr;
    int (*sort)(camera_metadata_t* dst) = nullptr;
    camera_metadata_t* (*clone)(const camera_metadata_t* src) = nullptr;
    void (*free_meta)(camera_metadata_t* dst) = nullptr;

    int (*AHB_createFromHandle)(const AHardwareBuffer_Desc*, const native_handle_t*, int32_t, AHardwareBuffer**) = nullptr;
    void (*AHB_describe)(const AHardwareBuffer*, AHardwareBuffer_Desc*) = nullptr;
    int (*AHB_lock)(AHardwareBuffer*, uint64_t, int32_t, const ARect*, void**) = nullptr;
    int (*AHB_lockPlanes)(AHardwareBuffer*, uint64_t, int32_t, const ARect*, AHardwareBuffer_Planes*) = nullptr;
    int (*AHB_unlock)(AHardwareBuffer*, int32_t*) = nullptr;
    void (*AHB_release)(AHardwareBuffer*) = nullptr;

    bool init() {
        void* cm = dlopen("libcamera_metadata.so", RTLD_NOW);
        if (!cm) { VLOGE("dlopen libcamera_metadata.so failed: %s", dlerror()); return false; }
        allocate  = reinterpret_cast<decltype(allocate)>(dlsym(cm, "allocate_camera_metadata"));
        add_entry = reinterpret_cast<decltype(add_entry)>(dlsym(cm, "add_camera_metadata_entry"));
        sort      = reinterpret_cast<decltype(sort)>(dlsym(cm, "sort_camera_metadata"));
        clone     = reinterpret_cast<decltype(clone)>(dlsym(cm, "clone_camera_metadata"));
        free_meta = reinterpret_cast<decltype(free_meta)>(dlsym(cm, "free_camera_metadata"));
        if (!allocate || !add_entry || !sort || !clone || !free_meta) {
            VLOGE("missing libcamera_metadata.so symbols");
            return false;
        }
        void* nw = dlopen("libnativewindow.so", RTLD_NOW);
        if (!nw) { VLOGE("dlopen libnativewindow.so failed: %s", dlerror()); return false; }
        AHB_createFromHandle = reinterpret_cast<decltype(AHB_createFromHandle)>(dlsym(nw, "AHardwareBuffer_createFromHandle"));
        AHB_describe         = reinterpret_cast<decltype(AHB_describe)>(dlsym(nw, "AHardwareBuffer_describe"));
        AHB_lock             = reinterpret_cast<decltype(AHB_lock)>(dlsym(nw, "AHardwareBuffer_lock"));
        AHB_lockPlanes       = reinterpret_cast<decltype(AHB_lockPlanes)>(dlsym(nw, "AHardwareBuffer_lockPlanes"));
        AHB_unlock           = reinterpret_cast<decltype(AHB_unlock)>(dlsym(nw, "AHardwareBuffer_unlock"));
        AHB_release          = reinterpret_cast<decltype(AHB_release)>(dlsym(nw, "AHardwareBuffer_release"));
        if (!AHB_createFromHandle || !AHB_describe || !AHB_lock || !AHB_lockPlanes || !AHB_unlock || !AHB_release) {
            VLOGE("missing libnativewindow.so AHardwareBuffer_* symbols");
            return false;
        }
        return true;
    }
};

static MetaApi g_api;
static camera_metadata_t* g_static_meta = nullptr;
static std::mutex g_static_mu;

static int64_t now_mono_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

template <typename T>
static void add_tag(camera_metadata_t* m, uint32_t tag, const T* vals, size_t cnt) {
    (void)g_api.add_entry(m, tag, vals, cnt);
}

static camera_metadata_t* build_static_characteristics() {
    camera_metadata_t* m = g_api.allocate(96, 8192);
    if (!m) return nullptr;

    const uint8_t hw_level = 2; // ANDROID_INFO_SUPPORTED_HARDWARE_LEVEL_LEGACY
    add_tag(m, TAG_INFO_SUPPORTED_HARDWARE_LEVEL, &hw_level, 1);

    const uint8_t facing = 1; // ANDROID_LENS_FACING_BACK
    add_tag(m, TAG_LENS_FACING, &facing, 1);
    const float focal = 3.5f;
    add_tag(m, TAG_LENS_INFO_AVAILABLE_FOCAL_LENGTHS, &focal, 1);
    const float aperture = 2.0f;
    add_tag(m, TAG_LENS_INFO_AVAILABLE_APERTURES, &aperture, 1);
    const uint8_t ois = 0;
    add_tag(m, TAG_LENS_INFO_AVAILABLE_OPTICAL_STABILIZATION, &ois, 1);
    const float zero_f = 0.0f;
    add_tag(m, TAG_LENS_INFO_MINIMUM_FOCUS_DISTANCE, &zero_f, 1);
    add_tag(m, TAG_LENS_INFO_HYPERFOCAL_DISTANCE, &zero_f, 1);
    const uint8_t focus_cal = 0; // UNCALIBRATED
    add_tag(m, TAG_LENS_INFO_FOCUS_DISTANCE_CALIBRATION, &focus_cal, 1);

    const int32_t orient = 0;
    add_tag(m, TAG_SENSOR_ORIENTATION, &orient, 1);
    const int32_t active_array[4] = {0, 0, kVcamWidth, kVcamHeight};
    add_tag(m, TAG_SENSOR_INFO_ACTIVE_ARRAY_SIZE, active_array, 4);
    const int32_t pixel_array[2] = {kVcamWidth, kVcamHeight};
    add_tag(m, TAG_SENSOR_INFO_PIXEL_ARRAY_SIZE, pixel_array, 2);
    const float phys_size[2] = {4.8f, 3.6f};
    add_tag(m, TAG_SENSOR_INFO_PHYSICAL_SIZE, phys_size, 2);
    const uint8_t ts_src = 0; // UNKNOWN
    add_tag(m, TAG_SENSOR_INFO_TIMESTAMP_SOURCE, &ts_src, 1);
    const int32_t iso_range[2] = {100, 1600};
    add_tag(m, TAG_SENSOR_INFO_SENSITIVITY_RANGE, iso_range, 2);
    const int32_t max_analog_iso = 1600;
    add_tag(m, TAG_SENSOR_MAX_ANALOG_SENSITIVITY, &max_analog_iso, 1);
    const int64_t exp_range[2] = {100000LL, 33333333LL};
    add_tag(m, TAG_SENSOR_INFO_EXPOSURE_TIME_RANGE, exp_range, 2);
    const int64_t max_frame_dur = 100000000LL;
    add_tag(m, TAG_SENSOR_INFO_MAX_FRAME_DURATION, &max_frame_dur, 1);
    const int32_t test_pat = 0; // OFF
    add_tag(m, TAG_SENSOR_AVAILABLE_TEST_PATTERN_MODES, &test_pat, 1);

    // Stream configurations: {format, width, height, input(0=OUTPUT)}
    static const int32_t stream_cfgs[] = {
        kHalPixelFormatImplDef,       1280, 960, 0,
        kHalPixelFormatImplDef,        960, 720, 0,
        kHalPixelFormatImplDef,        640, 480, 0,
        kHalPixelFormatYCbCr420_888,  1280, 960, 0,
        kHalPixelFormatYCbCr420_888,   960, 720, 0,
        kHalPixelFormatYCbCr420_888,   640, 480, 0,
        kHalPixelFormatBlob,          1280, 960, 0,
        kHalPixelFormatBlob,           960, 720, 0,
        kHalPixelFormatBlob,           640, 480, 0,
    };
    add_tag(m, TAG_SCALER_AVAILABLE_STREAM_CONFIGURATIONS, stream_cfgs, sizeof(stream_cfgs) / sizeof(int32_t));

    static const int64_t min_durs[] = {
        kHalPixelFormatImplDef,       1280, 960, kMinFrameDurationNs,
        kHalPixelFormatImplDef,        960, 720, kMinFrameDurationNs,
        kHalPixelFormatImplDef,        640, 480, kMinFrameDurationNs,
        kHalPixelFormatYCbCr420_888,  1280, 960, kMinFrameDurationNs,
        kHalPixelFormatYCbCr420_888,   960, 720, kMinFrameDurationNs,
        kHalPixelFormatYCbCr420_888,   640, 480, kMinFrameDurationNs,
        kHalPixelFormatBlob,          1280, 960, kMinFrameDurationNs,
        kHalPixelFormatBlob,           960, 720, kMinFrameDurationNs,
        kHalPixelFormatBlob,           640, 480, kMinFrameDurationNs,
    };
    add_tag(m, TAG_SCALER_AVAILABLE_MIN_FRAME_DURATIONS, min_durs, sizeof(min_durs) / sizeof(int64_t));

    static const int64_t stall_durs[] = {
        kHalPixelFormatImplDef,       1280, 960, 0,
        kHalPixelFormatImplDef,        960, 720, 0,
        kHalPixelFormatImplDef,        640, 480, 0,
        kHalPixelFormatYCbCr420_888,  1280, 960, 0,
        kHalPixelFormatYCbCr420_888,   960, 720, 0,
        kHalPixelFormatYCbCr420_888,   640, 480, 0,
        kHalPixelFormatBlob,          1280, 960, 100000000LL,
        kHalPixelFormatBlob,           960, 720, 100000000LL,
        kHalPixelFormatBlob,           640, 480, 100000000LL,
    };
    add_tag(m, TAG_SCALER_AVAILABLE_STALL_DURATIONS, stall_durs, sizeof(stall_durs) / sizeof(int64_t));

    const float max_zoom = 1.0f;
    add_tag(m, TAG_SCALER_AVAILABLE_MAX_DIGITAL_ZOOM, &max_zoom, 1);
    const uint8_t crop_type = 0; // CENTER_ONLY
    add_tag(m, TAG_SCALER_CROPPING_TYPE, &crop_type, 1);

    const uint8_t ae_ab[] = {0, 3}; // OFF, AUTO
    add_tag(m, TAG_CONTROL_AE_AVAILABLE_ANTIBANDING_MODES, ae_ab, 2);
    const uint8_t ae_modes[] = {1}; // ON
    add_tag(m, TAG_CONTROL_AE_AVAILABLE_MODES, ae_modes, 1);
    const int32_t fps_ranges[] = {15, 30, 30, 30};
    add_tag(m, TAG_CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES, fps_ranges, 4);
    const int32_t ae_comp_range[] = {0, 0};
    add_tag(m, TAG_CONTROL_AE_COMPENSATION_RANGE, ae_comp_range, 2);
    const int32_t ae_comp_step[] = {1, 1}; // rational 1/1
    add_tag(m, TAG_CONTROL_AE_COMPENSATION_STEP, ae_comp_step, 1);
    const uint8_t af_modes[] = {0}; // OFF
    add_tag(m, TAG_CONTROL_AF_AVAILABLE_MODES, af_modes, 1);
    const uint8_t awb_modes[] = {1}; // AUTO
    add_tag(m, TAG_CONTROL_AWB_AVAILABLE_MODES, awb_modes, 1);
    const uint8_t ctrl_modes[] = {1}; // AUTO
    add_tag(m, TAG_CONTROL_AVAILABLE_MODES, ctrl_modes, 1);
    const uint8_t effects[] = {0}; // OFF
    add_tag(m, TAG_CONTROL_AVAILABLE_EFFECTS, effects, 1);
    const uint8_t scenes[] = {0}; // DISABLED
    add_tag(m, TAG_CONTROL_AVAILABLE_SCENE_MODES, scenes, 1);
    const uint8_t vstab[] = {0}; // OFF
    add_tag(m, TAG_CONTROL_AVAILABLE_VIDEO_STABILIZATION_MODES, vstab, 1);
    const int32_t max_regions[] = {0, 0, 0};
    add_tag(m, TAG_CONTROL_MAX_REGIONS, max_regions, 3);
    const uint8_t u8_false = 0;
    add_tag(m, TAG_CONTROL_AE_LOCK_AVAILABLE, &u8_false, 1);
    add_tag(m, TAG_CONTROL_AWB_LOCK_AVAILABLE, &u8_false, 1);
    add_tag(m, TAG_FLASH_INFO_AVAILABLE, &u8_false, 1);

    const int32_t thumb_sizes[] = {0, 0, 320, 240};
    add_tag(m, TAG_JPEG_AVAILABLE_THUMBNAIL_SIZES, thumb_sizes, 4);
    add_tag(m, TAG_JPEG_MAX_SIZE, &kJpegMaxSize, 1);

    const uint8_t caps[] = {0}; // BACKWARD_COMPATIBLE
    add_tag(m, TAG_REQUEST_AVAILABLE_CAPABILITIES, caps, 1);
    const int32_t max_streams[] = {0, 3, 1}; // RAW=0, PROC=3, STALL=1
    add_tag(m, TAG_REQUEST_MAX_NUM_OUTPUT_STREAMS, max_streams, 3);
    const uint8_t pipe_max = 4;
    add_tag(m, TAG_REQUEST_PIPELINE_MAX_DEPTH, &pipe_max, 1);
    const int32_t partial_cnt = 1;
    add_tag(m, TAG_REQUEST_PARTIAL_RESULT_COUNT, &partial_cnt, 1);

    const int32_t sync_lat = -1; // UNKNOWN
    add_tag(m, TAG_SYNC_MAX_LATENCY, &sync_lat, 1);
    const uint8_t fd_modes[] = {0}; // OFF
    add_tag(m, TAG_STATISTICS_INFO_AVAILABLE_FACE_DETECT_MODES, fd_modes, 1);
    const int32_t max_faces = 0;
    add_tag(m, TAG_STATISTICS_INFO_MAX_FACE_COUNT, &max_faces, 1);
    const uint8_t nr_modes[] = {0}; // OFF
    add_tag(m, TAG_NOISE_REDUCTION_AVAILABLE_NOISE_REDUCTION_MODES, nr_modes, 1);
    const uint8_t edge_modes[] = {0}; // OFF
    add_tag(m, TAG_EDGE_AVAILABLE_EDGE_MODES, edge_modes, 1);
    const uint8_t cc_ab_modes[] = {0}; // OFF
    add_tag(m, TAG_COLOR_CORRECTION_AVAILABLE_ABERRATION_MODES, cc_ab_modes, 1);

    static const int32_t req_keys[] = {
        TAG_COLOR_CORRECTION_ABERRATION_MODE,
        TAG_CONTROL_AE_ANTIBANDING_MODE,
        TAG_CONTROL_AE_EXPOSURE_COMPENSATION,
        TAG_CONTROL_AE_LOCK,
        TAG_CONTROL_AE_MODE,
        TAG_CONTROL_AE_TARGET_FPS_RANGE,
        TAG_CONTROL_AF_MODE,
        TAG_CONTROL_AF_TRIGGER,
        TAG_CONTROL_AWB_LOCK,
        TAG_CONTROL_AWB_MODE,
        TAG_CONTROL_CAPTURE_INTENT,
        TAG_CONTROL_EFFECT_MODE,
        TAG_CONTROL_MODE,
        TAG_CONTROL_SCENE_MODE,
        TAG_CONTROL_VIDEO_STABILIZATION_MODE,
        TAG_FLASH_MODE,
        TAG_JPEG_ORIENTATION,
        TAG_JPEG_QUALITY,
        TAG_JPEG_THUMBNAIL_QUALITY,
        TAG_JPEG_THUMBNAIL_SIZE,
        TAG_LENS_APERTURE,
        TAG_LENS_FOCAL_LENGTH,
        TAG_LENS_OPTICAL_STABILIZATION_MODE,
        TAG_NOISE_REDUCTION_MODE,
        TAG_SCALER_CROP_REGION,
        TAG_STATISTICS_FACE_DETECT_MODE,
    };
    add_tag(m, TAG_REQUEST_AVAILABLE_REQUEST_KEYS, req_keys, sizeof(req_keys) / sizeof(int32_t));

    static const int32_t res_keys[] = {
        TAG_COLOR_CORRECTION_ABERRATION_MODE,
        TAG_CONTROL_AE_ANTIBANDING_MODE,
        TAG_CONTROL_AE_EXPOSURE_COMPENSATION,
        TAG_CONTROL_AE_LOCK,
        TAG_CONTROL_AE_MODE,
        TAG_CONTROL_AE_STATE,
        TAG_CONTROL_AE_TARGET_FPS_RANGE,
        TAG_CONTROL_AF_MODE,
        TAG_CONTROL_AF_STATE,
        TAG_CONTROL_AWB_LOCK,
        TAG_CONTROL_AWB_MODE,
        TAG_CONTROL_AWB_STATE,
        TAG_CONTROL_CAPTURE_INTENT,
        TAG_CONTROL_EFFECT_MODE,
        TAG_CONTROL_MODE,
        TAG_CONTROL_SCENE_MODE,
        TAG_CONTROL_VIDEO_STABILIZATION_MODE,
        TAG_FLASH_MODE,
        TAG_FLASH_STATE,
        TAG_JPEG_ORIENTATION,
        TAG_JPEG_QUALITY,
        TAG_JPEG_THUMBNAIL_QUALITY,
        TAG_JPEG_THUMBNAIL_SIZE,
        TAG_LENS_APERTURE,
        TAG_LENS_FOCAL_LENGTH,
        TAG_LENS_OPTICAL_STABILIZATION_MODE,
        TAG_NOISE_REDUCTION_MODE,
        TAG_REQUEST_PIPELINE_DEPTH,
        TAG_SCALER_CROP_REGION,
        TAG_SENSOR_EXPOSURE_TIME,
        TAG_SENSOR_FRAME_DURATION,
        TAG_SENSOR_SENSITIVITY,
        TAG_SENSOR_TIMESTAMP,
        TAG_STATISTICS_FACE_DETECT_MODE,
    };
    add_tag(m, TAG_REQUEST_AVAILABLE_RESULT_KEYS, res_keys, sizeof(res_keys) / sizeof(int32_t));

    static const int32_t char_keys[] = {
        TAG_COLOR_CORRECTION_AVAILABLE_ABERRATION_MODES,
        TAG_CONTROL_AE_AVAILABLE_ANTIBANDING_MODES,
        TAG_CONTROL_AE_AVAILABLE_MODES,
        TAG_CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES,
        TAG_CONTROL_AE_COMPENSATION_RANGE,
        TAG_CONTROL_AE_COMPENSATION_STEP,
        TAG_CONTROL_AE_LOCK_AVAILABLE,
        TAG_CONTROL_AF_AVAILABLE_MODES,
        TAG_CONTROL_AVAILABLE_EFFECTS,
        TAG_CONTROL_AVAILABLE_MODES,
        TAG_CONTROL_AVAILABLE_SCENE_MODES,
        TAG_CONTROL_AVAILABLE_VIDEO_STABILIZATION_MODES,
        TAG_CONTROL_AWB_AVAILABLE_MODES,
        TAG_CONTROL_AWB_LOCK_AVAILABLE,
        TAG_CONTROL_MAX_REGIONS,
        TAG_EDGE_AVAILABLE_EDGE_MODES,
        TAG_FLASH_INFO_AVAILABLE,
        TAG_INFO_SUPPORTED_HARDWARE_LEVEL,
        TAG_JPEG_AVAILABLE_THUMBNAIL_SIZES,
        TAG_JPEG_MAX_SIZE,
        TAG_LENS_FACING,
        TAG_LENS_INFO_AVAILABLE_APERTURES,
        TAG_LENS_INFO_AVAILABLE_FOCAL_LENGTHS,
        TAG_LENS_INFO_AVAILABLE_OPTICAL_STABILIZATION,
        TAG_LENS_INFO_FOCUS_DISTANCE_CALIBRATION,
        TAG_LENS_INFO_HYPERFOCAL_DISTANCE,
        TAG_LENS_INFO_MINIMUM_FOCUS_DISTANCE,
        TAG_NOISE_REDUCTION_AVAILABLE_NOISE_REDUCTION_MODES,
        TAG_REQUEST_AVAILABLE_CAPABILITIES,
        TAG_REQUEST_MAX_NUM_OUTPUT_STREAMS,
        TAG_REQUEST_PARTIAL_RESULT_COUNT,
        TAG_REQUEST_PIPELINE_MAX_DEPTH,
        TAG_SCALER_AVAILABLE_MAX_DIGITAL_ZOOM,
        TAG_SCALER_AVAILABLE_MIN_FRAME_DURATIONS,
        TAG_SCALER_AVAILABLE_STALL_DURATIONS,
        TAG_SCALER_AVAILABLE_STREAM_CONFIGURATIONS,
        TAG_SCALER_CROPPING_TYPE,
        TAG_SENSOR_AVAILABLE_TEST_PATTERN_MODES,
        TAG_SENSOR_INFO_ACTIVE_ARRAY_SIZE,
        TAG_SENSOR_INFO_EXPOSURE_TIME_RANGE,
        TAG_SENSOR_INFO_MAX_FRAME_DURATION,
        TAG_SENSOR_INFO_PHYSICAL_SIZE,
        TAG_SENSOR_INFO_PIXEL_ARRAY_SIZE,
        TAG_SENSOR_INFO_SENSITIVITY_RANGE,
        TAG_SENSOR_INFO_TIMESTAMP_SOURCE,
        TAG_SENSOR_MAX_ANALOG_SENSITIVITY,
        TAG_SENSOR_ORIENTATION,
        TAG_STATISTICS_INFO_AVAILABLE_FACE_DETECT_MODES,
        TAG_STATISTICS_INFO_MAX_FACE_COUNT,
        TAG_SYNC_MAX_LATENCY,
    };
    add_tag(m, TAG_REQUEST_AVAILABLE_CHARACTERISTICS_KEYS, char_keys, sizeof(char_keys) / sizeof(int32_t));

    g_api.sort(m);
    return m;
}

static camera_metadata_t* build_default_request_meta(int type) {
    camera_metadata_t* m = g_api.allocate(48, 2048);
    if (!m) return nullptr;

    uint8_t intent = 1; // PREVIEW
    if (type == 2) intent = 2; // STILL_CAPTURE
    else if (type == 3) intent = 3; // VIDEO_RECORD
    else if (type == 4) intent = 4; // VIDEO_SNAPSHOT
    else if (type == 5) intent = 5; // ZERO_SHUTTER_LAG
    else if (type == 6) intent = 6; // MANUAL

    const uint8_t zero = 0, one = 1, ab_auto = 3;
    const int32_t izero = 0;
    const int32_t fps[2] = {15, 30};
    const int32_t crop[4] = {0, 0, kVcamWidth, kVcamHeight};
    const uint8_t jpeg_q = 90;
    const int32_t thumb_sz[2] = {0, 0};
    const float aperture = 2.0f, focal = 3.5f;

    add_tag(m, TAG_COLOR_CORRECTION_ABERRATION_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_AE_ANTIBANDING_MODE, &ab_auto, 1);
    add_tag(m, TAG_CONTROL_AE_EXPOSURE_COMPENSATION, &izero, 1);
    add_tag(m, TAG_CONTROL_AE_LOCK, &zero, 1);
    add_tag(m, TAG_CONTROL_AE_MODE, &one, 1);
    add_tag(m, TAG_CONTROL_AE_TARGET_FPS_RANGE, fps, 2);
    add_tag(m, TAG_CONTROL_AF_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_AF_TRIGGER, &zero, 1);
    add_tag(m, TAG_CONTROL_AWB_LOCK, &zero, 1);
    add_tag(m, TAG_CONTROL_AWB_MODE, &one, 1);
    add_tag(m, TAG_CONTROL_CAPTURE_INTENT, &intent, 1);
    add_tag(m, TAG_CONTROL_EFFECT_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_MODE, &one, 1);
    add_tag(m, TAG_CONTROL_SCENE_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_VIDEO_STABILIZATION_MODE, &zero, 1);
    add_tag(m, TAG_FLASH_MODE, &zero, 1);
    add_tag(m, TAG_JPEG_ORIENTATION, &izero, 1);
    add_tag(m, TAG_JPEG_QUALITY, &jpeg_q, 1);
    add_tag(m, TAG_JPEG_THUMBNAIL_QUALITY, &jpeg_q, 1);
    add_tag(m, TAG_JPEG_THUMBNAIL_SIZE, thumb_sz, 2);
    add_tag(m, TAG_LENS_APERTURE, &aperture, 1);
    add_tag(m, TAG_LENS_FOCAL_LENGTH, &focal, 1);
    add_tag(m, TAG_LENS_OPTICAL_STABILIZATION_MODE, &zero, 1);
    add_tag(m, TAG_NOISE_REDUCTION_MODE, &zero, 1);
    add_tag(m, TAG_SCALER_CROP_REGION, crop, 4);
    add_tag(m, TAG_STATISTICS_FACE_DETECT_MODE, &zero, 1);

    g_api.sort(m);
    return m;
}

static camera_metadata_t* build_result_meta(int64_t timestamp_ns) {
    camera_metadata_t* m = g_api.allocate(48, 2048);
    if (!m) return nullptr;

    const uint8_t zero = 0, one = 1, ab_auto = 3, ae_conv = 2, awb_conv = 2, pipe_d = 1;
    const int32_t izero = 0, iso = 200;
    const int32_t fps[2] = {30, 30};
    const int32_t crop[4] = {0, 0, kVcamWidth, kVcamHeight};
    const uint8_t jpeg_q = 90;
    const int32_t thumb_sz[2] = {0, 0};
    const float aperture = 2.0f, focal = 3.5f;
    const int64_t exp_ns = 16666666LL;

    add_tag(m, TAG_COLOR_CORRECTION_ABERRATION_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_AE_ANTIBANDING_MODE, &ab_auto, 1);
    add_tag(m, TAG_CONTROL_AE_EXPOSURE_COMPENSATION, &izero, 1);
    add_tag(m, TAG_CONTROL_AE_LOCK, &zero, 1);
    add_tag(m, TAG_CONTROL_AE_MODE, &one, 1);
    add_tag(m, TAG_CONTROL_AE_STATE, &ae_conv, 1);
    add_tag(m, TAG_CONTROL_AE_TARGET_FPS_RANGE, fps, 2);
    add_tag(m, TAG_CONTROL_AF_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_AF_STATE, &zero, 1);
    add_tag(m, TAG_CONTROL_AWB_LOCK, &zero, 1);
    add_tag(m, TAG_CONTROL_AWB_MODE, &one, 1);
    add_tag(m, TAG_CONTROL_AWB_STATE, &awb_conv, 1);
    add_tag(m, TAG_CONTROL_CAPTURE_INTENT, &one, 1);
    add_tag(m, TAG_CONTROL_EFFECT_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_MODE, &one, 1);
    add_tag(m, TAG_CONTROL_SCENE_MODE, &zero, 1);
    add_tag(m, TAG_CONTROL_VIDEO_STABILIZATION_MODE, &zero, 1);
    add_tag(m, TAG_FLASH_MODE, &zero, 1);
    add_tag(m, TAG_FLASH_STATE, &zero, 1);
    add_tag(m, TAG_JPEG_ORIENTATION, &izero, 1);
    add_tag(m, TAG_JPEG_QUALITY, &jpeg_q, 1);
    add_tag(m, TAG_JPEG_THUMBNAIL_QUALITY, &jpeg_q, 1);
    add_tag(m, TAG_JPEG_THUMBNAIL_SIZE, thumb_sz, 2);
    add_tag(m, TAG_LENS_APERTURE, &aperture, 1);
    add_tag(m, TAG_LENS_FOCAL_LENGTH, &focal, 1);
    add_tag(m, TAG_LENS_OPTICAL_STABILIZATION_MODE, &zero, 1);
    add_tag(m, TAG_NOISE_REDUCTION_MODE, &zero, 1);
    add_tag(m, TAG_REQUEST_PIPELINE_DEPTH, &pipe_d, 1);
    add_tag(m, TAG_SCALER_CROP_REGION, crop, 4);
    add_tag(m, TAG_SENSOR_EXPOSURE_TIME, &exp_ns, 1);
    add_tag(m, TAG_SENSOR_FRAME_DURATION, &kMinFrameDurationNs, 1);
    add_tag(m, TAG_SENSOR_SENSITIVITY, &iso, 1);
    add_tag(m, TAG_SENSOR_TIMESTAMP, &timestamp_ns, 1);
    add_tag(m, TAG_STATISTICS_FACE_DETECT_MODE, &zero, 1);

    g_api.sort(m);
    return m;
}

struct PendingReq {
    uint32_t frame_number = 0;
    std::vector<camera3_stream_buffer_t> out_bufs;
};

struct VcamDeviceCtx {
    camera3_device_t dev{};
    const camera3_callback_ops_t* cb = nullptr;
    camera_metadata_t* templates[7]{};

    std::mutex q_mu;
    std::condition_variable q_cv;
    std::condition_variable flush_cv;
    std::deque<PendingReq> queue;
    bool flushing = false;
    bool in_flight = false;
    std::atomic<bool> quit{false};
    std::thread worker;

    int shm_fd = -1;
    VcamShm* shm = nullptr;
    bool counted_client = false;

    void try_map_shm() {
        if (shm) return;
        int fd = open(kVcamShmPath, O_RDWR | O_CLOEXEC);
        if (fd < 0) return;
        struct stat st{};
        if (fstat(fd, &st) != 0 || static_cast<size_t>(st.st_size) < sizeof(VcamShm)) {
            close(fd);
            return;
        }
        void* p = mmap(nullptr, sizeof(VcamShm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            close(fd);
            return;
        }
        auto* candidate = static_cast<VcamShm*>(p);
        if (candidate->magic != kVcamShmMagic || candidate->version != kVcamShmVersion) {
            munmap(p, sizeof(VcamShm));
            close(fd);
            return;
        }
        shm_fd = fd;
        shm = candidate;
        shm->active_clients.fetch_add(1, std::memory_order_acq_rel);
        shm->last_client_mono_ns.store(now_mono_ns(), std::memory_order_release);
        counted_client = true;
        VLOGI("Mapped %s (active_clients=%d)", kVcamShmPath, shm->active_clients.load(std::memory_order_acquire));
    }

    void unmap_shm() {
        if (shm) {
            if (counted_client) {
                shm->active_clients.fetch_sub(1, std::memory_order_acq_rel);
                counted_client = false;
            }
            munmap(shm, sizeof(VcamShm));
            shm = nullptr;
        }
        if (shm_fd >= 0) {
            close(shm_fd);
            shm_fd = -1;
        }
    }
};

static bool wait_acquire_fence(int fence_fd, int timeout_ms) {
    if (fence_fd < 0) return true;
    int64_t deadline_ns = now_mono_ns() + static_cast<int64_t>(timeout_ms) * 1000000LL;
    for (;;) {
        int64_t rem_ms = (deadline_ns - now_mono_ns()) / 1000000LL;
        if (rem_ms <= 0) return false;
        struct pollfd pf{fence_fd, POLLIN, 0};
        int pr = poll(&pf, 1, static_cast<int>(rem_ms));
        if (pr > 0) {
            return (pf.revents & POLLIN) != 0 && (pf.revents & (POLLERR | POLLNVAL)) == 0;
        }
        if (pr == 0) return false;
        if (errno != EINTR) return false;
    }
}

static bool fill_stream_buffer(camera3_stream_buffer_t& sb,
                               const uint8_t* frame_nv21, bool src_is_nv12,
                               std::vector<uint8_t>& jpeg_scratch) {
    if (!sb.stream || !sb.buffer || !(*sb.buffer)) {
        sb.release_fence = sb.acquire_fence;
        sb.acquire_fence = -1;
        return false;
    }
    if (sb.acquire_fence >= 0) {
        if (!wait_acquire_fence(sb.acquire_fence, 200)) {
            VLOGW("acquire_fence wait failed/timed out on fmt=0x%x; returning fence unconsumed", sb.stream->format);
            sb.release_fence = sb.acquire_fence;
            sb.acquire_fence = -1;
            return false;
        }
        close(sb.acquire_fence);
        sb.acquire_fence = -1;
    }
    sb.release_fence = -1;

    const int fmt = sb.stream->format;
    const uint32_t w = sb.stream->width;
    const uint32_t h = sb.stream->height;

    size_t blob_cap = 0;
    AHardwareBuffer_Desc desc{};
    desc.layers = 1;
    desc.usage = AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN;
    if (fmt == kHalPixelFormatBlob) {
        blob_cap = compute_aosp_jpeg_blob_size(
            w, h, static_cast<uint32_t>(kVcamWidth), static_cast<uint32_t>(kVcamHeight),
            static_cast<size_t>(kJpegMaxSize));
        // Fail-closed validation against the underlying DMA-BUF / ION fd size so an out-of-bounds
        // trailer write is impossible even if the backing fd is missing or smaller than expected.
        const native_handle_t* nh = *sb.buffer;
        if (!nh || nh->numFds < 1 || nh->data[0] < 0) {
            VLOGE("BLOB native_handle missing backing fd for %ux%u; aborting write", w, h);
            return false;
        }
        size_t backing_sz = 0;
        struct stat st{};
        if (fstat(nh->data[0], &st) == 0 && st.st_size > 0) {
            backing_sz = static_cast<size_t>(st.st_size);
        } else {
            off_t cur = lseek(nh->data[0], 0, SEEK_CUR);
            off_t end = (cur >= 0) ? lseek(nh->data[0], 0, SEEK_END) : -1;
            if (cur >= 0) (void)lseek(nh->data[0], cur, SEEK_SET);
            if (end > 0) backing_sz = static_cast<size_t>(end);
        }
        if (backing_sz == 0) {
            VLOGE("BLOB backing fd size unavailable (fstat/lseek failed) for %ux%u; aborting write", w, h);
            return false;
        }
        if (blob_cap > backing_sz) {
            VLOGE("BLOB expected_cap=%zu exceeds dmabuf size=%zu for %ux%u; aborting write",
                  blob_cap, backing_sz, w, h);
            return false;
        }
        desc.width = static_cast<uint32_t>(blob_cap);
        desc.stride = desc.width;
        desc.height = 1;
        desc.format = AHARDWAREBUFFER_FORMAT_BLOB;
    } else {
        desc.width = w;
        desc.height = h;
        desc.format = static_cast<uint32_t>(fmt);
    }

    AHardwareBuffer* ahb = nullptr;
    if (g_api.AHB_createFromHandle(&desc, *sb.buffer, kAhbCreateFromHandleClone, &ahb) != 0 || !ahb) {
        // Retry IMPLEMENTATION_DEFINED as Y8Cb8Cr8_420 if HAL rejected raw 0x22.
        if (fmt == kHalPixelFormatImplDef) {
            desc.format = AHARDWAREBUFFER_FORMAT_Y8Cb8Cr8_420;
            if (g_api.AHB_createFromHandle(&desc, *sb.buffer, kAhbCreateFromHandleClone, &ahb) != 0 || !ahb) {
                VLOGE("AHB_createFromHandle failed for fmt=0x%x %ux%u", fmt, w, h);
                return false;
            }
        } else {
            VLOGE("AHB_createFromHandle failed for fmt=0x%x %ux%u", fmt, w, h);
            return false;
        }
    }

    bool ok = false;
    if (fmt == kHalPixelFormatBlob) {
        void* vaddr = nullptr;
        if (g_api.AHB_lock(ahb, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &vaddr) == 0 && vaddr) {
            if (aosp_jpeg::encode_nv21_to_jpeg(frame_nv21, kVcamWidth, kVcamHeight, src_is_nv12,
                                               static_cast<int>(w), static_cast<int>(h), 88, jpeg_scratch)) {
                ok = write_jpeg_blob_trailer(static_cast<uint8_t*>(vaddr), blob_cap,
                                             jpeg_scratch.data(), jpeg_scratch.size());
                VLOGI("Captured JPEG %ux%u -> %zu/%zu bytes (ok=%d)",
                      w, h, jpeg_scratch.size(), blob_cap, ok ? 1 : 0);
            }
            (void)g_api.AHB_unlock(ahb, nullptr);
        }
    } else {
        AHardwareBuffer_Planes planes{};
        if (g_api.AHB_lockPlanes(ahb, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &planes) == 0 &&
            planes.planeCount >= 3 && planes.planes[0].data && planes.planes[1].data && planes.planes[2].data) {
            scale_yuv420_sp_to_planes(
                frame_nv21, kVcamWidth, kVcamHeight, src_is_nv12,
                static_cast<uint8_t*>(planes.planes[0].data), static_cast<int>(planes.planes[0].rowStride),
                static_cast<uint8_t*>(planes.planes[1].data), static_cast<int>(planes.planes[1].rowStride),
                static_cast<int>(planes.planes[1].pixelStride),
                static_cast<uint8_t*>(planes.planes[2].data), static_cast<int>(planes.planes[2].rowStride),
                static_cast<int>(planes.planes[2].pixelStride),
                static_cast<int>(w), static_cast<int>(h));
            (void)g_api.AHB_unlock(ahb, nullptr);
            ok = true;
        } else {
            // Fallback for RGBA_8888 or single-plane lock.
            void* vaddr = nullptr;
            if (g_api.AHB_lock(ahb, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &vaddr) == 0 && vaddr) {
                AHardwareBuffer_Desc real_d{};
                g_api.AHB_describe(ahb, &real_d);
                if (real_d.format == AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM || fmt == kHalPixelFormatRgba8888) {
                    std::vector<uint8_t> rgb_row(w * 3U);
                    for (uint32_t dy = 0; dy < h; ++dy) {
                        yuv420_sp_row_to_rgb24(frame_nv21, kVcamWidth, kVcamHeight, src_is_nv12,
                                               static_cast<int>(w), static_cast<int>(h), static_cast<int>(dy),
                                               rgb_row.data());
                        uint32_t* dr = static_cast<uint32_t*>(vaddr) + static_cast<size_t>(dy) * static_cast<size_t>(real_d.stride);
                        for (uint32_t dx = 0; dx < w; ++dx) {
                            dr[dx] = 0xFF000000U |
                                     (static_cast<uint32_t>(rgb_row[dx * 3 + 2]) << 16) |
                                     (static_cast<uint32_t>(rgb_row[dx * 3 + 1]) << 8) |
                                     static_cast<uint32_t>(rgb_row[dx * 3 + 0]);
                        }
                    }
                    ok = true;
                } else {
                    int stride = (real_d.stride >= w) ? static_cast<int>(real_d.stride) : static_cast<int>(w);
                    uint8_t* base = static_cast<uint8_t*>(vaddr);
                    uint8_t* uv = base + static_cast<size_t>(stride) * static_cast<size_t>(h);
                    scale_yuv420_sp_to_planes(
                        frame_nv21, kVcamWidth, kVcamHeight, src_is_nv12,
                        base, stride,
                        uv + 1, stride, 2,
                        uv + 0, stride, 2,
                        static_cast<int>(w), static_cast<int>(h));
                    ok = true;
                }
                (void)g_api.AHB_unlock(ahb, nullptr);
            }
        }
    }

    g_api.AHB_release(ahb);
    return ok;
}

static void vcam_worker_loop(VcamDeviceCtx* ctx) {
    // last_good_buf holds only complete, sequence-verified frames (or clean neutral dark-gray before
    // first live frame); staging_buf absorbs sequence retries so failed reads can never corrupt last_good_buf.
    std::vector<uint8_t> last_good_buf(kVcamNv21Bytes, 0);
    std::vector<uint8_t> staging_buf(kVcamNv21Bytes, 0);
    std::memset(last_good_buf.data(), 36, kVcamYBytes);
    std::memset(last_good_buf.data() + kVcamYBytes, 128, kVcamUVBytes);
    bool last_good_is_nv12 = false;
    std::vector<uint8_t> jpeg_scratch;
    int64_t last_cap_ns = 0;
    int64_t last_ts_ns = 0;
    int64_t last_good_frame_ns = 0;

    while (true) {
        PendingReq req;
        bool do_flush_err = false;
        {
            std::unique_lock<std::mutex> lk(ctx->q_mu);
            ctx->q_cv.wait(lk, [&]() {
                return ctx->quit.load(std::memory_order_acquire) || !ctx->queue.empty();
            });
            if (ctx->queue.empty()) {
                if (ctx->quit.load(std::memory_order_acquire)) break;
                continue;
            }
            req = std::move(ctx->queue.front());
            ctx->queue.pop_front();
            do_flush_err = ctx->flushing;
            ctx->in_flight = true;
        }

        if (!do_flush_err) {
            int64_t now_m = now_mono_ns();
            if (last_cap_ns > 0 && (now_m - last_cap_ns) < kMinFrameDurationNs) {
                int64_t wait_us = (kMinFrameDurationNs - (now_m - last_cap_ns)) / 1000LL;
                if (wait_us > 0 && wait_us <= 35000LL) usleep(static_cast<useconds_t>(wait_us));
            }
            last_cap_ns = now_mono_ns();

            ctx->try_map_shm();
            if (ctx->shm) {
                ctx->shm->last_client_mono_ns.store(last_cap_ns, std::memory_order_release);
                bool staging_is_nv12 = false;
                int64_t source_ns = 0;
                if (vcam_read_latest_frame(ctx->shm, staging_buf.data(), &source_ns, nullptr, nullptr, &staging_is_nv12)) {
                    last_good_buf.swap(staging_buf);
                    last_good_is_nv12 = staging_is_nv12;
                    last_good_frame_ns = source_ns;
                }
            }

            // An old SHM frame must not be re-stamped indefinitely as successful live capture.
            do_flush_err = !vcam_frame_is_fresh(last_good_frame_ns, now_mono_ns());
        }

        if (do_flush_err) {
            // HAL3 contract (camera3.h): unconsumed acquire_fence MUST be returned as release_fence.
            for (auto& sb : req.out_bufs) {
                sb.release_fence = sb.acquire_fence;
                sb.acquire_fence = -1;
                sb.status = kCamera3BufferStatusErr;
            }
            if (ctx->cb && ctx->cb->notify) {
                camera3_notify_msg_t msg{};
                msg.type = kCamera3MsgError;
                msg.message.error.frame_number = req.frame_number;
                msg.message.error.error_code = 2; // CAMERA3_MSG_ERROR_REQUEST
                ctx->cb->notify(ctx->cb, &msg);
            }
            if (ctx->cb && ctx->cb->process_capture_result) {
                camera3_capture_result_t res{};
                res.frame_number = req.frame_number;
                res.num_output_buffers = static_cast<uint32_t>(req.out_bufs.size());
                res.output_buffers = req.out_bufs.data();
                ctx->cb->process_capture_result(ctx->cb, &res);
            }
        } else {
            int64_t ts_ns = now_mono_ns();
            if (ts_ns <= last_ts_ns) ts_ns = last_ts_ns + 1000LL;
            last_ts_ns = ts_ns;

            for (auto& sb : req.out_bufs) {
                bool ok = fill_stream_buffer(sb, last_good_buf.data(), last_good_is_nv12, jpeg_scratch);
                sb.status = ok ? kCamera3BufferStatusOk : kCamera3BufferStatusErr;
            }
            if (req.frame_number == 0 || (req.frame_number % 150U) == 0U) {
                VLOGI("Delivered frame #%u (buffers=%zu nv12=%d shm=%s)",
                      req.frame_number, req.out_bufs.size(), last_good_is_nv12 ? 1 : 0,
                      ctx->shm ? "mapped" : "none");
            }

            if (ctx->cb && ctx->cb->notify) {
                camera3_notify_msg_t msg{};
                msg.type = kCamera3MsgShutter;
                msg.message.shutter.frame_number = req.frame_number;
                msg.message.shutter.timestamp = static_cast<uint64_t>(ts_ns);
                ctx->cb->notify(ctx->cb, &msg);
            }
            camera_metadata_t* rmeta = build_result_meta(ts_ns);
            if (ctx->cb && ctx->cb->process_capture_result) {
                camera3_capture_result_t res{};
                res.frame_number = req.frame_number;
                res.result = rmeta;
                res.num_output_buffers = static_cast<uint32_t>(req.out_bufs.size());
                res.output_buffers = req.out_bufs.data();
                res.partial_result = 1;
                ctx->cb->process_capture_result(ctx->cb, &res);
            }
            if (rmeta) g_api.free_meta(rmeta);
        }

        {
            std::lock_guard<std::mutex> lk(ctx->q_mu);
            ctx->in_flight = false;
            if (ctx->queue.empty()) ctx->flush_cv.notify_all();
        }
    }
}

// ---------- camera3_device_ops_t callbacks ----------

static int cam3_initialize(const camera3_device_t* dev, const camera3_callback_ops_t* callback_ops) {
    if (!dev || !dev->priv || !callback_ops) return -EINVAL;
    auto* ctx = static_cast<VcamDeviceCtx*>(dev->priv);
    ctx->cb = callback_ops;
    return 0;
}

static int cam3_configure_streams(const camera3_device_t* dev, camera3_stream_configuration_t* stream_list) {
    if (!dev || !dev->priv || !stream_list || stream_list->num_streams == 0 || !stream_list->streams) {
        return -EINVAL;
    }
    for (uint32_t i = 0; i < stream_list->num_streams; ++i) {
        camera3_stream_t* s = stream_list->streams[i];
        if (!s || s->stream_type != kCamera3StreamOutput) return -EINVAL;
        // Qualcomm .965 qdgralloc rejects raw IMPLEMENTATION_DEFINED (0x22) with SW_WRITE_OFTEN;
        // override to YCbCr_420_888 (0x23) so SurfaceTexture allocates CPU-writable GPU-sampled YUV.
        if (s->format == kHalPixelFormatImplDef) {
            s->format = kHalPixelFormatYCbCr420_888;
        }
        s->max_buffers = 4;
        s->usage |= kGrallocUsageSwWriteOften;
        VLOGI("configure_streams[%u]: %ux%u fmt=0x%x usage=0x%x", i, s->width, s->height, s->format, s->usage);
    }
    return 0;
}

static const camera_metadata_t* cam3_construct_default_request_settings(const camera3_device_t* dev, int type) {
    if (!dev || !dev->priv || type < 1 || type > 6) return nullptr;
    auto* ctx = static_cast<VcamDeviceCtx*>(dev->priv);
    if (!ctx->templates[type]) {
        ctx->templates[type] = build_default_request_meta(type);
    }
    return ctx->templates[type];
}

static int cam3_process_capture_request(const camera3_device_t* dev, camera3_capture_request_t* request) {
    if (!dev || !dev->priv || !request || request->num_output_buffers == 0 || !request->output_buffers) {
        return -EINVAL;
    }
    auto* ctx = static_cast<VcamDeviceCtx*>(dev->priv);
    PendingReq pr;
    pr.frame_number = request->frame_number;
    pr.out_bufs.assign(request->output_buffers, request->output_buffers + request->num_output_buffers);
    {
        std::lock_guard<std::mutex> lk(ctx->q_mu);
        ctx->queue.push_back(std::move(pr));
    }
    ctx->q_cv.notify_one();
    return 0;
}

static void cam3_dump(const camera3_device_t*, int) {}

static int cam3_flush(const camera3_device_t* dev) {
    if (!dev || !dev->priv) return -EINVAL;
    auto* ctx = static_cast<VcamDeviceCtx*>(dev->priv);
    std::unique_lock<std::mutex> lk(ctx->q_mu);
    ctx->flushing = true;
    ctx->q_cv.notify_all();
    ctx->flush_cv.wait(lk, [&]() { return ctx->queue.empty() && !ctx->in_flight; });
    ctx->flushing = false;
    return 0;
}

static int cam3_close(hw_device_t* device) {
    if (!device) return -EINVAL;
    auto* dev = reinterpret_cast<camera3_device_t*>(device);
    auto* ctx = static_cast<VcamDeviceCtx*>(dev->priv);
    if (!ctx) return 0;
    VLOGI("Closing virtual IMX471 Camera2 device 0");
    {
        std::lock_guard<std::mutex> lk(ctx->q_mu);
        ctx->flushing = true;
        ctx->quit.store(true, std::memory_order_release);
    }
    ctx->q_cv.notify_all();
    if (ctx->worker.joinable()) ctx->worker.join();
    ctx->unmap_shm();
    for (int i = 0; i < 7; ++i) {
        if (ctx->templates[i]) g_api.free_meta(ctx->templates[i]);
    }
    delete ctx;
    return 0;
}

static camera3_device_ops_t g_cam3_ops = {
    cam3_initialize,
    cam3_configure_streams,
    nullptr, // register_stream_buffers
    cam3_construct_default_request_settings,
    cam3_process_capture_request,
    nullptr, // get_metadata_vendor_tag_ops
    cam3_dump,
    cam3_flush,
    {nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr},
};

// ---------- camera_module_t callbacks ----------

static int cam_mod_open(const hw_module_t* module, const char* id, hw_device_t** device) {
    if (!module || !id || !device || strcmp(id, "0") != 0) return -EINVAL;
    VLOGI("Opening virtual IMX471 Camera2 device id=%s", id);
    auto* ctx = new VcamDeviceCtx();
    ctx->dev.common.tag = kHardwareDeviceTag;
    ctx->dev.common.version = kCameraDeviceApiV3_2;
    ctx->dev.common.module = const_cast<hw_module_t*>(module);
    ctx->dev.common.close = cam3_close;
    ctx->dev.ops = &g_cam3_ops;
    ctx->dev.priv = ctx;
    ctx->try_map_shm();
    ctx->worker = std::thread(vcam_worker_loop, ctx);
    *device = &ctx->dev.common;
    return 0;
}

static int cam_mod_get_number_of_cameras(void) {
    return 1;
}

static int cam_mod_get_camera_info(int camera_id, camera_info_t* info) {
    if (camera_id != 0 || !info) return -EINVAL;
    {
        std::lock_guard<std::mutex> lk(g_static_mu);
        if (!g_static_meta) g_static_meta = build_static_characteristics();
    }
    if (!g_static_meta) return -ENOMEM;
    std::memset(info, 0, sizeof(*info));
    info->facing = kCameraFacingBack;
    info->orientation = 0;
    info->device_version = kCameraDeviceApiV3_2;
    info->static_camera_characteristics = g_static_meta;
    info->resource_cost = 100;
    info->conflicting_devices = nullptr;
    info->conflicting_devices_length = 0;
    return 0;
}

static int cam_mod_set_callbacks(const camera_module_callbacks_t*) { return 0; }
static void cam_mod_get_vendor_tag_ops(vendor_tag_ops_t*) {}
static int cam_mod_open_legacy(const hw_module_t*, const char*, uint32_t, hw_device_t**) { return -ENOSYS; }
static int cam_mod_set_torch_mode(const char*, bool) { return -ENOSYS; }
static int cam_mod_init(void) { return 0; }

static hw_module_methods_t g_cam_mod_methods = {
    cam_mod_open,
};

static camera_module_t g_aosp_camera_module = {
    {
        kHardwareModuleTag,
        kCameraModuleApiV2_4,
        0,
        "camera",
        "AOSP Virtual Camera HAL3",
        "AOSP",
        &g_cam_mod_methods,
        nullptr,
        {0},
    },
    cam_mod_get_number_of_cameras,
    cam_mod_get_camera_info,
    cam_mod_set_callbacks,
    cam_mod_get_vendor_tag_ops,
    cam_mod_open_legacy,
    cam_mod_set_torch_mode,
    cam_mod_init,
    nullptr, // get_physical_camera_info
    nullptr, // is_stream_combination_supported
    {nullptr, nullptr, nullptr},
};

} // namespace

// Strong symbol interposition: android.hardware.camera.provider@2.4-legacy.so resolves
// UND hw_get_module directly to this function, avoiding any conflict with Horus's camera.qcom.so.
extern "C" __attribute__((visibility("default")))
int hw_get_module(const char* id, const struct hw_module_t** module) {
    if (id && module && strcmp(id, "camera") == 0) {
        VLOGI("hw_get_module(\"camera\") -> AOSP Virtual Camera HAL3");
        *module = &g_aosp_camera_module.common;
        return 0;
    }
    using fn_t = int (*)(const char*, const struct hw_module_t**);
    static fn_t real_fn = nullptr;
    if (!real_fn) {
        void* h = dlopen("libhardware.so", RTLD_NOW);
        if (h) real_fn = reinterpret_cast<fn_t>(dlsym(h, "hw_get_module"));
    }
    return real_fn ? real_fn(id, module) : -ENOENT;
}

extern "C" __attribute__((visibility("default")))
int hw_get_module_by_class(const char* class_id, const char* inst, const struct hw_module_t** module) {
    if (class_id && module && strcmp(class_id, "camera") == 0 && (!inst || inst[0] == '\0')) {
        *module = &g_aosp_camera_module.common;
        return 0;
    }
    using fn_t = int (*)(const char*, const char*, const struct hw_module_t**);
    static fn_t real_fn = nullptr;
    if (!real_fn) {
        void* h = dlopen("libhardware.so", RTLD_NOW);
        if (h) real_fn = reinterpret_cast<fn_t>(dlsym(h, "hw_get_module_by_class"));
    }
    return real_fn ? real_fn(class_id, inst, module) : -ENOENT;
}

int main() {
    VLOGI("Starting AOSP Virtual Camera Provider (ICameraProvider@2.4/legacy/0)");
    if (!g_api.init()) {
        VLOGE("Failed to initialize camera metadata / nativewindow APIs");
        return 1;
    }
    void* hb = dlopen("libhidlbase.so", RTLD_NOW);
    if (!hb) {
        VLOGE("dlopen(libhidlbase.so) failed: %s", dlerror());
        return 2;
    }
    using fn_cfg = void (*)(size_t, bool);
    using fn_join = void (*)();
    using fn_reg = int32_t (*)(const HidlAbiString&, const HidlAbiString&, const HidlAbiString&);

    auto p_cfg  = reinterpret_cast<fn_cfg>(dlsym(hb, "_ZN7android8hardware22configureRpcThreadpoolEmb"));
    auto p_join = reinterpret_cast<fn_join>(dlsym(hb, "_ZN7android8hardware17joinRpcThreadpoolEv"));
    auto p_reg  = reinterpret_cast<fn_reg>(dlsym(
        hb,
        "_ZN7android8hardware40registerPassthroughServiceImplementationERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_S9_"));
    if (!p_cfg || !p_join || !p_reg) {
        VLOGE("Missing libhidlbase.so symbols (cfg=%p join=%p reg=%p)", (void*)p_cfg, (void*)p_join, (void*)p_reg);
        return 3;
    }

    p_cfg(6, true);
    static const char kIface[] = "android.hardware.camera.provider@2.4::ICameraProvider";
    static const char kInst[]  = "legacy/0";
    HidlAbiString iface_s, expect_s, inst_s;
    iface_s.init_from_cstr(kIface);
    expect_s.init_from_cstr(kIface);
    inst_s.init_from_cstr(kInst);

    int32_t rc = p_reg(iface_s, expect_s, inst_s);
    if (rc != 0) {
        VLOGE("registerPassthroughServiceImplementation(ICameraProvider/legacy/0) failed rc=%d", rc);
        return 4;
    }
    VLOGI("Registered android.hardware.camera.provider@2.4::ICameraProvider/legacy/0 (virtual IMX471)");
    p_join();
    return 0;
}
