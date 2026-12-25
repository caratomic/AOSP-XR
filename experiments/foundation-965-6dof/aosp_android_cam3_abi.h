#pragma once
// Self-contained, ABI-verified Android 11 (VNDK-30) Camera HAL3 + libhardware C structs & tag IDs.
// Every struct size and offset is verified against AOSP hardware/libhardware/include/hardware/{hardware,camera_common,camera3}.h
// on aarch64/x86_64 LP64 and guarded with static_assert below.

#include <cstddef>
#include <cstdint>
#include <cstring>

struct native_handle_t {
    int version;
    int numFds;
    int numInts;
    int data[0];
};
typedef const native_handle_t* buffer_handle_t;
typedef struct camera_metadata camera_metadata_t;

struct hw_module_t;
struct hw_device_t;

struct hw_module_methods_t {
    int (*open)(const struct hw_module_t* module, const char* id, struct hw_device_t** device);
};

struct hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char* id;
    const char* name;
    const char* author;
    struct hw_module_methods_t* methods;
    void* dso;
    uint64_t reserved[32 - 7];
};

struct hw_device_t {
    uint32_t tag;
    uint32_t version;
    struct hw_module_t* module;
    uint64_t reserved[12];
    int (*close)(struct hw_device_t* device);
};

struct camera_info_t {
    int facing;
    int orientation;
    uint32_t device_version;
    const camera_metadata_t* static_camera_characteristics;
    int resource_cost;
    char** conflicting_devices;
    size_t conflicting_devices_length;
};

struct camera_module_callbacks_t {
    void (*camera_device_status_change)(const struct camera_module_callbacks_t*, int camera_id, int new_status);
    void (*torch_mode_status_change)(const struct camera_module_callbacks_t*, const char* camera_id, int new_status);
};

struct vendor_tag_ops_t;
struct camera_stream_combination_t;

struct camera_module_t {
    hw_module_t common;
    int (*get_number_of_cameras)(void);
    int (*get_camera_info)(int camera_id, struct camera_info_t* info);
    int (*set_callbacks)(const camera_module_callbacks_t* callbacks);
    void (*get_vendor_tag_ops)(vendor_tag_ops_t* ops);
    int (*open_legacy)(const struct hw_module_t* module, const char* id, uint32_t halVersion, struct hw_device_t** device);
    int (*set_torch_mode)(const char* camera_id, bool enabled);
    int (*init)(void);
    int (*get_physical_camera_info)(int physical_camera_id, camera_metadata_t** static_metadata);
    int (*is_stream_combination_supported)(int camera_id, const camera_stream_combination_t* streams);
    void* reserved[3];
};

struct camera3_stream_t {
    int stream_type;
    uint32_t width;
    uint32_t height;
    int format;
    uint32_t usage;
    uint32_t max_buffers;
    void* priv;
    int data_space;
    int rotation;
    const char* physical_camera_id;
    void* reserved[6];
};

struct camera3_stream_configuration_t {
    uint32_t num_streams;
    camera3_stream_t** streams;
    uint32_t operation_mode;
    const camera_metadata_t* session_parameters;
};

struct camera3_stream_buffer_t {
    camera3_stream_t* stream;
    buffer_handle_t* buffer;
    int status;
    int acquire_fence;
    int release_fence;
};

struct camera3_capture_request_t {
    uint32_t frame_number;
    const camera_metadata_t* settings;
    camera3_stream_buffer_t* input_buffer;
    uint32_t num_output_buffers;
    const camera3_stream_buffer_t* output_buffers;
    uint32_t num_physcam_settings;
    const char** physcam_id;
    const camera_metadata_t** physcam_settings;
};

struct camera3_physcam_metadata_t {
    const char* physcam_id;
    const camera_metadata_t* metadata;
};

struct camera3_capture_result_t {
    uint32_t frame_number;
    const camera_metadata_t* result;
    uint32_t num_output_buffers;
    const camera3_stream_buffer_t* output_buffers;
    const camera3_stream_buffer_t* input_buffer;
    uint32_t partial_result;
    uint32_t num_physcam_metadata;
    const char** physcam_ids;
    const camera_metadata_t** physcam_metadata;
};

struct camera3_error_msg_t {
    uint32_t frame_number;
    camera3_stream_t* error_stream;
    int error_code;
};

struct camera3_shutter_msg_t {
    uint32_t frame_number;
    uint64_t timestamp;
};

struct camera3_notify_msg_t {
    int type;
    union {
        camera3_error_msg_t error;
        camera3_shutter_msg_t shutter;
        uint8_t generic[32];
    } message;
};

struct camera3_callback_ops_t {
    void (*process_capture_result)(const struct camera3_callback_ops_t*, const camera3_capture_result_t* result);
    void (*notify)(const struct camera3_callback_ops_t*, const camera3_notify_msg_t* msg);
    void* reserved[2];
};

struct camera3_device_t;

struct camera3_device_ops_t {
    int (*initialize)(const struct camera3_device_t*, const camera3_callback_ops_t* callback_ops);
    int (*configure_streams)(const struct camera3_device_t*, camera3_stream_configuration_t* stream_list);
    int (*register_stream_buffers)(const struct camera3_device_t*, const void* buffer_set);
    const camera_metadata_t* (*construct_default_request_settings)(const struct camera3_device_t*, int type);
    int (*process_capture_request)(const struct camera3_device_t*, camera3_capture_request_t* request);
    void (*get_metadata_vendor_tag_ops)(const struct camera3_device_t*, vendor_tag_ops_t* ops);
    void (*dump)(const struct camera3_device_t*, int fd);
    int (*flush)(const struct camera3_device_t*);
    void* reserved[8];
};

struct camera3_device_t {
    hw_device_t common;
    camera3_device_ops_t* ops;
    void* priv;
};

struct camera3_jpeg_blob_t {
    uint16_t jpeg_blob_id;
    uint32_t jpeg_size;
};

// ABI static assertions verified directly against AOSP LP64 headers.
static_assert(sizeof(hw_module_t) == 248, "hw_module_t size mismatch");
static_assert(offsetof(hw_module_t, methods) == 32, "hw_module_t.methods offset mismatch");
static_assert(offsetof(hw_module_t, dso) == 40, "hw_module_t.dso offset mismatch");
static_assert(sizeof(hw_device_t) == 120, "hw_device_t size mismatch");
static_assert(offsetof(hw_device_t, close) == 112, "hw_device_t.close offset mismatch");
static_assert(sizeof(camera_info_t) == 48, "camera_info_t size mismatch");
static_assert(offsetof(camera_info_t, static_camera_characteristics) == 16, "camera_info_t.static offset mismatch");
static_assert(sizeof(camera_module_t) == 344, "camera_module_t size mismatch");
static_assert(offsetof(camera_module_t, get_number_of_cameras) == 248, "camera_module_t offset mismatch");
static_assert(offsetof(camera_module_t, is_stream_combination_supported) == 312, "camera_module_t offset mismatch");
static_assert(sizeof(camera3_device_t) == 136, "camera3_device_t size mismatch");
static_assert(offsetof(camera3_device_t, ops) == 120, "camera3_device_t.ops offset mismatch");
static_assert(sizeof(camera3_device_ops_t) == 128, "camera3_device_ops_t size mismatch");
static_assert(offsetof(camera3_device_ops_t, process_capture_request) == 32, "camera3_device_ops_t offset mismatch");
static_assert(offsetof(camera3_device_ops_t, flush) == 56, "camera3_device_ops_t.flush offset mismatch");
static_assert(sizeof(camera3_callback_ops_t) == 32, "camera3_callback_ops_t size mismatch");
static_assert(sizeof(camera3_stream_t) == 96, "camera3_stream_t size mismatch");
static_assert(offsetof(camera3_stream_t, data_space) == 32, "camera3_stream_t.data_space offset mismatch");
static_assert(sizeof(camera3_stream_configuration_t) == 32, "camera3_stream_configuration_t size mismatch");
static_assert(sizeof(camera3_stream_buffer_t) == 32, "camera3_stream_buffer_t size mismatch");
static_assert(sizeof(camera3_capture_request_t) == 64, "camera3_capture_request_t size mismatch");
static_assert(sizeof(camera3_capture_result_t) == 64, "camera3_capture_result_t size mismatch");
static_assert(offsetof(camera3_capture_result_t, partial_result) == 40, "camera3_capture_result_t offset mismatch");
static_assert(sizeof(camera3_notify_msg_t) == 40, "camera3_notify_msg_t size mismatch");
static_assert(offsetof(camera3_notify_msg_t, message) == 8, "camera3_notify_msg_t.message offset mismatch");
static_assert(sizeof(camera3_jpeg_blob_t) == 8, "camera3_jpeg_blob_t size mismatch");

// Constants
static constexpr uint32_t kHardwareModuleTag      = 0x48574d54U;
static constexpr uint32_t kHardwareDeviceTag      = 0x48574454U;
static constexpr uint16_t kCameraModuleApiV2_4    = 0x0204U;
static constexpr uint32_t kCameraDeviceApiV3_2    = 0x0302U;
static constexpr int      kCameraFacingBack       = 0;
static constexpr int      kCamera3StreamOutput    = 0;
static constexpr int      kCamera3BufferStatusOk  = 0;
static constexpr int      kCamera3BufferStatusErr = 1;
static constexpr int      kCamera3MsgError        = 1;
static constexpr int      kCamera3MsgShutter      = 2;
static constexpr int      kHalPixelFormatRgba8888 = 0x1;
static constexpr int      kHalPixelFormatYCrCb420Sp = 0x11;
static constexpr int      kHalPixelFormatBlob     = 0x21;
static constexpr int      kHalPixelFormatImplDef  = 0x22;
static constexpr int      kHalPixelFormatYCbCr420_888 = 0x23;
static constexpr uint32_t kGrallocUsageSwWriteOften = 0x00000030U;

// Exact AOSP VNDK-30 libc++ std::string (SSO default-layout, 24 bytes on LP64) for calling
// libhidlbase.so::registerPassthroughServiceImplementation without depending on host STL internals.
struct HidlAbiString {
    union {
        struct {
            uint8_t size_x2; // bit 0 == 0 => short string, length = size_x2 >> 1 (max 22)
            char    data[23];
        } s;
        struct {
            uint64_t cap_or_1; // bit 0 == 1 => long string
            uint64_t size;
            char*    ptr;
        } l;
    };

    void init_from_cstr(const char* cstr) {
        std::memset(this, 0, sizeof(*this));
        size_t n = cstr ? std::strlen(cstr) : 0U;
        if (n <= 22U) {
            s.size_x2 = static_cast<uint8_t>(n << 1);
            if (n > 0U) std::memcpy(s.data, cstr, n);
            s.data[n] = '\0';
        } else {
            // Non-owning view into persistent buffer (caller keeps storage alive through call).
            l.cap_or_1 = ((n + 16U) & ~15ULL) | 1ULL;
            l.size = n;
            l.ptr = const_cast<char*>(cstr);
        }
    }
};
static_assert(sizeof(HidlAbiString) == 24, "HidlAbiString must be 24 bytes (libc++ LP64 ABI)");

// Verified AOSP camera_metadata_tags.h tag IDs
enum : uint32_t {
    TAG_COLOR_CORRECTION_ABERRATION_MODE              = 0x000003,
    TAG_COLOR_CORRECTION_AVAILABLE_ABERRATION_MODES   = 0x000004,
    TAG_CONTROL_AE_ANTIBANDING_MODE                   = 0x010000,
    TAG_CONTROL_AE_EXPOSURE_COMPENSATION              = 0x010001,
    TAG_CONTROL_AE_LOCK                               = 0x010002,
    TAG_CONTROL_AE_MODE                               = 0x010003,
    TAG_CONTROL_AE_TARGET_FPS_RANGE                   = 0x010005,
    TAG_CONTROL_AF_MODE                               = 0x010007,
    TAG_CONTROL_AF_TRIGGER                            = 0x010009,
    TAG_CONTROL_AWB_LOCK                              = 0x01000a,
    TAG_CONTROL_AWB_MODE                              = 0x01000b,
    TAG_CONTROL_CAPTURE_INTENT                        = 0x01000d,
    TAG_CONTROL_EFFECT_MODE                           = 0x01000e,
    TAG_CONTROL_MODE                                  = 0x01000f,
    TAG_CONTROL_SCENE_MODE                            = 0x010010,
    TAG_CONTROL_VIDEO_STABILIZATION_MODE              = 0x010011,
    TAG_CONTROL_AE_AVAILABLE_ANTIBANDING_MODES        = 0x010012,
    TAG_CONTROL_AE_AVAILABLE_MODES                    = 0x010013,
    TAG_CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES        = 0x010014,
    TAG_CONTROL_AE_COMPENSATION_RANGE                 = 0x010015,
    TAG_CONTROL_AE_COMPENSATION_STEP                  = 0x010016,
    TAG_CONTROL_AF_AVAILABLE_MODES                    = 0x010017,
    TAG_CONTROL_AVAILABLE_EFFECTS                     = 0x010018,
    TAG_CONTROL_AVAILABLE_SCENE_MODES                 = 0x010019,
    TAG_CONTROL_AVAILABLE_VIDEO_STABILIZATION_MODES   = 0x01001a,
    TAG_CONTROL_AWB_AVAILABLE_MODES                   = 0x01001b,
    TAG_CONTROL_MAX_REGIONS                           = 0x01001c,
    TAG_CONTROL_AE_STATE                              = 0x01001f,
    TAG_CONTROL_AF_STATE                              = 0x010020,
    TAG_CONTROL_AWB_STATE                             = 0x010022,
    TAG_CONTROL_AE_LOCK_AVAILABLE                     = 0x010024,
    TAG_CONTROL_AWB_LOCK_AVAILABLE                    = 0x010025,
    TAG_CONTROL_AVAILABLE_MODES                       = 0x010026,
    TAG_EDGE_MODE                                     = 0x030000,
    TAG_EDGE_AVAILABLE_EDGE_MODES                     = 0x030002,
    TAG_FLASH_MODE                                    = 0x040002,
    TAG_FLASH_STATE                                   = 0x040005,
    TAG_FLASH_INFO_AVAILABLE                          = 0x050000,
    TAG_JPEG_ORIENTATION                              = 0x070003,
    TAG_JPEG_QUALITY                                  = 0x070004,
    TAG_JPEG_THUMBNAIL_QUALITY                        = 0x070005,
    TAG_JPEG_THUMBNAIL_SIZE                           = 0x070006,
    TAG_JPEG_AVAILABLE_THUMBNAIL_SIZES                = 0x070007,
    TAG_JPEG_MAX_SIZE                                 = 0x070008,
    TAG_LENS_APERTURE                                 = 0x080000,
    TAG_LENS_FOCAL_LENGTH                             = 0x080002,
    TAG_LENS_OPTICAL_STABILIZATION_MODE               = 0x080004,
    TAG_LENS_FACING                                   = 0x080005,
    TAG_LENS_INFO_AVAILABLE_APERTURES                 = 0x090000,
    TAG_LENS_INFO_AVAILABLE_FOCAL_LENGTHS             = 0x090002,
    TAG_LENS_INFO_AVAILABLE_OPTICAL_STABILIZATION     = 0x090003,
    TAG_LENS_INFO_HYPERFOCAL_DISTANCE                 = 0x090004,
    TAG_LENS_INFO_MINIMUM_FOCUS_DISTANCE              = 0x090005,
    TAG_LENS_INFO_FOCUS_DISTANCE_CALIBRATION          = 0x090007,
    TAG_NOISE_REDUCTION_MODE                          = 0x0a0000,
    TAG_NOISE_REDUCTION_AVAILABLE_NOISE_REDUCTION_MODES = 0x0a0002,
    TAG_REQUEST_MAX_NUM_OUTPUT_STREAMS                = 0x0c0006,
    TAG_REQUEST_PIPELINE_DEPTH                        = 0x0c0009,
    TAG_REQUEST_PIPELINE_MAX_DEPTH                    = 0x0c000a,
    TAG_REQUEST_PARTIAL_RESULT_COUNT                  = 0x0c000b,
    TAG_REQUEST_AVAILABLE_CAPABILITIES                = 0x0c000c,
    TAG_REQUEST_AVAILABLE_REQUEST_KEYS                = 0x0c000d,
    TAG_REQUEST_AVAILABLE_RESULT_KEYS                 = 0x0c000e,
    TAG_REQUEST_AVAILABLE_CHARACTERISTICS_KEYS        = 0x0c000f,
    TAG_SCALER_CROP_REGION                            = 0x0d0000,
    TAG_SCALER_AVAILABLE_MAX_DIGITAL_ZOOM             = 0x0d0004,
    TAG_SCALER_AVAILABLE_STREAM_CONFIGURATIONS        = 0x0d000a,
    TAG_SCALER_AVAILABLE_MIN_FRAME_DURATIONS          = 0x0d000b,
    TAG_SCALER_AVAILABLE_STALL_DURATIONS              = 0x0d000c,
    TAG_SCALER_CROPPING_TYPE                          = 0x0d000d,
    TAG_SENSOR_EXPOSURE_TIME                          = 0x0e0000,
    TAG_SENSOR_FRAME_DURATION                         = 0x0e0001,
    TAG_SENSOR_SENSITIVITY                            = 0x0e0002,
    TAG_SENSOR_MAX_ANALOG_SENSITIVITY                 = 0x0e000d,
    TAG_SENSOR_ORIENTATION                            = 0x0e000e,
    TAG_SENSOR_TIMESTAMP                              = 0x0e0010,
    TAG_SENSOR_AVAILABLE_TEST_PATTERN_MODES           = 0x0e0019,
    TAG_SENSOR_INFO_ACTIVE_ARRAY_SIZE                 = 0x0f0000,
    TAG_SENSOR_INFO_SENSITIVITY_RANGE                 = 0x0f0001,
    TAG_SENSOR_INFO_EXPOSURE_TIME_RANGE               = 0x0f0003,
    TAG_SENSOR_INFO_MAX_FRAME_DURATION                = 0x0f0004,
    TAG_SENSOR_INFO_PHYSICAL_SIZE                     = 0x0f0005,
    TAG_SENSOR_INFO_PIXEL_ARRAY_SIZE                  = 0x0f0006,
    TAG_SENSOR_INFO_TIMESTAMP_SOURCE                  = 0x0f0008,
    TAG_STATISTICS_FACE_DETECT_MODE                   = 0x110000,
    TAG_STATISTICS_INFO_AVAILABLE_FACE_DETECT_MODES   = 0x120000,
    TAG_STATISTICS_INFO_MAX_FACE_COUNT                = 0x120002,
    TAG_INFO_SUPPORTED_HARDWARE_LEVEL                 = 0x150000,
    TAG_SYNC_MAX_LATENCY                              = 0x170001,
};
