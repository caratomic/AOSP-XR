#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <android/log.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "aosp_soft_km3", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "aosp_soft_km3", __VA_ARGS__)

typedef void (*configure_fn)(size_t, int);
typedef void (*join_fn)(void);
typedef void* (*create_km3_fn)(void);
typedef int (*reg_fn)(void*, const void*);

static const struct {
    uint8_t bytes[24];
} __attribute__((aligned(8))) kDefaultStr = {
    { 0x0e, 'd', 'e', 'f', 'a', 'u', 'l', 't', 0 }
};

int main(void) {
    LOGI("starting 100%% pure-software Keymaster@3.0 HAL (zero TEE/QSEECOM)");
    void* h_hidl = dlopen("libhidlbase.so", RTLD_NOW | RTLD_GLOBAL);
    void* h_km3_iface = dlopen("android.hardware.keymaster@3.0.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h_hidl || !h_km3_iface) {
        LOGE("dlopen base libs failed: %s", dlerror());
        return 1;
    }
    configure_fn cfg = (configure_fn)dlsym(h_hidl, "_ZN7android8hardware22configureRpcThreadpoolEmb");
    join_fn join = (join_fn)dlsym(h_hidl, "_ZN7android8hardware17joinRpcThreadpoolEv");
    reg_fn reg_km3 = (reg_fn)dlsym(h_km3_iface, "_ZN7android8hardware9keymaster4V3_016IKeymasterDevice17registerAsServiceERKNSt3__112basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEE");
    if (!cfg || !join || !reg_km3) {
        LOGE("dlsym base syms failed");
        return 2;
    }
    cfg(4, 1);

    /* /vendor/lib64/libqtikeymaster4.so is RO bind-mounted to pure-software libkeymaster3device.so */
    void* h_soft = dlopen("/vendor/lib64/libqtikeymaster4.so", RTLD_NOW);
    if (!h_soft) {
        LOGE("dlopen pure-software libkeymaster3device.so failed: %s", dlerror());
        return 3;
    }
    create_km3_fn create_dev = (create_km3_fn)dlsym(h_soft, "_ZN9keymaster2ng21CreateKeymasterDeviceEv");
    void* dev = create_dev ? create_dev() : NULL;
    if (!dev) {
        LOGE("CreateKeymasterDevice() returned NULL");
        return 4;
    }
    int rc = reg_km3(dev, &kDefaultStr);
    LOGI("pure-software IKeymasterDevice@3.0 registerAsService rc=%d", rc);
    if (rc != 0) {
        return 5;
    }
    join();
    return 0;
}
