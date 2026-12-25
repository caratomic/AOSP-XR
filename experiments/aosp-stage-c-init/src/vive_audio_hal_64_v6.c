/* 64-bit HIDL Audio 6.0 + Audio Effect 6.0 wrapper for .965 (API 30 / VNDK 30) vendor.
 * Replaces .965's 32-bit ELF32 /vendor/bin/hw/android.hardware.audio.service (9,544 B)
 * on 64-bit-only Android 14 system_b by dlopen'ing .965's authentic 64-bit
 * android.hardware.audio@6.0-impl.so and android.hardware.audio.effect@6.0-impl.so.
 */
#include <dlfcn.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <android/log.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "vive_audio_hal64_v6", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "vive_audio_hal64_v6", __VA_ARGS__)

typedef void (*configure_fn)(size_t, int);
typedef void (*join_fn)(void);
typedef void *(*fetch_fn)(const char *);
typedef int (*reg_fn)(void *, const void *);

/* libc++ SSO std::string("default") ABI layout (arm64): len=7 -> byte0 = (7 << 1) = 0x0e */
static const struct {
    uint8_t bytes[24];
} __attribute__((aligned(8))) kDefaultStr = {
    { 0x0e, 'd', 'e', 'f', 'a', 'u', 'l', 't', 0 }
};

int main(void) {
    /* Ignore SIGPIPE so closed dumpsys/IPC pipes never kill audio HAL + audioserver */
    signal(SIGPIPE, SIG_IGN);
    LOGI("starting 64-bit audio@6.0 HAL service (.965 VNDK-30)");

    void *h_hidl = dlopen("libhidlbase.so", RTLD_NOW | RTLD_GLOBAL);
    void *h_aud = dlopen("android.hardware.audio@6.0.so", RTLD_NOW | RTLD_GLOBAL);
    void *h_eff = dlopen("android.hardware.audio.effect@6.0.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h_hidl || !h_aud || !h_eff) {
        LOGE("dlopen base libs failed: %s", dlerror());
        return 1;
    }

    configure_fn cfg = (configure_fn)dlsym(h_hidl, "_ZN7android8hardware22configureRpcThreadpoolEmb");
    join_fn join = (join_fn)dlsym(h_hidl, "_ZN7android8hardware17joinRpcThreadpoolEv");
    reg_fn reg_dev = (reg_fn)dlsym(
        h_aud,
        "_ZN7android8hardware5audio4V6_015IDevicesFactory17registerAsServiceERKNSt3__112basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEE");
    reg_fn reg_eff = (reg_fn)dlsym(
        h_eff,
        "_ZN7android8hardware5audio6effect4V6_015IEffectsFactory17registerAsServiceERKNSt3__112basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEE");
    if (!cfg || !join || !reg_dev || !reg_eff) {
        LOGE("dlsym base syms failed");
        return 2;
    }
    cfg(16, 1);

    void *h_dimpl = dlopen("/vendor/lib64/hw/android.hardware.audio@6.0-impl.so", RTLD_NOW);
    if (!h_dimpl) {
        LOGE("dlopen audio@6.0-impl failed: %s", dlerror());
        return 3;
    }
    fetch_fn fetch_dev = (fetch_fn)dlsym(h_dimpl, "HIDL_FETCH_IDevicesFactory");
    void *dev = fetch_dev ? fetch_dev("default") : NULL;
    if (!dev) {
        LOGE("HIDL_FETCH_IDevicesFactory returned NULL");
        return 4;
    }
    int r1 = reg_dev(dev, &kDefaultStr);
    LOGI("IDevicesFactory@6.0 registerAsService rc=%d", r1);
    if (r1 != 0) {
        return 5;
    }

    void *h_eimpl = dlopen("/vendor/lib64/hw/android.hardware.audio.effect@6.0-impl.so", RTLD_NOW);
    if (!h_eimpl) {
        LOGE("dlopen audio.effect@6.0-impl failed: %s", dlerror());
        return 6;
    }
    fetch_fn fetch_eff = (fetch_fn)dlsym(h_eimpl, "HIDL_FETCH_IEffectsFactory");
    void *eff = fetch_eff ? fetch_eff("default") : NULL;
    if (!eff) {
        LOGE("HIDL_FETCH_IEffectsFactory returned NULL");
        return 7;
    }
    int r2 = reg_eff(eff, &kDefaultStr);
    LOGI("IEffectsFactory@6.0 registerAsService rc=%d", r2);
    if (r2 != 0) {
        return 8;
    }

    LOGI("joining HIDL RPC threadpool");
    join();
    return 0;
}
