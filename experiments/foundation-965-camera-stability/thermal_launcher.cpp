#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/mount.h>
#include <sys/statvfs.h>
#endif
#include <unistd.h>

static constexpr const char* kTypes[] = {
    "cpu-0-0-usr", "cpu-0-1-usr", "cpu-0-2-usr", "cpu-0-3-usr",
    "cpu-1-0-usr", "cpu-1-4-usr", "cpu-1-1-usr", "cpu-1-5-usr",
    "cpu-1-2-usr", "cpu-1-6-usr", "cpu-1-3-usr", "cpu-1-7-usr",
};

// Resolve every input by exact name and reject duplicates or missing sensors.
static bool discover(char paths[12][128], const char* root = "/sys/class/thermal") {
    unsigned count[12] = {};
    for (unsigned zone = 0; zone < 256; ++zone) {
        char path[128], value[96];
        int size = std::snprintf(path, sizeof(path), "%s/thermal_zone%u/type", root, zone);
        if (size < 0 || static_cast<size_t>(size) >= sizeof(path)) return false;
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        ssize_t n = read(fd, value, sizeof(value) - 1); close(fd);
        if (n <= 0 || n == static_cast<ssize_t>(sizeof(value) - 1)) continue;
        value[n] = '\0';
        while (n > 0 && (value[n - 1] == '\n' || value[n - 1] == '\r')) value[--n] = '\0';
        for (unsigned i = 0; i < 12; ++i) {
            if (std::strcmp(value, kTypes[i]) != 0) continue;
            if (++count[i] != 1) return false;
            size = std::snprintf(paths[i], 128, "%s/thermal_zone%u/temp", root, zone);
            if (size < 0 || size >= 128) return false;
            fd = open(paths[i], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) return false;
            n = read(fd, value, sizeof(value) - 1); close(fd);
            if (n <= 0 || n == static_cast<ssize_t>(sizeof(value) - 1)) return false;
            // A readable path is insufficient: require a positive plausible CPU value.
            value[n] = '\0';
            long temp = 0; char extra = 0;
            if (std::sscanf(value, "%ld %c", &temp, &extra) != 1 || temp <= 0 || temp > 150000) return false;
            break;
        }
    }
    for (unsigned i = 0; i < 12; ++i) if (count[i] != 1) return false;
    return true;
}

int main(int argc, char** argv) {
    char paths[12][128] = {};
    bool ok = discover(paths);
    const bool check = argc == 2 && std::strcmp(argv[1], "--check-only") == 0;
    if (check) {
        if (!ok) return 2;
        for (unsigned i = 0; i < 12; ++i) std::printf("%s=%s\n", kTypes[i], paths[i]);
        std::puts("THERMAL_CPU_NAME_MAP_READONLY_PASS");
        return 0;
    }
#if !defined(__linux__)
    return 3; // Host builds exercise discovery only and cannot install a mapping.
#else
    // Never shadow kernel thermal paths or edit global thermal zones.
    if (ok && mkdir("/dev/vive_thermal", 0700) != 0 && errno != EEXIST) ok = false;
    int dir = ok ? open("/dev/vive_thermal", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    struct stat st{};
    if (dir < 0 || fstat(dir, &st) != 0 || st.st_uid != 0 || (st.st_mode & 0077) != 0) ok = false;
    for (unsigned i = 0; ok && i < 12; ++i) {
        if (symlinkat(paths[i], dir, kTypes[i]) != 0) {
            char existing[128];
            ssize_t n = readlinkat(dir, kTypes[i], existing, sizeof(existing));
            if (n != static_cast<ssize_t>(std::strlen(paths[i])) ||
                std::memcmp(existing, paths[i], static_cast<size_t>(n)) != 0) ok = false;
        }
    }
    if (dir >= 0) close(dir);
    const char* source = "/dev/.aosp_fstab_mnt/thermal-engine.cpu-named";
    const char* target = "/vendor/bin/thermal-engine";
    struct statvfs source_fs{};
    // The config filesystem must already be read-only: do not install a writable
    // source or risk stopping the fan controller after a failed remount rollback.
    if (ok && (statvfs(source, &source_fs) != 0 || (source_fs.f_flag & ST_RDONLY) == 0)) ok = false;
    if (ok) {
        if (mount(source, target, nullptr, MS_BIND, nullptr) != 0) ok = false;
    }
    std::fprintf(stderr, "VIVE_THERMAL_MAP: mapped=%d target=%s\n", ok, target);
    // Mapping failure preserves the original vendor fan controller rather than stopping it.
    execl(target, target, static_cast<char*>(nullptr));
    return 3;
#endif
}
