#pragma once
// Pre-load SQLite integrity guard for HTC Lambda /data/mapdata/. Must only run while
// libhorusd.so is NOT loaded in this process (no open DB handles / in-memory MultiMap state).
// Validates every map listed in general.db against stock rigid-transform + IMU_INFO_status==2
// invariants (matching experiments/immersive-watchdog/check_room.py) and surgically quarantines
// corrupt maps (such as IMU_INFO_status=1 / zero Tci_raw / 9x-NaN T_G_C0) into a sibling
// directory while updating general.db atomically in one BEGIN IMMEDIATE transaction.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace vive_map_guard {

struct sqlite3;
struct sqlite3_stmt;

static constexpr int kSqliteOk = 0;
static constexpr int kSqliteRow = 100;
static constexpr int kSqliteDone = 101;
static constexpr int kSqliteOpenReadOnly = 0x00000001;
static constexpr int kSqliteOpenReadWrite = 0x00000002;

struct SqliteApi {
    void* handle = nullptr;
    int (*open_v2)(const char*, sqlite3**, int, const char*) = nullptr;
    int (*close_v2)(sqlite3*) = nullptr;
    int (*exec)(sqlite3*, const char*, int (*)(void*, int, char**, char**), void*, char**) = nullptr;
    int (*prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**) = nullptr;
    int (*step)(sqlite3_stmt*) = nullptr;
    int (*finalize)(sqlite3_stmt*) = nullptr;
    int (*column_int)(sqlite3_stmt*, int) = nullptr;
    const unsigned char* (*column_text)(sqlite3_stmt*, int) = nullptr;
    const void* (*column_blob)(sqlite3_stmt*, int) = nullptr;
    int (*column_bytes)(sqlite3_stmt*, int) = nullptr;
    int (*bind_int)(sqlite3_stmt*, int, int) = nullptr;
    int (*bind_blob)(sqlite3_stmt*, int, const void*, int, void (*)(void*)) = nullptr;
    int (*busy_timeout)(sqlite3*, int) = nullptr;
    std::string last_error;

    bool init() {
        if (open_v2) return true;
        last_error.clear();
        const char* candidates[] = {
#ifndef VIVE_HOST_TEST
            "/apex/com.android.vndk.v30/lib64/libsqlite.so",
            "/apex/com.android.vndk.v34/lib64/libsqlite.so",
            "/system/lib64/libsqlite.so",
            "libsqlite.so",
#endif
            nullptr
        };
        for (const char* path : candidates) {
            void* h = path ? dlopen(path, RTLD_NOW) : RTLD_DEFAULT;
            if (!h && path) {
                const char* err = dlerror();
                if (err) last_error = std::string(path) + ":" + err;
                continue;
            }
            auto fn_open = reinterpret_cast<decltype(open_v2)>(dlsym(h, "sqlite3_open_v2"));
            if (!fn_open) {
                if (path && h) dlclose(h);
                continue;
            }
            handle = path ? h : nullptr;
            open_v2 = fn_open;
            close_v2 = reinterpret_cast<decltype(close_v2)>(dlsym(h, "sqlite3_close_v2"));
            exec = reinterpret_cast<decltype(exec)>(dlsym(h, "sqlite3_exec"));
            prepare_v2 = reinterpret_cast<decltype(prepare_v2)>(dlsym(h, "sqlite3_prepare_v2"));
            step = reinterpret_cast<decltype(step)>(dlsym(h, "sqlite3_step"));
            finalize = reinterpret_cast<decltype(finalize)>(dlsym(h, "sqlite3_finalize"));
            column_int = reinterpret_cast<decltype(column_int)>(dlsym(h, "sqlite3_column_int"));
            column_text = reinterpret_cast<decltype(column_text)>(dlsym(h, "sqlite3_column_text"));
            column_blob = reinterpret_cast<decltype(column_blob)>(dlsym(h, "sqlite3_column_blob"));
            column_bytes = reinterpret_cast<decltype(column_bytes)>(dlsym(h, "sqlite3_column_bytes"));
            bind_int = reinterpret_cast<decltype(bind_int)>(dlsym(h, "sqlite3_bind_int"));
            bind_blob = reinterpret_cast<decltype(bind_blob)>(dlsym(h, "sqlite3_bind_blob"));
            busy_timeout = reinterpret_cast<decltype(busy_timeout)>(dlsym(h, "sqlite3_busy_timeout"));
            if (open_v2 && close_v2 && exec && prepare_v2 && step && finalize &&
                column_int && column_text && column_blob && column_bytes &&
                bind_int && bind_blob) {
                return true;
            }
            if (path && h) dlclose(h);
            handle = nullptr;
            open_v2 = nullptr;
        }
        return false;
    }
};

enum class SanitizeStatus : int {
    kSqliteUnavailable = -2,
    kError             = -1,
    kNoGeneralDb       = 0,
    kAllHealthy        = 1,
    kSurgicallyHealed  = 2,
    kResetAllCorrupt   = 3,
};

struct SanitizeReport {
    SanitizeStatus status = SanitizeStatus::kNoGeneralDb;
    int healthy_count = 0;
    int quarantined_count = 0;
    std::vector<int32_t> healthy_ids;
    std::vector<int32_t> quarantined_ids;
    std::string detail;
};

static inline bool is_valid_rigid_4x4(const void* blob, int bytes) {
    if (!blob || bytes != 16 * static_cast<int>(sizeof(double))) return false;
    double v[16];
    std::memcpy(v, blob, sizeof(v));
    for (int i = 0; i < 16; ++i) {
        if (!std::isfinite(v[i])) return false;
    }
    if (std::fabs(v[12]) > 1e-6 || std::fabs(v[13]) > 1e-6 ||
        std::fabs(v[14]) > 1e-6 || std::fabs(v[15] - 1.0) > 1e-6) {
        return false;
    }
    const double* a = &v[0];
    const double* b = &v[4];
    const double* c = &v[8];
    const double det =
        a[0] * (b[1] * c[2] - b[2] * c[1]) -
        a[1] * (b[0] * c[2] - b[2] * c[0]) +
        a[2] * (b[0] * c[1] - b[1] * c[0]);
    if (!std::isfinite(det) || std::fabs(det - 1.0) >= 1e-3) return false;
    const double* rows[3] = {a, b, c};
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j) {
            const double dot = rows[i][0] * rows[j][0] +
                               rows[i][1] * rows[j][1] +
                               rows[i][2] * rows[j][2];
            const double expected = (i == j) ? 1.0 : 0.0;
            if (!std::isfinite(dot) || std::fabs(dot - expected) >= 1e-3) return false;
        }
    }
    return true;
}

static inline bool is_valid_vec3_double(const void* blob, int bytes, double out[3]) {
    if (!blob || bytes != 3 * static_cast<int>(sizeof(double))) return false;
    std::memcpy(out, blob, 3 * sizeof(double));
    return std::isfinite(out[0]) && std::isfinite(out[1]) && std::isfinite(out[2]);
}

static inline bool is_all_zero_vec3(const double v[3]) {
    return std::fabs(v[0]) < 1e-12 && std::fabs(v[1]) < 1e-12 && std::fabs(v[2]) < 1e-12;
}

static inline bool file_has_sqlite_magic(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char hdr[16] = {};
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    return n == 16 && std::memcmp(hdr, "SQLite format 3", 16) == 0;
}

static inline void fsync_dir_best_effort(const std::string& dir) {
    int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

static inline bool copy_file_atomic(const std::string& src, const std::string& dst) {
    int sfd = open(src.c_str(), O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return false;
    std::string tmp = dst + ".tmp";
    int dfd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (dfd < 0) {
        close(sfd);
        return false;
    }
    char buf[16384];
    bool ok = true;
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r == 0) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(dfd, buf + off, static_cast<size_t>(r - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            off += w;
        }
        if (!ok) break;
    }
    if (ok && fsync(dfd) != 0) ok = false;
    close(dfd);
    close(sfd);
    if (!ok) {
        (void)unlink(tmp.c_str());
        return false;
    }
    if (rename(tmp.c_str(), dst.c_str()) != 0) {
        (void)unlink(tmp.c_str());
        return false;
    }
    return true;
}

static inline void move_with_sidecars(const std::string& src_path, const std::string& dst_dir) {
    const size_t slash = src_path.find_last_of('/');
    const std::string base = (slash == std::string::npos) ? src_path : src_path.substr(slash + 1);
    static const char* kSuffixes[] = {"", "-journal", "-wal", "-shm"};
    for (const char* suf : kSuffixes) {
        std::string s = src_path + suf;
        struct stat st{};
        if (stat(s.c_str(), &st) == 0) {
            std::string d = dst_dir + "/" + base + suf;
            (void)rename(s.c_str(), d.c_str());
        }
    }
}

static inline void remove_dir_recursive(const std::string& path) {
    DIR* d = opendir(path.c_str());
    if (!d) {
        (void)unlink(path.c_str());
        return;
    }
    struct dirent* ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::string child = path + "/" + ent->d_name;
        struct stat st{};
        if (lstat(child.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            remove_dir_recursive(child);
        } else {
            (void)unlink(child.c_str());
        }
    }
    closedir(d);
    (void)rmdir(path.c_str());
}

static inline void prune_quarantine_root(const std::string& quarantine_root, size_t keep_max = 2) {
    DIR* d = opendir(quarantine_root.c_str());
    if (!d) return;
    struct QEntry {
        std::string name;
        time_t mtime_s = 0;
        long mtime_ns = 0;
    };
    std::vector<QEntry> entries;
    struct dirent* ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        QEntry q{};
        q.name = ent->d_name;
        struct stat st{};
        if (lstat((quarantine_root + "/" + q.name).c_str(), &st) == 0) {
            q.mtime_s = st.st_mtime;
#if defined(__APPLE__)
            q.mtime_ns = st.st_mtimespec.tv_nsec;
#else
            q.mtime_ns = st.st_mtim.tv_nsec;
#endif
        }
        entries.push_back(std::move(q));
    }
    closedir(d);
    if (entries.size() <= keep_max) return;
    // Oldest mtime first (pre-NTP 1970 folders are always oldest), zero-padded name as tie-breaker.
    std::sort(entries.begin(), entries.end(), [](const QEntry& a, const QEntry& b) {
        if (a.mtime_s != b.mtime_s) return a.mtime_s < b.mtime_s;
        if (a.mtime_ns != b.mtime_ns) return a.mtime_ns < b.mtime_ns;
        return a.name < b.name;
    });
    const size_t to_remove = entries.size() - keep_max;
    for (size_t i = 0; i < to_remove; ++i) {
        remove_dir_recursive(quarantine_root + "/" + entries[i].name);
    }
}

static inline bool check_pragma_ok(SqliteApi& api, sqlite3* db, const char* pragma_sql) {
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db, pragma_sql, -1, &st, nullptr) != kSqliteOk || !st) return false;
    bool ok = false;
    if (api.step(st) == kSqliteRow) {
        const unsigned char* txt = api.column_text(st, 0);
        ok = (txt && std::strcmp(reinterpret_cast<const char*>(txt), "ok") == 0);
    }
    api.finalize(st);
    return ok;
}

static inline bool validate_map_db(SqliteApi& api,
                                   const std::string& map_path,
                                   const std::string& kf_path,
                                   std::string& reason_out) {
    struct stat st{};
    if (stat(map_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4096) {
        reason_out = "missing_or_small_map_db";
        return false;
    }
    if (!kf_path.empty() && !file_has_sqlite_magic(kf_path)) {
        reason_out = "missing_or_invalid_kf_db";
        return false;
    }

    sqlite3* db = nullptr;
    if (api.open_v2(map_path.c_str(), &db, kSqliteOpenReadOnly, nullptr) != kSqliteOk || !db) {
        if (db) api.close_v2(db);
        reason_out = "open_failed";
        return false;
    }
    if (api.busy_timeout) api.busy_timeout(db, 1000);

    bool ok = true;
    if (!check_pragma_ok(api, db, "PRAGMA quick_check;")) {
        reason_out = "quick_check_failed";
        ok = false;
    }

    // 1. Require Map_main.IMU_INFO_status == 2 (fully initialized IMU).
    if (ok) {
        sqlite3_stmt* stmt = nullptr;
        if (api.prepare_v2(db, "SELECT IMU_INFO_status FROM Map_main LIMIT 1;", -1, &stmt, nullptr) != kSqliteOk || !stmt) {
            reason_out = "map_main_query_failed";
            ok = false;
        } else {
            if (api.step(stmt) != kSqliteRow) {
                reason_out = "map_main_empty";
                ok = false;
            } else {
                const int imu_status = api.column_int(stmt, 0);
                if (imu_status != 2) {
                    reason_out = "imu_info_status_" + std::to_string(imu_status);
                    ok = false;
                }
            }
            api.finalize(stmt);
        }
    }

    // 2. Require KeyFrame_main count > 0.
    if (ok) {
        sqlite3_stmt* stmt = nullptr;
        if (api.prepare_v2(db, "SELECT COUNT(*) FROM KeyFrame_main;", -1, &stmt, nullptr) != kSqliteOk || !stmt) {
            reason_out = "kf_count_query_failed";
            ok = false;
        } else {
            int kf_cnt = (api.step(stmt) == kSqliteRow) ? api.column_int(stmt, 0) : 0;
            api.finalize(stmt);
            if (kf_cnt <= 0) {
                reason_out = "zero_keyframes";
                ok = false;
            }
        }
    }

    // 3. Require rigid orthonormal 4x4 IMU_INFO_Tci_raw & IMU_INFO_T_G_C0, plus finite gravity/biases.
    if (ok) {
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT name, data FROM Map_mat WHERE name IN "
            "('IMU_INFO_Tci_raw','IMU_INFO_T_G_C0','IMU_INFO_gravity_C0','IMU_INFO_acc_bias','IMU_INFO_gyro_bias');";
        if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != kSqliteOk || !stmt) {
            reason_out = "map_mat_query_failed";
            ok = false;
        } else {
            bool has_tci = false, tci_ok = false;
            bool has_tgc0 = false, tgc0_ok = false;
            bool has_grav = false, grav_ok = true;
            bool has_acc_b = false, acc_b_ok = true;
            bool has_gyro_b = false, gyro_b_ok = true;
            double acc_b[3] = {}, gyro_b[3] = {};
            while (api.step(stmt) == kSqliteRow) {
                const unsigned char* nm_u = api.column_text(stmt, 0);
                if (!nm_u) continue;
                std::string name(reinterpret_cast<const char*>(nm_u));
                const void* blob = api.column_blob(stmt, 1);
                const int nbytes = api.column_bytes(stmt, 1);
                if (name == "IMU_INFO_Tci_raw") {
                    has_tci = true;
                    tci_ok = is_valid_rigid_4x4(blob, nbytes);
                } else if (name == "IMU_INFO_T_G_C0") {
                    has_tgc0 = true;
                    tgc0_ok = is_valid_rigid_4x4(blob, nbytes);
                } else if (name == "IMU_INFO_gravity_C0") {
                    has_grav = true;
                    double g[3] = {};
                    if (!is_valid_vec3_double(blob, nbytes, g)) {
                        grav_ok = false;
                    } else {
                        const double gnorm = std::sqrt(g[0] * g[0] + g[1] * g[1] + g[2] * g[2]);
                        grav_ok = std::isfinite(gnorm) && gnorm >= 8.0 && gnorm <= 11.5;
                    }
                } else if (name == "IMU_INFO_acc_bias") {
                    has_acc_b = true;
                    acc_b_ok = is_valid_vec3_double(blob, nbytes, acc_b);
                } else if (name == "IMU_INFO_gyro_bias") {
                    has_gyro_b = true;
                    gyro_b_ok = is_valid_vec3_double(blob, nbytes, gyro_b);
                }
            }
            api.finalize(stmt);
            if (!has_tci || !tci_ok) {
                reason_out = "invalid_Tci_raw";
                ok = false;
            } else if (!has_tgc0 || !tgc0_ok) {
                reason_out = "invalid_T_G_C0";
                ok = false;
            } else if (has_grav && !grav_ok) {
                reason_out = "invalid_gravity_C0";
                ok = false;
            } else if ((has_acc_b && !acc_b_ok) || (has_gyro_b && !gyro_b_ok)) {
                reason_out = "nonfinite_imu_bias";
                ok = false;
            } else if (has_acc_b && has_gyro_b && is_all_zero_vec3(acc_b) && is_all_zero_vec3(gyro_b)) {
                reason_out = "all_zero_imu_bias";
                ok = false;
            }
        }
    }

    api.close_v2(db);
    return ok;
}

static inline bool is_safe_basename(const std::string& base) {
    if (base.empty() || base == "." || base == "..") return false;
    return base.find('/') == std::string::npos && base.find('\0') == std::string::npos;
}

// Resolve a general.db map path strictly to a plain file directly inside mapdata_dir.
// Only the basename is ever used, and any '..' path component (or empty/'.'/'..' basename)
// is rejected with "" so a crafted general.db can never steer moves/opens outside mapdata_dir.
static inline std::string remap_map_path(const std::string& mapdata_dir, const std::string& raw_path) {
    if (raw_path.empty() || raw_path.find('\0') != std::string::npos) return "";
    size_t pos = 0;
    while (pos <= raw_path.size()) {
        size_t next = raw_path.find('/', pos);
        if (next == std::string::npos) next = raw_path.size();
        if (raw_path.compare(pos, next - pos, "..") == 0 && next - pos == 2) return "";
        pos = next + 1;
    }
    const size_t slash = raw_path.find_last_of('/');
    const std::string base = (slash == std::string::npos) ? raw_path : raw_path.substr(slash + 1);
    if (!is_safe_basename(base)) return "";
    return mapdata_dir + "/" + base;
}

static inline std::string make_quarantine_subdir(const std::string& quarantine_root, const char* tag) {
    (void)mkdir(quarantine_root.c_str(), 0700);
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    char name[128];
    std::snprintf(name, sizeof(name), "%012lld_%06ld_%s",
                  static_cast<long long>(ts.tv_sec), ts.tv_nsec / 1000L, tag);
    std::string sub = quarantine_root + "/" + name;
    (void)mkdir(sub.c_str(), 0700);
    return sub;
}

static inline void quarantine_all_except_calib(const std::string& mapdata_dir,
                                               const std::string& quarantine_root,
                                               const char* tag) {
    std::string dst = make_quarantine_subdir(quarantine_root, tag);
    DIR* d = opendir(mapdata_dir.c_str());
    if (!d) return;
    struct dirent* ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        if (std::strcmp(ent->d_name, "LastCalibTimestamp") == 0) continue;
        std::string src = mapdata_dir + "/" + ent->d_name;
        std::string target = dst + "/" + ent->d_name;
        (void)rename(src.c_str(), target.c_str());
    }
    closedir(d);
    fsync_dir_best_effort(dst);
    fsync_dir_best_effort(mapdata_dir);
    prune_quarantine_root(quarantine_root, 2);
}

static inline SanitizeReport sanitize_mapdata_dir(const std::string& mapdata_dir,
                                                  const std::string& quarantine_root,
                                                  const std::string& lkg_dir) {
    SanitizeReport report{};
    const std::string general_path = mapdata_dir + "/general.db";
    struct stat gst{};
    if (stat(general_path.c_str(), &gst) != 0) {
        report.status = SanitizeStatus::kNoGeneralDb;
        report.detail = "no_general_db";
        return report;
    }

    static SqliteApi api;
    if (!api.init()) {
        report.status = SanitizeStatus::kSqliteUnavailable;
        report.detail = api.last_error.empty() ? "libsqlite_dlopen_failed"
                                               : ("libsqlite_dlopen_failed:" + api.last_error);
        return report;
    }

    struct MapEntry {
        int32_t id = -1;
        std::string map_path;
        std::string kf_path;
        bool healthy = false;
        bool unsafe_path = false;
        std::string reason;
    };
    std::vector<MapEntry> entries;
    bool general_ok = true;
    std::string general_reason;

    {
        sqlite3* gdb = nullptr;
        if (api.open_v2(general_path.c_str(), &gdb, kSqliteOpenReadOnly, nullptr) != kSqliteOk || !gdb) {
            if (gdb) api.close_v2(gdb);
            general_ok = false;
            general_reason = "general_db_open_failed";
        } else {
            if (api.busy_timeout) api.busy_timeout(gdb, 1000);
            if (!check_pragma_ok(api, gdb, "PRAGMA integrity_check;")) {
                general_ok = false;
                general_reason = "general_db_integrity_check_failed";
            }
            if (general_ok) {
                sqlite3_stmt* st = nullptr;
                if (api.prepare_v2(gdb, "SELECT integrity FROM multimap_main LIMIT 1;", -1, &st, nullptr) != kSqliteOk || !st) {
                    general_ok = false;
                    general_reason = "multimap_main_query_failed";
                } else {
                    int integrity = (api.step(st) == kSqliteRow) ? api.column_int(st, 0) : 0;
                    api.finalize(st);
                    if (integrity != 1) {
                        general_ok = false;
                        general_reason = "multimap_integrity_" + std::to_string(integrity);
                    }
                }
            }
            if (general_ok) {
                sqlite3_stmt* st = nullptr;
                const char* sql =
                    "SELECT map_id, map_file, keyframe_image_file FROM multimap_file ORDER BY map_id;";
                if (api.prepare_v2(gdb, sql, -1, &st, nullptr) != kSqliteOk || !st) {
                    general_ok = false;
                    general_reason = "multimap_file_query_failed";
                } else {
                    while (api.step(st) == kSqliteRow) {
                        MapEntry e{};
                        e.id = api.column_int(st, 0);
                        const unsigned char* mf = api.column_text(st, 1);
                        const unsigned char* kf = api.column_text(st, 2);
                        e.map_path = mf ? remap_map_path(mapdata_dir, reinterpret_cast<const char*>(mf)) : "";
                        e.kf_path = kf ? remap_map_path(mapdata_dir, reinterpret_cast<const char*>(kf)) : "";
                        e.unsafe_path = e.map_path.empty() || (kf && kf[0] != '\0' && e.kf_path.empty());
                        entries.push_back(std::move(e));
                    }
                    api.finalize(st);
                }
            }
            api.close_v2(gdb);
        }
    }

    if (!general_ok) {
        quarantine_all_except_calib(mapdata_dir, quarantine_root, "general_corrupt");
        report.status = SanitizeStatus::kResetAllCorrupt;
        report.detail = general_reason;
        return report;
    }

    if (entries.empty()) {
        report.status = SanitizeStatus::kAllHealthy;
        report.detail = "empty_multimap";
        return report;
    }

    for (MapEntry& e : entries) {
        // Every map is always validated on disk; there is no unvalidated runtime-suspect bypass.
        if (e.unsafe_path) {
            e.healthy = false;
            e.reason = "unsafe_map_path";
        } else {
            e.healthy = validate_map_db(api, e.map_path, e.kf_path, e.reason);
        }
        if (e.healthy) {
            report.healthy_ids.push_back(e.id);
        } else {
            report.quarantined_ids.push_back(e.id);
            if (!report.detail.empty()) report.detail += "; ";
            report.detail += "map_" + std::to_string(e.id) + ":" + e.reason;
        }
    }
    report.healthy_count = static_cast<int>(report.healthy_ids.size());
    report.quarantined_count = static_cast<int>(report.quarantined_ids.size());

    if (report.quarantined_ids.empty()) {
        // Refresh lightweight LKG index snapshot of general.db when mtime advances.
        if (!lkg_dir.empty()) {
            (void)mkdir(lkg_dir.c_str(), 0700);
            const std::string lkg_gen = lkg_dir + "/general.db";
            struct stat lst{};
            if (stat(lkg_gen.c_str(), &lst) != 0 || lst.st_mtime < gst.st_mtime) {
                (void)copy_file_atomic(general_path, lkg_gen);
                fsync_dir_best_effort(lkg_dir);
            }
        }
        report.status = SanitizeStatus::kAllHealthy;
        report.detail = "all_maps_valid";
        return report;
    }

    if (report.healthy_ids.empty()) {
        quarantine_all_except_calib(mapdata_dir, quarantine_root, "all_corrupt");
        report.status = SanitizeStatus::kResetAllCorrupt;
        return report;
    }

    // Surgical quarantine: atomically update general.db BEFORE moving corrupt map/kf files.
    sqlite3* gdb = nullptr;
    if (api.open_v2(general_path.c_str(), &gdb, kSqliteOpenReadWrite, nullptr) != kSqliteOk || !gdb) {
        if (gdb) api.close_v2(gdb);
        report.status = SanitizeStatus::kError;
        report.detail += " (general_rw_open_failed)";
        return report;
    }
    if (api.busy_timeout) api.busy_timeout(gdb, 2000);

    bool tx_ok = (api.exec(gdb, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) == kSqliteOk);

    // Read existing boundary_id_table_ blob so surviving map IDs keep their exact relative order.
    std::vector<uint32_t> surviving_boundary_ids;
    bool has_boundary_table = false;
    if (tx_ok) {
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT data, data_size, type_size FROM multimap_container WHERE name='boundary_id_table_' LIMIT 1;";
        if (api.prepare_v2(gdb, sql, -1, &st, nullptr) == kSqliteOk && st) {
            if (api.step(st) == kSqliteRow) {
                const void* blob = api.column_blob(st, 0);
                const int nbytes = api.column_bytes(st, 0);
                const int type_size = api.column_int(st, 2);
                if (blob && type_size == 4 && nbytes > 0 && (nbytes % 4) == 0) {
                    has_boundary_table = true;
                    const int count = nbytes / 4;
                    for (int i = 0; i < count; ++i) {
                        uint32_t bid = 0;
                        std::memcpy(&bid, static_cast<const uint8_t*>(blob) + i * 4, 4);
                        const bool is_corrupt =
                            std::find(report.quarantined_ids.begin(),
                                      report.quarantined_ids.end(),
                                      static_cast<int32_t>(bid)) != report.quarantined_ids.end();
                        if (!is_corrupt) surviving_boundary_ids.push_back(bid);
                    }
                }
            }
            api.finalize(st);
        }
    }

    if (tx_ok) {
        for (int32_t bad_id : report.quarantined_ids) {
            sqlite3_stmt* st1 = nullptr;
            if (api.prepare_v2(gdb, "DELETE FROM multimap_file WHERE map_id = ?;", -1, &st1, nullptr) == kSqliteOk && st1) {
                api.bind_int(st1, 1, bad_id);
                if (api.step(st1) != kSqliteDone) tx_ok = false;
                api.finalize(st1);
            } else {
                tx_ok = false;
            }
            sqlite3_stmt* st2 = nullptr;
            if (tx_ok && api.prepare_v2(gdb, "DELETE FROM database WHERE map_id = ?;", -1, &st2, nullptr) == kSqliteOk && st2) {
                api.bind_int(st2, 1, bad_id);
                if (api.step(st2) != kSqliteDone) tx_ok = false;
                api.finalize(st2);
            } else if (tx_ok) {
                tx_ok = false;
            }
        }
    }

    if (tx_ok) {
        if (api.exec(gdb, "UPDATE multimap_main SET map_size = (SELECT COUNT(*) FROM multimap_file);",
                     nullptr, nullptr, nullptr) != kSqliteOk) {
            tx_ok = false;
        }
    }

    if (tx_ok && has_boundary_table) {
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "UPDATE multimap_container SET data = ?, data_size = ? WHERE name = 'boundary_id_table_';";
        if (api.prepare_v2(gdb, sql, -1, &st, nullptr) == kSqliteOk && st) {
            const int blob_bytes = static_cast<int>(surviving_boundary_ids.size() * sizeof(uint32_t));
            // Bind a non-null zero-length buffer for an empty table: sqlite3_bind_blob(nullptr)
            // would store SQL NULL, which Horus' container loader does not expect.
            static const uint8_t kEmptyBlob[1] = {0};
            const void* blob_ptr = surviving_boundary_ids.empty()
                                       ? static_cast<const void*>(kEmptyBlob)
                                       : static_cast<const void*>(surviving_boundary_ids.data());
            api.bind_blob(st, 1, blob_ptr, blob_bytes,
                          reinterpret_cast<void (*)(void*)>(-1));
            api.bind_int(st, 2, static_cast<int>(surviving_boundary_ids.size()));
            if (api.step(st) != kSqliteDone) tx_ok = false;
            api.finalize(st);
        } else {
            tx_ok = false;
        }
    }

    if (tx_ok) {
        if (api.exec(gdb, "COMMIT;", nullptr, nullptr, nullptr) != kSqliteOk) {
            tx_ok = false;
        }
    }
    if (!tx_ok) {
        (void)api.exec(gdb, "ROLLBACK;", nullptr, nullptr, nullptr);
        api.close_v2(gdb);
        report.status = SanitizeStatus::kError;
        report.detail += " (general_tx_failed)";
        return report;
    }
    api.close_v2(gdb);

    // Transaction committed cleanly; now move quarantined map/kf files to sibling directory.
    std::string qdir = make_quarantine_subdir(quarantine_root, "surgical");
    for (const MapEntry& e : entries) {
        if (e.healthy) continue;
        if (!e.map_path.empty()) move_with_sidecars(e.map_path, qdir);
        if (!e.kf_path.empty()) move_with_sidecars(e.kf_path, qdir);
    }
    fsync_dir_best_effort(qdir);
    fsync_dir_best_effort(mapdata_dir);
    prune_quarantine_root(quarantine_root, 2);

    report.status = SanitizeStatus::kSurgicallyHealed;
    return report;
}

} // namespace vive_map_guard
