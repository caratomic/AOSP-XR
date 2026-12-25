// Offline Reed-Solomon FEC interleaver matching AOSP VerityWriterAndroid::EncodeFEC.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <vector>

extern "C" {
#include "fec.h"
}

namespace {
bool parse_u64(const char* s, uint64_t* out) {
    if (!s || s[0] == '\0' || s[0] == '-') return false;
    errno = 0;
    char* end = nullptr;
    unsigned long long v = std::strtoull(s, &end, 10);
    if (errno == ERANGE || end == s || *end != '\0') return false;
    *out = static_cast<uint64_t>(v);
    return true;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 7) {
        std::fprintf(stderr, "usage: aosp-fec-encode <image> <data_off> <data_size> <fec_off> <fec_size> <roots>\n");
        return 2;
    }
    uint64_t data_off = 0, data_size = 0, out_off = 0, out_size = 0, roots_u64 = 0;
    if (!parse_u64(argv[2], &data_off) || !parse_u64(argv[3], &data_size) ||
        !parse_u64(argv[4], &out_off) || !parse_u64(argv[5], &out_size) ||
        !parse_u64(argv[6], &roots_u64)) {
        return 2;
    }
    constexpr uint64_t kBlockSize = 4096;
    if (roots_u64 == 0 || roots_u64 >= 255 || data_size == 0 || (data_size % kBlockSize) != 0) {
        return 2;
    }
    int roots = static_cast<int>(roots_u64);
    uint64_t n = 255 - roots_u64;
    uint64_t data_blocks = data_size / kBlockSize;
    uint64_t rounds = (data_blocks + n - 1) / n;
    if (rounds > std::numeric_limits<uint64_t>::max() / (roots_u64 * kBlockSize) ||
        rounds * roots_u64 * kBlockSize != out_size) {
        return 2;
    }
    int fd = open(argv[1], O_RDWR);
    struct stat st {};
    if (fd < 0 || fstat(fd, &st) != 0 || st.st_size <= 0) {
        if (fd >= 0) close(fd);
        return 3;
    }
    uint64_t file_size = static_cast<uint64_t>(st.st_size);
    if (data_off > file_size || data_size > file_size - data_off ||
        out_off > file_size || out_size > file_size - out_off) {
        close(fd);
        return 3;
    }
    // Reject overlapping data and FEC ranges (MAP_SHARED reads while pwrite writes).
    if (data_off < out_off + out_size && out_off < data_off + data_size) {
        close(fd);
        return 3;
    }
    auto* data = static_cast<const uint8_t*>(mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_SHARED, fd, 0));
    if (data == MAP_FAILED) {
        close(fd);
        return 3;
    }
    void* rs = init_rs_char(8, 0x11d, 0, 1, roots, 0);
    if (!rs) {
        munmap(const_cast<uint8_t*>(data), static_cast<size_t>(st.st_size));
        close(fd);
        return 3;
    }
    std::vector<uint8_t> blocks(kBlockSize * n);
    std::vector<uint8_t> parity(kBlockSize * static_cast<size_t>(roots));
    int rc = 0;
    for (uint64_t i = 0; i < rounds; ++i) {
        for (size_t j = 0; j < n; ++j) {
            uint64_t off = i * kBlockSize + j * rounds * kBlockSize;
            for (size_t k = 0; k < kBlockSize; ++k) {
                blocks[k * n + j] = (off < data_size) ? data[data_off + off + k] : 0;
            }
        }
        for (size_t j = 0; j < kBlockSize; ++j) {
            encode_rs_char(rs, blocks.data() + j * n, parity.data() + j * static_cast<size_t>(roots));
        }
        ssize_t got = pwrite(fd, parity.data(), parity.size(), static_cast<off_t>(out_off + i * parity.size()));
        if (got != static_cast<ssize_t>(parity.size())) {
            rc = 4;
            break;
        }
    }
    free_rs_char(rs);
    munmap(const_cast<uint8_t*>(data), static_cast<size_t>(st.st_size));
    fsync(fd);
    close(fd);
    return rc;
}
