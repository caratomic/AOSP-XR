#pragma once
#include "vive_hand_pose_shm.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace input {
using namespace vive_hand;

// Never use an in-progress, pre-suspend or stale skeleton to take input.
inline bool present(const ViveHandPoseShm* p, int64_t now) {
    if (!p || now <= 0 || p->magic != kHandPoseMagic || p->version != kHandPoseVersion) return false;
    auto seq = p->seq.load(std::memory_order_acquire);
    if (!seq || (seq & 1)) return false;
    auto ts = p->boot_ns;
    auto valid = (p->flags & kHandFlagActive) && p->generation && p->sample_count &&
        ts > 0 && ts <= now && now - ts <= 80000000;
    bool seen = false;
    for (int i=0;i<2;++i) {
        const auto& h=p->hands[i];
        seen |= h.handedness==i+1 && h.tracked==1 && h.confidence>0 && h.confidence<=1;
    }
    std::atomic_thread_fence(std::memory_order_acquire);
    return p->seq.load(std::memory_order_acquire)==seq && valid && seen;
}

struct Presence {
    const ViveHandPoseShm* p = nullptr;
#ifndef VIVE_HOST_TEST
    int64_t retry = 0;
    ~Presence() { if (p) munmap(const_cast<ViveHandPoseShm*>(p), sizeof(*p)); }
#endif
    bool observed(int64_t now) {
#ifndef VIVE_HOST_TEST
        if (!p && now >= retry) {
            retry = now + 1000000000;
            int fd = open(kHandPoseShmPath, O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
            if (fd >= 0) {
                struct stat st{};
                if (fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)sizeof(*p)) {
                    void* mem = mmap(nullptr,sizeof(*p),PROT_READ,MAP_SHARED,fd,0);
                    if (mem != MAP_FAILED) p = static_cast<const ViveHandPoseShm*>(mem);
                }
                close(fd);
            }
        }
#endif
        return present(p,now);
    }
};
}
