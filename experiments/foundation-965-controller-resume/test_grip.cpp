#include "client.cpp"
#include <cassert>
int main() {
    ViveCtrlSlot slot{};
    slot.connected = slot.paired = 1;
    int64_t t = 6000000000LL;
    slot.last_rx_boot_ns = t;
    Grip g;
    slot.gx = -.011f;
    assert(!g.update(slot,t));
    slot.gx = NAN;
    assert(!g.update(slot,t));
    auto tick = [&](int ms, bool hand=true) {
        t += ms*1000000LL;
        slot.last_rx_boot_ns = t;
        return g.update(slot,t,hand);
    };
    slot.gx = 1;
    assert(!tick(1));
    assert(!g.update(slot,t+90000000,true)); // polling one packet cannot acquire
    assert(!tick(110));
    assert(!tick(40));
    assert(tick(40)); // pickup through visible hands
    slot.gx = .2f;
    for (int i=0;i<40;++i) assert(tick(100));
    slot.gx = 0;
    slot.touch_trig = 1;
    assert(tick(10));
    for (int i=0;i<29;++i) assert(tick(100));
    assert(!tick(100)); // retained touch cannot latch
    slot.btn_trig = 1; assert(tick(1));
    slot.btn_trig = 0; assert(tick(1));
    assert(!g.update(slot,t+250000001));
    assert(!tick(300));
    slot.btn_sys = 1; assert(tick(1));
    slot.btn_sys = 0; assert(!tick(-1));
    slot.last_rx_boot_ns = t+50000001;
    assert(!g.update(slot,t));
    ViveCtrlClient c{};
    ViveCtrlShm ctrl{};
    ctrl.seq = 2;
    ctrl.magic = VIVE_CTRL_MAGIC;
    ctrl.version = VIVE_CTRL_VERSION;
    c.ctrl_shm = &ctrl;
    Opx_ControllerState state{};
    auto& s = ctrl.slot[1];
    s.connected = s.paired = 1;
    s.battery_pct = 97;
    s.last_rx_boot_ns = read_clock_ns(CLOCK_BOOTTIME);
    s.last_rx_mono_ns = read_clock_ns(CLOCK_MONOTONIC);
    auto read = [&](int i) { assert(c_getControllerState(&c.base,i,&state)==0); };
    read(1);
    assert(!state.is_gripped && state.connection_state==2 && state.pairing_state==1 && state.battery_percent==97);
    s.btn_sys = 1;
    ++s.last_rx_boot_ns;
    read(1); assert(state.is_gripped);
    read(0); assert(!state.is_gripped);
    s.connected = 0;
    read(1); assert(!state.is_gripped && state.connection_state==1);

    vive_hand::ViveHandPoseShm hands{};
    hands.seq = 2;
    hands.magic = vive_hand::kHandPoseMagic;
    hands.version = vive_hand::kHandPoseVersion;
    hands.flags = vive_hand::kHandFlagActive;
    hands.generation = hands.sample_count = 1;
    hands.hands[0].tracked = hands.hands[0].handedness = 1;
    hands.hands[0].confidence = 1;
    hands.boot_ns = t;
    assert(input::present(&hands,t));
    assert(!input::present(&hands,t-1));
    assert(!input::present(&hands,t+80000001));
    hands.seq = 3; assert(!input::present(&hands,t)); hands.seq = 4;
    c.hands.p = &hands;
    s.connected = 1;
    s.btn_sys = 0;
    s.gx = 2;
    s.btn_trig = 1;
    read(1); assert(state.is_gripped);
    hands.boot_ns = read_clock_ns(CLOCK_BOOTTIME);
    s.btn_trig = 0; s.last_rx_boot_ns++;
    read(1); assert(state.is_gripped && state.connection_state==2);
    hands.hands[0].tracked = 0;
    read(1); assert(state.is_gripped);
    hands.hands[0].tracked = 1;
    s.btn_trig = 1;
    read(1); assert(state.is_gripped);
    s.btn_trig = 0;
    s.gx = 0;
#ifndef INPUT_ONLY
    ViveHeadPoseShm h{};
    c.head_shm = &h;
    h.magic = VIVE_POSE_MAGIC;
    h.version = VIVE_POSE_VERSION;
    h.seq = 2;
    h.sample_count = 1;
    h.generation = 1;
    h.qw = h.qy = sqrtf(.5f);
    h.flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT;
    h.boot_ns = read_clock_ns(CLOCK_BOOTTIME);
    h.px = -.25f; h.py = 1.04f; h.pz = .73f;
    for (int id=0;id<2;++id) {
        auto& v = ctrl.slot[id];
        v.paired = v.connected = 1;
        v.qw = 1;
        v.last_rx_boot_ns = h.boot_ns;
        v.last_rx_mono_ns = read_clock_ns(CLOCK_MONOTONIC);
        auto pose = [&]() {
            Opx_TrackedPoseWithVelocity_t p{};
            assert(c_getPoseAtTimestamp(&c.base,id,v.last_rx_boot_ns,&p)==0);
            return p;
        };
        h.flags &= ~VIVE_POSE_FLAG_6DOF_VALID;
        auto base = pose();
        assert(base.tracking_mode == 2 && fabsf(base.pose.translation[1]+.24f)<1e-5f);
        h.flags |= VIVE_POSE_FLAG_6DOF_VALID;
        auto moved = pose();
        float delta[] = {h.px,h.py,h.pz};
        assert(moved.tracking_mode == 2 && moved.velocity_flags == 2);
        for (int j=0;j<3;++j) {
            assert(fabsf(moved.pose.translation[j]-base.pose.translation[j]-delta[j])<1e-5f);
            assert(moved.pose.rotation[j]==base.pose.rotation[j]);
        }
        h.seq = 3; assert(pose().tracking_mode == 1); h.seq = 4;
        h.boot_ns -= 300000000; assert(pose().tracking_mode == 1); h.boot_ns += 300000000;
        h.py = NAN; assert(pose().tracking_mode == 1); h.py = 1.04f;
        h.generation = 0; assert(pose().tracking_mode == 1); h.generation = 2;
    }
#endif
}
