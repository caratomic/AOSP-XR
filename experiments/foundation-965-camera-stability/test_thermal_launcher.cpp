#define main thermal_launcher_main
#include "thermal_launcher.cpp"
#undef main
#include <cassert>
#include <cstdlib>
#include <fstream>
#include <string>

int main() {
    char root[] = "/tmp/vive-thermal-test-XXXXXX";
    assert(mkdtemp(root));
    char resolved[4096]; assert(realpath(root, resolved));
    const std::string base(resolved);
    char paths[12][128] = {};
    assert(!discover(paths, resolved));
    for (unsigned i = 0; i < 12; ++i) {
        std::string dir = base + "/thermal_zone" + std::to_string(40 - i);
        assert(mkdir(dir.c_str(), 0700) == 0);
        std::ofstream(dir + "/type") << kTypes[i] << '\n';
        std::ofstream(dir + "/temp") << "42000\n";
    }
    assert(discover(paths, resolved));
    for (unsigned i = 0; i < 12; ++i)
        assert(std::string(paths[i]) == base + "/thermal_zone" + std::to_string(40 - i) + "/temp");
    std::string extra = base + "/thermal_zone100";
    assert(mkdir(extra.c_str(), 0700) == 0);
    std::ofstream(extra + "/type") << kTypes[0] << '\n';
    std::ofstream(extra + "/temp") << "42000\n";
    assert(!discover(paths, resolved));
    assert(unlink((extra + "/type").c_str()) == 0);
    assert(unlink((extra + "/temp").c_str()) == 0);
    assert(rmdir(extra.c_str()) == 0);
    std::ofstream(base + "/thermal_zone40/temp") << "-274000\n";
    assert(!discover(paths, resolved));
    std::ofstream(base + "/thermal_zone40/temp") << "42000 extra\n";
    assert(!discover(paths, resolved));
    for (unsigned i = 0; i < 12; ++i) {
        std::string dir = base + "/thermal_zone" + std::to_string(40 - i);
        assert(unlink((dir + "/type").c_str()) == 0);
        assert(unlink((dir + "/temp").c_str()) == 0);
        assert(rmdir(dir.c_str()) == 0);
    }
    assert(rmdir(base.c_str()) == 0);
    puts("THERMAL_NAME_MAP_TEST_PASS");
}
