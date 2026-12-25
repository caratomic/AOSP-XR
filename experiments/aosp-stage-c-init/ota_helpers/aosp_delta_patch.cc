// Zero-brand host CLI wrapper around AOSP open-source bsdiff & puffin (Apache-2.0).
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include "bsdiff/bspatch.h"
#include "puffin/src/file_stream.h"
#include "puffin/src/include/puffin/puffpatch.h"

int main(int argc, char** argv) {
    if (argc != 5) {
        std::cerr << "usage: aosp-delta-patch bsdiff|puff <old> <patch> <new>\n";
        return 2;
    }
    std::string mode(argv[1]);
    if (mode == "bsdiff") {
        return bsdiff::bspatch(argv[2], argv[4], argv[3], nullptr, nullptr);
    }
    if (mode != "puff") {
        std::cerr << "unsupported mode: " << mode << "\n";
        return 2;
    }
    std::ifstream f(argv[3], std::ios::binary);
    if (!f) {
        std::cerr << "failed to open patch: " << argv[3] << "\n";
        return 1;
    }
    std::vector<unsigned char> patch((std::istreambuf_iterator<char>(f)), {});
    auto src_stream = puffin::FileStream::Open(argv[2], true, false);
    auto dst_stream = puffin::FileStream::Open(argv[4], false, true);
    if (!src_stream || !dst_stream) {
        std::cerr << "failed to open source or target stream\n";
        return 1;
    }
    bool ok = puffin::PuffPatch(std::move(src_stream), std::move(dst_stream), patch.data(), patch.size());
    return ok ? 0 : 1;
}
