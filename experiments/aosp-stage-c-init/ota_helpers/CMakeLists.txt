cmake_minimum_required(VERSION 3.19)
project(aosp_ota_helpers C CXX)
set(CMAKE_CXX_STANDARD 17)

set(BSDIFF_DIR "" CACHE PATH "Path to AOSP external/bsdiff")
set(PUFFIN_DIR "" CACHE PATH "Path to AOSP external/puffin")
set(FEC_DIR "" CACHE PATH "Path to AOSP external/fec")

if(BSDIFF_DIR AND PUFFIN_DIR)
    find_package(Protobuf REQUIRED)
    file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/puffin/src)
    execute_process(
        COMMAND ${Protobuf_PROTOC_EXECUTABLE} -I ${PUFFIN_DIR}/.. --cpp_out=${CMAKE_BINARY_DIR} ${PUFFIN_DIR}/src/puffin.proto
        COMMAND_ERROR_IS_FATAL ANY
    )
    set(BS_SRCS brotli_decompressor bspatch bz2_decompressor buffer_file decompressor_interface extents extents_file file logging memory_file patch_reader sink_file utils)
    set(PS_SRCS bit_reader bit_writer huffer huffman_table memory_stream file_stream puff_reader puff_writer puffer puffin_stream puffpatch)
    set(DELTA_SRCS aosp_delta_patch.cc ${CMAKE_BINARY_DIR}/puffin/src/puffin.pb.cc)
    foreach(x ${BS_SRCS})
        list(APPEND DELTA_SRCS ${BSDIFF_DIR}/${x}.cc)
    endforeach()
    foreach(x ${PS_SRCS})
        list(APPEND DELTA_SRCS ${PUFFIN_DIR}/src/${x}.cc)
    endforeach()
    add_executable(aosp-delta-patch ${DELTA_SRCS})
    target_include_directories(aosp-delta-patch PRIVATE ${BSDIFF_DIR}/include ${PUFFIN_DIR}/src/include ${PUFFIN_DIR}/.. ${CMAKE_BINARY_DIR})
    target_compile_definitions(aosp-delta-patch PRIVATE _FILE_OFFSET_BITS=64)
    target_link_libraries(aosp-delta-patch PRIVATE protobuf-lite bz2 brotlidec)
endif()

if(FEC_DIR)
    add_executable(aosp-fec-encode aosp_fec_encode.cc ${FEC_DIR}/init_rs_char.c ${FEC_DIR}/encode_rs_char.c)
    target_include_directories(aosp-fec-encode PRIVATE ${FEC_DIR})
endif()
