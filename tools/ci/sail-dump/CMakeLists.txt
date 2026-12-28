# SPDX-License-Identifier: Apache-2.0
# Build the same dump consumer and controls without generating an ISA model.
cmake_minimum_required(VERSION 3.26)
project(sail_dump_qualification LANGUAGES C CXX)

set(model "${CMAKE_CURRENT_SOURCE_DIR}/../../../model")
list(APPEND CMAKE_MODULE_PATH "${model}/cmake/modules")
find_package(GMP REQUIRED)
add_subdirectory("${model}/sail_runtime" runtime)

option(VOS_QUALIFY_BULK_DUMP "Exercise Sail's candidate read_mem_bytes API" OFF)
add_executable(dump_control "${model}/test/unit_tests/memory_dump.cpp")
add_executable(dump_measure benchmark.cpp)
foreach(target dump_control dump_measure)
    target_compile_features(${target} PRIVATE cxx_std_17)
    target_include_directories(${target} PRIVATE "${model}/c_emulator")
    target_link_libraries(${target} PRIVATE sail_runtime)
    if(VOS_QUALIFY_BULK_DUMP)
        target_compile_definitions(${target} PRIVATE VOS_QUALIFY_BULK_DUMP)
    endif()
endforeach()
