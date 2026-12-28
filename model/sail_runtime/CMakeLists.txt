set(VOS_BULK_RUNTIME "" CACHE PATH "Sail source tree for the isolated bulk dump comparison")
if(VOS_BULK_RUNTIME)
    # Select runtime sources and headers together, only in this subdirectory.
    # The generator always uses the installed Sail libraries.
    set(sail_dir "${VOS_BULK_RUNTIME}")
endif()

add_library(sail_runtime
    "${sail_dir}/lib/elf.c"
    "${sail_dir}/lib/elf.h"
    "${sail_dir}/lib/rts.c"
    "${sail_dir}/lib/rts.h"
    "${sail_dir}/lib/sail.c"
    "${sail_dir}/lib/sail.h"
    "${sail_dir}/lib/sail_failure.c"
    "${sail_dir}/lib/sail_failure.h"
    "${sail_dir}/lib/sail_coverage.h"
    "${sail_dir}/lib/cJSON.c"
    "${sail_dir}/lib/cJSON.h"
    "${sail_dir}/lib/sail_config.c"
    "${sail_dir}/lib/sail_config.h"
)

target_include_directories(sail_runtime
    SYSTEM PUBLIC
    "${sail_dir}/lib"
)
target_compile_options(sail_runtime PRIVATE -Wno-extra -Wno-unused)
target_link_libraries(sail_runtime PUBLIC GMP::GMP)
if(VOS_BULK_RUNTIME)
    target_compile_definitions(sail_runtime INTERFACE VOS_QUALIFY_BULK_DUMP)
endif()

if (COVERAGE)
    find_package(Threads REQUIRED)

    # Note, you must run `make` in the ${sail_dir}/lib/coverage
    # directory; it doesn't come precompiled.
    target_link_libraries(sail_runtime
        PUBLIC
            "${sail_dir}/lib/coverage/libsail_coverage.a"
            Threads::Threads
            ${CMAKE_DL_LIBS}
    )
endif()
