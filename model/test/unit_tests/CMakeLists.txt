# Generated Sail unit tests and standalone native harnesses. The
# boot-control harness selects the RoT composition explicitly.

# Exercise the emulator's actual parser without initializing the Sail model.
# The controller checks CLI11's conversion diagnostic and exit code, so model
# startup failures or an unrelated bad argument cannot satisfy a refusal case.
add_executable(cli_options_parser "cli_options_parser.cpp" "../../c_emulator/cli_options.cpp")
target_include_directories(cli_options_parser PRIVATE "../../c_emulator")
target_link_libraries(cli_options_parser PRIVATE CLI11)
add_test(NAME "cli_unsigned_parser"
    COMMAND ${CMAKE_COMMAND} -DPARSER=$<TARGET_FILE:cli_options_parser>
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cli_unsigned_parser.cmake")

add_executable(unit_tests
    "main_unit_tests.cpp"
)

target_link_libraries(unit_tests
    PRIVATE riscv_model default_config
)

add_test(
    NAME "unit_tests"
    COMMAND $<TARGET_FILE:unit_tests>
)

add_executable(entropy_observer "entropy_observer.cpp")
target_link_libraries(entropy_observer PRIVATE riscv_model default_config)
add_test(NAME "entropy_observer" COMMAND $<TARGET_FILE:entropy_observer>)

# Run only under the private pipe controller; its capture protocol carries words.
add_executable(entropy_capture "entropy_capture.cpp")
target_link_libraries(entropy_capture PRIVATE riscv_model default_config)

add_executable(block_payload "block_payload.cpp")
target_link_libraries(block_payload PRIVATE riscv_model default_config)
add_test(NAME "block_payload" COMMAND $<TARGET_FILE:block_payload>)
add_test(NAME "block_payload_wrong_expected_byte"
    COMMAND $<TARGET_FILE:block_payload> --wrong-expected-byte)
set_tests_properties(block_payload_wrong_expected_byte PROPERTIES WILL_FAIL TRUE)

add_executable(config_uint64 "config_uint64.cpp")
target_link_libraries(config_uint64 PRIVATE riscv_model_support riscv_config_schema)
add_test(NAME "config_uint64" COMMAND $<TARGET_FILE:config_uint64>)

add_executable(watchdog_join "watchdog_join.cpp")
target_link_libraries(watchdog_join PRIVATE riscv_model default_config)
add_test(NAME "watchdog_join" COMMAND $<TARGET_FILE:watchdog_join>)

# An inverted expectation must reach its intended assertion. Match that
# diagnostic and reject the success line so an unrelated nonzero exit or a
# contradictory result cannot satisfy the test.
add_test(NAME "watchdog_join_retirement_bites"
    COMMAND $<TARGET_FILE:watchdog_join> --negative-retirement-bites)
set_tests_properties(watchdog_join_retirement_bites PROPERTIES
    PASS_REGULAR_EXPRESSION "watchdog join: FAIL no external clock: retirement alone moved the watchdog"
    FAIL_REGULAR_EXPRESSION "watchdog join: window=")
add_test(NAME "watchdog_join_no_reset" COMMAND $<TARGET_FILE:watchdog_join> --negative-no-reset)
set_tests_properties(watchdog_join_no_reset PROPERTIES
    PASS_REGULAR_EXPRESSION
        "watchdog join: FAIL stopped main clock: the bite did not assert the die reset with the core stopped"
    FAIL_REGULAR_EXPRESSION "watchdog join: window=")

# The RoT's boot-control window under the shipped RoT composition and a variant
# whose latch, slot and count are not zero, with the validator's refusals. The
# inverted expectation is registered by the comparison it must reach, as
# watchdog_join's are.
add_executable(boot_control "boot_control.cpp")
target_link_libraries(boot_control PRIVATE riscv_model default_config)
add_test(NAME "boot_control"
    COMMAND $<TARGET_FILE:boot_control> --config "${PROJECT_SOURCE_DIR}/config/verifiedos-rot.json")
add_test(NAME "boot_control_wrong_latch"
    COMMAND $<TARGET_FILE:boot_control> --config "${PROJECT_SOURCE_DIR}/config/verifiedos-rot.json"
            --negative-latch)
set_tests_properties(boot_control_wrong_latch PROPERTIES
    PASS_REGULAR_EXPRESSION "boot control: FAIL variant: the latch is not its configured value"
    FAIL_REGULAR_EXPRESSION "boot control: shipped")

# The reset campaign runs as BLOCK_RESET_SHARDS entries in parallel. `--shard I/N`
# runs the cases whose ordinal in the campaign's enumeration is congruent to I - 1
# modulo N, so the entries registered here run every case exactly once between
# them, and each checks its own share and the enumeration's totals. With no
# argument the binary runs every case. The inverted expectations are registered by
# the check each must reach in the campaign's first case, as watchdog_join's are,
# so a crash or a usage error cannot pass as the expected failure.
add_executable(block_reset "block_reset.cpp")
target_link_libraries(block_reset PRIVATE riscv_model default_config)
set(BLOCK_RESET_SHARDS 4)
foreach(shard RANGE 1 ${BLOCK_RESET_SHARDS})
    add_test(NAME "block_reset_shard_${shard}_of_${BLOCK_RESET_SHARDS}"
        COMMAND $<TARGET_FILE:block_reset> --shard ${shard}/${BLOCK_RESET_SHARDS})
endforeach()
add_test(NAME "block_reset_wrong_byte" COMMAND $<TARGET_FILE:block_reset> --negative-byte)
add_test(NAME "block_reset_residual_volatile" COMMAND $<TARGET_FILE:block_reset> --negative-volatile)
set_tests_properties(block_reset_wrong_byte PROPERTIES
    PASS_REGULAR_EXPRESSION "block reset: FAIL command=[^:]*: whole-medium byte comparison failed"
    FAIL_REGULAR_EXPRESSION "block reset: block_bytes=")
set_tests_properties(block_reset_residual_volatile PROPERTIES
    PASS_REGULAR_EXPRESSION "block reset: FAIL command=[^:]*: reset left a volatile buffer byte"
    FAIL_REGULAR_EXPRESSION "block reset: block_bytes=")

# M5.3d: the host backing image across process exit, and the emulator's own
# image options. The inverted expectations are registered by the comparison
# each must reach, as watchdog_join's are, so a crash or a usage error cannot
# pass as the expected failure.
add_executable(block_image "block_image.cpp")
target_link_libraries(block_image PRIVATE riscv_model default_config)
add_test(NAME "block_image" COMMAND $<TARGET_FILE:block_image> --emulator $<TARGET_FILE:sail_riscv_sim>)
add_test(NAME "block_image_wrong_byte" COMMAND $<TARGET_FILE:block_image> --negative-byte)
add_test(NAME "block_image_reloaded_fixture" COMMAND $<TARGET_FILE:block_image> --negative-reload-fixture)
set_tests_properties(block_image_wrong_byte PROPERTIES
    PASS_REGULAR_EXPRESSION "block image child: FAIL reopened medium byte 0 expected"
    FAIL_REGULAR_EXPRESSION "block image: B=")
set_tests_properties(block_image_reloaded_fixture PROPERTIES
    PASS_REGULAR_EXPRESSION "block image child: FAIL reopened medium byte [0-9]+ expected"
    FAIL_REGULAR_EXPRESSION "block image: B=")

# Receipt sink failures can be reproduced without rebuilding generated Sail.
add_executable(block_receipt "block_receipt.cpp" "../../c_emulator/blkdev_image.cpp")
target_include_directories(block_receipt PRIVATE "../../c_emulator")
add_test(NAME "block_receipt" COMMAND $<TARGET_FILE:block_receipt>)

add_executable(memory_dump "memory_dump.cpp")
target_include_directories(memory_dump PRIVATE "../../c_emulator")
target_link_libraries(memory_dump PRIVATE sail_runtime)
add_test(NAME "memory_dump" COMMAND $<TARGET_FILE:memory_dump>)

add_executable(elf_loader_test "elf_loader.cpp")
target_link_libraries(elf_loader_test PRIVATE riscv_model_support)
add_test(NAME "elf_loader" COMMAND $<TARGET_FILE:elf_loader_test>)

# Classify all BF16 representations using the actual vendored SoftFloat macro.
add_executable(bf16_nan "bf16_nan.cpp")
target_include_directories(bf16_nan PRIVATE
    "../../dependencies/softfloat/berkeley-softfloat-3/source/include")
add_test(NAME "bf16_nan" COMMAND $<TARGET_FILE:bf16_nan>)

# Validate inline C++ fast-path helpers against Sail-exact reference arithmetic.
add_executable(fast_ops "fast_ops.cpp")
target_include_directories(fast_ops PRIVATE "../../c_emulator")
add_test(NAME "fast_ops" COMMAND $<TARGET_FILE:fast_ops>)
