# SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
# SPDX-License-Identifier: GPL-3.0-or-later

# SPDX-FileCopyrightText: 2018 yuzu Emulator Project
# SPDX-License-Identifier: GPL-2.0-or-later

add_executable(tests
    common/bit_field.cpp
    common/cityhash.cpp
    common/container_hash.cpp
    common/fibers.cpp
    common/host_memory.cpp
    common/param_package.cpp
    common/range_map.cpp
    common/ring_buffer.cpp
    common/scratch_buffer.cpp
    common/undefined_fix.cpp
    common/unique_function.cpp
    core/core_timing.cpp
    core/hle_ipc_domain.cpp
    core/lan_streamer.cpp
    core/nce_patcher_reach.cpp
    core/pico_park.cpp
    core/internal_network/network.cpp
    video_core/memory_tracker.cpp
    video_core/render_pass_attachment.cpp
    video_core/memory_budget.cpp
    input_common/calibration_configuration_job.cpp
)

create_target_directory_groups(tests)

target_link_libraries(tests PRIVATE common core input_common video_core)
target_link_libraries(tests PRIVATE ${PLATFORM_LIBRARIES} Catch2::Catch2WithMain Threads::Threads)

add_test(NAME tests COMMAND tests)

add_executable(texture_cache_stride_selftest
    video_core/texture_cache_stride.cpp
    ../harbor_setup/vma_impl.cpp
)
set_source_files_properties(../harbor_setup/vma_impl.cpp PROPERTIES COMPILE_OPTIONS -w)
target_link_libraries(texture_cache_stride_selftest PRIVATE common "$<LINK_GROUP:RESCAN,core,video_core,audio_core,hid_core,frontend_common>")
add_test(NAME texture_cache_stride_selftest COMMAND texture_cache_stride_selftest)

# needed for vma
if (NOT MSVC)
    target_compile_options(tests PRIVATE
        $<$<COMPILE_LANGUAGE:C,CXX>:-Wno-conversion>
        $<$<COMPILE_LANGUAGE:C,CXX>:-Wno-unused-variable>
        $<$<COMPILE_LANGUAGE:C,CXX>:-Wno-unused-parameter>
        $<$<COMPILE_LANGUAGE:C,CXX>:-Wno-missing-field-initializers>)
endif()
