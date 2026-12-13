# SPDX-FileCopyrightText: 2026 tobagin
# SPDX-License-Identifier: AGPL-3.0-only

# Harbor's OpenPak host layer, part of core. Included from src/core/CMakeLists.txt.

# Everything here but the async worker is free of kernel and service code, so the self-check
# below can build it without linking core.
set(HARBOR_OPENPAK_SOURCES
    openpak/account.cpp
    openpak/account.h
    openpak/baas.cpp
    openpak/baas.h
    openpak/baas_blocks.cpp
    openpak/baas_detail.h
    openpak/baas_models.h
    openpak/baas_parsing.cpp
    openpak/baas_requests.cpp
    openpak/bcat.cpp
    openpak/bcat.h
    openpak/boot_connection.cpp
    openpak/boot_connection.h
    openpak/friend_structs.cpp
    openpak/friend_structs.h
    openpak/friends_cache.cpp
    openpak/friends_cache.h
    openpak/network_ceiling.cpp
    openpak/network_profile.cpp
    openpak/network_profile.h
    openpak/olsc.cpp
    openpak/olsc.h
    openpak/olsc_transfer.cpp
    openpak/olsc_transfer.h
    openpak/platform.cpp
    openpak/platform.h
    openpak/presence_state.cpp
    openpak/presence_state.h
    openpak/push.cpp
    openpak/push.h
    openpak/guest_client.cpp
    openpak/guest_client.h
    openpak/guest_ipc_trace.cpp
    openpak/guest_ipc_trace.h
    openpak/bcat_key_patch.cpp
    openpak/bcat_key_patch.h
    openpak/real_firmware.cpp
    openpak/real_firmware.h
    openpak/platform_titles.cpp
    openpak/platform_titles.h
    openpak/secret_store.cpp
    openpak/service_hooks.cpp
    openpak/service_hooks.h
    openpak/secret_store.h
    openpak/session.cpp
    openpak/session.h
    openpak/session_detail.h
)

option(HARBOR_RELAY_LAB "Enable experimental local NEX relay broker" OFF)
if (HARBOR_RELAY_LAB)
    target_sources(core PRIVATE openpak/relay_lab.cpp openpak/relay_lab.h)
    target_compile_definitions(core PRIVATE HARBOR_RELAY_LAB=1)
    add_executable(harbor_relay_route_check EXCLUDE_FROM_ALL
        ../../tools/relay-route-check.cpp openpak/relay_lab.cpp)
    target_link_libraries(harbor_relay_route_check PRIVATE common nlohmann_json::nlohmann_json
                          httplib::httplib OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    if (BOOST_NO_HEADERS)
        target_link_libraries(harbor_relay_route_check PRIVATE Boost::asio)
    else()
        target_link_libraries(harbor_relay_route_check PRIVATE Boost::headers)
    endif()
endif()

target_sources(core PRIVATE
    ${HARBOR_OPENPAK_SOURCES}
    openpak/async_worker.cpp
    openpak/async_worker.h
)

# harbor-openpak-check: the self-check (ceiling signatures, redirect precedence, fail-closed
# families, the CA pin) and a boot connection against a data directory. Off by default.
option(HARBOR_OPENPAK_CHECK "Build harbor-openpak-check" OFF)
if (HARBOR_OPENPAK_CHECK)
    # Guest-process code needs the whole core; the self-check links common only.
    list(REMOVE_ITEM HARBOR_OPENPAK_SOURCES openpak/guest_client.cpp openpak/real_firmware.cpp)
    list(TRANSFORM HARBOR_OPENPAK_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
    add_executable(harbor-openpak-check openpak/check/openpak_check.cpp ${HARBOR_OPENPAK_SOURCES}
                   ${CMAKE_CURRENT_SOURCE_DIR}/hle/service/filesystem/fsp/save_transfer/transfer_crypto.cpp
                   ${CMAKE_CURRENT_SOURCE_DIR}/hle/service/filesystem/fsp/save_transfer/transfer_archive.cpp)
    target_include_directories(harbor-openpak-check PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(harbor-openpak-check PRIVATE common fmt::fmt nlohmann_json::nlohmann_json
                          httplib::httplib OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB)

    # harbor-ksp-key: the saves server's key seed package body key, derived from a console's keys
    # and installed firmware with Harbor's own code, and an end-to-end package check.
    add_executable(harbor-ksp-key
                   hle/service/filesystem/fsp/save_transfer/check/ksp_key_tool.cpp
                   hle/service/filesystem/fsp/save_transfer/check/vma_impl.cpp)
    target_include_directories(harbor-ksp-key PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_source_files_properties(hle/service/filesystem/fsp/save_transfer/check/vma_impl.cpp
                                PROPERTIES COMPILE_OPTIONS -w)
    target_link_libraries(harbor-ksp-key PRIVATE core common frontend_common video_core fmt::fmt)
endif()
