cmake_minimum_required(VERSION 3.24)

# Manifest features must be selected before project() loads the vcpkg toolchain.
option(BUILD_TESTING "Configure unit and E2E tests (build with target cnode_tests)" OFF)
option(BUILD_BENCHMARKS "Configure opt-in benchmarks (requires BUILD_TESTING)" OFF)
if(BUILD_TESTING)
    list(APPEND VCPKG_MANIFEST_FEATURES tests)
endif()

project(cnode VERSION 1.0.0 LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CNODE_TARGET_IS_MUSL)
    message(FATAL_ERROR "cnode requires the musl toolchain; run mise run configure")
endif()
if(NOT VCPKG_TARGET_TRIPLET STREQUAL "x64-linux-musl")
    message(FATAL_ERROR "cnode requires the x64-linux-musl vcpkg triplet")
endif()

option(CNODE_ENABLE_LTO "Enable Release link-time optimization" OFF)
option(CNODE_RELEASE_DEBUG_SYMBOLS "Emit Release debug information for split symbols" ON)
option(CNODE_RELEASE_FRAME_POINTERS "Keep Release frame pointers for profiling" ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE ${CNODE_ENABLE_LTO})

add_library(cnode_build_options INTERFACE)
target_compile_features(cnode_build_options INTERFACE cxx_std_20)
target_include_directories(cnode_build_options INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_options(cnode_build_options INTERFACE
    -Wall -Wextra -Wpedantic -Wno-unused-parameter -Wno-mismatched-new-delete
    "$<$<AND:$<CONFIG:Release>,$<BOOL:${CNODE_RELEASE_DEBUG_SYMBOLS}>>:-g>"
    "$<$<AND:$<CONFIG:Release>,$<BOOL:${CNODE_RELEASE_FRAME_POINTERS}>>:-fno-omit-frame-pointer>")

find_package(Threads REQUIRED)
find_package(asio CONFIG REQUIRED)
find_package(tl-expected CONFIG REQUIRED)
find_package(OpenSSL CONFIG REQUIRED)
find_package(ngtcp2 CONFIG REQUIRED)
find_package(nghttp3 CONFIG REQUIRED)
find_package(ZLIB CONFIG REQUIRED COMPONENTS static)
find_package(concurrentqueue CONFIG REQUIRED)
find_package(blake3 CONFIG REQUIRED)
find_package(mimalloc CONFIG REQUIRED)

# Every binary, tests included, replaces malloc/new with mimalloc like the
# daemon; tests observe new/delete through cnode_allocation_hook instead.
add_library(cnode_runtime INTERFACE)
target_link_libraries(cnode_runtime INTERFACE cnode_build_options Threads::Threads
    "$<LINK_LIBRARY:WHOLE_ARCHIVE,mimalloc-static>")

# Asio's inline types and frame allocation policy must agree across all users.
# musl 不定义 __GLIBC__，需显式开启 ASIO_HAS_TIMERFD=1 避免 epoll_reactor
# 退化为整数毫秒 epoll_wait 并导致亚毫秒 QUIC pacing 失真。
add_library(cnode_asio INTERFACE)
target_link_libraries(cnode_asio INTERFACE cnode_runtime asio::asio)
target_compile_definitions(cnode_asio INTERFACE
    ASIO_STANDALONE ASIO_NO_DEPRECATED ASIO_HAS_TIMERFD=1
    ASIO_DISABLE_SMALL_BLOCK_RECYCLING ASIO_DISABLE_AWAITABLE_FRAME_RECYCLING)

set(CNODE_QUIC_LIBRARIES
    ngtcp2::ngtcp2_static ngtcp2::ngtcp2_crypto_boringssl_static nghttp3::nghttp3_static)

set(CNODE_COMMON_SOURCES
    src/common/allocator.cpp
    src/common/linear_regex.cpp
    src/common/rule.cpp
    src/common/session.cpp
    src/common/mux_codec.cpp
)

set(CNODE_GEO_SOURCES
    src/geo/geodata.cpp
)

set(CNODE_SNIFF_SOURCES
    src/sniff/sniffer.cpp
)

set(CNODE_INFRA_BASE_SOURCES
    src/infra/log.cpp
    src/infra/json.cpp
)

set(CNODE_TRANSPORT_SOURCES
    src/transport/async_stream.cpp
    src/transport/stream_settings.cpp
    src/transport/datagram_socket.cpp
    src/transport/tcp_stream.cpp
    src/transport/timeout_scheduler.cpp
    src/transport/tls_context.cpp
    src/transport/ktls.cpp
    src/transport/tls_stream.cpp
    src/transport/reality_tls.cpp
    src/transport/ws_stream.cpp
    src/transport/http1_handshake.cpp
    src/transport/xhttp_session.cpp
    src/transport/xhttp_upload_relay.cpp
    src/transport/h2_frame.cpp
    src/transport/http2_client.cpp
    src/transport/http2_server.cpp
    src/transport/transport_stack.cpp
    src/transport/transport_dialer.cpp
    src/transport/outbound_bind.cpp
    src/transport/xhttp_client.cpp
    src/transport/hysteria_ingress.cpp
    src/transport/hysteria_session.cpp
    src/transport/hysteria_wire.cpp
    src/transport/proxy_protocol.cpp
)

set(CNODE_APP_SOURCES
    src/app/dns.cpp
    src/app/default_dispatcher.cpp
    src/app/udp_flow_dispatcher.cpp
    src/app/user_online_tracker.cpp
    src/app/session_tracking.cpp
    src/app/rate_limiter.cpp
    src/app/relay.cpp
    src/app/inbound_handler.cpp
    src/app/udp_reclaimer.cpp
    src/app/udp_ingress.cpp
    src/app/udp_session_relay.cpp
    src/app/user_store.cpp
    src/app/outbound_handler.cpp
    src/app/tcp_probe_listeners.cpp
    src/app/worker.cpp
    src/app/worker_extension.cpp
    src/app/group_coordinator.cpp
    src/app/session_owner_directory.cpp
    src/app/prepared_inbound.cpp
    src/app/router.cpp
)

set(CNODE_PROXY_SPECS_SOURCES
    src/proxy/anytls/anytls_padding.cpp
    src/proxy/vless/vless_encryption_config.cpp
    src/proxy/vless/vless_encryption_primitives.cpp
)

set(CNODE_PROXY_SOURCES
    src/proxy/outbound.cpp
    src/proxy/register_builtins.cpp
    src/proxy/mux/mux_server.cpp
    src/proxy/mux/xudp.cpp
    src/proxy/vmess/vmess_crypto.cpp
    src/proxy/vmess/body.cpp
    src/proxy/vmess/vmess_inbound.cpp
    src/proxy/vmess/vmess_outbound.cpp
    src/proxy/vless/vless_codec.cpp
    src/proxy/vless/vless_encryption_handshake.cpp
    src/proxy/vless/vless_encryption_ticket.cpp
    src/proxy/vless/vless_encryption_record.cpp
    src/proxy/vless/vless_inbound.cpp
    src/proxy/vless/vless_outbound.cpp
    src/proxy/trojan/trojan_codec.cpp
    src/proxy/trojan/trojan_inbound.cpp
    src/proxy/trojan/trojan_outbound.cpp
    src/proxy/uot/uot.cpp
    src/proxy/hysteria/hysteria_inbound.cpp
    src/proxy/shadowsocks/shadowsocks_protocol.cpp
    src/proxy/shadowsocks/ss_udp.cpp
    src/proxy/shadowsocks/ss_stream.cpp
    src/proxy/shadowsocks/ss_salt_pool.cpp
    src/proxy/shadowsocks/ss_inbound.cpp
    src/proxy/shadowsocks/ss_outbound.cpp
    src/proxy/anytls/anytls_codec.cpp
    src/proxy/anytls/anytls_inbound.cpp
    src/proxy/anytls/anytls_outbound.cpp
    src/proxy/freedom/freedom_outbound.cpp
    src/proxy/blackhole/blackhole_outbound.cpp
)

set(CNODE_INFRA_CONFIG_SOURCES
    src/infra/config.cpp
    src/infra/outbound_config.cpp
)

set(CNODE_API_SOURCES
    src/api/v2board.cpp
)

set(CNODE_CONTROLLER_SOURCES
    src/controller/controller.cpp
)

set(CNODE_BOOTSTRAP_SOURCES
    src/app/bootstrap.cpp
    src/app/startup_inbounds.cpp
    src/app/version.cpp
)

# Strict topological module DAG; each module exposes src/<module> PRIVATE only.
add_library(cnode_common STATIC ${CNODE_COMMON_SOURCES})
target_include_directories(cnode_common PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/common")
# Public hash and AEAD helpers use BoringSSL's crypto API, not TLS or QUIC.
target_link_libraries(cnode_common PUBLIC cnode_asio tl::expected OpenSSL::Crypto)

add_library(cnode_geo STATIC ${CNODE_GEO_SOURCES})
target_include_directories(cnode_geo PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/geo")
target_link_libraries(cnode_geo PUBLIC cnode_common)

add_library(cnode_sniff STATIC ${CNODE_SNIFF_SOURCES})
target_include_directories(cnode_sniff PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/sniff")
target_link_libraries(cnode_sniff PUBLIC cnode_common)

add_library(cnode_infra_base STATIC ${CNODE_INFRA_BASE_SOURCES})
target_include_directories(cnode_infra_base PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/infra")
target_link_libraries(cnode_infra_base
    PUBLIC cnode_runtime tl::expected
    PRIVATE cnode_common concurrentqueue::concurrentqueue ZLIB::ZLIBSTATIC)

add_library(cnode_transport STATIC ${CNODE_TRANSPORT_SOURCES})
target_include_directories(cnode_transport PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/transport")
# Both SSL and QUIC handles stay strictly inside transport.
target_link_libraries(cnode_transport
    PUBLIC cnode_common
    PRIVATE OpenSSL::SSL cnode_infra_base ${CNODE_QUIC_LIBRARIES})
target_precompile_headers(cnode_transport PRIVATE src/pch.hpp)

# Config parsing and protocol execution share the same wire specifications.
# Keep the loader independent of Worker, admission and live protocol state.
add_library(cnode_proxy_specs STATIC ${CNODE_PROXY_SPECS_SOURCES})
target_include_directories(cnode_proxy_specs PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/proxy")
target_link_libraries(cnode_proxy_specs PUBLIC cnode_common PRIVATE cnode_transport BLAKE3::blake3)
target_precompile_headers(cnode_proxy_specs PRIVATE src/pch.hpp)

add_library(cnode_app STATIC ${CNODE_APP_SOURCES})
target_include_directories(cnode_app PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/app")
target_link_libraries(cnode_app
    PUBLIC cnode_common cnode_infra_base cnode_geo cnode_transport
    PRIVATE cnode_sniff)
target_precompile_headers(cnode_app REUSE_FROM cnode_proxy_specs)

add_library(cnode_proxy STATIC ${CNODE_PROXY_SOURCES})
target_include_directories(cnode_proxy PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/proxy")
target_link_libraries(cnode_proxy
    PUBLIC cnode_app cnode_transport cnode_common
    PRIVATE cnode_proxy_specs cnode_infra_base BLAKE3::blake3 ZLIB::ZLIBSTATIC)
target_precompile_headers(cnode_proxy REUSE_FROM cnode_proxy_specs)

add_library(cnode_infra_config STATIC ${CNODE_INFRA_CONFIG_SOURCES})
target_include_directories(cnode_infra_config PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/infra")
target_link_libraries(cnode_infra_config
    PUBLIC cnode_transport cnode_infra_base cnode_common
    PRIVATE cnode_proxy_specs)

add_library(cnode_api STATIC ${CNODE_API_SOURCES})
target_include_directories(cnode_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/api")
target_link_libraries(cnode_api
    PUBLIC cnode_transport cnode_common
    PRIVATE cnode_infra_config cnode_infra_base ZLIB::ZLIBSTATIC)

add_library(cnode_controller STATIC ${CNODE_CONTROLLER_SOURCES})
target_include_directories(cnode_controller PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/controller")
target_link_libraries(cnode_controller
    PUBLIC cnode_asio
    PRIVATE cnode_api cnode_app cnode_infra_config cnode_transport cnode_infra_base cnode_common)

add_library(cnode_bootstrap STATIC ${CNODE_BOOTSTRAP_SOURCES})
target_include_directories(cnode_bootstrap PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/app")
target_link_libraries(cnode_bootstrap
    PUBLIC cnode_runtime
    PRIVATE cnode_controller cnode_api cnode_proxy cnode_app cnode_infra_config
            cnode_transport cnode_infra_base cnode_geo cnode_common)

add_library(cnode_core INTERFACE)
target_link_libraries(cnode_core INTERFACE
    cnode_bootstrap cnode_controller cnode_api cnode_infra_config
    cnode_proxy cnode_app cnode_transport cnode_infra_base
    cnode_sniff cnode_geo cnode_common)

if(NOT DEFINED BUILD_ID OR BUILD_ID STREQUAL "")
    string(TIMESTAMP BUILD_ID "%Y%m%dT%H%M%SZ" UTC)
endif()
set_property(SOURCE src/app/version.cpp
    APPEND PROPERTY COMPILE_DEFINITIONS
    BUILD_ID="${BUILD_ID}"
    BUILD_CHANNEL="$<IF:$<CONFIG:Debug>,debug,release>")

add_executable(cnode src/main.cpp)
target_link_libraries(cnode PRIVATE cnode_bootstrap)

if(NOT BUILD_TESTING)
    return()
endif()
enable_testing()

# Tests are opt-in and never part of the default production build.
find_package(GTest CONFIG REQUIRED)
include(GoogleTest)
add_custom_target(cnode_tests DEPENDS cnode)

# 单元测试、E2E 与基准共用的测试编译选项：Release 下断言同样生效，夹具从源码树读取。
add_library(cnode_test_options INTERFACE)
target_link_libraries(cnode_test_options INTERFACE cnode_runtime OpenSSL::SSL)
target_compile_options(cnode_test_options INTERFACE
    -UNDEBUG
    "-include${CMAKE_CURRENT_SOURCE_DIR}/tests/test_allocation_state.hpp")
target_include_directories(cnode_test_options INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests")
target_compile_definitions(cnode_test_options INTERFACE
    CNODE_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")

add_library(cnode_test_builtins_init OBJECT EXCLUDE_FROM_ALL tests/builtin_protocols_test_init.cpp)
target_link_libraries(cnode_test_builtins_init PRIVATE cnode_build_options)

# Fixtures that observe or fail global new/delete or Buffer/RingDeque raw
# allocations wrap them at link time; __real_* stays the overriding mimalloc.
add_library(cnode_allocation_hook INTERFACE)
target_sources(cnode_allocation_hook INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/tests/allocation_hook.cpp)
target_link_options(cnode_allocation_hook INTERFACE
    -Wl,--wrap=_Znwm -Wl,--wrap=_Znam
    -Wl,--wrap=_ZnwmSt11align_val_t -Wl,--wrap=_ZnamSt11align_val_t
    -Wl,--wrap=_ZnwmRKSt9nothrow_t -Wl,--wrap=_ZnamRKSt9nothrow_t
    -Wl,--wrap=_ZnwmSt11align_val_tRKSt9nothrow_t -Wl,--wrap=_ZnamSt11align_val_tRKSt9nothrow_t
    -Wl,--wrap=_ZdlPv -Wl,--wrap=_ZdaPv -Wl,--wrap=_ZdlPvm -Wl,--wrap=_ZdaPvm
    -Wl,--wrap=_ZdlPvSt11align_val_t -Wl,--wrap=_ZdaPvSt11align_val_t
    -Wl,--wrap=_ZdlPvmSt11align_val_t -Wl,--wrap=_ZdaPvmSt11align_val_t
    -Wl,--wrap=_ZdlPvRKSt9nothrow_t -Wl,--wrap=_ZdaPvRKSt9nothrow_t)

add_library(cnode_buffer_fault_hook INTERFACE)
target_sources(cnode_buffer_fault_hook INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/tests/buffer_fault_hook.cpp)
target_link_options(cnode_buffer_fault_hook INTERFACE
    -Wl,--wrap=cnode_buffer_alloc -Wl,--wrap=cnode_buffer_free
    -Wl,--wrap=mi_malloc_aligned)

# 独立链接的特殊单元测试（含 --wrap、allocation_hook、自定义宏/-include 或 fork/dup2）。
# 其余 tests/*_test.cpp 按编译选项分别聚合成 cnode_unit_tests 与 cnode_instrumented_unit_tests，
# 共用 PCH 并通过 gtest_discover_tests 保留逐用例并行执行与独立进程隔离。
function(cnode_unit name)
    cmake_parse_arguments(TEST "" "LIBRARY;PCH_FROM" "SOURCES" ${ARGN})
    if(NOT TEST_LIBRARY)
        set(TEST_LIBRARY cnode_core)
    endif()
    set(target cnode_${name}_test)
    add_executable(${target} EXCLUDE_FROM_ALL tests/${name}_test.cpp ${TEST_SOURCES})
    target_link_libraries(${target} PRIVATE ${TEST_LIBRARY} cnode_test_options GTest::gtest_main)
    if(TEST_PCH_FROM)
        target_precompile_headers(${target} REUSE_FROM ${TEST_PCH_FROM})
    endif()
    add_dependencies(cnode_tests ${target})
    gtest_discover_tests(${target} DISCOVERY_MODE PRE_TEST
        TEST_PREFIX "${name}." PROPERTIES LABELS unit TIMEOUT 90)
endfunction()

set(CNODE_INSTRUMENTED_UNIT_NAMES
    allocator anytls_codec_errors buffer_ownership
    buffer_span_builder dispatcher_cancellation dns_cache dns_datagram
    http_handshake_read_ahead node_transaction quic_stream relay_initial_payload
    substream_inbound_lifecycle tcp_read tls_record_buffer user_online_tracker
    uot_ss2022 vless_udp_framing ss2022_salt_pool worker_relay_backlog)
set(CNODE_INSTRUMENTED_UNIT_SOURCES)
foreach(name IN LISTS CNODE_INSTRUMENTED_UNIT_NAMES)
    list(APPEND CNODE_INSTRUMENTED_UNIT_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/tests/${name}_test.cpp")
endforeach()
add_executable(cnode_instrumented_unit_tests EXCLUDE_FROM_ALL ${CNODE_INSTRUMENTED_UNIT_SOURCES})
target_link_libraries(cnode_instrumented_unit_tests PRIVATE
    cnode_core cnode_allocation_hook cnode_buffer_fault_hook cnode_test_options GTest::gtest_main)
target_precompile_headers(cnode_instrumented_unit_tests PRIVATE src/pch.hpp <gtest/gtest.h>)
add_dependencies(cnode_tests cnode_instrumented_unit_tests)
gtest_discover_tests(cnode_instrumented_unit_tests DISCOVERY_MODE PRE_TEST
    TEST_PREFIX "unit." PROPERTIES LABELS unit TIMEOUT 90)

set(CNODE_ISOLATED_CORE_UNIT_NAMES
    log_format autosign_scheduler_wait startup_inbounds
    inbound_process_errors inbound_transport_admission
    anytls_padding xhttp_upload_stream_slot dns_inflight grpc_hunk user_store_batch)
set(CNODE_ISOLATED_INSTRUMENTED_UNIT_NAMES
    anytls_outbound_lifecycle udp_socket_owner)
set(CNODE_ISOLATED_SEAM_UNIT_NAMES
    awaitable_batch awaitable_task_group shadowsocks_stream_crypto timeout_scheduler vmess_cipher)

set(CNODE_NON_AGGREGATED_UNIT_NAMES
    ${CNODE_INSTRUMENTED_UNIT_NAMES}
    ${CNODE_ISOLATED_CORE_UNIT_NAMES}
    ${CNODE_ISOLATED_INSTRUMENTED_UNIT_NAMES}
    ${CNODE_ISOLATED_SEAM_UNIT_NAMES})

file(GLOB unit_sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/*_test.cpp")
set(CNODE_AGGREGATED_UNIT_SOURCES)
foreach(source IN LISTS unit_sources)
    get_filename_component(name "${source}" NAME_WE)
    string(REGEX REPLACE "_test$" "" name "${name}")
    if(NOT name IN_LIST CNODE_NON_AGGREGATED_UNIT_NAMES)
        list(APPEND CNODE_AGGREGATED_UNIT_SOURCES "${source}")
    endif()
endforeach()
add_executable(cnode_unit_tests EXCLUDE_FROM_ALL ${CNODE_AGGREGATED_UNIT_SOURCES})
target_link_libraries(cnode_unit_tests PRIVATE
    cnode_test_builtins_init cnode_core cnode_test_options GTest::gtest_main
    ngtcp2::ngtcp2_static ngtcp2::ngtcp2_crypto_boringssl_static ZLIB::ZLIBSTATIC)
target_precompile_headers(cnode_unit_tests PRIVATE src/pch.hpp <gtest/gtest.h>)
add_dependencies(cnode_tests cnode_unit_tests)
gtest_discover_tests(cnode_unit_tests DISCOVERY_MODE PRE_TEST
    TEST_PREFIX "unit." PROPERTIES LABELS unit TIMEOUT 90)

# Link wrapping does not change compilation. These tests share the PCH without
# the ngtcp2 and zlib definitions used by the wire-format unit tests.
foreach(name IN LISTS CNODE_ISOLATED_CORE_UNIT_NAMES CNODE_ISOLATED_INSTRUMENTED_UNIT_NAMES)
    cnode_unit(${name} PCH_FROM cnode_instrumented_unit_tests)
endforeach()
foreach(name IN LISTS CNODE_ISOLATED_INSTRUMENTED_UNIT_NAMES)
    target_link_libraries(cnode_${name}_test PRIVATE cnode_buffer_fault_hook)
endforeach()
cnode_unit(awaitable_batch LIBRARY cnode_asio)
cnode_unit(awaitable_task_group LIBRARY cnode_asio)
cnode_unit(shadowsocks_stream_crypto LIBRARY cnode_common SOURCES src/proxy/shadowsocks/shadowsocks_protocol.cpp)
target_link_libraries(cnode_shadowsocks_stream_crypto_test PRIVATE cnode_buffer_fault_hook BLAKE3::blake3)
cnode_unit(timeout_scheduler LIBRARY cnode_asio SOURCES
    src/transport/timeout_scheduler.cpp src/infra/log.cpp)
target_link_libraries(cnode_timeout_scheduler_test PRIVATE
    tl::expected OpenSSL::Crypto concurrentqueue::concurrentqueue ZLIB::ZLIBSTATIC)
cnode_unit(vmess_cipher LIBRARY cnode_asio SOURCES src/proxy/vmess/vmess_crypto.cpp)
target_link_libraries(cnode_vmess_cipher_test PRIVATE tl::expected OpenSSL::Crypto ZLIB::ZLIBSTATIC)

# Small isolated seams do not pull production objects compiled with other macros.
target_compile_options(cnode_awaitable_task_group_test PRIVATE
    "-include${CMAKE_CURRENT_SOURCE_DIR}/tests/async_allocation_fault.hpp")
target_compile_options(cnode_timeout_scheduler_test PRIVATE
    "-include${CMAKE_CURRENT_SOURCE_DIR}/tests/timeout_scheduler_allocation.hpp")

# Keep EVP allocation/error injection visible to the linker, including Release.
foreach(target IN ITEMS cnode_vmess_cipher_test cnode_shadowsocks_stream_crypto_test)
    set_target_properties(${target} PROPERTIES
        INTERPROCEDURAL_OPTIMIZATION OFF INTERPROCEDURAL_OPTIMIZATION_RELEASE OFF)
endforeach()
target_compile_definitions(cnode_vmess_cipher_test PRIVATE CNODE_TEST_CRYPTO_FAULT)
target_link_options(cnode_vmess_cipher_test PRIVATE
    -Wl,--wrap=EVP_MD_CTX_new -Wl,--wrap=EVP_AEAD_CTX_new -Wl,--wrap=EVP_DigestSqueeze)
target_link_options(cnode_shadowsocks_stream_crypto_test PRIVATE
    -Wl,--wrap=EVP_AEAD_CTX_new)
target_link_options(cnode_autosign_scheduler_wait_test PRIVATE
    -Wl,--wrap=timerfd_settime)
foreach(target IN ITEMS cnode_anytls_outbound_lifecycle_test cnode_anytls_padding_test
                        cnode_xhttp_upload_stream_slot_test
                        cnode_awaitable_batch_test cnode_awaitable_task_group_test
                        cnode_dns_inflight_test cnode_grpc_hunk_test
                        cnode_timeout_scheduler_test
                        cnode_udp_socket_owner_test
                        cnode_user_store_batch_test)
    target_link_libraries(${target} PRIVATE cnode_allocation_hook)
endforeach()

# Independent wire peers exercise the real cnode process, not its core archive.
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-sodium CONFIG REQUIRED)
set(CNODE_UDP_WIRE_LIBRARIES unofficial-sodium::sodium BLAKE3::blake3)
add_library(cnode_e2e_support STATIC EXCLUDE_FROM_ALL tests/e2e/support.cpp)
target_link_libraries(cnode_e2e_support PUBLIC
    cnode_test_options cnode_asio GTest::gtest nlohmann_json::nlohmann_json
    OpenSSL::SSL OpenSSL::Crypto)
target_include_directories(cnode_e2e_support PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e)
target_compile_definitions(cnode_e2e_support PUBLIC
    _GNU_SOURCE CNODE_TEST_BINARY="$<TARGET_FILE:cnode>")
set(CNODE_E2E_PCH src/pch.hpp <gtest/gtest.h> <nlohmann/json.hpp> <openssl/ssl.h>)
target_precompile_headers(cnode_e2e_support PRIVATE ${CNODE_E2E_PCH})

function(cnode_e2e name source)
    set(target cnode_e2e_${name})
    add_executable(${target} EXCLUDE_FROM_ALL "${source}")
    target_link_libraries(${target} PRIVATE cnode_e2e_support GTest::gtest_main)
    if(name MATCHES "^udp_" OR name MATCHES "^(quic_udp|quic_fragment_eviction|dial_happy_eyeballs|ss2022_tcp_replay|reference_xray)$")
        target_link_libraries(${target} PRIVATE ${CNODE_UDP_WIRE_LIBRARIES})
    endif()
    add_dependencies(${target} cnode)
    add_dependencies(cnode_tests ${target})
    set(timeout 180)
    if((name MATCHES "^http2_" AND NOT name STREQUAL "http2_deadline")
            OR name STREQUAL "reference_hysteria")
        set(timeout 600)
    elseif(name STREQUAL "config_panel_config")
        set(timeout 300)
    endif()
    gtest_discover_tests(${target} DISCOVERY_MODE PRE_TEST
        TEST_PREFIX "e2e.${name}." PROPERTIES LABELS e2e TIMEOUT ${timeout})
endfunction()

if(BUILD_BENCHMARKS)
    add_custom_target(cnode_benchmarks)
    # tests/<name>_benchmark.cpp → cnode_<name>_benchmark。E2E 基准取 tests/e2e/ 下的源文件，
    # 链接 cnode_e2e_support 并驱动真实 cnode 进程；COUNT_ALLOCATIONS 通过链接期 --wrap
    # 统计 operator new 与 mi_malloc_aligned 调用。
    function(cnode_benchmark name)
        cmake_parse_arguments(BENCHMARK "E2E;COUNT_ALLOCATIONS" "" "LIBRARY" ${ARGN})
        set(target cnode_${name}_benchmark)
        if(BENCHMARK_E2E)
            add_executable(${target} EXCLUDE_FROM_ALL tests/e2e/${name}_benchmark.cpp)
            target_link_libraries(${target} PRIVATE cnode_e2e_support)
            add_dependencies(${target} cnode)
        else()
            add_executable(${target} EXCLUDE_FROM_ALL tests/${name}_benchmark.cpp)
        endif()
        target_link_libraries(${target} PRIVATE ${BENCHMARK_LIBRARY} cnode_test_options GTest::gtest_main)
        if(BENCHMARK_COUNT_ALLOCATIONS)
            target_sources(${target} PRIVATE tests/benchmark_memory.cpp)
            target_link_options(${target} PRIVATE
                "-Wl,--wrap=_Znwm" "-Wl,--wrap=_Znam"
                "-Wl,--wrap=_ZnwmSt11align_val_t" "-Wl,--wrap=_ZnamSt11align_val_t"
                "-Wl,--wrap=mi_malloc_aligned")
        endif()
        add_dependencies(cnode_benchmarks ${target})
        gtest_discover_tests(${target} DISCOVERY_MODE PRE_TEST
            TEST_PREFIX "benchmark." PROPERTIES LABELS benchmark RUN_SERIAL TRUE TIMEOUT 180)
    endfunction()

    cnode_benchmark(allocator_append LIBRARY cnode_common)
    cnode_benchmark(tls_throughput E2E)
    cnode_benchmark(hysteria_throughput E2E LIBRARY ${CNODE_QUIC_LIBRARIES})
    cnode_benchmark(protocol_throughput E2E LIBRARY ${CNODE_QUIC_LIBRARIES} ${CNODE_UDP_WIRE_LIBRARIES})
    cnode_benchmark(tcp_receive LIBRARY cnode_transport)
    foreach(name IN ITEMS executor tcp_send)
        cnode_benchmark(${name} LIBRARY cnode_test_builtins_init cnode_core)
    endforeach()
    foreach(name IN ITEMS udp_send runtime_sampling protocol_codec)
        cnode_benchmark(${name} COUNT_ALLOCATIONS LIBRARY cnode_test_builtins_init cnode_core)
    endforeach()
    foreach(name IN ITEMS shadowsocks_identity shadowsocks_udp_identity)
        cnode_benchmark(${name} COUNT_ALLOCATIONS LIBRARY cnode_core)
    endforeach()
endif()

file(GLOB e2e_sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/*.cpp")
list(FILTER e2e_sources EXCLUDE REGEX "/(support|reference_[^/]+|anytls_sessions_reference|[^/]+_benchmark)\\.cpp$")
foreach(source IN LISTS e2e_sources)
    get_filename_component(name "${source}" NAME_WE)
    cnode_e2e("${name}" "${source}")
    if(name MATCHES "^quic_" OR name STREQUAL "auth_failure")
        target_link_libraries(cnode_e2e_${name} PRIVATE ${CNODE_QUIC_LIBRARIES})
        # ngtcp2/nghttp3 introduce static-library macros. Build one matching
        # PCH on the first QUIC peer, not on unrelated process tests.
        if(NOT DEFINED quic_pch_target)
            set(quic_pch_target cnode_e2e_${name})
            target_precompile_headers(${quic_pch_target} PRIVATE ${CNODE_E2E_PCH})
        else()
            target_precompile_headers(cnode_e2e_${name} REUSE_FROM ${quic_pch_target})
        endif()
    else()
        target_precompile_headers(cnode_e2e_${name} REUSE_FROM cnode_e2e_support)
    endif()
    if(name STREQUAL "config_panel_failure")
        target_link_libraries(cnode_e2e_${name} PRIVATE cnode_allocation_hook)
    endif()
endforeach()

# Reference binaries are explicit local inputs; configuration never downloads them.
set(CNODE_REFERENCE_GO "" CACHE FILEPATH "Go executable for reference provenance checks")
set(CNODE_REFERENCE_XRAY "" CACHE FILEPATH "Pinned Xray reference executable")
set(CNODE_REFERENCE_ANYTLS_CLIENT "" CACHE FILEPATH "Pinned AnyTLS reference client")
set(CNODE_REFERENCE_ANYTLS_SERVER "" CACHE FILEPATH "Pinned AnyTLS reference server")
set(CNODE_REFERENCE_HYSTERIA1 "" CACHE FILEPATH "Pinned Hysteria v1 reference executable")
set(CNODE_REFERENCE_HYSTERIA2 "" CACHE FILEPATH "Pinned Hysteria v2 reference executable")
foreach(group IN ITEMS xray anytls hysteria)
    if(group STREQUAL "xray")
        set(references CNODE_REFERENCE_XRAY)
    elseif(group STREQUAL "anytls")
        set(references CNODE_REFERENCE_ANYTLS_CLIENT CNODE_REFERENCE_ANYTLS_SERVER)
    else()
        set(references)
        foreach(reference IN ITEMS CNODE_REFERENCE_HYSTERIA1 CNODE_REFERENCE_HYSTERIA2)
            if(NOT "${${reference}}" STREQUAL "")
                list(APPEND references ${reference})
            endif()
        endforeach()
    endif()
    set(enabled OFF)
    foreach(reference IN LISTS references)
        if(NOT "${${reference}}" STREQUAL "")
            set(enabled ON)
        endif()
    endforeach()
    if(NOT enabled)
        continue()
    endif()
    list(APPEND references CNODE_REFERENCE_GO)
    foreach(reference IN LISTS references)
        if(NOT EXISTS "${${reference}}" OR IS_DIRECTORY "${${reference}}")
            message(FATAL_ERROR "${reference} must name an existing executable for ${group} E2E")
        endif()
    endforeach()
    cnode_e2e(reference_${group} "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/reference_${group}.cpp")
    foreach(reference IN LISTS references)
        target_compile_definitions(cnode_e2e_reference_${group} PRIVATE
            ${reference}="${${reference}}")
    endforeach()
    if(group STREQUAL "anytls")
        cnode_e2e(anytls_reference_padding_frame
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/anytls_padding_frame.cpp")
        target_compile_definitions(cnode_e2e_anytls_reference_padding_frame PRIVATE
            CNODE_REFERENCE_ANYTLS_CLIENT="${CNODE_REFERENCE_ANYTLS_CLIENT}"
            CNODE_REFERENCE_GO="${CNODE_REFERENCE_GO}")
        cnode_e2e(anytls_sessions_reference
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/anytls_sessions_reference.cpp")
        target_compile_definitions(cnode_e2e_anytls_sessions_reference PRIVATE
            CNODE_REFERENCE_GO="${CNODE_REFERENCE_GO}"
            CNODE_REFERENCE_ANYTLS_CLIENT="${CNODE_REFERENCE_ANYTLS_CLIENT}"
            CNODE_REFERENCE_ANYTLS_SERVER="${CNODE_REFERENCE_ANYTLS_SERVER}")
    endif()
endforeach()
