cmake_minimum_required(VERSION 3.21)
project(rtc_video_sdk VERSION 2.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(RTC_ENABLE_AUDIO "启用音频编解码、混音与 NetEq" ON)
option(RTC_BUILD_SHARED_SDK "Build pure C++17 shared library librtc_video_sdk.so with hidden internal symbols" ON)
option(RTC_BUILD_SERVERS    "Build companion P2P WS Signaling and MoQ Relay servers" ON)
option(RTC_BUILD_EXAMPLES   "Build complete C++17 SDK usage examples" ON)
option(RTC_BUILD_TESTS      "Build unit, weak-network E2E, and example verification tests" ON)
option(RTC_ENABLE_DCHECK    "Enable RTC_DCHECK and RTC_DCHECK_RUN_ON assertions even when NDEBUG is defined" ON)
set(RTC_SDK_OUTPUT_DIR "${CMAKE_BINARY_DIR}/sdk_out" CACHE PATH
    "Target directory to automatically export SDK headers and libraries after build (empty to disable)")

# 1. 核心依赖库：Threads、OpenSSL、Boost、libsrtp2
find_package(Threads REQUIRED)
find_package(OpenSSL 1.1.1 REQUIRED)
find_package(Boost 1.70 REQUIRED COMPONENTS system thread)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/libsrtp/CMakeLists.txt")
  set(_rtc_saved_build_shared_libs "${BUILD_SHARED_LIBS}")
  set(ENABLE_OPENSSL ON CACHE BOOL "" FORCE)
  set(LIBSRTP_TEST_APPS OFF CACHE BOOL "" FORCE)
  set(ENABLE_WARNINGS OFF CACHE BOOL "" FORCE)
  set(ENABLE_WARNINGS_AS_ERRORS OFF CACHE BOOL "" FORCE)
  set(BUILD_SHARED_LIBS OFF)
  add_subdirectory(third_party/libsrtp EXCLUDE_FROM_ALL)
  set(BUILD_SHARED_LIBS "${_rtc_saved_build_shared_libs}")
  unset(_rtc_saved_build_shared_libs)
  set(RTC_SRTP_TARGET srtp2)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(SRTP2 REQUIRED IMPORTED_TARGET libsrtp2)
  set(RTC_SRTP_TARGET PkgConfig::SRTP2)
endif()

# 2. 核心 C++17 目标对象与静态库（Google C++ 代码风格 + 统一日志 + WebRTC P2P + IETF MoQ）
set(RTC_CORE_SOURCES
  src/rtc_base/logging.cc
  src/rtc_base/json_utils.cc
  src/rtc_base/task_queue.cc
  src/rtc_base/packet_slab_pool.cc
  src/rtc_base/timestamp_extrapolator.cc
  src/modules/rtp_rtcp/rtp_packet.cc
  src/modules/rtp_rtcp/rtp_video_packetizer.cc
  src/modules/rtp_rtcp/rtp_packet_history.cc
  src/modules/rtp_rtcp/flexfec_codec.cc
  src/modules/rtp_rtcp/rtcp_packets.cc
  src/modules/rtp_rtcp/rtcp_session.cc
  src/modules/pacing/pacing_module.cc
  src/modules/congestion_controller/rtp_circuit_breaker.cc
  src/modules/congestion_controller/tmmbr.cc
  src/modules/congestion_controller/goog_cc/goog_cc_controller.cc
  src/modules/congestion_controller/scream/scream_controller.cc
  src/modules/video_coding/video_coding_module.cc
  src/p2p/stun_turn_ice.cc
  src/pc/dtls_srtp_transport.cc
  src/pc/audio_sdp.cc
  src/pc/sctp_data_channel.cc
  src/signaling/wss_signaling_client.cc
  src/moq/quic_congestion_control.cc
  src/moq/asio_quic_transport.cc
  src/moq/http3_webtransport.cc
  src/moq/moq_transport.cc
  src/call/webrtc_p2p_backend.cc
  src/call/audio_transport.cc
  src/sdk/rtc_video_engine_impl.cc
)

if(RTC_ENABLE_AUDIO)
  include(FetchContent)
  if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/opus/CMakeLists.txt")
    set(FETCHCONTENT_SOURCE_DIR_OPUS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/opus")
  endif()
  set(OPUS_BUILD_SHARED_LIBRARY OFF)
  set(OPUS_BUILD_TESTING OFF)
  FetchContent_Declare(opus
    URL https://downloads.xiph.org/releases/opus/opus-1.6.1.tar.gz
        https://ftp.osuosl.org/pub/xiph/releases/opus/opus-1.6.1.tar.gz
    URL_HASH SHA256=6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1)
  FetchContent_MakeAvailable(opus)
  FetchContent_Declare(g722
    URL https://files.pythonhosted.org/packages/d4/a7/376aa9e1ad558a128d5d7c40bbb5162b65efba0fe88b10580365000367be/g722-1.2.9.tar.gz
    URL_HASH SHA256=723cc5e832675afc3005b606a4222e1f7cef120527ebf72b8d68780301650d4c)
  FetchContent_MakeAvailable(g722)
  set(RTC_AUDIO_TARGET opus)
  list(APPEND RTC_CORE_SOURCES ${g722_SOURCE_DIR}/g722_encode.c ${g722_SOURCE_DIR}/g722_decode.c)
  list(APPEND RTC_CORE_SOURCES
    src/modules/audio_coding/audio_codec.cc
    src/modules/audio_coding/neteq.cc
    src/modules/audio_coding/neteq_dsp.cc
    src/modules/audio_coding/audio_pipeline.cc)
endif()

set(RTC_STRICT_CXX_FLAGS -Wall -Wextra -Wshadow -Wnon-virtual-dtor -Wno-unused-parameter)

add_compile_definitions(RTC_ENABLE_AUDIO=$<BOOL:${RTC_ENABLE_AUDIO}>)
add_library(rtc_video_objs OBJECT ${RTC_CORE_SOURCES})
target_include_directories(rtc_video_objs
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_include_directories(rtc_video_objs PRIVATE ${g722_SOURCE_DIR})
target_compile_options(rtc_video_objs PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:${RTC_STRICT_CXX_FLAGS}>")
if(RTC_ENABLE_DCHECK)
  target_compile_definitions(rtc_video_objs PUBLIC RTC_DCHECK_IS_ON=1)
endif()
target_link_libraries(rtc_video_objs
  PUBLIC
    Boost::system
    Boost::thread
    OpenSSL::SSL
    OpenSSL::Crypto
    ${RTC_AUDIO_TARGET}
    ${RTC_SRTP_TARGET}
    Threads::Threads
)
set_target_properties(rtc_video_objs PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

add_library(rtc_video_core STATIC $<TARGET_OBJECTS:rtc_video_objs>)
if(TARGET srtp2)
  add_dependencies(rtc_video_core srtp2)
endif()
target_include_directories(rtc_video_core
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
if(RTC_ENABLE_DCHECK)
  target_compile_definitions(rtc_video_core PUBLIC RTC_DCHECK_IS_ON=1)
endif()
target_link_libraries(rtc_video_core
  PUBLIC
    Boost::system
    Boost::thread
    OpenSSL::SSL
    OpenSSL::Crypto
    ${RTC_AUDIO_TARGET}
    ${RTC_SRTP_TARGET}
    Threads::Threads
)

# 3. 纯现代 C++17 动态库 SDK（仅导出标注 RTC_SDK_API 的 C++17 公共类与工厂函数，隐藏全部内部依赖符号）
if(RTC_BUILD_SHARED_SDK)
  if(WIN32)
    add_library(rtc_video_sdk SHARED ${RTC_CORE_SOURCES})
    target_compile_options(rtc_video_sdk PRIVATE ${RTC_STRICT_CXX_FLAGS})
    if(RTC_ENABLE_DCHECK)
      target_compile_definitions(rtc_video_sdk PRIVATE RTC_DCHECK_IS_ON=1)
    endif()
    target_include_directories(rtc_video_sdk PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${g722_SOURCE_DIR})
  else()
    add_library(rtc_video_sdk SHARED $<TARGET_OBJECTS:rtc_video_objs>)
  endif()
  target_compile_definitions(rtc_video_sdk
    PRIVATE RTC_SDK_SHARED_BUILD=1
    INTERFACE RTC_SDK_SHARED_CONSUME=1
  )
  target_include_directories(rtc_video_sdk
    PUBLIC
      $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
      $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  )
  target_link_libraries(rtc_video_sdk PRIVATE
    $<BUILD_INTERFACE:Boost::system>
    $<BUILD_INTERFACE:Boost::thread>
    $<BUILD_INTERFACE:OpenSSL::SSL>
    $<BUILD_INTERFACE:OpenSSL::Crypto>
    $<BUILD_INTERFACE:${RTC_AUDIO_TARGET}>
    $<BUILD_INTERFACE:${RTC_SRTP_TARGET}>
    $<BUILD_INTERFACE:Threads::Threads>
  )
  set_target_properties(rtc_video_sdk PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
  )
  if(UNIX AND NOT APPLE)
    target_link_options(rtc_video_sdk PRIVATE
      "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/rtc_video_sdk_cpp17.version"
      "-Wl,--exclude-libs,ALL"
    )
  endif()
endif()

# 4. 配套轻量级服务端（P2P WS 信令服务 + 可选内置 STUN/TURN 中继服务 + MoQ QUIC 中继服务）
if(RTC_BUILD_SERVERS)
  add_library(rtc_companion_servers STATIC
    src/server/p2p_ws_signaling_server.cc
    src/server/stun_turn_relay_server.cc
    src/server/embedded_moq_relay.cc
  )
  target_include_directories(rtc_companion_servers PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_options(rtc_companion_servers PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_companion_servers PUBLIC rtc_video_core)

  add_executable(rtc_p2p_ws_signaling_server examples/p2p_ws_signaling_main.cc)
  target_compile_options(rtc_p2p_ws_signaling_server PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_p2p_ws_signaling_server PRIVATE rtc_companion_servers)

  add_executable(rtc_moq_relay_server examples/moq_relay_main.cc)
  target_compile_options(rtc_moq_relay_server PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_moq_relay_server PRIVATE rtc_companion_servers)
endif()

# 5. 全场景现代 C++17 SDK 使用示例（涵盖 WebRTC P2P、IETF MoQ 与浏览器网关/播放器）
if(RTC_BUILD_EXAMPLES AND RTC_BUILD_SERVERS)
  # 5.1 现代 C++17 WebRTC P2P 完整示例（直连 W3C SDP + WS 自动信令）
  add_executable(rtc_example_cpp17_p2p examples/cpp17_webrtc_p2p_full_demo.cc)
  target_compile_options(rtc_example_cpp17_p2p PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_example_cpp17_p2p PRIVATE
    rtc_companion_servers
    rtc_video_core
  )

  # 5.2 现代 C++17 IETF MoQ 多路推流与多路拉流完整示例
  add_executable(rtc_example_cpp17_moq examples/cpp17_moq_multipull_full_demo.cc)
  target_compile_options(rtc_example_cpp17_moq PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_example_cpp17_moq PRIVATE
    rtc_companion_servers
    rtc_video_core
  )

  # 5.3 浏览器 HTML5 <video> WebRTC P2P HTTP 网关与自测示例
  add_executable(rtc_example_browser_p2p
    examples/browser_webrtc_p2p_gateway_demo.cc
  )
  target_compile_options(rtc_example_browser_p2p PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_example_browser_p2p PRIVATE rtc_video_core)

  # 5.4 浏览器 HTML5 <canvas> IETF MoQ (draft-17) WebTransport + WebCodecs 实时播放器与自测示例
  add_executable(rtc_example_browser_moq
    examples/browser_moq_player_demo.cc
  )
  target_compile_options(rtc_example_browser_moq PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_example_browser_moq PRIVATE
    rtc_companion_servers
    rtc_video_core
  )

  # 5.5 桌面屏幕实时采集推流端与低延迟拉流播放端双客户端示例（检测到系统桌面多媒体库时自动构建）
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(SCREEN_CODEC QUIET IMPORTED_TARGET libavcodec libavutil libswscale)
    pkg_check_modules(SCREEN_CAPTURE QUIET IMPORTED_TARGET x11 xext gio-2.0 gio-unix-2.0)
    pkg_check_modules(SCREEN_SDL2 QUIET IMPORTED_TARGET sdl2)
    set(RTC_EXAMPLE_SDK_LIB rtc_video_core)
    if(RTC_BUILD_SHARED_SDK)
      set(RTC_EXAMPLE_SDK_LIB rtc_video_sdk)
    endif()

    if(SCREEN_CODEC_FOUND AND SCREEN_CAPTURE_FOUND)
      add_executable(rtc_screen_push_client examples/screen_push_client.cc)
      target_compile_options(rtc_screen_push_client PRIVATE ${RTC_STRICT_CXX_FLAGS} -Wno-deprecated-declarations)
      target_link_libraries(rtc_screen_push_client PRIVATE
        ${RTC_EXAMPLE_SDK_LIB}
        PkgConfig::SCREEN_CODEC
        PkgConfig::SCREEN_CAPTURE
        Threads::Threads
      )
      if(SCREEN_SDL2_FOUND)
        target_compile_definitions(rtc_screen_push_client PRIVATE RTC_SCREEN_HAS_SDL2=1)
        target_link_libraries(rtc_screen_push_client PRIVATE PkgConfig::SCREEN_SDL2)
      endif()
    endif()

    if(SCREEN_CODEC_FOUND AND SCREEN_SDL2_FOUND)
      add_executable(rtc_screen_pull_client examples/screen_pull_client.cc)
      target_compile_options(rtc_screen_pull_client PRIVATE ${RTC_STRICT_CXX_FLAGS} -Wno-deprecated-declarations)
      target_compile_definitions(rtc_screen_pull_client PRIVATE RTC_SCREEN_HAS_SDL2=1)
      target_link_libraries(rtc_screen_pull_client PRIVATE
        ${RTC_EXAMPLE_SDK_LIB}
        PkgConfig::SCREEN_CODEC
        PkgConfig::SCREEN_SDL2
        Threads::Threads
      )
    endif()
  endif()
endif()

# 6. 单元测试、纯 C++17 动态库隔离验证、弱网端到端（E2E）测试及完整示例验证套件
if(RTC_BUILD_TESTS)
  enable_testing()
  find_package(GTest REQUIRED)

  if(RTC_ENABLE_AUDIO)
    add_executable(neteq_replay EXCLUDE_FROM_ALL tests/neteq_replay.cc)
    target_link_libraries(neteq_replay PRIVATE rtc_video_core)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
      # 仅显式验收时下载并构建独立上游程序，常规构建、安装和测试不依赖上游。
      add_custom_target(verify_neteq
        COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/build_neteq_reference.sh"
                "${CMAKE_BINARY_DIR}" "${opus_SOURCE_DIR}" "$<TARGET_FILE:opus>"
        COMMAND "${CMAKE_COMMAND}" -E env OPENBLAS_NUM_THREADS=1
                python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/compare_neteq.py"
                "${CMAKE_BINARY_DIR}/neteq_reference" "$<TARGET_FILE:neteq_replay>"
                --extra-seed 12345 --extra-seed 1 --save "${CMAKE_BINARY_DIR}/neteq-results"
        COMMAND "${CMAKE_COMMAND}" -E env OPENBLAS_NUM_THREADS=1
                python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/compare_neteq.py"
                "${CMAKE_BINARY_DIR}/neteq_reference" "$<TARGET_FILE:neteq_replay>"
                --seed 2026 --extra-seed 99 --extra-seed 7 --extra-seed 321 --codecs Opus RED
        DEPENDS neteq_replay
        USES_TERMINAL VERBATIM)
    endif()
    add_executable(rtc_audio_tests tests/rtc_audio_tests.cc)
    target_compile_options(rtc_audio_tests PRIVATE ${RTC_STRICT_CXX_FLAGS})
    target_link_libraries(rtc_audio_tests PRIVATE rtc_video_core GTest::gtest_main)
    if(RTC_BUILD_SERVERS)
      target_compile_definitions(rtc_audio_tests PRIVATE RTC_AUDIO_TEST_RELAY)
      target_link_libraries(rtc_audio_tests PRIVATE rtc_companion_servers)
    endif()
    add_test(NAME RtcAudioTests COMMAND rtc_audio_tests)
    set_tests_properties(RtcAudioTests PROPERTIES TIMEOUT 90)
  endif()

  add_executable(rtc_core_unit_tests
    tests/rtc_core_unit_tests.cc
    tests/rtc_rfc_regression_tests.cc
  )
  target_compile_options(rtc_core_unit_tests PRIVATE ${RTC_STRICT_CXX_FLAGS})
  target_link_libraries(rtc_core_unit_tests PRIVATE
    rtc_video_core
    GTest::gtest
    GTest::gtest_main
  )
  add_test(NAME RtcCoreUnitTests COMMAND rtc_core_unit_tests)
  set_tests_properties(RtcCoreUnitTests PROPERTIES TIMEOUT 60)

  if(RTC_BUILD_SHARED_SDK)
    add_executable(rtc_cpp17_shared_sdk_test tests/rtc_cpp17_shared_sdk_test.cc)
    target_compile_options(rtc_cpp17_shared_sdk_test PRIVATE ${RTC_STRICT_CXX_FLAGS})
    target_link_libraries(rtc_cpp17_shared_sdk_test PRIVATE
      rtc_video_sdk
      GTest::gtest
      GTest::gtest_main
    )
    add_test(NAME RtcCpp17SharedSdkTests COMMAND rtc_cpp17_shared_sdk_test)
  endif()

  if(RTC_BUILD_SERVERS)
    add_executable(rtc_e2e_integration_tests tests/rtc_e2e_integration_tests.cc)
    target_compile_options(rtc_e2e_integration_tests PRIVATE ${RTC_STRICT_CXX_FLAGS})
    target_link_libraries(rtc_e2e_integration_tests PRIVATE
      rtc_companion_servers
      rtc_video_core
      GTest::gtest
      GTest::gtest_main
    )
    add_dependencies(rtc_e2e_integration_tests rtc_p2p_ws_signaling_server)
    add_test(NAME RtcE2EIntegrationTests COMMAND rtc_e2e_integration_tests)

    add_executable(rtc_real_cc_benchmark_test tests/rtc_real_cc_benchmark_test.cc)
    target_compile_options(rtc_real_cc_benchmark_test PRIVATE ${RTC_STRICT_CXX_FLAGS})
    target_link_libraries(rtc_real_cc_benchmark_test PRIVATE
      rtc_companion_servers
      rtc_video_core
      GTest::gtest
      GTest::gtest_main
    )
    add_test(NAME RtcRealCongestionControlTests COMMAND rtc_real_cc_benchmark_test)

    add_executable(rtc_industry_weaknet_suite_test tests/rtc_industry_weaknet_suite_test.cc)
    target_compile_options(rtc_industry_weaknet_suite_test PRIVATE ${RTC_STRICT_CXX_FLAGS})
    target_link_libraries(rtc_industry_weaknet_suite_test PRIVATE
      rtc_companion_servers
      rtc_video_core
      GTest::gtest
      GTest::gtest_main
    )
    add_test(NAME RtcIndustryWeakNetSuite COMMAND rtc_industry_weaknet_suite_test)
  endif()

  if(RTC_BUILD_EXAMPLES AND RTC_BUILD_SERVERS)
    if(TARGET rtc_example_cpp17_p2p)
      add_test(NAME SdkExampleCpp17WebRtcP2pFull
        COMMAND rtc_example_cpp17_p2p
      )
    endif()
    if(TARGET rtc_example_cpp17_moq)
      add_test(NAME SdkExampleCpp17MoqMultiPullFull
        COMMAND rtc_example_cpp17_moq
      )
    endif()
    if(TARGET rtc_example_browser_p2p)
      add_test(NAME SdkExampleBrowserHttpP2p
        COMMAND rtc_example_browser_p2p --self-test
      )
    endif()
    if(TARGET rtc_example_browser_moq)
      add_test(NAME SdkExampleBrowserMoqPlayer
        COMMAND rtc_example_browser_moq --self-test
      )
    endif()
    if(TARGET rtc_screen_push_client AND TARGET rtc_screen_pull_client)
      # 让推流端先发完 30 帧，再通知拉流端统计并校验至少 20 帧。
      add_test(NAME SdkExampleScreenShareP2p
        COMMAND bash -c [=[
          "$1" --listen 127.0.0.1:19490 --headless --min-frames 20 &
          pull_pid=$!
          "$2" --peer 127.0.0.1:19490 --capture synthetic --width 640 --height 360 --fps 30 --max-frames 30
          push_rc=$?
          kill -TERM "$pull_pid" 2>/dev/null || true
          wait "$pull_pid" && exit "$push_rc"
        ]=] screen-share "$<TARGET_FILE:rtc_screen_pull_client>" "$<TARGET_FILE:rtc_screen_push_client>"
      )
      set_tests_properties(SdkExampleScreenShareP2p PROPERTIES TIMEOUT 45)
    endif()
  endif()
endif()

# 7. SDK 公共头文件、库文件及 CMake 包安装与编译后自动导出规则
set(RTC_PUBLIC_HEADERS
  ${CMAKE_CURRENT_SOURCE_DIR}/include/rtc_video_types.hpp
  ${CMAKE_CURRENT_SOURCE_DIR}/include/rtc_quic_congestion_control.hpp
  ${CMAKE_CURRENT_SOURCE_DIR}/include/rtc_video_engine.hpp
)

install(FILES ${RTC_PUBLIC_HEADERS}
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  COMPONENT sdk
)

install(TARGETS rtc_video_core
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT sdk
)

if(RTC_ENABLE_AUDIO)
  install(FILES $<TARGET_FILE:opus> DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT sdk)
  install(FILES "${opus_SOURCE_DIR}/COPYING" DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/rtc_video_sdk
    RENAME opus-COPYING COMPONENT sdk)
  install(FILES third_party/neteq/LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/rtc_video_sdk
    RENAME neteq-excitation-LICENSE COMPONENT sdk)
  install(FILES "${g722_SOURCE_DIR}/LICENSE" DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/rtc_video_sdk
    RENAME g722-LICENSE COMPONENT sdk)
endif()
if(TARGET srtp2)
  install(FILES $<TARGET_FILE:srtp2>
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
    COMPONENT sdk
  )
endif()

if(RTC_BUILD_SHARED_SDK)
  install(TARGETS rtc_video_sdk
    EXPORT rtc_video_sdkTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT sdk NAMELINK_COMPONENT sdk
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT sdk
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT sdk
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  )

  install(EXPORT rtc_video_sdkTargets
    FILE rtc_video_sdkTargets.cmake
    NAMESPACE rtc::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/rtc_video_sdk
    COMPONENT sdk
  )

  configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/rtc_video_sdkConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/rtc_video_sdkConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/rtc_video_sdk
  )

  write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/rtc_video_sdkConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
  )

  install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/rtc_video_sdkConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/rtc_video_sdkConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/rtc_video_sdk
    COMPONENT sdk
  )
endif()

if(RTC_BUILD_SERVERS)
  install(TARGETS
    rtc_p2p_ws_signaling_server
    rtc_moq_relay_server
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT servers
  )
endif()

if(NOT "${RTC_SDK_OUTPUT_DIR}" STREQUAL "")
  set(RTC_EXPORT_DEPENDS rtc_video_core)
  if(TARGET srtp2)
    list(APPEND RTC_EXPORT_DEPENDS srtp2)
  endif()
  if(RTC_BUILD_SHARED_SDK)
    list(APPEND RTC_EXPORT_DEPENDS rtc_video_sdk)
  endif()
  add_custom_target(rtc_export_sdk ALL
    COMMAND ${CMAKE_COMMAND} --install "${CMAKE_BINARY_DIR}"
            --config $<CONFIG>
            --prefix "${RTC_SDK_OUTPUT_DIR}"
            --component sdk
    DEPENDS ${RTC_EXPORT_DEPENDS}
    COMMENT "Exporting C++17 SDK headers and libraries to ${RTC_SDK_OUTPUT_DIR}"
  )
endif()
