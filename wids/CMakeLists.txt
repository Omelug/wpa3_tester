cmake_minimum_required(VERSION 3.20)
project(wids)

if (NOT TARGET nlohmann_json::nlohmann_json)
    include(FetchContent)
    FetchContent_Declare(json
        URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(json)
endif ()

find_package(OpenSSL REQUIRED)
find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "$ENV{HOME}/.nix-profile/lib/pkgconfig:/run/current-system/sw/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
pkg_check_modules(SQLITE3 REQUIRED sqlite3)

# libpcap: comes transitively via wpa3_net_parser -> wpa3_deps when built from root.
# Only needed explicitly when wids is built standalone.
if (NOT TARGET wpa3_net_parser)
    pkg_check_modules(LIBPCAP REQUIRED libpcap)
endif ()

# Core library (everything except main.cpp), reused by tests.
add_library(wids_core STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src/cache.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/kismet.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/report.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/plugins.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/auth_spoof.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/assoc_spoof.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/sae_flood.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/sa_query_dos.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/malformed_eapol1.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/reflection_attack.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/invalid_curve.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/beacon_downgrade.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/bl0ck.cpp
)
target_include_directories(wids_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${SQLITE3_INCLUDE_DIRS}
)
target_link_libraries(wids_core PUBLIC
    ${SQLITE3_LIBRARIES}
    nlohmann_json::nlohmann_json
    OpenSSL::Crypto
)
target_link_directories(wids_core PUBLIC ${SQLITE3_LIBRARY_DIRS})

if (TARGET wpa3_net_parser)
    # Built from root project: net_parser + logger + system carry includes + libpcap transitively.
    target_link_libraries(wids_core PUBLIC wpa3_net_parser wpa3_logger wpa3_system)
else ()
    target_include_directories(wids_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/../wpa3_test/include
        ${LIBPCAP_INCLUDE_DIRS}
    )
    target_link_directories(wids_core PUBLIC ${LIBPCAP_LIBRARY_DIRS})
    target_link_libraries(wids_core PUBLIC ${LIBPCAP_LIBRARIES})
endif ()

set_target_properties(wids_core PROPERTIES CXX_STANDARD 23 CXX_STANDARD_REQUIRED ON)

# Main binary.
add_executable(wids_alerts ${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp)
target_link_libraries(wids_alerts PRIVATE wids_core)
set_target_properties(wids_alerts PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
)

# Tests.
add_executable(wids_tests ${CMAKE_CURRENT_SOURCE_DIR}/test/test_wids.cpp)
target_include_directories(wids_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/build/_deps/doctest-src
)
target_compile_definitions(wids_tests PRIVATE
    WIDS_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/test/test_data"
)
target_link_libraries(wids_tests PRIVATE wids_core)
set_target_properties(wids_tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
)
#FIXME
#add_test(NAME wids_unit COMMAND wids_tests)
