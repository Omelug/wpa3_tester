cmake_minimum_required(VERSION 3.20)

find_package(PkgConfig REQUIRED)

set(ENV{PKG_CONFIG_PATH} "$ENV{HOME}/.nix-profile/lib/pkgconfig:/run/current-system/sw/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
pkg_check_modules(SQLITE3 REQUIRED sqlite3)

# Core library (everything except main.cpp), reused by tests.
add_library(wids_core STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src/cache.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/kismet.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/report.cpp
)
target_include_directories(wids_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${SQLITE3_INCLUDE_DIRS}
)
target_link_libraries(wids_core PUBLIC
    ${SQLITE3_LIBRARIES}
    nlohmann_json::nlohmann_json
)
target_link_directories(wids_core PUBLIC ${SQLITE3_LIBRARY_DIRS})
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
target_link_libraries(wids_tests PRIVATE wids_core)
set_target_properties(wids_tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
)
#FIXME 
#add_test(NAME wids_unit COMMAND wids_tests)
