cmake_minimum_required(VERSION 3.20)

if (POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif ()

# Registers a doctest executable: add_doctest_exe(<target> SOURCES <src...> [TEST_NAME <name>] [LIBS <lib...>])
function(add_doctest_exe target)
    cmake_parse_arguments(ARG "" "TEST_NAME" "SOURCES;LIBS" ${ARGN})
    if (NOT ARG_TEST_NAME)
        set(ARG_TEST_NAME ${target})
    endif ()
    add_executable(${target} ${ARG_SOURCES})
    target_link_libraries(${target} PRIVATE wpa3_core doctest_headers ${ARG_LIBS})
    set_target_properties(${target} PROPERTIES DISABLE_PRECOMPILE_HEADERS ON)
    add_test(NAME ${ARG_TEST_NAME} COMMAND ${target} WORKING_DIRECTORY $<TARGET_FILE_DIR:${target}>)
endfunction()

include(cmake/awk_files.cmake)
include(cmake/external_libs.cmake)

# mold/lld: applied AFTER FetchContent to avoid contaminating try_compile checks in deps
find_program(MOLD_EXE mold)
execute_process(COMMAND lld --version RESULT_VARIABLE LLD_FOUND OUTPUT_QUIET ERROR_QUIET)
if (DEFINED ENV{LD_LIBRARY_PATH} AND NOT "$ENV{LD_LIBRARY_PATH}" STREQUAL "")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-rpath,$ENV{LD_LIBRARY_PATH}")
endif ()
if (MOLD_EXE)
    add_link_options("-fuse-ld=mold")
    message(STATUS "Using mold linker: ${MOLD_EXE}")
elseif (LLD_FOUND EQUAL 0)
    add_link_options("-fuse-ld=lld")
    message(STATUS "Using LLD linker")
endif ()

include(cmake/dependencies.cmake)
include(cmake/libraries.cmake)
include(cmake/targets.cmake)
include(cmake/coverage.cmake)
include(cmake/asan.cmake)
include(cmake/release.cmake)

set(HOSTAPD_EXTRA_CFLAGS "")
if (EXISTS "/etc/nixos")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(OPENSSL REQUIRED openssl)
    pkg_check_modules(DBUS dbus-1)
    set(HOSTAPD_EXTRA_CFLAGS "${OPENSSL_CFLAGS}")
    if (DBUS_FOUND)
        string(APPEND HOSTAPD_EXTRA_CFLAGS " ${DBUS_CFLAGS}")
    endif ()
    string(REPLACE ";" " " HOSTAPD_EXTRA_CFLAGS "${HOSTAPD_EXTRA_CFLAGS}")
    message(STATUS "NixOS:  OPENSSL_CFLAGS = ${OPENSSL_CFLAGS}")
else ()
    message(STATUS "Standard Linux (Debian/Ubuntu). Not changes in include paths")
endif ()

configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/hostapd_cflags.h.in"
        "${CMAKE_BINARY_DIR}/generated/hostapd_cflags.h"
)
target_include_directories(wpa3_ex_program PRIVATE "${CMAKE_BINARY_DIR}/generated")

include(CheckIncludeFile)
check_include_file("openssl/mac.h" HAVE_OPENSSL_MAC_H)
check_include_file("openssl/core_names.h" HAVE_OPENSSL_CORE_NAMES_H)
if (HAVE_OPENSSL_MAC_H AND HAVE_OPENSSL_CORE_NAMES_H)
    target_compile_definitions(wpa3_ex_program PRIVATE HAVE_OPENSSL_MAC_H)
endif ()

add_executable(${PROJECT_NAME}
        "${CMAKE_CURRENT_SOURCE_DIR}/main.cpp"
        include/config/Run_Config.h
)

target_link_libraries(${PROJECT_NAME} PRIVATE
        -Wl,--whole-archive wpa3_core -Wl,--no-whole-archive
        wpa3_deps
)

set_target_properties(${PROJECT_NAME} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

if (ENABLE_COVERAGE)
    set_target_properties(${PROJECT_NAME} PROPERTIES EXCLUDE_FROM_ALL TRUE)
endif ()

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../tests" "${CMAKE_BINARY_DIR}/tests")
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../tests_manual" "${CMAKE_BINARY_DIR}/tests_manual")
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../result_overview" "${CMAKE_BINARY_DIR}/result_overview_build")
if(NOT CMAKE_CROSSCOMPILING)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../wids" "${CMAKE_BINARY_DIR}/wids_build")
endif()
include(CPack)

# rssi_wizard
add_executable(rssi_wizard
        "${CMAKE_CURRENT_SOURCE_DIR}/src/wizard/rssi_wizard.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/wizard/rssi_condition.cpp"
)
target_compile_definitions(rssi_wizard PRIVATE MAIN_TARGET_BUILD)
target_link_libraries(rssi_wizard PRIVATE
        -Wl,--whole-archive wpa3_core -Wl,--no-whole-archive
        wpa3_deps
)
set_target_properties(rssi_wizard PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)