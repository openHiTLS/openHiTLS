# This file is part of the openHiTLS project.
#
# openHiTLS is licensed under the Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#
#     http://license.coscl.org.cn/MulanPSL2
#
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.


cmake_minimum_required(VERSION 3.16 FATAL_ERROR)

project(openHiTLS C)
include(GNUInstallDirs)

# Global definitions
set(CMVP_INTEGRITYKEY   "b8fc4931453af3285f0f"          CACHE STRING "CMVP integrity key")

# Set CMAKE_MODULE_PATH to include our custom CMake modules
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")
# Include helper functions
include(helpers/hitls_depends_helpers)
include(helpers/hitls_lib_helpers)
# Defined dependencies - Define all dependencies between features
include(hitls_define_dependencies)

# Load preset (if not already loaded) to set options based on selected profile
include(hitls_load_preset)

# Detect platform and set platform-specific options
include(hitls_platform)

# Set compile options and link flags
include(hitls_compile_options)

# Derive all children for each enabled option
hitls_feature_children_derive()

# Derive TLS suite options based on cipher, key exchange and authentication method selections
hitls_tls_suites_derive()

# Derive all dependencies for each enabled option
hitls_feature_dependencies_derive()

# Options - Define all user-configurable options 
#   (fills in defaults for anything not already set by the preset / -D command-line arguments)
include(hitls_options)

# Auto-enable any required ASM features based on enabled options
hitls_auto_enable_asm_features()

# Handle special dependencies(Complex conditions)
# must be handled after all options and dependencies are defined, because it depends on some default options
hitls_special_depends_handle()

# Generate config/hitls_build_config.h to build directory based on template and enabled options 
include(hitls_generate_config_h_file)

# Collect all feature macros to _HITLS_ALL_FEATURE_MACROS
include(hitls_collect_feature_macros)

# Check for any warnings about unsatisfied dependencies and print them to the user
include(hitls_config_check)

# Apply all enabled macros as global compile definitions
add_compile_definitions(${_HITLS_ALL_FEATURE_MACROS})
include(helpers/hitls_ca_dir)
hitls_resolve_ca_dir(_hitls_ca_dir "${HITLS_DEFAULT_CA_DIR}" "${HITLS_WINDOWS_CA_DIR}")
# The POSIX default CA path is relative to the install prefix.
if(NOT HITLS_BSL_SAL_WINDOWS)
    add_compile_definitions(OPENHITLSDIR="${CMAKE_INSTALL_PREFIX}/")
endif()
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DCMVP_INTEGRITYKEY='\"${CMVP_INTEGRITYKEY}\"'")
# Define common include directories for all targets
include_directories(${PROJECT_SOURCE_DIR}/config/macro_config)
include_directories(${CMAKE_BINARY_DIR}/config)

option(SDV_WINDOWS_TEST_DLL "Build test-only DLLs for Windows SDV fault injection" OFF)
if(SDV_WINDOWS_TEST_DLL)
    # Keep the guard before all install rules, including headers and import libraries.
    if(CMAKE_VERSION VERSION_LESS 3.21)
        install(CODE [[message(FATAL_ERROR "Cannot install the instrumented SDV SDK")]])
    else()
        install(CODE [[message(FATAL_ERROR "Cannot install the instrumented SDV SDK")]] ALL_COMPONENTS)
    endif()
endif()

# Build all targets
include(hitls_build_targets)

if(SDV_WINDOWS_TEST_DLL)
    include(testcode/framework/stub/win_stubs.cmake)
endif()

if(HITLS_BUILD_BENCHMARK)
    add_subdirectory(testcode/benchmark)
endif()

# Generate build information files if enabled
if(HITLS_BUILD_GEN_INFO)
    include(hitls_gen_info)
endif()

# Install public headers
if(HITLS_PKI_MTC)
    install(DIRECTORY ${CMAKE_SOURCE_DIR}/include/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/hitls
        FILES_MATCHING PATTERN "*.h")
else()
    install(DIRECTORY ${CMAKE_SOURCE_DIR}/include/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/hitls
        FILES_MATCHING
        PATTERN "hitls_pki_mtc.h" EXCLUDE
        PATTERN "*.h")
endif()
install(FILES ${CMAKE_BINARY_DIR}/config/hitls_feature_config.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/hitls/bsl)
