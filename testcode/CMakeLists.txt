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

PROJECT(openHiTLS_TEST)
option(SDV_TLS_FRAME_ONLY "Use the in-process TLS test framework without the HLT process helper" OFF)

set(openHiTLS_SRC "${PROJECT_SOURCE_DIR}/..")
set(OPENHITLS_BUILD_DIR "${openHiTLS_SRC}/build" CACHE PATH "Matching openHiTLS library build")

if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64")
    option(__x86_64__ "x86" ON)
endif()

# Base compiler flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Werror -Wformat=2 -Wno-format-nonliteral -Wno-deprecated-declarations -Wno-unused-but-set-variable")

# Add macOS-specific warning suppression for generated code
if(APPLE)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-sometimes-uninitialized")
    # Fix linker warning: "reducing alignment of section __DATA,__common from 0x8000 to 0x4000"
    # Apple Clang still defaults to -fcommon (unlike GCC 10+ and LLVM Clang 11+)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-common")
    # The SDK locks in a reduced ucontext_t (no embedded __mcontext_data, 56
    # bytes instead of 880) unless _XOPEN_SOURCE is defined before the first
    # system include. The generated suites start with the framework headers,
    # whose <signal.h> pulls in that definition first, so any suite embedding
    # ucontext_t by value would have getcontext/swapcontext write the 824-byte
    # machine context past the allocation. Defining it here (before every
    # include) does not change __DARWIN_C_LEVEL, so Darwin extensions stay
    # visible.
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_XOPEN_SOURCE")
else()
    # Linux/Unix: Enable GNU extensions for RTLD_NEXT and other POSIX features
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_GNU_SOURCE")
endif()

# Detect platform-specific shared library extension
if(WIN32)
    set(SHARED_LIB_EXT ".dll")
elseif(APPLE)
    set(SHARED_LIB_EXT ".dylib")
else()
    set(SHARED_LIB_EXT ".so")
endif()

# Dynamically determine provider library name based on CMVP mode
# This allows testing of ISO19790, SM, or standard providers
if(CUSTOM_CFLAGS MATCHES "-DHITLS_CRYPTO_CMVP_ISO19790")
    set(HITLS_PROVIDER_LIB_NAME "libhitls_iso${SHARED_LIB_EXT}")
    message(STATUS "Provider library: ISO19790 mode (${HITLS_PROVIDER_LIB_NAME})")
elseif(CUSTOM_CFLAGS MATCHES "-DHITLS_CRYPTO_CMVP_SM")
    set(HITLS_PROVIDER_LIB_NAME "libhitls_sm${SHARED_LIB_EXT}")
    message(STATUS "Provider library: SM mode (${HITLS_PROVIDER_LIB_NAME})")
else()
    set(HITLS_PROVIDER_LIB_NAME "libhitls${SHARED_LIB_EXT}")
    message(STATUS "Provider library: Standard mode (${HITLS_PROVIDER_LIB_NAME})")
endif()

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DHITLS_PROVIDER_LIB_NAME=\\\"${HITLS_PROVIDER_LIB_NAME}\\\"")


message(STATUS "System processor :${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "Enable bsl uio sctp :${ENABLE_UIO_SCTP}")
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(STATUS "System architecture: 64")
else()
    message(STATUS "System architecture: 32")
endif()

if(ENABLE_GCOV)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fprofile-arcs -ftest-coverage")
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -lgcov")
    endif()
endif()

if(ENABLE_ASAN)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address -fno-stack-protector -fno-omit-frame-pointer")
endif()

if(ENABLE_UBSAN)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=undefined -fno-omit-frame-pointer")
endif()

if(WIN32 AND NOT CMAKE_CROSSCOMPILING AND CUSTOM_CFLAGS)
    # The full feature list exceeds the Windows shell link command length. It is only needed at compile time.
    separate_arguments(test_compile_options UNIX_COMMAND "${CUSTOM_CFLAGS}")
    add_compile_options(${test_compile_options})
    set(CMAKE_NINJA_FORCE_RESPONSE_FILE ON)
elseif(CUSTOM_CFLAGS)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${CUSTOM_CFLAGS}")
endif()

if(DEBUG)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -O0 -g")
endif()

if(PRINT_TO_TERMINAL)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DPRINT_TO_TERMINAL")
endif()

if(ENABLE_FAIL_REPEAT)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DENABLE_FAIL_REPEAT=${ENABLE_FAIL_REPEAT}")
endif()

if(OS_BIG_ENDIAN)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mbig-endian")
endif()

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_FILE_OFFSET_BITS=64")

string(FIND "${CUSTOM_CFLAGS}" "-DHITLS_PKI" BUILD_PKI)
string(FIND "${CUSTOM_CFLAGS}" "-DHITLS_AUTH" BUILD_AUTH)
string(FIND "${CUSTOM_CFLAGS}" "-DHITLS_CRYPTO" BUILD_CRYPTO)
string(FIND "${CUSTOM_CFLAGS}" "-DHITLS_TLS" BUILD_TLS)

if(WIN32 AND NOT CMAKE_CROSSCOMPILING)
    add_subdirectory(framework/gen_test)
else()
include(ExternalProject)
if(CMAKE_CROSSCOMPILING)
    set(GEN_TESTCASE_CONFIGURE_COMMAND
        ${CMAKE_COMMAND} -E env
        --unset=CMAKE_TOOLCHAIN_FILE
        --unset=CC
        --unset=CXX
        --unset=CFLAGS
        --unset=CXXFLAGS
        ${CMAKE_COMMAND} -DPRINT_TO_TERMINAL=${ENABLE_PRINT} ..
    )
else()
    set(GEN_TESTCASE_CONFIGURE_COMMAND
        ${CMAKE_COMMAND} -DCMAKE_C_FLAGS=${CMAKE_C_FLAGS} -DPRINT_TO_TERMINAL=${ENABLE_PRINT} ..
    )
endif()
# Let the host build tool decide when gen_testcase needs rebuilding.
ExternalProject_Add(gen_testcase
    SOURCE_DIR            ${openHiTLS_SRC}
    PREFIX                ""
    BINARY_DIR            ${openHiTLS_SRC}/testcode/framework/gen_test/build/
    INSTALL_DIR           ""
    UPDATE_COMMAND        ""
    CONFIGURE_COMMAND     ${GEN_TESTCASE_CONFIGURE_COMMAND}
    BUILD_COMMAND         ${CMAKE_COMMAND} --build <BINARY_DIR> --target gen_testcase
    INSTALL_COMMAND       ""
    BUILD_ALWAYS          TRUE
    LOG_BUILD             TRUE
    LOG_DOWNLOAD          TRUE
    EXCLUDE_FROM_ALL      TRUE
    LOG_OUTPUT_ON_FAILURE TRUE
)

endif()

if(WIN32)
    add_library(sdv_win_stub STATIC framework/stub/stub_windows.c)
endif()
add_subdirectory(${openHiTLS_SRC}/testcode/sdv)

if(ENABLE_TLS AND ${BUILD_TLS} GREATER -1)
    add_subdirectory(${openHiTLS_SRC}/testcode/framework/tls)
    if(NOT SDV_TLS_FRAME_ONLY)
        add_subdirectory(${openHiTLS_SRC}/testcode/framework/process)
        if(NOT WIN32 OR CMAKE_CROSSCOMPILING)
            add_dependencies(gen_testcase process)
        endif()
    endif()
endif()

# Async simulation provider test framework (frame_async static library).
# Consumed by the async SDV suites; the provider .so is built by
# testcode/script/build_sdv.sh from the standalone project in framework/async/provider.
add_subdirectory(${openHiTLS_SRC}/testcode/framework/async)