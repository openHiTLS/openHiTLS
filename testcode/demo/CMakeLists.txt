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

project(demo)

message(status "HITLS_ROOT: ${HITLS_ROOT}")
set(HITLS_ROOT ../..)
set(HITLS_INCLUDE ${HITLS_ROOT}/include/bsl
                  ${HITLS_ROOT}/include/crypto
                  ${HITLS_ROOT}/include/tls
                  ${HITLS_ROOT}/include/pki
                  ${HITLS_ROOT}/include/auth
                  ${HITLS_ROOT}/config/macro_config
                  ${HITLS_ROOT}/build/config)

if(CUSTOM_CFLAGS)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${CUSTOM_CFLAGS}")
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

add_library(DEMO_INTF INTERFACE)
target_compile_options(DEMO_INTF INTERFACE -g)
target_link_directories(DEMO_INTF INTERFACE ${HITLS_ROOT}/build)

target_link_libraries(DEMO_INTF INTERFACE hitls_tls hitls_pki hitls_auth hitls_crypto hitls_bsl pthread dl)
target_include_directories(DEMO_INTF INTERFACE ${HITLS_INCLUDE})

file(GLOB TESTS "*.c")

set(HITLS_BUILD_CONFIG ${CMAKE_CURRENT_SOURCE_DIR}/../../build/config/hitls_build_config.h)
set(HITLS_TLS_MTC_ENABLED OFF)
if(EXISTS ${HITLS_BUILD_CONFIG})
    file(READ ${HITLS_BUILD_CONFIG} HITLS_BUILD_CONFIG_CONTENT)
    string(REGEX MATCH "(^|\n)#define[ \t]+HITLS_TLS_MTC($|[ \t\r\n])" HITLS_TLS_MTC_DEFINE "${HITLS_BUILD_CONFIG_CONTENT}")
    if(HITLS_TLS_MTC_DEFINE)
        set(HITLS_TLS_MTC_ENABLED ON)
    endif()
endif()
if(NOT HITLS_TLS_MTC_ENABLED)
    list(REMOVE_ITEM TESTS ${CMAKE_CURRENT_SOURCE_DIR}/mtc_tls13_demo.c)
    list(REMOVE_ITEM TESTS ${CMAKE_CURRENT_SOURCE_DIR}/mtc_tls13_server.c)
    list(REMOVE_ITEM TESTS ${CMAKE_CURRENT_SOURCE_DIR}/mtc_tls13_adaptive_demo.c)
    list(REMOVE_ITEM TESTS ${CMAKE_CURRENT_SOURCE_DIR}/mtc_tls13_adaptive_server.c)
    list(REMOVE_ITEM TESTS ${CMAKE_CURRENT_SOURCE_DIR}/mtc_tls13_adaptive_client.c)
endif()

foreach(testcase ${TESTS})
    get_filename_component(testname ${testcase} NAME_WLE)
    add_executable(${testname} ${testcase})
    target_link_libraries(${testname} PRIVATE DEMO_INTF)
endforeach()

foreach(rfc9973_demo example_tls13_rfc9973_client example_tls13_rfc9973_server)
    target_include_directories(${rfc9973_demo} PRIVATE
                               ${HITLS_ROOT}/tls/include
                               ${HITLS_ROOT}/bsl/sal/include)
endforeach()

# es_raw_dump compiles entropy sources in-tree for its per-source modes and
# reaches internal headers for the production-path merged capture. Hidden
# visibility keeps those in-tree copies from preempting the same symbols inside
# libhitls_crypto under ELF global binding.
if(TARGET example_es_raw_dump)
    target_compile_options(example_es_raw_dump PRIVATE -fvisibility=hidden)
    # Private to this target: the in-tree entropy sources and the internal
    # headers they pull in.
    target_include_directories(example_es_raw_dump PRIVATE
                               ${HITLS_ROOT}/crypto/include
                               ${HITLS_ROOT}/crypto/entropy/include
                               ${HITLS_ROOT}/crypto/entropy/src
                               ${HITLS_ROOT}/crypto/sha3/include
                               ${HITLS_ROOT}/bsl/list/include
                               ${HITLS_ROOT}/bsl/err/include)
endif()
