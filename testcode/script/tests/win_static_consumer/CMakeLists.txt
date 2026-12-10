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

cmake_minimum_required(VERSION 3.16)
project(win_static_consumer C)

set(HITLS_BUILD_PROFILE none CACHE STRING "")
set(HITLS_BUILD_STATIC ON CACHE BOOL "")
set(HITLS_BUILD_SHARED OFF CACHE BOOL "")
set(HITLS_BSL_SAL_MEM ON CACHE BOOL "")
set(HITLS_BSL_SAL_NET ON CACHE BOOL "")
set(HITLS_CRYPTO_ENTROPY_BCRYPT ON CACHE BOOL "")
set(HITLS_CRYPTO_DRBG_CTR ON CACHE BOOL "")
set(HITLS_CRYPTO_CMAC_AES ON CACHE BOOL "")
set(HITLS_CRYPTO_EAL ON CACHE BOOL "")
get_filename_component(root "../../../.." ABSOLUTE)
add_subdirectory("${root}" openhitls)

# Consumers must link using only the openHiTLS targets.
add_executable(socket_client client.c)
target_include_directories(socket_client PRIVATE "${root}/include/bsl")
add_executable(entropy_client client.c)
target_compile_definitions(entropy_client PRIVATE HITLS_CRYPTO_ENTROPY)
target_include_directories(entropy_client PRIVATE "${root}/config/macro_config" "${root}/include/bsl"
    "${root}/include/crypto" "${root}/crypto/entropy/include" "${root}/crypto/entropy/src")
if(HITLS_BUNDLE_LIB)
    target_link_libraries(socket_client PRIVATE hitls-static)
    target_link_libraries(entropy_client PRIVATE hitls-static)
else()
    target_link_libraries(socket_client PRIVATE hitls_bsl-static)
    target_link_libraries(entropy_client PRIVATE hitls_crypto-static)
endif()
