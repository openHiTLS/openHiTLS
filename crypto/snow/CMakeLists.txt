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


set(_snow_sources "")
set(_snow_need_sbox OFF)

if(HITLS_CRYPTO_SNOW3G)
    list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/snow3g.c)
    if(HITLS_CRYPTO_SNOW3G_ARMV8)
        list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/snow3g_aarch64.S)
    else()
        list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/snow3g_core.c)
        set(_snow_need_sbox ON)
    endif()
endif()

if(HITLS_CRYPTO_SNOW5G)
    list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/snow5g.c)
    if(HITLS_CRYPTO_SNOW5G_ARMV8)
        list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/snow5g_aarch64.S)
    else()
        list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/snow5g_core.c)
        set(_snow_need_sbox ON)
    endif()
endif()

if(_snow_need_sbox)
    list(APPEND _snow_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/snow_sbox.c)
endif()

add_library(_hitls_crypto_snow OBJECT ${_snow_sources})

target_link_libraries(_hitls_crypto_snow
    PUBLIC
        _hitls_crypto_common_include
)

target_include_directories(_hitls_crypto_snow
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

hitls_register_objects(CRYPTO _hitls_crypto_snow)
