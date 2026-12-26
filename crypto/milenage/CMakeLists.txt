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

set(_milenage_sources
    ${CMAKE_CURRENT_SOURCE_DIR}/src/milenage.c
    ${CMAKE_CURRENT_SOURCE_DIR}/src/milenage_kernel.c
)
if(HITLS_CRYPTO_MILENAGE_ARMV8)
    list(APPEND _milenage_sources ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/milenage_armv8.S)
endif()

add_library(_hitls_crypto_milenage OBJECT ${_milenage_sources})

target_link_libraries(_hitls_crypto_milenage
    PUBLIC
        _hitls_crypto_common_include
)

target_include_directories(_hitls_crypto_milenage
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

hitls_register_objects(CRYPTO _hitls_crypto_milenage)
