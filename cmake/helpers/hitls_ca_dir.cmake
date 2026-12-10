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


# Validate the target path without resolving it against the build host.
function(hitls_resolve_ca_dir result ca_dir legacy_dir)
    if(WIN32)
        string(REPLACE "\\" "/" ca_dir "${ca_dir}")
        string(REPLACE "\\" "/" legacy_dir "${legacy_dir}")
        if("${ca_dir}" STREQUAL "")
            set(ca_dir "${legacy_dir}")
        elseif(NOT "${legacy_dir}" STREQUAL "" AND NOT "${legacy_dir}" STREQUAL "${ca_dir}")
            message(FATAL_ERROR "HITLS_DEFAULT_CA_DIR and HITLS_WINDOWS_CA_DIR disagree")
        endif()
    elseif(NOT "${legacy_dir}" STREQUAL "")
        message(FATAL_ERROR "HITLS_WINDOWS_CA_DIR is Windows-only. Use HITLS_DEFAULT_CA_DIR instead.")
    endif()

    if(NOT "${ca_dir}" STREQUAL "")
        if(WIN32)
            if(NOT ca_dir MATCHES "^([A-Za-z]:/|//[^/]+/[^/]+(/|$))")
                message(FATAL_ERROR "HITLS_DEFAULT_CA_DIR must be an absolute Windows directory")
            endif()
        elseif(NOT ca_dir MATCHES "^/")
            message(FATAL_ERROR "HITLS_DEFAULT_CA_DIR must be an absolute directory")
        endif()
        # A CMake list, generator expression or invalid C literal must never change the trust path.
        if(ca_dir MATCHES "[;#\"\\\\\r\n]" OR ca_dir MATCHES "\\$<")
            message(FATAL_ERROR "HITLS_DEFAULT_CA_DIR contains unsupported characters")
        endif()
    endif()
    set(${result} "${ca_dir}" PARENT_SCOPE)
endfunction()
