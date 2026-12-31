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


include_guard(GLOBAL)

function(hitls_filter_missing_paths target)
    set(_missing "")
    foreach(_prop IN LISTS ARGN)
        get_property(_items TARGET ${target} PROPERTY ${_prop})
        set(_removed "")
        foreach(_item IN LISTS _items)
            if(_prop STREQUAL "SOURCES")
                if(_item MATCHES "[$]<")
                    continue()
                endif()
                get_filename_component(_path "${_item}" ABSOLUTE)
                if(EXISTS "${_path}")
                    continue()
                endif()
                get_source_file_property(_generated "${_item}" GENERATED)
                if(_generated)
                    continue()
                endif()
            else()
                # Only unwrap simple BUILD_INTERFACE paths at configure time.
                set(_path "${_item}")
                if(_item MATCHES "^[$]<BUILD_INTERFACE:([^<>]+)>$")
                    set(_path "${CMAKE_MATCH_1}")
                endif()
                if(_path MATCHES "[$]<|>" OR IS_DIRECTORY "${_path}")
                    continue()
                endif()
                string(FIND "${_path}/" "${CMAKE_BINARY_DIR}/" _build_prefix)
                if(_build_prefix EQUAL 0 AND NOT CMAKE_BINARY_DIR STREQUAL CMAKE_SOURCE_DIR)
                    continue()
                endif()
            endif()
            list(APPEND _removed "${_item}")
            list(APPEND _missing "${_path}")
        endforeach()
        if(_removed)
            list(REMOVE_ITEM _items ${_removed})
            set_property(TARGET ${target} PROPERTY ${_prop} "${_items}")
        endif()
    endforeach()
    if(_missing)
        list(REMOVE_DUPLICATES _missing)
        list(JOIN _missing "\n  " _paths)
        message(WARNING "[HiTLS] ${target}: skipping missing files or include directories:\n  ${_paths}")
    endif()
endfunction()

# hitls_register_objects
# -------------------------
# Description:
#   Append an OBJECT library target to the per-module collection variable
#   _HITLS_<library_name>_OBJECTS (stored in the CMake cache as INTERNAL).
#
#   Additionally, sets the per-source-file compiler definition __FILENAME__
#   to the bare filename (e.g. "err.c") for every source in <object_target>,
#   so that runtime error messages show only the filename without any leading
#   directory path components.
function(hitls_register_objects library_name object_target)
    hitls_filter_missing_paths(${object_target} SOURCES INCLUDE_DIRECTORIES INTERFACE_INCLUDE_DIRECTORIES)
    get_target_property(_sources ${object_target} SOURCES)
    if(NOT _sources)
        message(FATAL_ERROR "[HiTLS] ${object_target}: no sources left after trimming")
    endif()

    string(TOLOWER "${library_name}" _module)
    set(_common "_hitls_${_module}_common_include")
    if(TARGET ${_common})
        get_target_property(_filtered ${_common} _HITLS_INCLUDE_FILTERED)
        if(NOT _filtered)
            hitls_filter_missing_paths(${_common} INTERFACE_INCLUDE_DIRECTORIES)
            set_property(TARGET ${_common} PROPERTY _HITLS_INCLUDE_FILTERED TRUE)
        endif()
    endif()

    # If the third parameter is set to ON, target_compile_options is not set.
    if(ARGC GREATER 2 AND ARGV2)
        message(STATUS "Not set target_compile_options for ${object_target}")
    else()
        target_compile_options(${object_target} PRIVATE ${HITLS_COMPILE_OPTIONS} ${_HITLS_ALL_FEATURE_MACROS})
    endif()

    get_property(_current CACHE _G_HITLS_${library_name}_OBJECTS PROPERTY VALUE)
    list(APPEND _current "${object_target}")
    set(_G_HITLS_${library_name}_OBJECTS "${_current}" CACHE INTERNAL "${library_name} object libraries")

    # Set per-source-file __FILENAME__ to the bare filename (no path)
    foreach(_src ${_sources})
        get_filename_component(_basename "${_src}" NAME)
        set_source_files_properties("${_src}" PROPERTIES
            COMPILE_DEFINITIONS "__FILENAME__=\"${_basename}\"")
    endforeach()
endfunction()
