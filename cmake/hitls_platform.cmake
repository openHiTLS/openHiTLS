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

include(CheckTypeSize)
include(CheckCSourceCompiles)
include(TestBigEndian)

function(hitls_detect_int128)
    # Pass options as a target property so try_compile evaluates generator expressions and SHELL: groups.
    add_library(_hitls_int128_options INTERFACE IMPORTED)
    get_directory_property(_options COMPILE_OPTIONS)
    list(APPEND _options ${HITLS_COMPILE_OPTIONS})
    set_property(TARGET _hitls_int128_options PROPERTY INTERFACE_COMPILE_OPTIONS "${_options}")
    list(APPEND CMAKE_REQUIRED_LIBRARIES _hitls_int128_options)
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    set(_configs "${CMAKE_CONFIGURATION_TYPES}")
    if(NOT _configs)
        set(_configs "${CMAKE_BUILD_TYPE}")
    endif()
    # All configurations share the generated platform header.
    foreach(CMAKE_TRY_COMPILE_CONFIGURATION IN ITEMS ${_configs} "")
        if(_configs AND NOT CMAKE_TRY_COMPILE_CONFIGURATION)
            continue()
        endif()
        unset(_hitls_compiler_has_int128 CACHE)
        check_c_source_compiles("int main(void) { return sizeof(__int128_t) != 16 || sizeof(__uint128_t) != 16; }"
            _hitls_compiler_has_int128)
        if(NOT _hitls_compiler_has_int128)
            break()
        endif()
    endforeach()
    if(HITLS_PLATFORM_INT128 AND NOT _hitls_compiler_has_int128)
        message(FATAL_ERROR "HITLS_PLATFORM_INT128=ON requires target compiler support for __int128_t and __uint128_t")
    endif()
endfunction()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(HITLS_BSL_SAL_LINUX     ON CACHE BOOL "")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin") 
    set(HITLS_BSL_SAL_DARWIN    ON CACHE BOOL "")
    set(HITLS_CRYPTO_AUXVAL     OFF CACHE BOOL "")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(HITLS_BSL_SAL_WINDOWS   ON CACHE BOOL "")
    set(HITLS_CRYPTO_AUXVAL     OFF CACHE BOOL "")
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Windows")
    # A MinGW-w64 compiler together with a CMake that does not configure for Windows (the MSYS or
    # Cygwin build of CMake, or a cross compiler given without CMAKE_SYSTEM_NAME) would select the
    # wrong platform layer and fail later with misleading errors.
    execute_process(COMMAND ${CMAKE_C_COMPILER} -dumpmachine
        OUTPUT_VARIABLE _hitls_target_machine ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(_hitls_target_machine MATCHES "mingw")
        message(FATAL_ERROR "The compiler targets Windows (${_hitls_target_machine}) but CMake configures "
                "for ${CMAKE_SYSTEM_NAME}. Use the MinGW-w64 build of CMake (MSYS2 package "
                "mingw-w64-x86_64-cmake), or pass "
                "-DCMAKE_TOOLCHAIN_FILE=cmake/toolchain/x86_64-windows-mingw-gcc.cmake when cross compiling.")
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Windows" AND NOT HITLS_BSL_SAL_WINDOWS)
    message(FATAL_ERROR "HITLS_BSL_SAL_WINDOWS cannot be switched off when building for Windows.")
endif()
if(HITLS_BSL_SAL_WINDOWS AND NOT CMAKE_SYSTEM_NAME STREQUAL "Windows")
    message(FATAL_ERROR "HITLS_BSL_SAL_WINDOWS is the Windows system abstraction layer and "
            "is not available on ${CMAKE_SYSTEM_NAME}.")
endif()

if(HITLS_BSL_SAL_WINDOWS)
    # Windows is supported with the MinGW-w64 toolchains (GCC or Clang) only.
    if(NOT MINGW)
        message(FATAL_ERROR "MSVC is not supported. Build openHiTLS for Windows with a MinGW-w64 toolchain "
                "(for example from an MSYS2 MINGW64 shell with -G Ninja).")
    endif()
    string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _hitls_win_processor)
    if(_hitls_win_processor STREQUAL "")
        # A cross build may specify just the Windows compiler and system name.
        include(CheckCSourceCompiles)
        check_c_source_compiles("
            #ifndef __x86_64__
            #error Expected an x86_64 compiler target
            #endif
            int main(void) { return 0; }" _hitls_compiler_targets_x64)
        if(_hitls_compiler_targets_x64)
            set(_hitls_win_processor "x86_64")
        endif()
    endif()
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT _hitls_win_processor MATCHES "^(x86_64|amd64|x64)$" OR
       (HITLS_PLATFORM_BITS AND NOT HITLS_PLATFORM_BITS STREQUAL "64"))
        message(FATAL_ERROR "Windows builds require an x86_64 MinGW-w64 target and 64-bit pointers. Check CMAKE_SYSTEM_PROCESSOR.")
    endif()
    if(HITLS_BSL_SAL_LINUX OR HITLS_BSL_SAL_DARWIN OR HITLS_BSL_ASYNC_UCONTEXT)
        message(FATAL_ERROR "POSIX SAL and ucontext are not supported on Windows. Use the Windows SAL and fibers.")
    endif()
    # The assembly implementations follow the System V calling convention and the ELF
    # object format; they cannot be used with the Microsoft x64 ABI.
    if(HITLS_ASM OR HITLS_ASM_X8664 OR HITLS_ASM_X8664_AVX512 OR HITLS_ASM_ARMV8 OR HITLS_ASM_ARMV7 OR
       HITLS_ASM_RISCV64)
        message(FATAL_ERROR "Assembly optimizations are not supported on Windows. "
                "Please build with HITLS_ASM=OFF (default).")
    endif()
    if(HITLS_CRYPTO_CMVP OR HITLS_CRYPTO_CMVP_ISO19790 OR HITLS_CRYPTO_CMVP_SM)
        message(FATAL_ERROR "CMVP builds are not supported on Windows.")
    endif()
    if(HITLS_BUILD_EXE)
        message(FATAL_ERROR "The hitls command line application is not supported on Windows. "
                "Please build with HITLS_BUILD_EXE=OFF (default).")
    endif()
    if(HITLS_BUILD_BENCHMARK)
        message(FATAL_ERROR "The benchmark program is not supported on Windows. "
                "Please build with HITLS_BUILD_BENCHMARK=OFF (default).")
    endif()
    if(HITLS_CRYPTO_ENTROPY_DEVRANDOM OR HITLS_CRYPTO_ENTROPY_GETENTROPY)
        message(FATAL_ERROR "HITLS_CRYPTO_ENTROPY_DEVRANDOM and HITLS_CRYPTO_ENTROPY_GETENTROPY are POSIX "
                "entropy sources. Use HITLS_CRYPTO_ENTROPY_BCRYPT (the Windows default) instead.")
    endif()
elseif(HITLS_CRYPTO_ENTROPY_BCRYPT)
    message(FATAL_ERROR "HITLS_CRYPTO_ENTROPY_BCRYPT is the Windows system entropy source and "
            "is not available on ${CMAKE_SYSTEM_NAME}.")
endif()

# Coroutine backend defaults for the bsl async framework (bsl_async_dev_plan.md M2):
# Linux and macOS default to the POSIX ucontext backend, Windows to the Win32
# fiber backend. Selecting no backend is a supported build:
# BSL_ASYNC_IsSupported() then reports false.
if(DEFINED HITLS_BSL_ASYNC AND NOT HITLS_BSL_ASYNC)
    set(HITLS_BSL_ASYNC_UCONTEXT OFF)
    set(HITLS_BSL_ASYNC_FIBER OFF)
elseif((HITLS_BSL_ASYNC OR HITLS_BSL) AND
       (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_SYSTEM_NAME STREQUAL "Darwin"))
    set(HITLS_BSL_ASYNC_UCONTEXT ON CACHE BOOL "")
elseif((HITLS_BSL_ASYNC OR HITLS_BSL) AND CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(HITLS_BSL_ASYNC_FIBER ON CACHE BOOL "")
endif()

# Endianness(little/big)
if(NOT HITLS_PLATFORM_ENDIAN)
    # Auto-detect endianness if HITLS_PLATFORM_ENDIAN is not explicitly set
    test_big_endian(_IS_BIG_ENDIAN)
    if(_IS_BIG_ENDIAN)
        set(HITLS_PLATFORM_ENDIAN "big" CACHE STRING "Endianness of the target platform (e.g., 'little', 'big')" FORCE)
    else()
        set(HITLS_PLATFORM_ENDIAN "little" CACHE STRING "Endianness of the target platform (e.g., 'little', 'big')" FORCE)
    endif()
endif()
if(HITLS_PLATFORM_ENDIAN STREQUAL "big")
    set(HITLS_BIG_ENDIAN ON)
elseif(HITLS_PLATFORM_ENDIAN STREQUAL "little")
    set(HITLS_BIG_ENDIAN OFF)
elseif(HITLS_PLATFORM_ENDIAN)
    message(FATAL_ERROR "Unsupported HITLS_PLATFORM_ENDIAN: ${HITLS_PLATFORM_ENDIAN}. "
            "Supported values are: 'little', 'big'.")
endif()

# Bits (32/64)
if(NOT HITLS_PLATFORM_BITS)
    # Auto-detect bits if HITLS_PLATFORM_BITS is not explicitly set
    check_type_size("void*" _SIZEOF_VOID_P)
    if(_SIZEOF_VOID_P EQUAL 8)
        set(HITLS_PLATFORM_BITS "64" CACHE STRING "Bitness of the target platform" FORCE)
    else()
        set(HITLS_PLATFORM_BITS "32" CACHE STRING "Bitness of the target platform" FORCE)
    endif()
endif()
if(HITLS_PLATFORM_BITS STREQUAL "64")
    set(HITLS_SIXTY_FOUR_BITS ON)
    set(HITLS_THIRTY_TWO_BITS OFF)
elseif(HITLS_PLATFORM_BITS STREQUAL "32")
    set(HITLS_SIXTY_FOUR_BITS OFF)
    set(HITLS_THIRTY_TWO_BITS ON)
else()
    message(FATAL_ERROR "Unsupported HITLS_PLATFORM_BITS: ${HITLS_PLATFORM_BITS}. "
            "Supported values are: '32', '64'.")
endif()

# ASM support
if(HITLS_ASM_X8664_AVX512)
    message(STATUS "HITLS_ASM_X8664 is auto enabled by HITLS_ASM_X8664_AVX512")
    set(HITLS_ASM_X8664 ON CACHE BOOL "Enable x86_64 assembly optimizations" FORCE)
endif()
if(HITLS_ASM)
    # Auto-detect architecture if no specific ASM arch flag is explicitly enabled
    if(NOT HITLS_ASM_X8664 AND NOT HITLS_ASM_ARMV8 AND NOT HITLS_ASM_ARMV7 AND NOT HITLS_ASM_RISCV64)
        string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _hitls_proc)
        if(_hitls_proc MATCHES "x86_64|amd64")
            set(HITLS_ASM_X8664 ON CACHE BOOL "Enable x86_64 assembly optimizations" FORCE)
            message(STATUS "ASM auto-detected architecture: x86_64")
        elseif(_hitls_proc MATCHES "aarch64|arm64")
            set(HITLS_ASM_ARMV8 ON CACHE BOOL "Enable ARMv8 assembly optimizations" FORCE)
            message(STATUS "ASM auto-detected architecture: ARMv8 (aarch64)")
        elseif(_hitls_proc MATCHES "armv7|armv7l|arm")
            set(HITLS_ASM_ARMV7 ON CACHE BOOL "Enable ARMv7 assembly optimizations" FORCE)
            message(STATUS "ASM auto-detected architecture: ARMv7")
        elseif(_hitls_proc MATCHES "^riscv64")
            set(HITLS_ASM_RISCV64 ON CACHE BOOL "Enable RISC-V 64 assembly optimizations" FORCE)
            message(STATUS "ASM auto-detected architecture: RISC-V 64")
        else()
            message(FATAL_ERROR 
                "HITLS_ASM is ON but no supported ASM architecture detected for processor: ${CMAKE_SYSTEM_PROCESSOR}. "
                "You can disable ASM with HITLS_ASM=OFF, or explicitly set the architecture with "
                "HITLS_ASM_X8664_AVX512/HITLS_ASM_X8664/HITLS_ASM_ARMV8/HITLS_ASM_ARMV7/HITLS_ASM_RISCV64"
            )
        endif()
        unset(_hitls_proc)
    endif()
else()
    if(HITLS_ASM_X8664 OR HITLS_ASM_ARMV8 OR HITLS_ASM_ARMV7 OR HITLS_ASM_RISCV64)
        set(HITLS_ASM ON CACHE BOOL "Enable assembly optimizations" FORCE)
    endif()
endif()

if(HITLS_ASM)
    # Check for conflicting ASM architecture settings
    set(_asm_arch_count 0)
    if(HITLS_ASM_X8664)
        math(EXPR _asm_arch_count "${_asm_arch_count} + 1")
    endif()
    if(HITLS_ASM_ARMV8)
        math(EXPR _asm_arch_count "${_asm_arch_count} + 1")
    endif()
    if(HITLS_ASM_ARMV7)
        math(EXPR _asm_arch_count "${_asm_arch_count} + 1")
    endif()
    if(HITLS_ASM_RISCV64)
        math(EXPR _asm_arch_count "${_asm_arch_count} + 1")
    endif()

    if(_asm_arch_count GREATER 1)
        message(FATAL_ERROR "Cannot enable more than one ASM architecture at the same time. "
            "Please set only one of: HITLS_ASM_X8664/HITLS_ASM_X8664_AVX512, HITLS_ASM_ARMV8, HITLS_ASM_ARMV7, HITLS_ASM_RISCV64")
    endif()
endif()

# Print platform configuration
message(STATUS "")
message(STATUS "========= Platform information =========")
message(STATUS "  Endianness:   ${HITLS_PLATFORM_ENDIAN}")
message(STATUS "  Bitness:      ${HITLS_PLATFORM_BITS}")
if(HITLS_ASM_X8664)
    message(STATUS "  ASM:          x86_64")  
elseif(HITLS_ASM_ARMV8)
    message(STATUS "  ASM:          armv8")
elseif(HITLS_ASM_ARMV7)
    message(STATUS "  ASM:          armv7")
elseif(HITLS_ASM_RISCV64)
    message(STATUS "  ASM:          riscv64")
else()
    message(STATUS "  ASM:          none")
endif()
message(STATUS "========================================")
message(STATUS "")
