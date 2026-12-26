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

message(STATUS "Enable bsl: ${ENABLE_BSL}")
message(STATUS "Enable fail repeat: ${ENABLE_FAIL_REPEAT}")
message(STATUS "Enable print: ${ENABLE_PRINT}")

# The library and SDV are configured separately. Check the library's actual trust directory.
include("${openHiTLS_SRC}/cmake/helpers/hitls_ca_dir.cmake")
if(EXISTS "${OPENHITLS_BUILD_DIR}/CMakeCache.txt")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${OPENHITLS_BUILD_DIR}/CMakeCache.txt")
    load_cache("${OPENHITLS_BUILD_DIR}" READ_WITH_PREFIX _sdk_ CMAKE_INSTALL_PREFIX HITLS_DEFAULT_CA_DIR HITLS_WINDOWS_CA_DIR)
    hitls_resolve_ca_dir(_ca_dir "${_sdk_HITLS_DEFAULT_CA_DIR}" "${_sdk_HITLS_WINDOWS_CA_DIR}")
    set(_sdk_prefix "${_sdk_CMAKE_INSTALL_PREFIX}")
else()
    hitls_resolve_ca_dir(_ca_dir "${HITLS_DEFAULT_CA_DIR}" "${HITLS_WINDOWS_CA_DIR}")
    set(_sdk_prefix "${CMAKE_INSTALL_PREFIX}")
endif()
if(NOT "${_ca_dir}" STREQUAL "")
    add_compile_definitions(HITLS_DEFAULT_CA_DIR="${_ca_dir}")
endif()
add_compile_definitions(OPENHITLSDIR="${_sdk_prefix}/")

set(TEST_SOURCE
    ${openHiTLS_SRC}/testcode/framework/gen_test/helper.c
    ${openHiTLS_SRC}/testcode/framework/gen_test/test.c
    ${openHiTLS_SRC}/testcode/framework/crypto/alg_check.c
    ${openHiTLS_SRC}/testcode/framework/crypto/crypto_test_util.c
    ${openHiTLS_SRC}/testcode/framework/common/test_util.c
)

add_library(TEST_INTF INTERFACE)

if(ENABLE_PRINT)
    target_compile_options(TEST_INTF INTERFACE -DPRINT_TO_TERMINAL)
endif()
if(ENABLE_FAIL_REPEAT)
    target_compile_options(TEST_INTF INTERFACE -DFAIL_REPEAT_RUN)
endif()

target_link_directories(TEST_INTF INTERFACE
    ${OPENHITLS_BUILD_DIR}
    ${openHiTLS_SRC}/testcode/output/lib
)

# Link libraries - cross-platform shared library configuration
# Use library names without extensions; CMake handles platform-specific suffixes
# macOS: .dylib, Linux: .so
set(TEST_INTF_LIBS "")


if(ENABLE_TLS AND ${BUILD_TLS} GREATER -1)
    if(WIN32 OR SDV_TLS_FRAME_ONLY)
        # Keep the independent BSL, Crypto and PKI suites buildable on their own.
        list(APPEND TEST_INTF_LIBS hitls_tls)
    else()
        list(APPEND TEST_INTF_LIBS tls_hlt tls_frame hitls_tls rec_wrapper)
    endif()
    set(TLS_TEST_LIBS_ON ON)
endif()

# tls_hlt (linked whenever the TLS test component is on) references
# HITLS_X509_* symbols through its cert callbacks, so the PKI library must be
# linked whenever it was built; ENABLE_PKI only controls which built-in
# testcase suites are generated (same policy as hitls_crypto below).
set(HITLS_PKI_LIB_BASE "${OPENHITLS_BUILD_DIR}/libhitls_pki")
if(${BUILD_PKI} GREATER -1 AND
   (EXISTS "${HITLS_PKI_LIB_BASE}${CMAKE_SHARED_LIBRARY_SUFFIX}" OR
    EXISTS "${HITLS_PKI_LIB_BASE}${CMAKE_STATIC_LIBRARY_SUFFIX}"))
    list(APPEND TEST_INTF_LIBS hitls_pki)
endif()

if(ENABLE_AUTH AND ${BUILD_AUTH} GREATER -1)
    list(APPEND TEST_INTF_LIBS hitls_auth)
endif()

# The common test framework (crypto_test_util.c) always links against the
# crypto library, so link it whenever the library artifact exists. ENABLE_CRYPTO
# only controls which built-in testcase suites are generated. Mini builds
# (HITLS_BUILD_PROFILE=none) advertise crypto feature macros in macros.txt but
# only produce libhitls_bsl, so the existence check keeps them from linking a
# library that is not there.
set(HITLS_CRYPTO_LIB_BASE "${OPENHITLS_BUILD_DIR}/libhitls_crypto")
if(${BUILD_CRYPTO} GREATER -1 AND
   (EXISTS "${HITLS_CRYPTO_LIB_BASE}${CMAKE_SHARED_LIBRARY_SUFFIX}" OR
    EXISTS "${HITLS_CRYPTO_LIB_BASE}${CMAKE_STATIC_LIBRARY_SUFFIX}"))
    list(APPEND TEST_INTF_LIBS hitls_crypto)
endif()

list(APPEND TEST_INTF_LIBS hitls_bsl pthread ${CMAKE_DL_LIBS})
if(WIN32)
    list(APPEND TEST_INTF_LIBS ws2_32 bcrypt sdv_win_stub)
endif()
target_link_libraries(TEST_INTF INTERFACE ${TEST_INTF_LIBS})

# Shared variant inherits all configurations from TEST_INTF
add_library(TEST_INTF_SHARED INTERFACE)
target_link_libraries(TEST_INTF_SHARED INTERFACE TEST_INTF)

set(TEST_INTF_INCLUDE_DIRS
    ${openHiTLS_SRC}/include
    ${openHiTLS_SRC}/testcode/framework/include
    ${openHiTLS_SRC}/testcode/framework/async/include
    ${openHiTLS_SRC}/testcode/framework/crypto
    ${openHiTLS_SRC}/testcode/framework/stub
    ${openHiTLS_SRC}/testcode/framework/tls/func_wrapper/include
    ${openHiTLS_SRC}/testcode/framework/tls/include
    ${openHiTLS_SRC}/testcode/framework/tls/callback/include
    ${openHiTLS_SRC}/testcode/framework/tls/base/include
    ${openHiTLS_SRC}/testcode/framework/tls/resource/include
    ${openHiTLS_SRC}/testcode/framework/tls/rpc/include
    ${openHiTLS_SRC}/testcode/framework/tls/crypt/include
    ${openHiTLS_SRC}/testcode/framework/tls/transfer/include
    ${openHiTLS_SRC}/testcode/framework/tls/frame/src
    ${openHiTLS_SRC}/testcode/framework/tls/msg/include
    ${openHiTLS_SRC}/testcode/framework/tls/io/include
    ${openHiTLS_SRC}/testcode/framework/tls/io/src
    ${openHiTLS_SRC}/bsl/sal/include
    ${openHiTLS_SRC}/bsl/tlv/include
    ${openHiTLS_SRC}/include/bsl
    ${openHiTLS_SRC}/include/tls
    ${openHiTLS_SRC}/include/auth
    ${openHiTLS_SRC}/bsl/log/include
    ${openHiTLS_SRC}/bsl/hash/include
    ${openHiTLS_SRC}/bsl/base64/include
    ${openHiTLS_SRC}/bsl/pem/include
    ${openHiTLS_SRC}/bsl/list/include
    ${openHiTLS_SRC}/bsl/obj/include
    ${openHiTLS_SRC}/bsl/include
    ${openHiTLS_SRC}/bsl/sal/src
    ${openHiTLS_SRC}/bsl/conf/include
    ${openHiTLS_SRC}/include/crypto/
    ${openHiTLS_SRC}/crypto/bn/include/
    ${openHiTLS_SRC}/crypto/bn/src/
    ${openHiTLS_SRC}/crypto/entropy/include/
    ${openHiTLS_SRC}/crypto/sm3/include
    ${openHiTLS_SRC}/crypto/sha3/include
    ${openHiTLS_SRC}/crypto/sha2/include
    ${openHiTLS_SRC}/crypto/sha2/src
    ${openHiTLS_SRC}/crypto/sha1/include
    ${openHiTLS_SRC}/crypto/md5/include
    ${openHiTLS_SRC}/crypto/blake2/include
    ${openHiTLS_SRC}/crypto/pbkdf2/include
    ${openHiTLS_SRC}/crypto/provider/include
    ${openHiTLS_SRC}/crypto/provider/src/mgr
    ${openHiTLS_SRC}/crypto/hkdf/include
    ${openHiTLS_SRC}/crypto/kdf/include
    ${openHiTLS_SRC}/crypto/scrypt/include
    ${openHiTLS_SRC}/crypto/hmac/include
    ${openHiTLS_SRC}/crypto/siphash/include
    ${openHiTLS_SRC}/crypto/aes/include
    ${openHiTLS_SRC}/crypto/sm4/include
    ${openHiTLS_SRC}/crypto/tdes/include
    ${openHiTLS_SRC}/crypto/drbg/include
    ${openHiTLS_SRC}/crypto/drbg/src
    ${openHiTLS_SRC}/crypto/include
    ${openHiTLS_SRC}/crypto/rsa/include
    ${openHiTLS_SRC}/crypto/rsa/src
    ${openHiTLS_SRC}/crypto/eal/src
    ${openHiTLS_SRC}/crypto/eal/include
    ${openHiTLS_SRC}/crypto/ealinit/include
    ${openHiTLS_SRC}/crypto/ealinit/src
    ${openHiTLS_SRC}/crypto/dsa/src
    ${openHiTLS_SRC}/crypto/curve25519/src
    ${openHiTLS_SRC}/crypto/curve25519/include
    ${openHiTLS_SRC}/crypto/chacha20/include
    ${openHiTLS_SRC}/crypto/snow/include
    ${openHiTLS_SRC}/crypto/dsa/include
    ${openHiTLS_SRC}/crypto/dsa/src
    ${openHiTLS_SRC}/crypto/dh/include
    ${openHiTLS_SRC}/crypto/dh/src
    ${openHiTLS_SRC}/crypto/ecc/include
    ${openHiTLS_SRC}/crypto/ecc/src
    ${openHiTLS_SRC}/crypto/ecdh/include
    ${openHiTLS_SRC}/crypto/ecdsa/include
    ${openHiTLS_SRC}/crypto/modes/include
    ${openHiTLS_SRC}/crypto/modes/src
    ${openHiTLS_SRC}/crypto/ecdh/include
    ${openHiTLS_SRC}/crypto/ecdsa/include
    ${openHiTLS_SRC}/crypto/sm2/include
    ${openHiTLS_SRC}/crypto/sm2/src
    ${openHiTLS_SRC}/crypto/sm9/include
    ${openHiTLS_SRC}/crypto/sm9/src
    ${openHiTLS_SRC}/crypto/paillier/include
    ${openHiTLS_SRC}/crypto/paillier/src
    ${openHiTLS_SRC}/crypto/elgamal/include
    ${openHiTLS_SRC}/crypto/elgamal/src
    ${openHiTLS_SRC}/crypto/hbs/include
    ${openHiTLS_SRC}/crypto/hbs/lms/src
    ${openHiTLS_SRC}/crypto/hbs/hss/src
    ${openHiTLS_SRC}/crypto/codecsdata/include
    ${openHiTLS_SRC}/crypto/codecskey/include
    ${openHiTLS_SRC}/crypto/codecskey/src
    ${openHiTLS_SRC}/crypto/entropy/src
    ${openHiTLS_SRC}/crypto/provider/src/cmvp/cmvp_utils
    ${openHiTLS_SRC}/crypto/mceliece/src
    ${openHiTLS_SRC}/bsl/err/include
    ${openHiTLS_SRC}/bsl/err/src
    ${openHiTLS_SRC}/include/tls
    ${openHiTLS_SRC}/tls/include
    ${openHiTLS_SRC}/tls/cert/include
    ${openHiTLS_SRC}/tls/cm/include
    ${openHiTLS_SRC}/tls/config/include
    ${openHiTLS_SRC}/tls/crypt/include
    ${openHiTLS_SRC}/tls/app/include
    ${openHiTLS_SRC}/tls/app/src
    ${openHiTLS_SRC}/tls/ccs/include
    ${openHiTLS_SRC}/tls/alert/include
    ${openHiTLS_SRC}/bsl/uio/include
    ${openHiTLS_SRC}/tls/record/include
    ${openHiTLS_SRC}/tls/record/src
    ${openHiTLS_SRC}/bsl/uio/src
    ${openHiTLS_SRC}/bsl/http/include
    ${openHiTLS_SRC}/bsl/http/src
    ${openHiTLS_SRC}/testcode/sdv/testcase/bsl/http
    ${openHiTLS_SRC}/bsl/asn1/include
    ${openHiTLS_SRC}/bsl/buffer/include
    ${openHiTLS_SRC}/include/pki
    ${openHiTLS_SRC}/pki/x509_cert/include
    ${openHiTLS_SRC}/pki/x509_csr/include
    ${openHiTLS_SRC}/pki/x509_common/include
    ${openHiTLS_SRC}/pki/x509_crl/include
    ${openHiTLS_SRC}/pki/pkcs12/include
    ${openHiTLS_SRC}/pki/cms/include
    ${openHiTLS_SRC}/pki/x509_verify/include
    ${openHiTLS_SRC}/pki/x509_verify/src
    ${openHiTLS_SRC}/pki/ocsp/include
    ${openHiTLS_SRC}/pki/print/include
    ${openHiTLS_SRC}/pki/merkle_cert/include
    ${openHiTLS_SRC}/crypto/merkle/include
    ${openHiTLS_SRC}/config/macro_config
    ${openHiTLS_SRC}/build/config
    ${openHiTLS_SRC}/tls/handshake/include
    ${openHiTLS_SRC}/tls/handshake/common/include
    ${openHiTLS_SRC}/tls/handshake/cookie/include
    ${openHiTLS_SRC}/tls/handshake/parse/include
    ${openHiTLS_SRC}/tls/handshake/pack/include
    ${openHiTLS_SRC}/tls/handshake/pack/src
    ${openHiTLS_SRC}/tls/handshake/send/src
    ${openHiTLS_SRC}/tls/handshake/recv/src
    ${openHiTLS_SRC}/tls/handshake/recv/include
    ${openHiTLS_SRC}/tls/handshake/common/src
    ${openHiTLS_SRC}/tls/feature/session/src
    ${openHiTLS_SRC}/tls/feature/quic_tls/include
    ${openHiTLS_SRC}/tls/cert/include
    ${openHiTLS_SRC}/tls/cert/cert_adapt
    ${openHiTLS_SRC}/tls/cert/hitls_x509_adapt
    ${openHiTLS_SRC}/tls/crypt/crypt_self
    ${openHiTLS_SRC}/config/macro_config
    ${openHiTLS_SRC}/tls/handshake/parse/src
    ${openHiTLS_SRC}/auth/privpass_token/include
    ${openHiTLS_SRC}/auth/otp/include
    ${openHiTLS_SRC}/crypto/pake/spake2plus/include
    ${openHiTLS_SRC}/config/macro_config
    ${openHiTLS_SRC}/codecs/include
    ${openHiTLS_SRC}/tls/feature/custom_extensions/include
    ${openHiTLS_SRC}/tls/feature/status_request/include
    ${openHiTLS_SRC}/crypto/mlkem/include
    ${openHiTLS_SRC}/crypto/mlkem/src
    ${openHiTLS_SRC}/crypto/mldsa/include
    ${openHiTLS_SRC}/crypto/mldsa/src
    ${openHiTLS_SRC}/crypto/composite/include
    ${openHiTLS_SRC}/crypto/composite/src
    ${openHiTLS_SRC}/crypto/hbs/include
    ${openHiTLS_SRC}/crypto/hbs/common
    ${openHiTLS_SRC}/crypto/hbs/slh_dsa/src
    ${openHiTLS_SRC}/crypto/hbs/xmss/src
    ${openHiTLS_SRC}/crypto/hbs/lms/src
    ${openHiTLS_SRC}/crypto/hbs/hss/src
    ${openHiTLS_SRC}/crypto/frodokem/include
    ${openHiTLS_SRC}/crypto/mceliece/include
    ${openHiTLS_SRC}/apps/include
    ${openHiTLS_SRC}/apps/src
    ${openHiTLS_SRC}/bsl/ui/include
    ${openHiTLS_SRC}/bsl/print/include
)

target_include_directories(TEST_INTF
        INTERFACE
        ${TEST_INTF_INCLUDE_DIRS}
)
# TEST_INTF_SHARED inherits include directories from TEST_INTF

# Test case precompiled library - currently using shared library configuration
# Future: Create separate TESTCASE_PRE if static library support is needed
add_library(TESTCASE_PRE ${TEST_SOURCE})
target_link_libraries(TESTCASE_PRE PRIVATE TEST_INTF_SHARED)

# Build apps library BEFORE test executables (must be defined before linking)
if("${APPS}" STREQUAL "ON")
    SET(APPS_LIB "hitls_apps")
    aux_source_directory(${openHiTLS_SRC}/apps/src APPS_SRC)
    # Exclude hitls.c which contains main() - conflicts with test executables
    list(REMOVE_ITEM APPS_SRC "${openHiTLS_SRC}/apps/src/hitls.c")
    # Build as SHARED library (dylib/so) for stub framework compatibility
    # Stub framework uses dlsym(RTLD_NEXT) which requires dynamic symbol visibility
    add_library(${APPS_LIB} SHARED ${APPS_SRC})

    if(WIN32)
        # Windows: .dll (not yet supported, placeholder for future implementation)
        set(HITLS_LIB_EXT "dll")
        message(WARNING "Windows build for apps library is not yet supported")
    elseif(APPLE)
        # macOS: .dylib
        set(HITLS_LIB_EXT "dylib")
    else()
        # Linux/Unix: .so
        set(HITLS_LIB_EXT "so")
    endif()

    target_link_libraries(${APPS_LIB} PRIVATE
        ${OPENHITLS_BUILD_DIR}/libhitls_crypto.${HITLS_LIB_EXT}
        ${OPENHITLS_BUILD_DIR}/libhitls_tls.${HITLS_LIB_EXT}
        ${OPENHITLS_BUILD_DIR}/libhitls_pki.${HITLS_LIB_EXT}
        ${OPENHITLS_BUILD_DIR}/libhitls_bsl.${HITLS_LIB_EXT}
    )

    # Platform-specific system libraries
    if(WIN32)
        # Windows system libraries (not yet supported)
        message(WARNING "Windows build for apps library is not yet supported")
    elseif(APPLE OR UNIX)
        # macOS and Linux: pthread and dl
        target_link_libraries(${APPS_LIB} PRIVATE pthread dl)
    endif()

    # Platform-specific compile options
    if(MSVC)
        # MSVC (Windows): Debug info + position-independent code equivalent
        # target_compile_options(${APPS_LIB} PRIVATE /Od /Zi /DEBUG)
        message(WARNING " Platform-specific options: Windows build for apps library is not yet supported")
    elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang|AppleClang")
        # GCC/Clang (Linux/macOS): Debug info + position-independent code
        target_compile_options(${APPS_LIB} PRIVATE -O0 -g3 -gdwarf-2 -fPIC)
    endif()

    target_include_directories(${APPS_LIB} PRIVATE
        ${openHiTLS_SRC}/apps/include
        ${openHiTLS_SRC}/apps/src
        ${TEST_INTF_INCLUDE_DIRS}
    )

    # Output directory for shared library
    set_target_properties(${APPS_LIB}
        PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY "${openHiTLS_SRC}/testcode/output/lib"
        RUNTIME_OUTPUT_DIRECTORY "${openHiTLS_SRC}/testcode/output/lib"  # For Windows DLL
    )
endif()

if(SDV_SUITE_LIST_FILE)
    # Refresh suite targets when the list changes.
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${SDV_SUITE_LIST_FILE}")
    file(STRINGS "${SDV_SUITE_LIST_FILE}" GEN_TEST_FILES ENCODING UTF-8)
endif()
if(GEN_TEST_FILES)
    if(WIN32)
        file(MAKE_DIRECTORY "${openHiTLS_SRC}/testcode/output/log")
    endif()
    if(WIN32 AND NOT CMAKE_CROSSCOMPILING)
        file(GLOB_RECURSE base_files CONFIGURE_DEPENDS "${openHiTLS_SRC}/testcode/sdv/*.base.c")
    endif()
    # test1 test2 ...
    if(NOT SDV_SUITE_LIST_FILE)
        string(REPLACE " " ";" GEN_TEST_FILES ${GEN_TEST_FILES})
    endif()
    # The async simulation suites drive real TLS connections through
    # frame_async / tls_frame and the HITLS_* API. Without the TLS test
    # libraries those references cannot be linked, so drop the suites instead
    # of failing the build; the plain bsl async suites only use BSL_ASYNC_*
    # and stay. tls_hlt is also unavailable then, which the suites link
    # through TEST_INTF.
    if(NOT CUSTOM_CFLAGS MATCHES "(^|[ \t])-DHITLS_BSL_ASYNC(=|[ \t]|$)")
        list(FILTER GEN_TEST_FILES EXCLUDE REGEX "test_suite_sdv_async")
    elseif(NOT TLS_TEST_LIBS_ON)
        list(FILTER GEN_TEST_FILES EXCLUDE REGEX "test_suite_sdv_async_sim")
        message(STATUS "async sim suites skipped: TLS test libraries not linked")
    endif()
    if(SDV_TLS_FRAME_ONLY)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/hlt_required.txt")
        file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/hlt_required.txt" _hlt_rules REGEX "^\\^")
        list(JOIN _hlt_rules "|" _hlt_required)
    endif()
    foreach(gen_test_suite ${GEN_TEST_FILES})
        get_filename_component(suite ${gen_test_suite} NAME)
        if(SDV_TLS_FRAME_ONLY AND suite MATCHES "${_hlt_required}")
            message(STATUS "Excluding ${suite}: requires tls_hlt, unavailable in FrameOnly mode")
            continue()
        endif()
        if(WIN32 AND NOT CMAKE_CROSSCOMPILING)
            set(out "${openHiTLS_SRC}/testcode/output")
            add_custom_command(OUTPUT "${out}/${suite}.c" "${out}/${suite}.datax"
                COMMAND $<TARGET_FILE:gen_testcase> "${gen_test_suite}"
                DEPENDS gen_testcase "${gen_test_suite}.c" "${gen_test_suite}.data" ${base_files}
                    "${openHiTLS_SRC}/testcode/common/execute_base.c" "${openHiTLS_SRC}/testcode/common/execute_test.c"
                WORKING_DIRECTORY "${out}" VERBATIM)
            add_custom_target(${suite}_phony DEPENDS "${out}/${suite}.c" "${out}/${suite}.datax")
        else()
            execute_process(COMMAND touch ${openHiTLS_SRC}/testcode/output/${suite}.c
                WORKING_DIRECTORY ${openHiTLS_SRC}/testcode/output
            )
            add_custom_target(${suite}_phony
                              COMMAND ./gen_testcase ${gen_test_suite}
                              DEPENDS gen_testcase
                              WORKING_DIRECTORY ${openHiTLS_SRC}/testcode/output)
        endif()
        message(STATUS "${suite}: ${gen_test_suite}")
        set(TEST_FILES "${TEST_FILES};${gen_test_suite}")
    endforeach()
    if(SDV_TLS_FRAME_ONLY AND NOT TEST_FILES)
        message(FATAL_ERROR "No SDV suites remain after FrameOnly selection")
    endif()
else()
    message(STATUS "No file needs to be generated")
endif()

# Create test cases with shared library linking for STUB framework compatibility
foreach(test_suite ${TEST_FILES})
    get_filename_component(sdv_exe ${test_suite} NAME_WE)
    add_executable(${sdv_exe} ${openHiTLS_SRC}/testcode/output/${sdv_exe}.c)
    if(WIN32 AND NOT sdv_exe STREQUAL "test_suite_sdv_sal")
        # Fault-injection suites define their own SAL entry points.
        target_compile_definitions(${sdv_exe} PRIVATE HITLS_BUILDING_BSL)
    endif()
    if(NOT APPLE AND NOT WIN32)
        target_link_options(${sdv_exe} PRIVATE "LINKER:-z,noexecstack")
    endif()
    add_dependencies(${sdv_exe} ${sdv_exe}_phony)
    set_target_properties(${sdv_exe} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${openHiTLS_SRC}/testcode/output"
    )

    # Use shared libraries for STUB framework (dlsym RTLD_NEXT) compatibility
    target_link_libraries(${sdv_exe} PRIVATE TEST_INTF_SHARED TESTCASE_PRE)

    if(${sdv_exe} STREQUAL "test_suite_sdv_crypto_merkle" AND
       CUSTOM_CFLAGS MATCHES "(^|[ \t])-DHITLS_CRYPTO_MERKLE(=|[ \t]|$)")
        if(EXISTS "${HITLS_CRYPTO_LIB_BASE}${CMAKE_STATIC_LIBRARY_SUFFIX}")
            target_link_libraries(${sdv_exe} PRIVATE "${HITLS_CRYPTO_LIB_BASE}${CMAKE_STATIC_LIBRARY_SUFFIX}")
        else()
            file(GLOB _sdv_crypto_merkle_srcs "${openHiTLS_SRC}/crypto/merkle/src/*.c")
            target_sources(${sdv_exe} PRIVATE ${_sdv_crypto_merkle_srcs})
            target_include_directories(${sdv_exe} PRIVATE "${openHiTLS_SRC}/crypto/merkle/src")
        endif()
    endif()

    if(${sdv_exe} STREQUAL "test_suite_sdv_pki_mtc" AND
       CUSTOM_CFLAGS MATCHES "(^|[ \t])-DHITLS_PKI_MTC(=|[ \t]|$)")
        if(EXISTS "${HITLS_PKI_LIB_BASE}${CMAKE_STATIC_LIBRARY_SUFFIX}")
            target_link_libraries(${sdv_exe} PRIVATE "${HITLS_PKI_LIB_BASE}${CMAKE_STATIC_LIBRARY_SUFFIX}")
        else()
            file(GLOB _sdv_pki_mtc_srcs "${openHiTLS_SRC}/pki/merkle_cert/src/mtc_*.c")
            list(REMOVE_ITEM _sdv_pki_mtc_srcs "${openHiTLS_SRC}/pki/merkle_cert/src/mtc_trust_store.c")
            target_sources(${sdv_exe} PRIVATE ${_sdv_pki_mtc_srcs})
        endif()
        if(CUSTOM_CFLAGS MATCHES "(^|[ \t])-DHITLS_TLS_MTC(=|[ \t]|$)")
            target_sources(${sdv_exe} PRIVATE "${openHiTLS_SRC}/tls/cert/cert_adapt/cert_mtc_props.c")
        endif()
    endif()

    if(sdv_exe STREQUAL "test_suite_sdv_frame_tls_cm_1" AND
       CUSTOM_CFLAGS MATCHES "(^|[ \t])-DHITLS_TLS_MTC(=|[ \t]|$)")
        target_sources(${sdv_exe} PRIVATE
            "${openHiTLS_SRC}/tls/handshake/parse/src/parse_extensions.c"
            "${openHiTLS_SRC}/tls/cert/cert_adapt/cert_mtc_props.c")
    endif()

    if(${sdv_exe} STREQUAL "test_suite_sdv_hs_msg_dump" AND
       CUSTOM_CFLAGS MATCHES "(^|[ \t])-DHITLS_TLS_MSG_DUMP(=|[ \t]|$)")
        target_sources(${sdv_exe} PRIVATE "${openHiTLS_SRC}/tls/handshake/common/src/hs_msg_dump.c")
    endif()

    if(TLS_TEST_LIBS_ON AND ${sdv_exe} MATCHES "test_suite_sdv_async_sim")
        # frame_async uses FRAME_TrasferMsgBetweenLink, which lives in the tls_frame archive
        # below. tls_frame is a prebuilt archive rather than a CMake target, so its order on
        # the link line is not derived automatically, and the GNU linker resolves a static
        # library only against references that precede it: frame_async has to come first.
        target_link_libraries(${sdv_exe} PRIVATE frame_async)
    endif()

    # The UIO suite attaches a UIO to a HITLS_Ctx and therefore calls HitlsInit, which lives in
    # the HLT test framework together with its frame and record-wrapper dependencies.
    if((WIN32 OR SDV_TLS_FRAME_ONLY) AND TLS_TEST_LIBS_ON AND (test_suite MATCHES "/testcase/tls/" OR sdv_exe MATCHES "test_suite_sdv_async_sim" OR sdv_exe STREQUAL "test_suite_sdv_uio"))
        if(NOT SDV_TLS_FRAME_ONLY)
            target_link_libraries(${sdv_exe} PRIVATE tls_hlt)
            if(MINGW)
                add_dependencies(${sdv_exe} process)
                # Nested HLT RPC calls hold large CmdData objects on the main stack.
                target_link_options(${sdv_exe} PRIVATE "LINKER:--stack,16777216")
                if(sdv_exe STREQUAL "test_suite_sdv_hlt_ciphersuite")
                    # This suite supports running its per-cipher loop serially without fork().
                    target_compile_definitions(${sdv_exe} PRIVATE TEST_NO_SUBPROC)
                endif()
            endif()
        endif()
        target_link_libraries(${sdv_exe} PRIVATE tls_frame rec_wrapper)
    endif()

    # Link apps test suites against hitls_apps shared library
    # Matches all 23 apps tests: 18 with "app" in name + dgst, enc, opt, print, rand
    if("${APPS}" STREQUAL "ON" AND ${sdv_exe} MATCHES "test_suite_ut_(app|dgst|enc|opt|print|rand)")
        target_link_libraries(${sdv_exe} PRIVATE hitls_apps)
    endif()
endforeach()

# Keep the HLT-only "process.h" out of the angle-bracket search path on MinGW.
if(MINGW)
    target_compile_options(TEST_INTF INTERFACE "-iquote${openHiTLS_SRC}/testcode/framework/tls/process/include")
else()
    target_include_directories(TEST_INTF INTERFACE "${openHiTLS_SRC}/testcode/framework/tls/process/include")
endif()
