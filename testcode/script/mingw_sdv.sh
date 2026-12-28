#!/usr/bin/env bash
# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
# Linux CI: build_hitls.sh mingw, build_sdv.sh mingw, execute_sdv.sh wine.
# Use a dedicated checkout: generated fixtures live in testcode/output.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
build="$PWD/build/mingw"
sdk="$build/sdk"
list="$build/suite-list.txt"
jobs=${JOBS:-4}
toolchain=(-G Ninja "-DCMAKE_TOOLCHAIN_FILE=$PWD/cmake/toolchain/x86_64-windows-mingw-gcc.cmake")
test_options=("${toolchain[@]}" -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc
    -DCMAKE_CXX_COMPILER=x86_64-w64-mingw32-g++ "-DOPENHITLS_BUILD_DIR=$sdk")

# Use separate build directories for release libraries and the instrumented test SDK.
build_library()
{
    local dir=$1
    shift
    cmake -S . -B "$dir" "${toolchain[@]}" -DCMAKE_BUILD_TYPE=Release \
        -DHITLS_BUILD_PROFILE=full -DHITLS_BUILD_SHARED=ON -DHITLS_BUILD_STATIC=ON "$@"
    cmake --build "$dir" --parallel "$jobs"
}

# Cross-compile the selected suites and the providers they load at runtime.
build_tests()
{
    local filter=${1#run-tests=} file name flags macros
    local -a suites=()
    mkdir -p "$build" testcode/output
    : > "$build/targets.txt"
    # Ninja takes target names, while CMake needs the full paths without the .data suffix.
    shopt -s globstar nullglob
    for file in "$PWD"/testcode/sdv/testcase/{auth,bsl,codecs,crypto,pki,tls}/**/test_suite_*.data; do
        name=${file##*/}
        name=${name%.data}
        [[ -z $filter || "|$filter|" == *"|$name|"* ]] || continue
        suites+=("$name")
        printf '%s\n' "${file%.data}" >> "$build/targets.txt"
    done
    if [[ -n $filter ]]; then
        local -a requested
        IFS='|' read -ra requested <<< "$filter"
        if (( ${#suites[@]} != ${#requested[@]} )); then
            echo "Unknown or duplicate SDV suite in $filter" >&2
            exit 1
        fi
    fi
    (( ${#suites[@]} )) || { echo "No SDV suites selected" >&2; exit 1; }
    echo "Selected ${#suites[@]} SDV suites"

    # Clear any cached dump setting and keep the test features in sync with run_sdv_ucrt64.ps1.
    build_library "$sdk" -DSDV_WINDOWS_TEST_DLL=ON -UHITLS_TLS_MSG_DUMP \
        -DHITLS_CRYPTO_RAND_CB=ON -DHITLS_CRYPTO_ACVP_TESTS=ON -DHITLS_CRYPTO_DSA_GEN_PARA=ON \
        -DHITLS_TLS_FEATURE_SM_TLS13=ON -DHITLS_CRYPTO_DRBG_GM=ON -DHITLS_BSL_PEM_ENCRYPTED=ON \
        -DHITLS_CRYPTO_HSS_LMS=ON -DHITLS_CRYPTO_ENTROPY_BCRYPT=ON -DHITLS_EAL_INIT_OPTS=9 \
        -DHITLS_CRYPTO_ENTROPY_SYS=ON -DHITLS_CRYPTO_ENTROPY_HARDWARE=ON \
        -DHITLS_CRYPTO_ENTROPY_NS_CPUJITTER=ON -DHITLS_CRYPTO_SP800_STRICT_CHECK=ON \
        -DHITLS_TLS_MTC=ON
    cmake -S testcode/testdata/provider -B "$build/providers" "${test_options[@]}"
    cmake --build "$build/providers" --parallel "$jobs"
    if [[ " ${suites[*]}" == *" test_suite_sdv_async_sim"* ]]; then
        cmake -S testcode/framework/async/provider -B "$build/async" "${test_options[@]}"
        cmake --build "$build/async" --parallel "$jobs"
    fi

    # Preserve numeric SDK macros. Use MinGW's C99 format checks for %zu on MSVCRT.
    macros=$(awk '/^#define HITLS_[[:alnum:]_]+([ \t]+[^ \t]+)?[ \t]*$/ && !seen[$2]++ {
        printf " -D%s%s", $2, (NF == 3 ? "=" $3 : "")
    }' "$sdk/config/hitls_build_config.h")
    flags="-D__FILENAME__=__FILE__ -D__USE_MINGW_ANSI_STDIO=1 -fno-builtin"
    printf 'set(CUSTOM_CFLAGS [==[%s]==] CACHE STRING "" FORCE)\n' "$flags$macros" > "$build/flags.cmake"
    cmake -C "$build/flags.cmake" -S testcode -B "$build/sdv" "${test_options[@]}" \
        "-DSDV_SUITE_LIST_FILE=$build/targets.txt" -DSDV_TLS_FRAME_ONLY=OFF \
        -DENABLE_TLS=ON -DENABLE_AUTH=ON -DPRINT_TO_TERMINAL=ON
    # HLT suites launch the process helper to run the other TLS peer.
    ninja -C "$build/sdv" -j "$jobs" process "${suites[@]}"
    # Publish the runnable list only after all selected targets have linked.
    cp "$build/targets.txt" "$list"
    echo "Built ${#suites[@]} suites. Run with bash testcode/script/execute_sdv.sh wine from the repository root."
}

# Stop the server for this prefix without masking the test exit status.
stop_wineserver()
{
    if ! timeout 15 env -u TMPDIR wineserver -k || ! timeout 15 env -u TMPDIR wineserver -w; then
        echo "Warning: failed to stop wineserver for $WINEPREFIX" >&2
    fi
}

# Initialize a dedicated Wine prefix and run the suites from the last build.
run_tests()
{
    [[ -s $list ]] || { echo "Run build_sdv.sh mingw first" >&2; exit 1; }
    export WINEARCH=win64 WINEPREFIX="$build/prefix" WINEDEBUG=${WINEDEBUG:--all}
    mkdir -p -m 700 "$WINEPREFIX"

    # Start before wineboot so the server stays alive between suites and isolated vectors.
    # Some Wine packages abort with TMPDIR set when /run/user/$UID is unavailable.
    timeout 30 env -u TMPDIR wineserver -p || {
        local rc=$?
        echo "Failed to start persistent wineserver for $WINEPREFIX (rc=$rc)" >&2
        exit "$rc"
    }
    trap stop_wineserver EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    timeout 180 env -u TMPDIR wineboot -i
    python3 testcode/script/verify_sdv_ucrt64.py --wine --source "$PWD" --sdk "$sdk" \
        --suite-list "$list" --results "$build/results"
}

# Invalidate the previous selection even if argument validation fails.
if [[ ${1:-} == tests ]]; then
    rm -f -- "$list"
fi

case "$*" in
    lib) build_library "$build/release" -DSDV_WINDOWS_TEST_DLL=OFF -DHITLS_TLS_MTC=ON ;;
    tests) build_tests "" ;;
    "tests run-tests="*)
        [[ $# == 2 && $2 =~ ^run-tests=test_suite_[[:alnum:]_]+(\|test_suite_[[:alnum:]_]+)*$ ]] ||
            { echo "Expected 'run-tests=test_suite_a|test_suite_b'" >&2; exit 1; }
        build_tests "$2" ;;
    run) run_tests ;;
    *) echo "Unexpected MinGW/Wine arguments: $*" >&2; exit 1 ;;
esac
