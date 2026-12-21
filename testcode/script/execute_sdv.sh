#!/bin/bash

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
elapsed=0

# Run only the suites listed by the last successful MinGW build.
if [[ ${1:-} == wine ]]; then
    shift
    exec bash "$(dirname "${BASH_SOURCE[0]}")/mingw_sdv.sh" run "$@"
fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
HITLS_ROOT_DIR=$(cd "${SCRIPT_DIR}/../.." && pwd)

paramList=$@
paramNum=$#
is_concurrent=1
need_run_all=1
# CTVALGRIND: when non-empty, each test binary is executed under
# valgrind --tool=memcheck so that any constant-time violation (a control-flow
# branch or memory index depending on bytes marked HITLS_CT_SECRET_MARK) is reported
# as an error and fails the suite. Requires the main library and tests to have
# been built with build_hitls.sh ctvalgrind / build_sdv.sh ctvalgrind.
CTVALGRIND=${CTVALGRIND:=''}
# Cross-platform CPU count detection
if [[ "$(uname)" == "Darwin" ]]; then
    threadsNum=$(sysctl -n hw.ncpu)
else
    threadsNum=$(grep -c ^processor /proc/cpuinfo)
fi
testsuite_array=()
testcase_array=()

# Build library path with all necessary library paths (cross-platform)
# Start with build directory (no leading colon)
LIB_PATHS="$(realpath ${HITLS_ROOT_DIR}/build)"

# Add CMVP provider library paths (all architectures: C, armv8_le, x86_64, etc.)
for cmvp_lib_dir in ${HITLS_ROOT_DIR}/output/CMVP/*/lib; do
    if [ -d "$cmvp_lib_dir" ]; then
        LIB_PATHS="${LIB_PATHS}:$(realpath $cmvp_lib_dir)"
        echo "[INFO] Adding CMVP library path: $(realpath $cmvp_lib_dir)"
    fi
done

# Also check build/output location (alternative install path)
if [ -d "${HITLS_ROOT_DIR}/build/output/CMVP" ]; then
    for cmvp_lib_dir in ${HITLS_ROOT_DIR}/build/output/CMVP/*/lib; do
        if [ -d "$cmvp_lib_dir" ]; then
            LIB_PATHS="${LIB_PATHS}:$(realpath $cmvp_lib_dir)"
            echo "[INFO] Adding CMVP library path (build): $(realpath $cmvp_lib_dir)"
        fi
    done
fi

# Set library path based on platform
if [[ "$(uname)" == "Darwin" ]]; then
    # macOS uses DYLD_LIBRARY_PATH
    if [ -n "${DYLD_LIBRARY_PATH}" ]; then
        LIB_PATHS="${LIB_PATHS}:${DYLD_LIBRARY_PATH}"
    fi
    export DYLD_LIBRARY_PATH="${LIB_PATHS}"
    export LD_LIBRARY_PATH="${LIB_PATHS}"  # Also set for compatibility
    echo "[INFO] Final DYLD_LIBRARY_PATH: ${DYLD_LIBRARY_PATH}"
    # Enable Guard Malloc for memory debugging on macOS, except for
    # ASan-instrumented test builds: the two allocators cannot be
    # interposed at the same time.
    if grep -E "ENABLE_ASAN:(BOOL|UNINITIALIZED)=ON" ${HITLS_ROOT_DIR}/testcode/build/CMakeCache.txt >/dev/null 2>&1; then
        echo "[INFO] ASan test build detected: Guard Malloc disabled"
    else
        export DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib
        echo "[INFO] Guard Malloc enabled: DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib"
    fi
else
    # Linux uses LD_LIBRARY_PATH
    if [ -n "${LD_LIBRARY_PATH}" ]; then
        LIB_PATHS="${LIB_PATHS}:${LD_LIBRARY_PATH}"
    fi
    export LD_LIBRARY_PATH="${LIB_PATHS}"
    echo "[INFO] Final LD_LIBRARY_PATH: ${LD_LIBRARY_PATH}"
fi

# Return the valgrind invocation prefix when CTVALGRIND is enabled, else empty.
# Tests are run under memcheck with --track-origins=yes so the origin of any
# secret-tainted value (a HITLS_CT_SECRET_MARK site) is reported, and --error-exitcode=1
# turns any constant-time violation into a non-zero exit that fails the suite.
valgrind_prefix() {
    if [ -n "${CTVALGRIND}" ]; then
        echo "valgrind --tool=memcheck --track-origins=yes --error-exitcode=1"
    fi
}

# Check whether an ASAN alarm is generated.
generate_asan_log() {
    ASAN_LOG=$(find "${HITLS_ROOT_DIR}/testcode/output" "${HITLS_ROOT_DIR}/testcode/demo/build" \
        -name "asan.log*" -type f 2>/dev/null)
    if [ ! -z "$ASAN_LOG" ]; then
        for i in $ASAN_LOG
        do
            if grep -q "ASan doesn't fully support makecontext/swapcontext" $i
            then
                line_count=$(wc -l < "$i")
                if [ "$line_count" -eq 1 ]; then
                    echo "The ASAN log contains only ucontext warning content. Ignore it."
                else
                    echo "ASAN ERROR. Exit with ucontext check failure."
                    cat ${i}
                    exit 1
                fi
                continue
            else
                echo "ASAN ERROR. Exit with failure."
                cat ${i}
                exit 1
            fi
        done
    fi
}

# Check whether a UBSan alarm is generated.
generate_ubsan_log() {
    UBSAN_LOG=$(find "${HITLS_ROOT_DIR}/testcode/output" \
        -name "ubsan.log*" -type f 2>/dev/null)
    if [ ! -z "$UBSAN_LOG" ]; then
        for i in $UBSAN_LOG
        do
            echo "UBSAN ERROR. Exit with failure."
            cat ${i}
            exit 1
        done
    fi
}
# Run the specified test suites or test cases in the output directory.
run_test() {
    cd ${HITLS_ROOT_DIR}/testcode/output
    # LeakSanitizer is unavailable on macOS: ASan aborts at startup when
    # detect_leaks is forced there, so enable it only where supported.
    if [[ "$(uname)" == "Darwin" ]]; then
        export ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:detect_leaks=0:halt_on_error=0:detect_odr_violation=0:log_path=asan.log
    else
        export ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:detect_leaks=1:halt_on_error=0:detect_odr_violation=0:log_path=asan.log
    fi
    export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0:log_path=ubsan.log

    echo ""
    echo "Begin Test"
    echo ".................................................."
    start_time=$(date +%s)

    local run_status=0
    # Run the specified test suite.
    if [ ${#testsuite_array[*]} -ne 0 ] && [ ${#testcase_array[*]} -eq 0 ];then
        for i in ${testsuite_array[@]}
        do
            if [ "${i}" = "test_suite_sdv_eal_provider_load" ]; then
                # Set custom LD_LIBRARY_PATH for provider load test suite
                echo "Running ${i} with LD_LIBRARY_PATH set to ../testdata/provider/path1"
                env LD_LIBRARY_PATH="../testdata/provider/path1:${LD_LIBRARY_PATH}" DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${i} NO_DETAIL || run_status=1
            else
                # Run other test suites normally
                env DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${i} NO_DETAIL || run_status=1
            fi
        done
    fi

    # Run the specified test case.
    if [ ${#testcase_array[*]} -ne 0 ];then
        num=0
        for i in ${testcase_array[@]}
        do
            env DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${testsuite_array[num]} ${i} || run_status=1
            let num+=1
        done
    fi

    end_time=$(date +%s)
    elapsed=$((end_time - start_time))

    generate_asan_log
    generate_ubsan_log
    if [ ${run_status} -ne 0 ]; then
        gen_test_report
        exit 1
    fi
}

gen_test_report()
{
    cd ${HITLS_ROOT_DIR}/testcode/output
    ./gen_testcase GenReport
    testcase_num=0
    pass_num=0
    skip_num=0
    while read line
    do
        array=(${line})
        last_index=$((${#array[@]}-1))
        if [ "${array[last_index]}" = "PASS" ]; then
            let pass_num+=1
        elif [ "${array[last_index]}" = "SKIP" ]; then
            let skip_num+=1
        fi
        let testcase_num+=1
    done < result.log
    fail_num=`expr $testcase_num - $pass_num - $skip_num`
    SumTime=`echo "$elapsed 60" |awk '{printf("%.2f",$1/$2)}'`
    echo "SumTime is ${SumTime} mintues TestCase Num is ${testcase_num} Pass is ${pass_num} Skip is ${skip_num} Fail is ${fail_num}"
    if [ ${fail_num} -ne 0 ]; then
        exit 1
    fi
}

# Run all tests in the output directory.
run_all() {
    start_time=$(date +%s)
    echo "Test: $1" >> ${HITLS_ROOT_DIR}/testcode/output/time.txt
    echo "Start: $(date)" >> ${HITLS_ROOT_DIR}/testcode/output/time.txt

    cd ${HITLS_ROOT_DIR}/testcode/output
    SUITES=$(ls ./ | grep .datax | sed -e "s/.datax//")
    if [[ "$(uname)" == "Darwin" ]]; then
        # Each XMSS sign case takes minutes on macOS: every test binary runs
        # under GuardMalloc and the build has no assembly (see build/sdv_macos).
        SUITES=$(printf '%s\n' "${SUITES}" | grep -v '^test_suite_sdv_eal_xmss' || true)
        echo "[INFO] Skip XMSS test suites on macOS"
    fi
    # LeakSanitizer is unavailable on macOS (see run_test).
    if [[ "$(uname)" == "Darwin" ]]; then
        export ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:detect_leaks=0:halt_on_error=0:detect_odr_violation=0:log_path=asan.log
    else
        export ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:detect_leaks=1:halt_on_error=0:detect_odr_violation=0:log_path=asan.log
    fi
    export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0:log_path=ubsan.log

    echo ""
    echo "Begin Test"
    echo ".................................................."
    if [ $is_concurrent = 1 ]; then
        mkfifo tmppipe
        exec 5<>tmppipe
        rm -f tmppipe
        echo "threadsNum = $threadsNum"
        # procNum indicates the maximum number of concurrent processes.
        for ((i=1;i<=$threadsNum;i++)); do
            echo >&5
        done
        retPipe=$tmpPipe.ret
        mkfifo $retPipe
        exec 8<>$retPipe
        rm -f $retPipe
        echo "0" >&8
        for i in $SUITES
        do
            # Run tests in parallel.
            read -u5
            {
                if [ "${i}" = "test_suite_sdv_eal_provider_load" ]; then
                    echo "Running ${i} with LD_LIBRARY_PATH set to ../testdata/provider/path1"
                    env LD_LIBRARY_PATH="../testdata/provider/path1:${LD_LIBRARY_PATH}" DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${i} NO_DETAIL || (read -u8 && echo "1 $i" >&8)
                else
                    env DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${i} NO_DETAIL || (read -u8 && echo "1 $i" >&8)
                fi
                echo >&5
            } &
        done
        wait

        exec 5>&-
        exec 5<&-
        read -u8 ret
        exec 8<&-
        if [ "$ret" != "0" ];then
            echo "some case failed $ret"
            gen_test_report
            generate_asan_log
            generate_ubsan_log
            exit 1
        fi
    else
        for i in $SUITES
        do
            if [ "${i}" = "test_suite_sdv_eal_provider_load" ]; then
                echo "Running ${i} with LD_LIBRARY_PATH set to ../testdata/provider/path1"
                env LD_LIBRARY_PATH="../testdata/provider/path1:${LD_LIBRARY_PATH}" DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${i} NO_DETAIL
            else
                env DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES}" $(valgrind_prefix) ./${i} NO_DETAIL
            fi
        done
    fi

    end_time=$(date +%s)
    echo "End: $(date)" >> time.txt
    elapsed=$((end_time - start_time))
    # Cross-platform date formatting
    if [[ "$(uname)" == "Darwin" ]]; then
        days=$((elapsed/86400)); hours=$(( (elapsed%86400)/3600 )); minutes=$(( (elapsed%3600)/60 )); seconds=$((elapsed%60))
        echo "Elapsed time: $days days $(printf "%02d" $hours) hr $(printf "%02d" $minutes) min $(printf "%02d" $seconds) sec" >> time.txt
    else
        eval "echo Elapsed time: $(date -ud "@$elapsed" +'$((%s/3600/24)) days %H hr %M min %S sec') >> time.txt"
    fi

    generate_asan_log
    generate_ubsan_log
}

parse_testsuite_testcase()
{
    cd ${HITLS_ROOT_DIR}/testcode/output
    testsuite_name="test_suite"
    if [[ "$1" == *$testsuite_name* ]]; then
        if [ -f "$1" ]; then
            testsuite_array[${#testsuite_array[*]}]=$i
            return 1
        fi
        return 0
    else
        testsuite=`grep -l $1 *.c`
        if [ "${testsuite}" = "" ]; then
            return 0
        else
            array=(${testsuite//./ })
            testsuite_array[${#testcase_array[*]}]="${array[0]}"
            testcase_array[${#testcase_array[*]}]="$1"
            return 1
        fi
    fi
}

parse_option()
{
    for i in $paramList
    do
        case "$i" in
            "help")
                printf "Note: For native tests, run <bash build_hitls.sh && bash build_sdv.sh> first.\n"
                printf "%-50s %-30s\n" "Run All Testsuites Of The Output"     "sh ${BASH_SOURCE[0]}"
                printf "%-50s %-30s\n" "Run Only Demos"                       "bash ${BASH_SOURCE[0]} demos"
                printf "%-50s %-30s\n" "Run The Specified Testsuite"          "sh ${BASH_SOURCE[0]} test_suites_xxx test_suites_xxx"
                printf "%-50s %-30s\n" "Run The Specified Testcase"           "sh ${BASH_SOURCE[0]} UT_CRYPTO_xxx SDV_CRYPTO_xxx"
                printf "%-50s %-30s\n" "Set Thread Pool Size"                 "sh ${BASH_SOURCE[0]} threads=N"
                printf "%-50s %-30s\n" "Example: Run with 4 threads"          "sh ${BASH_SOURCE[0]} threads=4"
                printf "%-50s %-30s\n" "Run MinGW Test Suites With Wine"      "bash ${BASH_SOURCE[0]} wine"
                exit 0
                ;;
            "threads"*)
                threads_num=${i#*=}
                threadsNum=$threads_num
                ;;
            "ctvalgrind")
                # Run every test binary under valgrind memcheck to catch constant-time
                # violations (branches/indexes depending on HITLS_CT_SECRET_MARK-marked bytes).
                CTVALGRIND=1
                ;;
            *)
                parse_testsuite_testcase $i
                if [ $? -eq 0 ]; then
                    echo "Not Find This Testsuite or Testcase : ${i}"
                    exit 1
                fi
                need_run_all=0
                ;;
        esac
    done
}

run_demos()
{
    bash "${SCRIPT_DIR}/execute_demos.sh" || exit 1
}

# Run the assembly guard scan; fail the suite on any ERROR finding.
# Builds without assembly targets only need a source scan.
run_asm_guard()
{
    echo ""
    echo "Begin Assembly Guard"
    echo ".................................................."
    local scan_flags=(--build-dir "${HITLS_ROOT_DIR}/build")
    local asm_object
    local build_rules=()
    local target_dir
    if [ -f "${HITLS_ROOT_DIR}/build/build.ninja" ]; then
        build_rules+=("${HITLS_ROOT_DIR}/build/build.ninja")
        for target_dir in "${HITLS_ROOT_DIR}/build/CMakeFiles/"*.ninja; do
            if [ -f "${target_dir}" ]; then
                build_rules+=("${target_dir}")
            fi
        done
    elif [ -f "${HITLS_ROOT_DIR}/build/CMakeFiles/TargetDirectories.txt" ]; then
        while IFS= read -r target_dir; do
            if [ -f "${target_dir}/build.make" ]; then
                build_rules+=("${target_dir}/build.make")
            fi
        done < "${HITLS_ROOT_DIR}/build/CMakeFiles/TargetDirectories.txt"
    fi
    asm_object=$(find "${HITLS_ROOT_DIR}/build" \( -name "*.S.o" -o -name "*.s.o" -o -name "*.S.obj" -o -name "*.s.obj" \) -type f 2>/dev/null | head -1)
    if [ -z "${asm_object}" ] && [ ${#build_rules[@]} -gt 0 ] && ! grep -qE '\.[sS]\.(o|obj)([^[:alnum:]_]|$)' "${build_rules[@]}"; then
        scan_flags=(--source-only)
        echo "[INFO] No assembly targets in the build rules: source-only scan"
    fi
    python3 "${SCRIPT_DIR}/asm_guard.py" "${scan_flags[@]}"
    if [ $? -ne 0 ]; then
        echo "ASM GUARD ERROR. Exit with failure."
        exit 1
    fi
    echo "Assembly guard passed with no errors."
}

clean()
{
    rm -rf ${HITLS_ROOT_DIR}/testcode/output/log/*
    rm -rf ${HITLS_ROOT_DIR}/testcode/output/result.log
    rm -rf ${HITLS_ROOT_DIR}/testcode/output/*.sock*
    rm -rf ${HITLS_ROOT_DIR}/testcode/output/asan*
    rm -rf ${HITLS_ROOT_DIR}/testcode/output/ubsan*
}

if [[ $# -eq 1 && $1 == "demos" ]]; then
    run_demos
    exit 0
fi
clean
parse_option
if [ ${need_run_all} -eq 1 ]; then
    run_all
    run_demos
    generate_asan_log
    generate_ubsan_log
else
    run_test
fi
gen_test_report
run_asm_guard
