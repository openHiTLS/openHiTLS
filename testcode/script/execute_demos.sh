#!/usr/bin/env bash
# This file is part of the openHiTLS project, licensed under the Mulan PSL v2.
# Run every demo from the current source tree, including client/server pairs.
set -u

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
HITLS_ROOT_DIR=$(cd "${SCRIPT_DIR}/../.." && pwd)
DEMO_DIR="${HITLS_ROOT_DIR}/testcode/demo"

if [[ ${1:-} == "--help" || ${1:-} == "help" ]]; then
    echo "Usage: bash $0 [build-directory]"
    exit 0
fi
if (( $# > 1 )); then
    echo "Expected at most one build directory" >&2
    exit 1
fi
BUILD_DIR=${1:-${DEMO_DIR}/build}
if [[ $# == 0 && ! -d ${BUILD_DIR} ]]; then
    BUILD_DIR="${HITLS_ROOT_DIR}/testcode/build/demo"
fi
BUILD_DIR=$(cd "${BUILD_DIR}" && pwd) || exit 1

MTC_CERT_DIR="${HITLS_ROOT_DIR}/testcode/testdata/cert/mtc"
MTC_RSA_CA="${HITLS_ROOT_DIR}/testcode/testdata/tls/certificate/pem/rsa_sha256/ca.pem"
MTC_NON_CA="${HITLS_ROOT_DIR}/testcode/testdata/tls/certificate/pem/rsa_sha256/server.pem"
DEMO_TIMEOUT_SEC="${DEMO_TIMEOUT_SEC:-30}"
UIO_FAIL_LIB=""

# Source inventory detects incomplete builds and ignores stale executables.
shopt -s nullglob
sources=("${DEMO_DIR}"/*.c)
if ! grep -Eqx -- '-DHITLS_TLS_MTC(=1)?' "${HITLS_ROOT_DIR}/build/macros.txt" 2>/dev/null; then
    filtered_sources=()
    for source in "${sources[@]}"; do
        case "${source##*/}" in
            mtc_tls13_*.c) ;;
            *) filtered_sources+=("${source}") ;;
        esac
    done
    sources=(${filtered_sources[@]+"${filtered_sources[@]}"})
    echo "[SKIP] MTC demos (HITLS_TLS_MTC is disabled)"
fi
if (( ${#sources[@]} == 0 )); then
    echo "No demo sources found" >&2
    exit 1
fi
missing=0
for source in "${sources[@]}"; do
    name=$(basename "${source}" .c)
    if [[ ! -x ${BUILD_DIR}/${name} ]]; then
        echo "[FAIL] Missing executable: ${BUILD_DIR}/${name}" >&2
        missing=$((missing + 1))
    fi
done
if (( missing > 0 )); then
    echo "Build demos first: bash testcode/script/build_sdv.sh asan demos" >&2
    exit 1
fi

LOG_DIR=$(mktemp -d "${BUILD_DIR}/demo-logs.XXXXXX") || exit 1
WORK_DIR="${LOG_DIR}/work"
mkdir "${WORK_DIR}" || exit 1
ln -s "${DEMO_DIR}/assets" "${WORK_DIR}/assets" || exit 1
export LD_LIBRARY_PATH="${HITLS_ROOT_DIR}/build${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
ASAN_DETECT_LEAKS=1
if [[ $(uname) == Darwin ]]; then
    export DYLD_LIBRARY_PATH="${HITLS_ROOT_DIR}/build${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}"
    ASAN_DETECT_LEAKS=0
fi
# A sanitizer diagnostic must produce a failing process exit status.
ASAN_BASE="${ASAN_OPTIONS:-}:detect_stack_use_after_return=1:strict_string_checks=1:detect_leaks=${ASAN_DETECT_LEAKS}:halt_on_error=1:exitcode=1"
# Put every background demo job in its own process group (PGID == $!) so
# timeout and EXIT cleanup terminate forked descendants cleanly on macOS & Linux.
set -m
active_pids=()

terminate_process_group()
{
    local pid=$1 elapsed=0
    kill -TERM -- "-${pid}" 2>/dev/null || true
    kill -TERM "${pid}" 2>/dev/null || true
    while kill -0 "${pid}" 2>/dev/null || kill -0 -- "-${pid}" 2>/dev/null; do
        if (( elapsed >= 20 )); then
            break
        fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done
    kill -KILL -- "-${pid}" 2>/dev/null || true
    kill -KILL "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
}

cleanup()
{
    local pid
    for pid in ${active_pids[@]+"${active_pids[@]}"}; do
        kill -TERM -- "-${pid}" 2>/dev/null || true
        kill -TERM "${pid}" 2>/dev/null || true
    done
    local elapsed=0 alive
    while (( elapsed < 20 )); do
        alive=0
        for pid in ${active_pids[@]+"${active_pids[@]}"}; do
            if kill -0 "${pid}" 2>/dev/null || kill -0 -- "-${pid}" 2>/dev/null; then
                alive=1
                break
            fi
        done
        if (( alive == 0 )); then
            break
        fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done
    for pid in ${active_pids[@]+"${active_pids[@]}"}; do
        kill -KILL -- "-${pid}" 2>/dev/null || true
        kill -KILL "${pid}" 2>/dev/null || true
    done
    for pid in ${active_pids[@]+"${active_pids[@]}"}; do
        wait "${pid}" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
passed=0
failed=0

pick_free_port()
{
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || echo 14433
}

wait_with_timeout()
{
    local pid=$1 timeout_s=$2 elapsed=0 rc
    while kill -0 "${pid}" 2>/dev/null; do
        if (( elapsed >= timeout_s * 10 )); then
            terminate_process_group "${pid}"
            return 124
        fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done
    wait "${pid}"
    rc=$?
    if kill -0 -- "-${pid}" 2>/dev/null; then
        terminate_process_group "${pid}"
    fi
    return "${rc}"
}

wait_for_log()
{
    local logfile=$1 pattern=$2 pid=$3 timeout_s=$4 elapsed=0
    while (( elapsed < timeout_s * 10 )); do
        if grep -q -- "${pattern}" "${logfile}" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "${pid}" 2>/dev/null; then
            return 1
        fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done
    return 1
}

record_result()
{
    local name=$1 rc=$2 diagnostic has_asan=0
    for diagnostic in "${LOG_DIR}/${name}.asan"*; do
        has_asan=1
        break
    done
    if (( rc == 0 && has_asan == 0 )); then
        echo "[PASS] ${name}"
        passed=$((passed + 1))
    else
        echo "[FAIL] ${name} (exit ${rc}; log: ${LOG_DIR}/${name}.log)"
        tail -n 20 "${LOG_DIR}/${name}.log"
        for diagnostic in "${LOG_DIR}/${name}.asan"*; do
            echo "Sanitizer report: ${diagnostic}"
            head -n 20 "${diagnostic}"
        done
        failed=$((failed + 1))
    fi
}

start_demo()
{
    local name=$1 work_dir=$2
    shift 2
    (
        cd "${work_dir}" || exit 1
        export ASAN_OPTIONS="${ASAN_BASE}:log_path=${LOG_DIR}/${name}.asan"
        exec "$@"
    ) >"${LOG_DIR}/${name}.log" 2>&1 &
    demo_pid=$!
    active_pids+=("${demo_pid}")
}

build_uio_fail_interposer()
{
    if [[ -n ${UIO_FAIL_LIB} && -f ${UIO_FAIL_LIB} ]]; then
        return 0
    fi
    local src="${WORK_DIR}/fail_set_uio.c"
    cat >"${src}" <<'EOF'
#include <stdint.h>
#ifdef __APPLE__
int32_t HITLS_SetUio(void *ctx, void *uio);
static int32_t FakeSetUio(void *ctx, void *uio)
{
    (void)ctx;
    (void)uio;
    return 0x02010001;
}
__attribute__((used)) static const struct {
    const void *replacement;
    const void *replacee;
} g_interpose __attribute__((section("__DATA,__interpose"))) = {
    (const void *)FakeSetUio,
    (const void *)HITLS_SetUio
};
#else
int32_t HITLS_SetUio(void *ctx, void *uio)
{
    (void)ctx;
    (void)uio;
    return 0x02010001;
}
#endif
EOF
    local cc_bin="${CC:-cc}"
    if [[ $(uname) == Darwin ]]; then
        UIO_FAIL_LIB="${WORK_DIR}/fail_set_uio.dylib"
        "${cc_bin}" -shared -fPIC -o "${UIO_FAIL_LIB}" "${src}" \
            -L"${HITLS_ROOT_DIR}/build" -lhitls_tls -Wl,-rpath,"${HITLS_ROOT_DIR}/build" \
            >"${LOG_DIR}/fail_set_uio_build.log" 2>&1 || return 1
    else
        UIO_FAIL_LIB="${WORK_DIR}/fail_set_uio.so"
        "${cc_bin}" -shared -fPIC -o "${UIO_FAIL_LIB}" "${src}" \
            >"${LOG_DIR}/fail_set_uio_build.log" 2>&1 || return 1
    fi
    return 0
}

start_demo_uio_fail()
{
    local name=$1 work_dir=$2
    shift 2
    (
        cd "${work_dir}" || exit 1
        export ASAN_OPTIONS="${ASAN_BASE}:log_path=${LOG_DIR}/${name}.asan"
        if [[ $(uname) == Darwin ]]; then
            export DYLD_INSERT_LIBRARIES="${DYLD_INSERT_LIBRARIES:+${DYLD_INSERT_LIBRARIES}:}${UIO_FAIL_LIB}"
        else
            if [[ "${LD_PRELOAD:-}" == *libasan.so* || "${LD_PRELOAD:-}" == *libclang_rt.asan* ]]; then
                export LD_PRELOAD="${LD_PRELOAD}:${UIO_FAIL_LIB}"
            else
                asan_rt=""
                if command -v ldd >/dev/null 2>&1; then
                    asan_rt=$(ldd "$1" 2>/dev/null | awk '/(libasan\.so|libclang_rt\.asan)/ && $2 == "=>" && $3 ~ /^\// {print $3; exit}')
                fi
                if [[ -n "${asan_rt}" && -f "${asan_rt}" ]]; then
                    export LD_PRELOAD="${asan_rt}:${UIO_FAIL_LIB}${LD_PRELOAD:+:${LD_PRELOAD}}"
                else
                    export LD_PRELOAD="${UIO_FAIL_LIB}${LD_PRELOAD:+:${LD_PRELOAD}}"
                fi
            fi
        fi
        exec "$@"
    ) >"${LOG_DIR}/${name}.log" 2>&1 &
    demo_pid=$!
    active_pids+=("${demo_pid}")
}

run_demo()
{
    local name=$1 work_dir=$2 rc
    shift 2
    start_demo "${name}" "${work_dir}" "$@"
    wait_with_timeout "${demo_pid}" "${DEMO_TIMEOUT_SEC}"
    rc=$?
    active_pids=()
    record_result "${name}" "${rc}"
}

run_demo_expect_fail()
{
    local name=$1 work_dir=$2 expected_diag=$3 rc
    shift 3
    start_demo "${name}" "${work_dir}" "$@"
    wait_with_timeout "${demo_pid}" "${DEMO_TIMEOUT_SEC}"
    rc=$?
    active_pids=()
    if (( rc == 1 )) && grep -Fq -- "${expected_diag}" "${LOG_DIR}/${name}.log"; then
        record_result "${name}" 0
    else
        echo "[FAIL] ${name} expected rc=1 and diagnostic '${expected_diag}', got rc=${rc}" >&2
        record_result "${name}" 1
    fi
}

run_mtc_server_pair()
{
    local port server_pid client_pid server_rc client_rc
    port=$(pick_free_port)
    start_demo "mtc_tls13_server" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_server" \
        --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key"
    server_pid=${demo_pid}
    if ! wait_for_log "${LOG_DIR}/mtc_tls13_server.log" "listening" "${server_pid}" 10; then
        terminate_process_group "${server_pid}"
        server_rc=1
        active_pids=()
        record_result "mtc_tls13_server" "${server_rc}"
        return
    fi
    start_demo "mtc_tls13_server_client" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_adaptive_client" \
        --mtc --port "${port}"
    client_pid=${demo_pid}
    wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
    client_rc=$?
    if (( client_rc != 0 )); then
        kill -TERM -- "-${server_pid}" 2>/dev/null || true
    fi
    wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
    server_rc=$?
    active_pids=()
    record_result "mtc_tls13_server" "${server_rc}"
    record_result "mtc_tls13_server_client" "${client_rc}"

    # Negative checks: missing key, cert/key mismatch, optional CA failure cleanup,
    # stalled peer, actual UIO setup failure, and bind failure must exit 1 cleanly
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_server_missing_key" "${WORK_DIR}" "(key_load_fail)" \
        "${BUILD_DIR}/mtc_tls13_server" \
        --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/nonexistent.key"
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_server_mismatch_key" "${WORK_DIR}" "(key_mismatch)" \
        "${BUILD_DIR}/mtc_tls13_server" \
        --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/x509.key"
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_server_bad_ca_parse" "${WORK_DIR}" "[SERVER] CertParseFile(" \
        "${BUILD_DIR}/mtc_tls13_server" \
        --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key" \
        "${MTC_CERT_DIR}/nonexistent.ca"
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_server_non_ca_cleanup" "${WORK_DIR}" "[SERVER] AddCertToStore(" \
        "${BUILD_DIR}/mtc_tls13_server" \
        --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key" \
        "${MTC_NON_CA}"

    # Stalled peer: plain TCP client connects and sends nothing -> server must time out cleanly (rc=1)
    local helper_pid helper_rc
    port=$(pick_free_port)
    start_demo "mtc_tls13_server_stalled_peer" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_server" \
        --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key"
    server_pid=${demo_pid}
    if ! wait_for_log "${LOG_DIR}/mtc_tls13_server_stalled_peer.log" "listening" "${server_pid}" 10; then
        terminate_process_group "${server_pid}"
        active_pids=()
        record_result "mtc_tls13_server_stalled_peer" 1
    else
        python3 - "${port}" <<'PY' >"${LOG_DIR}/mtc_tls13_server_stalled_peer_helper.log" 2>&1
import socket, sys
port = int(sys.argv[1])
with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    s.settimeout(6)
    data = s.recv(1)
    if data != b"":
        sys.exit(2)
PY
        helper_rc=$?
        wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
        server_rc=$?
        active_pids=()
        if (( helper_rc == 0 && server_rc == 1 )) && \
           grep -Fq -- "[SERVER] HITLS_Accept timed out" "${LOG_DIR}/mtc_tls13_server_stalled_peer.log"; then
            record_result "mtc_tls13_server_stalled_peer" 0
        else
            echo "[FAIL] mtc_tls13_server_stalled_peer expected helper_rc=0 server_rc=1 and timeout diag, got helper_rc=${helper_rc} server_rc=${server_rc}" >&2
            record_result "mtc_tls13_server_stalled_peer" 1
        fi
    fi

    # UIO/socket bind failure: another socket holds the port -> server must exit 1 with bind diagnostic
    port=$(pick_free_port)
    rm -f "${LOG_DIR}/mtc_bind_hold.ready" "${LOG_DIR}/mtc_bind_hold.stop"
    python3 - "${port}" "${LOG_DIR}/mtc_bind_hold.ready" "${LOG_DIR}/mtc_bind_hold.stop" \
        <<'PY' >"${LOG_DIR}/mtc_tls13_server_bind_fail_helper.log" 2>&1 &
import os, socket, sys, time
port, ready_file, stop_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("0.0.0.0", port))
srv.listen(1)
with open(ready_file, "w") as f:
    f.write("ready\n")
try:
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and not os.path.exists(stop_file):
        time.sleep(0.05)
finally:
    srv.close()
PY
    helper_pid=$!
    active_pids+=("${helper_pid}")
    if wait_for_log "${LOG_DIR}/mtc_bind_hold.ready" "ready" "${helper_pid}" 10; then
        start_demo "mtc_tls13_server_bind_fail" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_server" \
            --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key"
        server_pid=${demo_pid}
        wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
        server_rc=$?
        touch "${LOG_DIR}/mtc_bind_hold.stop"
        wait_with_timeout "${helper_pid}" 5
        helper_rc=$?
        active_pids=()
        if (( helper_rc == 0 && server_rc == 1 )) && \
           grep -Fq -- "[SERVER] bind(port=${port}) failed" "${LOG_DIR}/mtc_tls13_server_bind_fail.log"; then
            record_result "mtc_tls13_server_bind_fail" 0
        else
            echo "[FAIL] mtc_tls13_server_bind_fail expected helper_rc=0 server_rc=1 and bind diag, got helper_rc=${helper_rc} server_rc=${server_rc}" >&2
            record_result "mtc_tls13_server_bind_fail" 1
        fi
    else
        touch "${LOG_DIR}/mtc_bind_hold.stop"
        terminate_process_group "${helper_pid}"
        active_pids=()
        record_result "mtc_tls13_server_bind_fail" 1
    fi

    # Actual UIO setup failure: HITLS_SetUio fails after BSL_UIO_New + SET_FD -> server cleans up uio/ctx and exits 1
    if build_uio_fail_interposer; then
        port=$(pick_free_port)
        start_demo_uio_fail "mtc_tls13_server_uio_fail" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_server" \
            --accept-once "${port}" "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key"
        server_pid=${demo_pid}
        if ! wait_for_log "${LOG_DIR}/mtc_tls13_server_uio_fail.log" "listening" "${server_pid}" 10; then
            terminate_process_group "${server_pid}"
            active_pids=()
            record_result "mtc_tls13_server_uio_fail" 1
        else
            python3 - "${port}" <<'PY' >"${LOG_DIR}/mtc_tls13_server_uio_fail_helper.log" 2>&1
import socket, sys
port = int(sys.argv[1])
with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    s.settimeout(5)
    data = s.recv(1)
    if data != b"":
        sys.exit(2)
PY
            helper_rc=$?
            wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
            server_rc=$?
            active_pids=()
            if (( helper_rc == 0 && server_rc == 1 )) && \
               grep -Fq -- "[SERVER] HITLS_SetUio failed" "${LOG_DIR}/mtc_tls13_server_uio_fail.log"; then
                record_result "mtc_tls13_server_uio_fail" 0
            else
                echo "[FAIL] mtc_tls13_server_uio_fail expected helper_rc=0 server_rc=1 and SetUio diag, got helper_rc=${helper_rc} server_rc=${server_rc}" >&2
                record_result "mtc_tls13_server_uio_fail" 1
            fi
        fi
    else
        record_result "mtc_tls13_server_uio_fail" 1
    fi
}

run_mtc_adaptive_suite()
{
    local port server_pid client_pid server_rc client_rc mode_name mode_rc
    local -a modes=("x509" "standalone" "landmark")
    port=$(pick_free_port)
    start_demo "mtc_tls13_adaptive_server" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --max-conns 3 \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/mtc_server.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/x509.key"
    server_pid=${demo_pid}
    if ! wait_for_log "${LOG_DIR}/mtc_tls13_adaptive_server.log" "Waiting..." "${server_pid}" 10; then
        terminate_process_group "${server_pid}"
        server_rc=1
        active_pids=()
        record_result "mtc_tls13_adaptive_server" "${server_rc}"
        return
    fi

    local any_client_fail=0
    for mode_name in "${modes[@]}"; do
        case "${mode_name}" in
            x509)
                start_demo "mtc_tls13_adaptive_client_${mode_name}" "${WORK_DIR}" \
                    "${BUILD_DIR}/mtc_tls13_adaptive_client" --expect-adaptive --port "${port}"
                ;;
            standalone)
                start_demo "mtc_tls13_adaptive_client_${mode_name}" "${WORK_DIR}" \
                    "${BUILD_DIR}/mtc_tls13_adaptive_client" --mtc --expect-adaptive --port "${port}"
                ;;
            landmark)
                start_demo "mtc_tls13_adaptive_client_${mode_name}" "${WORK_DIR}" \
                    "${BUILD_DIR}/mtc_tls13_adaptive_client" --mtc-landmark --expect-adaptive --port "${port}"
                ;;
        esac
        client_pid=${demo_pid}
        wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
        mode_rc=$?
        record_result "mtc_tls13_adaptive_client_${mode_name}" "${mode_rc}"
        if (( mode_rc != 0 )); then
            any_client_fail=1
        fi
    done
    if (( any_client_fail != 0 )); then
        kill -TERM -- "-${server_pid}" 2>/dev/null || true
    fi
    wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
    server_rc=$?
    active_pids=()
    record_result "mtc_tls13_adaptive_server" "${server_rc}"

    # Verify explicit --status-page mode with per-connection ClientHello capture
    port=$(pick_free_port)
    start_demo "mtc_tls13_adaptive_server_status_page" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --status-page --accept-once \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/mtc_server.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/x509.key"
    server_pid=${demo_pid}
    if ! wait_for_log "${LOG_DIR}/mtc_tls13_adaptive_server_status_page.log" "Waiting..." "${server_pid}" 10; then
        terminate_process_group "${server_pid}"
        server_rc=1
        active_pids=()
        record_result "mtc_tls13_adaptive_server_status_page" "${server_rc}"
        return
    fi
    start_demo "mtc_tls13_adaptive_client_status_page" "${WORK_DIR}" \
        "${BUILD_DIR}/mtc_tls13_adaptive_client" --mtc-landmark --port "${port}" --expect-status-page
    client_pid=${demo_pid}
    wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
    client_rc=$?
    if (( client_rc != 0 )); then
        kill -TERM -- "-${server_pid}" 2>/dev/null || true
    fi
    wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
    server_rc=$?
    active_pids=()
    record_result "mtc_tls13_adaptive_server_status_page" "${server_rc}"
    record_result "mtc_tls13_adaptive_client_status_page" "${client_rc}"

    # Negative checks: missing key, cert/key mismatch, bad X.509 config, partial/stalled requests,
    # client abrupt close, client stalled response, and client connect failure
    local helper_rc
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_adaptive_server_missing_key" "${WORK_DIR}" "(key_load_fail)" \
        "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --accept-once \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/nonexistent.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/x509.key"
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_adaptive_server_mismatch_key" "${WORK_DIR}" "(key_mismatch)" \
        "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --accept-once \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/x509.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/x509.key"
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_adaptive_server_bad_x509" "${WORK_DIR}" "(x509_key_mismatch)" \
        "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --accept-once \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/mtc_server.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/mtc_server.key"

    # Server I/O failure: client completes TLS 1.3 handshake (X.509 fallback), sends partial HTTP header
    # without \r\n\r\n, and closes -> server MUST exit 1 with incomplete-request diagnostic
    port=$(pick_free_port)
    start_demo "mtc_tls13_adaptive_server_partial_req" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --accept-once \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/mtc_server.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/x509.key"
    server_pid=${demo_pid}
    if ! wait_for_log "${LOG_DIR}/mtc_tls13_adaptive_server_partial_req.log" "Waiting..." "${server_pid}" 10; then
        terminate_process_group "${server_pid}"
        active_pids=()
        record_result "mtc_tls13_adaptive_server_partial_req" 1
    else
        python3 - "${port}" <<'PY' >"${LOG_DIR}/mtc_tls13_adaptive_server_partial_req_helper.log" 2>&1
import socket, ssl, sys
port = int(sys.argv[1])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
        tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
PY
        helper_rc=$?
        wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
        server_rc=$?
        active_pids=()
        if (( helper_rc == 0 && server_rc == 1 )) && \
           grep -Fq -- "[SERVER] incomplete or failed HTTP request" "${LOG_DIR}/mtc_tls13_adaptive_server_partial_req.log"; then
            record_result "mtc_tls13_adaptive_server_partial_req" 0
        else
            echo "[FAIL] mtc_tls13_adaptive_server_partial_req expected helper_rc=0 server_rc=1 and partial-req diag, got helper_rc=${helper_rc} server_rc=${server_rc}" >&2
            record_result "mtc_tls13_adaptive_server_partial_req" 1
        fi
    fi

    # Stalled server request: client completes TLS 1.3 handshake, sends partial header, and stalls ->
    # server must hit its monotonic read deadline and exit 1 cleanly
    port=$(pick_free_port)
    start_demo "mtc_tls13_adaptive_server_stalled_req" "${WORK_DIR}" "${BUILD_DIR}/mtc_tls13_adaptive_server" \
        --port "${port}" --accept-once \
        --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
        --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
        --key "${MTC_CERT_DIR}/mtc_server.key" \
        --x509-cert "${MTC_CERT_DIR}/x509.crt" \
        --x509-key "${MTC_CERT_DIR}/x509.key"
    server_pid=${demo_pid}
    if ! wait_for_log "${LOG_DIR}/mtc_tls13_adaptive_server_stalled_req.log" "Waiting..." "${server_pid}" 10; then
        terminate_process_group "${server_pid}"
        active_pids=()
        record_result "mtc_tls13_adaptive_server_stalled_req" 1
    else
        python3 - "${port}" <<'PY' >"${LOG_DIR}/mtc_tls13_adaptive_server_stalled_req_helper.log" 2>&1
import socket, ssl, sys
port = int(sys.argv[1])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
        tls.sendall(b"GET / HTTP/1.1\r\n")
        tls.settimeout(6)
        data = tls.recv(1)
        if data != b"":
            sys.exit(2)
PY
        helper_rc=$?
        wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
        server_rc=$?
        active_pids=()
        if (( helper_rc == 0 && server_rc == 1 )) && \
           grep -Fq -- "[SERVER] HTTP request read timed out" "${LOG_DIR}/mtc_tls13_adaptive_server_stalled_req.log"; then
            record_result "mtc_tls13_adaptive_server_stalled_req" 0
        else
            echo "[FAIL] mtc_tls13_adaptive_server_stalled_req expected helper_rc=0 server_rc=1 and timeout diag, got helper_rc=${helper_rc} server_rc=${server_rc}" >&2
            record_result "mtc_tls13_adaptive_server_stalled_req" 1
        fi
    fi

    # Client I/O failure: peer sends full HTTP response matching Content-Length, then resets TCP on tls
    # without TLS close_notify -> client MUST distinguish read failure from clean EOF and exit 1
    port=$(pick_free_port)
    rm -f "${LOG_DIR}/mtc_client_io_srv.ready"
    python3 - "${port}" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/x509.key" "${LOG_DIR}/mtc_client_io_srv.ready" \
        <<'PY' >"${LOG_DIR}/mtc_tls13_adaptive_client_io_fail_helper.log" 2>&1 &
import socket, ssl, struct, sys, time
port, cert, key, ready_file = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
srv.settimeout(10)
with open(ready_file, "w") as f:
    f.write("ready\n")
try:
    conn, _ = srv.accept()
    tls = ctx.wrap_socket(conn, server_side=True)
    try:
        tls.recv(4096)
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        time.sleep(0.05)
        tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    finally:
        tls.close()
finally:
    srv.close()
PY
    server_pid=$!
    active_pids+=("${server_pid}")
    if wait_for_log "${LOG_DIR}/mtc_client_io_srv.ready" "ready" "${server_pid}" 10; then
        start_demo "mtc_tls13_adaptive_client_io_fail" "${WORK_DIR}" \
            "${BUILD_DIR}/mtc_tls13_adaptive_client" --port "${port}"
        client_pid=${demo_pid}
        wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
        client_rc=$?
        wait_with_timeout "${server_pid}" 5
        helper_rc=$?
        active_pids=()
        if (( helper_rc == 0 && client_rc == 1 )) && \
           grep -Fq -- "[CLIENT] HITLS_Read failed:" "${LOG_DIR}/mtc_tls13_adaptive_client_io_fail.log"; then
            record_result "mtc_tls13_adaptive_client_io_fail" 0
        else
            echo "[FAIL] mtc_tls13_adaptive_client_io_fail expected helper_rc=0 client_rc=1 and read-fail diag, got helper_rc=${helper_rc} client_rc=${client_rc}" >&2
            record_result "mtc_tls13_adaptive_client_io_fail" 1
        fi
    else
        terminate_process_group "${server_pid}"
        active_pids=()
        record_result "mtc_tls13_adaptive_client_io_fail" 1
    fi

    # Stalled client response: server completes TLS 1.3 handshake, reads request, and stalls ->
    # client must hit its monotonic read deadline and exit 1 cleanly
    port=$(pick_free_port)
    rm -f "${LOG_DIR}/mtc_client_stall_srv.ready"
    python3 - "${port}" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/x509.key" "${LOG_DIR}/mtc_client_stall_srv.ready" \
        <<'PY' >"${LOG_DIR}/mtc_tls13_adaptive_client_stalled_resp_helper.log" 2>&1 &
import socket, ssl, sys
port, cert, key, ready_file = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
srv.settimeout(10)
with open(ready_file, "w") as f:
    f.write("ready\n")
try:
    conn, _ = srv.accept()
    tls = ctx.wrap_socket(conn, server_side=True)
    try:
        tls.settimeout(6)
        req = tls.recv(4096)
        if not req:
            sys.exit(2)
        more = tls.recv(1)
        if more != b"":
            sys.exit(3)
    finally:
        tls.close()
finally:
    srv.close()
PY
    server_pid=$!
    active_pids+=("${server_pid}")
    if wait_for_log "${LOG_DIR}/mtc_client_stall_srv.ready" "ready" "${server_pid}" 10; then
        start_demo "mtc_tls13_adaptive_client_stalled_resp" "${WORK_DIR}" \
            "${BUILD_DIR}/mtc_tls13_adaptive_client" --port "${port}"
        client_pid=${demo_pid}
        wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
        client_rc=$?
        wait_with_timeout "${server_pid}" 5
        helper_rc=$?
        active_pids=()
        if (( helper_rc == 0 && client_rc == 1 )) && \
           grep -Fq -- "[CLIENT] HITLS_Read timed out waiting for response" "${LOG_DIR}/mtc_tls13_adaptive_client_stalled_resp.log"; then
            record_result "mtc_tls13_adaptive_client_stalled_resp" 0
        else
            echo "[FAIL] mtc_tls13_adaptive_client_stalled_resp expected helper_rc=0 client_rc=1 and timeout diag, got helper_rc=${helper_rc} client_rc=${client_rc}" >&2
            record_result "mtc_tls13_adaptive_client_stalled_resp" 1
        fi
    else
        terminate_process_group "${server_pid}"
        active_pids=()
        record_result "mtc_tls13_adaptive_client_stalled_resp" 1
    fi

    # Client transport failure: connecting to an unused port must exit 1 cleanly
    port=$(pick_free_port)
    run_demo_expect_fail "mtc_tls13_adaptive_client_connect_fail" "${WORK_DIR}" "[CLIENT] TCP connect failed" \
        "${BUILD_DIR}/mtc_tls13_adaptive_client" --port "${port}"

    # Actual UIO setup failures (post-BSL_UIO_New + SET_FD): adaptive server & client must clean up uio/ctx and exit 1
    if build_uio_fail_interposer; then
        port=$(pick_free_port)
        start_demo_uio_fail "mtc_tls13_adaptive_server_uio_fail" "${WORK_DIR}" \
            "${BUILD_DIR}/mtc_tls13_adaptive_server" \
            --port "${port}" --accept-once \
            --standalone "${MTC_CERT_DIR}/standalone_mtc.pem" \
            --landmark-cert "${MTC_CERT_DIR}/landmark_mtc.pem" \
            --key "${MTC_CERT_DIR}/mtc_server.key" \
            --x509-cert "${MTC_CERT_DIR}/x509.crt" \
            --x509-key "${MTC_CERT_DIR}/x509.key"
        server_pid=${demo_pid}
        if ! wait_for_log "${LOG_DIR}/mtc_tls13_adaptive_server_uio_fail.log" "Waiting..." "${server_pid}" 10; then
            terminate_process_group "${server_pid}"
            active_pids=()
            record_result "mtc_tls13_adaptive_server_uio_fail" 1
        else
            python3 - "${port}" <<'PY' >"${LOG_DIR}/mtc_tls13_adaptive_server_uio_fail_helper.log" 2>&1
import socket, sys
port = int(sys.argv[1])
with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    s.settimeout(5)
    data = s.recv(1)
    if data != b"":
        sys.exit(2)
PY
            helper_rc=$?
            wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
            server_rc=$?
            active_pids=()
            if (( helper_rc == 0 && server_rc == 1 )) && \
               grep -Fq -- "[SERVER] UIO setup failed" "${LOG_DIR}/mtc_tls13_adaptive_server_uio_fail.log"; then
                record_result "mtc_tls13_adaptive_server_uio_fail" 0
            else
                echo "[FAIL] mtc_tls13_adaptive_server_uio_fail expected helper_rc=0 server_rc=1 and UIO diag, got helper_rc=${helper_rc} server_rc=${server_rc}" >&2
                record_result "mtc_tls13_adaptive_server_uio_fail" 1
            fi
        fi

        port=$(pick_free_port)
        rm -f "${LOG_DIR}/mtc_client_uio_srv.ready"
        python3 - "${port}" "${LOG_DIR}/mtc_client_uio_srv.ready" \
            <<'PY' >"${LOG_DIR}/mtc_tls13_adaptive_client_uio_fail_helper.log" 2>&1 &
import socket, sys
port, ready_file = int(sys.argv[1]), sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
srv.settimeout(10)
with open(ready_file, "w") as f:
    f.write("ready\n")
try:
    conn, _ = srv.accept()
    with conn:
        conn.settimeout(5)
        data = conn.recv(1)
        if data != b"":
            sys.exit(2)
finally:
    srv.close()
PY
        server_pid=$!
        active_pids+=("${server_pid}")
        if wait_for_log "${LOG_DIR}/mtc_client_uio_srv.ready" "ready" "${server_pid}" 10; then
            start_demo_uio_fail "mtc_tls13_adaptive_client_uio_fail" "${WORK_DIR}" \
                "${BUILD_DIR}/mtc_tls13_adaptive_client" --port "${port}"
            client_pid=${demo_pid}
            wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
            client_rc=$?
            wait_with_timeout "${server_pid}" 5
            helper_rc=$?
            active_pids=()
            if (( helper_rc == 0 && client_rc == 1 )) && \
               grep -Fq -- "[CLIENT] context/UIO setup failed" "${LOG_DIR}/mtc_tls13_adaptive_client_uio_fail.log"; then
                record_result "mtc_tls13_adaptive_client_uio_fail" 0
            else
                echo "[FAIL] mtc_tls13_adaptive_client_uio_fail expected helper_rc=0 client_rc=1 and UIO diag, got helper_rc=${helper_rc} client_rc=${client_rc}" >&2
                record_result "mtc_tls13_adaptive_client_uio_fail" 1
            fi
        else
            terminate_process_group "${server_pid}"
            active_pids=()
            record_result "mtc_tls13_adaptive_client_uio_fail" 1
        fi
    else
        record_result "mtc_tls13_adaptive_server_uio_fail" 1
        record_result "mtc_tls13_adaptive_client_uio_fail" 1
    fi
}

run_pair()
{
    local server=$1 client=$2 work_dir=$3 server_pid client_pid server_rc client_rc
    start_demo "${server}" "${work_dir}" "${BUILD_DIR}/${server}"
    server_pid=${demo_pid}
    # These one-connection servers must not be probed with an extra connection.
    sleep 1
    start_demo "${client}" "${work_dir}" "${BUILD_DIR}/${client}"
    client_pid=${demo_pid}
    wait_with_timeout "${client_pid}" "${DEMO_TIMEOUT_SEC}"
    client_rc=$?
    if (( client_rc != 0 )); then
        kill -TERM -- "-${server_pid}" 2>/dev/null || true
    fi
    wait_with_timeout "${server_pid}" "${DEMO_TIMEOUT_SEC}"
    server_rc=$?
    active_pids=()
    record_result "${server}" "${server_rc}"
    record_result "${client}" "${client_rc}"
}

echo "Demo logs: ${LOG_DIR}"
for source in "${sources[@]}"; do
    name=$(basename "${source}" .c)
    case "${name}" in
        example_tlcp_client|example_dtls13_udp_client|example_tls13_rfc9973_client|mtc_tls13_adaptive_client)
            # Accounted for by paired runners, including both exit statuses.
            ;;
        mtc_tls13_demo)
            run_demo "${name}" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key"
            run_demo "${name}_with_ca" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key" "${MTC_RSA_CA}"
            run_demo_expect_fail "${name}_missing_key" "${WORK_DIR}" "(key_load_fail)" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/nonexistent.key"
            run_demo_expect_fail "${name}_mismatch_key" "${WORK_DIR}" "(key_mismatch)" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/x509.key"
            run_demo_expect_fail "${name}_bad_ca_parse" "${WORK_DIR}" "[SERVER] Parse CA failed:" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key" "${MTC_CERT_DIR}/nonexistent.ca"
            run_demo_expect_fail "${name}_non_ca_cleanup" "${WORK_DIR}" "[SERVER] AddCertToStore failed:" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key" "${MTC_NON_CA}"
            if build_uio_fail_interposer; then
                start_demo_uio_fail "${name}_uio_fail" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                    "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/mtc_server.key"
                wait_with_timeout "${demo_pid}" "${DEMO_TIMEOUT_SEC}"
                uio_rc=$?
                active_pids=()
                if (( uio_rc == 1 )) && \
                   grep -Fq -- "[SERVER] SetUio failed:" "${LOG_DIR}/${name}_uio_fail.log" && \
                   grep -Fq -- "[CLIENT] UIO setup failed" "${LOG_DIR}/${name}_uio_fail.log"; then
                    record_result "${name}_uio_fail" 0
                else
                    echo "[FAIL] ${name}_uio_fail expected rc=1 and server+client SetUio diag, got rc=${uio_rc}" >&2
                    record_result "${name}_uio_fail" 1
                fi
            else
                record_result "${name}_uio_fail" 1
            fi
            ;;
        mtc_tls13_adaptive_demo)
            run_demo "${name}" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/landmark_mtc.pem" \
                "${MTC_CERT_DIR}/mtc_server.key" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/x509.key"
            run_demo_expect_fail "${name}_missing_key" "${WORK_DIR}" "(key_load_fail)" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/landmark_mtc.pem" \
                "${MTC_CERT_DIR}/nonexistent.key" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/x509.key"
            run_demo_expect_fail "${name}_mismatch_key" "${WORK_DIR}" "(key_mismatch)" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/landmark_mtc.pem" \
                "${MTC_CERT_DIR}/x509.key" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/x509.key"
            run_demo_expect_fail "${name}_bad_x509" "${WORK_DIR}" "(x509_key_mismatch)" \
                "${BUILD_DIR}/${name}" \
                "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/landmark_mtc.pem" \
                "${MTC_CERT_DIR}/mtc_server.key" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/mtc_server.key"
            if build_uio_fail_interposer; then
                start_demo_uio_fail "${name}_uio_fail" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                    "${MTC_CERT_DIR}/standalone_mtc.pem" "${MTC_CERT_DIR}/landmark_mtc.pem" \
                    "${MTC_CERT_DIR}/mtc_server.key" "${MTC_CERT_DIR}/x509.crt" "${MTC_CERT_DIR}/x509.key"
                wait_with_timeout "${demo_pid}" "${DEMO_TIMEOUT_SEC}"
                uio_rc=$?
                active_pids=()
                if (( uio_rc == 1 )) && \
                   grep -Fq -- "[SERVER] UIO setup failed" "${LOG_DIR}/${name}_uio_fail.log" && \
                   grep -Fq -- "[CLIENT] UIO setup failed" "${LOG_DIR}/${name}_uio_fail.log"; then
                    record_result "${name}_uio_fail" 0
                else
                    echo "[FAIL] ${name}_uio_fail expected rc=1 and server+client UIO diag, got rc=${uio_rc}" >&2
                    record_result "${name}_uio_fail" 1
                fi
            else
                record_result "${name}_uio_fail" 1
            fi
            ;;
        mtc_tls13_server)
            run_mtc_server_pair
            ;;
        mtc_tls13_adaptive_server)
            run_mtc_adaptive_suite
            ;;
        example_tlcp_server)
            run_pair "${name}" example_tlcp_client "${WORK_DIR}"
            ;;
        example_dtls13_udp_server)
            run_pair "${name}" example_dtls13_udp_client "${BUILD_DIR}"
            ;;
        example_tls13_rfc9973_server)
            run_pair "${name}" example_tls13_rfc9973_client "${BUILD_DIR}"
            ;;
        example_default_ca_path)
            # Exercise verification without installing test roots in the system trust store.
            certs="${HITLS_ROOT_DIR}/testcode/testdata/tls/certificate/pem/rsa_sha256"
            run_demo "${name}" "${WORK_DIR}" "${BUILD_DIR}/${name}" "${certs}/server.pem" "${certs}"
            ;;
        example_es_raw_dump)
            noise_sources=()
            if grep -qx -- '-DHITLS_CRYPTO_ENTROPY_NS_CPUJITTER' "${HITLS_ROOT_DIR}/build/macros.txt"; then
                noise_sources+=(jitter)
            fi
            if grep -qx -- '-DHITLS_CRYPTO_ENTROPY_NS_HASHLOOP' "${HITLS_ROOT_DIR}/build/macros.txt"; then
                noise_sources+=(hashloop)
            fi
            if (( ${#noise_sources[@]} == 0 )); then
                echo "No built-in noise source enabled" >"${LOG_DIR}/${name}.log"
                record_result "${name}" 1
            fi
            for noise in ${noise_sources[@]+"${noise_sources[@]}"}; do
                run_demo "${name}_${noise}" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                    "${noise}" seq "${WORK_DIR}/${noise}.raw" 1000 lsb8
            done
            ;;
        example_ocsp_stapling)
            run_demo "${name}" "${BUILD_DIR}" "${BUILD_DIR}/${name}" \
                tls1.2:tls1.3 tls1.2:tls1.3 1 1
            ;;
        example_entropy_dump)
            conditioner=sha3_256_df
            if grep -qx -- '-DHITLS_CRYPTO_ENTROPY_GM_CF' "${HITLS_ROOT_DIR}/build/macros.txt"; then
                conditioner=sm3_df
            fi
            run_demo "${name}" "${WORK_DIR}" "${BUILD_DIR}/${name}" \
                "${WORK_DIR}/entropy.bin" 1 "${conditioner}" drbg
            ;;
        *)
            run_demo "${name}" "${WORK_DIR}" "${BUILD_DIR}/${name}"
            ;;
    esac
done
echo "Demo summary: Pass=${passed} Fail=${failed}; logs: ${LOG_DIR}"
(( failed == 0 ))
