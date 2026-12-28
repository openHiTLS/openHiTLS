# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
"""Run already built Windows SDV suites natively or under Wine serially and preserve per-suite evidence."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import sys
import time
from collections import deque
from datetime import datetime, timezone

SUMMARY = re.compile(rb"(PASS|FAIL) \|\| Run\s+(\d+)\s+testcases,\s*passed:\s*(\d+)"
                     rb"\s*,\s*skipped:\s*(\d+)\s*,\s*failed:\s*(\d+)")
VECTOR = re.compile(rb"^\d+:", re.M)

# A worker can get stuck during thread-exit cleanup. Give the parent an
# independent timeout for each vector, including parameterized cases.
ISOLATED_SUITES = {"test_suite_sdv_async_sal", "test_suite_sdv_async_threadlocal"}

# Tree generation makes the complete XMSS suites slow on Windows and Wine.
# Set HITLS_SDV_FULL_XMSS=1 to run every vector with the same binaries.
XMSS_SMOKE = {
    "test_suite_sdv_eal_xmss": (
        "XMSS: genkey test",
        "XMSS: KAT sign test, CRYPT_XMSS_SHA2_10_256 testcase 2",
        "XMSS: KAT verify test, CRYPT_XMSS_SHA2_10_256 testcase 2",  # Root mismatch
        "XMSS: KAT verify test, CRYPT_XMSS_SHA2_10_256 testcase 3",  # Valid signature
        "XMSSMT: sign and verify with CRYPT_PKEY_XMSSMT type",
    ),
    "test_suite_sdv_eal_xmss_hardening": (
        "XMSS: last-valid-index and exhausted-state transition",
    ),
}

# Maximum skipped vectors in the UCRT64 full profile. Unlisted suites must run every selected vector.
SKIP_LIMITS = {
    "test_suite_sdv_async_e2e": 1,
    "test_suite_sdv_async_none": 5,
    "test_suite_sdv_async_regress": 11,
    "test_suite_sdv_async_threadlocal": 2,
    "test_suite_sdv_sal_dl": 6,
    "test_suite_sdv_eal_aes": 6,
    "test_suite_sdv_eal_curve25519": 8,
    "test_suite_sdv_ealinit": 2,
    # Six NIST vectors use other multipliers, two require lock-based refs and one needs SM2 assembly.
    "test_suite_sdv_eal_ecdh": 9,
    "test_suite_sdv_eal_sm2_sign": 10,  # These vectors require the x86_64 or ARMv8 SM2 assembly backend.
    "test_suite_sdv_ecdh_lite": 587,
    "test_suite_sdv_asn1_certkey": 35,
    "test_suite_sdv_entropy": 4,
    "test_suite_sdv_mldsa_util": 2,
    "test_suite_sdv_mlkem": 1,
    "test_suite_sdv_eal_iso19790_provider": 104,
    "test_suite_sdv_eal_sm_provider": 13,
    "test_suite_sdv_eal_md_sha2": 26,
    "test_suite_sdv_eal_sm4": 3,
    "test_suite_sdv_x509_check": 1,
    "test_suite_sdv_common": 2,
    "test_suite_sdv_x509_csr": 2,
    "test_suite_sdv_x509_vfy_store": 2,
    "test_suite_sdv_frame_encrypt_then_mac": 2,
}


def xmss_smoke_vectors(suite, data):
    # Map unique titles to --vector indices so reordering the .datax file preserves coverage.
    lines = data.splitlines()
    titles = [lines[i - 1] if i else b"" for i, line in enumerate(lines) if VECTOR.match(line)]
    indices = []
    for title in XMSS_SMOKE[suite]:
        name = title.encode("ascii")
        if titles.count(name) != 1:
            raise ValueError(f"{suite}: expected exactly one vector named '{title}'")
        indices.append(titles.index(name))
    return indices


def check(output, rc, expected):
    matches = SUMMARY.findall(output)
    counts = [None] * 4
    if not matches:
        return "incomplete", counts
    # Isolated child cases inherit stdout and can print a smaller summary before their parent.
    for label, run, passed, skipped, failed in matches[:-1]:
        run, passed, skipped, failed = map(int, (run, passed, skipped, failed))
        if not 0 < run < expected or run != passed + skipped + failed:
            return "incomplete", counts
        if label != b"PASS" or failed:
            return "failed", counts
    label, *values = matches[-1]
    counts = [int(n) for n in values]
    run, passed, skipped, failed = counts
    if not run or run != expected or run != passed + skipped + failed:
        return "incomplete", counts
    if rc != 0 or failed or label != b"PASS":
        return "failed", counts
    return ("all-skipped" if skipped == run else "passed"), counts


def digest(path):
    with path.open("rb") as stream:
        sha = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
        return sha.hexdigest()


SDK_NAMES = tuple(f"libhitls_{name}.dll" for name in ("auth", "bsl", "crypto", "pki", "tls"))


def sdk_manifest(sdk):
    missing = [name for name in SDK_NAMES if not (sdk / name).is_file()]
    if missing:
        raise ValueError("incomplete Windows SDV SDK, missing " + ", ".join(missing))
    return {name: digest(sdk / name) for name in SDK_NAMES}


def stage_binaries(sdk, out, runtime, hashes, suites):
    # App-local copies take precedence over the current directory and PATH, including
    # for the HLT helper and self-spawned suite processes. Keep the vector/fixture cwd.
    for name, sha in hashes.items():
        shutil.copyfile(sdk / name, runtime / name)
        if digest(runtime / name) != sha:
            raise ValueError("SDK changed while staging " + name)
    names = [n + ".exe" for n in suites]
    if (out / "process.exe").is_file():
        names.append("process.exe")
    for name in names:
        try:
            os.link(out / name, runtime / name)
        except OSError:
            shutil.copyfile(out / name, runtime / name)


def stage_mingw_runtime(runtime):
    # Ask the cross-compiler for its runtime DLLs and place them beside the test executables.
    compiler = "x86_64-w64-mingw32-g++"
    for name in ("libgcc_s_seh-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll", "libssp-0.dll"):
        try:
            path = subprocess.check_output([compiler, "-print-file-name=" + name], text=True)
        except (OSError, subprocess.CalledProcessError) as exc:
            raise SystemExit(f"Cannot locate {name} with {compiler}: {exc}") from None
        dll = Path(path.strip())
        if dll.is_absolute() and dll.is_file():
            shutil.copyfile(dll, runtime / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    runner = parser.add_mutually_exclusive_group(required=True)
    runner.add_argument("--ucrt-bin", type=Path)
    runner.add_argument("--wine", action="store_true", help="launch MinGW executables through Wine")
    parser.add_argument("--suite-list", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--isolate", action="store_true", help="start a fresh process for every vector")
    args = parser.parse_args()
    root = args.source.resolve()
    sdk, out = args.sdk.resolve(), root / "testcode/output"
    suites = [Path(row).name for row in args.suite_list.read_text(encoding="utf-8-sig").splitlines() if row.strip()]
    if not suites or len(set(suites)) != len(suites) or not all(re.fullmatch(r"test_suite_[A-Za-z0-9_]+", n) for n in suites):
        parser.error("invalid or duplicate suite name")
    try:
        hashes = sdk_manifest(sdk)
    except ValueError as exc:
        parser.error(str(exc))
    env = dict(os.environ)
    if args.wine:
        if not shutil.which("wine"):
            parser.error("wine not found on PATH")
        env.pop("TMPDIR", None)  # Match wineboot without changing Python's staging directory.
    else:
        system32 = env.get("SystemRoot", r"C:\Windows") + r"\System32"
        env["PATH"] = os.pathsep.join((str(args.ucrt_bin.resolve()), system32))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = args.results.resolve() / f"run-{stamp}-{os.getpid()}"
    dest.mkdir(parents=True)
    manifest = {"sdk": str(sdk), "cwd": str(out), "startedUTC": stamp, "suites": suites,
                "runner": "wine" if args.wine else "native",
                "dllSHA256": hashes, "vectorCounts": {}}
    for n in suites:
        if not (out / (n + ".exe")).is_file():
            parser.error("missing test executable: " + n)
        data = (out / (n + ".datax")).read_bytes()
        count = len(VECTOR.findall(data))
        if n in XMSS_SMOKE and os.environ.get("HITLS_SDV_FULL_XMSS") != "1":
            try:
                indices = xmss_smoke_vectors(n, data)
            except ValueError as exc:
                parser.error(str(exc))
            # Record the full count separately so unselected vectors never count as skips.
            manifest.setdefault("xmssSmoke", {})[n] = {"available": count, "indices": indices}
            print(f"{n}: running {len(indices)}/{count} vectors (HITLS_SDV_FULL_XMSS=1 for all)")
            count = len(indices)
        manifest["vectorCounts"][n] = count
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Running {len(suites)} suites. Logs: {dest}", flush=True)
    with tempfile.TemporaryDirectory(prefix="hitls-sdv-") as temp:
        runtime = Path(temp)
        stage_binaries(sdk, out, runtime, hashes, suites)
        if args.wine:
            stage_mingw_runtime(runtime)
        return run_suites(sdk, out, runtime, env, dest, suites, manifest, args.timeout, args.isolate)


def run_process(command, out, env, log, timeout):
    try:
        return subprocess.run(command, cwd=out, env=env, stdout=log,
                              stderr=subprocess.STDOUT, timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        return "timeout"
    except OSError as exc:
        log.write(str(exc).encode())
        return "launch-error"


def run_isolated(command, out, env, log, timeout, indices):
    # Run each vector in a fresh process and keep the first error while testing the rest.
    expected = len(indices)
    counts = [0] * 4
    first_error = 0
    for i in indices:
        log.write(f"\n--vector {i}\n".encode())
        log.flush()
        # Only the output appended by this child belongs to its result.
        start = log.tell()
        rc = run_process([*command, "--vector", str(i)], out, env, log, timeout)
        log.seek(start)
        status, row = check(log.read(), rc, 1)
        if status in ("incomplete", "failed"):
            first_error = first_error or rc or 1
            log.write(f"\nvector {i}: {status} rc={rc}\n".encode())
        if status != "incomplete" and None not in row:
            counts = [a + b for a, b in zip(counts, row)]
    if not expected or counts[0] != expected:
        return "incomplete", counts, first_error or 1
    if first_error:
        return "failed", counts, first_error
    return ("all-skipped" if counts[2] == expected else "passed"), counts, 0


def print_wine_failure(log, expected, elapsed, counts, excess):
    details = f"expected={expected} elapsed={elapsed:.2f}s"
    if counts[0] is None:
        details += " (no usable suite summary)"
    elif excess:
        details += f" skipped={excess['skipped']} limit={excess['limit']}"
    print(f"  Wine SDV: {details} log={log}")

    # Keep early assertions and failed vector IDs even when later vectors pass.
    # Always include the tail in case the process stopped mid-test.
    excerpt = {}
    tail = deque(maxlen=10)
    with log.open("rb") as stream:
        for number, raw in enumerate(stream, 1):
            line = raw.rstrip(b"\r\n")
            if not line:
                continue
            text = line if len(line) <= 512 else line[:512] + b"..."
            tail.append((number, text))
            if b"pass. use ms:" in line or b"PASS || Run " in line or line.startswith(b"--vector "):
                continue
            if len(excerpt) < 30 and (excess or not line.endswith(b".skip")):
                excerpt[number] = text
    excerpt.update(tail)
    if not excerpt:
        print("    (no output captured)")
    encoding = sys.stdout.encoding or "utf-8"
    for number in sorted(excerpt):
        text = re.sub(rb"[\x00-\x1f\x7f]", b"?", excerpt[number])
        print(f"    {number} | {text.decode(encoding, errors='backslashreplace')}")
    sys.stdout.flush()


def print_skip_limit_error(excess_skips):
    print("=" * 80)
    print("[ERROR] ADAPT YOUR NEW OR MODIFIED TEST CASES TO RUN ON WINDOWS")
    print("WINDOWS SDV SKIP LIMIT EXCEEDED")
    for name, result in excess_skips.items():
        skipped, limit = result["skipped"], result["limit"]
        print(f"  {name}  skipped={skipped} limit={limit} excess={skipped - limit}")
    print("Find the skipped cases in each suite's .out file and check their SKIP_TEST() conditions.")
    print("Update SKIP_LIMITS in testcode/script/verify_sdv_ucrt64.py only for confirmed platform limitations.")
    print("=" * 80, flush=True)


def run_suites(sdk, out, runtime, env, dest, suites, manifest, timeout, isolate=False):
    wine = manifest.get("runner") == "wine"
    wine_failures = []
    statuses = {}
    excess_skips = {}
    totals = [0] * 4
    with (dest / "results.csv").open("w", newline="", encoding="utf-8") as stream:
        report = csv.writer(stream)
        report.writerow(["suite", "status", "exitCode", "vectors", "passed", "skipped", "failed", "seconds"])
        for i, n in enumerate(suites, 1):
            log = dest / (n + ".out")
            start = time.monotonic()
            exe = str(runtime / (n + ".exe"))
            command = ["wine", exe] if wine else [exe]
            expected = manifest["vectorCounts"][n]
            with log.open("w+b", buffering=0) as h:
                smoke = manifest.get("xmssSmoke", {}).get(n)
                if smoke or isolate or n in ISOLATED_SUITES:
                    # Smoke vectors retain their original indices in the complete suite.
                    indices = smoke["indices"] if smoke else range(expected)
                    status, counts, rc = run_isolated(command, out, env, h, timeout, indices)
                else:
                    rc = run_process(command, out, env, h, timeout)
                    h.seek(0)
                    status, counts = check(h.read(), rc, expected)
            limit = SKIP_LIMITS.get(n, 0)
            # Allow only the named Wine ACL skip (bug 33576), never a blanket skip for this suite.
            if wine and n == "test_suite_sdv_sal_file" and status == "passed" and counts[2] == 1:
                acl_skip = rb"SDV_BSL_SAL_PRIVATE_FILE_PERMISSIONS_TC001\.+skip"
                skipped = [line for line in log.read_bytes().splitlines() if line.endswith(b".skip")]
                if len(skipped) == 1 and re.fullmatch(acl_skip, skipped[0]):
                    limit = 1
            # All three dump tests require the optional callback. Keep enabled builds skip-free.
            if n == "test_suite_sdv_hs_msg_dump" and status == "all-skipped" and expected == 3:
                config = sdk / "config/hitls_build_config.h"
                if config.is_file() and b"/* #undef HITLS_TLS_MSG_DUMP */" in config.read_bytes().splitlines():
                    limit = expected
            if status in ("passed", "all-skipped") and counts[2] > limit:
                excess_skips[n] = {"limit": limit, "skipped": counts[2]}
                status = "excess-skips"
            statuses[status] = statuses.get(status, 0) + 1
            if status != "incomplete" and None not in counts:
                totals = [a + b for a, b in zip(totals, counts)]
            elapsed = round(time.monotonic() - start, 2)
            report.writerow([n, status, rc, *counts, elapsed])
            stream.flush()
            print(f"[{i}/{len(suites)}] {n} {status} {counts} rc={rc}", flush=True)
            if wine and status not in ("passed", "all-skipped"):
                wine_failures.append(n)
                try:
                    print_wine_failure(log, expected, elapsed, counts, excess_skips.get(n))
                except OSError as exc:
                    print(f"  Cannot read {log}: {exc}", flush=True)
    try:
        unchanged = sdk_manifest(sdk) == manifest["dllSHA256"] == sdk_manifest(runtime)
    except (OSError, ValueError):
        unchanged = False
    errors = len(suites) - sum(statuses.get(s, 0) for s in ("passed", "all-skipped"))
    summary = {"suites": len(suites), "statuses": statuses, "sdkUnchanged": unchanged,
               "vectorsExpected": sum(manifest["vectorCounts"].values()),
               "completeSuiteVectors": dict(zip(("total", "passed", "skipped", "failed"), totals)),
                "excessSkips": excess_skips, "success": unchanged and not errors}
    (dest / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if wine_failures:
        print("Failed Wine SDV suites: " + ", ".join(wine_failures), flush=True)
    if excess_skips:
        print_skip_limit_error(excess_skips)
    if not unchanged:
        raise SystemExit("SDK DLL changed during the run. Repeat with an immutable build.")
    print(f"{len(suites)} suite results. Failed, incomplete or excess skips: {errors}. See {dest}", flush=True)
    return int(errors != 0)


if __name__ == "__main__":
    sys.exit(main())
