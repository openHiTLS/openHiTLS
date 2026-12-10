# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
"""Run already built native Windows SDV suites serially and preserve per-suite evidence."""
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
from datetime import datetime, timezone

SUMMARY = re.compile(rb"(PASS|FAIL) \|\| Run\s+(\d+)\s+testcases,\s*passed:\s*(\d+)"
                     rb"\s*,\s*skipped:\s*(\d+)\s*,\s*failed:\s*(\d+)")
VECTOR = re.compile(rb"^\d+:", re.M)

# A worker can get stuck during thread-exit cleanup. Give the parent an
# independent timeout for each vector, including parameterized cases.
ISOLATED_SUITES = {"test_suite_sdv_async_sal", "test_suite_sdv_async_threadlocal"}

# Maximum skipped vectors in the UCRT64 full profile. Unlisted suites must run every vector.
SKIP_LIMITS = {
    "test_suite_sdv_async_e2e": 1,
    "test_suite_sdv_async_none": 5,
    "test_suite_sdv_async_regress": 11,
    "test_suite_sdv_async_threadlocal": 2,
    "test_suite_sdv_sal_dl": 6,
    "test_suite_sdv_eal_aes": 6,
    "test_suite_sdv_eal_curve25519": 8,
    "test_suite_sdv_ealinit": 2,
    "test_suite_sdv_eal_ecdh": 3,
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--ucrt-bin", type=Path, required=True)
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
    env["PATH"] = os.pathsep.join((str(args.ucrt_bin.resolve()), env.get("SystemRoot", r"C:\Windows") + r"\System32"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = args.results.resolve() / f"run-{stamp}-{os.getpid()}"
    dest.mkdir(parents=True)
    manifest = {"sdk": str(sdk), "cwd": str(out), "startedUTC": stamp, "suites": suites,
                "dllSHA256": hashes, "vectorCounts": {}}
    for n in suites:
        if not (out / (n + ".exe")).is_file():
            parser.error("missing test executable: " + n)
        manifest["vectorCounts"][n] = len(VECTOR.findall((out / (n + ".datax")).read_bytes()))
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Running {len(suites)} suites. Logs: {dest}", flush=True)
    with tempfile.TemporaryDirectory(prefix="hitls-sdv-") as temp:
        runtime = Path(temp)
        stage_binaries(sdk, out, runtime, hashes, suites)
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


def run_isolated(exe, out, env, log, timeout, expected):
    counts = [0] * 4
    first_error = 0
    for i in range(expected):
        log.write(f"\n--vector {i}\n".encode())
        log.flush()
        start = log.tell()
        rc = run_process([exe, "--vector", str(i)], out, env, log, timeout)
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


def run_suites(sdk, out, runtime, env, dest, suites, manifest, timeout, isolate=False):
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
            expected = manifest["vectorCounts"][n]
            with log.open("w+b", buffering=0) as h:
                if isolate or n in ISOLATED_SUITES:
                    status, counts, rc = run_isolated(exe, out, env, h, timeout, expected)
                else:
                    rc = run_process([exe], out, env, h, timeout)
                    h.seek(0)
                    status, counts = check(h.read(), rc, expected)
            limit = SKIP_LIMITS.get(n, 0)
            if status in ("passed", "all-skipped") and counts[2] > limit:
                excess_skips[n] = {"limit": limit, "skipped": counts[2]}
                status = "excess-skips"
            statuses[status] = statuses.get(status, 0) + 1
            if status != "incomplete" and None not in counts:
                totals = [a + b for a, b in zip(totals, counts)]
            report.writerow([n, status, rc, *counts, round(time.monotonic() - start, 2)])
            stream.flush()
            print(f"[{i}/{len(suites)}] {n} {status} {counts} rc={rc}", flush=True)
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
    if not unchanged:
        raise SystemExit("SDK DLL changed during the run. Repeat with an immutable build.")
    print(f"{len(suites)} suite results. Failed, incomplete or excess skips: {errors}. See {dest}", flush=True)
    return int(errors != 0)


if __name__ == "__main__":
    sys.exit(main())
