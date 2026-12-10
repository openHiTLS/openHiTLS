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
"""Run after run_sdv_ucrt64.ps1 -BuildOnly, with its UCRT64 bin directory on PATH."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent))
import verify_sdv_ucrt64 as verifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-build", type=Path, required=True)
    build = parser.parse_args().test_build.resolve()
    sdk = build / "sdk"
    testcode = TESTS.parents[1]
    out = testcode / "output"
    suite = "test_win_stub_hooks"
    sha2 = "test_suite_sdv_eal_md_sha2"
    with tempfile.TemporaryDirectory(dir=build) as temp:
        work = Path(temp)
        selection = work / "suites.txt"
        fixture = (TESTS / suite).as_posix() + "\n"
        selection.write_text(fixture + (testcode / "sdv/testcase/crypto/sha2" / sha2).as_posix() + "\n",
                             encoding="utf-8")
        subprocess.run(["cmake", "-G", "Ninja", "-S", testcode, "-B", work, "-C", build / "sdv-settings.cmake",
                        f"-DOPENHITLS_BUILD_DIR={sdk}", f"-DSDV_SUITE_LIST_FILE={selection}",
                        "-DENABLE_TLS=ON", "-DENABLE_CRYPTO=ON", "-DPRINT_TO_TERMINAL=ON"], check=True)
        ninja = ["ninja", "-C", work, "-j4"]
        subprocess.run([*ninja, suite, sha2 + "_phony"], check=True)
        selection.write_text(fixture, encoding="utf-8")
        subprocess.run([*ninja, suite], check=True)
        targets = subprocess.check_output([*ninja, "-t", "targets", "all"], text=True)
        if sha2 + "_phony:" in targets:
            raise AssertionError("removed suite is still a build target")
        print("PASS: suite list change removed the old target")

        verifier.stage_binaries(sdk, out, work, verifier.sdk_manifest(sdk), [suite])
        shutil.copyfile(out / (suite + ".datax"), work / (suite + ".datax"))
        (work / "log").mkdir()
        for index in (0, 1, 2):
            proc = subprocess.run([work / (suite + ".exe"), "--vector", str(index)], cwd=work,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            if index == 0:
                if verifier.check(proc.stdout, proc.returncode, 1) != ("passed", [1, 1, 0, 0]):
                    raise AssertionError(proc.stdout)
            elif not proc.returncode or b"out of range" not in proc.stdout or b"PASS" in proc.stdout:
                raise AssertionError(proc.stdout)
            print(f"PASS: {suite} --vector {index}, exit={proc.returncode}")


if __name__ == "__main__":
    main()
