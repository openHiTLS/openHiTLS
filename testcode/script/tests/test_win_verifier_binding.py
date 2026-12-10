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
"""Verify that a built hash suite can only run against the selected full Windows SDK."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "sdk", "ucrt-bin"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    script = Path(__file__).resolve().parents[1] / "verify_sdv_ucrt64.py"
    suite = "test_suite_sdv_hash"
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        out = root / "testcode/output"
        (out / "log").mkdir(parents=True)
        for ext in (".exe", ".datax"):
            shutil.copyfile(args.source / "testcode/output" / (suite + ext), out / (suite + ext))
        (out / "libhitls_bsl.dll").write_bytes(b"wrong app-local DLL")
        suites = root / "suites.txt"
        suites.write_text(suite, encoding="ascii")
        cmd = [sys.executable, script, "--source", root, "--ucrt-bin", args.ucrt_bin, "--suite-list", suites]
        env = dict(os.environ, PATH=str(args.sdk.resolve()) + os.pathsep + os.environ["PATH"])
        partial = root / "partial"
        partial.mkdir()
        shutil.copyfile(args.sdk / "libhitls_auth.dll", partial / "libhitls_auth.dll")
        bad = subprocess.run([*cmd, "--sdk", partial, "--results", root / "bad"], env=env, capture_output=True)
        if bad.returncode == 0 or b"libhitls_crypto.dll" not in bad.stderr or (root / "bad").exists():
            raise AssertionError("incomplete SDK accepted or a suite was started")
        subprocess.run([*cmd, "--sdk", args.sdk, "--results", root / "good"], env=env, check=True)
        report, = (root / "good").glob("*/summary.json")
        summary = json.loads(report.read_text(encoding="utf-8"))
        if not summary["success"] or summary["completeSuiteVectors"]["passed"] == 0:
            raise AssertionError(summary)
    print("PASS: missing SDK DLL rejected and real suite passed with an unrelated DLL in its original directory")


if __name__ == "__main__":
    main()
