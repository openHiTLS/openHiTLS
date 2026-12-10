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
"""Check the UCRT64 driver build and a full release SDK built from the same sources."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ucrt-bin", type=Path, required=True)
    parser.add_argument("--test-build", type=Path, required=True)
    parser.add_argument("--production", type=Path, required=True)
    args = parser.parse_args()
    sdk = (args.test_build / "sdk").resolve()
    cmake = args.ucrt_bin / "cmake.exe"
    env = dict(os.environ, PATH=str(args.ucrt_bin.resolve()) + os.pathsep + os.environ["PATH"])
    for name in ("sdv", "providers", "async-provider"):
        cache = (args.test_build / name / "CMakeCache.txt").read_text(encoding="utf-8")
        match = re.search(r"^OPENHITLS_BUILD_DIR:PATH=(.+)$", cache, re.M)
        if not match or Path(match[1]).resolve() != sdk:
            raise AssertionError(f"{name} is not linked against the dedicated SDK")
    with tempfile.TemporaryDirectory() as tmp:
        prefix = Path(tmp) / "install"
        for component in ([], ["--component", "Unspecified"]):
            proc = subprocess.run([cmake, "--install", sdk, "--prefix", prefix, *component], env=env,
                                  capture_output=True, text=True)
            if not proc.returncode or "Cannot install the instrumented SDV SDK" not in proc.stderr or prefix.exists():
                raise AssertionError(f"instrumented installation was not blocked before writing: {proc}")
        subprocess.run([cmake, "--install", args.production, "--prefix", prefix], env=env, check=True,
                       stdout=subprocess.DEVNULL)
        if not any((prefix / "include").rglob("bsl_sal.h")):
            raise AssertionError("missing release headers")
        for name in ("auth", "bsl", "crypto", "pki", "tls"):
            dll = f"libhitls_{name}.dll"
            installed = prefix / "bin" / dll
            expected = hashlib.sha256((args.production / dll).read_bytes()).digest()
            if hashlib.sha256(installed.read_bytes()).digest() != expected:
                raise AssertionError(f"wrong installed DLL: {dll}")
            symbols = subprocess.check_output([args.ucrt_bin / "objdump.exe", "-p", installed], env=env)
            if re.search(rb"\bSdv(?:Set_|Real_)", symbols):
                raise AssertionError(f"test hook in release {dll}")
    print("PASS: isolated test SDK, blocked SDV install, clean release install and exports")


if __name__ == "__main__":
    main()
