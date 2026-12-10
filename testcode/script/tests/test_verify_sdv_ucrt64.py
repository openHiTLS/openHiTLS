# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
import io
import json
import os
import sys
import tempfile
from unittest.mock import patch
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_sdv_ucrt64 import SDK_NAMES, check, digest, run_isolated, run_suites, sdk_manifest, stage_binaries


class CheckSuiteResult(unittest.TestCase):
    sample = b"test_suite_name...PASS || Run 5 testcases, passed: 4, skipped: 1, failed: 0\n"

    def test_complete(self):
        self.assertEqual(check(self.sample, 0, 5), ("passed", [5, 4, 1, 0]))

    def test_all_skipped(self):
        log = self.sample.replace(b"4, skipped: 1", b"0, skipped: 5")
        self.assertEqual(check(log, 0, 5), ("all-skipped", [5, 0, 5, 0]))

    def test_false_success(self):
        for log, code in [(self.sample.replace(b"PASS", b"FAIL"), 0),
                          (self.sample, 0xc0000005),
                          (self.sample.replace(b"4, skipped: 1, failed: 0", b"3, skipped: 1, failed: 1"), 0)]:
            with self.subTest(log=log, code=code):
                self.assertEqual(check(log, code, 5)[0], "failed")

    def test_incomplete(self):
        for log, expected in [(b"", 5), (self.sample, 6), (self.sample * 2, 5),
                              (self.sample.replace(b"passed: 4", b"passed: 2"), 5)]:
            with self.subTest(log=log, expected=expected):
                self.assertEqual(check(log, 0, expected)[0], "incomplete")

    def test_isolated_child(self):
        child = b"test_suite_name...PASS || Run 1 testcases, passed: 1, skipped: 0, failed: 0\n"
        self.assertEqual(check(child + self.sample, 0, 5), ("passed", [5, 4, 1, 0]))
        self.assertEqual(check(child, 0, 5)[0], "incomplete")
        self.assertEqual(check(child.replace(b"PASS", b"FAIL") + self.sample, 0, 5)[0], "failed")

    def test_isolated_crash_preserves_later_vectors(self):
        def execute(command, out, env, log, timeout):
            if command[-1] == "1":
                return 0xc0000005
            log.write(b"PASS || Run 1 testcases, passed: 1, skipped: 0, failed: 0\n")
            return 0

        with patch("verify_sdv_ucrt64.run_process", execute):
            result = run_isolated("test.exe", None, {}, io.BytesIO(), 30, 3)
        self.assertEqual(result, ("incomplete", [2, 2, 0, 0], 0xc0000005))


class CheckRuntime(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.sdk, self.out, self.runtime = [root / n for n in ("sdk", "out", "runtime")]
        for directory in (self.sdk, self.out, self.runtime):
            directory.mkdir()
        for name in SDK_NAMES:
            (self.sdk / name).write_bytes(name.encode())

    def test_partial_sdk_cannot_use_path(self):
        (self.sdk / "libhitls_crypto.dll").rename(self.out / "libhitls_crypto.dll")
        with patch.dict(os.environ, {"PATH": str(self.out)}):
            with self.assertRaisesRegex(ValueError, "missing libhitls_crypto.dll"):
                sdk_manifest(self.sdk)

    def test_stage_suite_and_helper_with_pinned_sdk(self):
        hashes = sdk_manifest(self.sdk)
        names = ["test_suite_test.exe", "process.exe"]
        for name in names:
            (self.out / name).write_bytes(b"exe")
        (self.out / "libhitls_bsl.dll").write_bytes(b"other SDK")
        stage_binaries(self.sdk, self.out, self.runtime, hashes, ["test_suite_test"])
        self.assertEqual(sdk_manifest(self.runtime), hashes)
        self.assertNotEqual(digest(self.out / "libhitls_bsl.dll"), hashes["libhitls_bsl.dll"])
        for name in names:
            self.assertEqual((self.runtime / name).read_bytes(), b"exe")

    def test_sdk_changed_after_manifest(self):
        hashes = sdk_manifest(self.sdk)
        (self.sdk / SDK_NAMES[0]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed while staging"):
            stage_binaries(self.sdk, self.out, self.runtime, hashes, [])

    def test_new_skip_breaks_run(self):
        def execute(command, out, env, log, timeout):
            log.write(b"PASS || Run 2 testcases, passed: 1, skipped: 1, failed: 0\n")
            return 0

        name = "test_suite_sdv_sal"
        manifest = {"dllSHA256": sdk_manifest(self.sdk), "vectorCounts": {name: 2}}
        with patch("verify_sdv_ucrt64.run_process", execute):
            rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, [name], manifest, 30)
        self.assertEqual(rc, 1)
        summary = json.loads((self.runtime / "summary.json").read_text())
        self.assertFalse(summary["success"])
        self.assertEqual(summary["excessSkips"][name], {"limit": 0, "skipped": 1})


if __name__ == "__main__":
    unittest.main()
