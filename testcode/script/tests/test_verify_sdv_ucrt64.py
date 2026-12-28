# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
import io
import json
import os
import subprocess
import sys
import tempfile
from unittest.mock import patch
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_sdv_ucrt64 import (SDK_NAMES, XMSS_SMOKE, check, digest, main, run_isolated, run_suites,
                              sdk_manifest, stage_binaries, stage_mingw_runtime, xmss_smoke_vectors)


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

    def test_xmss_selection_follows_titles(self):
        suite = "test_suite_sdv_eal_xmss"
        # Move every selected vector so hard-coded indices would pick the wrong cases.
        records = [(title + "\r\n1:int:0\r\n\r\n").encode() for title in XMSS_SMOKE[suite]]
        data = b"unrelated\r\n2:\r\n\r\n" + b"".join(reversed(records))
        self.assertEqual(xmss_smoke_vectors(suite, data), list(range(len(records), 0, -1)))
        for invalid in (b"".join(records[1:]), data + records[0]):
            with self.assertRaisesRegex(ValueError, "expected exactly one"):
                xmss_smoke_vectors(suite, invalid)

    def test_isolated_crash_preserves_later_vectors(self):
        def execute(command, out, env, log, timeout):
            if command[-1] == "1":
                return 0xc0000005
            log.write(b"PASS || Run 1 testcases, passed: 1, skipped: 0, failed: 0\n")
            return 0

        with patch("verify_sdv_ucrt64.run_process", execute):
            result = run_isolated(["test.exe"], None, {}, io.BytesIO(), 30, range(3))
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

    def test_mingw_dll_lookup_errors(self):
        for error in (FileNotFoundError("compiler missing"), subprocess.CalledProcessError(17, ["g++"])):
            with self.subTest(error=error), patch("verify_sdv_ucrt64.subprocess.check_output", side_effect=error):
                with self.assertRaises(SystemExit) as failure:
                    stage_mingw_runtime(self.runtime)
                message = failure.exception.code
                self.assertIn("x86_64-w64-mingw32-g++", message)
                self.assertIn("libgcc_s_seh-1.dll", message)
                self.assertIn(str(error), message)

    def test_only_wine_children_drop_tmpdir(self):
        suite = "test_suite_sdv_base64"
        output = self.out / "testcode/output"
        output.mkdir(parents=True)
        (output / (suite + ".exe")).touch()
        (output / (suite + ".datax")).write_bytes(b"0:case")
        selection = self.out / "suites.txt"
        selection.write_text(suite, encoding="ascii")
        argv = ["verify", "--wine", "--source", str(self.out), "--sdk", str(self.sdk),
                "--suite-list", str(selection), "--results", str(self.runtime)]
        with patch.dict(os.environ, TMPDIR=str(self.out), WINEPREFIX="prefix"), patch.object(sys, "argv", argv), \
                patch("verify_sdv_ucrt64.shutil.which", return_value="wine"), \
                patch("verify_sdv_ucrt64.stage_mingw_runtime"), patch("verify_sdv_ucrt64.run_suites") as run:
            main()
            env = run.call_args[0][3]
            self.assertIsNone(env.get("TMPDIR"))
            self.assertEqual(env["WINEPREFIX"], "prefix")
            self.assertEqual(os.environ["TMPDIR"], str(self.out))

    def test_wine_launches_suites_and_isolated_vectors(self):
        commands = []

        def execute(command, out, env, log, timeout):
            commands.append(command)
            log.write(b"PASS || Run 1 testcases, passed: 1, skipped: 0, failed: 0\n")
            return 0

        names = ["test_suite_sdv_base64", "test_suite_sdv_async_sal"]
        manifest = {"runner": "wine", "dllSHA256": sdk_manifest(self.sdk),
                    "vectorCounts": {names[0]: 1, names[1]: 2}}
        with patch("verify_sdv_ucrt64.run_process", execute), patch("sys.stdout", new_callable=io.StringIO) as console:
            rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, names, manifest, 30)
        self.assertEqual(rc, 0)
        self.assertNotIn("PASS || Run", console.getvalue())
        normal, isolated = [str(self.sdk / (name + ".exe")) for name in names]
        self.assertEqual(commands, [["wine", normal], ["wine", isolated, "--vector", "0"],
                                    ["wine", isolated, "--vector", "1"]])

    def test_wine_incomplete_shows_output_without_retry(self):
        name = "test_suite_sdv_base64"
        manifest = {"runner": "wine", "dllSHA256": sdk_manifest(self.sdk), "vectorCounts": {name: 1}}
        error = b"wine client error:0: recvmsg: Connection reset by peer"
        for output, code, message in ((error, 1, error.decode()), (b"", "timeout", "no output captured")):
            def execute(command, out, env, log, timeout):
                log.write(output)
                return code

            with self.subTest(code=code), patch("verify_sdv_ucrt64.run_process", side_effect=execute) as run, \
                    patch("sys.stdout", new_callable=io.StringIO) as console:
                rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, [name], manifest, 30)
                self.assertEqual(rc, 1)
                run.assert_called_once()
                text = console.getvalue()
                self.assertIn(f"{name} incomplete [None, None, None, None] rc={code}", text)
                self.assertIn("expected=1", text)
                self.assertIn("no usable suite summary", text)
                self.assertIn(name + ".out", text)
                self.assertIn(message, text)
                self.assertIn("Failed Wine SDV suites: " + name, text)
                self.assertNotIn("WINDOWS SDV SKIP LIMIT EXCEEDED", text)
                self.assertEqual((self.runtime / (name + ".out")).read_bytes(), output)

    def test_wine_excerpt_keeps_early_failure_and_limits_output(self):
        name = "test_suite_sdv_async_sal"
        manifest = {"runner": "wine", "dllSHA256": sdk_manifest(self.sdk), "vectorCounts": {name: 50}}

        def execute(command, out, env, log, timeout):
            if command[-1] == "0":
                log.write(b"case A....failed\r\nat: (ret == 0) in test.c\r\n\xff\x1b" + b"x" * 4096 + b"\n")
                log.write(b"FAIL || Run 1 testcases, passed: 0, skipped: 0, failed: 1\n")
                return 1
            log.write(b"PASS || Run 1 testcases, passed: 1, skipped: 0, failed: 0\n")
            return 0

        with patch("verify_sdv_ucrt64.run_process", execute), patch("sys.stdout", new_callable=io.StringIO) as console:
            rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, [name], manifest, 30)
        self.assertEqual(rc, 1)
        text = console.getvalue()
        self.assertIn("at: (ret == 0) in test.c", text)
        self.assertIn("vector 0: failed rc=1", text)
        self.assertIn("--vector 49", text)
        self.assertNotIn("WINDOWS SDV SKIP LIMIT EXCEEDED", text)
        self.assertNotIn("\x1b", text)
        self.assertLessEqual(text.count(" | "), 40)
        self.assertNotIn("x" * 513, text)
        self.assertNotIn("--vector 25", text)

    def test_wine_xmss_smoke_and_full(self):
        suite = "test_suite_sdv_eal_xmss_hardening"
        output = self.out / "testcode/output"
        output.mkdir(parents=True)
        (output / (suite + ".exe")).touch()
        (output / (suite + ".datax")).write_bytes(
            b"unrelated\n0:\n\nXMSS: last-valid-index and exhausted-state transition\n1:\n")
        selection = self.out / "suites.txt"
        selection.write_text(suite, encoding="ascii")

        # The same executable must support both a single smoke vector and the full suite.
        for full, expected in (("0", 1), ("1", 2)):
            dest = self.runtime / full
            argv = ["verify", "--wine", "--source", str(self.out), "--sdk", str(self.sdk),
                    "--suite-list", str(selection), "--results", str(dest)]

            def execute(command, out, env, log, timeout):
                self.assertEqual(command[0], "wine")
                self.assertEqual(command[2:], [] if full == "1" else ["--vector", "1"])
                log.write(f"PASS || Run {expected} testcases, passed: {expected}, skipped: 0, failed: 0\n".encode())
                return 0

            with self.subTest(full=full), patch.dict(os.environ, HITLS_SDV_FULL_XMSS=full), \
                    patch.object(sys, "argv", argv), patch("verify_sdv_ucrt64.shutil.which", return_value="wine"), \
                    patch("verify_sdv_ucrt64.stage_mingw_runtime"), patch("verify_sdv_ucrt64.run_process", execute):
                self.assertEqual(main(), 0)
                summary = json.loads(next(dest.glob("*/summary.json")).read_text())
                self.assertEqual(summary["vectorsExpected"], expected)
                self.assertEqual(summary["completeSuiteVectors"]["skipped"], 0)

    def test_msg_dump_skips_require_disabled_sdk(self):
        name = "test_suite_sdv_hs_msg_dump"
        config = self.sdk / "config/hitls_build_config.h"
        config.parent.mkdir()
        manifest = {"dllSHA256": sdk_manifest(self.sdk), "vectorCounts": {name: 3}}

        def execute(command, out, env, log, timeout):
            log.write(b"PASS || Run 3 testcases, passed: 0, skipped: 3, failed: 0\n")
            return 0

        for macro, expected in (("", 1), ("#define HITLS_TLS_MSG_DUMP", 1), ("/* #undef HITLS_TLS_MSG_DUMP */", 0)):
            with self.subTest(macro=macro), patch("verify_sdv_ucrt64.run_process", execute):
                config.write_text(macro + "\n", encoding="ascii")
                rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, [name], manifest, 30)
                self.assertEqual(rc, expected)

    def test_windows_ecc_skip_limits(self):
        limits = {"test_suite_sdv_eal_ecdh": 9, "test_suite_sdv_eal_sm2_sign": 10}
        manifest = {"runner": "wine", "dllSHA256": sdk_manifest(self.sdk), "vectorCounts": dict.fromkeys(limits, 20)}
        for extra in (0, 1):
            def execute(command, out, env, log, timeout):
                skipped = limits[Path(command[1]).stem] + extra
                log.write(f"PASS || Run 20 testcases, passed: {20 - skipped}, skipped: {skipped}, failed: 0\n".encode())
                return 0

            with self.subTest(extra=extra), patch("verify_sdv_ucrt64.run_process", execute), \
                    patch("sys.stdout", new_callable=io.StringIO) as console:
                rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, list(limits), manifest, 30)
                self.assertEqual(rc, extra)
                text = console.getvalue()
                self.assertEqual(text.count("WINDOWS SDV SKIP LIMIT EXCEEDED"), extra)
                if extra:
                    for name, limit in limits.items():
                        self.assertIn(f"{name}  skipped={limit + 1} limit={limit} excess=1", text)

    def test_only_wine_may_skip_private_file_permissions(self):
        name = "test_suite_sdv_sal_file"
        manifest = {"dllSHA256": sdk_manifest(self.sdk), "vectorCounts": {name: 3}}
        acl = b"SDV_BSL_SAL_PRIVATE_FILE_PERMISSIONS_TC001.................skip\r\n"
        other = b"SDV_BSL_SAL_FILE_OPEN_FUNC_TC001..........................skip\r\n"
        for runner, detail, skipped, expected in (
            ("wine", acl, 1, 0),
            ("native", acl, 1, 1),
            ("wine", other, 1, 1),
            ("wine", acl + other, 2, 1),
            ("wine", b"", 1, 1),
        ):
            def execute(command, out, env, log, timeout):
                log.write(detail)
                log.write(f"PASS || Run 3 testcases, passed: {3 - skipped}, skipped: {skipped}, failed: 0\n".encode())
                return 0

            manifest["runner"] = runner
            with self.subTest(runner=runner, detail=detail), patch("verify_sdv_ucrt64.run_process", execute), \
                    patch("sys.stdout", new_callable=io.StringIO):
                rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, [name], manifest, 30)
                self.assertEqual(rc, expected)
                summary = json.loads((self.runtime / "summary.json").read_text())
                self.assertEqual(summary["completeSuiteVectors"]["skipped"], skipped)
                self.assertEqual(name in summary["excessSkips"], bool(expected))

    def test_new_skip_breaks_run(self):
        def execute(command, out, env, log, timeout):
            log.write(b"PASS || Run 2 testcases, passed: 1, skipped: 1, failed: 0\n")
            return 0

        name = "test_suite_sdv_sal"
        manifest = {"dllSHA256": sdk_manifest(self.sdk), "vectorCounts": {name: 2}}
        for runner in ("native", "wine"):
            manifest["runner"] = runner
            with self.subTest(runner=runner), patch("verify_sdv_ucrt64.run_process", execute), \
                    patch("sys.stdout", new_callable=io.StringIO) as console:
                rc = run_suites(self.sdk, self.out, self.sdk, {}, self.runtime, [name], manifest, 30)
                self.assertEqual(rc, 1)
                text = console.getvalue()
                self.assertEqual("Wine SDV:" in text, runner == "wine")
                self.assertIn("skipped=1 limit=0 excess=1", text)
                self.assertIn("[ERROR] ADAPT YOUR NEW OR MODIFIED TEST CASES TO RUN ON WINDOWS", text)
                self.assertIn("SKIP_LIMITS", text)
        summary = json.loads((self.runtime / "summary.json").read_text())
        self.assertFalse(summary["success"])
        self.assertEqual(summary["excessSkips"][name], {"limit": 0, "skipped": 1})


if __name__ == "__main__":
    unittest.main()
