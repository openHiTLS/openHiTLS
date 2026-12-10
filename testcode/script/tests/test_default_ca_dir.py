# This file is part of the openHiTLS project.
# Licensed under the Mulan PSL v2. See LICENSE in the project root.
"""Test target-specific CA directory rules without requiring either target's compiler."""
from pathlib import Path
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[3]
    cmake = root / "cmake"
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "resolve.cmake"
        script.write_text(
            'cmake_minimum_required(VERSION 3.16)\n'
            'set(WIN32 "${WINDOWS_TARGET}")\n'
            'set(HITLS_PRESET_LOADED ON)\n'
            f'include("{cmake.as_posix()}/hitls_load_preset.cmake")\n'
            f'include("{cmake.as_posix()}/helpers/hitls_ca_dir.cmake")\n'
            'hitls_resolve_ca_dir(result "${HITLS_DEFAULT_CA_DIR}" "${HITLS_WINDOWS_CA_DIR}")\n'
            'message(STATUS "Resolved=[${result}]")\n', encoding="utf-8")
        for windows, path, legacy, expected in (
            (True, "", "", ""),
            (False, "", "", ""),
            (False, "/opt/company CA", "", "/opt/company CA"),
            (True, r"C:\Company CA", "", "C:/Company CA"),
            (True, r"\\host\share\ca", "", "//host/share/ca"),
            (True, "", "D:/legacy", "D:/legacy"),
            (True, "C:/ca", r"C:\ca", "C:/ca"),
            (True, "C:/ca", "D:/other", None),
            (True, "C:relative", "", None),
            (True, "/etc/ssl", "", None),
            (True, "//host", "", None),
            (False, "relative", "", None),
            (False, "C:/ca", "", None),
            (False, "", "C:/legacy", None),
            (False, "/a;/b", "", None),
        ):
            cmd = ["cmake", f"-DWINDOWS_TARGET={windows}", f"-DHITLS_DEFAULT_CA_DIR={path}"]
            if legacy:
                cmd.append(f"-DHITLS_WINDOWS_CA_DIR={legacy}")
            cmd.extend(["-P", str(script)])
            run = subprocess.run(cmd, capture_output=True, text=True)
            if expected is None:
                if not run.returncode or "HITLS_" not in run.stderr:
                    raise AssertionError((cmd, run.stdout, run.stderr))
            elif run.returncode or f"Resolved=[{expected}]" not in run.stdout:
                raise AssertionError((cmd, run.stdout, run.stderr))
            print("PASS", "Windows" if windows else "POSIX", repr(path), repr(legacy), "->", repr(expected))


if __name__ == "__main__":
    main()
