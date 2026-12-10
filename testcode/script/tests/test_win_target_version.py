# This file is part of the openHiTLS project. Licensed under the Mulan PSL v2.
"""Build the Windows SAL with target versions supplied at different CMake scopes."""
from pathlib import Path
import subprocess
import tempfile


def main():
    source = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory(prefix="hitls-winver-") as tmp:
        parent = Path(tmp) / "parent.cmake"
        parent.write_text("add_compile_definitions(_WIN32_WINNT=0x0A00)\n", encoding="ascii")
        for name, config, options in (
            ("default", "Release", []),
            ("global", "Release", ["-DCMAKE_C_FLAGS=-D_WIN32_WINNT=0x0A00"]),
            ("release", "Release", ["-DCMAKE_C_FLAGS_RELEASE=-O2 -D_WIN32_WINNT=0x0A00"]),
            ("debug", "Debug", ["-DCMAKE_C_FLAGS_DEBUG=-g -D_WIN32_WINNT=0x0601"]),
            ("parent", "Debug", [f"-DCMAKE_PROJECT_openHiTLS_INCLUDE={parent.as_posix()}"]),
            ("unsupported", "Release", ["-DCMAKE_C_FLAGS_RELEASE=-D_WIN32_WINNT=0x0501"]),
        ):
            build = Path(tmp) / name
            subprocess.run(["cmake", "-S", source, "-B", build, "-G", "Ninja",
                            f"-DCMAKE_BUILD_TYPE={config}", *options], check=True, stdout=subprocess.DEVNULL)
            proc = subprocess.run(["cmake", "--build", build, "--target", "_hitls_bsl_sal", "--parallel", "4"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if name == "unsupported":
                if not proc.returncode or b"openHiTLS requires _WIN32_WINNT >= 0x0601" not in proc.stdout:
                    raise AssertionError("missing version diagnostic")
            elif proc.returncode or b"redefined" in proc.stdout:
                raise AssertionError(proc.stdout.decode(errors="replace"))
            print(f"PASS: {name} ({config})")


if __name__ == "__main__":
    main()
