# This file is part of the openHiTLS project.
# Licensed under the Mulan PSL v2. See LICENSE in the project root.
"""Check Windows entropy selection across reconfigures of the same build tree."""
from pathlib import Path
import subprocess
import tempfile


def main():
    source = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory(prefix="hitls-entropy-") as tmp:
        configure = ["cmake", "-S", source, "-B", tmp, "-G", "Ninja"]
        reset = ["-UHITLS_CRYPTO_ENTROPY_BCRYPT", "-DHITLS_CRYPTO_ENTROPY_NS_CPUJITTER=OFF"]
        for name, options, expected in (
            ("default", [], "BCRYPT"),
            ("no source", ["-DHITLS_CRYPTO_ENTROPY_BCRYPT=OFF"], None),
            ("software", ["-DHITLS_CRYPTO_ENTROPY_NS_CPUJITTER=ON"], "SYS"),
            ("restore default", reset, "BCRYPT"),
        ):
            result = subprocess.run(configure + options, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if expected is None:
                diagnostic = b"HITLS_CRYPTO_ENTROPY_BCRYPT=OFF leaves no entropy source"
                if not result.returncode or diagnostic not in result.stdout:
                    raise AssertionError(result.stdout.decode(errors="replace"))
            else:
                if result.returncode:
                    raise AssertionError(result.stdout.decode(errors="replace"))
                config = (Path(tmp) / "config/hitls_build_config.h").read_text(encoding="utf-8").splitlines()
                enabled = [key for key in ("BCRYPT", "SYS") if f"#define HITLS_CRYPTO_ENTROPY_{key}" in config]
                if enabled != [expected]:
                    raise AssertionError(f"{name}: expected {expected}, got {enabled}")
            print(f"PASS: {name}")


if __name__ == "__main__":
    main()
