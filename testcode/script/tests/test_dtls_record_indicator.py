# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
"""Compile the DTLS record target with TLS 1.3 indicators and both DTLS 1.3 settings."""
import subprocess
import tempfile
from pathlib import Path


def main():
    source = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory(prefix="hitls-indicator-") as temp:
        for enabled in ("OFF", "ON"):
            build = Path(temp) / enabled
            subprocess.run(["cmake", "-G", "Ninja", "-S", str(source), "-B", str(build),
                            "-DHITLS_BUILD_PROFILE=full", "-DHITLS_TLS_PROTO_TLS13=ON",
                            "-DHITLS_TLS_PROTO_DTLS12=ON", "-DHITLS_TLS_FEATURE_INDICATOR=ON",
                            f"-DHITLS_TLS_PROTO_DTLS13={enabled}"], check=True)
            config = (build / "config/hitls_build_config.h").read_text().splitlines()
            for macro in ("HITLS_TLS_PROTO_TLS13", "HITLS_TLS_PROTO_DTLS12", "HITLS_TLS_FEATURE_INDICATOR"):
                if f"#define {macro}" not in config:
                    raise RuntimeError(f"Missing {macro} in {build}")
            if ("#define HITLS_TLS_PROTO_DTLS13" in config) != (enabled == "ON"):
                raise RuntimeError(f"Unexpected DTLS 1.3 setting in {build}")
            subprocess.run(["cmake", "--build", str(build), "--target", "_hitls_tls_record"], check=True)


if __name__ == "__main__":
    main()
