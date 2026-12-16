#!/usr/bin/env python3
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

"""Build and exercise the default and MTC-enabled installed SDKs on Linux or macOS.

Covers:
  - T1.2: standalone public-header compile probes for MTC enum isolation (bsl_obj.h, hitls_pki_errno.h, hitls_cert_type.h)
  - T1.4: installed headers, enum ordering, export parity, mini build, and single-header consumers
  - T5.1: strict installed-SDK TLS 1.3 verification (dual verify-store paths, store replacement, mixed-alg, negatives)
  - T5.2: cross-profile ON<->OFF normal session format, client/server real resumption, ON 3-mode strict resumption,
          and MTC->OFF direct decode rejection + server ticket fallback
"""

import os
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "testcode/demo"
CERTS = ROOT / "testcode/testdata/cert/mtc"
SDK_TESTS = ROOT / "testcode/script/tests/mtc_sdk"
DARWIN = sys.platform == "darwin"
JOBS = os.environ.get("CMAKE_BUILD_PARALLEL_LEVEL", "4")
CC = shlex.split(os.environ.get("CC", "cc"))

SESS_OBJ_VERSION = 0x0101
SESS_OBJ_CIPHER_SUITE = 0x0102
SESS_OBJ_MASTER_SECRET = 0x0103
SESS_OBJ_START_TIME = 0x0106
SESS_OBJ_TIMEOUT = 0x0107
SESS_OBJ_SESSION_ID_CTX = 0x0109
SESS_OBJ_SESSION_ID = 0x010A
SESS_OBJ_SUPPORT_EXTEND_MASTER_SECRET = 0x010B
SESS_OBJ_VERIFY_RESULT = 0x010C
SESS_OBJ_AGE_ADD = 0x010D
SESS_OBJ_TICKET = 0x010E
SESS_OBJ_MTC_MODE = 0x010F
SESS_OBJ_UNKNOWN_TAIL = 0x0110

ALL_PKI_MTC_ERRS = [
    ("HITLS_MTC_ERR_INVALID_PARAM", 0x040A0001),
    ("HITLS_MTC_ERR_PARSE_FAIL", 0x040A0002),
    ("HITLS_MTC_ERR_INVALID_FORMAT", 0x040A0003),
    ("HITLS_MTC_ERR_TREE_HEAD_SIG_FAIL", 0x040A0004),
    ("HITLS_MTC_ERR_PROOF_VERIFY_FAIL", 0x040A0005),
    ("HITLS_MTC_ERR_VALIDITY_EXPIRED", 0x040A0006),
    ("HITLS_MTC_ERR_VALIDITY_NOT_YET", 0x040A0007),
    ("HITLS_MTC_ERR_UNKNOWN_SUBJECT_TYPE", 0x040A0008),
    ("HITLS_MTC_ERR_UNKNOWN_CLAIM_TYPE", 0x040A0009),
    ("HITLS_MTC_ERR_DNS_MISMATCH", 0x040A000A),
    ("HITLS_MTC_ERR_UNSUPPORTED_SIG_SCHEME", 0x040A000B),
    ("HITLS_MTC_ERR_NOT_MTC_CERT", 0x040A000C),
    ("HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL", 0x040A000D),
    ("HITLS_MTC_ERR_LANDMARK_MISMATCH", 0x040A000E),
    ("HITLS_MTC_ERR_REVOKED", 0x040A000F),
    ("HITLS_MTC_ERR_LOG_ENTRY_BUILD_FAIL", 0x040A0010),
    ("HITLS_MTC_ERR_PROOF_ORDER", 0x040A0011),
    ("HITLS_MTC_ERR_LOG_NUMBER_ZERO", 0x040A0012),
    ("HITLS_MTC_ERR_SERIAL_RANGE", 0x040A0013),
    ("HITLS_MTC_ERR_PROPS_LEN", 0x040A0014),
    ("HITLS_MTC_ERR_PROPS_TYPE", 0x040A0015),
    ("HITLS_MTC_ERR_PROPS_OID", 0x040A0016),
    ("HITLS_MTC_ERR_PROPS_RANGE", 0x040A0017),
    ("HITLS_MTC_ERR_PROPS_ABSENT", 0x040A0018),
    ("HITLS_MTC_ERR_PROPS_FORMAT", 0x040A0019),
    ("HITLS_MTC_ERR_PROPS_ID_MISMATCH", 0x040A001A),
    ("HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE", 0x040A001B),
    ("HITLS_MTC_ERR_CA_CERT_INVALID", 0x040A001C),
]


def build_library(build, *options, target=None):
    subprocess.run(["cmake", "-S", ROOT, "-B", build, *options], check=True)
    targets = ["--target", target] if target else []
    subprocess.run(["cmake", "--build", build, "--parallel", JOBS, *targets], check=True)


def sdk_env(lib):
    env = os.environ.copy()
    env["DYLD_LIBRARY_PATH" if DARWIN else "LD_LIBRARY_PATH"] = str(lib)
    return env


def compile_source(output_bin, source_path_or_code, headers, lib, extra_cflags=(), is_file=False):
    includes = [f"-I{headers / module}" for module in ("tls", "pki", "crypto", "bsl")]
    libs = [f"-L{lib}", f"-Wl,-rpath,{lib}", "-lhitls_tls", "-lhitls_pki", "-lhitls_crypto", "-lhitls_bsl"]
    if not DARWIN:
        libs.append("-ldl")
    if is_file:
        cmd = [*CC, "-std=gnu11", "-Wall", "-Wextra", "-Werror=implicit-function-declaration",
               *extra_cflags, *includes, str(source_path_or_code), "-o", str(output_bin), *libs]
        subprocess.run(cmd, check=True)
    else:
        cmd = [*CC, "-std=gnu11", "-Werror=implicit-function-declaration",
               *extra_cflags, *includes, "-x", "c", "-", "-o", str(output_bin), *libs]
        subprocess.run(cmd, input=source_path_or_code, text=True, check=True)


def check_exports(lib, headers, enabled, msg_dump=False):
    expected = {"crypto": set(), "pki": set(), "tls": set()}
    if enabled:
        declaration = re.compile(r"^\w+\s+\*?(HITLS_\w*(?:MTC_|Mtc|TrustAnchor)\w*)\(", re.MULTILINE)
        for header in ("pki/hitls_pki_mtc.h", "tls/hitls.h", "tls/hitls_cert.h", "tls/hitls_config.h"):
            expected[header.split("/")[0]].update(declaration.findall((headers / header).read_text()))
        if len(expected["pki"]) != 12 or len(expected["tls"]) != 14:
            raise RuntimeError(f"Unexpected MTC public declarations: {expected}")

    flags = ["-gU"] if DARWIN else ["-D", "--defined-only"]
    for component, declared in expected.items():
        actual = set()
        all_defined = set()
        library = lib / (f"libhitls_{component}" + (".dylib" if DARWIN else ".so"))
        symbols = subprocess.check_output(["nm", *flags, library], text=True)
        for line in symbols.splitlines():
            if not line.strip():
                continue
            name = line.split()[-1].lstrip("_").split("@")[0]
            all_defined.add(name)
            if re.search(r"MTC_|Mtc|TrustAnchor|MERKLE_|Merkle", name):
                actual.add(name)
        if actual != declared:
            raise RuntimeError(f"{library} missing {sorted(declared - actual)}, unexpected {sorted(actual - declared)}")
        if component == "tls":
            has_dump_cb = "HITLS_HsMsgDumpCb" in all_defined
            if has_dump_cb != msg_dump:
                raise RuntimeError(f"{library} HITLS_HsMsgDumpCb exported={has_dump_cb}, expected {msg_dump}")
            for internal_sym in ("HS_DumpRecvMsgToStream", "HS_DumpSendRawToStream",
                                 "HS_DumpRecvMsg", "HS_DumpSendRaw"):
                if internal_sym in all_defined:
                    raise RuntimeError(f"{library} unexpectedly exports internal symbol {internal_sym}")


def check_enum_probes(build, headers, enabled):
    """T1.2 standalone single-header compile probes (no manual feature macros)."""
    def compile_expect_ok(src, include_dirs, label):
        obj = build / f"probe_{label}.o"
        cmd = [*CC, "-std=gnu11", "-c", "-x", "c", "-", "-o", str(obj), *(f"-I{d}" for d in include_dirs)]
        proc = subprocess.run(cmd, input=src, text=True, capture_output=True)
        if proc.returncode != 0:
            raise RuntimeError(f"Enum probe {label} unexpectedly failed:\n{proc.stderr}")

    def compile_expect_undeclared(header_name, sym_name, include_dirs, label):
        obj = build / f"probe_{label}.o"
        src = f'#include "{header_name}"\nint probe_ref(void) {{ return (int){sym_name}; }}\n'
        cmd = [*CC, "-std=gnu11", "-c", "-x", "c", "-", "-o", str(obj), *(f"-I{d}" for d in include_dirs)]
        proc = subprocess.run(cmd, input=src, text=True, capture_output=True)
        if proc.returncode == 0:
            raise RuntimeError(f"Enum probe {label} ({sym_name}) unexpectedly compiled")
        if "undeclared" not in proc.stderr.lower() or sym_name not in proc.stderr:
            raise RuntimeError(
                f"Enum probe {label} ({sym_name}) failed for non-undeclared reason:\n{proc.stderr}"
            )

    bsl_only = [headers / "bsl"]
    pki_only = [headers / "pki"]
    pki_bsl = [headers / "pki", headers / "bsl"]
    tls_bsl = [headers / "tls", headers / "bsl"]

    # Base compile + ordinary enum visibility in BOTH profiles (single header only)
    compile_expect_ok('''#include "bsl_obj.h"
_Static_assert(BSL_CID_MAX == 5504, "BSL_CID_MAX must stay 5504");
int probe_bsl_base(void) { return (int)BSL_CID_SHA256 + (int)BSL_CID_MAX; }
''', bsl_only, "bsl_obj_base")

    compile_expect_ok('''#include "hitls_pki_errno.h"
_Static_assert(HITLS_PKI_SUCCESS == 0, "PKI success");
int probe_pki_base(void) { return (int)HITLS_X509_ERR_TIME_EXPIRED; }
''', pki_only, "pki_errno_base_single_dir")

    compile_expect_ok('''#include "hitls_pki_errno.h"
int probe_pki_base2(void) { return (int)HITLS_X509_ERR_VFY_HOSTNAME_FAIL; }
''', pki_bsl, "pki_errno_base")

    compile_expect_ok('''#include "hitls_cert_type.h"
int probe_cert_base(void) { return (int)CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256; }
''', tls_bsl, "cert_type_base")

    # Removed internal MTC slot enum names MUST be undeclared in BOTH OFF and ON profiles (C25)
    for removed_name in ("TLS_CERT_KEY_TYPE_MTC_STANDALONE", "TLS_CERT_KEY_TYPE_MTC_LANDMARK", "TLS_CERT_KEY_TYPE_MTC"):
        compile_expect_undeclared("hitls_cert_type.h", removed_name, tls_bsl, f"removed_{removed_name}")

    bsl_mtc_enums = [
        ("BSL_CID_MTC_PROOF", 5500),
        ("BSL_CID_PE_MTC_CA_SHA256", 5501),
        ("BSL_CID_RDNA_TRUST_ANCHOR_ID", 5502),
        ("BSL_CID_ALG_UNSIGNED", 5503),
    ]

    if enabled:
        bsl_asserts = "\n".join(f'_Static_assert({n} == {v}, "{n}");' for n, v in bsl_mtc_enums)
        compile_expect_ok(f'#include "bsl_obj.h"\n{bsl_asserts}\nint probe_bsl_mtc(void) {{ return 0; }}\n',
                          bsl_only, "bsl_mtc_on_values")

        pki_asserts = "\n".join(f'_Static_assert({n} == {v:#x}, "{n}");' for n, v in ALL_PKI_MTC_ERRS)
        compile_expect_ok(f'#include "hitls_pki_errno.h"\n{pki_asserts}\nint probe_pki_mtc(void) {{ return 0; }}\n',
                          pki_only, "pki_mtc_on_single_values")
        compile_expect_ok(f'#include "hitls_pki_errno.h"\n{pki_asserts}\nint probe_pki_mtc(void) {{ return 0; }}\n',
                          pki_bsl, "pki_mtc_on_values")

        compile_expect_ok('''#include "hitls_cert_type.h"
_Static_assert(CERT_SIG_SCHEME_MTC == 0x0900, "CERT_SIG_SCHEME_MTC value mismatch");
int probe_cert_mtc(void) { return (int)CERT_SIG_SCHEME_MTC; }
''', tls_bsl, "cert_type_mtc_on")
    else:
        for name, _ in bsl_mtc_enums:
            compile_expect_undeclared("bsl_obj.h", name, bsl_only, f"off_bsl_{name}")
        for name, _ in ALL_PKI_MTC_ERRS:
            compile_expect_undeclared("hitls_pki_errno.h", name, pki_only, f"off_pki_single_{name}")
            compile_expect_undeclared("hitls_pki_errno.h", name, pki_bsl, f"off_pki_{name}")
        compile_expect_undeclared("hitls_cert_type.h", "CERT_SIG_SCHEME_MTC", tls_bsl, "off_cert_type_mtc")


def parse_session_tlvs(data):
    tlvs = []
    off = 0
    while off < len(data):
        if off + 8 > len(data):
            raise RuntimeError(f"Truncated session TLV header at offset {off}")
        tlv_type, tlv_len = struct.unpack(">II", data[off:off + 8])
        off += 8
        if off + tlv_len > len(data):
            raise RuntimeError(f"Truncated session TLV value at offset {off} (type=0x{tlv_type:04x}, len={tlv_len})")
        tlvs.append((tlv_type, data[off:off + tlv_len]))
        off += tlv_len
    return tlvs


def encode_tlv(tlv_type, value, declared_len=None):
    if declared_len is None:
        declared_len = len(value)
    return struct.pack(">II", tlv_type, declared_len) + value


def parse_kv_lines(text):
    records = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        fields = {}
        m = re.search(r"(?:^|\s)lib=(.*)$", line)
        if m:
            fields["lib"] = m.group(1)
            prefix = line[:m.start()].strip()
        else:
            prefix = line
        if prefix:
            parts = prefix.split()
            start_idx = 0
            if "=" not in parts[0]:
                fields["_kind"] = parts[0]
                start_idx = 1
            for part in parts[start_idx:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    fields[k] = v
        records.append(fields)
    return records


def build_canonical_normal_session(version, with_ticket):
    """Build deterministic canonical normal session TLV bytes matching session_enc.c (no wall-clock)."""
    cipher_suite = 0x1301 if version == 0x0304 else 0xC02F
    master_secret = bytes(range(0x10, 0x10 + (32 if version == 0x0304 else 48)))
    start_time = 1700000000
    timeout = 300
    sess_id_ctx = b"t52-mtc-ctx"
    sess_id = bytes([0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                     0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8])
    have_ems = 1
    verify_result = 0
    age_add = 0x11223344
    ticket = b"T52-FIXED-SESSION-TICKET-VECTOR"

    items = [
        (SESS_OBJ_VERSION, struct.pack("=H", version)),
        (SESS_OBJ_CIPHER_SUITE, struct.pack("=H", cipher_suite)),
        (SESS_OBJ_MASTER_SECRET, master_secret),
        (SESS_OBJ_START_TIME, struct.pack("=Q", start_time)),
        (SESS_OBJ_TIMEOUT, struct.pack("=Q", timeout)),
        (SESS_OBJ_SESSION_ID_CTX, sess_id_ctx),
        (SESS_OBJ_SESSION_ID, sess_id),
        (SESS_OBJ_SUPPORT_EXTEND_MASTER_SECRET, struct.pack("=B", have_ems)),
        (SESS_OBJ_VERIFY_RESULT, struct.pack("=i", verify_result)),
        (SESS_OBJ_AGE_ADD, struct.pack("=I", age_add)),
    ]
    if with_ticket:
        items.append((SESS_OBJ_TICKET, ticket))
    return b"".join(encode_tlv(t, v) for t, v in items)


def reap_process(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)
        except ValueError:
            proc.wait(timeout=5)
    else:
        try:
            proc.communicate(timeout=5)
        except (subprocess.TimeoutExpired, ValueError):
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)


def wait_for_port_file(port_file, proc, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"Server exited early ({proc.returncode}): stdout={out} stderr={err}")
        if port_file.is_file():
            try:
                text = port_file.read_text(encoding="utf-8", errors="strict").strip()
            except OSError:
                text = ""
            if text.isdigit():
                return int(text)
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for port file {port_file}")


def check_sdk(build, enabled, msg_dump=False, fixtures_dir=None):
    sdk = build / "sdk"
    options = []
    if enabled:
        options.append("-DHITLS_TLS_MTC=ON")
    if msg_dump:
        options.append("-DHITLS_TLS_MSG_DUMP=ON")
    build_library(build, "-DHITLS_BUILD_PROFILE=full", "-DHITLS_BUILD_STATIC=OFF", "-DHITLS_BUILD_SHARED=ON",
                  f"-DCMAKE_INSTALL_PREFIX={sdk}", "-DCMAKE_INSTALL_LIBDIR=lib", *options)
    subprocess.run(["cmake", "--install", build], check=True)

    config = (build / "config/hitls_build_config.h").read_text()
    macros = set(re.findall(r"^#define\s+(\w+)", config, re.MULTILINE))
    for macro in ("HITLS_TLS_MTC", "HITLS_PKI_MTC", "HITLS_CRYPTO_MERKLE"):
        if (macro in macros) != enabled:
            raise RuntimeError(f"Unexpected {macro} setting in {build}")
    if ("HITLS_TLS_MSG_DUMP" in macros) != msg_dump:
        raise RuntimeError(f"Unexpected HITLS_TLS_MSG_DUMP setting in {build}")
    if msg_dump and "HITLS_TLS_FEATURE_INDICATOR" not in macros:
        raise RuntimeError("HITLS_TLS_MSG_DUMP did not auto-enable HITLS_TLS_FEATURE_INDICATOR")
    if enabled and "HITLS_PKI_X509_CRT_AUTH" not in macros:
        raise RuntimeError("Missing X.509 certificate authentication support")
    headers = sdk / "include/hitls"
    lib = sdk / "lib"
    mtc_header = headers / "pki/hitls_pki_mtc.h"
    if mtc_header.is_file() != enabled or list(headers.rglob("crypt_merkle.h")):
        raise RuntimeError("Incorrect MTC or Merkle header installation")
    if enabled and re.search(r"\bstruct\s*\w*\s*\{", mtc_header.read_text()):
        raise RuntimeError("Internal MTC structures exposed in installed PKI header")
    cert_type_text = (headers / "tls/hitls_cert_type.h").read_text()
    if "TLS_CERT_KEY_TYPE_MTC" in cert_type_text:
        raise RuntimeError("Internal MTC slots exposed in installed headers")
    idx_080b = cert_type_text.find("0x080b")
    idx_0900 = cert_type_text.find("CERT_SIG_SCHEME_MTC")
    idx_0904 = cert_type_text.find("0x0904")
    if not (0 <= idx_080b < idx_0900 < idx_0904):
        raise RuntimeError("CERT_SIG_SCHEME_MTC (0x0900) is not ordered between 0x080b and 0x0904")
    check_exports(lib, headers, enabled, msg_dump=msg_dump)
    check_enum_probes(build, headers, enabled)

    env = sdk_env(lib)

    def run_consumer(name, source, *args):
        executable = build / name
        compile_source(executable, source, headers, lib, is_file=False)
        subprocess.run([executable, *args], cwd=build, env=env, check=True, timeout=30)

    for header in ("hitls_config.h", "hitls.h"):
        run_consumer(header + ".check", f'''#include "{header}"
#if defined(HITLS_TLS_MTC) != {int(enabled)} || defined(HITLS_PKI_MTC) != {int(enabled)}
#error Incorrect installed MTC macros
#endif
int main(void) {{ HITLS_CFG_FreeConfig((HITLS_Config *)0); return 0; }}
''')
    run_consumer("hitls_debug.check", f'''#include <stdio.h>
#include "hitls_debug.h"
#if defined(HITLS_TLS_MSG_DUMP) != {int(msg_dump)}
#error Incorrect installed HITLS_TLS_MSG_DUMP macro
#endif
int main(void) {{
#ifdef HITLS_TLS_MSG_DUMP
    FILE *fp = tmpfile();
    if (fp == NULL) return 1;
    static const unsigned char ku[] = {{0x18, 0x00, 0x00, 0x01, 0x00}};
    HITLS_HsMsgDumpCb(1, 0x0304, 22, ku, sizeof(ku), (HITLS_Ctx *)0, fp);
    long n = ftell(fp);
    fclose(fp);
    return n > 0 ? 0 : 1;
#else
    return 0;
#endif
}}
''')
    # Standalone -I<sdk>/include/hitls/tls probe for hitls_debug.h without -I.../bsl (C01)
    debug_single_obj = build / "probe_hitls_debug_single.o"
    subprocess.run(
        [*CC, "-std=gnu11", "-c", "-x", "c", "-", "-o", str(debug_single_obj), f"-I{headers / 'tls'}"],
        input=f'''#include "hitls_debug.h"
#if defined(HITLS_TLS_MSG_DUMP) != {int(msg_dump)}
#error Standalone hitls_debug.h missed installed HITLS_TLS_MSG_DUMP macro
#endif
int probe_debug_single(void) {{ return 0; }}
''',
        text=True,
        check=True,
    )

    (build / "assets").symlink_to(DEMO / "assets", target_is_directory=True)
    for demo in ("example_tls_tls13_basic", "example_tls_session_resume"):
        run_consumer(demo, (DEMO / f"{demo}.c").read_text())

    if enabled:
        run_consumer("trust_store", '''#include "hitls_pki_mtc.h"
#include "hitls_cert.h"
_Static_assert(CERT_SIG_SCHEME_MTC == 0x0900, "MTC signature scheme");
_Static_assert(BSL_CID_MTC_PROOF == 5500 && BSL_CID_MAX == 5504, "MTC OID range");
_Static_assert(HITLS_MTC_ERR_INVALID_PARAM == 0x040a0001 && HITLS_MTC_ERR_CA_CERT_INVALID == 0x040a001c,
    "MTC error range");
int main(void) {
    HITLS_MTC_TrustStore *store = HITLS_MTC_TrustStoreNew();
    if (store == NULL) return 1;
    HITLS_MTC_TrustStoreFree(store);
    return 0;
}
''')
        run_consumer("adaptive", (DEMO / "mtc_tls13_adaptive_demo.c").read_text(),
                     CERTS / "standalone_mtc.pem", CERTS / "landmark_mtc.pem", CERTS / "mtc_server.key",
                     CERTS / "x509.crt", CERTS / "x509.key")

        # T5.1: Strict verification external SDK consumer (installed public headers + shared libs only)
        if fixtures_dir is not None and not msg_dump:
            fixtures_dir.mkdir(parents=True, exist_ok=True)
            gen_bin = build / "gen_mtc_fixtures"
            compile_source(gen_bin, SDK_TESTS / "gen_mtc_fixtures.c", headers, lib, is_file=True)
            subprocess.run([str(gen_bin), str(fixtures_dir)], cwd=build, env=env, check=True, timeout=30)

            strict_bin = build / "sdk_strict_verify"
            compile_source(strict_bin, SDK_TESTS / "sdk_strict_verify.c", headers, lib, is_file=True)
            subprocess.run([str(strict_bin), str(fixtures_dir)], cwd=build, env=env, check=True, timeout=60)

    print(f"PASS installed SDK {build.name}", flush=True)
    return headers, lib


def check_cross_profile_sessions(work, off_sdk, on_sdk, fixtures_dir):
    """T5.2: Cross-profile ON<->OFF session format, real client/server resumption, ON 3-mode strict resumption,
    and MTC->OFF rejection + X.509 fallback."""
    off_headers, off_lib = off_sdk
    on_headers, on_lib = on_sdk
    off_env = sdk_env(off_lib)
    on_env = sdk_env(on_lib)

    t52 = work / "t52"
    t52.mkdir(parents=True, exist_ok=True)
    tool_off = t52 / "sess_tool_off"
    tool_on = t52 / "sess_tool_on"
    compile_source(tool_off, SDK_TESTS / "sdk_session_tool.c", off_headers, off_lib, is_file=True)
    compile_source(tool_on, SDK_TESTS / "sdk_session_tool.c", on_headers, on_lib, is_file=True)

    # Ephemeral 80-byte ticket key (mode 0600, never logged)
    tk_file = t52 / "ephemeral_ticket.key"
    fd = os.open(tk_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, os.urandom(80))
    finally:
        os.close(fd)

    def verify_loaded_lib(records, expected_profile):
        expected_dir = (on_lib if expected_profile == "ON" else off_lib).resolve()
        for rec in records:
            if rec.get("profile") != expected_profile:
                raise RuntimeError(f"Expected profile={expected_profile}, got {rec}")
            lib_val = rec.get("lib", "")
            if not lib_val or Path(lib_val).resolve().parent != expected_dir:
                raise RuntimeError(f"Process {expected_profile} loaded unexpected lib '{lib_val}' (expected {expected_dir})")

    def run_tool(profile, *args):
        binary = tool_on if profile == "ON" else tool_off
        env = on_env if profile == "ON" else off_env
        proc = subprocess.run([str(binary), *map(str, args)], env=env, text=True, capture_output=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(f"sess_tool ({profile}) failed args={args}: rc={proc.returncode}\n"
                               f"stdout={proc.stdout}\nstderr={proc.stderr}")
        recs = parse_kv_lines(proc.stdout)
        verify_loaded_lib(recs, profile)
        return proc.stdout, recs

    def start_server(profile, tag, naccept, mtc_mode="none", out_srv_sess="none"):
        binary = tool_on if profile == "ON" else tool_off
        env = on_env if profile == "ON" else off_env
        port_file = t52 / f"port_{tag}.txt"
        if port_file.exists():
            port_file.unlink()
        args = [str(binary), "server", str(port_file), str(tk_file), str(naccept),
                str(fixtures_dir / "x509_server.pem"), str(fixtures_dir / "x509_server.key"),
                mtc_mode, str(out_srv_sess)]
        if mtc_mode == "both":
            args.extend([str(fixtures_dir / "sa_mtc.pem"), str(fixtures_dir / "sa_mtc.key"),
                         str(fixtures_dir / "lm_mtc.pem"), str(fixtures_dir / "lm_mtc.key")])
        proc = subprocess.Popen(args, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            port = wait_for_port_file(port_file, proc)
        except BaseException:
            reap_process(proc)
            raise
        return proc, port

    def finish_server(proc, expected_profile):
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            reap_process(proc)
            raise RuntimeError("Server timed out waiting to finish")
        if proc.returncode != 0:
            raise RuntimeError(f"Server failed rc={proc.returncode}: stdout={out} stderr={err}")
        recs = parse_kv_lines(out)
        verify_loaded_lib(recs, expected_profile)
        return recs

    # 1. Deterministic canonical normal session format (TLS 1.3 & TLS 1.2, WITH & WITHOUT 0x010E ticket) ON<->OFF
    for ver_name, ver_code in (("tls13", 0x0304), ("tls12", 0x0303)):
        for with_ticket in (False, True):
            t_label = "with_ticket" if with_ticket else "no_ticket"
            canon_bytes = build_canonical_normal_session(ver_code, with_ticket)
            canon_file = t52 / f"canon_{ver_name}_{t_label}.bin"
            canon_file.write_bytes(canon_bytes)
            for first_prof, second_prof in (("ON", "OFF"), ("OFF", "ON")):
                step1 = t52 / f"canon_{ver_name}_{t_label}_{first_prof}.bin"
                step2 = t52 / f"canon_{ver_name}_{t_label}_{first_prof}_to_{second_prof}.bin"
                _, r1 = run_tool(first_prof, "reencode", canon_file, step1)
                _, r2 = run_tool(second_prof, "reencode", step1, step2)
                b1, b2 = step1.read_bytes(), step2.read_bytes()
                if b1 != canon_bytes or b2 != canon_bytes:
                    raise RuntimeError(f"Canonical {ver_name} {t_label} mismatch on {first_prof}->{second_prof}")
                tlvs = parse_session_tlvs(b2)
                if any(t == SESS_OBJ_MTC_MODE for t, _ in tlvs):
                    raise RuntimeError(f"Unexpected 0x010F TLV in canonical {ver_name} {t_label}")
                if any(t == SESS_OBJ_TICKET for t, _ in tlvs) != with_ticket:
                    raise RuntimeError(f"Unexpected 0x010E ticket presence in canonical {ver_name} {t_label}")
                print(f"  [T5.2 format] {ver_name}/{t_label} {first_prof}->{second_prof} len={len(b2)} "
                      f"libs=({r1[0]['lib']}, {r2[0]['lib']})", flush=True)

    # Invalid TLV controls rejected with exact HITLS_SESS_ERR_DECODE_TICKET + NULL in BOTH ON and OFF
    base_tls13 = build_canonical_normal_session(0x0304, False)
    base_tls12 = build_canonical_normal_session(0x0303, False)
    invalid_blobs = {
        "mode_zero": base_tls13 + encode_tlv(SESS_OBJ_MTC_MODE, b"\x00"),
        "mode_three": base_tls13 + encode_tlv(SESS_OBJ_MTC_MODE, b"\x03"),
        "bad_len_2": base_tls13 + encode_tlv(SESS_OBJ_MTC_MODE, b"\x01\x00"),
        "truncated_val": base_tls13 + encode_tlv(SESS_OBJ_MTC_MODE, b"", declared_len=1),
        "unknown_tail": base_tls13 + encode_tlv(SESS_OBJ_UNKNOWN_TAIL, b"\x00"),
        "dup_mtc_tlv": base_tls13 + encode_tlv(SESS_OBJ_MTC_MODE, b"\x01") + encode_tlv(SESS_OBJ_MTC_MODE, b"\x01"),
        "tls12_with_mtc": base_tls12 + encode_tlv(SESS_OBJ_MTC_MODE, b"\x01"),
    }
    for name, blob in invalid_blobs.items():
        p = t52 / f"invalid_{name}.bin"
        p.write_bytes(blob)
        run_tool("OFF", "decode-expect-fail", p, "ticket")
        run_tool("ON", "decode-expect-fail", p, "ticket")
    print(f"  [T5.2 invalid-tlv] {len(invalid_blobs)} invalid controls rejected (HITLS_SESS_ERR_DECODE_TICKET) in OFF & ON",
          flush=True)

    # 2. Client cross-profile import & real resumption (ON->OFF and OFF->ON) + live normal session w/ ticket format check
    for srv_prof, first_cli, second_cli in (("ON", "ON", "OFF"), ("OFF", "OFF", "ON")):
        tag = f"cli_{first_cli}_to_{second_cli}"
        srv_proc, port = start_server(srv_prof, tag, 2, mtc_mode="none")
        try:
            sess_file = t52 / f"sess_{tag}.bin"
            reenc_file = t52 / f"sess_{tag}_reenc.bin"

            _, out1 = run_tool(first_cli, "client", port, fixtures_dir / "x509_ca.pem",
                               "x509", "none", sess_file)
            if len(out1) != 1 or out1[0]["reused"] != "0" or out1[0]["verify"] != "0":
                raise RuntimeError(f"Unexpected initial handshake ({tag}): {out1}")

            live_bytes = sess_file.read_bytes()
            live_tlvs = parse_session_tlvs(live_bytes)
            if any(t == SESS_OBJ_MTC_MODE for t, _ in live_tlvs) or not any(t == SESS_OBJ_TICKET for t, _ in live_tlvs):
                raise RuntimeError(f"Live normal TLS 1.3 session ({tag}) unexpected TLV set")
            run_tool(second_cli, "reencode", sess_file, reenc_file)
            if reenc_file.read_bytes() != live_bytes:
                raise RuntimeError(f"Live normal TLS 1.3 session byte mismatch on {first_cli}->{second_cli} re-encode")

            _, out2 = run_tool(second_cli, "client", port, fixtures_dir / "x509_ca.pem",
                               "x509", sess_file, "none")
            srv_recs = finish_server(srv_proc, srv_prof)
            srv_proc = None
            if len(out2) != 1 or out2[0]["reused"] != "1" or out2[0]["verify"] != "0":
                raise RuntimeError(f"Client cross-profile resume failed ({tag}): {out2}")
            if len(srv_recs) != 2 or srv_recs[0]["reused"] != "0" or srv_recs[1]["reused"] != "1":
                raise RuntimeError(f"Server did not confirm client cross-profile resume ({tag}): {srv_recs}")
            print(f"  [T5.2 client-resume] {first_cli}->{second_cli} (srv={srv_prof}) reused=1/1 "
                  f"libs=({out1[0]['lib']}, {out2[0]['lib']})", flush=True)
        finally:
            reap_process(srv_proc)

    # 3. Server cross-profile ticket resumption (ON->OFF and OFF->ON) with shared ephemeral ticket key
    for first_srv, second_srv in (("ON", "OFF"), ("OFF", "ON")):
        tag = f"srv_{first_srv}_to_{second_srv}"
        sess_file = t52 / f"sess_{tag}.bin"

        s1, p1 = start_server(first_srv, tag + "_1", 1, mtc_mode="none")
        try:
            _, c1 = run_tool("OFF", "client", p1, fixtures_dir / "x509_ca.pem", "x509", "none", sess_file)
            sr1 = finish_server(s1, first_srv)
            s1 = None
            if c1[0]["reused"] != "0" or c1[0]["verify"] != "0" or sr1[0]["reused"] != "0":
                raise RuntimeError(f"Server cross-profile initial failed ({tag}): client={c1} server={sr1}")
        finally:
            reap_process(s1)

        s2, p2 = start_server(second_srv, tag + "_2", 1, mtc_mode="none")
        try:
            _, c2 = run_tool("OFF", "client", p2, fixtures_dir / "x509_ca.pem", "x509", sess_file, "none")
            sr2 = finish_server(s2, second_srv)
            s2 = None
            if c2[0]["reused"] != "1" or c2[0]["verify"] != "0" or sr2[0]["reused"] != "1":
                raise RuntimeError(f"Server cross-profile resume failed ({tag}): client={c2} server={sr2}")
            print(f"  [T5.2 server-ticket] {first_srv}->{second_srv} reused=1/1 "
                  f"libs=({sr1[0]['lib']}, {sr2[0]['lib']})", flush=True)
        finally:
            reap_process(s2)

    # 4. ON same-profile strict 3-mode resumption (x509, sa, lm)
    exported_mtc_sessions = {}
    for mode, exp_s_mtc, exp_s_lm, exp_c_mtc in (
        ("x509", "0", "0", "0"),
        ("sa", "1", "0", "1"),
        ("lm", "1", "1", "1"),
    ):
        tag = f"on_resume_{mode}"
        sess_file = t52 / f"sess_{tag}.bin"
        srv_sess_file = t52 / f"srv_sess_{tag}.bin"
        srv, port = start_server("ON", tag, 2, mtc_mode="both", out_srv_sess=srv_sess_file)
        try:
            _, c1 = run_tool("ON", "client", port, fixtures_dir / "x509_ca.pem", mode, "none", sess_file,
                             fixtures_dir / "mtc_ca.pem", fixtures_dir / "lm_root.bin")
            _, c2 = run_tool("ON", "client", port, fixtures_dir / "x509_ca.pem", mode, sess_file, "none",
                             fixtures_dir / "mtc_ca.pem", fixtures_dir / "lm_root.bin")
            sr = finish_server(srv, "ON")
            srv = None
            for idx, (crec, srec, exp_reuse) in enumerate(((c1[0], sr[0], "0"), (c2[0], sr[1], "1"))):
                if (crec["reused"] != exp_reuse or srec["reused"] != exp_reuse or crec["verify"] != "0" or
                        srec["useMtc"] != exp_s_mtc or srec["useLandmark"] != exp_s_lm or
                        crec["useMtc"] != exp_c_mtc or crec["useLandmark"] != "0"):
                    raise RuntimeError(f"ON strict 3-mode resume mismatch ({mode} step {idx}): client={crec} server={srec}")
            print(f"  [T5.2 on-3mode] mode={mode} reused=1/1 srv=({sr[1]['useMtc']},{sr[1]['useLandmark']}) "
                  f"cli=({c2[0]['useMtc']},{c2[0]['useLandmark']})", flush=True)
            if mode in ("sa", "lm"):
                exported_mtc_sessions[mode] = (sess_file, srv_sess_file)
        finally:
            reap_process(srv)

    # 5. MTC -> OFF: (a) direct decode MUST fail; (b) OFF server w/ same ticket key rejects reuse & falls back to X.509
    for mode, exp_srv_tlv_val in (("sa", b"\x01"), ("lm", b"\x02")):
        cli_sess_file, srv_sess_file = exported_mtc_sessions[mode]
        cli_tlvs = parse_session_tlvs(cli_sess_file.read_bytes())
        srv_tlvs = parse_session_tlvs(srv_sess_file.read_bytes())
        if not cli_tlvs or cli_tlvs[-1] != (SESS_OBJ_MTC_MODE, b"\x01"):
            raise RuntimeError(f"Exported client {mode} MTC session missing expected trailing 0x010F=1 TLV")
        if not srv_tlvs or srv_tlvs[-1] != (SESS_OBJ_MTC_MODE, exp_srv_tlv_val):
            raise RuntimeError(f"Exported server {mode} MTC session missing expected trailing 0x010F={exp_srv_tlv_val!r} TLV")

        run_tool("OFF", "decode-expect-fail", cli_sess_file, "cert")
        run_tool("OFF", "decode-expect-fail", srv_sess_file, "ticket")

        srv, port = start_server("OFF", f"mtc_to_off_{mode}", 1, mtc_mode="none")
        try:
            _, cli = run_tool("ON", "client", port, fixtures_dir / "x509_ca.pem", mode, cli_sess_file, "none",
                              fixtures_dir / "mtc_ca.pem", fixtures_dir / "lm_root.bin")
            sr = finish_server(srv, "OFF")
            srv = None
            if (cli[0]["reused"] != "0" or sr[0]["reused"] != "0" or
                    cli[0]["verify"] != "0" or cli[0]["useMtc"] != "0" or cli[0]["useLandmark"] != "0"):
                raise RuntimeError(f"MTC->OFF server fallback mismatch ({mode}): client={cli} server={sr}")
            print(f"  [T5.2 mtc-to-off] mode={mode} decode=REJECTED ticket_fallback=reused(0/0),x509", flush=True)
        finally:
            reap_process(srv)

    print("PASS T5.2 cross-profile ON<->OFF session format, resumption, and MTC->OFF fallback", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hitls-mtc-") as directory:
        work = Path(directory)
        build_library(work / "mini", "-DHITLS_BUILD_PROFILE=none", "-DHITLS_BUILD_SHARED=OFF",
                      "-DHITLS_TLS_MTC=ON", "-DHITLS_CRYPTO_PROVIDER=ON", "-DHITLS_CRYPTO_ED25519=ON",
                      "-DHITLS_CRYPTO_SHA256=ON", target="hitls_pki-static")
        fixtures_dir = work / "fixtures"
        off_sdk = check_sdk(work / "default", False)
        on_sdk = check_sdk(work / "mtc", True, fixtures_dir=fixtures_dir)
        check_cross_profile_sessions(work, off_sdk, on_sdk, fixtures_dir)
        check_sdk(work / "mtc-dump", True, msg_dump=True)
