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

"""Test installed MTC SDKs and session interoperability between enabled and disabled builds."""

import os
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "testcode/demo"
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


def check_header(header, includes, checks):
    cmd = [*CC, "-std=gnu11", "-Werror=implicit-function-declaration", "-fsyntax-only", "-x", "c", "-"]
    subprocess.run([*cmd, *(f"-I{path}" for path in includes)],
                   input=f'#include "{header}"\n{checks}\n', text=True, check=True)


def check_sdk(build, enabled, msg_dump=False):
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
    if not mtc_header.is_file() or list(headers.rglob("crypt_merkle.h")):
        raise RuntimeError("Incorrect MTC or Merkle header installation")
    if re.search(r"\bstruct\s*\w*\s*\{", mtc_header.read_text()):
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
    def run_consumer(name, source, cwd=build):
        executable = build / name
        compile_source(executable, source, headers, lib)
        subprocess.run([executable], cwd=cwd, env=sdk_env(lib), check=True, timeout=30)

    for header, function in (("hitls_config.h", "HITLS_CFG_SetMtcSupport"),
                             ("hitls.h", "HITLS_GetMtcNegotiatedInfo"),
                             ("hitls_cert.h", "HITLS_CFG_SetMtcTrustStore"),
                             ("hitls_pki_mtc.h", "HITLS_MTC_TrustStoreNew")):
        run_consumer(header + ".check", f'''#include "{header}"
int main(void) {{ (void)sizeof(&{function}); return 0; }}
''')
    run_consumer("feature_config.check", f'''#include "hitls_feature_config.h"
#if defined(HITLS_TLS_MTC) != {int(enabled)} || defined(HITLS_PKI_MTC) != {int(enabled)}
#error Incorrect installed MTC macros
#endif
int main(void) {{ return 0; }}
''')
    run_consumer("hitls_debug.check", f'''#include <stdio.h>
#include "hitls_feature_config.h"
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
    pki_checks = """
_Static_assert(HITLS_PKI_SUCCESS == 0, "PKI success");
enum { expired = HITLS_X509_ERR_TIME_EXPIRED, wrong_host = HITLS_X509_ERR_VFY_HOSTNAME_FAIL };
""" + "\n".join(f'_Static_assert({name} == {value:#x}, "{name}");' for name, value in ALL_PKI_MTC_ERRS)
    for includes in ([headers / "pki"], [headers / "pki", headers / "bsl"]):
        check_header("hitls_pki_errno.h", includes, pki_checks)
    check_header("bsl_obj.h", [headers / "bsl"], """
enum { sha256 = BSL_CID_SHA256 };
_Static_assert(BSL_CID_MTC_PROOF == 5500 && BSL_CID_PE_MTC_CA_SHA256 == 5501 &&
               BSL_CID_RDNA_TRUST_ANCHOR_ID == 5502 && BSL_CID_ALG_UNSIGNED == 5503 &&
               BSL_CID_MAX > BSL_CID_ALG_UNSIGNED, "MTC OID range");""")
    check_header("hitls_cert_type.h", [headers / "tls", headers / "bsl"],
                 """
_Static_assert(CERT_SIG_SCHEME_MTC == 0x0900, "MTC signature scheme");
enum { p256 = CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256 };
#if defined(TLS_CERT_KEY_TYPE_MTC_STANDALONE) || defined(TLS_CERT_KEY_TYPE_MTC_LANDMARK) || defined(TLS_CERT_KEY_TYPE_MTC)
#error Internal MTC slot macros exposed
#endif
/* A public declaration of any of these names would conflict with this enum. */
enum { TLS_CERT_KEY_TYPE_MTC_STANDALONE, TLS_CERT_KEY_TYPE_MTC_LANDMARK, TLS_CERT_KEY_TYPE_MTC };
""")
    check_header("hitls_feature_config.h", [headers / "bsl"], f"""
#if defined(HITLS_TLS_MTC) != {int(enabled)} || defined(HITLS_PKI_MTC) != {int(enabled)}
#error Incorrect installed MTC macros
#endif""")
    check_header("hitls_debug.h", [headers / "tls"],
                 '_Static_assert(sizeof(&HITLS_HsMsgDumpCb) > 0, "missing dump callback declaration");')
    (build / "assets").symlink_to(DEMO / "assets", target_is_directory=True)
    for demo in ("example_tls_tls13_basic", "example_tls_session_resume"):
        run_consumer(demo, (DEMO / f"{demo}.c").read_text())

    if enabled:
        run_consumer("trust_store", '''#include "hitls_pki_mtc.h"
#include "hitls_cert.h"
_Static_assert(CERT_SIG_SCHEME_MTC == 0x0900, "MTC signature scheme");
_Static_assert(BSL_CID_MTC_PROOF == 5500 && BSL_CID_MAX > BSL_CID_ALG_UNSIGNED, "MTC OID range");
_Static_assert(HITLS_MTC_ERR_INVALID_PARAM == 0x040a0001 && HITLS_MTC_ERR_CA_CERT_INVALID == 0x040a001c,
    "MTC error range");
int main(void) {
    HITLS_MTC_TrustStore *store = HITLS_MTC_TrustStoreNew();
    if (store == NULL) return 1;
    HITLS_MTC_TrustStoreFree(store);
    return 0;
}
''')
        run_consumer("adaptive", (DEMO / "mtc_tls13_adaptive_demo.c").read_text(), cwd=DEMO)

    print(f"PASS installed SDK {build.name}", flush=True)
    return headers, lib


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
    return b"".join(struct.pack(">II", t, len(v)) + v for t, v in items)


def check_cross_profile_sessions(work, off_sdk, on_sdk):
    fixtures = work / "fixtures"
    fixtures.mkdir()
    generator = work / "gen_mtc_fixtures"
    compile_source(generator, SDK_TESTS / "gen_mtc_fixtures.c", *on_sdk, is_file=True)
    subprocess.run([generator, fixtures], env=sdk_env(on_sdk[1]), check=True, timeout=30)

    verifier = work / "sdk_strict_verify"
    compile_source(verifier, SDK_TESTS / "sdk_strict_verify.c", *on_sdk, is_file=True)
    subprocess.run([verifier, fixtures], env=sdk_env(on_sdk[1]), check=True, timeout=60)

    tools = {}
    for profile, (headers, lib) in (("OFF", off_sdk), ("ON", on_sdk)):
        binary = work / f"sess_tool_{profile}"
        compile_source(binary, SDK_TESTS / "sdk_session_tool.c", headers, lib, is_file=True)
        tools[profile] = binary, lib

    ticket_key = work / "ticket.key"
    with open(os.open(ticket_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as key:
        key.write(os.urandom(80))

    def records(output, profile, count):
        rows = []
        for line in output.splitlines():
            fields, sep, library = line.partition(" lib=")
            row = dict(field.split("=", 1) for field in fields.split() if "=" in field)
            if not sep or row.get("profile") != profile or Path(library).resolve().parent != tools[profile][1].resolve():
                raise RuntimeError(f"Unexpected SDK for {profile}: {line}")
            rows.append(row)
        if len(rows) != count:
            raise RuntimeError(f"Expected {count} records from {profile}, got {rows}")
        return rows

    def run(profile, *args):
        binary, lib = tools[profile]
        result = subprocess.run([binary, *map(str, args)], env=sdk_env(lib), text=True,
                                stdout=subprocess.PIPE, check=True, timeout=30)
        return records(result.stdout, profile, 1)[0]

    @contextmanager
    def server(profile, expected, mode="none", session="none"):
        binary, lib = tools[profile]
        port_file = work / "port"
        if port_file.exists():
            port_file.unlink()
        args = [binary, "server", port_file, ticket_key, str(len(expected)),
                fixtures / "x509_server.pem", fixtures / "x509_server.key", mode, session]
        if mode == "both":
            args.extend(fixtures / name for name in ("sa_mtc.pem", "sa_mtc.key", "lm_mtc.pem", "lm_mtc.key"))
        with subprocess.Popen(args, env=sdk_env(lib), text=True, stdout=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError(f"{profile} server exited before listening: {proc.returncode}")
                    if port_file.exists():
                        port = port_file.read_text().strip()
                        if port.isdigit():
                            break
                    time.sleep(0.05)
                else:
                    raise TimeoutError(f"{profile} server did not publish a port")
                yield port
                output, _ = proc.communicate(timeout=30)
                if proc.returncode:
                    raise RuntimeError(f"{profile} server exited with {proc.returncode}")
                rows = records(output, profile, len(expected))
                for row, (reused, cert) in zip(rows, expected):
                    check_handshake(row, reused, cert, client=False)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def client(profile, port, reused, cert="x509", request=None, load="none", save="none"):
        args = ["client", port, fixtures / "x509_ca.pem", request or "x509", load, save]
        if request is not None:
            args.extend([fixtures / "mtc_ca.pem", fixtures / "lm_root.bin"])
        row = run(profile, *args)
        check_handshake(row, reused, cert, client=True)

    def round_trip(profile, path):
        encoded = work / f"reencoded-{profile}.bin"
        run(profile, "reencode", path, encoded)
        if encoded.read_bytes() != path.read_bytes():
            raise RuntimeError(f"{profile} changed the session encoding of {path.name}")
        return encoded

    session = work / "session.bin"
    # Exercise the public decoder in each installed SDK as well as in SDV.
    def field(tag, value):
        return struct.pack(">II", tag, len(value)) + value

    standalone = field(SESS_OBJ_MTC_MODE, b"\x01")
    invalid_fields = (
        (0x0304, field(SESS_OBJ_MTC_MODE, b"\x00")),
        (0x0304, field(SESS_OBJ_MTC_MODE, b"\x03")),
        (0x0304, field(SESS_OBJ_MTC_MODE, b"\x01\x00")),
        (0x0304, standalone[:-1]),
        (0x0304, field(0x0110, b"\x00")),
        (0x0304, standalone + standalone),
        (0x0303, standalone),
    )
    for version, suffix in invalid_fields:
        session.write_bytes(build_canonical_normal_session(version, False) + suffix)
        for profile in tools:
            run(profile, "decode-expect-fail", session, "ticket")
    print("PASS 7 invalid session encodings rejected by each installed SDK", flush=True)

    for first, second in (("ON", "OFF"), ("OFF", "ON")):
        for version in (0x0303, 0x0304):
            for with_ticket in (False, True):
                session.write_bytes(build_canonical_normal_session(version, with_ticket))
                encoded = round_trip(second, round_trip(first, session))
                fields = dict(parse_session_tlvs(encoded.read_bytes()))
                if SESS_OBJ_MTC_MODE in fields or (SESS_OBJ_TICKET in fields) != with_ticket:
                    raise RuntimeError(f"Unexpected session fields for {version:#x}, with_ticket={with_ticket}")

        with server(first, [(0, "x509"), (1, "x509")]) as port:
            client(first, port, 0, save=session)
            fields = dict(parse_session_tlvs(session.read_bytes()))
            if not fields.get(SESS_OBJ_TICKET) or SESS_OBJ_MTC_MODE in fields:
                raise RuntimeError(f"Unexpected ticket or MTC mode in {first} X.509 session")
            round_trip(second, session)
            client(second, port, 1, load=session)
        with server(first, [(0, "x509")]) as port:
            client("OFF", port, 0, save=session)
        with server(second, [(1, "x509")]) as port:
            client("OFF", port, 1, load=session)
        print(f"PASS {first}->{second} session encoding, client resumption and server ticket resumption", flush=True)

    for mode in ("x509", "sa", "lm"):
        server_session = work / "server-session.bin"
        with server("ON", [(0, mode), (1, mode)], mode="both", session=server_session) as port:
            client("ON", port, 0, cert=mode, request=mode, save=session)
            client("ON", port, 1, cert=mode, request=mode, load=session)
        if mode == "x509":
            continue
        server_mode = b"\x02" if mode == "lm" else b"\x01"
        for path, expected in ((session, b"\x01"), (server_session, server_mode)):
            fields = parse_session_tlvs(path.read_bytes())
            if not fields or fields[-1] != (SESS_OBJ_MTC_MODE, expected):
                raise RuntimeError(f"Unexpected trailing MTC mode in {mode} {path.name}")
        run("OFF", "decode-expect-fail", session, "cert")
        run("OFF", "decode-expect-fail", server_session, "ticket")
        with server("OFF", [(0, "x509")]) as port:
            client("ON", port, 0, request=mode, load=session)
        print(f"PASS {mode} MTC session rejected by OFF SDK, verified X.509 fallback", flush=True)


def check_handshake(row, reused, cert, client):
    expected = {"reused": str(reused), "useMtc": str(int(cert != "x509")),
                "useLandmark": str(int(cert == "lm" and not client))}
    if client:
        expected["verify"] = "0"
    if any(row.get(key) != value for key, value in expected.items()):
        raise RuntimeError(f"Handshake mismatch: expected {expected}, got {row}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hitls-mtc-") as directory:
        work = Path(directory)
        build_library(work / "mini", "-DHITLS_BUILD_PROFILE=none", "-DHITLS_BUILD_SHARED=OFF",
                      "-DHITLS_TLS_MTC=ON", "-DHITLS_CRYPTO_PROVIDER=ON", "-DHITLS_CRYPTO_ED25519=ON",
                      "-DHITLS_CRYPTO_SHA256=ON", target="hitls_pki-static")
        off_sdk = check_sdk(work / "default", False)
        on_sdk = check_sdk(work / "mtc", True)
        check_cross_profile_sessions(work, off_sdk, on_sdk)
        check_sdk(work / "mtc-dump", True, msg_dump=True)
