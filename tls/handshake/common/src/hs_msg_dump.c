/*
 * This file is part of the openHiTLS project.
 *
 * openHiTLS is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *     http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */
#include "hitls_build.h"
#ifdef HITLS_TLS_MSG_DUMP

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include "bsl_bytes.h"
#include "bsl_module_list.h"
#include "hitls_config.h"
#include "hitls_debug.h"
#include "tls.h"
#include "rec.h"
#include "hs_msg.h"
#include "hs_msg_dump.h"
#include "cipher_suite.h"
#include "hs_extensions.h"

#define DUMP_LINE_WIDTH 16u
#define DUMP_INLINE_MAX 32u
#define HS_DUMP_IS_GREASE16(val) \
    ((((uint16_t)(val) & 0x0F0FU) == 0x0A0AU) && ((((uint16_t)(val) >> 8) & 0xFFU) == ((uint16_t)(val) & 0xFFU)))

static void DumpHexLine(FILE *out, const uint8_t *data, uint32_t len, const char *prefix)
{
    if (data == NULL || len == 0) {
        (void)fprintf(out, "%s(empty)\n", prefix);
        return;
    }
    for (uint32_t i = 0; i < len; i++) {
        if (i % DUMP_LINE_WIDTH == 0) {
            if (i > 0) {
                (void)fprintf(out, "\n");
            }
            (void)fprintf(out, "%s", prefix);
        }
        (void)fprintf(out, "%02x ", data[i]);
    }
    (void)fprintf(out, "\n");
}

static void DumpHexInline(FILE *out, const uint8_t *data, uint32_t len, uint32_t maxShow)
{
    if (data == NULL || len == 0) {
        (void)fprintf(out, "(empty)");
        return;
    }
    uint32_t show = (maxShow > 0 && len > maxShow) ? maxShow : len;
    for (uint32_t i = 0; i < show; i++) {
        (void)fprintf(out, "%02x ", data[i]);
    }
    if (show < len) {
        (void)fprintf(out, "... (%u total)", len);
    }
}

static bool IsGrease(uint16_t val)
{
    return HS_DUMP_IS_GREASE16(val);
}

static const char *VersionStr(uint16_t ver)
{
    if (IsGrease(ver)) {
        return "GREASE";
    }
    switch (ver) {
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2";
        case 0x0304: return "TLS 1.3";
        case 0xfefc: return "DTLS 1.3";
        case 0xfefd: return "DTLS 1.2";
        case 0xfeff: return "DTLS 1.0";
        case 0x0101: return "TLCP 1.1";
        default:     return "Unknown";
    }
}

static const char *NamedGroupName(uint16_t group)
{
    if (IsGrease(group)) {
        return "GREASE";
    }
    switch (group) {
        case 0x0017: return "secp256r1";
        case 0x0018: return "secp384r1";
        case 0x0019: return "secp521r1";
        case 0x001A: return "brainpoolP256r1";
        case 0x001B: return "brainpoolP384r1";
        case 0x001C: return "brainpoolP512r1";
        case 0x001D: return "x25519";
        case 0x001E: return "x448";
        case 0x0100: return "ffdhe2048";
        case 0x0101: return "ffdhe3072";
        case 0x0102: return "ffdhe4096";
        case 0x0103: return "ffdhe6144";
        case 0x0104: return "ffdhe8192";
        case 0x11EB: return "SecP256r1MLKEM768";
        case 0x11EC: return "X25519MLKEM768";
        case 0x11ED: return "SecP384r1MLKEM1024";
        case 0x0029: return "sm2";
        default:     return "unknown";
    }
}

static const char *CipherSuiteName(uint16_t suite)
{
    if (IsGrease(suite)) {
        return "GREASE";
    }

    switch (suite) {
        case TLS_EMPTY_RENEGOTIATION_INFO_SCSV:
            return "TLS_EMPTY_RENEGOTIATION_INFO_SCSV";
        case TLS_FALLBACK_SCSV:
            return "TLS_FALLBACK_SCSV";
        default:
            break;
    }

    CipherSuiteInfo info = {0};
    if (CFG_GetCipherSuiteInfo(suite, &info) != HITLS_SUCCESS || info.stdName == NULL) {
        return "unknown";
    }
    return info.stdName;
}

static const char *SignatureAlgorithmName(uint16_t algo)
{
    if (IsGrease(algo)) {
        return "GREASE";
    }
    switch (algo) {
        case 0x0201: return "rsa_pkcs1_sha1";
        case 0x0202: return "dsa_sha1";
        case 0x0203: return "ecdsa_sha1";
        case 0x0301: return "rsa_pkcs1_sha224";
        case 0x0302: return "dsa_sha224";
        case 0x0303: return "ecdsa_sha224";
        case 0x0401: return "rsa_pkcs1_sha256";
        case 0x0402: return "dsa_sha256";
        case 0x0501: return "rsa_pkcs1_sha384";
        case 0x0502: return "dsa_sha384";
        case 0x0601: return "rsa_pkcs1_sha512";
        case 0x0602: return "dsa_sha512";
        case 0x0403: return "ecdsa_secp256r1_sha256";
        case 0x0503: return "ecdsa_secp384r1_sha384";
        case 0x0603: return "ecdsa_secp521r1_sha512";
        case 0x0804: return "rsa_pss_rsae_sha256";
        case 0x0805: return "rsa_pss_rsae_sha384";
        case 0x0806: return "rsa_pss_rsae_sha512";
        case 0x0809: return "rsa_pss_pss_sha256";
        case 0x080a: return "rsa_pss_pss_sha384";
        case 0x080b: return "rsa_pss_pss_sha512";
        case 0x0807: return "ed25519";
        case 0x0808: return "ed448";
        case 0x0708: return "sm2_sm3";
        default:     return "unknown";
    }
}

static void DumpEscapedText(FILE *out, const uint8_t *data, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) {
        uint8_t ch = data[i];
        if (ch >= 0x20u && ch <= 0x7Eu && ch != '\\') {
            (void)fprintf(out, "%c", ch);
        } else {
            (void)fprintf(out, "\\x%02x", ch);
        }
    }
}

static void DumpAlpn(FILE *out, const uint8_t *data, uint32_t len)
{
    if (data == NULL || len == 0) {
        (void)fprintf(out, "(empty)");
        return;
    }
    uint32_t pos = 0;
    bool first = true;
    while (pos < len) {
        uint8_t protoLen = data[pos++];
        uint32_t remain = len - pos;
        if (protoLen == 0) {
            (void)fprintf(out, "%s[invalid zero-length entry at offset %u]", first ? "" : ", ", pos - 1u);
            return;
        }
        if ((uint32_t)protoLen > remain) {
            (void)fprintf(out, "%s[invalid length=%u remain=%u at offset %u]",
                first ? "" : ", ", protoLen, remain, pos - 1u);
            break;
        }
        if (!first) {
            (void)fprintf(out, ", ");
        }
        DumpEscapedText(out, &data[pos], protoLen);
        pos += protoLen;
        first = false;
    }
}

static void DumpSelectedAlpn(FILE *out, const uint8_t *data, uint16_t len)
{
    if (data == NULL || len == 0) {
        (void)fprintf(out, "(empty)");
        return;
    }
    if (data[0] == 0 || ((uint16_t)data[0] + 1u) != len) {
        (void)fprintf(out, "[invalid] ");
        DumpHexInline(out, data, len, 64u);
        return;
    }
    DumpEscapedText(out, data + 1u, data[0]);
}

static const char *PskKeModeName(uint8_t mode)
{
    switch (mode) {
        case 0:  return "psk_ke";
        case 1:  return "psk_dhe_ke";
        default: return "unknown";
    }
}

static const struct {
    uint8_t id;
    uint16_t extType;
    const char *name;
} g_extIdMap[] = {
    { HS_EX_TYPE_ID_SERVER_NAME,                  HS_EX_TYPE_SERVER_NAME,                  "server_name" },
    { HS_EX_TYPE_ID_MAX_FRAGMENT_LENGTH,          HS_EX_TYPE_MAX_FRAGMENT_LENGTH,          "max_fragment_length" },
    { HS_EX_TYPE_ID_TRUSTED_CA_KEYS,              HS_EX_TYPE_TRUSTED_CA_KEYS,              "trusted_ca_keys" },
    { HS_EX_TYPE_ID_STATUS_REQUEST,               HS_EX_TYPE_STATUS_REQUEST,               "status_request" },
    { HS_EX_TYPE_ID_SUPPORTED_GROUPS,             HS_EX_TYPE_SUPPORTED_GROUPS,             "supported_groups" },
    { HS_EX_TYPE_ID_POINT_FORMATS,                HS_EX_TYPE_POINT_FORMATS,                "ec_point_formats" },
    { HS_EX_TYPE_ID_SIGNATURE_ALGORITHMS,         HS_EX_TYPE_SIGNATURE_ALGORITHMS,         "signature_algorithms" },
    { HS_EX_TYPE_ID_USE_SRTP,                     HS_EX_TYPE_USE_SRTP,                     "use_srtp" },
    { HS_EX_TYPE_ID_APP_LAYER_PROTOCOLS,          HS_EX_TYPE_APP_LAYER_PROTOCOLS,          "alpn" },
    { HS_EX_TYPE_ID_STATUS_REQUEST_V2,            HS_EX_TYPE_STATUS_REQUEST_V2,            "status_request_v2" },
    { HS_EX_TYPE_ID_SIGNED_CERTIFICATE_TIMESTAMP, HS_EX_TYPE_SIGNED_CERTIFICATE_TIMESTAMP, "signed_certificate_timestamp" },
    { HS_EX_TYPE_ID_PADDING,                      HS_EX_TYPE_PADDING,                      "padding" },
    { HS_EX_TYPE_ID_ENCRYPT_THEN_MAC,             HS_EX_TYPE_ENCRYPT_THEN_MAC,             "encrypt_then_mac" },
    { HS_EX_TYPE_ID_EXTENDED_MASTER_SECRET,        HS_EX_TYPE_EXTENDED_MASTER_SECRET,        "extended_master_secret" },
    { HS_EX_TYPE_ID_RECORD_SIZE_LIMIT,            HS_EX_TYPE_RECORD_SIZE_LIMIT,            "record_size_limit" },
    { HS_EX_TYPE_ID_SESSION_TICKET,               HS_EX_TYPE_SESSION_TICKET,               "session_ticket" },
    { HS_EX_TYPE_ID_PRE_SHARED_KEY,               HS_EX_TYPE_PRE_SHARED_KEY,               "pre_shared_key" },
    { HS_EX_TYPE_ID_EARLY_DATA,                   HS_EX_TYPE_EARLY_DATA,                   "early_data" },
    { HS_EX_TYPE_ID_SUPPORTED_VERSIONS,           HS_EX_TYPE_SUPPORTED_VERSIONS,           "supported_versions" },
    { HS_EX_TYPE_ID_COOKIE,                       HS_EX_TYPE_COOKIE,                       "cookie" },
    { HS_EX_TYPE_ID_PSK_KEY_EXCHANGE_MODES,       HS_EX_TYPE_PSK_KEY_EXCHANGE_MODES,       "psk_key_exchange_modes" },
    { HS_EX_TYPE_ID_CERTIFICATE_AUTHORITIES,      HS_EX_TYPE_CERTIFICATE_AUTHORITIES,      "certificate_authorities" },
    { HS_EX_TYPE_ID_POST_HS_AUTH,                 HS_EX_TYPE_POST_HS_AUTH,                 "post_handshake_auth" },
    { HS_EX_TYPE_ID_SIGNATURE_ALGORITHMS_CERT,    HS_EX_TYPE_SIGNATURE_ALGORITHMS_CERT,    "signature_algorithms_cert" },
    { HS_EX_TYPE_ID_KEY_SHARE,                    HS_EX_TYPE_KEY_SHARE,                    "key_share" },
    { HS_EX_TYPE_ID_RENEGOTIATION_INFO,           HS_EX_TYPE_RENEGOTIATION_INFO,           "renegotiation_info" },
#ifdef HITLS_TLS_MTC
    { HS_EX_TYPE_ID_TRUST_ANCHORS,                HS_EX_TYPE_TRUST_ANCHORS,                "trust_anchors" },
#endif
};
#define EXT_ID_MAP_SIZE (sizeof(g_extIdMap) / sizeof(g_extIdMap[0]))

static const char *ExtTypeName(uint16_t extType)
{
    if (IsGrease(extType)) {
        return "GREASE";
    }
    for (uint32_t i = 0; i < EXT_ID_MAP_SIZE; i++) {
        if (g_extIdMap[i].extType == extType) {
            return g_extIdMap[i].name;
        }
    }
    return NULL;
}

static const char *MsgTypeName(HS_MsgType type)
{
    switch (type) {
        case HELLO_REQUEST:        return "HelloRequest";
        case CLIENT_HELLO:         return "ClientHello";
        case SERVER_HELLO:         return "ServerHello";
        case HELLO_VERIFY_REQUEST: return "HelloVerifyRequest";
        case NEW_SESSION_TICKET:   return "NewSessionTicket";
        case END_OF_EARLY_DATA:    return "EndOfEarlyData";
        case HELLO_RETRY_REQUEST:  return "HelloRetryRequest";
        case ENCRYPTED_EXTENSIONS: return "EncryptedExtensions";
        case CERTIFICATE:          return "Certificate";
        case SERVER_KEY_EXCHANGE:  return "ServerKeyExchange";
        case CERTIFICATE_REQUEST:  return "CertificateRequest";
        case SERVER_HELLO_DONE:    return "ServerHelloDone";
        case CERTIFICATE_VERIFY:   return "CertificateVerify";
        case CLIENT_KEY_EXCHANGE:  return "ClientKeyExchange";
        case FINISHED:             return "Finished";
        case KEY_UPDATE:           return "KeyUpdate";
        default:                   return "Unknown";
    }
}

/* ==================== Parsed HS_Msg formatting ==================== */
static void DumpClientHelloExtensions(FILE *out, const ClientHelloExt *ext)
{
    const ExtensionFlag *f = &ext->flag;
    const ExtensionContent *c = &ext->content;

    (void)fprintf(out, "  Extensions:\n");

    if (f->haveSupportedVers && c->supportedVersionsCount > 0) {
        (void)fprintf(out, "    supported_versions:");
        for (uint8_t i = 0; i < c->supportedVersionsCount; i++) {
            (void)fprintf(out, " 0x%04x(%s)", c->supportedVersions[i], VersionStr(c->supportedVersions[i]));
        }
        (void)fprintf(out, "\n");
    }

    if (f->haveSupportedGroups && c->supportedGroupsSize > 0) {
        (void)fprintf(out, "    supported_groups (%u):", c->supportedGroupsSize);
        for (uint16_t i = 0; i < c->supportedGroupsSize; i++) {
            (void)fprintf(out, " 0x%04x(%s)", c->supportedGroups[i], NamedGroupName(c->supportedGroups[i]));
        }
        (void)fprintf(out, "\n");
    }

    if (f->haveSignatureAlgorithms && c->signatureAlgorithmsSize > 0) {
        (void)fprintf(out, "    signature_algorithms (%u):", c->signatureAlgorithmsSize);
        for (uint16_t i = 0; i < c->signatureAlgorithmsSize; i++) {
            (void)fprintf(out, " 0x%04x(%s)", c->signatureAlgorithms[i],
                SignatureAlgorithmName(c->signatureAlgorithms[i]));
        }
        (void)fprintf(out, "\n");
    }

    if (f->haveSignatureAlgorithmsCert && c->signatureAlgorithmsCertSize > 0) {
        (void)fprintf(out, "    signature_algorithms_cert (%u):", c->signatureAlgorithmsCertSize);
        for (uint16_t i = 0; i < c->signatureAlgorithmsCertSize; i++) {
            (void)fprintf(out, " 0x%04x(%s)", c->signatureAlgorithmsCert[i],
                SignatureAlgorithmName(c->signatureAlgorithmsCert[i]));
        }
        (void)fprintf(out, "\n");
    }

    if (f->havePointFormats) {
        (void)fprintf(out, "    ec_point_formats (%u): ", c->pointFormatsSize);
        DumpHexInline(out, c->pointFormats, c->pointFormatsSize, 16u);
        (void)fprintf(out, "\n");
    }

    if (f->haveKeyShare) {
        if (c->keyShare == NULL || LIST_IS_EMPTY(&(c->keyShare->head))) {
            (void)fprintf(out, "    key_share: (empty)\n");
        } else {
            (void)fprintf(out, "    key_share:\n");
            ListHead *node = NULL;
            ListHead *tmpNode = NULL;
            LIST_FOR_EACH_ITEM_SAFE(node, tmpNode, &(c->keyShare->head)) {
                KeyShare *ks = BSL_LIST_ENTRY(node, KeyShare, head);
                (void)fprintf(out, "      group=0x%04x(%s), key_size=%u\n",
                    ks->group, NamedGroupName(ks->group), ks->keyExchangeSize);
            }
        }
    }

    if (f->haveServerName && c->serverNameSize > 0) {
        uint32_t nameLen = c->serverNameSize - 1u;
        (void)fprintf(out, "    server_name (%u): ", nameLen);
        DumpEscapedText(out, c->serverName, nameLen);
        (void)fputc('\n', out);
    }

    if (f->haveAlpn && c->alpnListSize > 0) {
        (void)fprintf(out, "    alpn (%u bytes): ", c->alpnListSize);
        DumpAlpn(out, c->alpnList, c->alpnListSize);
        (void)fprintf(out, "\n");
    }

    if (f->haveExtendedMasterSecret) {
        (void)fprintf(out, "    extended_master_secret\n");
    }
    if (f->haveSecRenego) {
        (void)fprintf(out, "    renegotiation_info (%u bytes)\n", c->secRenegoInfoSize);
    }
    if (f->haveTicket) {
        (void)fprintf(out, "    session_ticket (%u bytes)\n", c->ticketSize);
    }
    if (f->haveEncryptThenMac) {
        (void)fprintf(out, "    encrypt_then_mac\n");
    }
    if (f->haveRecordSizeLimit) {
        (void)fprintf(out, "    record_size_limit: %u\n", c->recordSizeLimit);
    }
    if (f->haveCookie && c->cookieLen > 0) {
        (void)fprintf(out, "    cookie (%u bytes)\n", c->cookieLen);
    }
    if (f->haveEarlyData) {
        (void)fprintf(out, "    early_data\n");
    }
    if (f->havePskExMode && c->keModesSize > 0) {
        (void)fprintf(out, "    psk_key_exchange_modes (%u):", c->keModesSize);
        for (uint8_t i = 0; i < c->keModesSize; i++) {
            (void)fprintf(out, " %u(%s)", c->keModes[i], PskKeModeName(c->keModes[i]));
        }
        (void)fprintf(out, "\n");
    }
    if (f->havePreShareKey) {
        (void)fprintf(out, "    pre_shared_key: present\n");
    }
    if (f->havePostHsAuth) {
        (void)fprintf(out, "    post_handshake_auth\n");
    }
    if (f->haveCA) {
        (void)fprintf(out, "    certificate_authorities: present\n");
    }
#ifdef HITLS_TLS_MTC
    if (f->haveTrustAnchors) {
        (void)fprintf(out, "    trust_anchors (type=0x%04x)\n", HS_EX_TYPE_TRUST_ANCHORS);
    }
#endif
}

static void DumpClientHello(FILE *out, const ClientHelloMsg *msg)
{
    (void)fprintf(out, "  Version: 0x%04x (%s)\n", msg->version, VersionStr(msg->version));

    (void)fprintf(out, "  Random: ");
    DumpHexInline(out, msg->randomValue, HS_RANDOM_SIZE, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");

    (void)fprintf(out, "  Session ID (%u bytes): ", msg->sessionIdSize);
    DumpHexInline(out, msg->sessionId, msg->sessionIdSize, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");

    if (msg->cookieLen > 0) {
        (void)fprintf(out, "  Cookie (%u bytes): ", msg->cookieLen);
        DumpHexInline(out, msg->cookie, msg->cookieLen, 16u);
        (void)fprintf(out, "\n");
    }

    (void)fprintf(out, "  Cipher Suites (%u):", msg->cipherSuitesSize);
    for (uint16_t i = 0; i < msg->cipherSuitesSize; i++) {
        (void)fprintf(out, " 0x%04x(%s)", msg->cipherSuites[i], CipherSuiteName(msg->cipherSuites[i]));
    }
    (void)fprintf(out, "\n");

    (void)fprintf(out, "  Compression Methods (%u): ", msg->compressionMethodsSize);
    DumpHexInline(out, msg->compressionMethods, msg->compressionMethodsSize, 16u);
    (void)fprintf(out, "\n");

    DumpClientHelloExtensions(out, &msg->extension);

    static const uint64_t detailedMask =
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_SERVER_NAME) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_SUPPORTED_GROUPS) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_POINT_FORMATS) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_SIGNATURE_ALGORITHMS) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_APP_LAYER_PROTOCOLS) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_ENCRYPT_THEN_MAC) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_EXTENDED_MASTER_SECRET) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_RECORD_SIZE_LIMIT) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_SESSION_TICKET) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_PRE_SHARED_KEY) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_EARLY_DATA) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_SUPPORTED_VERSIONS) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_COOKIE) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_PSK_KEY_EXCHANGE_MODES) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_CERTIFICATE_AUTHORITIES) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_POST_HS_AUTH) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_SIGNATURE_ALGORITHMS_CERT) | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_KEY_SHARE) |
        HS_EX_TYPE_MASK(HS_EX_TYPE_ID_RENEGOTIATION_INFO)
#ifdef HITLS_TLS_MTC
        | HS_EX_TYPE_MASK(HS_EX_TYPE_ID_TRUST_ANCHORS)
#endif
        ;
    uint64_t remaining = msg->extensionTypeMask & ~detailedMask;
    for (uint32_t i = 0; i < EXT_ID_MAP_SIZE && remaining != 0; i++) {
        if (remaining & HS_EX_TYPE_MASK(g_extIdMap[i].id)) {
            (void)fprintf(out, "    %s (type=0x%04x)\n", g_extIdMap[i].name, g_extIdMap[i].extType);
            remaining &= ~HS_EX_TYPE_MASK(g_extIdMap[i].id);
        }
    }
    if (msg->extensionTypeMask & HS_EX_TYPE_MASK(HS_EX_TYPE_ID_UNRECOGNIZED)) {
        uint8_t knownBits = 0;
        uint64_t tmp = msg->extensionTypeMask >> 1;
        while (tmp != 0) {
            knownBits += (uint8_t)(tmp & 1u);
            tmp >>= 1;
        }
        uint8_t unrecognized = (msg->extensionCount > knownBits) ? (uint8_t)(msg->extensionCount - knownBits) : 0;
        if (unrecognized > 0) {
            (void)fprintf(out, "    ... +%u unrecognized extension(s)\n", unrecognized);
        }
    }
}

static void DumpServerHello(FILE *out, const ServerHelloMsg *msg)
{
    (void)fprintf(out, "  Version: 0x%04x (%s)\n", msg->version, VersionStr(msg->version));

    (void)fprintf(out, "  Random: ");
    DumpHexInline(out, msg->randomValue, HS_RANDOM_SIZE, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");

    (void)fprintf(out, "  Session ID (%u bytes): ", msg->sessionIdSize);
    DumpHexInline(out, msg->sessionId, msg->sessionIdSize, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");

    (void)fprintf(out, "  Cipher Suite: 0x%04x(%s)\n", msg->cipherSuite, CipherSuiteName(msg->cipherSuite));

    (void)fprintf(out, "  Extensions:\n");
    if (msg->haveSupportedVersion) {
        (void)fprintf(out, "    supported_version: 0x%04x (%s)\n",
            msg->supportedVersion, VersionStr(msg->supportedVersion));
    }
    if (msg->haveKeyShare) {
        (void)fprintf(out, "    key_share: group=0x%04x(%s), key_size=%u\n",
            msg->keyShare.group, NamedGroupName(msg->keyShare.group), msg->keyShare.keyExchangeSize);
    }
    if (msg->haveSelectedIdentity) {
        (void)fprintf(out, "    pre_shared_key: selected_identity=%u\n", msg->selectedIdentity);
    }
    if (msg->haveSelectedAlpn && msg->alpnSelectedSize > 1) {
        (void)fprintf(out, "    alpn: ");
        DumpSelectedAlpn(out, msg->alpnSelected, msg->alpnSelectedSize);
        (void)fprintf(out, "\n");
    }
    if (msg->havePointFormats) {
        (void)fprintf(out, "    ec_point_formats (%u): ", msg->pointFormatsSize);
        DumpHexInline(out, msg->pointFormats, msg->pointFormatsSize, 16u);
        (void)fprintf(out, "\n");
    }
    if (msg->haveExtendedMasterSecret) {
        (void)fprintf(out, "    extended_master_secret\n");
    }
    if (msg->haveSecRenego) {
        (void)fprintf(out, "    renegotiation_info (%u bytes)\n", msg->secRenegoInfoSize);
    }
    if (msg->haveTicket) {
        (void)fprintf(out, "    session_ticket\n");
    }
    if (msg->haveEncryptThenMac) {
        (void)fprintf(out, "    encrypt_then_mac\n");
    }
    if (msg->haveServerName) {
        (void)fprintf(out, "    server_name\n");
    }
    if (msg->haveRecordSizeLimit) {
        (void)fprintf(out, "    record_size_limit: %u\n", msg->recordSizeLimit);
    }
    if (msg->haveCookie && msg->cookieLen > 0) {
        (void)fprintf(out, "    cookie (%u bytes)\n", msg->cookieLen);
    }
}

static void DumpCertificate(FILE *out, const CertificateMsg *msg)
{
    (void)fprintf(out, "  Certificate count: %u\n", msg->certCount);
    if (msg->certificateReqCtxSize > 0) {
        (void)fprintf(out, "  Certificate request context (%u bytes): ", msg->certificateReqCtxSize);
        DumpHexInline(out, msg->certificateReqCtx, msg->certificateReqCtxSize, 16u);
        (void)fprintf(out, "\n");
    }
}

static void DumpCertificateRequest(FILE *out, const CertificateRequestMsg *msg)
{
    if (msg->certTypesSize > 0) {
        (void)fprintf(out, "  Certificate types (%u): ", msg->certTypesSize);
        DumpHexInline(out, msg->certTypes, msg->certTypesSize, 16u);
        (void)fprintf(out, "\n");
    }

    if (msg->haveSignatureAndHashAlgo && msg->signatureAlgorithmsSize > 0) {
        (void)fprintf(out, "  Signature algorithms (%u):", msg->signatureAlgorithmsSize);
        for (uint16_t i = 0; i < msg->signatureAlgorithmsSize; i++) {
            (void)fprintf(out, " 0x%04x(%s)", msg->signatureAlgorithms[i],
                SignatureAlgorithmName(msg->signatureAlgorithms[i]));
        }
        (void)fprintf(out, "\n");
    }

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    if (msg->haveSignatureAndHashAlgoCert && msg->signatureAlgorithmsCertSize > 0) {
        (void)fprintf(out, "  Signature algorithms cert (%u):", msg->signatureAlgorithmsCertSize);
        for (uint16_t i = 0; i < msg->signatureAlgorithmsCertSize; i++) {
            (void)fprintf(out, " 0x%04x(%s)", msg->signatureAlgorithmsCert[i],
                SignatureAlgorithmName(msg->signatureAlgorithmsCert[i]));
        }
        (void)fprintf(out, "\n");
    }
    if (msg->certificateReqCtxSize > 0) {
        (void)fprintf(out, "  Request context (%u bytes)\n", msg->certificateReqCtxSize);
    }
#endif
}

static void DumpCertificateVerify(FILE *out, const CertificateVerifyMsg *msg)
{
    (void)fprintf(out, "  Signature algorithm: 0x%04x(%s)\n",
        msg->signHashAlg, SignatureAlgorithmName(msg->signHashAlg));
    (void)fprintf(out, "  Signature (%u bytes): ", msg->signSize);
    DumpHexInline(out, msg->sign, msg->signSize, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
}

static void DumpServerKeyExchange(FILE *out, const ServerKeyExchangeMsg *msg)
{
    (void)fprintf(out, "  Key exchange algorithm: %d\n", msg->keyExType);
    if (msg->hintSize > 0) {
        (void)fprintf(out, "  PSK identity hint (%u bytes): ", msg->hintSize);
        DumpHexInline(out, msg->pskIdentityHint, msg->hintSize, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
    }

    if (msg->keyExType == HITLS_KEY_EXCH_DHE || msg->keyExType == HITLS_KEY_EXCH_DH ||
        msg->keyExType == HITLS_KEY_EXCH_DHE_PSK) {
        const ServerDh *dh = &msg->keyEx.dh;
        (void)fprintf(out, "  DH p (%u bytes): ", dh->plen);
        DumpHexInline(out, dh->p, dh->plen, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
        (void)fprintf(out, "  DH g (%u bytes): ", dh->glen);
        DumpHexInline(out, dh->g, dh->glen, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
        (void)fprintf(out, "  DH public key (%u bytes): ", dh->pubKeyLen);
        DumpHexInline(out, dh->pubkey, dh->pubKeyLen, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
        (void)fprintf(out, "  Signature algorithm: 0x%04x(%s)\n",
            dh->signAlgorithm, SignatureAlgorithmName(dh->signAlgorithm));
        (void)fprintf(out, "  Signature (%u bytes): ", dh->signSize);
        DumpHexInline(out, dh->signData, dh->signSize, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
    } else {
        const ServerEcdh *ecdh = &msg->keyEx.ecdh;
        (void)fprintf(out, "  ECDH public key (%u bytes): ", ecdh->pubKeySize);
        DumpHexInline(out, ecdh->pubKey, ecdh->pubKeySize, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
        (void)fprintf(out, "  Signature algorithm: 0x%04x(%s)\n",
            ecdh->signAlgorithm, SignatureAlgorithmName(ecdh->signAlgorithm));
        (void)fprintf(out, "  Signature (%u bytes): ", ecdh->signSize);
        DumpHexInline(out, ecdh->signData, ecdh->signSize, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
    }
}

static void DumpClientKeyExchange(FILE *out, const ClientKeyExchangeMsg *msg)
{
    if (msg->pskIdentitySize > 0) {
        (void)fprintf(out, "  PSK identity (%u bytes): ", msg->pskIdentitySize);
        DumpHexInline(out, msg->pskIdentity, msg->pskIdentitySize, DUMP_INLINE_MAX);
        (void)fprintf(out, "\n");
    }
    (void)fprintf(out, "  Key exchange data (%u bytes): ", msg->dataSize);
    DumpHexInline(out, msg->data, msg->dataSize, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
}

static void DumpEncryptedExtensions(FILE *out, const EncryptedExtensions *msg)
{
    (void)fprintf(out, "  Extensions:\n");
    if (msg->haveSupportedGroups && msg->supportedGroupsSize > 0) {
        (void)fprintf(out, "    supported_groups (%u):", msg->supportedGroupsSize);
        for (uint16_t i = 0; i < msg->supportedGroupsSize; i++) {
            (void)fprintf(out, " 0x%04x(%s)", msg->supportedGroups[i], NamedGroupName(msg->supportedGroups[i]));
        }
        (void)fprintf(out, "\n");
    }
    if (msg->haveSelectedAlpn && msg->alpnSelectedSize > 1) {
        (void)fprintf(out, "    alpn: ");
        DumpSelectedAlpn(out, msg->alpnSelected, msg->alpnSelectedSize);
        (void)fprintf(out, "\n");
    }
    if (msg->haveServerName) {
        (void)fprintf(out, "    server_name\n");
    }
    if (msg->haveEarlyData) {
        (void)fprintf(out, "    early_data\n");
    }
    if (msg->haveRecordSizeLimit) {
        (void)fprintf(out, "    record_size_limit: %u\n", msg->recordSizeLimit);
    }
#ifdef HITLS_TLS_MTC
    if (msg->haveTrustAnchors) {
        (void)fprintf(out, "    trust_anchors (%u bytes): ", msg->trustAnchorIdsLen);
        DumpHexInline(out, msg->trustAnchorIds, msg->trustAnchorIdsLen, 64u);
        (void)fprintf(out, "\n");
    }
#endif
}

static void DumpFinished(FILE *out, const FinishedMsg *msg)
{
    (void)fprintf(out, "  Verify data (%u bytes): ", msg->verifyDataSize);
    DumpHexInline(out, msg->verifyData, msg->verifyDataSize, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
}

static void DumpNewSessionTicket(FILE *out, const NewSessionTicketMsg *msg)
{
    (void)fprintf(out, "  Ticket lifetime: %u seconds\n", msg->ticketLifetimeHint);
    if (msg->ticketAgeAdd != 0) {
        (void)fprintf(out, "  Ticket age add: 0x%08x\n", msg->ticketAgeAdd);
    }
    if (msg->ticketNonceSize > 0) {
        (void)fprintf(out, "  Ticket nonce (%u bytes): ", msg->ticketNonceSize);
        DumpHexInline(out, msg->ticketNonce, msg->ticketNonceSize, 16u);
        (void)fprintf(out, "\n");
    }
    (void)fprintf(out, "  Ticket (%u bytes): ", msg->ticketSize);
    DumpHexInline(out, msg->ticket, msg->ticketSize, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
}

static void DumpKeyUpdate(FILE *out, const KeyUpdateMsg *msg)
{
    const char *reqStr = (msg->requestUpdate == 0) ? "update_not_requested" : "update_requested";
    (void)fprintf(out, "  Request update: %u (%s)\n", msg->requestUpdate, reqStr);
}

static void DumpHelloVerifyRequest(FILE *out, const HelloVerifyRequestMsg *msg)
{
    (void)fprintf(out, "  Version: 0x%04x (%s)\n", msg->version, VersionStr(msg->version));
    (void)fprintf(out, "  Cookie (%u bytes): ", msg->cookieLen);
    DumpHexInline(out, msg->cookie, msg->cookieLen, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
}

static void HS_DumpRecvMsgToStream(FILE *out, const HS_Msg *msg)
{
    if (msg == NULL) {
        return;
    }
    FILE *stream = (out != NULL) ? out : stderr;

    (void)fprintf(stream, "\n===== [RECV] %s (length=%u) =====\n", MsgTypeName(msg->type), msg->length);

    switch (msg->type) {
        case CLIENT_HELLO:
            DumpClientHello(stream, &msg->body.clientHello);
            break;
        case SERVER_HELLO:
            DumpServerHello(stream, &msg->body.serverHello);
            break;
        case CERTIFICATE:
            DumpCertificate(stream, &msg->body.certificate);
            break;
        case CERTIFICATE_REQUEST:
            DumpCertificateRequest(stream, &msg->body.certificateReq);
            break;
        case CERTIFICATE_VERIFY:
            DumpCertificateVerify(stream, &msg->body.certificateVerify);
            break;
        case SERVER_KEY_EXCHANGE:
            DumpServerKeyExchange(stream, &msg->body.serverKeyExchange);
            break;
        case CLIENT_KEY_EXCHANGE:
            DumpClientKeyExchange(stream, &msg->body.clientKeyExchange);
            break;
        case ENCRYPTED_EXTENSIONS:
            DumpEncryptedExtensions(stream, &msg->body.encryptedExtensions);
            break;
        case FINISHED:
            DumpFinished(stream, &msg->body.finished);
            break;
        case NEW_SESSION_TICKET:
            DumpNewSessionTicket(stream, &msg->body.newSessionTicket);
            break;
        case KEY_UPDATE:
            DumpKeyUpdate(stream, &msg->body.keyUpdate);
            break;
        case HELLO_VERIFY_REQUEST:
            DumpHelloVerifyRequest(stream, &msg->body.helloVerifyReq);
            break;
        case HELLO_REQUEST:
        case SERVER_HELLO_DONE:
            (void)fprintf(stream, "  (no body)\n");
            break;
        default:
            (void)fprintf(stream, "  (unknown type %u)\n", msg->type);
            break;
    }

    (void)fprintf(stream, "========================================\n\n");
    (void)fflush(stream);
}

HS_MSG_DUMP_LOCAL void HS_DumpRecvMsg(const HS_Msg *msg)
{
    HS_DumpRecvMsgToStream(stderr, msg);
}

static void HS_DumpSendRawToStream(FILE *out, HS_MsgType type, const uint8_t *data, uint32_t len)
{
    if (data == NULL || len == 0) {
        return;
    }
    FILE *stream = (out != NULL) ? out : stderr;

    uint32_t payloadLen = 0;
    if (len >= HS_MSG_HEADER_SIZE) {
        payloadLen = BSL_ByteToUint24(&data[1]);
    }
    (void)fprintf(stream, "\n===== [SEND] %s (type=0x%02x, payload=%u, wire=%u) =====\n",
        MsgTypeName(type), (unsigned)type, payloadLen, len);
    DumpHexLine(stream, data, len, "    ");
    (void)fprintf(stream, "========================================\n\n");
    (void)fflush(stream);
}

HS_MSG_DUMP_LOCAL void HS_DumpSendRaw(HS_MsgType type, const uint8_t *data, uint32_t len)
{
    HS_DumpSendRawToStream(stderr, type, data, len);
}

/* ==================== Raw wire message formatting (HITLS_MsgCb) ==================== */
static void DumpRawExtList(FILE *out, const uint8_t *exts, uint32_t extsLen, HS_MsgType ownerType)
{
    (void)fprintf(out, "  Extensions:\n");
    uint32_t off = 0;
    while (off + 4u <= extsLen) {
        uint16_t extType = BSL_ByteToUint16(&exts[off]);
        uint16_t extLen = BSL_ByteToUint16(&exts[off + 2u]);
        off += 4u;
        if (extLen > extsLen - off) {
            (void)fprintf(out, "    [truncated extension 0x%04x len=%u remain=%u]\n",
                extType, extLen, extsLen - off);
            return;
        }
        const uint8_t *val = &exts[off];
        off += extLen;

        if (extType == HS_EX_TYPE_SUPPORTED_VERSIONS) {
            if (ownerType == CLIENT_HELLO && extLen >= 1u && (uint32_t)val[0] + 1u == extLen && (val[0] % 2u) == 0) {
                (void)fprintf(out, "    supported_versions:");
                for (uint32_t i = 1u; i + 2u <= extLen; i += 2u) {
                    uint16_t v = BSL_ByteToUint16(&val[i]);
                    (void)fprintf(out, " 0x%04x(%s)", v, VersionStr(v));
                }
                (void)fprintf(out, "\n");
            } else if (extLen == 2u) {
                uint16_t v = BSL_ByteToUint16(val);
                (void)fprintf(out, "    supported_version: 0x%04x (%s)\n", v, VersionStr(v));
            } else {
                (void)fprintf(out, "    supported_versions (%u bytes)\n", extLen);
            }
        } else if (extType == HS_EX_TYPE_SUPPORTED_GROUPS && extLen >= 2u &&
                   (uint32_t)BSL_ByteToUint16(val) + 2u == extLen && ((extLen - 2u) % 2u) == 0) {
            uint32_t count = (extLen - 2u) / 2u;
            (void)fprintf(out, "    supported_groups (%u):", count);
            for (uint32_t i = 2u; i + 2u <= extLen; i += 2u) {
                uint16_t g = BSL_ByteToUint16(&val[i]);
                (void)fprintf(out, " 0x%04x(%s)", g, NamedGroupName(g));
            }
            (void)fprintf(out, "\n");
        } else if ((extType == HS_EX_TYPE_SIGNATURE_ALGORITHMS || extType == HS_EX_TYPE_SIGNATURE_ALGORITHMS_CERT) &&
                   extLen >= 2u && (uint32_t)BSL_ByteToUint16(val) + 2u == extLen && ((extLen - 2u) % 2u) == 0) {
            uint32_t count = (extLen - 2u) / 2u;
            const char *label = (extType == HS_EX_TYPE_SIGNATURE_ALGORITHMS) ?
                "signature_algorithms" : "signature_algorithms_cert";
            (void)fprintf(out, "    %s (%u):", label, count);
            for (uint32_t i = 2u; i + 2u <= extLen; i += 2u) {
                uint16_t a = BSL_ByteToUint16(&val[i]);
                (void)fprintf(out, " 0x%04x(%s)", a, SignatureAlgorithmName(a));
            }
            (void)fprintf(out, "\n");
        } else if (extType == HS_EX_TYPE_KEY_SHARE) {
            if (ownerType == CLIENT_HELLO && extLen >= 2u) {
                uint32_t listLen = BSL_ByteToUint16(val);
                if (listLen == 0) {
                    (void)fprintf(out, "    key_share: (empty)\n");
                } else if (2u + listLen <= extLen) {
                    (void)fprintf(out, "    key_share:\n");
                    uint32_t ksOff = 2u;
                    while (ksOff + 4u <= 2u + listLen) {
                        uint16_t g = BSL_ByteToUint16(&val[ksOff]);
                        uint16_t kLen = BSL_ByteToUint16(&val[ksOff + 2u]);
                        ksOff += 4u;
                        if (kLen > 2u + listLen - ksOff) {
                            break;
                        }
                        (void)fprintf(out, "      group=0x%04x(%s), key_size=%u\n", g, NamedGroupName(g), kLen);
                        ksOff += kLen;
                    }
                } else {
                    (void)fprintf(out, "    key_share (%u bytes)\n", extLen);
                }
            } else if (ownerType == SERVER_HELLO && extLen >= 4u) {
                uint16_t g = BSL_ByteToUint16(val);
                uint16_t kLen = BSL_ByteToUint16(&val[2]);
                (void)fprintf(out, "    key_share: group=0x%04x(%s), key_size=%u\n", g, NamedGroupName(g), kLen);
            } else if (ownerType == SERVER_HELLO && extLen == 2u) {
                uint16_t g = BSL_ByteToUint16(val);
                (void)fprintf(out, "    key_share (HRR): group=0x%04x(%s)\n", g, NamedGroupName(g));
            } else {
                (void)fprintf(out, "    key_share (%u bytes)\n", extLen);
            }
        } else if (extType == HS_EX_TYPE_SERVER_NAME) {
            if (ownerType == CLIENT_HELLO && extLen >= 5u) {
                uint32_t listLen = BSL_ByteToUint16(val);
                if (2u + listLen <= extLen && listLen >= 3u) {
                    uint16_t nameLen = BSL_ByteToUint16(&val[3]);
                    if (5u + nameLen <= 2u + listLen) {
                        (void)fprintf(out, "    server_name (%u): ", nameLen);
                        DumpEscapedText(out, &val[5], nameLen);
                        (void)fprintf(out, "\n");
                        continue;
                    }
                }
            }
            (void)fprintf(out, "    server_name (%u bytes)\n", extLen);
        } else if (extType == HS_EX_TYPE_APP_LAYER_PROTOCOLS && extLen >= 2u &&
                   (uint32_t)BSL_ByteToUint16(val) + 2u == extLen) {
            uint16_t listLen = BSL_ByteToUint16(val);
            if (ownerType == CLIENT_HELLO) {
                (void)fprintf(out, "    alpn (%u bytes): ", listLen);
                DumpAlpn(out, &val[2], listLen);
                (void)fprintf(out, "\n");
            } else {
                (void)fprintf(out, "    alpn: ");
                DumpSelectedAlpn(out, &val[2], listLen);
                (void)fprintf(out, "\n");
            }
        } else if (extType == HS_EX_TYPE_PSK_KEY_EXCHANGE_MODES && extLen >= 1u && (uint32_t)val[0] + 1u == extLen) {
            (void)fprintf(out, "    psk_key_exchange_modes (%u):", val[0]);
            for (uint32_t i = 1u; i < extLen; i++) {
                (void)fprintf(out, " %u(%s)", val[i], PskKeModeName(val[i]));
            }
            (void)fprintf(out, "\n");
        } else if (extType == HS_EX_TYPE_RECORD_SIZE_LIMIT && extLen == 2u) {
            (void)fprintf(out, "    record_size_limit: %u\n", BSL_ByteToUint16(val));
        } else if (extType == HS_EX_TYPE_PRE_SHARED_KEY && ownerType == SERVER_HELLO && extLen == 2u) {
            (void)fprintf(out, "    pre_shared_key: selected_identity=%u\n", BSL_ByteToUint16(val));
        }
#ifdef HITLS_TLS_MTC
        else if (extType == HS_EX_TYPE_TRUST_ANCHORS) {
            (void)fprintf(out, "    trust_anchors (type=0x%04x, %u bytes): ", HS_EX_TYPE_TRUST_ANCHORS, extLen);
            DumpHexInline(out, val, extLen, 64u);
            (void)fprintf(out, "\n");
        }
#endif
        else {
            const char *name = ExtTypeName(extType);
            if (name != NULL) {
                (void)fprintf(out, "    %s (type=0x%04x, %u bytes)\n", name, extType, extLen);
            } else {
                (void)fprintf(out, "    extension (type=0x%04x, %u bytes)\n", extType, extLen);
            }
        }
    }
    if (off != extsLen) {
        (void)fprintf(out, "    [trailing %u byte(s) in extensions]\n", extsLen - off);
    }
}

static void DumpRawClientHello(FILE *out, bool isDtls, const uint8_t *body, uint32_t bodyLen)
{
    uint32_t off = 0;
    if (bodyLen < 2u + HS_RANDOM_SIZE + 1u) {
        (void)fprintf(out, "  (truncated ClientHello, %u bytes)\n", bodyLen);
        return;
    }
    uint16_t ver = BSL_ByteToUint16(&body[off]);
    off += 2u;
    (void)fprintf(out, "  Version: 0x%04x (%s)\n", ver, VersionStr(ver));

    (void)fprintf(out, "  Random: ");
    DumpHexInline(out, &body[off], HS_RANDOM_SIZE, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
    off += HS_RANDOM_SIZE;

    uint8_t sidLen = body[off++];
    if (sidLen > bodyLen - off) {
        (void)fprintf(out, "  (truncated session_id)\n");
        return;
    }
    (void)fprintf(out, "  Session ID (%u bytes): ", sidLen);
    DumpHexInline(out, &body[off], sidLen, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
    off += sidLen;

    if (isDtls) {
        if (off >= bodyLen) {
            (void)fprintf(out, "  (truncated DTLS cookie)\n");
            return;
        }
        uint8_t cookieLen = body[off++];
        if (cookieLen > bodyLen - off) {
            (void)fprintf(out, "  (truncated DTLS cookie)\n");
            return;
        }
        if (cookieLen > 0) {
            (void)fprintf(out, "  Cookie (%u bytes): ", cookieLen);
            DumpHexInline(out, &body[off], cookieLen, 16u);
            (void)fprintf(out, "\n");
        }
        off += cookieLen;
    }

    if (bodyLen - off < 2u) {
        (void)fprintf(out, "  (truncated cipher_suites)\n");
        return;
    }
    uint16_t csBytes = BSL_ByteToUint16(&body[off]);
    off += 2u;
    if (csBytes > bodyLen - off || (csBytes % 2u) != 0) {
        (void)fprintf(out, "  (truncated cipher_suites)\n");
        return;
    }
    (void)fprintf(out, "  Cipher Suites (%u):", csBytes / 2u);
    for (uint32_t i = 0; i < csBytes; i += 2u) {
        uint16_t cs = BSL_ByteToUint16(&body[off + i]);
        (void)fprintf(out, " 0x%04x(%s)", cs, CipherSuiteName(cs));
    }
    (void)fprintf(out, "\n");
    off += csBytes;

    if (off >= bodyLen) {
        (void)fprintf(out, "  (truncated compression_methods)\n");
        return;
    }
    uint8_t compLen = body[off++];
    if (compLen > bodyLen - off) {
        (void)fprintf(out, "  (truncated compression_methods)\n");
        return;
    }
    (void)fprintf(out, "  Compression Methods (%u): ", compLen);
    DumpHexInline(out, &body[off], compLen, 16u);
    (void)fprintf(out, "\n");
    off += compLen;

    if (bodyLen - off >= 2u) {
        uint16_t extLen = BSL_ByteToUint16(&body[off]);
        off += 2u;
        if (extLen <= bodyLen - off) {
            DumpRawExtList(out, &body[off], extLen, CLIENT_HELLO);
        } else {
            (void)fprintf(out, "  (truncated extensions: need=%u remain=%u)\n", extLen, bodyLen - off);
        }
    }
}

static void DumpRawServerHello(FILE *out, const uint8_t *body, uint32_t bodyLen)
{
    uint32_t off = 0;
    if (bodyLen < 2u + HS_RANDOM_SIZE + 1u) {
        (void)fprintf(out, "  (truncated ServerHello, %u bytes)\n", bodyLen);
        return;
    }
    uint16_t ver = BSL_ByteToUint16(&body[off]);
    off += 2u;
    (void)fprintf(out, "  Version: 0x%04x (%s)\n", ver, VersionStr(ver));

    (void)fprintf(out, "  Random: ");
    DumpHexInline(out, &body[off], HS_RANDOM_SIZE, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
    off += HS_RANDOM_SIZE;

    uint8_t sidLen = body[off++];
    if (sidLen > bodyLen - off || bodyLen - off - sidLen < 3u) {
        (void)fprintf(out, "  (truncated ServerHello)\n");
        return;
    }
    (void)fprintf(out, "  Session ID (%u bytes): ", sidLen);
    DumpHexInline(out, &body[off], sidLen, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
    off += sidLen;

    uint16_t suite = BSL_ByteToUint16(&body[off]);
    off += 2u;
    (void)fprintf(out, "  Cipher Suite: 0x%04x(%s)\n", suite, CipherSuiteName(suite));
    off += 1u; /* compression_method */

    if (bodyLen - off >= 2u) {
        uint16_t extLen = BSL_ByteToUint16(&body[off]);
        off += 2u;
        if (extLen <= bodyLen - off) {
            DumpRawExtList(out, &body[off], extLen, SERVER_HELLO);
        } else {
            (void)fprintf(out, "  (truncated extensions: need=%u remain=%u)\n", extLen, bodyLen - off);
        }
    }
}

static void DumpRawCertificate(FILE *out, uint32_t tlsVersion, const uint8_t *body, uint32_t bodyLen)
{
    uint32_t off = 0;
    bool isTls13 = IS_TLS13_FAMILY_VERSION(tlsVersion);
    if (isTls13) {
        if (bodyLen < 1u) {
            (void)fprintf(out, "  (truncated Certificate)\n");
            return;
        }
        uint8_t ctxLen = body[off++];
        if (ctxLen > bodyLen - off) {
            (void)fprintf(out, "  (truncated request_context)\n");
            return;
        }
        if (ctxLen > 0) {
            (void)fprintf(out, "  Certificate request context (%u bytes): ", ctxLen);
            DumpHexInline(out, &body[off], ctxLen, 16u);
            (void)fprintf(out, "\n");
        }
        off += ctxLen;
    }
    if (bodyLen - off < 3u) {
        (void)fprintf(out, "  (truncated certificate_list)\n");
        return;
    }
    uint32_t listLen = BSL_ByteToUint24(&body[off]);
    off += 3u;
    if (listLen > bodyLen - off) {
        (void)fprintf(out, "  (truncated certificate_list: need=%u remain=%u)\n", listLen, bodyLen - off);
        return;
    }
    uint32_t end = off + listLen;
    uint32_t count = 0;
    while (off + 3u <= end) {
        uint32_t certLen = BSL_ByteToUint24(&body[off]);
        off += 3u;
        if (certLen > end - off) {
            break;
        }
        off += certLen;
        if (isTls13) {
            if (end - off < 2u) {
                break;
            }
            uint16_t extLen = BSL_ByteToUint16(&body[off]);
            off += 2u;
            if (extLen > end - off) {
                break;
            }
            off += extLen;
        }
        count++;
    }
    (void)fprintf(out, "  Certificate count: %u (list=%u bytes)\n", count, listLen);
}

static void DumpRawNewSessionTicket(FILE *out, uint32_t tlsVersion, const uint8_t *body, uint32_t bodyLen)
{
    if (bodyLen < 4u) {
        (void)fprintf(out, "  (truncated NewSessionTicket)\n");
        return;
    }
    uint32_t off = 0;
    uint32_t lifetime = BSL_ByteToUint32(&body[off]);
    off += 4u;
    (void)fprintf(out, "  Ticket lifetime: %u seconds\n", lifetime);
    if (IS_TLS13_FAMILY_VERSION(tlsVersion)) {
        if (bodyLen - off < 5u) {
            (void)fprintf(out, "  (truncated TLS 1.3 NewSessionTicket)\n");
            return;
        }
        uint32_t ageAdd = BSL_ByteToUint32(&body[off]);
        off += 4u;
        (void)fprintf(out, "  Ticket age add: 0x%08x\n", ageAdd);
        uint8_t nonceLen = body[off++];
        if (nonceLen > bodyLen - off) {
            (void)fprintf(out, "  (truncated ticket_nonce)\n");
            return;
        }
        if (nonceLen > 0) {
            (void)fprintf(out, "  Ticket nonce (%u bytes): ", nonceLen);
            DumpHexInline(out, &body[off], nonceLen, 16u);
            (void)fprintf(out, "\n");
        }
        off += nonceLen;
    }
    if (bodyLen - off < 2u) {
        (void)fprintf(out, "  (truncated ticket)\n");
        return;
    }
    uint16_t ticketLen = BSL_ByteToUint16(&body[off]);
    off += 2u;
    if (ticketLen > bodyLen - off) {
        (void)fprintf(out, "  (truncated ticket)\n");
        return;
    }
    (void)fprintf(out, "  Ticket (%u bytes): ", ticketLen);
    DumpHexInline(out, &body[off], ticketLen, DUMP_INLINE_MAX);
    (void)fprintf(out, "\n");
}

static void DumpRecvRawHandshake(FILE *out, uint32_t tlsVersion, bool isDtls,
    const uint8_t *data, uint32_t len)
{
    uint32_t headerSize = isDtls ? DTLS_HS_MSG_HEADER_SIZE : HS_MSG_HEADER_SIZE;
    if (len < headerSize) {
        (void)fprintf(out, "\n===== [RECV] Truncated Handshake (wire=%u) =====\n", len);
        DumpHexLine(out, data, len, "    ");
        (void)fprintf(out, "========================================\n\n");
        (void)fflush(out);
        return;
    }

    HS_MsgType type = (HS_MsgType)data[0];
    uint32_t payloadLen = BSL_ByteToUint24(&data[1]);
    const uint8_t *body = &data[headerSize];
    uint32_t bodyLen = len - headerSize;

    (void)fprintf(out, "\n===== [RECV] %s (length=%u) =====\n", MsgTypeName(type), payloadLen);
    switch (type) {
        case CLIENT_HELLO:
            DumpRawClientHello(out, isDtls, body, bodyLen);
            break;
        case SERVER_HELLO:
            DumpRawServerHello(out, body, bodyLen);
            break;
        case ENCRYPTED_EXTENSIONS:
            if (bodyLen >= 2u && (uint32_t)BSL_ByteToUint16(body) + 2u <= bodyLen) {
                DumpRawExtList(out, &body[2], BSL_ByteToUint16(body), ENCRYPTED_EXTENSIONS);
            } else {
                (void)fprintf(out, "  (truncated EncryptedExtensions, %u bytes)\n", bodyLen);
            }
            break;
        case CERTIFICATE:
            DumpRawCertificate(out, tlsVersion, body, bodyLen);
            break;
        case CERTIFICATE_VERIFY: {
            bool hasSigAlg = (tlsVersion != HITLS_VERSION_TLCP_DTLCP11 &&
                tlsVersion != 0x0301u && tlsVersion != 0x0302u && tlsVersion != 0xfeffu);
            if (hasSigAlg) {
                if (bodyLen >= 4u) {
                    uint16_t alg = BSL_ByteToUint16(body);
                    uint16_t sigLen = BSL_ByteToUint16(&body[2]);
                    (void)fprintf(out, "  Signature algorithm: 0x%04x(%s)\n", alg, SignatureAlgorithmName(alg));
                    (void)fprintf(out, "  Signature (%u bytes): ", sigLen);
                    DumpHexInline(out, &body[4], (sigLen <= bodyLen - 4u) ? sigLen : (bodyLen - 4u), DUMP_INLINE_MAX);
                    (void)fprintf(out, "\n");
                } else {
                    (void)fprintf(out, "  (truncated CertificateVerify, %u bytes)\n", bodyLen);
                }
            } else if (bodyLen >= 2u) {
                uint16_t sigLen = BSL_ByteToUint16(body);
                (void)fprintf(out, "  Signature (%u bytes): ", sigLen);
                DumpHexInline(out, &body[2], (sigLen <= bodyLen - 2u) ? sigLen : (bodyLen - 2u), DUMP_INLINE_MAX);
                (void)fprintf(out, "\n");
            } else {
                (void)fprintf(out, "  (truncated CertificateVerify, %u bytes)\n", bodyLen);
            }
            break;
        }
        case FINISHED:
            (void)fprintf(out, "  Verify data (%u bytes): ", bodyLen);
            DumpHexInline(out, body, bodyLen, DUMP_INLINE_MAX);
            (void)fprintf(out, "\n");
            break;
        case NEW_SESSION_TICKET:
            DumpRawNewSessionTicket(out, tlsVersion, body, bodyLen);
            break;
        case KEY_UPDATE:
            if (bodyLen >= 1u) {
                const char *reqStr = (body[0] == 0) ? "update_not_requested" : "update_requested";
                (void)fprintf(out, "  Request update: %u (%s)\n", body[0], reqStr);
            } else {
                (void)fprintf(out, "  (truncated KeyUpdate)\n");
            }
            break;
        case HELLO_VERIFY_REQUEST:
            if (bodyLen >= 3u) {
                uint16_t ver = BSL_ByteToUint16(body);
                uint8_t cLen = body[2];
                (void)fprintf(out, "  Version: 0x%04x (%s)\n", ver, VersionStr(ver));
                (void)fprintf(out, "  Cookie (%u bytes): ", cLen);
                DumpHexInline(out, &body[3], (cLen <= bodyLen - 3u) ? cLen : (bodyLen - 3u), DUMP_INLINE_MAX);
                (void)fprintf(out, "\n");
            } else {
                (void)fprintf(out, "  (truncated HelloVerifyRequest)\n");
            }
            break;
        case HELLO_REQUEST:
        case SERVER_HELLO_DONE:
            (void)fprintf(out, "  (no body)\n");
            break;
        default:
            (void)fprintf(out, "  Body (%u bytes): ", bodyLen);
            DumpHexInline(out, body, bodyLen, DUMP_INLINE_MAX);
            (void)fprintf(out, "\n");
            break;
    }
    (void)fprintf(out, "========================================\n\n");
    (void)fflush(out);
}

void HITLS_HsMsgDumpCb(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
    const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
    if (contentType != REC_TYPE_HANDSHAKE || msg == NULL || msgLen == 0) {
        return;
    }
    FILE *out = (arg != NULL) ? (FILE *)arg : stderr;
    const uint8_t *raw = (const uint8_t *)msg;
    if (writePoint != 0) {
        HS_DumpSendRawToStream(out, (HS_MsgType)raw[0], raw, msgLen);
        return;
    }
    uint32_t ver = (uint32_t)tlsVersion;
    bool isDtls = (ver == HITLS_VERSION_DTLS12 || ver == HITLS_VERSION_DTLS13 || ver == 0xfeffu ||
        (ctx != NULL && IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)));
    DumpRecvRawHandshake(out, ver, isDtls, raw, msgLen);
}

#endif /* HITLS_TLS_MSG_DUMP */
