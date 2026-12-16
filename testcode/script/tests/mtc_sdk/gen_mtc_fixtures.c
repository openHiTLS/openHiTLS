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

/* Public-API-only draft-09 MTC + X.509 test fixture generator for installed SDK tests. */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bsl_base64.h"
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "bsl_types.h"
#include "crypt_algid.h"
#include "crypt_eal_codecs.h"
#include "crypt_eal_init.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_errno.h"

#define MTC_MIN_SERIAL (UINT64_C(1) << 48)
#define MTC_MAX_SERIAL UINT64_MAX

typedef struct {
    uint8_t *data;
    uint32_t len;
    uint32_t cap;
} DerBuf;

static void PutU16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void PutU24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static void PutU48(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 40);
    p[1] = (uint8_t)(v >> 32);
    p[2] = (uint8_t)(v >> 24);
    p[3] = (uint8_t)(v >> 16);
    p[4] = (uint8_t)(v >> 8);
    p[5] = (uint8_t)v;
}

static void PutU64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)v;
}

static void DerFree(DerBuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool DerReserve(DerBuf *b, uint32_t extra)
{
    if (b->len + extra <= b->cap) {
        return true;
    }
    uint32_t newCap = (b->cap == 0u) ? 256u : b->cap * 2u;
    while (newCap < b->len + extra) {
        newCap *= 2u;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, newCap);
    if (p == NULL) {
        return false;
    }
    b->data = p;
    b->cap = newCap;
    return true;
}

static bool DerAppendRaw(DerBuf *b, const uint8_t *src, uint32_t len)
{
    if (!DerReserve(b, len)) {
        return false;
    }
    if (len > 0u) {
        memcpy(b->data + b->len, src, len);
        b->len += len;
    }
    return true;
}

static bool DerAppendTlv(DerBuf *b, uint8_t tag, const uint8_t *val, uint32_t len)
{
    uint8_t hdr[5];
    uint32_t hlen = 0;
    hdr[hlen++] = tag;
    if (len < 0x80u) {
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 0xFFu) {
        hdr[hlen++] = 0x81u;
        hdr[hlen++] = (uint8_t)len;
    } else {
        hdr[hlen++] = 0x82u;
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)len;
    }
    return DerAppendRaw(b, hdr, hlen) && DerAppendRaw(b, val, len);
}

static bool DerAppendU64Int(DerBuf *b, uint64_t val)
{
    uint8_t raw[8];
    PutU64(raw, val);
    uint32_t i = 0;
    while (i < 7u && raw[i] == 0u) {
        i++;
    }
    uint8_t enc[9];
    uint32_t off = 0;
    if ((raw[i] & 0x80u) != 0u) {
        enc[off++] = 0x00u;
    }
    memcpy(enc + off, raw + i, 8u - i);
    off += 8u - i;
    return DerAppendTlv(b, 0x02u, enc, off);
}

static bool ExtractFirstChildTlv(const uint8_t *seq, uint32_t seqLen, const uint8_t **childOut, uint32_t *childLenOut)
{
    if (seqLen < 4u || seq[0] != 0x30u) {
        return false;
    }
    uint32_t off = 2u;
    if ((seq[1] & 0x80u) != 0u) {
        off += (uint32_t)(seq[1] & 0x7Fu);
    }
    if (off + 2u > seqLen) {
        return false;
    }
    uint32_t hdr = 2u;
    uint32_t val = seq[off + 1u];
    if ((val & 0x80u) != 0u) {
        uint32_t n = val & 0x7Fu;
        if (n == 0u || n > 2u || off + 2u + n > seqLen) {
            return false;
        }
        val = 0;
        for (uint32_t i = 0; i < n; i++) {
            val = (val << 8) | seq[off + 2u + i];
        }
        hdr += n;
    }
    if (off + hdr + val > seqLen) {
        return false;
    }
    *childOut = seq + off;
    *childLenOut = hdr + val;
    return true;
}

static bool WriteFileBytes(const char *dir, const char *name, const uint8_t *data, uint32_t len)
{
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return false;
    }
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return false;
    }
    bool ok = (len == 0u) || (fwrite(data, 1, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}

static bool AppendPemBlock(DerBuf *out, const char *label, const uint8_t *der, uint32_t derLen)
{
    uint32_t b64Cap = ((derLen + 2u) / 3u) * 4u + 16u;
    char *b64 = (char *)malloc(b64Cap);
    if (b64 == NULL) {
        return false;
    }
    uint32_t b64Len = b64Cap;
    if (BSL_BASE64_Encode(der, derLen, b64, &b64Len) != BSL_SUCCESS) {
        free(b64);
        return false;
    }
    char hdr[128], ftr[128];
    int hn = snprintf(hdr, sizeof(hdr), "-----BEGIN %s-----\n", label);
    int fn = snprintf(ftr, sizeof(ftr), "-----END %s-----\n", label);
    bool ok = (hn > 0 && fn > 0) && DerAppendRaw(out, (const uint8_t *)hdr, (uint32_t)hn);
    for (uint32_t pos = 0; ok && pos < b64Len; pos += 64u) {
        uint32_t chunk = (b64Len - pos > 64u) ? 64u : (b64Len - pos);
        ok = DerAppendRaw(out, (const uint8_t *)(b64 + pos), chunk) && DerAppendRaw(out, (const uint8_t *)"\n", 1u);
    }
    if (ok) {
        ok = DerAppendRaw(out, (const uint8_t *)ftr, (uint32_t)fn);
    }
    free(b64);
    return ok;
}

static bool WritePrivateKeyPem(const char *dir, const char *name, CRYPT_EAL_PkeyCtx *key)
{
    BSL_Buffer pem = {0};
    if (CRYPT_EAL_EncodeBuffKey(key, NULL, BSL_FORMAT_PEM, CRYPT_PRIKEY_PKCS8_UNENCRYPT, &pem) != CRYPT_SUCCESS) {
        return false;
    }
    bool ok = WriteFileBytes(dir, name, pem.data, pem.dataLen);
    BSL_SAL_ClearFree(pem.data, pem.dataLen);
    return ok;
}

static bool WrapX509Cert(const uint8_t *tbs, uint32_t tbsLen, const uint8_t *sigAlg, uint32_t sigAlgLen,
                         const uint8_t *sig, uint32_t sigLen, DerBuf *outCert)
{
    uint8_t zero = 0;
    DerBuf bitStr = {0}, body = {0};
    bool ok = DerAppendRaw(&bitStr, &zero, 1u) && DerAppendRaw(&bitStr, sig, sigLen) &&
              DerAppendRaw(&body, tbs, tbsLen) && DerAppendRaw(&body, sigAlg, sigAlgLen) &&
              DerAppendTlv(&body, 0x03u, bitStr.data, bitStr.len) && DerAppendTlv(outCert, 0x30u, body.data, body.len);
    DerFree(&bitStr);
    DerFree(&body);
    return ok;
}

static bool BuildTrustAnchorName(const uint8_t *id, uint32_t idLen, DerBuf *out)
{
    static const uint8_t rdnaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    DerBuf atv = {0}, rdn = {0}, set = {0};
    bool ok = DerAppendTlv(&atv, 0x06u, rdnaOid, sizeof(rdnaOid)) && DerAppendTlv(&atv, 0x0Du, id, idLen) &&
              DerAppendTlv(&rdn, 0x30u, atv.data, atv.len) && DerAppendTlv(&set, 0x31u, rdn.data, rdn.len) &&
              DerAppendTlv(out, 0x30u, set.data, set.len);
    DerFree(&atv);
    DerFree(&rdn);
    DerFree(&set);
    return ok;
}

static bool BuildX509Cert(CRYPT_EAL_PkeyCtx *signerKey, CRYPT_EAL_PkeyCtx *subKey, const uint8_t *issuerDn,
                          uint32_t issuerDnLen, const uint8_t *subjectDn, uint32_t subjectDnLen,
                          const uint8_t *extsBody, uint32_t extsBodyLen, uint64_t serial, DerBuf *outCert)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t ecdsaSha256Alg[] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
    static const uint8_t validityDer[] = {0x30, 0x1E, 0x17, 0x0D, '2', '0', '0',  '1',  '0', '1', '0',
                                          '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '4', '9', '1',
                                          '2',  '3',  '1',  '2',  '3', '5', '9',  '5',  '9', 'Z'};
    BSL_Buffer spki = {0};
    DerBuf extSeq = {0}, extWrap = {0}, body = {0}, tbs = {0};
    uint8_t sig[128];
    uint32_t sigLen = sizeof(sig);
    bool ok = (CRYPT_EAL_EncodeBuffKey(subKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki) == CRYPT_SUCCESS) &&
              DerAppendTlv(&extSeq, 0x30u, extsBody, extsBodyLen) &&
              DerAppendTlv(&extWrap, 0xA3u, extSeq.data, extSeq.len) && DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
              DerAppendU64Int(&body, serial) && DerAppendRaw(&body, ecdsaSha256Alg, sizeof(ecdsaSha256Alg)) &&
              DerAppendRaw(&body, issuerDn, issuerDnLen) && DerAppendRaw(&body, validityDer, sizeof(validityDer)) &&
              DerAppendRaw(&body, subjectDn, subjectDnLen) && DerAppendRaw(&body, spki.data, spki.dataLen) &&
              DerAppendRaw(&body, extWrap.data, extWrap.len) && DerAppendTlv(&tbs, 0x30u, body.data, body.len) &&
              (CRYPT_EAL_PkeySign(signerKey, CRYPT_MD_SHA256, tbs.data, tbs.len, sig, &sigLen) == CRYPT_SUCCESS) &&
              WrapX509Cert(tbs.data, tbs.len, ecdsaSha256Alg, sizeof(ecdsaSha256Alg), sig, sigLen, outCert);
    BSL_SAL_Free(spki.data);
    DerFree(&extSeq);
    DerFree(&extWrap);
    DerFree(&body);
    DerFree(&tbs);
    return ok;
}

static bool BuildMtcCaCert(const uint8_t *caId, uint32_t caIdLen, CRYPT_EAL_PkeyCtx *caKey, DerBuf *outCert)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t unsignedAlg[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24};
    static const uint8_t ed25519Alg[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    static const uint8_t mtcCaExtOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26};
    static const uint8_t critTrue[] = {0x01, 0x01, 0xFF};
    static const uint8_t validityDer[] = {0x30, 0x1E, 0x17, 0x0D, '2', '0', '0',  '1',  '0', '1', '0',
                                          '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '4', '9', '1',
                                          '2',  '3',  '1',  '2',  '3', '5', '9',  '5',  '9', 'Z'};
    static const uint8_t caBasicAndKu[] = {
        /* BasicConstraints cA=TRUE (critical) */
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
        /* KeyUsage keyCertSign (critical) */
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x04};
    BSL_Buffer spki = {0};
    DerBuf subject = {0}, caExtValBody = {0}, caExtVal = {0}, caExtOctet = {0}, caExtBody = {0};
    DerBuf extsBody = {0}, extSeq = {0}, extWrap = {0}, body = {0}, tbs = {0};
    bool ok = (CRYPT_EAL_EncodeBuffKey(caKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki) == CRYPT_SUCCESS) &&
              BuildTrustAnchorName(caId, caIdLen, &subject) &&
              DerAppendRaw(&caExtValBody, ed25519Alg, sizeof(ed25519Alg)) &&
              DerAppendU64Int(&caExtValBody, MTC_MIN_SERIAL) && DerAppendU64Int(&caExtValBody, MTC_MAX_SERIAL) &&
              DerAppendTlv(&caExtVal, 0x30u, caExtValBody.data, caExtValBody.len) &&
              DerAppendTlv(&caExtOctet, 0x04u, caExtVal.data, caExtVal.len) &&
              DerAppendTlv(&caExtBody, 0x06u, mtcCaExtOid, sizeof(mtcCaExtOid)) &&
              DerAppendRaw(&caExtBody, critTrue, sizeof(critTrue)) &&
              DerAppendRaw(&caExtBody, caExtOctet.data, caExtOctet.len) &&
              DerAppendRaw(&extsBody, caBasicAndKu, sizeof(caBasicAndKu)) &&
              DerAppendTlv(&extsBody, 0x30u, caExtBody.data, caExtBody.len) &&
              DerAppendTlv(&extSeq, 0x30u, extsBody.data, extsBody.len) &&
              DerAppendTlv(&extWrap, 0xA3u, extSeq.data, extSeq.len) && DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
              DerAppendU64Int(&body, 1u) && DerAppendRaw(&body, unsignedAlg, sizeof(unsignedAlg)) &&
              DerAppendRaw(&body, subject.data, subject.len) && DerAppendRaw(&body, validityDer, sizeof(validityDer)) &&
              DerAppendRaw(&body, subject.data, subject.len) && DerAppendRaw(&body, spki.data, spki.dataLen) &&
              DerAppendRaw(&body, extWrap.data, extWrap.len) && DerAppendTlv(&tbs, 0x30u, body.data, body.len) &&
              WrapX509Cert(tbs.data, tbs.len, unsignedAlg, sizeof(unsignedAlg), NULL, 0u, outCert);
    BSL_SAL_Free(spki.data);
    DerFree(&subject);
    DerFree(&caExtValBody);
    DerFree(&caExtVal);
    DerFree(&caExtOctet);
    DerFree(&caExtBody);
    DerFree(&extsBody);
    DerFree(&extSeq);
    DerFree(&extWrap);
    DerFree(&body);
    DerFree(&tbs);
    return ok;
}

static bool FormatRelOidName(const uint8_t *oid, uint32_t oidLen, char *out, uint32_t outCap, uint32_t *outLen)
{
    static const char prefix[] = "oid/1.3.6.1.4.1.";
    uint32_t pfxLen = (uint32_t)(sizeof(prefix) - 1u);
    if (pfxLen >= outCap) {
        return false;
    }
    memcpy(out, prefix, pfxLen);
    uint32_t pos = pfxLen;
    uint32_t i = 0;
    bool first = true;
    while (i < oidLen) {
        uint64_t v = 0;
        for (;;) {
            if (i >= oidLen) {
                return false;
            }
            uint8_t b = oid[i++];
            v = (v << 7) | (uint64_t)(b & 0x7Fu);
            if ((b & 0x80u) == 0u) {
                break;
            }
        }
        int n = snprintf(out + pos, outCap - pos, first ? "%llu" : ".%llu", (unsigned long long)v);
        if (n <= 0 || (uint32_t)n >= outCap - pos) {
            return false;
        }
        pos += (uint32_t)n;
        first = false;
    }
    *outLen = pos;
    return true;
}

static bool BuildPropsBlob(const uint8_t *anchorId, uint32_t anchorIdLen, const uint8_t *pattern, uint32_t patternLen,
                           DerBuf *out)
{
    uint32_t prop1Len = (pattern != NULL && patternLen > 0u) ? (4u + 2u + 1u + patternLen) : 0u;
    uint32_t totalLen = 4u + anchorIdLen + prop1Len;
    uint8_t hdr[6];
    PutU16(hdr, (uint16_t)totalLen);
    PutU16(hdr + 2u, 0u);
    PutU16(hdr + 4u, (uint16_t)anchorIdLen);
    if (!DerAppendRaw(out, hdr, sizeof(hdr)) || !DerAppendRaw(out, anchorId, anchorIdLen)) {
        return false;
    }
    if (prop1Len > 0u) {
        uint8_t pHdr[7];
        PutU16(pHdr, 1u);
        PutU16(pHdr + 2u, (uint16_t)(2u + 1u + patternLen));
        PutU16(pHdr + 4u, (uint16_t)(1u + patternLen));
        pHdr[6] = (uint8_t)patternLen;
        if (!DerAppendRaw(out, pHdr, sizeof(pHdr)) || !DerAppendRaw(out, pattern, patternLen)) {
            return false;
        }
    }
    return true;
}

typedef enum {
    MTC_KIND_STANDALONE = 0,
    MTC_KIND_LANDMARK = 1,
    MTC_KIND_BAD_SIG = 2,
    MTC_KIND_BAD_PROOF = 3,
} MtcKind;

static bool BuildMtcCertPem(CRYPT_EAL_PkeyCtx *leafKey, CRYPT_EAL_PkeyCtx *caKey, const uint8_t *caId, uint32_t caIdLen,
                            uint64_t serial, MtcKind kind, const uint8_t *anchorId, uint32_t anchorIdLen,
                            const uint8_t *pattern, uint32_t patternLen, DerBuf *outPem, uint8_t *rootHashOut)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t mtcProofAlg[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43};
    static const uint8_t validityDer[] = {0x30, 0x1E, 0x17, 0x0D, '2', '0', '0',  '1',  '0', '1', '0',
                                          '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '4', '9', '1',
                                          '2',  '3',  '1',  '2',  '3', '5', '9',  '5',  '9', 'Z'};
    static const uint8_t emptyName[] = {0x30, 0x00};
    static const uint8_t leafExts[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E, 0x06,
        0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03,
        0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        0x30, 0x1E, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x01, 0x01, 0xFF, 0x04, 0x14, 0x30, 0x12, 0x82, 0x10, 'm',
        't',  'c',  '.',  'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t cosignLabel[12] = {'s', 'u', 'b', 't', 'r', 'e', 'e', '/', 'v', '1', '\n', '\0'};

    uint64_t idx = serial & UINT64_C(0xFFFFFFFFFFFF);
    uint16_t logNum = (uint16_t)(serial >> 48);
    BSL_Buffer spki = {0};
    DerBuf issuer = {0}, extSeq = {0}, extWrap = {0}, tbsBody = {0}, tbs = {0};
    DerBuf certDer = {0}, props = {0};
    CRYPT_EAL_MdCtx *md = NULL;
    bool ok = false;

    if (CRYPT_EAL_EncodeBuffKey(leafKey, NULL, BSL_FORMAT_ASN1, CRYPT_PUBKEY_SUBKEY, &spki) != CRYPT_SUCCESS ||
        !BuildTrustAnchorName(caId, caIdLen, &issuer) || !DerAppendTlv(&extSeq, 0x30u, leafExts, sizeof(leafExts)) ||
        !DerAppendTlv(&extWrap, 0xA3u, extSeq.data, extSeq.len) || !DerAppendRaw(&tbsBody, v3Der, sizeof(v3Der)) ||
        !DerAppendU64Int(&tbsBody, serial) || !DerAppendRaw(&tbsBody, mtcProofAlg, sizeof(mtcProofAlg)) ||
        !DerAppendRaw(&tbsBody, issuer.data, issuer.len) || !DerAppendRaw(&tbsBody, validityDer, sizeof(validityDer)) ||
        !DerAppendRaw(&tbsBody, emptyName, sizeof(emptyName)) || !DerAppendRaw(&tbsBody, spki.data, spki.dataLen) ||
        !DerAppendRaw(&tbsBody, extWrap.data, extWrap.len) || !DerAppendTlv(&tbs, 0x30u, tbsBody.data, tbsBody.len)) {
        goto CLEANUP;
    }

    const uint8_t *spkiAlg = NULL;
    uint32_t spkiAlgLen = 0;
    uint8_t spkiHash[32], entryHash[32];
    uint32_t spkiHashLen = sizeof(spkiHash), entryHashLen = sizeof(entryHash);
    uint8_t leafPrefix[5] = {0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t octetHdr[2] = {0x04, 32u};
    if (!ExtractFirstChildTlv(spki.data, spki.dataLen, &spkiAlg, &spkiAlgLen) ||
        CRYPT_EAL_Md(CRYPT_MD_SHA256, spki.data, spki.dataLen, spkiHash, &spkiHashLen) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    if (md == NULL || CRYPT_EAL_MdInit(md) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, leafPrefix, sizeof(leafPrefix)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, v3Der, sizeof(v3Der)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, issuer.data, issuer.len) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, validityDer, sizeof(validityDer)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, emptyName, sizeof(emptyName)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, spkiAlg, spkiAlgLen) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, octetHdr, sizeof(octetHdr)) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, spkiHash, spkiHashLen) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdUpdate(md, extWrap.data, extWrap.len) != CRYPT_SUCCESS ||
        CRYPT_EAL_MdFinal(md, entryHash, &entryHashLen) != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    if (rootHashOut != NULL) {
        memcpy(rootHashOut, entryHash, 32u);
    }

    uint8_t proof[512];
    uint32_t pOff = 0;
    if (kind == MTC_KIND_LANDMARK) {
        PutU16(proof + pOff, 0u);
        pOff += 2u;
        PutU48(proof + pOff, idx);
        pOff += 6u;
        PutU48(proof + pOff, idx + 1u);
        pOff += 6u;
        PutU16(proof + pOff, 0u);
        pOff += 2u;
        PutU24(proof + pOff, 0u);
        pOff += 3u;
    } else {
        uint64_t start = (kind == MTC_KIND_BAD_PROOF) ? 0u : idx;
        uint64_t end = (kind == MTC_KIND_BAD_PROOF) ? 2u : (idx + 1u);
        uint8_t subtreeHash[32];
        uint8_t sibling[32];
        uint32_t inclLen = 0;
        if (kind == MTC_KIND_BAD_PROOF) {
            memset(sibling, 0x5Au, sizeof(sibling));
            uint8_t nodeIn[1u + 64u];
            nodeIn[0] = 0x01u;
            memcpy(nodeIn + 1u, entryHash, 32u);
            memcpy(nodeIn + 33u, sibling, 32u);
            uint32_t shLen = sizeof(subtreeHash);
            if (CRYPT_EAL_Md(CRYPT_MD_SHA256, nodeIn, sizeof(nodeIn), subtreeHash, &shLen) != CRYPT_SUCCESS) {
                goto CLEANUP;
            }
            inclLen = 32u;
        } else {
            memcpy(subtreeHash, entryHash, 32u);
        }

        uint8_t logId[40];
        if (caIdLen + 2u > sizeof(logId) || logNum == 0u || logNum >= 0x80u) {
            goto CLEANUP;
        }
        memcpy(logId, caId, caIdLen);
        logId[caIdLen] = 0x00u;
        logId[caIdLen + 1u] = (uint8_t)logNum;
        char caName[128], logOrigin[128];
        uint32_t caNameLen = 0, logOriginLen = 0;
        if (!FormatRelOidName(caId, caIdLen, caName, sizeof(caName), &caNameLen) ||
            !FormatRelOidName(logId, caIdLen + 2u, logOrigin, sizeof(logOrigin), &logOriginLen)) {
            goto CLEANUP;
        }
        uint8_t msg[512];
        uint32_t mOff = 0;
        memcpy(msg + mOff, cosignLabel, sizeof(cosignLabel));
        mOff += sizeof(cosignLabel);
        msg[mOff++] = (uint8_t)caNameLen;
        memcpy(msg + mOff, caName, caNameLen);
        mOff += caNameLen;
        PutU64(msg + mOff, 0u);
        mOff += 8u;
        msg[mOff++] = (uint8_t)logOriginLen;
        memcpy(msg + mOff, logOrigin, logOriginLen);
        mOff += logOriginLen;
        PutU64(msg + mOff, start);
        mOff += 8u;
        PutU64(msg + mOff, end);
        mOff += 8u;
        memcpy(msg + mOff, subtreeHash, 32u);
        mOff += 32u;

        uint8_t sig[128];
        uint32_t sigLen = sizeof(sig);
        if (CRYPT_EAL_PkeySign(caKey, CRYPT_MD_SHA512, msg, mOff, sig, &sigLen) != CRYPT_SUCCESS) {
            goto CLEANUP;
        }
        if (kind == MTC_KIND_BAD_SIG) {
            sig[0] ^= 0x80u;
        }
        if (kind == MTC_KIND_BAD_PROOF) {
            sibling[0] ^= 0xFFu;
        }

        PutU16(proof + pOff, 0u);
        pOff += 2u;
        PutU48(proof + pOff, start);
        pOff += 6u;
        PutU48(proof + pOff, end);
        pOff += 6u;
        PutU16(proof + pOff, (uint16_t)inclLen);
        pOff += 2u;
        if (inclLen > 0u) {
            memcpy(proof + pOff, sibling, inclLen);
            pOff += inclLen;
        }
        uint32_t sigsLen = 1u + caIdLen + 2u + sigLen;
        PutU24(proof + pOff, sigsLen);
        pOff += 3u;
        proof[pOff++] = (uint8_t)caIdLen;
        memcpy(proof + pOff, caId, caIdLen);
        pOff += caIdLen;
        PutU16(proof + pOff, (uint16_t)sigLen);
        pOff += 2u;
        memcpy(proof + pOff, sig, sigLen);
        pOff += sigLen;
    }

    if (!WrapX509Cert(tbs.data, tbs.len, mtcProofAlg, sizeof(mtcProofAlg), proof, pOff, &certDer) ||
        !BuildPropsBlob(anchorId, anchorIdLen, pattern, patternLen, &props) ||
        !AppendPemBlock(outPem, "CERTIFICATE PROPERTIES", props.data, props.len) ||
        !AppendPemBlock(outPem, "CERTIFICATE", certDer.data, certDer.len)) {
        goto CLEANUP;
    }
    ok = true;

CLEANUP:
    CRYPT_EAL_MdFreeCtx(md);
    BSL_SAL_Free(spki.data);
    DerFree(&issuer);
    DerFree(&extSeq);
    DerFree(&extWrap);
    DerFree(&tbsBody);
    DerFree(&tbs);
    DerFree(&certDer);
    DerFree(&props);
    return ok;
}

static CRYPT_EAL_PkeyCtx *GenP256Key(void)
{
    CRYPT_EAL_PkeyCtx *k = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    if (k == NULL) {
        return NULL;
    }
    if (CRYPT_EAL_PkeySetParaById(k, CRYPT_ECC_NISTP256) != CRYPT_SUCCESS || CRYPT_EAL_PkeyGen(k) != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(k);
        return NULL;
    }
    return k;
}

static CRYPT_EAL_PkeyCtx *GenEd25519Key(void)
{
    CRYPT_EAL_PkeyCtx *k = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    if (k == NULL) {
        return NULL;
    }
    if (CRYPT_EAL_PkeyGen(k) != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(k);
        return NULL;
    }
    return k;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <out_dir>\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];

    static const uint8_t caDn[] = {0x30, 0x1A, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 'm',
                                   't',  'c',  '-',  's',  'd',  'k',  '-',  'x',  '5',  '0',  '9',  '-',  'c',  'a'};
    static const uint8_t interDn[] = {0x30, 0x1A, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04,
                                      0x03, 0x0C, 0x0F, 'm',  't',  'c',  '-',  's',  'd',  'k',
                                      '-',  'i',  'n',  't',  'e',  'r',  '0',  '1'};
    static const uint8_t extraDn[] = {0x30, 0x1A, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04,
                                      0x03, 0x0C, 0x0F, 'm',  't',  'c',  '-',  's',  'd',  'k',
                                      '-',  'e',  'x',  't',  'r',  'a',  '1',  '1'};
    static const uint8_t leafDn[] = {0x30, 0x1B, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
                                     0x03, 0x0C, 0x10, 'm',  't',  'c',  '.',  'e',  'x',  'a',
                                     'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t caExts[] = {0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04,
                                     0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0E, 0x06, 0x03, 0x55,
                                     0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x84};
    static const uint8_t leafExts[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E,
        0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13,
        0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05,
        0x07, 0x03, 0x01, 0x30, 0x1B, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, 0x14, 0x30, 0x12, 0x82, 0x10,
        'm',  't',  'c',  '.',  'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t caId[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t untrustedCaId[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x09};
    static const uint8_t lmAnchor[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x01, 0x01, 0x2A};
    static const uint8_t saPat[] = {0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01,
                                    0x01, 0x03, 0x03, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80};
    static const uint8_t lmPat[] = {0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01,
                                    0x01, 0x03, 0x03, 0x02, 0x02, 0x01, 0x01, 0x2A, 0x80};
    static const uint8_t untrustedPat[] = {0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01,
                                           0x01, 0x09, 0x09, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80};

    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) {
        fprintf(stderr, "CRYPT_EAL_Init failed\n");
        return 1;
    }

    int rc = 1;
    CRYPT_EAL_PkeyCtx *x509CaKey = GenP256Key();
    CRYPT_EAL_PkeyCtx *x509InterKey = GenP256Key();
    CRYPT_EAL_PkeyCtx *x509SrvKey = GenP256Key();
    CRYPT_EAL_PkeyCtx *x509InterSrvKey = GenP256Key();
    CRYPT_EAL_PkeyCtx *extraKey = GenP256Key();
    CRYPT_EAL_PkeyCtx *saLeafKey = GenP256Key();
    CRYPT_EAL_PkeyCtx *mtcCaKey = GenEd25519Key();
    CRYPT_EAL_PkeyCtx *untrustedCaKey = GenEd25519Key();
    CRYPT_EAL_PkeyCtx *lmLeafKey = GenEd25519Key();
    DerBuf x509CaDer = {0}, x509InterDer = {0}, x509SrvDer = {0}, x509InterSrvDer = {0};
    DerBuf extraDer = {0}, mtcCaDer = {0};
    DerBuf x509CaPem = {0}, x509InterPem = {0}, x509SrvPem = {0}, x509InterSrvPem = {0};
    DerBuf extraPem = {0}, mtcCaPem = {0};
    DerBuf saPem = {0}, lmPem = {0}, badSigPem = {0}, badProofPem = {0}, untrustedPem = {0};
    uint8_t lmRoot[32];

    if (x509CaKey == NULL || x509InterKey == NULL || x509SrvKey == NULL || x509InterSrvKey == NULL ||
        extraKey == NULL || saLeafKey == NULL || mtcCaKey == NULL || untrustedCaKey == NULL || lmLeafKey == NULL) {
        fprintf(stderr, "Key generation failed\n");
        goto CLEANUP;
    }

    if (!BuildX509Cert(x509CaKey, x509CaKey, caDn, sizeof(caDn), caDn, sizeof(caDn), caExts, sizeof(caExts), 1u,
                       &x509CaDer) ||
        !BuildX509Cert(x509CaKey, x509SrvKey, caDn, sizeof(caDn), leafDn, sizeof(leafDn), leafExts, sizeof(leafExts),
                       2u, &x509SrvDer) ||
        !BuildX509Cert(extraKey, extraKey, extraDn, sizeof(extraDn), extraDn, sizeof(extraDn), caExts, sizeof(caExts),
                       3u, &extraDer) ||
        !BuildX509Cert(x509CaKey, x509InterKey, caDn, sizeof(caDn), interDn, sizeof(interDn), caExts, sizeof(caExts),
                       4u, &x509InterDer) ||
        !BuildX509Cert(x509InterKey, x509InterSrvKey, interDn, sizeof(interDn), leafDn, sizeof(leafDn), leafExts,
                       sizeof(leafExts), 5u, &x509InterSrvDer) ||
        !BuildMtcCaCert(caId, sizeof(caId), mtcCaKey, &mtcCaDer) ||
        !AppendPemBlock(&x509CaPem, "CERTIFICATE", x509CaDer.data, x509CaDer.len) ||
        !AppendPemBlock(&x509InterPem, "CERTIFICATE", x509InterDer.data, x509InterDer.len) ||
        !AppendPemBlock(&x509SrvPem, "CERTIFICATE", x509SrvDer.data, x509SrvDer.len) ||
        !AppendPemBlock(&x509InterSrvPem, "CERTIFICATE", x509InterSrvDer.data, x509InterSrvDer.len) ||
        !AppendPemBlock(&extraPem, "CERTIFICATE", extraDer.data, extraDer.len) ||
        !AppendPemBlock(&mtcCaPem, "CERTIFICATE", mtcCaDer.data, mtcCaDer.len) ||
        !BuildMtcCertPem(saLeafKey, mtcCaKey, caId, sizeof(caId), (UINT64_C(1) << 48) | 1u, MTC_KIND_STANDALONE, caId,
                         sizeof(caId), saPat, sizeof(saPat), &saPem, NULL) ||
        !BuildMtcCertPem(lmLeafKey, NULL, caId, sizeof(caId), (UINT64_C(1) << 48) | 2u, MTC_KIND_LANDMARK, lmAnchor,
                         sizeof(lmAnchor), lmPat, sizeof(lmPat), &lmPem, lmRoot) ||
        !BuildMtcCertPem(saLeafKey, mtcCaKey, caId, sizeof(caId), (UINT64_C(1) << 48) | 3u, MTC_KIND_BAD_SIG, caId,
                         sizeof(caId), saPat, sizeof(saPat), &badSigPem, NULL) ||
        !BuildMtcCertPem(saLeafKey, mtcCaKey, caId, sizeof(caId), (UINT64_C(1) << 48) | 0u, MTC_KIND_BAD_PROOF, caId,
                         sizeof(caId), saPat, sizeof(saPat), &badProofPem, NULL) ||
        !BuildMtcCertPem(saLeafKey, untrustedCaKey, untrustedCaId, sizeof(untrustedCaId), (UINT64_C(1) << 48) | 4u,
                         MTC_KIND_STANDALONE, untrustedCaId, sizeof(untrustedCaId), untrustedPat, sizeof(untrustedPat),
                         &untrustedPem, NULL)) {
        fprintf(stderr, "Fixture build failed\n");
        goto CLEANUP;
    }

    if (!WriteFileBytes(dir, "x509_ca.pem", x509CaPem.data, x509CaPem.len) ||
        !WriteFileBytes(dir, "x509_inter_ca.pem", x509InterPem.data, x509InterPem.len) ||
        !WriteFileBytes(dir, "x509_server.pem", x509SrvPem.data, x509SrvPem.len) ||
        !WritePrivateKeyPem(dir, "x509_server.key", x509SrvKey) ||
        !WriteFileBytes(dir, "x509_inter_server.pem", x509InterSrvPem.data, x509InterSrvPem.len) ||
        !WritePrivateKeyPem(dir, "x509_inter_server.key", x509InterSrvKey) ||
        !WriteFileBytes(dir, "x509_extra.pem", extraPem.data, extraPem.len) ||
        !WriteFileBytes(dir, "mtc_ca.pem", mtcCaPem.data, mtcCaPem.len) ||
        !WriteFileBytes(dir, "sa_mtc.pem", saPem.data, saPem.len) ||
        !WritePrivateKeyPem(dir, "sa_mtc.key", saLeafKey) ||
        !WriteFileBytes(dir, "lm_mtc.pem", lmPem.data, lmPem.len) ||
        !WritePrivateKeyPem(dir, "lm_mtc.key", lmLeafKey) ||
        !WriteFileBytes(dir, "lm_root.bin", lmRoot, sizeof(lmRoot)) ||
        !WriteFileBytes(dir, "bad_sig_sa_mtc.pem", badSigPem.data, badSigPem.len) ||
        !WriteFileBytes(dir, "bad_proof_sa_mtc.pem", badProofPem.data, badProofPem.len) ||
        !WriteFileBytes(dir, "untrusted_sa_mtc.pem", untrustedPem.data, untrustedPem.len)) {
        fprintf(stderr, "Fixture write failed\n");
        goto CLEANUP;
    }
    rc = 0;

CLEANUP:
    DerFree(&x509CaDer);
    DerFree(&x509InterDer);
    DerFree(&x509SrvDer);
    DerFree(&x509InterSrvDer);
    DerFree(&extraDer);
    DerFree(&mtcCaDer);
    DerFree(&x509CaPem);
    DerFree(&x509InterPem);
    DerFree(&x509SrvPem);
    DerFree(&x509InterSrvPem);
    DerFree(&extraPem);
    DerFree(&mtcCaPem);
    DerFree(&saPem);
    DerFree(&lmPem);
    DerFree(&badSigPem);
    DerFree(&badProofPem);
    DerFree(&untrustedPem);
    CRYPT_EAL_PkeyFreeCtx(x509CaKey);
    CRYPT_EAL_PkeyFreeCtx(x509InterKey);
    CRYPT_EAL_PkeyFreeCtx(x509SrvKey);
    CRYPT_EAL_PkeyFreeCtx(x509InterSrvKey);
    CRYPT_EAL_PkeyFreeCtx(extraKey);
    CRYPT_EAL_PkeyFreeCtx(saLeafKey);
    CRYPT_EAL_PkeyFreeCtx(mtcCaKey);
    CRYPT_EAL_PkeyFreeCtx(untrustedCaKey);
    CRYPT_EAL_PkeyFreeCtx(lmLeafKey);
    return rc;
}
