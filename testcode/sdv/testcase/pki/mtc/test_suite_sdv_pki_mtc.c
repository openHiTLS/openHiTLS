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

/* BEGIN_HEADER */
#include <stdio.h>
#include <string.h>
#include "bsl_sal.h"
#include "sal_file.h"
#include "bsl_asn1.h"
#include "bsl_der_internal.h"
#include "bsl_obj.h"
#include "bsl_bytes.h"
#include "bsl_params.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_rand.h"
#include "crypt_eal_codecs.h"
#ifdef HITLS_CRYPTO_PROVIDER
#include "crypt_eal_provider.h"
#include "crypt_eal_implprovider.h"
#endif
#include "crypt_merkle.h"
#include "crypt_algid.h"
#include "crypt_params_key.h"
#include "crypt_errno.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_types.h"
#if defined(HITLS_PKI_MTC)
#include "hitls_pki_mtc.h"
#endif
#include "hitls_pki_cert.h"
#include "hitls_pki_crl.h"
#include "hitls_pki_x509.h"
#include "hitls_cert_local.h"
#if defined(HITLS_PKI_MTC)
#include "hitls_mtc_proof.h"
#include "hitls_mtc_common.h"
#endif
#if defined(HITLS_TLS_MTC)
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#include "bsl_err.h"
#include "bsl_err_internal.h"
#include "bsl_list.h"
#include "bsl_uio.h"
#include "cert.h"
#include "cert_method.h"
#include "cert_mgr.h"
#include "cert_mtc_props.h"
#include "hitls_cert.h"
#include "hitls_cert_type.h"
#include "hitls_security.h"
#include "bsl_hash.h"
#include "tls.h"
#include "tls_config.h"
#include "hitls_config.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_crypt_init.h"
#include "hs_cert.h"
#include "hs_ctx.h"
#include "hs_msg.h"
#include "hs_extensions.h"
#include "parse.h"
#include "parse_msg.h"
#endif

#define MTC_TEST_DIGEST_LEN 32u
#define MTC_ACCUM_MAX_N     130u
/* END_HEADER */

#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE)

/* ── Reference Merkle tree helpers for draft-09 Accumulated Test Vectors ── */

typedef struct {
    uint8_t emptyHash[MTC_TEST_DIGEST_LEN];
    uint8_t fullHashes[8][MTC_ACCUM_MAX_N][MTC_TEST_DIGEST_LEN];
} MtcRefTree;

static uint64_t TestLargestPow2LessThan(uint64_t n)
{
    uint64_t k = 1;
    while (k <= (n - 1) / 2) {
        k <<= 1;
    }
    return k;
}

#ifdef HITLS_CRYPTO_SHA256
static bool TestHashNode(const uint8_t *left, const uint8_t *right, uint8_t out[MTC_TEST_DIGEST_LEN])
{
    uint8_t buf[1 + 2 * MTC_TEST_DIGEST_LEN];
    buf[0] = CRYPT_MERKLE_NODE_PREFIX;
    (void)memcpy(buf + 1, left, MTC_TEST_DIGEST_LEN);
    (void)memcpy(buf + 1 + MTC_TEST_DIGEST_LEN, right, MTC_TEST_DIGEST_LEN);
    uint32_t outLen = MTC_TEST_DIGEST_LEN;
    return CRYPT_EAL_Md(CRYPT_MD_SHA256, buf, sizeof(buf), out, &outLen) == CRYPT_SUCCESS;
}

static bool TestInitRefTree(MtcRefTree *tree)
{
    uint32_t outLen = MTC_TEST_DIGEST_LEN;
    if (CRYPT_EAL_Md(CRYPT_MD_SHA256, NULL, 0, tree->emptyHash, &outLen) != CRYPT_SUCCESS) {
        return false;
    }
    for (uint32_t i = 0; i < MTC_ACCUM_MAX_N; i++) {
        uint8_t leaf[2] = { CRYPT_MERKLE_LEAF_PREFIX, (uint8_t)i };
        outLen = MTC_TEST_DIGEST_LEN;
        if (CRYPT_EAL_Md(CRYPT_MD_SHA256, leaf, sizeof(leaf), tree->fullHashes[0][i], &outLen) != CRYPT_SUCCESS) {
            return false;
        }
    }
    for (uint32_t lvl = 1; lvl < 8; lvl++) {
        uint32_t blkSize = 1u << lvl;
        uint32_t blocks = MTC_ACCUM_MAX_N / blkSize;
        for (uint32_t b = 0; b < blocks; b++) {
            if (!TestHashNode(tree->fullHashes[lvl - 1][2 * b],
                              tree->fullHashes[lvl - 1][2 * b + 1],
                              tree->fullHashes[lvl][b])) {
                return false;
            }
        }
    }
    return true;
}

static bool TestMth(const MtcRefTree *tree, uint32_t start, uint32_t end, uint8_t out[MTC_TEST_DIGEST_LEN])
{
    if (start == end) {
        (void)memcpy(out, tree->emptyHash, MTC_TEST_DIGEST_LEN);
        return true;
    }
    uint32_t len = end - start;
    if ((len & (len - 1u)) == 0 && (start % len) == 0) {
        uint32_t lvl = 0;
        uint32_t tmp = len;
        while (tmp > 1) {
            tmp >>= 1;
            lvl++;
        }
        (void)memcpy(out, tree->fullHashes[lvl][start >> lvl], MTC_TEST_DIGEST_LEN);
        return true;
    }
    uint32_t k = (uint32_t)TestLargestPow2LessThan(len);
    uint8_t left[MTC_TEST_DIGEST_LEN];
    uint8_t right[MTC_TEST_DIGEST_LEN];
    return TestMth(tree, start, start + k, left) &&
           TestMth(tree, start + k, end, right) &&
           TestHashNode(left, right, out);
}

static bool TestBuildInclusionProof(const MtcRefTree *tree, uint32_t start, uint32_t end, uint32_t index,
                                    uint8_t *outNodes, uint32_t *outCount)
{
    uint32_t len = end - start;
    if (len <= 1) {
        *outCount = 0;
        return true;
    }
    uint32_t k = (uint32_t)TestLargestPow2LessThan(len);
    uint32_t rel = index - start;
    uint32_t subCount = 0;
    if (rel < k) {
        if (!TestBuildInclusionProof(tree, start, start + k, index, outNodes, &subCount)) {
            return false;
        }
        if (!TestMth(tree, start + k, end, outNodes + subCount * MTC_TEST_DIGEST_LEN)) {
            return false;
        }
    } else {
        if (!TestBuildInclusionProof(tree, start + k, end, index, outNodes, &subCount)) {
            return false;
        }
        if (!TestMth(tree, start, start + k, outNodes + subCount * MTC_TEST_DIGEST_LEN)) {
            return false;
        }
    }
    *outCount = subCount + 1;
    return true;
}

static bool TestBuildConsistencySubproof(const MtcRefTree *tree, uint32_t base, uint32_t start, uint32_t end,
                                         uint32_t n, bool omitFirst, uint8_t *outNodes, uint32_t *outCount)
{
    if (start == 0 && end == n) {
        if (omitFirst) {
            *outCount = 0;
            return true;
        }
        if (!TestMth(tree, base, base + n, outNodes)) {
            return false;
        }
        *outCount = 1;
        return true;
    }
    uint32_t k = (uint32_t)TestLargestPow2LessThan(n);
    uint32_t subCount = 0;
    if (end <= k) {
        if (!TestBuildConsistencySubproof(tree, base, start, end, k, omitFirst, outNodes, &subCount)) {
            return false;
        }
        if (!TestMth(tree, base + k, base + n, outNodes + subCount * MTC_TEST_DIGEST_LEN)) {
            return false;
        }
    } else if (k <= start) {
        if (!TestBuildConsistencySubproof(tree, base + k, start - k, end - k, n - k, omitFirst,
                                          outNodes, &subCount)) {
            return false;
        }
        if (!TestMth(tree, base, base + k, outNodes + subCount * MTC_TEST_DIGEST_LEN)) {
            return false;
        }
    } else {
        if (!TestBuildConsistencySubproof(tree, base + k, 0, end - k, n - k, false, outNodes, &subCount)) {
            return false;
        }
        if (!TestMth(tree, base, base + k, outNodes + subCount * MTC_TEST_DIGEST_LEN)) {
            return false;
        }
    }
    *outCount = subCount + 1;
    return true;
}

static bool TestBuildConsistencyProof(const MtcRefTree *tree, uint32_t start, uint32_t end, uint32_t n,
                                      uint8_t *outNodes, uint32_t *outCount)
{
    if (start == end) {
        *outCount = 0;
        return true;
    }
    return TestBuildConsistencySubproof(tree, 0, start, end, n, true, outNodes, outCount);
}

static void BytesToHexLower(const uint8_t *in, uint32_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (uint32_t i = 0; i < len; i++) {
        out[2 * i] = hex[in[i] >> 4];
        out[2 * i + 1] = hex[in[i] & 0x0Fu];
    }
    out[2 * len] = '\0';
}
#endif /* HITLS_CRYPTO_SHA256 */

/* ── Minimal DER construction helpers for draft-09 cert tests ─────── */

typedef struct {
    uint8_t *data;
    uint32_t len;
    uint32_t cap;
} TestDerBuf;

static void DerBufFree(TestDerBuf *b)
{
    BSL_SAL_FREE(b->data);
    b->len = 0;
    b->cap = 0;
}

static bool DerBufReserve(TestDerBuf *b, uint32_t extra)
{
    if (b->len + extra <= b->cap) {
        return true;
    }
    uint32_t newCap = (b->cap == 0) ? 256u : b->cap * 2u;
    while (newCap < b->len + extra) {
        newCap *= 2u;
    }
    uint8_t *p = (uint8_t *)BSL_SAL_Malloc(newCap);
    if (p == NULL) {
        return false;
    }
    if (b->len > 0) {
        (void)memcpy(p, b->data, b->len);
    }
    BSL_SAL_FREE(b->data);
    b->data = p;
    b->cap = newCap;
    return true;
}

static bool DerAppendRaw(TestDerBuf *b, const uint8_t *src, uint32_t len)
{
    if (!DerBufReserve(b, len)) {
        return false;
    }
    if (len > 0) {
        (void)memcpy(b->data + b->len, src, len);
        b->len += len;
    }
    return true;
}

static bool DerAppendTagLen(TestDerBuf *b, uint8_t tag, uint32_t len)
{
    uint8_t hdr[6];
    uint32_t hlen = 0;
    hdr[hlen++] = tag;
    if (len < 0x80u) {
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 0xFFu) {
        hdr[hlen++] = 0x81u;
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 0xFFFFu) {
        hdr[hlen++] = 0x82u;
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)len;
    } else {
        hdr[hlen++] = 0x83u;
        hdr[hlen++] = (uint8_t)(len >> 16);
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)len;
    }
    return DerAppendRaw(b, hdr, hlen);
}

static bool DerAppendTlv(TestDerBuf *b, uint8_t tag, const uint8_t *val, uint32_t len)
{
    return DerAppendTagLen(b, tag, len) && DerAppendRaw(b, val, len);
}

static bool DerAppendU64Int(TestDerBuf *b, uint64_t val)
{
    uint8_t tmp[9];
    uint8_t rev[8];
    uint32_t n = 0;
    if (val == 0) {
        tmp[0] = 0;
        return DerAppendTlv(b, BSL_ASN1_TAG_INTEGER, tmp, 1);
    }
    while (val > 0) {
        rev[n++] = (uint8_t)(val & 0xFFu);
        val >>= 8;
    }
    uint32_t outLen = 0;
    if ((rev[n - 1] & 0x80u) != 0) {
        tmp[outLen++] = 0x00u;
    }
    for (uint32_t i = 0; i < n; i++) {
        tmp[outLen++] = rev[n - 1 - i];
    }
    return DerAppendTlv(b, BSL_ASN1_TAG_INTEGER, tmp, outLen);
}

/* Single-RDN Name carrying id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3) = RELATIVE-OID */
static bool BuildTrustAnchorNameDer(const uint8_t *caId, uint32_t caIdLen, TestDerBuf *out)
{
    static const uint8_t rdnaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    TestDerBuf atv = {0};
    TestDerBuf rdn = {0};
    TestDerBuf seq = {0};
    bool ok = DerAppendTlv(&atv, BSL_ASN1_TAG_OBJECT_ID, rdnaOid, sizeof(rdnaOid)) &&
              DerAppendTlv(&atv, BSL_ASN1_TAG_RALATIVE_ID, caId, caIdLen) &&
              DerAppendTlv(&rdn, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, atv.data, atv.len) &&
              DerAppendTlv(&seq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET, rdn.data, rdn.len) &&
              DerAppendTlv(out, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, seq.data, seq.len);
    DerBufFree(&atv);
    DerBufFree(&rdn);
    DerBufFree(&seq);
    return ok;
}

static bool EncodeKeySpkiDer(const CRYPT_EAL_PkeyCtx *pkey, uint8_t **spkiDer, uint32_t *spkiLen)
{
    BSL_Buffer out = {0};
    if (CRYPT_EAL_EncodeBuffKey((CRYPT_EAL_PkeyCtx *)(uintptr_t)pkey, NULL, BSL_FORMAT_ASN1,
                                CRYPT_PUBKEY_SUBKEY, &out) != CRYPT_SUCCESS) {
        return false;
    }
    *spkiDer = out.data;
    *spkiLen = out.dataLen;
    return true;
}

static const uint8_t g_mtcProofAlgDer[] = {
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43
};
static const uint8_t g_unsignedAlgDer[] = {
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24
};
static const uint8_t g_validityDer[] = {
    0x30, 0x1E,
    0x17, 0x0D, '2','6','0','1','0','1','0','0','0','0','0','0','Z',
    0x17, 0x0D, '3','6','0','1','0','1','0','0','0','0','0','0','Z'
};

/* Build a draft-09 TBSCertificate DER. If customSigAlgDer != NULL, uses it instead of id-alg-mtcProof. */
static bool BuildMtcTbsDer(uint64_t serial, const uint8_t *caId, uint32_t caIdLen,
                           const uint8_t *spkiDer, uint32_t spkiLen,
                           const uint8_t *customSigAlgDer, uint32_t customSigAlgLen,
                           const uint8_t *extraExtDer, uint32_t extraExtLen,
                           TestDerBuf *outTbs)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t emptyNameDer[] = {0x30, 0x00};
    /* BasicConstraints cA=FALSE (critical) + KeyUsage digitalSignature (critical) + SAN mtc.example.test */
    static const uint8_t baseExts[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
        0x30, 0x1E, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x01, 0x01, 0xFF, 0x04, 0x14,
            0x30, 0x12, 0x82, 0x10, 'm','t','c','.','e','x','a','m','p','l','e','.','t','e','s','t'
    };

    TestDerBuf body = {0};
    TestDerBuf issuer = {0};
    TestDerBuf extSeq = {0};
    TestDerBuf extWrap = {0};
    const uint8_t *sigAlg = customSigAlgDer != NULL ? customSigAlgDer : g_mtcProofAlgDer;
    uint32_t sigAlgLen = customSigAlgDer != NULL ? customSigAlgLen : (uint32_t)sizeof(g_mtcProofAlgDer);

    bool ok = BuildTrustAnchorNameDer(caId, caIdLen, &issuer) &&
              DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
              DerAppendU64Int(&body, serial) &&
              DerAppendRaw(&body, sigAlg, sigAlgLen) &&
              DerAppendRaw(&body, issuer.data, issuer.len) &&
              DerAppendRaw(&body, g_validityDer, sizeof(g_validityDer)) &&
              DerAppendRaw(&body, emptyNameDer, sizeof(emptyNameDer)) &&
              DerAppendRaw(&body, spkiDer, spkiLen) &&
              DerAppendRaw(&extSeq, baseExts, sizeof(baseExts)) &&
              (extraExtLen == 0 || DerAppendRaw(&extSeq, extraExtDer, extraExtLen)) &&
              DerAppendTlv(&extWrap, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           extSeq.data, extSeq.len) &&
              DerAppendTlv(&body, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
                           extWrap.data, extWrap.len) &&
              DerAppendTlv(outTbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           body.data, body.len);
    DerBufFree(&body);
    DerBufFree(&issuer);
    DerBufFree(&extSeq);
    DerBufFree(&extWrap);
    return ok;
}

static bool WrapX509CertDer(const uint8_t *tbsDer, uint32_t tbsLen,
                            const uint8_t *outerSigAlgDer, uint32_t outerSigAlgLen,
                            const uint8_t *sigBytes, uint32_t sigLen, uint8_t unusedBits,
                            TestDerBuf *outCert)
{
    TestDerBuf body = {0};
    TestDerBuf bitStr = {0};
    bool ok = DerAppendRaw(&bitStr, &unusedBits, 1) &&
              DerAppendRaw(&bitStr, sigBytes, sigLen) &&
              DerAppendRaw(&body, tbsDer, tbsLen) &&
              DerAppendRaw(&body, outerSigAlgDer, outerSigAlgLen) &&
              DerAppendTlv(&body, BSL_ASN1_TAG_BITSTRING, bitStr.data, bitStr.len) &&
              DerAppendTlv(outCert, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           body.data, body.len);
    DerBufFree(&body);
    DerBufFree(&bitStr);
    return ok;
}

static bool SignCosignedSubtree(const CRYPT_EAL_PkeyCtx *privKey, CRYPT_MD_AlgId mdAlg,
                                const uint8_t *cosignerId, uint32_t cosignerIdLen,
                                const uint8_t *logId, uint32_t logIdLen,
                                uint64_t start, uint64_t end,
                                const uint8_t *subtreeHash, uint32_t hashLen,
                                uint8_t **sigOut, uint32_t *sigOutLen)
{
    uint8_t msg[700];
    uint32_t msgLen = sizeof(msg);
    if (HITLS_MTC_BuildCosignedSubtree(cosignerId, cosignerIdLen, 0, logId, logIdLen,
                                       start, end, subtreeHash, hashLen, msg, &msgLen) != HITLS_PKI_SUCCESS) {
        return false;
    }
    uint32_t cap = CRYPT_EAL_PkeyGetSignLen(privKey);
    uint8_t *sig = (uint8_t *)BSL_SAL_Malloc(cap);
    if (sig == NULL) {
        return false;
    }
    uint32_t sigLen = cap;
    if (CRYPT_EAL_PkeySign(privKey, mdAlg, msg, msgLen, sig, &sigLen) != CRYPT_SUCCESS) {
        BSL_SAL_FREE(sig);
        return false;
    }
    *sigOut = sig;
    *sigOutLen = sigLen;
    return true;
}

/* ════════════════════════════════════════════════════════════════════
 * 1. Draft-09 Official Accumulated Subtree Test Vectors (sizes 0..130)
 * ════════════════════════════════════════════════════════════════════ */

#endif

/**
 * @test UT_PKI_MTC_DRAFT09_ACCUM_HASH_001
 * @precon PKI MTC, Merkle trees and SHA-256 are enabled.
 * @brief Accumulate hashes of valid subtrees for tree sizes 0 through 130.
 * @expect The accumulated SHA-256 digest matches the draft-09 vector.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_DRAFT09_ACCUM_HASH_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    MtcRefTree *tree = (MtcRefTree *)BSL_SAL_Calloc(1, sizeof(MtcRefTree));
    CRYPT_EAL_MdCtx *md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(tree != NULL && md != NULL);
    ASSERT_TRUE(TestInitRefTree(tree));
    ASSERT_EQ(CRYPT_EAL_MdInit(md), CRYPT_SUCCESS);

    for (uint32_t end = 0; end <= MTC_ACCUM_MAX_N; end++) {
        for (uint32_t start = 0; start <= end; start++) {
            if (!HITLS_MTC_IsValidSubtree(start, end)) {
                continue;
            }
            uint8_t h[MTC_TEST_DIGEST_LEN];
            char hex[2 * MTC_TEST_DIGEST_LEN + 1];
            char line[128];
            ASSERT_TRUE(TestMth(tree, start, end, h));
            BytesToHexLower(h, MTC_TEST_DIGEST_LEN, hex);
            int n = snprintf(line, sizeof(line), "[%u, %u) %s\n", start, end, hex);
            ASSERT_TRUE(n > 0 && (uint32_t)n < sizeof(line));
            ASSERT_EQ(CRYPT_EAL_MdUpdate(md, (const uint8_t *)line, (uint32_t)n), CRYPT_SUCCESS);
        }
    }

    uint8_t digest[MTC_TEST_DIGEST_LEN];
    uint32_t dLen = sizeof(digest);
    char gotHex[2 * MTC_TEST_DIGEST_LEN + 1];
    ASSERT_EQ(CRYPT_EAL_MdFinal(md, digest, &dLen), CRYPT_SUCCESS);
    BytesToHexLower(digest, dLen, gotHex);
    ASSERT_EQ(strcmp(gotHex, "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"), 0);
EXIT:
    CRYPT_EAL_MdFreeCtx(md);
    BSL_SAL_FREE(tree);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_DRAFT09_ACCUM_INCLUSION_001
 * @precon PKI MTC, Merkle trees and SHA-256 are enabled.
 * @brief Evaluate inclusion paths for the draft-09 trees and compare the accumulated digest.
 * @expect Valid paths reproduce the reference roots and digest. Invalid paths are rejected.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_DRAFT09_ACCUM_INCLUSION_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    MtcRefTree *tree = (MtcRefTree *)BSL_SAL_Calloc(1, sizeof(MtcRefTree));
    CRYPT_EAL_MdCtx *md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(tree != NULL && md != NULL);
    ASSERT_TRUE(TestInitRefTree(tree));
    ASSERT_EQ(CRYPT_EAL_MdInit(md), CRYPT_SUCCESS);

    uint8_t proof[16 * MTC_TEST_DIGEST_LEN];
    uint8_t extProof[17 * MTC_TEST_DIGEST_LEN];
    uint8_t expected[MTC_TEST_DIGEST_LEN];
    uint8_t got[MTC_TEST_DIGEST_LEN];

    for (uint32_t end = 0; end <= MTC_ACCUM_MAX_N; end++) {
        for (uint32_t start = 0; start <= end; start++) {
            if (!HITLS_MTC_IsValidSubtree(start, end)) {
                continue;
            }
            ASSERT_TRUE(TestMth(tree, start, end, expected));
            for (uint32_t index = start; index < end; index++) {
                uint32_t pCount = 0;
                ASSERT_TRUE(TestBuildInclusionProof(tree, start, end, index, proof, &pCount));

                /* Accumulate draft-09 vector line */
                char line[1024];
                int off = snprintf(line, sizeof(line), "%u [%u, %u)", index, start, end);
                ASSERT_TRUE(off > 0);
                for (uint32_t i = 0; i < pCount; i++) {
                    line[off++] = ' ';
                    BytesToHexLower(proof + i * MTC_TEST_DIGEST_LEN, MTC_TEST_DIGEST_LEN, line + off);
                    off += 2 * MTC_TEST_DIGEST_LEN;
                }
                line[off++] = '\n';
                ASSERT_EQ(CRYPT_EAL_MdUpdate(md, (const uint8_t *)line, (uint32_t)off), CRYPT_SUCCESS);

                /* Step 2: Evaluate valid proof */
                uint32_t pLen = pCount * MTC_TEST_DIGEST_LEN;
                uint32_t gotLen = sizeof(got);
                ASSERT_EQ(HITLS_MTC_EvalInclusionProof(tree->fullHashes[0][index], MTC_TEST_DIGEST_LEN,
                                                       pLen > 0 ? proof : NULL, pLen,
                                                       index, start, end, CRYPT_MD_SHA256,
                                                       got, &gotLen), HITLS_PKI_SUCCESS);
                ASSERT_EQ(gotLen, MTC_TEST_DIGEST_LEN);
                ASSERT_EQ(memcmp(got, expected, MTC_TEST_DIGEST_LEN), 0);

                /* Step 3: Truncating non-empty proof by 1 byte and 32 bytes must fail */
                if (pLen > 0) {
                    gotLen = sizeof(got);
                    ASSERT_NE(HITLS_MTC_EvalInclusionProof(tree->fullHashes[0][index], MTC_TEST_DIGEST_LEN,
                                                           proof, pLen - 1u,
                                                           index, start, end, CRYPT_MD_SHA256,
                                                           got, &gotLen), HITLS_PKI_SUCCESS);
                    gotLen = sizeof(got);
                    ASSERT_NE(HITLS_MTC_EvalInclusionProof(tree->fullHashes[0][index], MTC_TEST_DIGEST_LEN,
                                                           proof, pLen - MTC_TEST_DIGEST_LEN,
                                                           index, start, end, CRYPT_MD_SHA256,
                                                           got, &gotLen), HITLS_PKI_SUCCESS);
                }

                /* Step 4: Extending proof by 1 byte and 32 bytes must fail */
                if (pLen > 0) {
                    (void)memcpy(extProof, proof, pLen);
                }
                (void)memset(extProof + pLen, 0x42, MTC_TEST_DIGEST_LEN);
                gotLen = sizeof(got);
                ASSERT_NE(HITLS_MTC_EvalInclusionProof(tree->fullHashes[0][index], MTC_TEST_DIGEST_LEN,
                                                       extProof, pLen + 1u,
                                                       index, start, end, CRYPT_MD_SHA256,
                                                       got, &gotLen), HITLS_PKI_SUCCESS);
                gotLen = sizeof(got);
                ASSERT_NE(HITLS_MTC_EvalInclusionProof(tree->fullHashes[0][index], MTC_TEST_DIGEST_LEN,
                                                       extProof, pLen + MTC_TEST_DIGEST_LEN,
                                                       index, start, end, CRYPT_MD_SHA256,
                                                       got, &gotLen), HITLS_PKI_SUCCESS);
            }
        }
    }

    uint8_t digest[MTC_TEST_DIGEST_LEN];
    uint32_t dLen = sizeof(digest);
    char gotHex[2 * MTC_TEST_DIGEST_LEN + 1];
    ASSERT_EQ(CRYPT_EAL_MdFinal(md, digest, &dLen), CRYPT_SUCCESS);
    BytesToHexLower(digest, dLen, gotHex);
    ASSERT_EQ(strcmp(gotHex, "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"), 0);
EXIT:
    CRYPT_EAL_MdFreeCtx(md);
    BSL_SAL_FREE(tree);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_DRAFT09_ACCUM_CONSISTENCY_001
 * @precon PKI MTC, Merkle trees and SHA-256 are enabled.
 * @brief Check consistency proofs between subtrees and accumulate the draft-09 vectors.
 * @expect Valid proofs match the reference digest and inconsistent proofs fail verification.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_DRAFT09_ACCUM_CONSISTENCY_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    MtcRefTree *tree = (MtcRefTree *)BSL_SAL_Calloc(1, sizeof(MtcRefTree));
    CRYPT_EAL_MdCtx *md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(tree != NULL && md != NULL);
    ASSERT_TRUE(TestInitRefTree(tree));
    ASSERT_EQ(CRYPT_EAL_MdInit(md), CRYPT_SUCCESS);

    uint8_t proof[16 * MTC_TEST_DIGEST_LEN];
    uint8_t extProof[17 * MTC_TEST_DIGEST_LEN];
    uint8_t rootHash[MTC_TEST_DIGEST_LEN];
    uint8_t subHash[MTC_TEST_DIGEST_LEN];

    for (uint32_t n = 0; n <= MTC_ACCUM_MAX_N; n++) {
        ASSERT_TRUE(TestMth(tree, 0, n, rootHash));
        for (uint32_t end = 0; end <= n; end++) {
            for (uint32_t start = 0; start <= end; start++) {
                if (!HITLS_MTC_IsValidSubtree(start, end)) {
                    continue;
                }
                uint32_t pCount = 0;
                ASSERT_TRUE(TestBuildConsistencyProof(tree, start, end, n, proof, &pCount));

                char line[1024];
                int off = snprintf(line, sizeof(line), "[%u, %u) %u", start, end, n);
                ASSERT_TRUE(off > 0);
                for (uint32_t i = 0; i < pCount; i++) {
                    line[off++] = ' ';
                    BytesToHexLower(proof + i * MTC_TEST_DIGEST_LEN, MTC_TEST_DIGEST_LEN, line + off);
                    off += 2 * MTC_TEST_DIGEST_LEN;
                }
                line[off++] = '\n';
                ASSERT_EQ(CRYPT_EAL_MdUpdate(md, (const uint8_t *)line, (uint32_t)off), CRYPT_SUCCESS);

                ASSERT_TRUE(TestMth(tree, start, end, subHash));
                uint32_t pLen = pCount * MTC_TEST_DIGEST_LEN;

                /* Step 2: Valid consistency proof succeeds (including empty subtrees with proof==NULL) */
                ASSERT_EQ(HITLS_MTC_VerifySubtreeConsistency(
                              start, end, n, pLen > 0 ? proof : NULL, pLen,
                              subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                          HITLS_PKI_SUCCESS);

                /* Step 3: Truncating non-empty proof fails */
                if (pLen > 0) {
                    ASSERT_NE(HITLS_MTC_VerifySubtreeConsistency(
                                  start, end, n, proof, pLen - 1u,
                                  subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                              HITLS_PKI_SUCCESS);
                    ASSERT_NE(HITLS_MTC_VerifySubtreeConsistency(
                                  start, end, n, proof, pLen - MTC_TEST_DIGEST_LEN,
                                  subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                              HITLS_PKI_SUCCESS);
                }

                /* Step 4: Extending proof fails */
                if (pLen > 0) {
                    (void)memcpy(extProof, proof, pLen);
                }
                (void)memset(extProof + pLen, 0x99, MTC_TEST_DIGEST_LEN);
                ASSERT_NE(HITLS_MTC_VerifySubtreeConsistency(
                              start, end, n, extProof, pLen + 1u,
                              subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                          HITLS_PKI_SUCCESS);
                ASSERT_NE(HITLS_MTC_VerifySubtreeConsistency(
                              start, end, n, extProof, pLen + MTC_TEST_DIGEST_LEN,
                              subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                          HITLS_PKI_SUCCESS);

                /* Step 5: Flipping a bit in subtreeHash fails */
                subHash[0] ^= 0x01u;
                ASSERT_NE(HITLS_MTC_VerifySubtreeConsistency(
                              start, end, n, pLen > 0 ? proof : NULL, pLen,
                              subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                          HITLS_PKI_SUCCESS);
                subHash[0] ^= 0x01u;

                /* Step 6: Flipping a bit in rootHash fails for non-empty subtrees */
                if (start < end) {
                    rootHash[0] ^= 0x01u;
                    ASSERT_NE(HITLS_MTC_VerifySubtreeConsistency(
                                  start, end, n, pLen > 0 ? proof : NULL, pLen,
                                  subHash, rootHash, MTC_TEST_DIGEST_LEN, CRYPT_MD_SHA256),
                              HITLS_PKI_SUCCESS);
                    rootHash[0] ^= 0x01u;
                }
            }
        }
    }

    uint8_t digest[MTC_TEST_DIGEST_LEN];
    uint32_t dLen = sizeof(digest);
    char gotHex[2 * MTC_TEST_DIGEST_LEN + 1];
    ASSERT_EQ(CRYPT_EAL_MdFinal(md, digest, &dLen), CRYPT_SUCCESS);
    BytesToHexLower(digest, dLen, gotHex);
    ASSERT_EQ(strcmp(gotHex, "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"), 0);
EXIT:
    CRYPT_EAL_MdFreeCtx(md);
    BSL_SAL_FREE(tree);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_DRAFT09_ACCUM_COVERING_001
 * @precon PKI MTC, Merkle trees and SHA-256 are enabled.
 * @brief Compute efficient subtree coverings for the draft-09 ranges through size 130.
 * @expect The accumulated covering digest matches the reference vector.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_DRAFT09_ACCUM_COVERING_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    CRYPT_EAL_MdCtx *md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(md != NULL);
    ASSERT_EQ(CRYPT_EAL_MdInit(md), CRYPT_SUCCESS);

    for (uint32_t end = 0; end <= MTC_ACCUM_MAX_N; end++) {
        for (uint32_t start = 0; start <= end; start++) {
            HITLS_MTC_SubtreeRange st[2];
            uint32_t cnt = 0;
            ASSERT_EQ(HITLS_MTC_FindSubtrees(start, end, st, &cnt), HITLS_PKI_SUCCESS);
            ASSERT_EQ(cnt, 2u);
            ASSERT_TRUE(HITLS_MTC_IsValidSubtree(st[0].start, st[0].end));
            ASSERT_TRUE(HITLS_MTC_IsValidSubtree(st[1].start, st[1].end));
            ASSERT_TRUE(st[0].start <= start && start <= st[0].end &&
                        st[0].end == st[1].start && st[1].start <= end && st[1].end == end);

            char line[128];
            int n = snprintf(line, sizeof(line), "[%llu, %llu) [%llu, %llu)\n",
                             (unsigned long long)st[0].start, (unsigned long long)st[0].end,
                             (unsigned long long)st[1].start, (unsigned long long)st[1].end);
            ASSERT_TRUE(n > 0 && (uint32_t)n < sizeof(line));
            ASSERT_EQ(CRYPT_EAL_MdUpdate(md, (const uint8_t *)line, (uint32_t)n), CRYPT_SUCCESS);
        }
    }

    uint8_t digest[MTC_TEST_DIGEST_LEN];
    uint32_t dLen = sizeof(digest);
    char gotHex[2 * MTC_TEST_DIGEST_LEN + 1];
    ASSERT_EQ(CRYPT_EAL_MdFinal(md, digest, &dLen), CRYPT_SUCCESS);
    BytesToHexLower(digest, dLen, gotHex);
    ASSERT_EQ(strcmp(gotHex, "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"), 0);
EXIT:
    CRYPT_EAL_MdFreeCtx(md);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 2. Draft-09 Official Large Subtree Test Vectors (2^48-1, 2^63-1, 2^64-1)
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_DRAFT09_LARGE_SUBTREES_001
 * @precon PKI MTC, Merkle trees and SHA-256 are enabled.
 * @brief Check subtree validity and coverings near the 48-bit, 63-bit and 64-bit limits.
 * @expect The accepted ranges and covering coordinates match the draft-09 vectors.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_DRAFT09_LARGE_SUBTREES_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    /* Valid large subtrees (draft-09 §Subtree Validity) */
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(0, (UINT64_C(1) << 47) + 1));
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(0, (UINT64_C(1) << 48) - 1));
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(0, (UINT64_C(1) << 62) + 1));
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(0, (UINT64_C(1) << 63) - 1));
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(0, (UINT64_C(1) << 63) + 1));
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(0, UINT64_MAX));
    ASSERT_TRUE(HITLS_MTC_IsValidSubtree(UINT64_MAX, UINT64_MAX));

    /* Invalid large subtrees */
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(UINT64_C(1) << 46, (UINT64_C(1) << 47) + 1));
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(UINT64_C(1) << 46, (UINT64_C(1) << 48) - 1));
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(UINT64_C(1) << 61, (UINT64_C(1) << 62) + 1));
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(UINT64_C(1) << 61, (UINT64_C(1) << 63) - 1));
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(UINT64_C(1) << 62, (UINT64_C(1) << 63) + 1));
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(UINT64_C(1) << 62, UINT64_MAX));
    ASSERT_TRUE(!HITLS_MTC_IsValidSubtree(10, 5));

    /* All 15 large covering subtree vectors (draft-09 §Efficient Covering Subtrees) */
    static const struct {
        uint64_t start, end;
        uint64_t lStart, lEnd, rStart, rEnd;
    } kCovering[] = {
        { 0x0ULL, 0x800000000000ULL,
          0x0ULL, 0x400000000000ULL, 0x400000000000ULL, 0x800000000000ULL },
        { 0x500000000000ULL, 0xd00000000000ULL,
          0x400000000000ULL, 0x800000000000ULL, 0x800000000000ULL, 0xd00000000000ULL },
        { 0x7fffffffffffULL, 0x800000000001ULL,
          0x7fffffffffffULL, 0x800000000000ULL, 0x800000000000ULL, 0x800000000001ULL },
        { 0xfffffffffffeULL, 0xffffffffffffULL,
          0xfffffffffffeULL, 0xffffffffffffULL, 0xffffffffffffULL, 0xffffffffffffULL },
        { 0xffffffffffffULL, 0xffffffffffffULL,
          0xffffffffffffULL, 0xffffffffffffULL, 0xffffffffffffULL, 0xffffffffffffULL },
        { 0x0ULL, 0x4000000000000000ULL,
          0x0ULL, 0x2000000000000000ULL, 0x2000000000000000ULL, 0x4000000000000000ULL },
        { 0x2800000000000000ULL, 0x6800000000000000ULL,
          0x2000000000000000ULL, 0x4000000000000000ULL, 0x4000000000000000ULL, 0x6800000000000000ULL },
        { 0x3fffffffffffffffULL, 0x4000000000000001ULL,
          0x3fffffffffffffffULL, 0x4000000000000000ULL, 0x4000000000000000ULL, 0x4000000000000001ULL },
        { 0x7ffffffffffffffeULL, 0x7fffffffffffffffULL,
          0x7ffffffffffffffeULL, 0x7fffffffffffffffULL, 0x7fffffffffffffffULL, 0x7fffffffffffffffULL },
        { 0x7fffffffffffffffULL, 0x7fffffffffffffffULL,
          0x7fffffffffffffffULL, 0x7fffffffffffffffULL, 0x7fffffffffffffffULL, 0x7fffffffffffffffULL },
        { 0x0ULL, 0x8000000000000000ULL,
          0x0ULL, 0x4000000000000000ULL, 0x4000000000000000ULL, 0x8000000000000000ULL },
        { 0x5000000000000000ULL, 0xd000000000000000ULL,
          0x4000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0xd000000000000000ULL },
        { 0x7fffffffffffffffULL, 0x8000000000000001ULL,
          0x7fffffffffffffffULL, 0x8000000000000000ULL, 0x8000000000000000ULL, 0x8000000000000001ULL },
        { 0xfffffffffffffffeULL, 0xffffffffffffffffULL,
          0xfffffffffffffffeULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL },
        { 0xffffffffffffffffULL, 0xffffffffffffffffULL,
          0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL },
    };
    for (uint32_t i = 0; i < sizeof(kCovering) / sizeof(kCovering[0]); i++) {
        HITLS_MTC_SubtreeRange st[2];
        uint32_t cnt = 0;
        ASSERT_EQ(HITLS_MTC_FindSubtrees(kCovering[i].start, kCovering[i].end, st, &cnt), HITLS_PKI_SUCCESS);
        ASSERT_EQ(cnt, 2u);
        ASSERT_EQ(st[0].start, kCovering[i].lStart);
        ASSERT_EQ(st[0].end, kCovering[i].lEnd);
        ASSERT_EQ(st[1].start, kCovering[i].rStart);
        ASSERT_EQ(st[1].end, kCovering[i].rEnd);
    }

    /* Large inclusion proof evaluation does not hang or overflow on size > 2^63 */
    uint8_t leaf[MTC_TEST_DIGEST_LEN] = {0x11};
    uint8_t out[MTC_TEST_DIGEST_LEN];
    uint32_t outLen = sizeof(out);
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(leaf, sizeof(leaf), NULL, 0,
                                           0, 0, (UINT64_C(1) << 63) + 1, CRYPT_MD_SHA256,
                                           out, &outLen),
              HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
    /* Empty subtree inclusion proof must fail (no valid index) */
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(leaf, sizeof(leaf), NULL, 0,
                                           5, 5, 5, CRYPT_MD_SHA256,
                                           out, &outLen),
              HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
EXIT:
    return;
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 3. MTCProof Codec, GREASE, u24 Sigs, & MTCLogEntryExtension Rules
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_PROOF_CODEC_001
 * @precon PKI MTC and Merkle trees are enabled.
 * @brief Round-trip proofs containing extensions, GREASE values and large signature lists.
 * @expect Decoded fields and re-encoded bytes preserve the draft-09 wire representation.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_PROOF_CODEC_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
    /* Valid sorted MTCLogEntryExtensions: type 0x0001 (len 2), type 0x0005 (len 0) */
    uint8_t exts[] = { 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB, 0x00, 0x05, 0x00, 0x00 };
    uint8_t node[MTC_TEST_DIGEST_LEN];
    (void)memset(node, 0x33, sizeof(node));

    /* Ordered cosigners: shorter first ({0x05}), then {0x01, 0x01}, then {0x01, 0x02} (GREASE empty) */
    uint8_t id0[] = { 0x05 };
    uint8_t id1[] = { 0x01, 0x01 };
    uint8_t id2[] = { 0x01, 0x02 };
    uint8_t sig0[] = { 0x10, 0x20, 0x30 };
    uint8_t sig1[] = { 0x40, 0x50 };
    HITLS_MTC_CosignerSig sigs[3] = {
        { { id0, sizeof(id0) }, sig0, sizeof(sig0) },
        { { id1, sizeof(id1) }, sig1, sizeof(sig1) },
        { { id2, sizeof(id2) }, NULL, 0 }, /* GREASE 0-length signature */
    };

    HITLS_MTC_Proof in = {
        .extensions = exts,
        .extensionsLen = sizeof(exts),
        .start = 4,
        .end = 8,
        .inclusionProof = node,
        .inclusionProofLen = sizeof(node),
        .signatures = sigs,
        .signatureCount = 3,
    };

    uint32_t encLen = 0;
    uint8_t *enc = NULL;
    HITLS_MTC_Proof out = {0};

    ASSERT_EQ(HITLS_MTC_ProofEncode(&in, NULL, &encLen), HITLS_PKI_SUCCESS);
    /* 2 + 10 + 12 + 2 + 32 + 3(u24) + (1+1+2+3) + (1+2+2+2) + (1+2+2+0) = 80 */
    ASSERT_EQ(encLen, 80u);
    enc = (uint8_t *)BSL_SAL_Malloc(encLen);
    ASSERT_TRUE(enc != NULL);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&in, enc, &encLen), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_MTC_ProofDecode(enc, encLen, &out), HITLS_PKI_SUCCESS);
    ASSERT_EQ(out.extensionsLen, sizeof(exts));
    ASSERT_EQ(memcmp(out.extensions, exts, sizeof(exts)), 0);
    ASSERT_EQ(out.start, 4u);
    ASSERT_EQ(out.end, 8u);
    ASSERT_EQ(out.inclusionProofLen, MTC_TEST_DIGEST_LEN);
    ASSERT_EQ(out.signatureCount, 3u);
    ASSERT_EQ(out.signatures[2].signatureLen, 0u);
    ASSERT_TRUE(out.signatures[2].signature == NULL);
    HITLS_MTC_ProofClean(&out);
    ASSERT_EQ(out.start, 0u);
    ASSERT_EQ(out.end, 0u);
    ASSERT_TRUE(out.extensions == NULL && out.extensionsLen == 0u);
    ASSERT_TRUE(out.inclusionProof == NULL && out.inclusionProofLen == 0u);
    ASSERT_TRUE(out.signatures == NULL && out.signatureCount == 0u);
    BSL_SAL_FREE(enc);

    /* D3: 255-byte cosigner_id wire round-trip alongside shorter IDs (C22 reuse-after-clean) */
    uint8_t maxCosId[255];
    (void)memset(maxCosId, 0x5A, sizeof(maxCosId));
    uint8_t maxSig[] = { 0xDE, 0xAD, 0xBE, 0xEF };
    HITLS_MTC_CosignerSig maxSigs[2] = {
        { { id0, sizeof(id0) }, sig0, sizeof(sig0) },
        { { maxCosId, sizeof(maxCosId) }, maxSig, sizeof(maxSig) },
    };
    HITLS_MTC_Proof maxIn = {
        .start = 10,
        .end = 12,
        .signatures = maxSigs,
        .signatureCount = 2,
    };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&maxIn, NULL, &encLen), HITLS_PKI_SUCCESS);
    enc = (uint8_t *)BSL_SAL_Malloc(encLen);
    ASSERT_TRUE(enc != NULL);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&maxIn, enc, &encLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ProofDecode(enc, encLen, &out), HITLS_PKI_SUCCESS);
    ASSERT_EQ(out.start, 10u);
    ASSERT_EQ(out.end, 12u);
    ASSERT_EQ(out.signatureCount, 2u);
    ASSERT_EQ(out.signatures[1].cosignerId.idLen, 255u);
    ASSERT_EQ(memcmp(out.signatures[1].cosignerId.id, maxCosId, sizeof(maxCosId)), 0);
    ASSERT_EQ(out.signatures[1].signatureLen, sizeof(maxSig));
    ASSERT_EQ(memcmp(out.signatures[1].signature, maxSig, sizeof(maxSig)), 0);
    HITLS_MTC_ProofClean(&out);
    BSL_SAL_FREE(enc);

    /* Test u24 signatures list > 65535 bytes (2 signatures of 35000 bytes each) */
    uint8_t *bigSig = (uint8_t *)BSL_SAL_Malloc(35000);
    ASSERT_TRUE(bigSig != NULL);
    (void)memset(bigSig, 0x7A, 35000);
    HITLS_MTC_CosignerSig bigSigs[2] = {
        { { id1, sizeof(id1) }, bigSig, 35000 },
        { { id2, sizeof(id2) }, bigSig, 35000 },
    };
    HITLS_MTC_Proof bigIn = {
        .start = 0,
        .end = 2,
        .signatures = bigSigs,
        .signatureCount = 2,
    };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&bigIn, NULL, &encLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(encLen > 70000u);
    enc = (uint8_t *)BSL_SAL_Malloc(encLen);
    ASSERT_TRUE(enc != NULL);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&bigIn, enc, &encLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ProofDecode(enc, encLen, &out), HITLS_PKI_SUCCESS);
    ASSERT_EQ(out.signatureCount, 2u);
    ASSERT_EQ(out.signatures[0].signatureLen, 35000u);
    ASSERT_EQ(out.signatures[1].signatureLen, 35000u);
EXIT:
    BSL_SAL_FREE(bigSig);
    BSL_SAL_FREE(enc);
    HITLS_MTC_ProofClean(&out);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_PROOF_REJECT_001
 * @precon PKI MTC and Merkle trees are enabled.
 * @brief Check cosigner ordering, extension framing and signature list lengths during proof decoding.
 * @expect Noncanonical or incomplete proofs and proofs with trailing data are rejected.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_PROOF_REJECT_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
    HITLS_MTC_Proof out = {0};

    /* 1. Out-of-order cosigner_ids (same len: 0x02 before 0x01) */
    uint8_t badOrder[] = {
        0x00, 0x00, 0,0,0,0,0,4, 0,0,0,0,0,8, 0x00, 0x00,
        0x00, 0x00, 0x0A,
        0x01, 0x02, 0x00, 0x01, 0xAA,
        0x01, 0x01, 0x00, 0x01, 0xBB
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(badOrder, sizeof(badOrder), &out), HITLS_MTC_ERR_PROOF_ORDER);

    /* 2. Duplicate cosigner_id */
    uint8_t dupCosigner[] = {
        0x00, 0x00, 0,0,0,0,0,4, 0,0,0,0,0,8, 0x00, 0x00,
        0x00, 0x00, 0x0A,
        0x01, 0x02, 0x00, 0x01, 0xAA,
        0x01, 0x02, 0x00, 0x01, 0xBB
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(dupCosigner, sizeof(dupCosigner), &out), HITLS_MTC_ERR_PROOF_ORDER);

    /* 3. Unsorted MTCLogEntryExtension (type 0x0002 before 0x0001) */
    uint8_t badExtOrder[] = {
        0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(badExtOrder, sizeof(badExtOrder), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* 4. Duplicate MTCLogEntryExtension type */
    uint8_t dupExt[] = {
        0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(dupExt, sizeof(dupExt), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* 5. Truncated MTCLogEntryExtension payload */
    uint8_t truncExt[] = {
        0x00, 0x05, 0x00, 0x01, 0x00, 0x02, 0xFF,
        0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(truncExt, sizeof(truncExt), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* 6. Trailing byte after proof */
    uint8_t trailing[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(trailing, sizeof(trailing), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* 7. Legacy u16 empty signatures (18 bytes) must be rejected (draft-09 requires u24 = 19 bytes) */
    uint8_t legacyU16[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(legacyU16, sizeof(legacyU16), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* 8. ProofEncode also rejects out-of-order cosigners & invalid extensions */
    uint8_t idA[] = { 0x02 };
    uint8_t idB[] = { 0x01 };
    HITLS_MTC_CosignerSig badSigs[2] = { { { idA, 1 }, NULL, 0 }, { { idB, 1 }, NULL, 0 } };
    HITLS_MTC_Proof badEnc = { .start = 0, .end = 1, .signatures = badSigs, .signatureCount = 2 };
    uint32_t need = 0;
    ASSERT_EQ(HITLS_MTC_ProofEncode(&badEnc, NULL, &need), HITLS_MTC_ERR_PROOF_ORDER);

    uint8_t badExtBytes[] = { 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00 };
    HITLS_MTC_Proof badEncExt = {
        .extensions = badExtBytes, .extensionsLen = sizeof(badExtBytes), .start = 0, .end = 1
    };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&badEncExt, NULL, &need), HITLS_MTC_ERR_PARSE_FAIL);

    /* 9. D3 wire boundaries & truncations */
    /* 0-byte cosigner_id */
    uint8_t zeroCosId[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(zeroCosId, sizeof(zeroCosId), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* Truncated extensions len / start / end / inclusion_proof / cosigner_id / sigData */
    uint8_t minValidProof[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(minValidProof, 0u, &out), HITLS_MTC_ERR_INVALID_PARAM);
    static const uint32_t kTruncLens[] = { 1u, 7u, 13u, 15u, 18u };
    for (uint32_t i = 0; i < sizeof(kTruncLens) / sizeof(kTruncLens[0]); i++) {
        ASSERT_EQ(HITLS_MTC_ProofDecode(minValidProof, kTruncLens[i], &out), HITLS_MTC_ERR_PARSE_FAIL);
    }

    uint8_t truncIncl[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,2, 0x00, 0x20,
        0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(truncIncl, sizeof(truncIncl), &out), HITLS_MTC_ERR_PARSE_FAIL);

    uint8_t truncCosId[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00,
        0x00, 0x00, 0x04, 0x0A, 0x01, 0x02, 0x03
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(truncCosId, sizeof(truncCosId), &out), HITLS_MTC_ERR_PARSE_FAIL);

    uint8_t truncSigData[] = {
        0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,1, 0x00, 0x00,
        0x00, 0x00, 0x06, 0x01, 0x05, 0x00, 0x05, 0xAA, 0xBB
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(truncSigData, sizeof(truncSigData), &out), HITLS_MTC_ERR_PARSE_FAIL);

    /* ProofEncode rejects >= 2^48 start/end and 0 / >255 cosigner_id */
    HITLS_MTC_Proof badRangeEnc = { .start = UINT64_C(1) << 48, .end = (UINT64_C(1) << 48) + 1u };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&badRangeEnc, NULL, &need), HITLS_MTC_ERR_INVALID_PARAM);
    HITLS_MTC_Proof badEndEnc = { .start = 0, .end = UINT64_C(1) << 48 };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&badEndEnc, NULL, &need), HITLS_MTC_ERR_INVALID_PARAM);
    uint8_t overCosId[256];
    (void)memset(overCosId, 0x01, sizeof(overCosId));
    HITLS_MTC_CosignerSig zeroIdSig = { { idA, 0 }, NULL, 0 };
    HITLS_MTC_Proof zeroIdEnc = { .start = 0, .end = 1, .signatures = &zeroIdSig, .signatureCount = 1 };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&zeroIdEnc, NULL, &need), HITLS_MTC_ERR_INVALID_PARAM);
    HITLS_MTC_CosignerSig overIdSig = { { overCosId, sizeof(overCosId) }, NULL, 0 };
    HITLS_MTC_Proof overIdEnc = { .start = 0, .end = 1, .signatures = &overIdSig, .signatureCount = 1 };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&overIdEnc, NULL, &need), HITLS_MTC_ERR_INVALID_PARAM);

    /* 10. C22: mid-decode failure frees temp allocations, leaves *out clean, allows reuse-after-fail & preserves valid out */
    uint8_t midFailProof[] = {
        0x00, 0x06, 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB, /* valid extension (allocated) */
        0,0,0,0,0,4, 0,0,0,0,0,8,
        0x00, 0x04, 0x11, 0x22, 0x33, 0x44,             /* non-empty inclusionProof (allocated) */
        0x00, 0x00, 0x0A,
        0x01, 0x02, 0x00, 0x01, 0xCC,                   /* valid first cosigner */
        0x01, 0x01, 0x00, 0x01, 0xDD                    /* out-of-order second cosigner -> fail */
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(midFailProof, sizeof(midFailProof), &out), HITLS_MTC_ERR_PROOF_ORDER);
    ASSERT_EQ(out.start, 0u);
    ASSERT_EQ(out.end, 0u);
    ASSERT_TRUE(out.extensions == NULL && out.inclusionProof == NULL && out.signatures == NULL);

    /* Reuse-after-fail into same struct succeeds */
    uint8_t validWithSig[] = {
        0x00, 0x00, 0,0,0,0,0,2, 0,0,0,0,0,4, 0x00, 0x00,
        0x00, 0x00, 0x05, 0x01, 0x07, 0x00, 0x01, 0xEE
    };
    ASSERT_EQ(HITLS_MTC_ProofDecode(validWithSig, sizeof(validWithSig), &out), HITLS_PKI_SUCCESS);
    ASSERT_EQ(out.start, 2u);
    ASSERT_EQ(out.end, 4u);
    ASSERT_EQ(out.signatureCount, 1u);

    /* Failing decode on populated struct preserves existing fields without leaking temp allocations */
    ASSERT_EQ(HITLS_MTC_ProofDecode(midFailProof, sizeof(midFailProof), &out), HITLS_MTC_ERR_PROOF_ORDER);
    ASSERT_EQ(out.start, 2u);
    ASSERT_EQ(out.end, 4u);
    ASSERT_EQ(out.signatureCount, 1u);
    ASSERT_TRUE(out.signatures != NULL && out.signatures[0].signatureLen == 1u &&
                out.signatures[0].signature[0] == 0xEEu);

    /* Clean then reuse again */
    HITLS_MTC_ProofClean(&out);
    ASSERT_EQ(HITLS_MTC_ProofDecode(minValidProof, sizeof(minValidProof), &out), HITLS_PKI_SUCCESS);
    ASSERT_EQ(out.start, 0u);
    ASSERT_EQ(out.end, 1u);
EXIT:
    HITLS_MTC_ProofClean(&out);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 4. Log Entry, TBSCertificateLogEntry PEM, Size Cap & DER Malleability
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_LOG_ENTRY_AND_PEM_001
 * @precon PKI MTC, Merkle trees, Ed25519 and SHA-256 are enabled.
 * @brief Compare direct and serialized log entry hashes, check the entry size limit and round-trip PEM if enabled.
 * @expect Hashes agree, oversized entries fail and PEM decoding preserves the entry bytes.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_LOG_ENTRY_AND_PEM_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    CRYPT_EAL_PkeyCtx *subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(subKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(subKey), CRYPT_SUCCESS);

    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &spki, &spkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x03 };
    TestDerBuf tbs = {0};
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 7u, caId, sizeof(caId),
                               spki, spkiLen, NULL, 0, NULL, 0, &tbs));

    uint8_t *entryDer = NULL;
    uint32_t entryDerLen = 0;
    ASSERT_EQ(HITLS_MTC_BuildLogEntry(tbs.data, tbs.len, CRYPT_MD_SHA256, &entryDer, &entryDerLen),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(entryDer != NULL && entryDerLen > 0 && entryDer[0] == 0x30u);

    /* ComputeEntryHash and ComputeEntryHashDirect must match with empty & non-empty extensions */
    uint8_t h1[MTC_TEST_DIGEST_LEN];
    uint8_t h2[MTC_TEST_DIGEST_LEN];
    uint32_t h1Len = sizeof(h1);
    uint32_t h2Len = sizeof(h2);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHash(entryDer, entryDerLen, NULL, 0, CRYPT_MD_SHA256, h1, &h1Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, NULL, 0, CRYPT_MD_SHA256, h2, &h2Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(memcmp(h1, h2, MTC_TEST_DIGEST_LEN), 0);

    uint8_t validExt[] = { 0x00, 0x01, 0x00, 0x03, 0x11, 0x22, 0x33 };
    h1Len = sizeof(h1);
    h2Len = sizeof(h2);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHash(entryDer, entryDerLen, validExt, sizeof(validExt),
                                         CRYPT_MD_SHA256, h1, &h1Len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, validExt, sizeof(validExt),
                                               CRYPT_MD_SHA256, h2, &h2Len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(memcmp(h1, h2, MTC_TEST_DIGEST_LEN), 0);

    /* Oversized MTCLogEntry (> 65535 bytes) rejected */
    uint8_t *hugeExt = (uint8_t *)BSL_SAL_Calloc(1, 65500);
    ASSERT_TRUE(hugeExt != NULL);
    hugeExt[0] = 0x00;
    hugeExt[1] = 0x01;
    hugeExt[2] = (uint8_t)((65496u >> 8) & 0xFFu);
    hugeExt[3] = (uint8_t)(65496u & 0xFFu);
    h1Len = sizeof(h1);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHash(entryDer, entryDerLen, hugeExt, 65500,
                                         CRYPT_MD_SHA256, h1, &h1Len),
              HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE);
    h2Len = sizeof(h2);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, hugeExt, 65500,
                                               CRYPT_MD_SHA256, h2, &h2Len),
              HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE);
    BSL_SAL_FREE(hugeExt);

#if defined(HITLS_BSL_PEM)
    /* Textual encoding: -----BEGIN TBS CERTIFICATE LOG ENTRY----- round-trip */
    uint8_t *pem = NULL;
    uint32_t pemLen = 0;
    uint8_t *decDer = NULL;
    uint32_t decDerLen = 0;
    ASSERT_EQ(HITLS_MTC_EncodeLogEntryPem(entryDer, entryDerLen, &pem, &pemLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(pem != NULL && strstr((const char *)pem, "-----BEGIN TBS CERTIFICATE LOG ENTRY-----") != NULL);
    ASSERT_TRUE(strstr((const char *)pem, "-----END TBS CERTIFICATE LOG ENTRY-----") != NULL);
    ASSERT_EQ(HITLS_MTC_DecodeLogEntryPem(pem, pemLen, &decDer, &decDerLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(decDerLen, entryDerLen);
    ASSERT_EQ(memcmp(decDer, entryDer, entryDerLen), 0);
    BSL_SAL_FREE(pem);
    BSL_SAL_FREE(decDer);
#endif
EXIT:
    BSL_SAL_FREE(entryDer);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs);
    CRYPT_EAL_PkeyFreeCtx(subKey);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_DER_MALLEABILITY_001
 * @precon PKI MTC, Merkle trees, Ed25519 and SHA-256 are enabled.
 * @brief Check DER lengths, unsigned serial numbers, OID components and the TBSCertificate signature algorithm.
 * @expect Only canonical encodings with the required signature algorithm and valid serial range succeed.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_DER_MALLEABILITY_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    /* 1. Non-minimal DER SEQUENCE length (0x81 0x02 instead of 0x02) must be rejected */
    const uint8_t nonMinSeq[] = { 0x30, 0x81, 0x02, 0x05, 0x00 };
    const uint8_t *contents = NULL;
    uint32_t contentsLen = 0;
    ASSERT_EQ(HITLS_MTC_ParseDerSequence(nonMinSeq, sizeof(nonMinSeq), &contents, &contentsLen),
              HITLS_MTC_ERR_INVALID_FORMAT);

    /* Leading zero in length octets (0x82 0x00 0x80) rejected */
    uint8_t leadZeroSeq[4 + 128] = { 0x30, 0x82, 0x00, 0x80 };
    ASSERT_EQ(HITLS_MTC_ParseDerSequence(leadZeroSeq, sizeof(leadZeroSeq), &contents, &contentsLen),
              HITLS_MTC_ERR_INVALID_FORMAT);

    /* T2.7: Consolidated strict DER TLV / U64 / Base-128 OID checks */
    const uint8_t indefLenSeq[] = { 0x30, 0x80, 0x00, 0x00 };
    ASSERT_EQ(HITLS_MTC_ParseDerSequence(indefLenSeq, sizeof(indefLenSeq), &contents, &contentsLen),
              HITLS_MTC_ERR_INVALID_FORMAT);
    const uint8_t highTag[] = { 0x1F, 0x20, 0x00 };
    uint32_t hdrLen = 0, valLen = 0, totLen = 0, consumed = 0;
    ASSERT_TRUE(!BSL_ASN1_ReadDerTlv(highTag, sizeof(highTag), 0, &hdrLen, &valLen, &totLen));

    uint64_t u64Val = 0;
    const uint8_t emptyInt[] = { 0x02, 0x00 };
    const uint8_t nonMinPosInt[] = { 0x02, 0x02, 0x00, 0x7F };
    const uint8_t negInt[] = { 0x02, 0x01, 0xFF };
    const uint8_t over64Int[] = { 0x02, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const uint8_t maxU64Int[] = { 0x02, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    ASSERT_EQ(HITLS_MTC_ReadDerU64(emptyInt, sizeof(emptyInt), &u64Val, &consumed), HITLS_MTC_ERR_INVALID_FORMAT);
    ASSERT_EQ(HITLS_MTC_ReadDerU64(nonMinPosInt, sizeof(nonMinPosInt), &u64Val, &consumed),
              HITLS_MTC_ERR_INVALID_FORMAT);
    ASSERT_EQ(HITLS_MTC_ReadDerU64(negInt, sizeof(negInt), &u64Val, &consumed), HITLS_MTC_ERR_SERIAL_RANGE);
    ASSERT_EQ(HITLS_MTC_ReadDerU64(over64Int, sizeof(over64Int), &u64Val, &consumed), HITLS_MTC_ERR_SERIAL_RANGE);
    ASSERT_EQ(HITLS_MTC_ReadDerU64(maxU64Int, sizeof(maxU64Int), &u64Val, &consumed), HITLS_PKI_SUCCESS);
    ASSERT_EQ(u64Val, UINT64_MAX);
    ASSERT_EQ(consumed, sizeof(maxU64Int));

    const uint8_t badOidLead80[] = { 0x80, 0x01 };
    const uint8_t badOidUnterm[] = { 0x81 };
    const uint8_t badOidOverflow[] = { 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    const uint8_t validOid300[] = { 0x82, 0x2C };
    uint32_t oidOff = 0;
    ASSERT_TRUE(!HITLS_MTC_ReadOidU64(badOidLead80, sizeof(badOidLead80), &oidOff, &u64Val));
    oidOff = 0;
    ASSERT_TRUE(!HITLS_MTC_ReadOidU64(badOidUnterm, sizeof(badOidUnterm), &oidOff, &u64Val));
    oidOff = 0;
    ASSERT_TRUE(!HITLS_MTC_ReadOidU64(badOidOverflow, sizeof(badOidOverflow), &oidOff, &u64Val));
    oidOff = 0;
    ASSERT_TRUE(HITLS_MTC_ReadOidU64(validOid300, sizeof(validOid300), &oidOff, &u64Val));
    ASSERT_EQ(u64Val, 300u);
    ASSERT_EQ(oidOff, sizeof(validOid300));

    /* 2. Direct VerifyCertPlants rejects TBS whose inner signature OID has NULL params or wrong OID */
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    CRYPT_EAL_PkeyCtx *subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(subKey != NULL && CRYPT_EAL_PkeyGen(subKey) == CRYPT_SUCCESS);
    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &spki, &spkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x03 };
    /* id-alg-mtcProof WITH forbidden NULL parameters (05 00) */
    static const uint8_t mtcWithNullParams[] = {
        0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43, 0x05, 0x00
    };
    TestDerBuf badTbs = {0};
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 1u, caId, sizeof(caId), spki, spkiLen,
                               mtcWithNullParams, sizeof(mtcWithNullParams), NULL, 0, &badTbs));

    uint8_t minProof[] = { 0x00, 0x00, 0,0,0,0,0,0, 0,0,0,0,0,2, 0x00, 0x00, 0x00, 0x00, 0x00 };
    HITLS_MTC_VerifyParam vp = {0};
    vp.caId.id = (uint8_t *)(uintptr_t)caId;
    vp.caId.idLen = sizeof(caId);
    vp.hashAlg = CRYPT_MD_SHA256;

    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, badTbs.data, badTbs.len,
                                         minProof, sizeof(minProof), &vp),
              HITLS_MTC_ERR_NOT_MTC_CERT);

    /* 3. High-bit positive 8-byte serial (0x8001_0000_0000_0005, log 0x8001, index 5) succeeds via trusted subtree */
    TestDerBuf highTbs = {0};
    uint64_t highSerial = (UINT64_C(0x8001) << 48) | 5u;
    ASSERT_TRUE(BuildMtcTbsDer(highSerial, caId, sizeof(caId), spki, spkiLen, NULL, 0, NULL, 0, &highTbs));

    uint8_t entryHash[MTC_TEST_DIGEST_LEN];
    uint32_t entryHashLen = sizeof(entryHash);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(highTbs.data, highTbs.len, NULL, 0,
                                               CRYPT_MD_SHA256, entryHash, &entryHashLen), HITLS_PKI_SUCCESS);

    HITLS_MTC_Proof p = { .start = 5, .end = 6 };
    uint8_t pBuf[64];
    uint32_t pBufLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&p, pBuf, &pBufLen), HITLS_PKI_SUCCESS);

    HITLS_MTC_TrustedSubtree ts = {0};
    ts.logNumber = 0x8001u;
    ts.start = 5;
    ts.end = 6;
    (void)memcpy(ts.hash, entryHash, MTC_TEST_DIGEST_LEN);
    ts.hashLen = MTC_TEST_DIGEST_LEN;
    vp.trustedSubtrees = &ts;
    vp.trustedSubtreeCount = 1;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, highTbs.data, highTbs.len,
                                         pBuf, pBufLen, &vp), HITLS_PKI_SUCCESS);

    /* 4. Negative serialNumber in DER (flip leading 0x00 to 0x80 inside serial INTEGER) -> SERIAL_RANGE */
    /* Inside highTbs: SEQUENCE(30 81/82 ...) + version(A0 03 02 01 02) + serial(02 09 00 80 01 ...) */
    uint32_t sOff = (highTbs.data[1] < 0x80u ? 2u : 2u + (highTbs.data[1] & 0x7Fu)) + 5u;
    ASSERT_EQ(highTbs.data[sOff], 0x02u);
    ASSERT_EQ(highTbs.data[sOff + 1u], 0x09u);
    ASSERT_EQ(highTbs.data[sOff + 2u], 0x00u);
    highTbs.data[sOff + 2u] = 0x80u; /* negative */
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, highTbs.data, highTbs.len,
                                         pBuf, pBufLen, &vp), HITLS_MTC_ERR_SERIAL_RANGE);
EXIT:
    BSL_SAL_FREE(spki);
    DerBufFree(&badTbs);
    DerBufFree(&highTbs);
    CRYPT_EAL_PkeyFreeCtx(subKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 5. CosignedSubtree, Multi-Alg Cosigners, Policy, Quorum & Multi-Log
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_COSIGNED_SUBTREE_001
 * @precon PKI MTC and Merkle trees are enabled.
 * @brief Encode a cosigned subtree and check its wire layout, timestamps and identifiers.
 * @expect Encoded fields match the reference bytes and invalid timestamps or identifiers are rejected.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_COSIGNED_SUBTREE_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
    /* caID = 32473.1 -> base-128: 32473 = 0x01 0x7D 0x59 -> 0x81 0xFD 0x59, 0x01 */
    static const uint8_t cosId[] = { 0x81, 0xFD, 0x59, 0x01 };
    uint8_t logId[32];
    uint32_t logIdLen = sizeof(logId);
    ASSERT_EQ(HITLS_MTC_BuildLogId(cosId, sizeof(cosId), 2, logId, &logIdLen), HITLS_PKI_SUCCESS);

    uint8_t hash[MTC_TEST_DIGEST_LEN];
    (void)memset(hash, 0x5A, sizeof(hash));

    uint32_t need = 0;
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 0, logId, logIdLen,
                                             4, 8, hash, sizeof(hash), NULL, &need), HITLS_PKI_SUCCESS);
    uint8_t buf[256];
    uint32_t bufLen = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 0, logId, logIdLen,
                                             4, 8, hash, sizeof(hash), buf, &bufLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(bufLen, need);

    /* Verify exact wire layout: label("subtree/v1\n\0") + "oid/1.3.6.1.4.1.32473.1" + ts=0 +
     * "oid/1.3.6.1.4.1.32473.1.0.2" + start=4 + end=8 + hash */
    ASSERT_EQ(memcmp(buf, "subtree/v1\n\0", 12), 0);
    const char *expCos = "oid/1.3.6.1.4.1.32473.1";
    const char *expLog = "oid/1.3.6.1.4.1.32473.1.0.2";
    uint32_t off = 12;
    ASSERT_EQ(buf[off], strlen(expCos));
    ASSERT_EQ(memcmp(buf + off + 1, expCos, strlen(expCos)), 0);
    off += 1 + (uint32_t)strlen(expCos);
    for (uint32_t i = 0; i < 8; i++) {
        ASSERT_EQ(buf[off + i], 0u);
    }
    off += 8;
    ASSERT_EQ(buf[off], strlen(expLog));
    ASSERT_EQ(memcmp(buf + off + 1, expLog, strlen(expLog)), 0);
    off += 1 + (uint32_t)strlen(expLog);
    ASSERT_EQ(buf[off + 7], 4u);
    ASSERT_EQ(buf[off + 15], 8u);
    ASSERT_EQ(memcmp(buf + off + 16, hash, MTC_TEST_DIGEST_LEN), 0);

    /* Non-zero timestamp is valid iff start == 0 */
    bufLen = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 1700000000ULL, logId, logIdLen,
                                             0, 8, hash, sizeof(hash), buf, &bufLen), HITLS_PKI_SUCCESS);
    bufLen = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 1700000000ULL, logId, logIdLen,
                                             4, 8, hash, sizeof(hash), buf, &bufLen),
              HITLS_MTC_ERR_INVALID_PARAM);

    /* Invalid subtree [3, 5) rejected */
    bufLen = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 0, logId, logIdLen,
                                             3, 5, hash, sizeof(hash), buf, &bufLen),
              HITLS_MTC_ERR_INVALID_PARAM);

    /* Non-canonical OID with leading 0x80 rejected */
    static const uint8_t badOid[] = { 0x80, 0x01 };
    bufLen = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(badOid, sizeof(badOid), 0, logId, logIdLen,
                                             0, 4, hash, sizeof(hash), buf, &bufLen),
              HITLS_MTC_ERR_INVALID_PARAM);

    /* Oversized / wrapping hashLen rejected on both size-query and encode paths */
    bufLen = 0;
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 0, logId, logIdLen,
                                             0, 4, hash, CRYPT_MERKLE_MAX_DIGEST_LEN + 1u,
                                             NULL, &bufLen),
              HITLS_MTC_ERR_INVALID_PARAM);
    bufLen = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildCosignedSubtree(cosId, sizeof(cosId), 0, logId, logIdLen,
                                             0, 4, hash, UINT32_MAX - 10u,
                                             buf, &bufLen),
              HITLS_MTC_ERR_INVALID_PARAM);
EXIT:
    return;
#endif
}
/* END_CASE */
#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && \
    defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_ECDSA) && \
    defined(HITLS_CRYPTO_SHA256) && defined(HITLS_CRYPTO_SHA512)


typedef struct {
    const uint8_t *needId;
    uint32_t needIdLen;
    uint32_t minCount;
    uint32_t calls;
} TestPolicyState;

static bool CustomCosignerPolicyCb(const HITLS_MTC_TrustAnchorId *verifiedIds,
                                   uint32_t verifiedCount, void *userData)
{
    TestPolicyState *st = (TestPolicyState *)userData;
    st->calls++;
    if (verifiedCount < st->minCount) {
        return false;
    }
    for (uint32_t i = 0; i < verifiedCount; i++) {
        if (verifiedIds[i].idLen == st->needIdLen &&
            memcmp(verifiedIds[i].id, st->needId, st->needIdLen) == 0) {
            return true;
        }
    }
    return false;
}

#endif

/**
 * @test UT_PKI_MTC_VERIFY_STANDALONE_001
 * @precon PKI MTC, Merkle trees, Ed25519, ECDSA, SHA-256 and SHA-512 are enabled.
 * @brief Verify standalone certificates with different logs, cosigner quorums and custom policies.
 * @expect Only valid signatures from recognized cosigners count toward the configured policy.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_VERIFY_STANDALONE_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_ECDSA) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);

    CRYPT_EAL_PkeyCtx *subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    CRYPT_EAL_PkeyCtx *caKeyEd = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    CRYPT_EAL_PkeyCtx *witKeyEc = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    HITLS_MTC_TrustStore *regTs = NULL;
    uint8_t *mixEnc = NULL;
    ASSERT_TRUE(subKey != NULL && caKeyEd != NULL && witKeyEc != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(subKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKeyEd), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(witKeyEc, CRYPT_ECC_NISTP256), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(witKeyEc), CRYPT_SUCCESS);

    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &spki, &spkiLen));

    /* Shorter-first ordered IDs: caId (2 bytes), witnessId (3 bytes), greaseId (4 bytes) */
    uint8_t caId[] = { 0x0A, 0x01 };
    uint8_t witId[] = { 0x0A, 0x02, 0x01 };
    uint8_t greaseId[] = { 0x0A, 0x7F, 0x7F, 0x01 };

    /* Test multi-log derivation with log_number = 1 and log_number = 2 using the SAME VerifyParam! */
    for (uint16_t logNum = 1; logNum <= 2; logNum++) {
        TestDerBuf tbs = {0};
        uint64_t serial = ((uint64_t)logNum << 48) | 0u;
        ASSERT_TRUE(BuildMtcTbsDer(serial, caId, sizeof(caId), spki, spkiLen, NULL, 0, NULL, 0, &tbs));

        uint8_t entryHash[MTC_TEST_DIGEST_LEN];
        uint32_t entryHashLen = sizeof(entryHash);
        ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, NULL, 0,
                                                   CRYPT_MD_SHA256, entryHash, &entryHashLen), HITLS_PKI_SUCCESS);

        uint8_t logId[32];
        uint32_t logIdLen = sizeof(logId);
        ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), logNum, logId, &logIdLen), HITLS_PKI_SUCCESS);

        uint8_t *caSig = NULL, *witSig = NULL;
        uint32_t caSigLen = 0, witSigLen = 0;
        ASSERT_TRUE(SignCosignedSubtree(caKeyEd, CRYPT_MD_SHA512, caId, sizeof(caId),
                                        logId, logIdLen, 0, 1, entryHash, entryHashLen, &caSig, &caSigLen));
        ASSERT_TRUE(SignCosignedSubtree(witKeyEc, CRYPT_MD_SHA256, witId, sizeof(witId),
                                        logId, logIdLen, 0, 1, entryHash, entryHashLen, &witSig, &witSigLen));

        /* Proof with CA + witness + GREASE (0-length unrecognized cosigner) */
        HITLS_MTC_CosignerSig sigs[3] = {
            { { caId, sizeof(caId) }, caSig, caSigLen },
            { { witId, sizeof(witId) }, witSig, witSigLen },
            { { greaseId, sizeof(greaseId) }, NULL, 0 },
        };
        HITLS_MTC_Proof proof = { .start = 0, .end = 1, .signatures = sigs, .signatureCount = 3 };
        uint8_t pBuf[512];
        uint32_t pBufLen = sizeof(pBuf);
        ASSERT_EQ(HITLS_MTC_ProofEncode(&proof, pBuf, &pBufLen), HITLS_PKI_SUCCESS);

        HITLS_MTC_Cosigner cosigners[2] = {
            { .cosignerId = { caId, sizeof(caId) }, .pubKey = caKeyEd, .sigAlgCid = BSL_CID_ED25519 },
            { .cosignerId = { witId, sizeof(witId) }, .pubKey = witKeyEc, .sigAlgCid = BSL_CID_ECDSAWITHSHA256 },
        };
        HITLS_MTC_VerifyParam vp = {0};
        vp.caId.id = caId;
        vp.caId.idLen = sizeof(caId);
        vp.hashAlg = CRYPT_MD_SHA256;
        vp.cosigners = cosigners;
        vp.cosignerCount = 2;
        vp.minCosignerCount = 2;

        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, pBuf, pBufLen, &vp),
                  HITLS_PKI_SUCCESS);

        /* Quorum 3 fails when only 2 recognized cosigners verified (GREASE ignored) */
        vp.minCosignerCount = 3;
        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, pBuf, pBufLen, &vp),
                  HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

        /* Custom cosigner policy callback */
        TestPolicyState ps = { witId, sizeof(witId), 2, 0 };
        vp.minCosignerCount = 99; /* overridden by callback */
        vp.cosignerPolicyCb = CustomCosignerPolicyCb;
        vp.cosignerPolicyArg = &ps;
        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, pBuf, pBufLen, &vp),
                  HITLS_PKI_SUCCESS);
        ASSERT_EQ(ps.calls, 1u);

        /* Witness-only proof (missing CA cosigner) must fail by default, pass only if allowWithoutCaCosigner=true */
        HITLS_MTC_Proof witOnly = { .start = 0, .end = 1, .signatures = &sigs[1], .signatureCount = 1 };
        uint32_t wLen = sizeof(pBuf);
        ASSERT_EQ(HITLS_MTC_ProofEncode(&witOnly, pBuf, &wLen), HITLS_PKI_SUCCESS);
        vp.cosignerPolicyCb = NULL;
        vp.minCosignerCount = 1;
        vp.allowWithoutCaCosigner = false;
        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, pBuf, wLen, &vp),
                  HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        vp.allowWithoutCaCosigner = true;
        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, pBuf, wLen, &vp),
                  HITLS_PKI_SUCCESS);

        /* D3: Mixing non-empty unknown 40B and 255B cosigner sigs does not break valid quorum or inflate quorum */
        uint8_t unk40Id[40];
        uint8_t unk255Id[255];
        uint8_t fakeSig[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
        (void)memset(unk40Id, 0x2A, sizeof(unk40Id));
        (void)memset(unk255Id, 0x3B, sizeof(unk255Id));
        HITLS_MTC_CosignerSig mixSigs[5] = {
            { { caId, sizeof(caId) }, caSig, caSigLen },
            { { witId, sizeof(witId) }, witSig, witSigLen },
            { { greaseId, sizeof(greaseId) }, NULL, 0 },
            { { unk40Id, sizeof(unk40Id) }, fakeSig, sizeof(fakeSig) },
            { { unk255Id, sizeof(unk255Id) }, fakeSig, sizeof(fakeSig) },
        };
        HITLS_MTC_Proof mixProof = { .start = 0, .end = 1, .signatures = mixSigs, .signatureCount = 5 };
        uint32_t mixLen = 0;
        ASSERT_EQ(HITLS_MTC_ProofEncode(&mixProof, NULL, &mixLen), HITLS_PKI_SUCCESS);
        mixEnc = (uint8_t *)BSL_SAL_Malloc(mixLen);
        ASSERT_TRUE(mixEnc != NULL);
        ASSERT_EQ(HITLS_MTC_ProofEncode(&mixProof, mixEnc, &mixLen), HITLS_PKI_SUCCESS);
        vp.allowWithoutCaCosigner = false;
        vp.minCosignerCount = 2;
        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, mixEnc, mixLen, &vp),
                  HITLS_PKI_SUCCESS);
        vp.minCosignerCount = 3;
        ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs.data, tbs.len, mixEnc, mixLen, &vp),
                  HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        BSL_SAL_FREE(mixEnc);

        BSL_SAL_FREE(caSig);
        BSL_SAL_FREE(witSig);
        DerBufFree(&tbs);
    }

    /* D3: TrustStoreAddCosigner accepts 1B and 32B canonical OIDs and rejects 0B, 33B, 0x80, unterminated */
    regTs = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(regTs != NULL);
    uint8_t oid1[1] = { 0x05 };
    uint8_t oid32[32];
    uint8_t oid33[33];
    uint8_t oidBad80[2] = { 0x80, 0x01 };
    uint8_t oidUnterm[1] = { 0x81 };
    (void)memset(oid32, 0x01, sizeof(oid32));
    (void)memset(oid33, 0x01, sizeof(oid33));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(regTs, oid1, sizeof(oid1), caKeyEd, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(regTs, oid32, sizeof(oid32), caKeyEd, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(regTs, oid1, 0, caKeyEd, CRYPT_MD_MAX), HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(regTs, oid33, sizeof(oid33), caKeyEd, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(regTs, oidBad80, sizeof(oidBad80), caKeyEd, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(regTs, oidUnterm, sizeof(oidUnterm), caKeyEd, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
    HITLS_MTC_TrustStoreFree(regTs);
    regTs = NULL;

#ifdef HITLS_CRYPTO_MLDSA
    /* ML-DSA-44 CA cosigner (primary post-quantum cosigner in draft-09 §Signature Format) */
    CRYPT_EAL_PkeyCtx *mlKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    ASSERT_TRUE(mlKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(mlKey, CRYPT_MLDSA_TYPE_MLDSA_44), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(mlKey), CRYPT_SUCCESS);

    TestDerBuf mlTbs = {0};
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 9u, caId, sizeof(caId), spki, spkiLen,
                               NULL, 0, NULL, 0, &mlTbs));
    uint8_t mlEntryHash[MTC_TEST_DIGEST_LEN];
    uint32_t mlEntryHashLen = sizeof(mlEntryHash);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(mlTbs.data, mlTbs.len, NULL, 0,
                                               CRYPT_MD_SHA256, mlEntryHash, &mlEntryHashLen), HITLS_PKI_SUCCESS);
    uint8_t log1[32];
    uint32_t log1Len = sizeof(log1);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, log1, &log1Len), HITLS_PKI_SUCCESS);
    uint8_t *mlSig = NULL;
    uint32_t mlSigLen = 0;
    ASSERT_TRUE(SignCosignedSubtree(mlKey, (CRYPT_MD_AlgId)BSL_CID_UNKNOWN, caId, sizeof(caId),
                                    log1, log1Len, 9, 10, mlEntryHash, mlEntryHashLen, &mlSig, &mlSigLen));

    HITLS_MTC_CosignerSig mlCSig = { { caId, sizeof(caId) }, mlSig, mlSigLen };
    HITLS_MTC_Proof mlProof = { .start = 9, .end = 10, .signatures = &mlCSig, .signatureCount = 1 };
    uint32_t mlEncLen = 0;
    ASSERT_EQ(HITLS_MTC_ProofEncode(&mlProof, NULL, &mlEncLen), HITLS_PKI_SUCCESS);
    uint8_t *mlEnc = (uint8_t *)BSL_SAL_Malloc(mlEncLen);
    ASSERT_TRUE(mlEnc != NULL);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&mlProof, mlEnc, &mlEncLen), HITLS_PKI_SUCCESS);

    HITLS_MTC_Cosigner mlCos = {
        .cosignerId = { caId, sizeof(caId) },
        .pubKey = mlKey,
        .sigAlgCid = BSL_CID_ML_DSA_44
    };
    HITLS_MTC_VerifyParam mlVp = {0};
    mlVp.caId.id = caId;
    mlVp.caId.idLen = sizeof(caId);
    mlVp.hashAlg = CRYPT_MD_SHA256;
    mlVp.cosigners = &mlCos;
    mlVp.cosignerCount = 1;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, mlTbs.data, mlTbs.len, mlEnc, mlEncLen, &mlVp),
              HITLS_PKI_SUCCESS);

    /* Corrupting a single byte of ML-DSA-44 signature fails */
    mlEnc[mlEncLen - 1] ^= 0x01u;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, mlTbs.data, mlTbs.len, mlEnc, mlEncLen, &mlVp),
              HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    BSL_SAL_FREE(mlEnc);
    BSL_SAL_FREE(mlSig);
    DerBufFree(&mlTbs);
    CRYPT_EAL_PkeyFreeCtx(mlKey);
#endif
EXIT:
    BSL_SAL_FREE(mixEnc);
    HITLS_MTC_TrustStoreFree(regTs);
    BSL_SAL_FREE(spki);
    CRYPT_EAL_PkeyFreeCtx(subKey);
    CRYPT_EAL_PkeyFreeCtx(caKeyEd);
    CRYPT_EAL_PkeyFreeCtx(witKeyEc);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_VERIFY_TRUSTED_SUBTREE_AND_REVOCATION_001
 * @precon PKI MTC, Merkle trees, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Verify certificates against trusted subtree roots and revoked serial ranges.
 * @expect Matching roots permit verification. Conflicting roots and revoked serials fail verification.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_VERIFY_TRUSTED_SUBTREE_AND_REVOCATION_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);

    /* SplitSerial rejects log_number == 0 */
    uint16_t ln = 0;
    uint64_t idx = 0;
    ASSERT_EQ(HITLS_MTC_SplitSerial(42u, &ln, &idx), HITLS_MTC_ERR_LOG_NUMBER_ZERO);
    ASSERT_EQ(HITLS_MTC_SplitSerial((UINT64_C(3) << 48) | 99u, &ln, &idx), HITLS_PKI_SUCCESS);
    ASSERT_EQ(ln, 3u);
    ASSERT_EQ(idx, 99u);

    CRYPT_EAL_PkeyCtx *subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    CRYPT_EAL_PkeyCtx *caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(subKey != NULL && caKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(subKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);

    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &spki, &spkiLen));

    uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x05 };
    uint64_t serialLog1 = (UINT64_C(1) << 48) | 5u;
    uint64_t serialLog2 = (UINT64_C(2) << 48) | 5u;
    TestDerBuf tbs1 = {0}, tbs2 = {0};
    ASSERT_TRUE(BuildMtcTbsDer(serialLog1, caId, sizeof(caId), spki, spkiLen, NULL, 0, NULL, 0, &tbs1));
    ASSERT_TRUE(BuildMtcTbsDer(serialLog2, caId, sizeof(caId), spki, spkiLen, NULL, 0, NULL, 0, &tbs2));

    uint8_t h1[MTC_TEST_DIGEST_LEN], h2[MTC_TEST_DIGEST_LEN];
    uint32_t h1Len = sizeof(h1), h2Len = sizeof(h2);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs1.data, tbs1.len, NULL, 0, CRYPT_MD_SHA256, h1, &h1Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs2.data, tbs2.len, NULL, 0, CRYPT_MD_SHA256, h2, &h2Len),
              HITLS_PKI_SUCCESS);

    /* Sign tbs1 with valid CA cosigner so we can prove trusted subtree mismatch is terminal! */
    uint8_t logId1[32];
    uint32_t logId1Len = sizeof(logId1);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId1, &logId1Len), HITLS_PKI_SUCCESS);
    uint8_t *caSig = NULL;
    uint32_t caSigLen = 0;
    ASSERT_TRUE(SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId1, logId1Len, 5, 6, h1, h1Len, &caSig, &caSigLen));
    HITLS_MTC_CosignerSig cs = { { caId, sizeof(caId) }, caSig, caSigLen };
    HITLS_MTC_Proof p1 = { .start = 5, .end = 6, .signatures = &cs, .signatureCount = 1 };
    HITLS_MTC_Proof p2 = { .start = 5, .end = 6 };
    uint8_t p1Buf[256], p2Buf[64];
    uint32_t p1Len = sizeof(p1Buf), p2Len = sizeof(p2Buf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&p1, p1Buf, &p1Len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&p2, p2Buf, &p2Len), HITLS_PKI_SUCCESS);

    HITLS_MTC_Cosigner cos = {
        .cosignerId = { caId, sizeof(caId) },
        .pubKey = caKey,
        .sigAlgCid = BSL_CID_ED25519
    };
    HITLS_MTC_TrustedSubtree ts[2] = {0};
    ts[0].logNumber = 1;
    ts[0].start = 5;
    ts[0].end = 6;
    (void)memcpy(ts[0].hash, h1, MTC_TEST_DIGEST_LEN);
    ts[0].hashLen = MTC_TEST_DIGEST_LEN;
    ts[1].logNumber = 2;
    ts[1].start = 5;
    ts[1].end = 6;
    (void)memcpy(ts[1].hash, h2, MTC_TEST_DIGEST_LEN);
    ts[1].hashLen = MTC_TEST_DIGEST_LEN;

    HITLS_MTC_VerifyParam vp = {0};
    vp.caId.id = caId;
    vp.caId.idLen = sizeof(caId);
    vp.hashAlg = CRYPT_MD_SHA256;
    vp.cosigners = &cos;
    vp.cosignerCount = 1;
    vp.trustedSubtrees = ts;
    vp.trustedSubtreeCount = 2;

    /* Valid trusted subtree match on log 1 and log 2 */
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs1.data, tbs1.len, p1Buf, p1Len, &vp),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs2.data, tbs2.len, p2Buf, p2Len, &vp),
              HITLS_PKI_SUCCESS);

    /* Full 64-bit serial revocation: revoking log 1 index [4..6] MUST revoke serialLog1 but NOT serialLog2! */
    HITLS_MTC_SerialRange rev = { (UINT64_C(1) << 48) | 4u, (UINT64_C(1) << 48) | 6u };
    vp.revokedRanges = &rev;
    vp.revokedRangeCount = 1;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs1.data, tbs1.len, p1Buf, p1Len, &vp),
              HITLS_MTC_ERR_REVOKED);
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs2.data, tbs2.len, p2Buf, p2Len, &vp),
              HITLS_PKI_SUCCESS);

    /* minSerial and maxSerial bounds */
    vp.revokedRanges = NULL;
    vp.revokedRangeCount = 0;
    vp.minSerial = serialLog1 + 1u;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs1.data, tbs1.len, p1Buf, p1Len, &vp),
              HITLS_MTC_ERR_REVOKED);
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs2.data, tbs2.len, p2Buf, p2Len, &vp),
              HITLS_PKI_SUCCESS);
    vp.minSerial = serialLog1;
    vp.maxSerial = serialLog2 - 1u;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs1.data, tbs1.len, p1Buf, p1Len, &vp),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs2.data, tbs2.len, p2Buf, p2Len, &vp),
              HITLS_MTC_ERR_REVOKED);
    vp.minSerial = 0;
    vp.maxSerial = 0;

    /* Trusted subtree hash mismatch is TERMINAL (must NOT fall back to valid CA cosigner sig!) */
    ts[0].hash[0] ^= 0xFFu;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, tbs1.data, tbs1.len, p1Buf, p1Len, &vp),
              HITLS_MTC_ERR_LANDMARK_MISMATCH);
EXIT:
    BSL_SAL_FREE(caSig);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs1);
    DerBufFree(&tbs2);
    CRYPT_EAL_PkeyFreeCtx(subKey);
    CRYPT_EAL_PkeyFreeCtx(caKey);
#endif
}
/* END_CASE */
#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE)


/* ════════════════════════════════════════════════════════════════════
 * 6. MTC CA X.509 Representation & RFC 9925 Unsigned Certificates
 * ════════════════════════════════════════════════════════════════════ */

#ifdef HITLS_PKI_X509_VFY
static void TestListNoopFree(void *data)
{
    (void)data;
}
#endif

static bool BuildMtcCaCertDerEx(const uint8_t *caId, uint32_t caIdLen,
                                const uint8_t *spkiDer, uint32_t spkiLen,
                                const uint8_t *caSigAlgDer, uint32_t caSigAlgLen,
                                uint64_t minSerial, uint64_t maxSerial,
                                bool extCritical, bool isCa, bool hasKeyCertSign, bool hasCrlSign,
                                bool unsignedCert, const uint8_t *ski, uint32_t skiLen,
                                TestDerBuf *outCert)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t peMtcCaOid[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26};
    static const uint8_t skiOid[] = {0x55, 0x1D, 0x0E};
    static const uint8_t bcTrueExt[] = {
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF
    };
    static const uint8_t bcFalseExt[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00
    };
    const uint8_t kuCertSignExt[] = {
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02,
        hasCrlSign ? 0x01 : 0x02, hasCrlSign ? 0x06 : 0x04
    };
    static const uint8_t kuDigSigOnlyExt[] = {
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80
    };

    /* MTCCertificationAuthority ::= SEQUENCE { sigAlg, minSerial, maxSerial } */
    TestDerBuf mtcValBody = {0}, mtcValSeq = {0}, mtcExtBody = {0}, mtcExt = {0};
    TestDerBuf skiInner = {0}, skiExtBody = {0}, skiExt = {0};
    TestDerBuf name = {0}, exts = {0}, extSeq = {0}, tbsBody = {0}, tbs = {0};
    uint8_t boolTrue = 0xFFu;
    bool ok = DerAppendRaw(&mtcValBody, caSigAlgDer, caSigAlgLen) &&
              DerAppendU64Int(&mtcValBody, minSerial) &&
              DerAppendU64Int(&mtcValBody, maxSerial) &&
              DerAppendTlv(&mtcValSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           mtcValBody.data, mtcValBody.len) &&
              DerAppendTlv(&mtcExtBody, BSL_ASN1_TAG_OBJECT_ID, peMtcCaOid, sizeof(peMtcCaOid)) &&
              (!extCritical || DerAppendTlv(&mtcExtBody, BSL_ASN1_TAG_BOOLEAN, &boolTrue, 1)) &&
              DerAppendTlv(&mtcExtBody, BSL_ASN1_TAG_OCTETSTRING, mtcValSeq.data, mtcValSeq.len) &&
              DerAppendTlv(&mtcExt, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           mtcExtBody.data, mtcExtBody.len) &&
              BuildTrustAnchorNameDer(caId, caIdLen, &name) &&
              DerAppendRaw(&exts, isCa ? bcTrueExt : bcFalseExt, isCa ? sizeof(bcTrueExt) : sizeof(bcFalseExt)) &&
              DerAppendRaw(&exts, hasKeyCertSign ? kuCertSignExt : kuDigSigOnlyExt,
                           hasKeyCertSign ? sizeof(kuCertSignExt) : sizeof(kuDigSigOnlyExt)) &&
              DerAppendRaw(&exts, mtcExt.data, mtcExt.len);
    if (ok && ski != NULL && skiLen > 0) {
        ok = DerAppendTlv(&skiInner, BSL_ASN1_TAG_OCTETSTRING, ski, skiLen) &&
             DerAppendTlv(&skiExtBody, BSL_ASN1_TAG_OBJECT_ID, skiOid, sizeof(skiOid)) &&
             DerAppendTlv(&skiExtBody, BSL_ASN1_TAG_OCTETSTRING, skiInner.data, skiInner.len) &&
             DerAppendTlv(&skiExt, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                          skiExtBody.data, skiExtBody.len) &&
             DerAppendRaw(&exts, skiExt.data, skiExt.len);
    }
    if (ok) {
        ok = DerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, exts.data, exts.len) &&
             DerAppendRaw(&tbsBody, v3Der, sizeof(v3Der)) &&
             DerAppendU64Int(&tbsBody, 1u) &&
             DerAppendRaw(&tbsBody, g_unsignedAlgDer, sizeof(g_unsignedAlgDer)) &&
             DerAppendRaw(&tbsBody, name.data, name.len) &&
             DerAppendRaw(&tbsBody, g_validityDer, sizeof(g_validityDer)) &&
             DerAppendRaw(&tbsBody, name.data, name.len) &&
             DerAppendRaw(&tbsBody, spkiDer, spkiLen) &&
             DerAppendTlv(&tbsBody, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
                          extSeq.data, extSeq.len) &&
             DerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                          tbsBody.data, tbsBody.len);
    }
    if (ok) {
        uint8_t dummySig[4] = {0x01, 0x02, 0x03, 0x04};
        ok = WrapX509CertDer(tbs.data, tbs.len, g_unsignedAlgDer, sizeof(g_unsignedAlgDer),
                             unsignedCert ? NULL : dummySig, unsignedCert ? 0 : sizeof(dummySig), 0, outCert);
    }
    DerBufFree(&mtcValBody);
    DerBufFree(&mtcValSeq);
    DerBufFree(&mtcExtBody);
    DerBufFree(&mtcExt);
    DerBufFree(&skiInner);
    DerBufFree(&skiExtBody);
    DerBufFree(&skiExt);
    DerBufFree(&name);
    DerBufFree(&exts);
    DerBufFree(&extSeq);
    DerBufFree(&tbsBody);
    DerBufFree(&tbs);
    return ok;
}

static bool BuildMtcCaCertDer(const uint8_t *caId, uint32_t caIdLen,
                              const uint8_t *spkiDer, uint32_t spkiLen,
                              const uint8_t *caSigAlgDer, uint32_t caSigAlgLen,
                              uint64_t minSerial, uint64_t maxSerial,
                              bool extCritical, bool isCa, bool hasKeyCertSign,
                              bool unsignedCert, TestDerBuf *outCert)
{
    return BuildMtcCaCertDerEx(caId, caIdLen, spkiDer, spkiLen, caSigAlgDer, caSigAlgLen,
                               minSerial, maxSerial, extCritical, isCa, hasKeyCertSign, false,
                               unsignedCert, NULL, 0, outCert);
}

#endif

/**
 * @test UT_PKI_MTC_CA_CERT_PARSE_001
 * @precon PKI MTC, Merkle trees, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Parse the MTC CA extension and check the certificate representation for unsigned CAs.
 * @expect Valid CA parameters are recovered and malformed CA representations are rejected.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_CA_CERT_PARSE_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *caKey = NULL;
    CRYPT_EAL_PkeyCtx *subKey = NULL;
    uint8_t *caSpki = NULL, *subSpki = NULL;
    uint32_t caSpkiLen = 0, subSpkiLen = 0;
    TestDerBuf caCertDer = {0}, leafTbsOk = {0}, leafTbsOld = {0};
    HITLS_X509_Cert *caCert = NULL;
    HITLS_MTC_CaInfo info = {0};
    uint8_t *sig = NULL;
    uint32_t sigLen = 0;

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL && subKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(subKey), CRYPT_SUCCESS);

    ASSERT_TRUE(EncodeKeySpkiDer(caKey, &caSpki, &caSpkiLen));
    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &subSpki, &subSpkiLen));

    uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x09 };
    /* Ed25519 AlgorithmIdentifier: 30 05 06 03 2B 65 70 */
    static const uint8_t ed25519AlgDer[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
    /* ECDSA-SHA256 AlgorithmIdentifier (mismatched with Ed25519 key) */
    static const uint8_t ecdsaSha256AlgDer[] = {
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02
    };

    uint64_t minSer = MTC_MIN_SERIAL + 10u;
    uint64_t maxSer = (UINT64_C(4) << 48) - 1u;

    /* 1. Valid RFC 9925 unsigned MTC CA cert parses cleanly */
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen,
                                  ed25519AlgDer, sizeof(ed25519AlgDer),
                                  minSer, maxSer, true, true, true, true, &caCertDer));
    BSL_Buffer caBuf = { caCertDer.data, caCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &caBuf, &caCert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_MTC_ParseCaCert(caCert, &info), HITLS_PKI_SUCCESS);
    ASSERT_EQ(info.caId.idLen, sizeof(caId));
    ASSERT_EQ(memcmp(info.caId.id, caId, sizeof(caId)), 0);
    ASSERT_EQ(info.hashAlg, CRYPT_MD_SHA256);
    ASSERT_EQ(info.sigAlgCid, BSL_CID_ED25519);
    ASSERT_EQ(info.minSerial, minSer);
    ASSERT_EQ(info.maxSerial, maxSer);
    ASSERT_TRUE(info.pubKey != NULL);

    /* Use parsed CaInfo directly to verify an MTC cert (inside [minSer, maxSer] succeeds, below minSer revokes!) */
    ASSERT_TRUE(BuildMtcTbsDer(minSer, caId, sizeof(caId), subSpki, subSpkiLen, NULL, 0, NULL, 0, &leafTbsOk));
    ASSERT_TRUE(BuildMtcTbsDer(minSer - 1u, caId, sizeof(caId), subSpki, subSpkiLen, NULL, 0, NULL, 0, &leafTbsOld));

    uint8_t eh[MTC_TEST_DIGEST_LEN];
    uint32_t ehLen = sizeof(eh);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(leafTbsOk.data, leafTbsOk.len, NULL, 0,
                                               CRYPT_MD_SHA256, eh, &ehLen), HITLS_PKI_SUCCESS);
    uint8_t logId[32];
    uint32_t logIdLen = sizeof(logId);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId, &logIdLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId, logIdLen, 10, 11, eh, ehLen, &sig, &sigLen));
    HITLS_MTC_CosignerSig cs = { { caId, sizeof(caId) }, sig, sigLen };
    HITLS_MTC_Proof pr = { .start = 10, .end = 11, .signatures = &cs, .signatureCount = 1 };
    uint8_t pBuf[256];
    uint32_t pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pr, pBuf, &pLen), HITLS_PKI_SUCCESS);

    HITLS_MTC_Cosigner cos = {
        .cosignerId = info.caId,
        .pubKey = info.pubKey,
        .sigAlgCid = info.sigAlgCid,
        .mdAlg = info.sigMdAlg,
        .mgfMdAlg = info.sigMgfMdAlg,
        .pssSaltLen = info.pssSaltLen,
        .hasPssSaltLen = info.hasPssSaltLen
    };
    HITLS_MTC_VerifyParam vp = {0};
    vp.caId = info.caId;
    vp.hashAlg = info.hashAlg;
    vp.cosigners = &cos;
    vp.cosignerCount = 1;
    vp.minSerial = info.minSerial;
    vp.maxSerial = info.maxSerial;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, leafTbsOk.data, leafTbsOk.len, pBuf, pLen, &vp),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, leafTbsOld.data, leafTbsOld.len, pBuf, pLen, &vp),
              HITLS_MTC_ERR_REVOKED);

#ifdef HITLS_PKI_X509_VFY
    /* 2. Standard X.509 verify MUST reject the MTC CA cert (critical extension + id-alg-unsigned) */
    HITLS_X509_StoreCtx *store = HITLS_X509_StoreCtxNew();
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, caCert, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(chain, caCert, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_NE(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);
    BSL_LIST_DeleteAll(chain, TestListNoopFree);
    BSL_SAL_FREE(chain);
    HITLS_X509_StoreCtxFree(store);
#endif

    /* 3. Negative MTC CA cert cases */
    static const struct {
        bool extCrit, isCa, ku, isUnsigned, wrongAlg;
        uint64_t minS, maxS;
    } kNeg[] = {
        { false, true, true, true, false, MTC_MIN_SERIAL, MTC_MAX_SERIAL },       /* non-critical ext */
        { true, false, true, true, false, MTC_MIN_SERIAL, MTC_MAX_SERIAL },       /* cA=FALSE */
        { true, true, false, true, false, MTC_MIN_SERIAL, MTC_MAX_SERIAL },       /* missing keyCertSign */
        { true, true, true, false, false, MTC_MIN_SERIAL, MTC_MAX_SERIAL },       /* unsigned with non-empty sig */
        { true, true, true, true, true, MTC_MIN_SERIAL, MTC_MAX_SERIAL },         /* sigAlg mismatches pubKey */
        { true, true, true, true, false, MTC_MIN_SERIAL - 1u, MTC_MAX_SERIAL },   /* minSerial < 2^48 */
        { true, true, true, true, false, MTC_MIN_SERIAL, MTC_MIN_SERIAL - 1u },   /* maxSerial < 2^48 */
    };
    for (uint32_t i = 0; i < sizeof(kNeg) / sizeof(kNeg[0]); i++) {
        TestDerBuf badDer = {0};
        HITLS_X509_Cert *badCert = NULL;
        HITLS_MTC_CaInfo badInfo = {0};
        ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen,
                                      kNeg[i].wrongAlg ? ecdsaSha256AlgDer : ed25519AlgDer,
                                      kNeg[i].wrongAlg ? sizeof(ecdsaSha256AlgDer) : sizeof(ed25519AlgDer),
                                      kNeg[i].minS, kNeg[i].maxS,
                                      kNeg[i].extCrit, kNeg[i].isCa, kNeg[i].ku, kNeg[i].isUnsigned, &badDer));
        BSL_Buffer b = { badDer.data, badDer.len };
        ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &b, &badCert), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_MTC_ParseCaCert(badCert, &badInfo), HITLS_MTC_ERR_CA_CERT_INVALID);
        HITLS_MTC_CaInfoClean(&badInfo);
        /* C22: Failing HITLS_MTC_ParseCaCert into an already-populated struct preserves prior fields without leak */
        if (i == 0) {
            uint8_t *origCaId = info.caId.id;
            uint32_t origCaIdLen = info.caId.idLen;
            CRYPT_EAL_PkeyCtx *origPubKey = info.pubKey;
            uint64_t origMinSerial = info.minSerial;
            ASSERT_EQ(HITLS_MTC_ParseCaCert(badCert, &info), HITLS_MTC_ERR_CA_CERT_INVALID);
            ASSERT_EQ(info.caId.id, origCaId);
            ASSERT_EQ(info.caId.idLen, origCaIdLen);
            ASSERT_EQ(info.pubKey, origPubKey);
            ASSERT_EQ(info.minSerial, origMinSerial);
        }
        HITLS_X509_CertFree(badCert);
        DerBufFree(&badDer);
    }
EXIT:
    HITLS_MTC_CaInfoClean(&info);
    HITLS_X509_CertFree(caCert);
    BSL_SAL_FREE(sig);
    BSL_SAL_FREE(caSpki);
    BSL_SAL_FREE(subSpki);
    DerBufFree(&caCertDer);
    DerBufFree(&leafTbsOk);
    DerBufFree(&leafTbsOld);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(subKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 7. X.509 Verification Integration (unusedBits, storeCtx, pubkey reject)
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_X509_VERIFY_INTEGRATION_001
 * @precon PKI MTC, Merkle trees, X.509 verification, Ed25519 and SHA-256 are enabled.
 * @brief Verify MTC leaves through the X.509 store with different proof, extension and public key settings.
 * @expect A trusted leaf verifies successfully and invalid certificates return the expected verification errors.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_X509_VERIFY_INTEGRATION_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *subKey = NULL;
    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    TestDerBuf tbs = {0}, goodCertDer = {0}, badBitsCertDer = {0};
    HITLS_X509_Cert *goodCert = NULL, *badBitsCert = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    HITLS_X509_List *chain = NULL;

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(subKey != NULL && CRYPT_EAL_PkeyGen(subKey) == CRYPT_SUCCESS);

    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &spki, &spkiLen));

    uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x07 };
    uint64_t serial = (UINT64_C(1) << 48) | 0u;
    ASSERT_TRUE(BuildMtcTbsDer(serial, caId, sizeof(caId), spki, spkiLen, NULL, 0, NULL, 0, &tbs));

    uint8_t eh[MTC_TEST_DIGEST_LEN];
    uint32_t ehLen = sizeof(eh);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, NULL, 0, CRYPT_MD_SHA256, eh, &ehLen),
              HITLS_PKI_SUCCESS);

    HITLS_MTC_Proof p = { .start = 0, .end = 1 };
    uint8_t pBuf[64];
    uint32_t pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&p, pBuf, &pLen), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(WrapX509CertDer(tbs.data, tbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &goodCertDer));
    ASSERT_TRUE(WrapX509CertDer(tbs.data, tbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 3, &badBitsCertDer)); /* unusedBits != 0 */

    BSL_Buffer goodBuf = { goodCertDer.data, goodCertDer.len };
    BSL_Buffer badBitsBuf = { badBitsCertDer.data, badBitsCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &goodBuf, &goodCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &badBitsBuf, &badBitsCert), HITLS_PKI_SUCCESS);

    /* Generic pubkey verify must reject MTC */
    ASSERT_NE(HITLS_X509_CertVerifyByPubKey(goodCert, subKey), HITLS_PKI_SUCCESS);

    store = HITLS_X509_StoreCtxNew();
    chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(store != NULL && chain != NULL);
    int64_t checkTime = 1798761600; /* 2027-01-01 */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &checkTime, sizeof(checkTime)),
              HITLS_PKI_SUCCESS);

    /* Missing MTC trust store fails */
    ASSERT_EQ(BSL_LIST_AddElement(chain, goodCert, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_MTC_ERR_INVALID_PARAM);

    /* Configure trusted subtree via public HITLS_MTC_TrustStore -> succeeds */
    mtcStore = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256, NULL, 0, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1, 0, 1, eh, ehLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, mtcStore), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(mtcStore);
    mtcStore = NULL;
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_PKI_SUCCESS);

    /* Non-zero unusedBits in signatureValue BIT STRING must fail */
    BSL_LIST_DeleteAll(chain, TestListNoopFree);
    ASSERT_EQ(BSL_LIST_AddElement(chain, badBitsCert, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), BSL_ASN1_ERR_DECODE_BIT_STRING);

    /* Unsupported critical extension on MTC leaf cert fails */
    static const uint8_t unknownCritExt[] = {
        0x30, 0x0C, 0x06, 0x05, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x01, 0x01, 0xFF, 0x04, 0x00
    };
    TestDerBuf critTbs = {0}, critCertDer = {0};
    ASSERT_TRUE(BuildMtcTbsDer(serial, caId, sizeof(caId), spki, spkiLen, NULL, 0,
                               unknownCritExt, sizeof(unknownCritExt), &critTbs));
    ASSERT_TRUE(WrapX509CertDer(critTbs.data, critTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &critCertDer));
    BSL_Buffer critBuf = { critCertDer.data, critCertDer.len };
    HITLS_X509_Cert *critCert = NULL;
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &critBuf, &critCert), HITLS_PKI_SUCCESS);
    BSL_LIST_DeleteAll(chain, TestListNoopFree);
    ASSERT_EQ(BSL_LIST_AddElement(chain, critCert, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, chain), HITLS_X509_ERR_PROCESS_CRITICALEXT);

    HITLS_X509_CertFree(critCert);
    DerBufFree(&critTbs);
    DerBufFree(&critCertDer);
EXIT:
    HITLS_MTC_TrustStoreFree(mtcStore);
    BSL_LIST_DeleteAll(chain, TestListNoopFree);
    BSL_SAL_FREE(chain);
    HITLS_X509_StoreCtxFree(store);
    HITLS_X509_CertFree(goodCert);
    HITLS_X509_CertFree(badBitsCert);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs);
    DerBufFree(&goodCertDer);
    DerBufFree(&badBitsCertDer);
    CRYPT_EAL_PkeyFreeCtx(subKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 8. Landmark Sequence Management (draft-09 expiry-based active landmarks)
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_LANDMARK_SEQ_001
 * @precon PKI MTC and Merkle trees are enabled.
 * @brief Exercise landmark sequence updates at expiration boundaries and inspect landmark zero.
 * @expect The selected landmark and subtree ranges follow the configured expiration schedule.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_LANDMARK_SEQ_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
    HITLS_MTC_Landmark lms[4] = {
        { .number = 0, .treeSize = 0,  .expiry = 0 },
        { .number = 1, .treeSize = 5,  .expiry = 1000 },
        { .number = 2, .treeSize = 13, .expiry = 2000 },
        { .number = 3, .treeSize = 14, .expiry = 2000 },
    };
    HITLS_MTC_LandmarkSeq seq = { .landmarks = lms, .landmarkCount = 4 };

    /* Landmark 0 returns [0, 0) and [0, 0) */
    HITLS_MTC_SubtreeRange st[2];
    uint32_t cnt = 0;
    ASSERT_EQ(HITLS_MTC_GetLandmarkSubtrees(&seq, 0, st, &cnt), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cnt, 2u);
    ASSERT_EQ(st[0].start, 0u);
    ASSERT_EQ(st[0].end, 0u);
    ASSERT_EQ(st[1].start, 0u);
    ASSERT_EQ(st[1].end, 0u);

    /* Landmark 2 covers [5, 13) -> [4, 8) and [8, 13) */
    ASSERT_EQ(HITLS_MTC_GetLandmarkSubtrees(&seq, 2, st, &cnt), HITLS_PKI_SUCCESS);
    ASSERT_EQ(cnt, 2u);
    ASSERT_EQ(st[0].start, 4u);
    ASSERT_EQ(st[0].end, 8u);
    ASSERT_EQ(st[1].start, 8u);
    ASSERT_EQ(st[1].end, 13u);

    /* At t=500: landmark 1 is active, entry 3 matches landmark 1 */
    uint32_t lmIdx = 0;
    HITLS_MTC_SubtreeRange found = {0};
    ASSERT_EQ(HITLS_MTC_FindLandmarkForEntry(&seq, 3, 500, &lmIdx, &found), HITLS_PKI_SUCCESS);
    ASSERT_EQ(lmIdx, 1u);
    ASSERT_TRUE(found.start <= 3 && 3 < found.end);

    /* At t=1000: landmark 1 is expired (expiry <= currentTime), so entry 3 is NOT active! */
    ASSERT_EQ(HITLS_MTC_FindLandmarkForEntry(&seq, 3, 1000, &lmIdx, &found), HITLS_MTC_ERR_LANDMARK_MISMATCH);
    /* Entry 7 is in landmark 2 (expiry=2000 > 1000), still active -> subtree [4, 8) */
    ASSERT_EQ(HITLS_MTC_FindLandmarkForEntry(&seq, 7, 1000, &lmIdx, &found), HITLS_PKI_SUCCESS);
    ASSERT_EQ(lmIdx, 2u);
    ASSERT_EQ(found.start, 4u);
    ASSERT_EQ(found.end, 8u);

    /* At t=2000: all landmarks expired */
    ASSERT_EQ(HITLS_MTC_FindLandmarkForEntry(&seq, 7, 2000, &lmIdx, &found), HITLS_MTC_ERR_LANDMARK_MISMATCH);

    /* Decreasing expiry in sequence rejected */
    lms[3].expiry = 1500;
    ASSERT_EQ(HITLS_MTC_GetLandmarkSubtrees(&seq, 3, st, &cnt), HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_FindLandmarkForEntry(&seq, 13, 500, &lmIdx, &found), HITLS_MTC_ERR_INVALID_PARAM);
EXIT:
    return;
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 9. Trust Anchor IDs, Patterns & CERTIFICATE PROPERTIES
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_PATTERNS_AND_PROPS_001
 * @precon PKI MTC and Merkle trees are enabled. TLS MTC enables the certificate property checks.
 * @brief Build trust anchor identifiers and check pattern matching and certificate property parsing.
 * @expect Valid identifiers and ranges match their encodings and malformed properties are rejected.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_PATTERNS_AND_PROPS_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    uint8_t buf[64];
    uint32_t len = sizeof(buf);

    /* Log/Landmark/LandmarkGroup ID constructors (including multi-byte logNum=300 and rejecting logNum=0) */
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 0, buf, &len), HITLS_MTC_ERR_LOG_NUMBER_ZERO);
    len = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 300, buf, &len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(len, sizeof(caId) + 3u);
    ASSERT_EQ(buf[sizeof(caId)], 0u);
    ASSERT_EQ(buf[sizeof(caId) + 1u], 0x82u);
    ASSERT_EQ(buf[sizeof(caId) + 2u], 0x2Cu);

    len = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildLandmarkId(caId, sizeof(caId), 1, 42, buf, &len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(len, sizeof(caId) + 3u);
    ASSERT_EQ(buf[sizeof(caId)], 1u);
    ASSERT_EQ(buf[sizeof(caId) + 1u], 1u);
    ASSERT_EQ(buf[sizeof(caId) + 2u], 42u);

    len = sizeof(buf);
    ASSERT_EQ(HITLS_MTC_BuildLandmarkGroupId(caId, sizeof(caId), 1, 42, buf, &len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(buf[sizeof(caId)], 2u);

#if defined(HITLS_TLS_MTC)
    /* D4: Authoritative TrustAnchorIDPattern & CERTIFICATE PROPERTIES checks via tls/cert/cert_adapt/cert_mtc_props.c */
    uint8_t bigPatBytes[] = {
        0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, /* min */
        0x80                                                        /* max = infinity */
    };
    uint8_t bigIdMatch[] = { 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
    uint8_t bigIdLow[]   = { 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    TLS_MtcTrustAnchorPattern bigPat = { bigPatBytes, sizeof(bigPatBytes) };
    ASSERT_EQ(TLS_MtcValidateTrustAnchorPattern(bigPatBytes, sizeof(bigPatBytes)), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TLS_MtcTrustAnchorPatternContains(&bigPat, bigIdMatch, sizeof(bigIdMatch)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&bigPat, bigIdLow, sizeof(bigIdLow)));

    uint8_t clientWire[1 + sizeof(bigIdMatch)];
    clientWire[0] = (uint8_t)sizeof(bigIdMatch);
    (void)memcpy(clientWire + 1, bigIdMatch, sizeof(bigIdMatch));
    ASSERT_EQ(TLS_MtcValidateTrustAnchorIdList(clientWire, sizeof(clientWire), true), HITLS_SUCCESS);

#if defined(HITLS_BSL_PEM) && defined(HITLS_BSL_SAL_FILE)
    /* Extract, parse, and validate CERTIFICATE PROPERTIES on updated draft-09 PEM fixtures */
    uint8_t *saFile = NULL, *lmFile = NULL;
    uint32_t saFileLen = 0, lmFileLen = 0;
    uint8_t *saBlob = NULL, *lmBlob = NULL;
    uint32_t saBlobLen = 0, lmBlobLen = 0;
    uint8_t *saCaId = NULL, *lmCaId = NULL;
    uint32_t saCaIdLen = 0, lmCaIdLen = 0;
    HITLS_X509_Cert *saCert = NULL, *lmCert = NULL;
    TLS_MtcCertProperties saProps = {0}, lmProps = {0}, reuseProps = {0}, midFailProps = {0};

    ASSERT_EQ(BSL_SAL_ReadFile("../testdata/cert/mtc/standalone_mtc.pem", &saFile, &saFileLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ReadFile("../testdata/cert/mtc/landmark_mtc.pem", &lmFile, &lmFileLen), BSL_SUCCESS);

    BSL_Buffer saEnc = { saFile, saFileLen }, lmEnc = { lmFile, lmFileLen };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &saEnc, &saCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_PEM, &lmEnc, &lmCert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_MTC_ExtractCaIdFromNameList(saCert->tbs.issuerName, &saCaId, &saCaIdLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ExtractCaIdFromNameList(lmCert->tbs.issuerName, &lmCaId, &lmCaIdLen), HITLS_PKI_SUCCESS);
    uint64_t saSer = 0, lmSer = 0;
    for (uint32_t i = 0; i < saCert->tbs.serialNum.len; i++) {
        saSer = (saSer << 8) | saCert->tbs.serialNum.buff[i];
    }
    for (uint32_t i = 0; i < lmCert->tbs.serialNum.len; i++) {
        lmSer = (lmSer << 8) | lmCert->tbs.serialNum.buff[i];
    }
    uint16_t saLogNum = 0, lmLogNum = 0;
    uint64_t tmpIdx = 0;
    ASSERT_EQ(HITLS_MTC_SplitSerial(saSer, &saLogNum, &tmpIdx), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_SplitSerial(lmSer, &lmLogNum, &tmpIdx), HITLS_PKI_SUCCESS);

    ASSERT_EQ(TLS_MtcExtractCertPropertiesPem(saFile, saFileLen, &saBlob, &saBlobLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(TLS_MtcExtractCertPropertiesPem(lmFile, lmFileLen, &lmBlob, &lmBlobLen), HITLS_PKI_SUCCESS);

    ASSERT_EQ(TLS_MtcParseCertProperties(saBlob, saBlobLen, &saProps), HITLS_PKI_SUCCESS);
    ASSERT_EQ(TLS_MtcParseCertProperties(lmBlob, lmBlobLen, &lmProps), HITLS_PKI_SUCCESS);

    ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_STANDALONE, saCaId, saCaIdLen, saLogNum,
                                                   &saProps), HITLS_SUCCESS);
    ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_LANDMARK, lmCaId, lmCaIdLen, lmLogNum,
                                                   &lmProps), HITLS_SUCCESS);
    ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_LANDMARK, saCaId, saCaIdLen, saLogNum,
                                                   &saProps), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_STANDALONE, lmCaId, lmCaIdLen, lmLogNum,
                                                   &lmProps), HITLS_MTC_ERR_PROPS_ID_MISMATCH);
    ASSERT_EQ(saProps.patternCount, 1u);
    ASSERT_EQ(lmProps.patternCount, 1u);

    /* C10: Ranged or unbounded caId prefix overlapping cert's caId MUST still enforce certLogNumber */
    {
        /* landmark_mtc.pem caId = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03}, lmLogNum = 1 */
        uint8_t patUnboundedWrongLog[] = {
            0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, /* comp0 exact */
            0x03, 0x03,                         /* comp1 exact */
            0x01, 0x01,                         /* comp2 exact */
            0x03, 0x80,                         /* comp3 [3, +inf) overlaps 3 */
            0x01, 0x01,                         /* marker [1, 1] */
            0x63, 0x63,                         /* log_number [99, 99] != lmLogNum(1) */
            0x2A, 0x2A                          /* landmark [42, 42] */
        };
        uint8_t patOverlapRangeWrongLog[] = {
            0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E,
            0x03, 0x03,
            0x01, 0x01,
            0x02, 0x04,                         /* comp3 [2, 4] overlaps 3 */
            0x02, 0x02,                         /* marker [2, 2] */
            0x63, 0x63,                         /* log_number [99, 99] != lmLogNum(1) */
            0x2A, 0x2A
        };
        uint8_t patOverlapRangePinnedLog[] = {
            0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E,
            0x03, 0x03,
            0x01, 0x01,
            0x03, 0x80,                         /* comp3 [3, +inf) overlaps 3 */
            0x01, 0x01,                         /* marker [1, 1] */
            (uint8_t)lmLogNum, (uint8_t)lmLogNum,
            0x2A, 0x2A
        };
        uint8_t patDisjointPrefix[] = {
            0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E,
            0x03, 0x03,
            0x01, 0x01,
            0x04, 0x80,                         /* comp3 [4, +inf) strictly disjoint from 3 */
            0x01, 0x01,
            0x63, 0x63,
            0x2A, 0x2A
        };
        TLS_MtcCertProperties checkProps = {0};
        checkProps.anchorId = lmProps.anchorId;
        checkProps.anchorIdLen = lmProps.anchorIdLen;
        checkProps.patternCount = 1u;

        TLS_MtcTrustAnchorPattern p = {patUnboundedWrongLog, sizeof(patUnboundedWrongLog)};
        checkProps.patterns = &p;
        ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_LANDMARK, lmCaId, lmCaIdLen, lmLogNum,
                                                       &checkProps), HITLS_MTC_ERR_PROPS_ID_MISMATCH);

        p.data = patOverlapRangeWrongLog;
        p.dataLen = sizeof(patOverlapRangeWrongLog);
        ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_LANDMARK, lmCaId, lmCaIdLen, lmLogNum,
                                                       &checkProps), HITLS_MTC_ERR_PROPS_ID_MISMATCH);

        p.data = patOverlapRangePinnedLog;
        p.dataLen = sizeof(patOverlapRangePinnedLog);
        ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_LANDMARK, lmCaId, lmCaIdLen, lmLogNum,
                                                       &checkProps), HITLS_SUCCESS);

        p.data = patDisjointPrefix;
        p.dataLen = sizeof(patDisjointPrefix);
        ASSERT_EQ(TLS_MtcValidateCertPropertiesForCert(HITLS_MTC_CERT_MODE_LANDMARK, lmCaId, lmCaIdLen, lmLogNum,
                                                       &checkProps), HITLS_SUCCESS);
    }

    /* Unknown property type (including removed type 2) is ignored after framing checks */
    uint8_t withUnknown[] = {
        0x00, 0x0C,
        0x00, 0x00, 0x00, 0x02, 0x0A, 0x01,
        0x00, 0x02, 0x00, 0x02, 0xDE, 0xAD
    };
    TLS_MtcCertProperties unkProps = {0};
    ASSERT_EQ(TLS_MtcParseCertProperties(withUnknown, sizeof(withUnknown), &unkProps), HITLS_PKI_SUCCESS);
    ASSERT_EQ(unkProps.anchorIdLen, 2u);
    TLS_MtcCertPropertiesClear(&unkProps);

    /* Anchor ID > 32 bytes rejected */
    uint8_t longIdBlob[2 + 4 + 33];
    longIdBlob[0] = 0x00; longIdBlob[1] = 37;
    longIdBlob[2] = 0x00; longIdBlob[3] = 0x00;
    longIdBlob[4] = 0x00; longIdBlob[5] = 33;
    (void)memset(longIdBlob + 6, 0x01, 33);
    ASSERT_EQ(TLS_MtcParseCertProperties(longIdBlob, sizeof(longIdBlob), &unkProps), HITLS_MTC_ERR_PROPS_OID);

    /* Out-of-order / duplicate property types rejected */
    uint8_t dupTypeBlob[] = { 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00 };
    ASSERT_EQ(TLS_MtcParseCertProperties(dupTypeBlob, sizeof(dupTypeBlob), &unkProps), HITLS_MTC_ERR_PROPS_TYPE);

    /* C22: TLS_MtcParseCertProperties reuse-after-clean, reuse-after-fail & mid-parse alloc failure safety */
    /* Valid type-0 anchorId (allocates temp anchorId) followed by invalid type-1 pattern (0x80 0x01) -> fails cleanly */
    uint8_t midFailBlob[] = {
        0x00, 0x0F,
        0x00, 0x00, 0x00, 0x02, 0x0A, 0x01,                   /* type 0: valid anchorId */
        0x00, 0x01, 0x00, 0x05, 0x00, 0x03, 0x02, 0x80, 0x01  /* type 1: malformed pattern */
    };
    ASSERT_NE(TLS_MtcParseCertProperties(midFailBlob, sizeof(midFailBlob), &midFailProps), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(midFailProps.anchorId == NULL && midFailProps.anchorIdLen == 0u &&
                midFailProps.patterns == NULL && midFailProps.patternCount == 0u);
    /* Reuse-after-fail on midFailProps succeeds */
    ASSERT_EQ(TLS_MtcParseCertProperties(saBlob, saBlobLen, &midFailProps), HITLS_PKI_SUCCESS);
    ASSERT_EQ(midFailProps.patternCount, 1u);
    TLS_MtcCertPropertiesClear(&midFailProps);
    ASSERT_TRUE(midFailProps.anchorId == NULL && midFailProps.anchorIdLen == 0u &&
                midFailProps.patterns == NULL && midFailProps.patternCount == 0u);

    /* Reuse-after-clean: parse saBlob -> clear -> parse lmBlob */
    ASSERT_EQ(TLS_MtcParseCertProperties(saBlob, saBlobLen, &reuseProps), HITLS_PKI_SUCCESS);
    ASSERT_EQ(reuseProps.anchorIdLen, saProps.anchorIdLen);
    /* Failing mid-parse into already-populated struct preserves original fields without leaking temp allocations */
    uint8_t *origAnchorPtr = reuseProps.anchorId;
    uint32_t origAnchorLen = reuseProps.anchorIdLen;
    ASSERT_NE(TLS_MtcParseCertProperties(midFailBlob, sizeof(midFailBlob), &reuseProps), HITLS_PKI_SUCCESS);
    ASSERT_EQ(reuseProps.anchorId, origAnchorPtr);
    ASSERT_EQ(reuseProps.anchorIdLen, origAnchorLen);
    ASSERT_EQ(reuseProps.patternCount, 1u);
    TLS_MtcCertPropertiesClear(&reuseProps);
    ASSERT_EQ(TLS_MtcParseCertProperties(lmBlob, lmBlobLen, &reuseProps), HITLS_PKI_SUCCESS);
    ASSERT_EQ(reuseProps.anchorIdLen, lmProps.anchorIdLen);
    ASSERT_EQ(reuseProps.patternCount, 1u);
    TLS_MtcCertPropertiesClear(&reuseProps);

EXIT:
    TLS_MtcCertPropertiesClear(&midFailProps);
    TLS_MtcCertPropertiesClear(&reuseProps);
    TLS_MtcCertPropertiesClear(&saProps);
    TLS_MtcCertPropertiesClear(&lmProps);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(lmCert);
    BSL_SAL_FREE(saCaId);
    BSL_SAL_FREE(lmCaId);
    BSL_SAL_FREE(saBlob);
    BSL_SAL_FREE(lmBlob);
    BSL_SAL_FREE(saFile);
    BSL_SAL_FREE(lmFile);
#else
EXIT:
    return;
#endif
#else
EXIT:
    return;
#endif
#endif
}
/* END_CASE */
#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE)


/* ════════════════════════════════════════════════════════════════════
 * 10. TLS 1.3 MTC & TAI Integration Tests
 * ════════════════════════════════════════════════════════════════════ */

#if defined(HITLS_TLS_MTC)
typedef struct {
    bool sawCertMsg;
    bool certEntry0HasTrustAnchors;
    uint16_t certEntry0TrustAnchorsLen;
} TlsCertExtProbe;

#ifdef HITLS_TLS_FEATURE_INDICATOR
static void ProbeClientMsgCb(int writePoint, int tlsVersion, int contentType,
                             const void *buf, uint32_t len, HITLS_Ctx *ctx, void *arg)
{
    (void)tlsVersion;
    (void)ctx;
    TlsCertExtProbe *probe = (TlsCertExtProbe *)arg;
    /* Incoming (writePoint==0) Handshake (contentType==22) Certificate (msgType==11) */
    if (probe == NULL || writePoint != 0 || contentType != 22 || buf == NULL || len < 8) {
        return;
    }
    const uint8_t *p = (const uint8_t *)buf;
    if (p[0] != 11u) { /* CERTIFICATE */
        return;
    }
    probe->sawCertMsg = true;
    /* Skip 4-byte HS header + u8 req_ctx_len + req_ctx + u24 cert_list_len */
    uint32_t off = 4u;
    uint8_t reqCtxLen = p[off++];
    if (off + reqCtxLen + 3u > len) {
        return;
    }
    off += reqCtxLen + 3u;
    /* First CertificateEntry: u24 cert_len + cert + u16 ext_len + exts */
    if (off + 3u > len) {
        return;
    }
    uint32_t cLen = BSL_ByteToUint24(p + off);
    off += 3u;
    if (off + cLen + 2u > len) {
        return;
    }
    off += cLen;
    uint16_t extLen = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
    off += 2u;
    uint32_t extEnd = off + extLen;
    if (extEnd > len) {
        return;
    }
    while (off + 4u <= extEnd) {
        uint16_t eType = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
        uint16_t eLen = (uint16_t)(((uint16_t)p[off + 2u] << 8) | p[off + 3u]);
        off += 4u;
        if (off + eLen > extEnd) {
            return;
        }
        if (eType == HS_EX_TYPE_TRUST_ANCHORS) {
            probe->certEntry0HasTrustAnchors = true;
            probe->certEntry0TrustAnchorsLen = eLen;
        }
        off += eLen;
    }
}
#endif /* HITLS_TLS_FEATURE_INDICATOR */

static int32_t DriveLocalTls13Handshake(HITLS_Ctx *client, HITLS_Ctx *server)
{
    int32_t cRet = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    int32_t sRet = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    for (uint32_t step = 0; step < 64 && (cRet != HITLS_SUCCESS || sRet != HITLS_SUCCESS); step++) {
        if (cRet != HITLS_SUCCESS) {
            cRet = HITLS_Connect(client);
            if (cRet != HITLS_SUCCESS && cRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY &&
                cRet != HITLS_REC_NORMAL_IO_BUSY) {
                return cRet;
            }
        }
        if (sRet != HITLS_SUCCESS) {
            sRet = HITLS_Accept(server);
            if (sRet != HITLS_SUCCESS && sRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY &&
                sRet != HITLS_REC_NORMAL_IO_BUSY) {
                return sRet;
            }
        }
    }
    return (cRet == HITLS_SUCCESS && sRet == HITLS_SUCCESS) ? HITLS_SUCCESS : -1;
}

static int32_t LoadFixtureMtcSlot(HITLS_Config *cfg, const char *pemPath, bool isLandmark)
{
    return HITLS_CFG_LoadMtcCertAndKeyFile(
        cfg,
        isLandmark ? HITLS_MTC_CERT_MODE_LANDMARK : HITLS_MTC_CERT_MODE_STANDALONE,
        pemPath, TLS_PARSE_FORMAT_PEM,
        "../testdata/cert/mtc/mtc_server.key", TLS_PARSE_FORMAT_PEM);
}

static bool BuildCertPropsBlob(const uint8_t *anchorId, uint32_t anchorIdLen,
                               const uint8_t *patData, uint32_t patDataLen,
                               TestDerBuf *outBlob)
{
    uint32_t patListLen = 1u + patDataLen;
    uint32_t prop1DataLen = 2u + patListLen;
    uint32_t totalLen = (4u + anchorIdLen) + (4u + prop1DataLen);
    uint8_t hdr[6];
    hdr[0] = (uint8_t)(totalLen >> 8);
    hdr[1] = (uint8_t)(totalLen & 0xFFu);
    hdr[2] = 0x00;
    hdr[3] = 0x00; /* type 0: trust_anchor_id */
    hdr[4] = (uint8_t)(anchorIdLen >> 8);
    hdr[5] = (uint8_t)(anchorIdLen & 0xFFu);
    uint8_t p1Hdr[7];
    p1Hdr[0] = 0x00;
    p1Hdr[1] = 0x01; /* type 1: trust_anchor_groups */
    p1Hdr[2] = (uint8_t)(prop1DataLen >> 8);
    p1Hdr[3] = (uint8_t)(prop1DataLen & 0xFFu);
    p1Hdr[4] = (uint8_t)(patListLen >> 8);
    p1Hdr[5] = (uint8_t)(patListLen & 0xFFu);
    p1Hdr[6] = (uint8_t)patDataLen;
    return DerAppendRaw(outBlob, hdr, sizeof(hdr)) &&
           DerAppendRaw(outBlob, anchorId, anchorIdLen) &&
           DerAppendRaw(outBlob, p1Hdr, sizeof(p1Hdr)) &&
           DerAppendRaw(outBlob, patData, patDataLen);
}

static bool BuildSelfSignedEd25519Cert(const CRYPT_EAL_PkeyCtx *key, TestDerBuf *outCert)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t ed25519Alg[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    /* Subject = Issuer = CN=mtc-x509-fallback */
    static const uint8_t dnDer[] = {
        0x30, 0x1C, 0x31, 0x1A, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0C, 0x11, 'm','t','c','-','x','5','0','9','-','f','a','l','l','b','a','c','k'
    };
    static const uint8_t wideValidity[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2','0','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0D, '4','0','0','1','0','1','0','0','0','0','0','0','Z'
    };
    /* BasicConstraints cA=TRUE + KeyUsage digitalSignature|keyCertSign (0x84, 2 unused bits) */
    static const uint8_t extsDer[] = {
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x84
    };

    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    TestDerBuf body = {0}, extSeq = {0}, tbs = {0};
    uint8_t sig[64];
    uint32_t sigLen = sizeof(sig);
    bool ok = EncodeKeySpkiDer(key, &spki, &spkiLen) &&
              DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
              DerAppendU64Int(&body, 7u) &&
              DerAppendRaw(&body, ed25519Alg, sizeof(ed25519Alg)) &&
              DerAppendRaw(&body, dnDer, sizeof(dnDer)) &&
              DerAppendRaw(&body, wideValidity, sizeof(wideValidity)) &&
              DerAppendRaw(&body, dnDer, sizeof(dnDer)) &&
              DerAppendRaw(&body, spki, spkiLen) &&
              DerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           extsDer, sizeof(extsDer)) &&
              DerAppendTlv(&body, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
                           extSeq.data, extSeq.len) &&
              DerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           body.data, body.len) &&
              CRYPT_EAL_PkeySign(key, CRYPT_MD_SHA512, tbs.data, tbs.len, sig, &sigLen) == CRYPT_SUCCESS &&
              WrapX509CertDer(tbs.data, tbs.len, ed25519Alg, sizeof(ed25519Alg),
                              sig, sigLen, 0, outCert);
    BSL_SAL_FREE(spki);
    DerBufFree(&body);
    DerBufFree(&extSeq);
    DerBufFree(&tbs);
    return ok;
}

static int32_t RunDraft09TlsHandshake(const uint8_t *clientAnchors, uint32_t clientAnchorsLen,
                                      bool *serverUseMtc, bool *serverUseLandmark,
                                      bool *clientUseMtc, bool *clientSawEeAnchors,
                                      uint32_t *clientEeAnchorsLen,
                                      TlsCertExtProbe *probe)
{
    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    static const uint8_t saPat[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x00, 0x80, 0x00, 0x80
    };
    static const uint8_t lmPat[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x01, 0x01, 0x2A, 0x80
    };
    int fds[2] = {-1, -1};
    HITLS_Config *sCfg = NULL, *cCfg = NULL;
    HITLS_Ctx *server = NULL, *client = NULL;
    CRYPT_EAL_PkeyCtx *x509Key = NULL, *caKey = NULL, *mtcKey = NULL;
    HITLS_X509_Cert *x509Cert = NULL, *saCert = NULL, *lmCert = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    BSL_UIO *sUio = NULL, *cUio = NULL;
    uint8_t *mtcSpki = NULL, *caSig = NULL;
    uint32_t mtcSpkiLen = 0, caSigLen = 0;
    TestDerBuf x509Der = {0}, saTbs = {0}, lmTbs = {0}, saCertDer = {0}, lmCertDer = {0};
    TestDerBuf saProps = {0}, lmProps = {0};
    int32_t ret = -1;

    (void)memset(probe, 0, sizeof(*probe));
    if (clientEeAnchorsLen != NULL) {
        *clientEeAnchorsLen = 0;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    (void)fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) | O_NONBLOCK);
    (void)fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL, 0) | O_NONBLOCK);

    x509Key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    mtcKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    if (x509Key == NULL || caKey == NULL || mtcKey == NULL ||
        CRYPT_EAL_PkeyGen(x509Key) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(caKey) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(mtcKey) != CRYPT_SUCCESS) {
        goto EXIT;
    }

    if (!BuildSelfSignedEd25519Cert(x509Key, &x509Der) ||
        !EncodeKeySpkiDer(mtcKey, &mtcSpki, &mtcSpkiLen)) {
        goto EXIT;
    }
    BSL_Buffer x509Buf = { x509Der.data, x509Der.len };
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &x509Buf, &x509Cert) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }

    /* Build standalone MTC (serial log=1, idx=1, signed by caKey) & landmark MTC (log=1, idx=2) */
    uint8_t logId[32], lmAnchorId[32];
    uint32_t logIdLen = sizeof(logId), lmAnchorIdLen = sizeof(lmAnchorId);
    uint8_t saHash[MTC_TEST_DIGEST_LEN], lmHash[MTC_TEST_DIGEST_LEN];
    uint32_t saHashLen = sizeof(saHash), lmHashLen = sizeof(lmHash);
    uint8_t saProofBuf[256], lmProofBuf[64];
    uint32_t saProofLen = sizeof(saProofBuf), lmProofLen = sizeof(lmProofBuf);

    if (!BuildMtcTbsDer((UINT64_C(1) << 48) | 1u, caId, sizeof(caId), mtcSpki, mtcSpkiLen,
                        NULL, 0, NULL, 0, &saTbs) ||
        !BuildMtcTbsDer((UINT64_C(1) << 48) | 2u, caId, sizeof(caId), mtcSpki, mtcSpkiLen,
                        NULL, 0, NULL, 0, &lmTbs) ||
        HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId, &logIdLen) != HITLS_PKI_SUCCESS ||
        HITLS_MTC_BuildLandmarkId(caId, sizeof(caId), 1, 42, lmAnchorId, &lmAnchorIdLen) != HITLS_PKI_SUCCESS ||
        HITLS_MTC_ComputeEntryHashDirect(saTbs.data, saTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                         saHash, &saHashLen) != HITLS_PKI_SUCCESS ||
        HITLS_MTC_ComputeEntryHashDirect(lmTbs.data, lmTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                         lmHash, &lmHashLen) != HITLS_PKI_SUCCESS ||
        !SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                             logId, logIdLen, 1, 2, saHash, saHashLen, &caSig, &caSigLen)) {
        goto EXIT;
    }

    HITLS_MTC_CosignerSig cs = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, caSig, caSigLen };
    HITLS_MTC_Proof saPr = { .start = 1, .end = 2, .signatures = &cs, .signatureCount = 1 };
    HITLS_MTC_Proof lmPr = { .start = 2, .end = 3 };
    if (HITLS_MTC_ProofEncode(&saPr, saProofBuf, &saProofLen) != HITLS_PKI_SUCCESS ||
        HITLS_MTC_ProofEncode(&lmPr, lmProofBuf, &lmProofLen) != HITLS_PKI_SUCCESS ||
        !WrapX509CertDer(saTbs.data, saTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                         saProofBuf, saProofLen, 0, &saCertDer) ||
        !WrapX509CertDer(lmTbs.data, lmTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                         lmProofBuf, lmProofLen, 0, &lmCertDer) ||
        !BuildCertPropsBlob(caId, sizeof(caId), saPat, sizeof(saPat), &saProps) ||
        !BuildCertPropsBlob(lmAnchorId, lmAnchorIdLen, lmPat, sizeof(lmPat), &lmProps)) {
        goto EXIT;
    }

    BSL_Buffer saBuf = { saCertDer.data, saCertDer.len };
    BSL_Buffer lmBuf = { lmCertDer.data, lmCertDer.len };
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &saBuf, &saCert) != HITLS_PKI_SUCCESS ||
        HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &lmBuf, &lmCert) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }

    /* Configure server with coexisting X.509 + standalone MTC + landmark MTC (all Ed25519!) */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    mtcStore = HITLS_MTC_TrustStoreNew();
    if (sCfg == NULL || cCfg == NULL || mtcStore == NULL) {
        goto EXIT;
    }
    if (HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0) != HITLS_PKI_SUCCESS ||
        HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1, 2, 3,
                                              lmHash, lmHashLen) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }
    if (HITLS_CFG_SetMtcSupport(sCfg, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetClientVerifySupport(sCfg, false) != HITLS_SUCCESS ||
        HITLS_CFG_SetCertificate(sCfg, x509Cert, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetPrivateKey(sCfg, x509Key, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, saCert, mtcKey,
                                   saProps.data, saProps.len, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
                                   lmProps.data, lmProps.len, true) != HITLS_SUCCESS) {
        goto EXIT;
    }

    /* Configure client with REAL certificate verification (X.509 CA + MTC TrustStore) */
    if (HITLS_CFG_SetMtcSupport(cCfg, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetVerifyNoneSupport(cCfg, false) != HITLS_SUCCESS ||
        HITLS_CFG_LoadVerifyBuffer(cCfg, x509Der.data, x509Der.len, TLS_PARSE_FORMAT_ASN1) != HITLS_SUCCESS ||
        HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore) != HITLS_SUCCESS
#ifdef HITLS_TLS_FEATURE_INDICATOR
        || HITLS_CFG_SetMsgCb(cCfg, ProbeClientMsgCb) != HITLS_SUCCESS ||
        HITLS_CFG_SetMsgCbArg(cCfg, probe) != HITLS_SUCCESS
#endif
        ) {
        goto EXIT;
    }
    /* Free caller's mtcStore immediately to also verify C06/C16 snapshot ownership in TLS! */
    HITLS_MTC_TrustStoreFree(mtcStore);
    mtcStore = NULL;

    if (clientAnchors != NULL &&
        HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, clientAnchors, clientAnchorsLen) != HITLS_SUCCESS) {
        goto EXIT;
    }

    server = HITLS_New(sCfg);
    client = HITLS_New(cCfg);
    sUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    cUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (server == NULL || client == NULL || sUio == NULL || cUio == NULL) {
        goto EXIT;
    }
    (void)BSL_UIO_Ctrl(sUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[0]), &fds[0]);
    (void)BSL_UIO_Ctrl(cUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[1]), &fds[1]);
    if (HITLS_SetUio(server, sUio) != HITLS_SUCCESS || HITLS_SetUio(client, cUio) != HITLS_SUCCESS) {
        goto EXIT;
    }

    ret = DriveLocalTls13Handshake(client, server);
    if (ret == HITLS_SUCCESS) {
        bool cLm = true;
        const uint8_t *eeIds = NULL;
        uint32_t eeIdsLen = 0;
        (void)HITLS_GetMtcNegotiatedInfo(server, serverUseMtc, serverUseLandmark);
        (void)HITLS_GetMtcNegotiatedInfo(client, clientUseMtc, &cLm);
        if (cLm) {
            ret = -1;
        }
        if (HITLS_GetPeerTrustAnchorIds(client, &eeIds, &eeIdsLen) != HITLS_SUCCESS) {
            ret = -1;
        }
        *clientSawEeAnchors = (eeIds != NULL && eeIdsLen > 0);
        if (clientEeAnchorsLen != NULL) {
            *clientEeAnchorsLen = eeIdsLen;
        }
    }
EXIT:
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_X509_CertFree(x509Cert);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(lmCert);
    CRYPT_EAL_PkeyFreeCtx(x509Key);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(mtcKey);
    BSL_SAL_FREE(mtcSpki);
    BSL_SAL_FREE(caSig);
    DerBufFree(&x509Der);
    DerBufFree(&saTbs);
    DerBufFree(&lmTbs);
    DerBufFree(&saCertDer);
    DerBufFree(&lmCertDer);
    DerBufFree(&saProps);
    DerBufFree(&lmProps);
    BSL_UIO_Free(sUio);
    BSL_UIO_Free(cUio);
    HITLS_Free(client);
    HITLS_Free(server);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(sCfg);
    if (fds[0] >= 0) {
        (void)close(fds[0]);
    }
    if (fds[1] >= 0) {
        (void)close(fds[1]);
    }
    return ret;
}
#endif

#endif

/**
 * @test UT_PKI_MTC_TLS_SLOT_AND_ANCHOR_LIST_001
 * @precon TLS MTC, PKI MTC and Merkle trees are enabled.
 * @brief Configure both MTC slots, copy the configuration and inspect the advertised trust anchors.
 * @expect The copy retains independent patterns and advertises the expected identifiers in preference order.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TLS_SLOT_AND_ANCHOR_LIST_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *cfg = NULL;
    HITLS_Ctx *ctx = NULL;
    CERT_MgrCtx *savedMgr = NULL;
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();

    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);

    /* Load both draft-09 PEM fixture slots via atomic public API */
    ASSERT_EQ(LoadFixtureMtcSlot(cfg, "../testdata/cert/mtc/standalone_mtc.pem", false), HITLS_SUCCESS);
    ASSERT_EQ(LoadFixtureMtcSlot(cfg, "../testdata/cert/mtc/landmark_mtc.pem", true), HITLS_SUCCESS);

    /* RequestedTrustAnchorIds deep-copy + DumpConfig failure safety */
    static const uint8_t reqIds[] = { 6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cfg, reqIds, sizeof(reqIds)), HITLS_SUCCESS);
    savedMgr = cfg->certMgrCtx;
    cfg->certMgrCtx = NULL;
    ctx = HITLS_New(cfg);
    cfg->certMgrCtx = savedMgr;
    savedMgr = NULL;
    ASSERT_TRUE(ctx == NULL);

    /* End-to-end slot selection & AvailableTrustAnchorList check:
     *   caID (6 bytes)        -> standalone
     *   caID.2.1.42 (9 bytes) -> landmark
     *   caID.2.1.10 (9 bytes) -> standalone (42- misses 10, standalone 2.{0-}.{0-} matches!)
     *   unknown ID            -> X.509 fallback
     * AvailableTrustAnchorList inner len = (1+9) + (1+6) = 17 bytes. */
    bool sMtc = false, sLm = false, cMtc = false, cSawEe = false;
    uint32_t eeLen = 0;
    TlsCertExtProbe probe = {0};

    static const uint8_t clientCa[]    = { 6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    static const uint8_t clientGrp42[] = { 9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A };
    static const uint8_t clientGrp10[] = { 9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x0A };
    static const uint8_t clientMiss[]  = { 3, 0x09, 0x09, 0x09 };

    ASSERT_EQ(RunDraft09TlsHandshake(clientCa, sizeof(clientCa),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(sMtc && !sLm && cMtc && cSawEe);
    ASSERT_EQ(eeLen, (1u + 9u) + (1u + 6u));

    ASSERT_EQ(RunDraft09TlsHandshake(clientGrp42, sizeof(clientGrp42),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(sMtc && sLm && cMtc && cSawEe);

    ASSERT_EQ(RunDraft09TlsHandshake(clientGrp10, sizeof(clientGrp10),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(sMtc && !sLm && cMtc && cSawEe);

    ASSERT_EQ(RunDraft09TlsHandshake(clientMiss, sizeof(clientMiss),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(!sMtc && !sLm && !cMtc && cSawEe);
EXIT:
    if (cfg != NULL && savedMgr != NULL) {
        cfg->certMgrCtx = savedMgr;
    }
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(cfg);
#endif
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_TLS_HANDSHAKE_001
 * @precon TLS MTC, PKI MTC and Merkle trees are enabled.
 * @brief Run TLS 1.3 handshakes with empty, matching and unmatched trust anchor requests.
 * @expect Selection and the CertificateEntry marker agree with the requested anchors and available slots.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TLS_HANDSHAKE_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();

    bool sMtc = false, sLm = false, cMtc = false, cSawEe = false;
    uint32_t eeLen = 0;
    TlsCertExtProbe probe = {0};

    /* 1. Mismatched client anchor -> verified X.509 fallback, EE advertises anchors, NO CertificateEntry trust_anchors */
    static const uint8_t mismatchIds[] = { 0x03, 0x09, 0x09, 0x09 };
    ASSERT_EQ(RunDraft09TlsHandshake(mismatchIds, sizeof(mismatchIds),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(!sMtc);
    ASSERT_TRUE(!cMtc);
    ASSERT_TRUE(cSawEe);
    ASSERT_EQ(eeLen, (1u + 9u) + (1u + 6u));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(probe.sawCertMsg);
    ASSERT_TRUE(!probe.certEntry0HasTrustAnchors);
#endif

    /* 2. Empty ClientHello trust_anchors (ids != NULL, len = 0) -> TAI discovery: X.509 fallback + EE returns anchors! */
    static const uint8_t emptyMarker = 0;
    ASSERT_EQ(RunDraft09TlsHandshake(&emptyMarker, 0,
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(!sMtc);
    ASSERT_TRUE(!cMtc);
    ASSERT_TRUE(cSawEe);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!probe.certEntry0HasTrustAnchors);
#endif

    /* 3. Standalone CA ID -> verified standalone MTC + empty trust_anchors extension (len 0) on CertificateEntry[0]! */
    static const uint8_t caIdInner[] = { 0x06, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    ASSERT_EQ(RunDraft09TlsHandshake(caIdInner, sizeof(caIdInner),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(sMtc);
    ASSERT_TRUE(!sLm);
    ASSERT_TRUE(cMtc);
    ASSERT_TRUE(cSawEe);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(probe.sawCertMsg);
    ASSERT_TRUE(probe.certEntry0HasTrustAnchors);
    ASSERT_EQ(probe.certEntry0TrustAnchorsLen, 0u);
#endif

    /* 4. Landmark group caID.2.1.42 -> verified landmark MTC + empty trust_anchors on CertificateEntry[0]! */
    static const uint8_t lmGrpInner[] = { 0x09, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A };
    ASSERT_EQ(RunDraft09TlsHandshake(lmGrpInner, sizeof(lmGrpInner),
                                     &sMtc, &sLm, &cMtc, &cSawEe, &eeLen, &probe), HITLS_SUCCESS);
    ASSERT_TRUE(sMtc);
    ASSERT_TRUE(sLm);
    ASSERT_TRUE(cMtc);
    ASSERT_TRUE(cSawEe);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(probe.certEntry0HasTrustAnchors);
    ASSERT_EQ(probe.certEntry0TrustAnchorsLen, 0u);
#endif
EXIT:
    return;
#endif
#endif
}
/* END_CASE */
#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE)


#if defined(HITLS_TLS_MTC)
static void DummySendAlert(const TLS_Ctx *ctx, ALERT_Level level, ALERT_Description desc)
{
    (void)ctx;
    (void)level;
    (void)desc;
}
#endif

#endif

/**
 * @test UT_PKI_MTC_TLS_CERT_EXT_NEG_001
 * @precon TLS MTC, PKI MTC and Merkle trees are enabled.
 * @brief Check the placement, length and uniqueness of the trust_anchors CertificateEntry extension.
 * @expect Unsolicited, nonempty, duplicate or misplaced markers are rejected.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TLS_CERT_EXT_NEG_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE)
    SKIP_TEST();
#else
#ifndef HITLS_TLS_MTC
    SKIP_TEST();
#else
    HITLS_Config *cfg = NULL;
    HITLS_Ctx *ctx = NULL;
    HS_Ctx hsCtx = {0};
    HS_Msg hsMsg = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();
    cfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(cfg != NULL);
    ctx = HITLS_New(cfg);
    ASSERT_TRUE(ctx != NULL);
    ctx->isClient = true;
    ctx->negotiatedInfo.version = HITLS_VERSION_TLS13;
    ctx->hsCtx = &hsCtx;
    ctx->method.sendAlert = DummySendAlert;

    /* Valid empty trust_anchors on certIndex 0 when solicited */
    static const uint8_t validCertMsg[] = {
        0x00,                   /* request_context len = 0 */
        0x00, 0x00, 0x0A,       /* certificate_list len = 10 */
        0x00, 0x00, 0x01, 0xAA, /* cert_data len = 1 */
        0x00, 0x04,             /* extensions len = 4 */
        0xCA, 0x34, 0x00, 0x00  /* trust_anchors, len = 0 */
    };
    hsCtx.extFlag.haveTrustAnchors = true;
    hsMsg.type = CERTIFICATE;
    ASSERT_EQ(Tls13ParseCertificate(ctx, validCertMsg, sizeof(validCertMsg), &hsMsg), HITLS_SUCCESS);
    HS_CleanMsg(&hsMsg);

    /* 1. Unsolicited trust_anchors (haveTrustAnchors == false) -> rejected */
    hsCtx.extFlag.haveTrustAnchors = false;
    (void)memset(&hsMsg, 0, sizeof(hsMsg));
    hsMsg.type = CERTIFICATE;
    ASSERT_NE(Tls13ParseCertificate(ctx, validCertMsg, sizeof(validCertMsg), &hsMsg), HITLS_SUCCESS);
    HS_CleanMsg(&hsMsg);

    /* 2. Non-empty trust_anchors (extMsgLen == 1) -> rejected */
    static const uint8_t nonEmptyCertMsg[] = {
        0x00,
        0x00, 0x00, 0x0B,
        0x00, 0x00, 0x01, 0xAA,
        0x00, 0x05,
        0xCA, 0x34, 0x00, 0x01, 0x00
    };
    hsCtx.extFlag.haveTrustAnchors = true;
    (void)memset(&hsMsg, 0, sizeof(hsMsg));
    hsMsg.type = CERTIFICATE;
    ASSERT_NE(Tls13ParseCertificate(ctx, nonEmptyCertMsg, sizeof(nonEmptyCertMsg), &hsMsg), HITLS_SUCCESS);
    HS_CleanMsg(&hsMsg);

    /* 3. trust_anchors on second CertificateEntry (certIndex == 1) -> rejected */
    static const uint8_t secondEntryCertMsg[] = {
        0x00,
        0x00, 0x00, 0x10,
        0x00, 0x00, 0x01, 0xAA, 0x00, 0x00,
        0x00, 0x00, 0x01, 0xBB, 0x00, 0x04, 0xCA, 0x34, 0x00, 0x00
    };
    (void)memset(&hsMsg, 0, sizeof(hsMsg));
    hsMsg.type = CERTIFICATE;
    ASSERT_NE(Tls13ParseCertificate(ctx, secondEntryCertMsg, sizeof(secondEntryCertMsg), &hsMsg), HITLS_SUCCESS);
    HS_CleanMsg(&hsMsg);

    /* 4. Duplicate trust_anchors on certIndex 0 -> rejected */
    static const uint8_t dupCertMsg[] = {
        0x00,
        0x00, 0x00, 0x0E,
        0x00, 0x00, 0x01, 0xAA,
        0x00, 0x08,
        0xCA, 0x34, 0x00, 0x00,
        0xCA, 0x34, 0x00, 0x00
    };
    (void)memset(&hsMsg, 0, sizeof(hsMsg));
    hsMsg.type = CERTIFICATE;
    ASSERT_NE(Tls13ParseCertificate(ctx, dupCertMsg, sizeof(dupCertMsg), &hsMsg), HITLS_SUCCESS);
    HS_CleanMsg(&hsMsg);

    /* 5. Non-TLS1.3 negotiated version (DTLS 1.3) -> trust_anchors on CertificateEntry rejected */
    ctx->negotiatedInfo.version = HITLS_VERSION_DTLS13;
    hsCtx.extFlag.haveTrustAnchors = true;
    (void)memset(&hsMsg, 0, sizeof(hsMsg));
    hsMsg.type = CERTIFICATE;
    ASSERT_NE(Tls13ParseCertificate(ctx, validCertMsg, sizeof(validCertMsg), &hsMsg), HITLS_SUCCESS);
    HS_CleanMsg(&hsMsg);

EXIT:
    HS_CleanMsg(&hsMsg);
    if (ctx != NULL) {
        ctx->hsCtx = NULL;
    }
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(cfg);
#endif
#endif
}
/* END_CASE */
#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && defined(HITLS_PKI_X509_VFY)


/* ════════════════════════════════════════════════════════════════════
 * 11. Helpers for C06/C07/C13/C16/C24/C31 Comprehensive Test Matrices
 * ════════════════════════════════════════════════════════════════════ */

#if defined(HITLS_PKI_X509_CRL_PARSE) && defined(HITLS_CRYPTO_ECDSA) && defined(HITLS_CRYPTO_RSA) && \
    defined(HITLS_CRYPTO_RSA_EMSA_PSS) && defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && \
    defined(HITLS_CRYPTO_SHA256) && defined(HITLS_CRYPTO_SHA384) && defined(HITLS_CRYPTO_SHA1)
static CRYPT_EAL_PkeyCtx *TestGenEcKey(CRYPT_PKEY_ParaId curveId)
{
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    if (key == NULL) {
        return NULL;
    }
    if (CRYPT_EAL_PkeySetParaById(key, curveId) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(key) != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(key);
        return NULL;
    }
    return key;
}
#endif

#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && defined(HITLS_CRYPTO_SHA384)
static CRYPT_EAL_PkeyCtx *TestGenRsaKey(uint32_t bits)
{
    uint8_t e[] = { 0x01, 0x00, 0x01 };
    CRYPT_EAL_PkeyPara para = {0};
    para.id = CRYPT_PKEY_RSA;
    para.para.rsaPara.e = e;
    para.para.rsaPara.eLen = sizeof(e);
    para.para.rsaPara.bits = bits;
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
    if (key == NULL) {
        return NULL;
    }
    if (CRYPT_EAL_PkeySetPara(key, &para) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(key) != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(key);
        return NULL;
    }
    return key;
}

static bool TestSetRsaPssParam(CRYPT_EAL_PkeyCtx *key, CRYPT_MD_AlgId mdAlg,
                               CRYPT_MD_AlgId mgfMdAlg, int32_t saltLen)
{
    int32_t md = (int32_t)mdAlg;
    int32_t mgf = (int32_t)mgfMdAlg;
    int32_t sl = saltLen;
    BSL_Param pssParam[4] = {
        {CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &md, sizeof(md), 0},
        {CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &mgf, sizeof(mgf), 0},
        {CRYPT_PARAM_RSA_SALTLEN, BSL_PARAM_TYPE_INT32, &sl, sizeof(sl), 0},
        BSL_PARAM_END
    };
    return CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_RSA_EMSA_PSS, pssParam, 0) == CRYPT_SUCCESS;
}
#endif

#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_SHA384)
static bool TestSetRsaPkcs15Param(CRYPT_EAL_PkeyCtx *key, CRYPT_MD_AlgId mdAlg)
{
    int32_t md = (int32_t)mdAlg;
    return CRYPT_EAL_PkeyCtrl(key, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &md, sizeof(md)) == CRYPT_SUCCESS;
}
#endif

#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && defined(HITLS_CRYPTO_SHA384)
static bool BuildRsaPssAlgIdDer(const uint8_t *hashOid, uint32_t hashOidLen,
                                const uint8_t *mgfHashOid, uint32_t mgfHashOidLen,
                                uint64_t saltLen, TestDerBuf *out)
{
    static const uint8_t pssOid[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    static const uint8_t mgf1Oid[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08 };
    static const uint8_t derNull[] = { 0x05, 0x00 };

    TestDerBuf hAlgBody = {0}, hAlgSeq = {0}, hCtx = {0};
    TestDerBuf mHashBody = {0}, mHashSeq = {0}, mgfBody = {0}, mgfSeq = {0}, mCtx = {0};
    TestDerBuf sInt = {0}, sCtx = {0}, pssBody = {0}, pssSeq = {0}, outerBody = {0};

    bool ok = DerAppendTlv(&hAlgBody, BSL_ASN1_TAG_OBJECT_ID, hashOid, hashOidLen) &&
              DerAppendRaw(&hAlgBody, derNull, sizeof(derNull)) &&
              DerAppendTlv(&hAlgSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           hAlgBody.data, hAlgBody.len) &&
              DerAppendTlv(&hCtx, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 0u,
                           hAlgSeq.data, hAlgSeq.len) &&
              DerAppendTlv(&mHashBody, BSL_ASN1_TAG_OBJECT_ID, mgfHashOid, mgfHashOidLen) &&
              DerAppendRaw(&mHashBody, derNull, sizeof(derNull)) &&
              DerAppendTlv(&mHashSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           mHashBody.data, mHashBody.len) &&
              DerAppendTlv(&mgfBody, BSL_ASN1_TAG_OBJECT_ID, mgf1Oid, sizeof(mgf1Oid)) &&
              DerAppendRaw(&mgfBody, mHashSeq.data, mHashSeq.len) &&
              DerAppendTlv(&mgfSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           mgfBody.data, mgfBody.len) &&
              DerAppendTlv(&mCtx, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 1u,
                           mgfSeq.data, mgfSeq.len) &&
              DerAppendU64Int(&sInt, saltLen) &&
              DerAppendTlv(&sCtx, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 2u,
                           sInt.data, sInt.len) &&
              DerAppendRaw(&pssBody, hCtx.data, hCtx.len) &&
              DerAppendRaw(&pssBody, mCtx.data, mCtx.len) &&
              DerAppendRaw(&pssBody, sCtx.data, sCtx.len) &&
              DerAppendTlv(&pssSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           pssBody.data, pssBody.len) &&
              DerAppendTlv(&outerBody, BSL_ASN1_TAG_OBJECT_ID, pssOid, sizeof(pssOid)) &&
              DerAppendRaw(&outerBody, pssSeq.data, pssSeq.len) &&
              DerAppendTlv(out, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           outerBody.data, outerBody.len);

    DerBufFree(&hAlgBody);
    DerBufFree(&hAlgSeq);
    DerBufFree(&hCtx);
    DerBufFree(&mHashBody);
    DerBufFree(&mHashSeq);
    DerBufFree(&mgfBody);
    DerBufFree(&mgfSeq);
    DerBufFree(&mCtx);
    DerBufFree(&sInt);
    DerBufFree(&sCtx);
    DerBufFree(&pssBody);
    DerBufFree(&pssSeq);
    DerBufFree(&outerBody);
    return ok;
}
#endif

static bool BuildCustomMtcTbsDer(uint64_t serial, const uint8_t *caId, uint32_t caIdLen,
                                 const uint8_t *spkiDer, uint32_t spkiLen,
                                 const uint8_t *customExtsDer, uint32_t customExtsLen,
                                 TestDerBuf *outTbs)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t emptyNameDer[] = {0x30, 0x00};
    TestDerBuf body = {0}, issuer = {0}, extWrap = {0};
    bool ok = BuildTrustAnchorNameDer(caId, caIdLen, &issuer) &&
              DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
              DerAppendU64Int(&body, serial) &&
              DerAppendRaw(&body, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer)) &&
              DerAppendRaw(&body, issuer.data, issuer.len) &&
              DerAppendRaw(&body, g_validityDer, sizeof(g_validityDer)) &&
              DerAppendRaw(&body, emptyNameDer, sizeof(emptyNameDer)) &&
              DerAppendRaw(&body, spkiDer, spkiLen) &&
              DerAppendTlv(&extWrap, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           customExtsDer, customExtsLen) &&
              DerAppendTlv(&body, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
                           extWrap.data, extWrap.len) &&
              DerAppendTlv(outTbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           body.data, body.len);
    DerBufFree(&body);
    DerBufFree(&issuer);
    DerBufFree(&extWrap);
    return ok;
}

#ifdef HITLS_PKI_X509_CRL_PARSE
static bool BuildMtcCrlDerEx(const uint8_t *caId, uint32_t caIdLen,
                             const CRYPT_EAL_PkeyCtx *signKey, CRYPT_MD_AlgId signMd,
                             const uint8_t *sigAlgDer, uint32_t sigAlgDerLen,
                             const char *thisUpdate, const char *nextUpdate,
                             bool hasRevokedSerial, uint64_t revokedSerial, bool removeFromCrl,
                             uint64_t crlNumber, uint64_t deltaBaseCrlNum,
                             const uint8_t *akiKid, uint32_t akiKidLen,
                             TestDerBuf *outCrl)
{
    static const uint8_t crlNumOid[] = { 0x55, 0x1D, 0x14 };
    static const uint8_t deltaIndOid[] = { 0x55, 0x1D, 0x1B };
    static const uint8_t akiOid[] = { 0x55, 0x1D, 0x23 };
    /* reasonCode = removeFromCRL (8): SEQUENCE { OID 2.5.29.21, OCTET STRING { ENUMERATED 8 } } */
    static const uint8_t removeReasonExt[] = {
        0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x15, 0x04, 0x03, 0x0A, 0x01, 0x08
    };
    static const char revTime[] = "260201000000Z";
    uint8_t v2Int = 1u;
    uint8_t boolTrue = 0xFFu;

    TestDerBuf issuer = {0}, tbsBody = {0}, tbs = {0};
    TestDerBuf revEntryBody = {0}, revEntryExts = {0}, revEntrySeq = {0}, revList = {0};
    TestDerBuf extItems = {0}, extSeq = {0}, numInt = {0}, numExtBody = {0}, numExt = {0};
    TestDerBuf deltaInt = {0}, deltaExtBody = {0}, deltaExt = {0};
    TestDerBuf akiTag = {0}, akiSeq = {0}, akiExtBody = {0}, akiExt = {0};
    TestDerBuf crlBody = {0}, sigBits = {0};
    uint8_t *sig = NULL;
    uint32_t sigCap = CRYPT_EAL_PkeyGetSignLen(signKey);
    uint32_t sigLen = sigCap;
    uint8_t zeroPad = 0;
    bool ok = false;

    if (sigCap == 0) {
        return false;
    }
    sig = (uint8_t *)BSL_SAL_Malloc(sigCap);
    if (sig == NULL) {
        return false;
    }

    ok = BuildTrustAnchorNameDer(caId, caIdLen, &issuer) &&
         DerAppendTlv(&tbsBody, BSL_ASN1_TAG_INTEGER, &v2Int, 1) &&
         DerAppendRaw(&tbsBody, sigAlgDer, sigAlgDerLen) &&
         DerAppendRaw(&tbsBody, issuer.data, issuer.len) &&
         DerAppendTlv(&tbsBody, BSL_ASN1_TAG_UTCTIME, (const uint8_t *)thisUpdate, (uint32_t)strlen(thisUpdate)) &&
         (nextUpdate == NULL ||
          DerAppendTlv(&tbsBody, BSL_ASN1_TAG_UTCTIME, (const uint8_t *)nextUpdate, (uint32_t)strlen(nextUpdate)));

    if (ok && hasRevokedSerial) {
        ok = DerAppendU64Int(&revEntryBody, revokedSerial) &&
             DerAppendTlv(&revEntryBody, BSL_ASN1_TAG_UTCTIME, (const uint8_t *)revTime, (uint32_t)strlen(revTime));
        if (ok && removeFromCrl) {
            ok = DerAppendTlv(&revEntryExts, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              removeReasonExt, sizeof(removeReasonExt)) &&
                 DerAppendRaw(&revEntryBody, revEntryExts.data, revEntryExts.len);
        }
        if (ok) {
            ok = DerAppendTlv(&revEntrySeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              revEntryBody.data, revEntryBody.len) &&
                 DerAppendTlv(&revList, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              revEntrySeq.data, revEntrySeq.len) &&
                 DerAppendRaw(&tbsBody, revList.data, revList.len);
        }
    }

    if (ok && (crlNumber > 0 || deltaBaseCrlNum > 0 || (akiKid != NULL && akiKidLen > 0))) {
        if (crlNumber > 0) {
            ok = DerAppendU64Int(&numInt, crlNumber) &&
                 DerAppendTlv(&numExtBody, BSL_ASN1_TAG_OBJECT_ID, crlNumOid, sizeof(crlNumOid)) &&
                 DerAppendTlv(&numExtBody, BSL_ASN1_TAG_OCTETSTRING, numInt.data, numInt.len) &&
                 DerAppendTlv(&numExt, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              numExtBody.data, numExtBody.len) &&
                 DerAppendRaw(&extItems, numExt.data, numExt.len);
        }
        if (ok && deltaBaseCrlNum > 0) {
            ok = DerAppendU64Int(&deltaInt, deltaBaseCrlNum) &&
                 DerAppendTlv(&deltaExtBody, BSL_ASN1_TAG_OBJECT_ID, deltaIndOid, sizeof(deltaIndOid)) &&
                 DerAppendTlv(&deltaExtBody, BSL_ASN1_TAG_BOOLEAN, &boolTrue, 1) &&
                 DerAppendTlv(&deltaExtBody, BSL_ASN1_TAG_OCTETSTRING, deltaInt.data, deltaInt.len) &&
                 DerAppendTlv(&deltaExt, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              deltaExtBody.data, deltaExtBody.len) &&
                 DerAppendRaw(&extItems, deltaExt.data, deltaExt.len);
        }
        if (ok && akiKid != NULL && akiKidLen > 0) {
            ok = DerAppendTlv(&akiTag, BSL_ASN1_CLASS_CTX_SPECIFIC | 0u, akiKid, akiKidLen) &&
                 DerAppendTlv(&akiSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              akiTag.data, akiTag.len) &&
                 DerAppendTlv(&akiExtBody, BSL_ASN1_TAG_OBJECT_ID, akiOid, sizeof(akiOid)) &&
                 DerAppendTlv(&akiExtBody, BSL_ASN1_TAG_OCTETSTRING, akiSeq.data, akiSeq.len) &&
                 DerAppendTlv(&akiExt, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              akiExtBody.data, akiExtBody.len) &&
                 DerAppendRaw(&extItems, akiExt.data, akiExt.len);
        }
        if (ok) {
            ok = DerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              extItems.data, extItems.len) &&
                 DerAppendTlv(&tbsBody, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 0u,
                              extSeq.data, extSeq.len);
        }
    }

    if (ok) {
        ok = DerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                          tbsBody.data, tbsBody.len) &&
             CRYPT_EAL_PkeySign(signKey, signMd, tbs.data, tbs.len, sig, &sigLen) == CRYPT_SUCCESS &&
             DerAppendRaw(&sigBits, &zeroPad, 1) &&
             DerAppendRaw(&sigBits, sig, sigLen) &&
             DerAppendRaw(&crlBody, tbs.data, tbs.len) &&
             DerAppendRaw(&crlBody, sigAlgDer, sigAlgDerLen) &&
             DerAppendTlv(&crlBody, BSL_ASN1_TAG_BITSTRING, sigBits.data, sigBits.len) &&
             DerAppendTlv(outCrl, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                          crlBody.data, crlBody.len);
    }

    BSL_SAL_FREE(sig);
    DerBufFree(&issuer);
    DerBufFree(&tbsBody);
    DerBufFree(&tbs);
    DerBufFree(&revEntryBody);
    DerBufFree(&revEntryExts);
    DerBufFree(&revEntrySeq);
    DerBufFree(&revList);
    DerBufFree(&extItems);
    DerBufFree(&extSeq);
    DerBufFree(&numInt);
    DerBufFree(&numExtBody);
    DerBufFree(&numExt);
    DerBufFree(&deltaInt);
    DerBufFree(&deltaExtBody);
    DerBufFree(&deltaExt);
    DerBufFree(&akiTag);
    DerBufFree(&akiSeq);
    DerBufFree(&akiExtBody);
    DerBufFree(&akiExt);
    DerBufFree(&crlBody);
    DerBufFree(&sigBits);
    return ok;
}

static bool BuildMtcCrlDer(const uint8_t *caId, uint32_t caIdLen,
                           const CRYPT_EAL_PkeyCtx *signKey, CRYPT_MD_AlgId signMd,
                           const uint8_t *sigAlgDer, uint32_t sigAlgDerLen,
                           const char *thisUpdate, const char *nextUpdate,
                           bool hasRevokedSerial, uint64_t revokedSerial, bool removeFromCrl,
                           uint64_t crlNumber, uint64_t deltaBaseCrlNum,
                           TestDerBuf *outCrl)
{
    return BuildMtcCrlDerEx(caId, caIdLen, signKey, signMd, sigAlgDer, sigAlgDerLen,
                            thisUpdate, nextUpdate, hasRevokedSerial, revokedSerial,
                            removeFromCrl, crlNumber, deltaBaseCrlNum, NULL, 0, outCrl);
}
#endif

static bool BuildSignedMtcCert(uint64_t serial, const uint8_t *caId, uint32_t caIdLen,
                               CRYPT_MD_AlgId logHashAlg,
                               const CRYPT_EAL_PkeyCtx *leafKey,
                               const CRYPT_EAL_PkeyCtx *caKey, CRYPT_MD_AlgId caSignMd,
                               bool includeCaSig,
                               const uint8_t *customExtsDer, uint32_t customExtsLen,
                               HITLS_X509_Cert **outCert, uint8_t outEntryHash[64], uint32_t *outHashLen)
{
    uint8_t *spki = NULL, *caSig = NULL;
    uint32_t spkiLen = 0, caSigLen = 0;
    TestDerBuf tbs = {0}, certDer = {0};
    uint8_t eh[64];
    uint32_t ehLen = sizeof(eh);
    uint8_t logId[32];
    uint32_t logIdLen = sizeof(logId);
    uint16_t logNum = (uint16_t)(serial >> 48);
    uint64_t idx = serial & ((UINT64_C(1) << 48) - 1u);
    uint8_t pBuf[1024];
    uint32_t pLen = sizeof(pBuf);
    bool ok = false;

    if (!EncodeKeySpkiDer(leafKey, &spki, &spkiLen)) {
        goto ERR;
    }
    if (customExtsDer != NULL) {
        if (!BuildCustomMtcTbsDer(serial, caId, caIdLen, spki, spkiLen, customExtsDer, customExtsLen, &tbs)) {
            goto ERR;
        }
    } else {
        if (!BuildMtcTbsDer(serial, caId, caIdLen, spki, spkiLen, NULL, 0, NULL, 0, &tbs)) {
            goto ERR;
        }
    }
    if (HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, NULL, 0, logHashAlg, eh, &ehLen) != HITLS_PKI_SUCCESS) {
        goto ERR;
    }
    if (outEntryHash != NULL) {
        (void)memcpy(outEntryHash, eh, ehLen);
    }
    if (outHashLen != NULL) {
        *outHashLen = ehLen;
    }

    HITLS_MTC_CosignerSig cs = {0};
    HITLS_MTC_Proof pr = { .start = idx, .end = idx + 1u };
    if (includeCaSig) {
        if (HITLS_MTC_BuildLogId(caId, caIdLen, logNum, logId, &logIdLen) != HITLS_PKI_SUCCESS ||
            !SignCosignedSubtree(caKey, caSignMd, caId, caIdLen, logId, logIdLen,
                                 idx, idx + 1u, eh, ehLen, &caSig, &caSigLen)) {
            goto ERR;
        }
        cs.cosignerId.id = (uint8_t *)(uintptr_t)caId;
        cs.cosignerId.idLen = caIdLen;
        cs.signature = caSig;
        cs.signatureLen = caSigLen;
        pr.signatures = &cs;
        pr.signatureCount = 1;
    }
    if (HITLS_MTC_ProofEncode(&pr, pBuf, &pLen) != HITLS_PKI_SUCCESS ||
        !WrapX509CertDer(tbs.data, tbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                         pBuf, pLen, 0, &certDer)) {
        goto ERR;
    }
    BSL_Buffer certBuf = { certDer.data, certDer.len };
    ok = (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &certBuf, outCert) == HITLS_PKI_SUCCESS);
ERR:
    BSL_SAL_FREE(caSig);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs);
    DerBufFree(&certDer);
    return ok;
}

static int32_t VerifySingleMtcCert(HITLS_X509_StoreCtx *store, HITLS_X509_Cert *cert)
{
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    if (chain == NULL) {
        return BSL_MALLOC_FAIL;
    }
    int32_t ret = BSL_LIST_AddElement(chain, cert, BSL_LIST_POS_END);
    if (ret == BSL_SUCCESS) {
        ret = HITLS_X509_CertVerify(store, chain);
    }
    BSL_LIST_DeleteAll(chain, TestListNoopFree);
    BSL_SAL_FREE(chain);
    return ret;
}

/* ════════════════════════════════════════════════════════════════════
 * 12. C31 (OID & Errno Renumbering) + C13 (RSA-PSS MGF1 & saltLen=0)
 * ════════════════════════════════════════════════════════════════════ */

#endif

/**
 * @test UT_PKI_MTC_ERRNO_AND_PSS_C13_001
 * @precon PKI MTC, X.509 verification, RSA-PSS, Ed25519, SHA-256 and SHA-384 are enabled.
 * @brief Check the MTC OID and error ranges and verify RSA-PSS vectors with distinct MGF1 hashes and salt lengths.
 * @expect Assigned values are consecutive and verification honors the CA parameters, including zero salt length.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_ERRNO_AND_PSS_C13_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_CRYPTO_RSA) || !defined(HITLS_CRYPTO_RSA_EMSA_PSS) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA384)
    SKIP_TEST();
#else
    /*
     * Independent OpenSSL 3.6.5 RSA-PSS signature vectors for draft-09 CosignedSubtree:
     *   caId = 82 DB 4E 13 (oid/1.3.6.1.4.1.44494.19), log 1 (oid/1.3.6.1.4.1.44494.19.0.1),
     *   serial = (1 << 48) | 10, subtree = [10, 11).
     * Reproducible commands (OpenSSL 3.6.5):
     *   openssl dgst -sha256 -binary cosign_msg.bin > cosign_dgst.bin
     *   openssl pkeyutl -sign -inkey ca_rsa2048.pem -in cosign_dgst.bin -out sig.bin \
     *     -pkeyopt digest:sha256 -pkeyopt rsa_padding_mode:pss \
     *     -pkeyopt rsa_mgf1_md:<sha384|sha256> -pkeyopt rsa_pss_saltlen:<0|32>
     * Cross-verified with `openssl pkeyutl -verify` (strict 3x3 identity matrix) and raw EM decode.
     */
    static const uint8_t kExtRsaCaSpki[294] = {
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00,
        0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00, 0xB5, 0x2A, 0xD3,
        0x1A, 0x87, 0x5C, 0x6C, 0x95, 0xA4, 0x89, 0xFB, 0x26, 0x27, 0xBC, 0xD6,
        0x38, 0x06, 0x8D, 0x27, 0x47, 0xC5, 0x20, 0x0B, 0xFB, 0xC9, 0xBF, 0x55,
        0x03, 0x8D, 0xCE, 0xBA, 0x8D, 0x1E, 0x13, 0x45, 0x4D, 0x9D, 0x84, 0x4F,
        0xD8, 0xE5, 0x75, 0x52, 0x64, 0xF8, 0x16, 0xBC, 0x0E, 0x4F, 0x5F, 0xE5,
        0x9E, 0x9B, 0x6A, 0xAB, 0x31, 0xE2, 0xD8, 0x97, 0x7F, 0x04, 0x93, 0x2B,
        0xD6, 0x32, 0x71, 0x03, 0x11, 0xB5, 0x55, 0xF0, 0xF2, 0x94, 0xD9, 0xB2,
        0x2D, 0x32, 0xA7, 0x25, 0x63, 0x8E, 0x2B, 0xA5, 0x0A, 0x28, 0x07, 0xA8,
        0xCF, 0xEA, 0x2A, 0x6D, 0x27, 0xA8, 0xB3, 0xBB, 0x22, 0xFF, 0xC3, 0x0A,
        0x56, 0xD2, 0x77, 0x52, 0xC6, 0x80, 0xE8, 0x1E, 0x0F, 0x68, 0x74, 0x29,
        0x04, 0x24, 0x53, 0xC1, 0x53, 0xDC, 0xEA, 0x93, 0xE2, 0x79, 0x40, 0xB3,
        0xF8, 0x08, 0x0F, 0xE9, 0x5D, 0x34, 0xD6, 0xD0, 0x41, 0xEB, 0x56, 0x87,
        0xB3, 0x0A, 0x5A, 0x26, 0xC4, 0x4C, 0xEB, 0xFA, 0x68, 0x18, 0xA5, 0x6F,
        0x91, 0xD4, 0x6C, 0x1E, 0x48, 0x81, 0xB0, 0x04, 0x81, 0x8B, 0xBF, 0x94,
        0xF5, 0xAD, 0xA9, 0xEB, 0xFD, 0xDA, 0x8B, 0x76, 0x75, 0x38, 0x9F, 0xBB,
        0xD5, 0x88, 0x93, 0xEF, 0xCF, 0x34, 0xAB, 0xA8, 0x90, 0x3D, 0xFF, 0xC8,
        0x32, 0x38, 0x63, 0x9B, 0x15, 0xAC, 0x56, 0xB1, 0xC4, 0xA7, 0xE4, 0x97,
        0x50, 0x24, 0x8B, 0x90, 0x5E, 0xBF, 0x2D, 0x7D, 0x83, 0xCA, 0x2D, 0xB9,
        0x8A, 0x9E, 0x22, 0x71, 0x3F, 0x22, 0xDE, 0xFC, 0xA4, 0x63, 0x4D, 0x67,
        0xBD, 0x5A, 0xED, 0x6D, 0x61, 0x8F, 0xAE, 0xE0, 0x5C, 0x93, 0x35, 0x08,
        0xC4, 0x0E, 0x91, 0x3B, 0x7D, 0x86, 0x9E, 0xA2, 0x43, 0xEF, 0x01, 0xED,
        0x61, 0x0D, 0xB4, 0xFE, 0x7F, 0xFE, 0xA8, 0xB8, 0x8B, 0xFC, 0x5C, 0x73,
        0xB9, 0x02, 0x03, 0x01, 0x00, 0x01
    };
    static const uint8_t kExtLeafSpki[44] = {
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
        0x0A, 0xB4, 0xD7, 0x7F, 0x7D, 0xC2, 0x20, 0x33, 0xA3, 0x8F, 0x57, 0x58,
        0x20, 0xC6, 0xB3, 0x8F, 0x98, 0x72, 0x67, 0x81, 0x4C, 0x51, 0xE6, 0xAD,
        0x89, 0xE0, 0x65, 0x23, 0xF3, 0xF9, 0x18, 0xF3
    };
    static const uint8_t kExtEntryHash[32] = {
        0x30, 0x91, 0x24, 0xF1, 0x3A, 0xB3, 0x76, 0x47, 0x22, 0xAE, 0x78, 0xE3,
        0x20, 0xC4, 0x0D, 0xA3, 0x50, 0x2E, 0x5D, 0xCE, 0x3C, 0x33, 0xB7, 0xEF,
        0xAF, 0x6A, 0x16, 0x12, 0xC8, 0x53, 0xDA, 0xF0
    };
    static const uint8_t kExtSigSha256Mgf384Salt0[256] = {
        0x9F, 0xD3, 0x50, 0x43, 0x92, 0xA4, 0x62, 0xD0, 0x04, 0x47, 0x2C, 0x2C,
        0x5C, 0xD4, 0x5A, 0xE6, 0x4A, 0x95, 0x2A, 0x16, 0x7A, 0x3A, 0x08, 0x68,
        0xE9, 0x58, 0x81, 0x06, 0xDB, 0xDD, 0xDF, 0x40, 0x15, 0xB1, 0x0B, 0xEA,
        0x7B, 0x98, 0x80, 0xB1, 0xC7, 0x01, 0x39, 0x1E, 0xA2, 0x47, 0x3A, 0xE9,
        0xDF, 0xC3, 0xF5, 0xC0, 0x84, 0x94, 0x32, 0x17, 0xA1, 0xB9, 0x6B, 0x6F,
        0x48, 0xC1, 0x8B, 0x52, 0xEF, 0xF8, 0x28, 0x15, 0x1F, 0xD5, 0x3D, 0xBD,
        0x55, 0x38, 0x39, 0x7A, 0x85, 0x5C, 0x43, 0x2C, 0x6B, 0x42, 0x2C, 0x52,
        0x0D, 0x8D, 0xAF, 0x33, 0x9B, 0x79, 0x27, 0x8A, 0x32, 0x07, 0x6D, 0xF4,
        0x1D, 0xB8, 0x87, 0x09, 0x7E, 0x91, 0x62, 0xFF, 0x47, 0x81, 0x0D, 0xDF,
        0x43, 0x9C, 0x8E, 0x04, 0x4E, 0xEF, 0x26, 0xD3, 0xBA, 0xFE, 0x88, 0x69,
        0xD9, 0x4E, 0xFC, 0x8C, 0x20, 0x37, 0x22, 0x0C, 0x83, 0xB6, 0xBA, 0xB5,
        0x53, 0x6A, 0xCD, 0xE7, 0xDA, 0xEB, 0x70, 0xF5, 0x1E, 0x9D, 0x4A, 0xC6,
        0x02, 0xD9, 0x06, 0xD6, 0x88, 0x67, 0x44, 0xEE, 0x3F, 0x34, 0x37, 0xEA,
        0x9D, 0xD8, 0x2E, 0xB7, 0xC5, 0x20, 0x85, 0x54, 0x58, 0x7F, 0x3F, 0xB9,
        0xFE, 0x0D, 0x10, 0xBB, 0xA4, 0x5B, 0x68, 0xDB, 0xCF, 0xD0, 0xBA, 0x0B,
        0x31, 0x77, 0xFA, 0x36, 0xCC, 0x48, 0x6C, 0xE9, 0xCB, 0x1C, 0x3E, 0xCE,
        0x2A, 0x3B, 0x25, 0x05, 0x74, 0xA5, 0xF7, 0x68, 0x95, 0x3B, 0x5C, 0x7B,
        0x01, 0xFB, 0x0D, 0x4F, 0xD7, 0xF0, 0x9A, 0x9F, 0x8A, 0x47, 0xE5, 0x5E,
        0xC6, 0xF1, 0x42, 0x64, 0x05, 0xAE, 0xFE, 0xEB, 0x8D, 0x88, 0x92, 0x25,
        0xB2, 0x1A, 0x49, 0xA2, 0x78, 0xCB, 0x3B, 0xDC, 0x4A, 0x37, 0x3C, 0x5F,
        0xAA, 0x8B, 0xE7, 0x08, 0x76, 0xAC, 0xA1, 0xD5, 0x08, 0x76, 0xF6, 0xEC,
        0x90, 0xE0, 0x7B, 0x82
    };
    static const uint8_t kExtSigSha256Mgf256Salt0[256] = {
        0x9A, 0x33, 0x23, 0xE2, 0x13, 0x29, 0x38, 0x2D, 0xDF, 0x8D, 0x02, 0x73,
        0x1D, 0xB1, 0x68, 0x66, 0x6B, 0x43, 0x59, 0x1F, 0x80, 0x14, 0x1E, 0x62,
        0x2D, 0xAC, 0x7B, 0xE4, 0xF3, 0xC4, 0x70, 0x79, 0x93, 0x87, 0x8C, 0x0D,
        0xE7, 0x85, 0xFB, 0x40, 0x55, 0x75, 0x0A, 0x26, 0xD5, 0x02, 0x9B, 0xE7,
        0x83, 0x34, 0x0D, 0x77, 0xEF, 0xA9, 0xA5, 0x06, 0x35, 0xAD, 0xF2, 0xBC,
        0x63, 0x92, 0x14, 0x5D, 0x1D, 0x83, 0x0F, 0xBC, 0x53, 0x47, 0x88, 0x38,
        0xAD, 0xD8, 0xA7, 0x00, 0x9C, 0x94, 0x7C, 0x26, 0xCC, 0x18, 0xD2, 0x7C,
        0x98, 0x9C, 0x91, 0x4F, 0xE7, 0x35, 0xFF, 0x31, 0xFB, 0x9D, 0xA4, 0x47,
        0x97, 0xDD, 0xE3, 0x34, 0x8F, 0xB8, 0xF6, 0x08, 0x81, 0xC0, 0x4E, 0xD3,
        0x30, 0x68, 0x42, 0x36, 0xBF, 0x97, 0xD9, 0x00, 0x25, 0x2F, 0x76, 0x9C,
        0xCE, 0xED, 0x14, 0xFE, 0x8F, 0x83, 0x34, 0x4A, 0x85, 0x73, 0x3F, 0x12,
        0xE3, 0x7F, 0x15, 0xF0, 0xF1, 0x8D, 0x8D, 0xD8, 0xD9, 0xE3, 0x6E, 0x17,
        0xA1, 0x3B, 0xB0, 0x82, 0xBD, 0x21, 0x98, 0x44, 0xA1, 0x58, 0xC1, 0x64,
        0x60, 0xB8, 0xFD, 0x4D, 0xB3, 0x33, 0x7D, 0x37, 0xB8, 0x60, 0xC3, 0xC1,
        0x94, 0xC9, 0x4C, 0xD5, 0x07, 0x64, 0xE0, 0xE3, 0x84, 0x37, 0x76, 0x5A,
        0xC0, 0x86, 0x49, 0xEB, 0xD5, 0xAA, 0x36, 0x1E, 0x51, 0x5B, 0xF6, 0x66,
        0x1E, 0x69, 0xA9, 0x73, 0x01, 0x05, 0x26, 0xDA, 0xAB, 0x1D, 0x27, 0x8D,
        0x3C, 0xE4, 0x9D, 0xB0, 0xFA, 0xDC, 0x4C, 0xC9, 0x3D, 0x0C, 0xC4, 0xA2,
        0x8C, 0x16, 0xD2, 0x30, 0x78, 0x68, 0xAD, 0xC5, 0x38, 0xDA, 0x60, 0x09,
        0xDB, 0x2F, 0x0A, 0x76, 0xDA, 0x58, 0xDF, 0xC3, 0xB0, 0x08, 0x8A, 0x60,
        0x66, 0xF6, 0x5E, 0xED, 0xE5, 0x7F, 0xFD, 0xCF, 0xE4, 0xED, 0xB2, 0x3E,
        0x8D, 0xFD, 0x0B, 0xB9
    };
    static const uint8_t kExtSigSha256Mgf384Salt32[256] = {
        0x54, 0xB3, 0x70, 0xD0, 0xBB, 0x5B, 0x1C, 0x3E, 0x55, 0x43, 0x4A, 0x8E,
        0x0C, 0xC1, 0x9A, 0xCF, 0xCA, 0x15, 0x75, 0xF3, 0x3E, 0x70, 0x93, 0x00,
        0xA7, 0xFB, 0x91, 0x09, 0x40, 0x92, 0xBC, 0xA7, 0x30, 0x2C, 0x05, 0x22,
        0x17, 0x70, 0x9D, 0x45, 0xE8, 0xB5, 0x5D, 0x3D, 0x57, 0xC0, 0xD9, 0x1C,
        0x5C, 0xFA, 0xBA, 0x39, 0x34, 0xAB, 0x88, 0x71, 0x39, 0xC3, 0x42, 0x46,
        0x09, 0x99, 0x95, 0x06, 0xAB, 0x65, 0x3E, 0x73, 0xCA, 0x33, 0x58, 0xB1,
        0x31, 0x85, 0x5E, 0xA9, 0x1C, 0x75, 0x45, 0x4C, 0x89, 0x2D, 0x43, 0x20,
        0x8D, 0xE6, 0xD5, 0x4E, 0xE1, 0x45, 0xF5, 0x23, 0x06, 0x4D, 0xFD, 0x02,
        0x76, 0x33, 0x5E, 0x07, 0x55, 0xEA, 0x31, 0x94, 0xC2, 0xFF, 0x1C, 0x1A,
        0x1B, 0xD8, 0xD5, 0x34, 0xA6, 0x4E, 0x13, 0x98, 0x11, 0xA3, 0x93, 0xAF,
        0xD1, 0xC4, 0x1E, 0xDB, 0x13, 0x64, 0xC2, 0xAD, 0xB2, 0x36, 0xBF, 0xF4,
        0x7E, 0xE4, 0x7B, 0xC9, 0x4C, 0xD7, 0x68, 0x67, 0x74, 0x68, 0x9B, 0xA6,
        0x3C, 0x6D, 0xD5, 0xD5, 0x57, 0x99, 0x58, 0xE6, 0x17, 0x6F, 0x7E, 0xF3,
        0xE2, 0x55, 0xAB, 0xF2, 0xCB, 0x4E, 0xBC, 0xD8, 0x3E, 0xC7, 0x9C, 0x94,
        0xA8, 0x0D, 0x67, 0x5B, 0x58, 0xFB, 0x78, 0xBE, 0xD0, 0xD3, 0xCA, 0x1C,
        0x16, 0x70, 0x4C, 0x2E, 0xC6, 0xCA, 0x2A, 0xC8, 0x7D, 0x99, 0x65, 0xEE,
        0xA5, 0x5E, 0x0A, 0x33, 0x11, 0x84, 0x1E, 0xCF, 0x8F, 0x92, 0x13, 0xD6,
        0x7E, 0x0E, 0x3F, 0xE7, 0x37, 0xC5, 0x5B, 0x88, 0x55, 0xA9, 0x9F, 0xEC,
        0xA0, 0xA9, 0x30, 0x66, 0x6B, 0xFB, 0x19, 0xF2, 0x21, 0x7A, 0xA5, 0xFC,
        0x94, 0x51, 0x93, 0xD3, 0x1E, 0xA9, 0xA8, 0x10, 0xC3, 0x35, 0xEA, 0x15,
        0xD9, 0x2F, 0x5F, 0x24, 0xC2, 0x1B, 0x5A, 0x5E, 0x0A, 0x9E, 0x04, 0xA7,
        0xD1, 0xAC, 0x3A, 0x74
    };

    /* C31: Verify non-colliding PKI MTC error range and OID block */
    ASSERT_EQ((uint32_t)BSL_CID_MTC_PROOF, 5500u);
    ASSERT_EQ((uint32_t)BSL_CID_PE_MTC_CA_SHA256, 5501u);
    ASSERT_EQ((uint32_t)BSL_CID_RDNA_TRUST_ANCHOR_ID, 5502u);
    ASSERT_EQ((uint32_t)BSL_CID_ALG_UNSIGNED, 5503u);
    ASSERT_EQ((uint32_t)BSL_CID_MAX, 5504u);
    ASSERT_EQ((uint32_t)HITLS_MTC_ERR_INVALID_PARAM, 0x040a0001u);
    ASSERT_EQ((uint32_t)HITLS_MTC_ERR_LANDMARK_MISMATCH, 0x040a000eu);
    ASSERT_EQ((uint32_t)HITLS_MTC_ERR_LOG_NUMBER_ZERO, 0x040a0012u);
    ASSERT_EQ((uint32_t)HITLS_MTC_ERR_CA_CERT_INVALID, 0x040a001cu);

    CRYPT_EAL_PkeyCtx *caRsa = NULL, *leafKey = NULL;
    uint8_t *caSpki = NULL;
    uint32_t caSpkiLen = 0;
    TestDerBuf pssAlgDer = {0}, caCertDer = {0};
    TestDerBuf pssMgf256Der = {0}, caMgf256Der = {0}, pssSalt32Der = {0}, caSalt32Der = {0};
    TestDerBuf badRangeCaDer = {0}, extTbs = {0};
    TestDerBuf extCaDer[3] = {{0}, {0}, {0}}, extLeafDer[3] = {{0}, {0}, {0}};
    HITLS_X509_Cert *caCert = NULL, *caCertMgf256 = NULL, *caCertSalt32 = NULL, *badRangeCa = NULL;
    HITLS_X509_Cert *okLeaf = NULL, *leafMgfDiff = NULL, *leafSaltDiff = NULL, *badLeaf = NULL;
    HITLS_X509_Cert *extCa[3] = {NULL, NULL, NULL}, *extLeaf[3] = {NULL, NULL, NULL};
    HITLS_MTC_CaInfo info = {0}, badRangeInfo = {0}, extInfo = {0};
    HITLS_MTC_TrustStore *mtcStore = NULL, *mtcStoreDup = NULL;
    HITLS_X509_StoreCtx *store = NULL, *storeDup = NULL;

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caRsa = TestGenRsaKey(2048);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caRsa != NULL && leafKey != NULL && CRYPT_EAL_PkeyGen(leafKey) == CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(caRsa, &caSpki, &caSpkiLen));

    static const uint8_t sha256Oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t sha384Oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x13 };

    /* C13: Distinct main MD (SHA-256) vs MGF1 MD (SHA-384) AND explicit saltLen == 0 */
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha384Oid, sizeof(sha384Oid), 0, &pssAlgDer));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen,
                                  pssAlgDer.data, pssAlgDer.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL,
                                  true, true, true, true, &caCertDer));
    BSL_Buffer caBuf = { caCertDer.data, caCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &caBuf, &caCert), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_MTC_ParseCaCert(caCert, &info), HITLS_PKI_SUCCESS);
    ASSERT_EQ(info.sigAlgCid, BSL_CID_RSASSAPSS);
    ASSERT_EQ(info.sigMdAlg, CRYPT_MD_SHA256);
    ASSERT_EQ(info.sigMgfMdAlg, CRYPT_MD_SHA384);
    ASSERT_EQ(info.pssSaltLen, 0);
    ASSERT_TRUE(info.hasPssSaltLen);

    mtcStore = HITLS_MTC_TrustStoreNew();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(mtcStore != NULL && store != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, caCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, mtcStore), HITLS_PKI_SUCCESS);
    int64_t t = 1798761600; /* 2027-01-01 */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);

    /* Sign with matching RSA-PSS(SHA-256, MGF1-SHA384, saltLen=0) -> PASS */
    ASSERT_TRUE(TestSetRsaPssParam(caRsa, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 0));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 1u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caRsa, CRYPT_MD_SHA256, true, NULL, 0, &okLeaf, NULL, NULL));
    ASSERT_EQ(VerifySingleMtcCert(store, okLeaf), HITLS_PKI_SUCCESS);

    /* Independent verifiable sample varying ONLY MGF1 digest (SHA-256, MGF1-SHA256, saltLen=0):
     * fails against CA declaring MGF1-SHA384, passes against CA declaring MGF1-SHA256 */
    ASSERT_TRUE(TestSetRsaPssParam(caRsa, CRYPT_MD_SHA256, CRYPT_MD_SHA256, 0));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 3u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caRsa, CRYPT_MD_SHA256, true, NULL, 0, &leafMgfDiff, NULL, NULL));
    ASSERT_EQ(VerifySingleMtcCert(store, leafMgfDiff), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* Independent verifiable sample varying ONLY saltLen (SHA-256, MGF1-SHA384, saltLen=32):
     * fails against CA declaring saltLen=0, passes against CA declaring saltLen=32 */
    ASSERT_TRUE(TestSetRsaPssParam(caRsa, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 32));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 4u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caRsa, CRYPT_MD_SHA256, true, NULL, 0, &leafSaltDiff, NULL, NULL));
    ASSERT_EQ(VerifySingleMtcCert(store, leafSaltDiff), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* Sign with both MGF1 and saltLen mismatched -> FAIL */
    ASSERT_TRUE(TestSetRsaPssParam(caRsa, CRYPT_MD_SHA256, CRYPT_MD_SHA256, 32));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 2u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caRsa, CRYPT_MD_SHA256, true, NULL, 0, &badLeaf, NULL, NULL));
    ASSERT_EQ(VerifySingleMtcCert(store, badLeaf), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* Verify saltLen=0 and distinct MGF1 survive full pipeline: TrustStoreDup -> SetTrustStore -> StoreCtxDup */
    mtcStoreDup = HITLS_MTC_TrustStoreDup(mtcStore);
    ASSERT_TRUE(mtcStoreDup != NULL);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, mtcStoreDup), HITLS_PKI_SUCCESS);
    storeDup = HITLS_X509_StoreCtxDup(store);
    ASSERT_TRUE(storeDup != NULL);
    HITLS_MTC_TrustStoreFree(mtcStoreDup);
    mtcStoreDup = NULL;
    ASSERT_EQ(VerifySingleMtcCert(storeDup, okLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(storeDup, leafMgfDiff), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
    ASSERT_EQ(VerifySingleMtcCert(storeDup, leafSaltDiff), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
    HITLS_X509_StoreCtxFree(storeDup);
    storeDup = NULL;

    /* Prove leafMgfDiff is genuinely valid against CA(SHA-256, MGF1-SHA256, saltLen=0) */
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha256Oid, sizeof(sha256Oid), 0, &pssMgf256Der));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen, pssMgf256Der.data, pssMgf256Der.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caMgf256Der));
    BSL_Buffer caMgfBuf = { caMgf256Der.data, caMgf256Der.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &caMgfBuf, &caCertMgf256), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(mtcStore);
    mtcStore = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, caCertMgf256), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, mtcStore), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafMgfDiff), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, okLeaf), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* Prove leafSaltDiff is genuinely valid against CA(SHA-256, MGF1-SHA384, saltLen=32) */
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha384Oid, sizeof(sha384Oid), 32, &pssSalt32Der));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen, pssSalt32Der.data, pssSalt32Der.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caSalt32Der));
    BSL_Buffer caSaltBuf = { caSalt32Der.data, caSalt32Der.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &caSaltBuf, &caCertSalt32), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(mtcStore);
    mtcStore = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, caCertSalt32), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, mtcStore), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSaltDiff), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, okLeaf), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* Independent OpenSSL 3.6.5 RSA-PSS 3x3 cross-matrix:
     *   [0] (SHA-256, MGF1-SHA384, saltLen=0)
     *   [1] (SHA-256, MGF1-SHA256, saltLen=0)   -- differs ONLY in MGF1 digest
     *   [2] (SHA-256, MGF1-SHA384, saltLen=32)  -- differs ONLY in saltLen
     * Verified end-to-end via ParseCaCert -> TrustStoreDup -> StoreCtxSetTrustStore -> StoreCtxDup -> CertVerify. */
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 10u, caId, sizeof(caId),
                               kExtLeafSpki, sizeof(kExtLeafSpki), NULL, 0, NULL, 0, &extTbs));
    uint8_t extEh[32];
    uint32_t extEhLen = sizeof(extEh);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(extTbs.data, extTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                               extEh, &extEhLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(extEhLen, sizeof(kExtEntryHash));
    ASSERT_EQ(memcmp(extEh, kExtEntryHash, sizeof(kExtEntryHash)), 0);

    const uint8_t *extSigs[3] = {
        kExtSigSha256Mgf384Salt0,
        kExtSigSha256Mgf256Salt0,
        kExtSigSha256Mgf384Salt32
    };
    const TestDerBuf *extPssAlg[3] = { &pssAlgDer, &pssMgf256Der, &pssSalt32Der };
    const CRYPT_MD_AlgId extExpMgf[3] = { CRYPT_MD_SHA384, CRYPT_MD_SHA256, CRYPT_MD_SHA384 };
    const int32_t extExpSalt[3] = { 0, 0, 32 };
    for (uint32_t i = 0; i < 3u; i++) {
        HITLS_MTC_CosignerSig extCs = {
            { (uint8_t *)(uintptr_t)caId, sizeof(caId) },
            (uint8_t *)(uintptr_t)extSigs[i],
            256u
        };
        HITLS_MTC_Proof extPr = { .start = 10, .end = 11, .signatures = &extCs, .signatureCount = 1 };
        uint8_t extProofBuf[512];
        uint32_t extProofLen = sizeof(extProofBuf);
        ASSERT_EQ(HITLS_MTC_ProofEncode(&extPr, extProofBuf, &extProofLen), HITLS_PKI_SUCCESS);
        ASSERT_TRUE(WrapX509CertDer(extTbs.data, extTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                    extProofBuf, extProofLen, 0, &extLeafDer[i]));
        BSL_Buffer extLeafBuf = { extLeafDer[i].data, extLeafDer[i].len };
        ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &extLeafBuf, &extLeaf[i]), HITLS_PKI_SUCCESS);

        ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), kExtRsaCaSpki, sizeof(kExtRsaCaSpki),
                                      extPssAlg[i]->data, extPssAlg[i]->len,
                                      MTC_MIN_SERIAL, MTC_MAX_SERIAL,
                                      true, true, true, true, &extCaDer[i]));
        BSL_Buffer extCaBuf = { extCaDer[i].data, extCaDer[i].len };
        ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &extCaBuf, &extCa[i]), HITLS_PKI_SUCCESS);
    }
    for (uint32_t i = 0; i < 3u; i++) {
        HITLS_MTC_CaInfoClean(&extInfo);
        ASSERT_EQ(HITLS_MTC_ParseCaCert(extCa[i], &extInfo), HITLS_PKI_SUCCESS);
        ASSERT_EQ(extInfo.sigAlgCid, BSL_CID_RSASSAPSS);
        ASSERT_EQ(extInfo.sigMdAlg, CRYPT_MD_SHA256);
        ASSERT_EQ(extInfo.sigMgfMdAlg, extExpMgf[i]);
        ASSERT_TRUE(extInfo.hasPssSaltLen);
        ASSERT_EQ(extInfo.pssSaltLen, extExpSalt[i]);

        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(mtcStore != NULL);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, extCa[i]), HITLS_PKI_SUCCESS);
        mtcStoreDup = HITLS_MTC_TrustStoreDup(mtcStore);
        ASSERT_TRUE(mtcStoreDup != NULL);
        ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, mtcStoreDup), HITLS_PKI_SUCCESS);
        storeDup = HITLS_X509_StoreCtxDup(store);
        ASSERT_TRUE(storeDup != NULL);
        HITLS_MTC_TrustStoreFree(mtcStoreDup);
        mtcStoreDup = NULL;
        for (uint32_t j = 0; j < 3u; j++) {
            int32_t expRet = (j == i) ? HITLS_PKI_SUCCESS : HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL;
            ASSERT_EQ(VerifySingleMtcCert(storeDup, extLeaf[j]), expRet);
        }
        HITLS_X509_StoreCtxFree(storeDup);
        storeDup = NULL;
    }

    /* Reject negative DER saltLength (-1, -2, -3, -5) in ParseCaCert & TrustStoreAddCaCert (no sentinel conversion) */
    ASSERT_TRUE(pssAlgDer.len >= 5u && pssAlgDer.data[pssAlgDer.len - 5u] == 0xA2u &&
                pssAlgDer.data[pssAlgDer.len - 3u] == 0x02u && pssAlgDer.data[pssAlgDer.len - 2u] == 0x01u &&
                pssAlgDer.data[pssAlgDer.len - 1u] == 0x00u);
    static const uint8_t kNegSalts[] = { 0xFFu, 0xFEu, 0xFDu, 0xFBu };
    for (uint32_t i = 0; i < sizeof(kNegSalts) / sizeof(kNegSalts[0]); i++) {
        TestDerBuf negPssDer = {0}, negCaDer = {0};
        HITLS_X509_Cert *negCaCert = NULL;
        HITLS_MTC_CaInfo negInfo = {0};
        ASSERT_TRUE(DerAppendRaw(&negPssDer, pssAlgDer.data, pssAlgDer.len));
        negPssDer.data[negPssDer.len - 1u] = kNegSalts[i];
        ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen, negPssDer.data, negPssDer.len,
                                      MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &negCaDer));
        BSL_Buffer negBuf = { negCaDer.data, negCaDer.len };
        ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &negBuf, &negCaCert), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_MTC_ParseCaCert(negCaCert, &negInfo), HITLS_MTC_ERR_CA_CERT_INVALID);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, negCaCert), HITLS_MTC_ERR_CA_CERT_INVALID);
        HITLS_MTC_CaInfoClean(&negInfo);
        HITLS_X509_CertFree(negCaCert);
        DerBufFree(&negCaDer);
        DerBufFree(&negPssDer);
    }

    /* Direct VerifyCertPlants rejects negative cosigner.pssSaltLen (-1/-2/-3) whether hasPssSaltLen is true or false */
    static const int32_t kNegSentinelVals[] = { -1, -2, -3 };
    for (uint32_t i = 0; i < sizeof(kNegSentinelVals) / sizeof(kNegSentinelVals[0]); i++) {
        for (int32_t hasFlag = 0; hasFlag <= 1; hasFlag++) {
            HITLS_MTC_Cosigner negCos = {
                .cosignerId = { (uint8_t *)(uintptr_t)caId, sizeof(caId) },
                .pubKey = caRsa,
                .sigAlgCid = BSL_CID_RSASSAPSS,
                .mdAlg = CRYPT_MD_SHA256,
                .mgfMdAlg = CRYPT_MD_SHA384,
                .pssSaltLen = kNegSentinelVals[i],
                .hasPssSaltLen = (hasFlag != 0)
            };
            HITLS_MTC_VerifyParam negVp = {0};
            negVp.caId.id = (uint8_t *)(uintptr_t)caId;
            negVp.caId.idLen = sizeof(caId);
            negVp.hashAlg = CRYPT_MD_SHA256;
            negVp.cosigners = &negCos;
            negVp.cosignerCount = 1;
            ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF,
                                                 okLeaf->tbs.tbsRawData, okLeaf->tbs.tbsRawDataLen,
                                                 okLeaf->signature.buff, okLeaf->signature.len, &negVp),
                      HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        }
    }

    /* Reject minSerial > maxSerial in ParseCaCert, TrustStoreAddCaCert, and TrustStoreAddCa */
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen, pssAlgDer.data, pssAlgDer.len,
                                  MTC_MIN_SERIAL + 50u, MTC_MIN_SERIAL + 10u,
                                  true, true, true, true, &badRangeCaDer));
    BSL_Buffer badRangeBuf = { badRangeCaDer.data, badRangeCaDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &badRangeBuf, &badRangeCa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ParseCaCert(badRangeCa, &badRangeInfo), HITLS_MTC_ERR_CA_CERT_INVALID);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, badRangeCa), HITLS_MTC_ERR_CA_CERT_INVALID);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256,
                                        NULL, MTC_MIN_SERIAL + 50u, MTC_MIN_SERIAL + 10u),
              HITLS_MTC_ERR_INVALID_PARAM);
EXIT:
    HITLS_X509_StoreCtxFree(storeDup);
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(mtcStoreDup);
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_MTC_CaInfoClean(&extInfo);
    HITLS_MTC_CaInfoClean(&badRangeInfo);
    HITLS_MTC_CaInfoClean(&info);
    for (uint32_t i = 0; i < 3u; i++) {
        HITLS_X509_CertFree(extCa[i]);
        HITLS_X509_CertFree(extLeaf[i]);
        DerBufFree(&extCaDer[i]);
        DerBufFree(&extLeafDer[i]);
    }
    DerBufFree(&extTbs);
    HITLS_X509_CertFree(okLeaf);
    HITLS_X509_CertFree(leafMgfDiff);
    HITLS_X509_CertFree(leafSaltDiff);
    HITLS_X509_CertFree(badLeaf);
    HITLS_X509_CertFree(caCert);
    HITLS_X509_CertFree(caCertMgf256);
    HITLS_X509_CertFree(caCertSalt32);
    HITLS_X509_CertFree(badRangeCa);
    BSL_SAL_FREE(caSpki);
    DerBufFree(&pssAlgDer);
    DerBufFree(&caCertDer);
    DerBufFree(&pssMgf256Der);
    DerBufFree(&caMgf256Der);
    DerBufFree(&pssSalt32Der);
    DerBufFree(&caSalt32Der);
    DerBufFree(&badRangeCaDer);
    CRYPT_EAL_PkeyFreeCtx(caRsa);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 13. C06 / C16: HITLS_MTC_TrustStore Lifecycle, Snapshot & StoreCtxDup
 * ════════════════════════════════════════════════════════════════════ */

#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && \
    defined(HITLS_PKI_X509_VFY) && defined(HITLS_PKI_X509_VFY_CB)
typedef struct {
    int32_t lastErr;
    int32_t lastDepth;
    HITLS_X509_Cert *lastCert;
    uint32_t errCalls;
} MtcVerifyCbProbe;

static int32_t RecordMtcVerifyCb(int32_t errCode, HITLS_X509_StoreCtx *storeCtx)
{
    MtcVerifyCbProbe *p = NULL;
    (void)HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_USR_DATA, &p, sizeof(p));
    if (p != NULL && errCode != HITLS_PKI_SUCCESS) {
        p->lastErr = errCode;
        p->errCalls++;
        (void)HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_CUR_DEPTH,
                                      &p->lastDepth, sizeof(p->lastDepth));
        (void)HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_CUR_CERT,
                                      &p->lastCert, sizeof(p->lastCert));
    }
    return errCode;
}

static int32_t OverrideMtcCosignerVerifyCb(int32_t errCode, HITLS_X509_StoreCtx *storeCtx)
{
    MtcVerifyCbProbe *p = NULL;
    (void)HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_USR_DATA, &p, sizeof(p));
    if (p != NULL && errCode != HITLS_PKI_SUCCESS) {
        p->lastErr = errCode;
        p->errCalls++;
    }
    if (errCode == HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL) {
        return HITLS_PKI_SUCCESS;
    }
    return errCode;
}

static int32_t OverrideMtcSecBitsVerifyCb(int32_t errCode, HITLS_X509_StoreCtx *storeCtx)
{
    MtcVerifyCbProbe *p = NULL;
    (void)HITLS_X509_StoreCtxCtrl(storeCtx, HITLS_X509_STORECTX_GET_USR_DATA, &p, sizeof(p));
    if (p != NULL && errCode != HITLS_PKI_SUCCESS) {
        p->lastErr = errCode;
        p->errCalls++;
    }
    if (errCode == HITLS_X509_ERR_VFY_CHECK_SECBITS) {
        return HITLS_PKI_SUCCESS;
    }
    return errCode;
}
#endif

/**
 * @test UT_PKI_MTC_TRUST_STORE_LIFECYCLE_C06_C16_001
 * @precon PKI MTC, X.509 verification, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Copy a verification context, replace or clear its original trust store and release the source objects.
 * @expect The copy still verifies against the original CA, subtrees, cosigners and revocation policy.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TRUST_STORE_LIFECYCLE_C06_C16_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *caKey = NULL, *caKey2 = NULL, *witKey = NULL, *leafKey = NULL;
    uint8_t *caSpki = NULL, *leafSpki = NULL, *qCaSig = NULL, *qWitSig = NULL;
    uint32_t caSpkiLen = 0, leafSpkiLen = 0, qCaSigLen = 0, qWitSigLen = 0;
    TestDerBuf caCertDer = {0}, qTbs = {0}, qCertDer = {0};
    HITLS_X509_Cert *caCert = NULL, *leaf = NULL, *qLeaf = NULL, *lmLeaf = NULL, *lmBadLeaf = NULL;
    HITLS_X509_Cert *revLeaf = NULL;
    HITLS_MTC_TrustStore *ts = NULL, *tsDup = NULL, *tsAlt = NULL;
    HITLS_X509_StoreCtx *store1 = NULL, *store2 = NULL;
#ifdef HITLS_BSL_SAL_FILE
    HITLS_MTC_TrustStore *tsFile = NULL;
    const char *tmpPath = "/tmp/openhitls_mtc_ca_test.der";
    bool wroteTmpFile = false;
#endif
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && \
    defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_SHA384)
    CRYPT_EAL_PkeyCtx *rsaCa = NULL, *rsaCaAlt = NULL, *rsaWit = NULL, *rsaBare = NULL;
    uint8_t *rsaCaSpki = NULL, *rsaCaSig = NULL, *rsaWitSig = NULL;
    uint32_t rsaCaSpkiLen = 0, rsaCaSigLen = 0, rsaWitSigLen = 0;
    TestDerBuf rsaTbs = {0}, rsaCertDer = {0};
    TestDerBuf pssBaseDer = {0}, pssDiffMgfDer = {0}, pssDiffSaltDer = {0};
    TestDerBuf caRsaBaseDer = {0}, caRsaDiffMgfDer = {0}, caRsaDiffSaltDer = {0};
    HITLS_X509_Cert *rsaLeaf = NULL, *caRsaBase = NULL, *caRsaDiffMgf = NULL, *caRsaDiffSalt = NULL;
    HITLS_MTC_TrustStore *tsRsa = NULL, *tsRsaDup = NULL, *tsMax = NULL, *tsCaPss = NULL;
    HITLS_X509_StoreCtx *rsaStore1 = NULL, *rsaStore2 = NULL;
#endif

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    caKey2 = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    witKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL && caKey2 != NULL && witKey != NULL && leafKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey2), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(witKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(leafKey), CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(caKey, &caSpki, &caSpkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x06 };
    static const uint8_t witId[] = { 0x82, 0xDB, 0x4E, 0x77 };
    static const uint8_t ed25519AlgDer[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };

    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen,
                                  ed25519AlgDer, sizeof(ed25519AlgDer),
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL,
                                  true, true, true, true, &caCertDer));
    BSL_Buffer caBuf = { caCertDer.data, caCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &caBuf, &caCert), HITLS_PKI_SUCCESS);

    /* LoadCaBuff + LoadCaFile + idempotent re-add + conflicting CA rejection */
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreLoadCaBuff(ts, &caBuf, BSL_FORMAT_ASN1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCert), HITLS_PKI_SUCCESS); /* idempotent */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, caKey2, 0, 0),
              HITLS_MTC_ERR_CA_CERT_INVALID); /* conflicting key rejected */

#ifdef HITLS_BSL_SAL_FILE
    FILE *fp = fopen(tmpPath, "wb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_EQ(fwrite(caCertDer.data, 1, caCertDer.len, fp), caCertDer.len);
    (void)fclose(fp);
    wroteTmpFile = true;

    tsFile = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsFile != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreLoadCaFile(tsFile, tmpPath, BSL_FORMAT_ASN1), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(tsFile);
    tsFile = NULL;
#endif

    /* AddCosigner + duplicate rejection + SetCosignerPolicy + Dup */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), witKey, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), witKey, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreSetCosignerPolicy(ts, 1, false), HITLS_PKI_SUCCESS);

    tsDup = HITLS_MTC_TrustStoreDup(ts);
    ASSERT_TRUE(tsDup != NULL);

    /* Build standalone CA-only leaf, 2-cosigner quorum leaf, landmark leaf, landmark-mismatch leaf, revoked leaf */
    uint64_t serial = (UINT64_C(1) << 48) | 10u;
    uint64_t serialQ = (UINT64_C(1) << 48) | 11u;
    uint64_t serialLm = (UINT64_C(1) << 48) | 12u;
    uint64_t serialRev = (UINT64_C(1) << 48) | 13u;
    uint8_t lmHash[64], logId1[32], qHash[32];
    uint32_t lmHashLen = 0, logId1Len = sizeof(logId1), qHashLen = sizeof(qHash);
    ASSERT_TRUE(BuildSignedMtcCert(serial, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true, NULL, 0, &leaf, NULL, NULL));
    ASSERT_TRUE(BuildSignedMtcCert(serialLm, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, false, NULL, 0, &lmLeaf, lmHash, &lmHashLen));
    /* Different leaf with same serialLm (range [12,13)) but different TBS extensions -> hash mismatch on landmark */
    static const uint8_t altExt[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00
    };
    ASSERT_TRUE(BuildSignedMtcCert(serialLm, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, false, altExt, sizeof(altExt),
                                   &lmBadLeaf, NULL, NULL));
    ASSERT_TRUE(BuildSignedMtcCert(serialRev, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true, NULL, 0, &revLeaf, NULL, NULL));

    ASSERT_TRUE(EncodeKeySpkiDer(leafKey, &leafSpki, &leafSpkiLen));
    ASSERT_TRUE(BuildMtcTbsDer(serialQ, caId, sizeof(caId), leafSpki, leafSpkiLen, NULL, 0, NULL, 0, &qTbs));
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(qTbs.data, qTbs.len, NULL, 0, CRYPT_MD_SHA256, qHash, &qHashLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId1, &logId1Len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId1, logId1Len, 11, 12, qHash, qHashLen, &qCaSig, &qCaSigLen));
    ASSERT_TRUE(SignCosignedSubtree(witKey, CRYPT_MD_SHA512, witId, sizeof(witId),
                                    logId1, logId1Len, 11, 12, qHash, qHashLen, &qWitSig, &qWitSigLen));
    HITLS_MTC_CosignerSig qSigs[2] = {
        { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, qCaSig, qCaSigLen },
        { { (uint8_t *)(uintptr_t)witId, sizeof(witId) }, qWitSig, qWitSigLen },
    };
    HITLS_MTC_Proof qPr = { .start = 11, .end = 12, .signatures = qSigs, .signatureCount = 2 };
    uint8_t qProofBuf[512];
    uint32_t qProofLen = sizeof(qProofBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&qPr, qProofBuf, &qProofLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(qTbs.data, qTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                qProofBuf, qProofLen, 0, &qCertDer));
    BSL_Buffer qBuf = { qCertDer.data, qCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &qBuf, &qLeaf), HITLS_PKI_SUCCESS);

    store1 = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store1 != NULL);
    int64_t t = 1798761600;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store1, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store1, ts), HITLS_PKI_SUCCESS);

    /* Snapshot & TrustStoreDup isolation: mutating ts after Dup/SetTrustStore does NOT affect store1 or tsDup! */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddRevokedRange(ts, NULL, 0, serial, serial), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store1, leaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store1, tsDup), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store1, leaf), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(tsDup);
    tsDup = NULL;

    /* Replacing store1 with mutated ts takes effect */
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store1, ts), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store1, leaf), HITLS_MTC_ERR_REVOKED);

    /* C06/C16 Full StoreCtxDup test: landmark trusted subtree + cosigner quorum(2) + revoked range + verifyCb/usrData */
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), witKey, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreSetCosignerPolicy(ts, 2, false), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 12, 13, lmHash, lmHashLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddRevokedRange(ts, caId, sizeof(caId), serialRev, serialRev), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store1, ts), HITLS_PKI_SUCCESS);

#ifdef HITLS_PKI_X509_VFY_CB
    MtcVerifyCbProbe dupCbProbe = {0};
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store1, HITLS_X509_STORECTX_SET_USR_DATA, &dupCbProbe, sizeof(&dupCbProbe)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store1, HITLS_X509_STORECTX_SET_VERIFY_CB,
                                      (void *)(uintptr_t)RecordMtcVerifyCb, sizeof(X509_STORECTX_VerifyCb)),
              HITLS_PKI_SUCCESS);
#endif

    store2 = HITLS_X509_StoreCtxDup(store1);
    ASSERT_TRUE(store2 != NULL);

    /* Mutate store1 (replace with unrelated store, then clear to NULL) — must NOT affect store2! */
    tsAlt = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsAlt != NULL);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store1, tsAlt), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store1, NULL), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(tsAlt);
    tsAlt = NULL;

    /* Free caller ts, original store1, local caCert, AND local caKey/witKey! */
    HITLS_MTC_TrustStoreFree(ts);
    ts = NULL;
    HITLS_X509_StoreCtxFree(store1);
    store1 = NULL;
    HITLS_X509_CertFree(caCert);
    caCert = NULL;
    CRYPT_EAL_PkeyFreeCtx(caKey);
    caKey = NULL;
    CRYPT_EAL_PkeyFreeCtx(witKey);
    witKey = NULL;

    /* Verify BOTH pass and fail cases on dup store2 after all originals were freed! */
    ASSERT_EQ(VerifySingleMtcCert(store2, qLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store2, lmLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store2, leaf), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL); /* quorum 2 unmet */
    ASSERT_EQ(VerifySingleMtcCert(store2, lmBadLeaf), HITLS_MTC_ERR_LANDMARK_MISMATCH);
    ASSERT_EQ(VerifySingleMtcCert(store2, revLeaf), HITLS_MTC_ERR_REVOKED);
#ifdef HITLS_PKI_X509_VFY_CB
    /* verifyCb + caller-owned usrData survived StoreCtxDup and store1 free */
    ASSERT_EQ(dupCbProbe.lastErr, HITLS_MTC_ERR_REVOKED);
    ASSERT_EQ(dupCbProbe.lastCert, revLeaf);
    ASSERT_EQ(dupCbProbe.lastDepth, 0);
    ASSERT_TRUE(dupCbProbe.errCalls >= 3u);
#endif

    /* NULL clear removes trust store from store2 */
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store2, NULL), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store2, qLeaf), HITLS_MTC_ERR_INVALID_PARAM);

#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && \
    defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_SHA384)
    /* C13/C16 (T2.1): External cosigner & bare CA explicit RSA-PSS config survives TrustStoreDup + StoreCtxDup,
     * conflicting padding/MD/MGF1/saltLen rejected by MtcCaInfoEquals, AUTOLEN (-3) explicitly rejected,
     * and TrustStoreAddCaCert rejects CA certs differing only in sigMgfMdAlg or pssSaltLen */
    rsaCa = TestGenRsaKey(2048);
    rsaWit = TestGenRsaKey(2048);
    rsaBare = TestGenRsaKey(2048);
    ASSERT_TRUE(rsaCa != NULL && rsaWit != NULL && rsaBare != NULL);
    rsaCaAlt = CRYPT_EAL_PkeyDupCtx(rsaCa);
    ASSERT_TRUE(rsaCaAlt != NULL);
    ASSERT_TRUE(TestSetRsaPssParam(rsaCa, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 0));
    ASSERT_TRUE(TestSetRsaPkcs15Param(rsaCaAlt, CRYPT_MD_SHA256));
    ASSERT_TRUE(TestSetRsaPssParam(rsaWit, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 0));

    tsRsa = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsRsa != NULL);
    /* Bare unpadded RSA rejected by AddCa and AddCosigner */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaBare, 0, 0),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(tsRsa, witId, sizeof(witId), rsaBare, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
    /* Explicit PSS CA + idempotent re-add + conflicting PKCS15 padding rejected */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCa, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCa, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_CA_CERT_INVALID);
    /* PSS-vs-PSS conflicts on SAME key differing ONLY in mdId, ONLY in mgfId, or ONLY in saltLen */
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA384, CRYPT_MD_SHA384, 0));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_CA_CERT_INVALID);
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA256, 0));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_CA_CERT_INVALID);
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 32));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_CA_CERT_INVALID);
    /* Exact PSS duplicate key with identical (MD, MGF1, saltLen) passes idempotently */
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 0));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_PKI_SUCCESS);

    /* Explicit AUTOLEN (-3) rejected in AddCa, AddCosigner, and direct VerifyCosignerSig;
     * MAXLEN (-2) accepted and distinguished from AUTOLEN (-3) & HASHLEN (-1) */
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, CRYPT_RSA_SALTLEN_TYPE_AUTOLEN));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsRsa, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(tsRsa, witId, sizeof(witId), rsaCaAlt, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
    uint8_t autoDummyHash[32] = {0x42};
    uint8_t autoDummySig[256] = {0x24};
    HITLS_MTC_Cosigner autoCos = {
        .cosignerId = { (uint8_t *)(uintptr_t)caId, sizeof(caId) },
        .pubKey = rsaCaAlt,
        .sigAlgCid = 0,
        .mdAlg = CRYPT_MD_SHA256
    };
    ASSERT_EQ(HITLS_MTC_VerifyCosignerSig(&autoCos, logId1, logId1Len, 0, 1,
                                          autoDummyHash, sizeof(autoDummyHash),
                                          autoDummySig, sizeof(autoDummySig), CRYPT_MD_SHA256),
              HITLS_MTC_ERR_INVALID_PARAM);

    tsMax = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsMax != NULL);
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, CRYPT_RSA_SALTLEN_TYPE_MAXLEN));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsMax, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_PKI_SUCCESS);
    /* Explicit 222 == maxLen (256 - 32 - 2) matches MAXLEN (-2) exact verify semantics */
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, 222));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsMax, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_PKI_SUCCESS);
    /* HASHLEN (-1 => 32) conflicts with MAXLEN (222) */
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, CRYPT_RSA_SALTLEN_TYPE_HASHLEN));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsMax, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_CA_CERT_INVALID);
    /* AUTOLEN (-3) cannot collide with MAXLEN (-2) even though resolved GET_RSA_SALTLEN matches 222 */
    ASSERT_TRUE(TestSetRsaPssParam(rsaCaAlt, CRYPT_MD_SHA256, CRYPT_MD_SHA384, CRYPT_RSA_SALTLEN_TYPE_AUTOLEN));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsMax, caId, sizeof(caId), CRYPT_MD_SHA256, rsaCaAlt, 0, 0),
              HITLS_MTC_ERR_INVALID_PARAM);
    HITLS_MTC_TrustStoreFree(tsMax);
    tsMax = NULL;

    /* TrustStoreAddCaCert conflicts differing ONLY in sigMgfMdAlg or ONLY in pssSaltLen */
    static const uint8_t sha256Oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t sha384Oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    ASSERT_TRUE(EncodeKeySpkiDer(rsaCa, &rsaCaSpki, &rsaCaSpkiLen));
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha384Oid, sizeof(sha384Oid), 0, &pssBaseDer));
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha256Oid, sizeof(sha256Oid), 0, &pssDiffMgfDer));
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha384Oid, sizeof(sha384Oid), 32, &pssDiffSaltDer));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), rsaCaSpki, rsaCaSpkiLen, pssBaseDer.data, pssBaseDer.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caRsaBaseDer));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), rsaCaSpki, rsaCaSpkiLen, pssDiffMgfDer.data, pssDiffMgfDer.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caRsaDiffMgfDer));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), rsaCaSpki, rsaCaSpkiLen, pssDiffSaltDer.data, pssDiffSaltDer.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caRsaDiffSaltDer));
    BSL_Buffer bBase = { caRsaBaseDer.data, caRsaBaseDer.len };
    BSL_Buffer bMgf = { caRsaDiffMgfDer.data, caRsaDiffMgfDer.len };
    BSL_Buffer bSalt = { caRsaDiffSaltDer.data, caRsaDiffSaltDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bBase, &caRsaBase), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bMgf, &caRsaDiffMgf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bSalt, &caRsaDiffSalt), HITLS_PKI_SUCCESS);
    tsCaPss = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsCaPss != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(tsCaPss, caRsaBase), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(tsCaPss, caRsaBase), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(tsCaPss, caRsaDiffMgf), HITLS_MTC_ERR_CA_CERT_INVALID);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(tsCaPss, caRsaDiffSalt), HITLS_MTC_ERR_CA_CERT_INVALID);
    HITLS_MTC_TrustStoreFree(tsCaPss);
    tsCaPss = NULL;

    /* Explicit PSS external witness + conflicting mdAlg rejected */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(tsRsa, witId, sizeof(witId), rsaWit, CRYPT_MD_SHA384),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(tsRsa, witId, sizeof(witId), rsaWit, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreSetCosignerPolicy(tsRsa, 2, false), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 14u, caId, sizeof(caId), leafSpki, leafSpkiLen,
                               NULL, 0, NULL, 0, &rsaTbs));
    uint8_t rsaHash[32];
    uint32_t rsaHashLen = sizeof(rsaHash);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(rsaTbs.data, rsaTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                               rsaHash, &rsaHashLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SignCosignedSubtree(rsaCa, CRYPT_MD_SHA256, caId, sizeof(caId),
                                    logId1, logId1Len, 14, 15, rsaHash, rsaHashLen, &rsaCaSig, &rsaCaSigLen));
    ASSERT_TRUE(SignCosignedSubtree(rsaWit, CRYPT_MD_SHA256, witId, sizeof(witId),
                                    logId1, logId1Len, 14, 15, rsaHash, rsaHashLen, &rsaWitSig, &rsaWitSigLen));
    HITLS_MTC_CosignerSig rsaSigs[2] = {
        { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, rsaCaSig, rsaCaSigLen },
        { { (uint8_t *)(uintptr_t)witId, sizeof(witId) }, rsaWitSig, rsaWitSigLen },
    };
    HITLS_MTC_Proof rsaPr = { .start = 14, .end = 15, .signatures = rsaSigs, .signatureCount = 2 };
    uint8_t rsaProofBuf[1024];
    uint32_t rsaProofLen = sizeof(rsaProofBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&rsaPr, rsaProofBuf, &rsaProofLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(rsaTbs.data, rsaTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                rsaProofBuf, rsaProofLen, 0, &rsaCertDer));
    BSL_Buffer rsaBuf = { rsaCertDer.data, rsaCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &rsaBuf, &rsaLeaf), HITLS_PKI_SUCCESS);

    tsRsaDup = HITLS_MTC_TrustStoreDup(tsRsa);
    ASSERT_TRUE(tsRsaDup != NULL);
    rsaStore1 = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(rsaStore1 != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(rsaStore1, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(rsaStore1, tsRsaDup), HITLS_PKI_SUCCESS);
    rsaStore2 = HITLS_X509_StoreCtxDup(rsaStore1);
    ASSERT_TRUE(rsaStore2 != NULL);
    HITLS_MTC_TrustStoreFree(tsRsa);
    tsRsa = NULL;
    HITLS_MTC_TrustStoreFree(tsRsaDup);
    tsRsaDup = NULL;
    HITLS_X509_StoreCtxFree(rsaStore1);
    rsaStore1 = NULL;
    CRYPT_EAL_PkeyFreeCtx(rsaCa);
    rsaCa = NULL;
    CRYPT_EAL_PkeyFreeCtx(rsaWit);
    rsaWit = NULL;
    ASSERT_EQ(VerifySingleMtcCert(rsaStore2, rsaLeaf), HITLS_PKI_SUCCESS);
#endif
EXIT:
#ifdef HITLS_BSL_SAL_FILE
    if (wroteTmpFile) {
        (void)remove(tmpPath);
    }
    HITLS_MTC_TrustStoreFree(tsFile);
#endif
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && \
    defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) && defined(HITLS_CRYPTO_SHA384)
    HITLS_X509_StoreCtxFree(rsaStore1);
    HITLS_X509_StoreCtxFree(rsaStore2);
    HITLS_MTC_TrustStoreFree(tsRsa);
    HITLS_MTC_TrustStoreFree(tsRsaDup);
    HITLS_MTC_TrustStoreFree(tsMax);
    HITLS_MTC_TrustStoreFree(tsCaPss);
    HITLS_X509_CertFree(rsaLeaf);
    HITLS_X509_CertFree(caRsaBase);
    HITLS_X509_CertFree(caRsaDiffMgf);
    HITLS_X509_CertFree(caRsaDiffSalt);
    BSL_SAL_FREE(rsaCaSpki);
    BSL_SAL_FREE(rsaCaSig);
    BSL_SAL_FREE(rsaWitSig);
    DerBufFree(&rsaTbs);
    DerBufFree(&rsaCertDer);
    DerBufFree(&pssBaseDer);
    DerBufFree(&pssDiffMgfDer);
    DerBufFree(&pssDiffSaltDer);
    DerBufFree(&caRsaBaseDer);
    DerBufFree(&caRsaDiffMgfDer);
    DerBufFree(&caRsaDiffSaltDer);
    CRYPT_EAL_PkeyFreeCtx(rsaCa);
    CRYPT_EAL_PkeyFreeCtx(rsaCaAlt);
    CRYPT_EAL_PkeyFreeCtx(rsaWit);
    CRYPT_EAL_PkeyFreeCtx(rsaBare);
#endif
    HITLS_X509_StoreCtxFree(store1);
    HITLS_X509_StoreCtxFree(store2);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_MTC_TrustStoreFree(tsDup);
    HITLS_MTC_TrustStoreFree(tsAlt);
    HITLS_X509_CertFree(leaf);
    HITLS_X509_CertFree(qLeaf);
    HITLS_X509_CertFree(lmLeaf);
    HITLS_X509_CertFree(lmBadLeaf);
    HITLS_X509_CertFree(revLeaf);
    HITLS_X509_CertFree(caCert);
    BSL_SAL_FREE(caSpki);
    BSL_SAL_FREE(leafSpki);
    BSL_SAL_FREE(qCaSig);
    BSL_SAL_FREE(qWitSig);
    DerBufFree(&caCertDer);
    DerBufFree(&qTbs);
    DerBufFree(&qCertDer);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(caKey2);
    CRYPT_EAL_PkeyFreeCtx(witKey);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 14. C24: Trusted Subtree Root Uniqueness & 3-State Matching Matrix
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_TRUSTED_SUBTREE_UNIQUENESS_C24_001
 * @precon PKI MTC, X.509 verification, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Register repeated roots for a log range and compare matching, conflicting and absent roots.
 * @expect Identical roots are idempotent and a conflicting root is distinguished from an unconfigured range.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TRUSTED_SUBTREE_UNIQUENESS_C24_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *caKey = NULL, *leafKey = NULL;
    HITLS_X509_Cert *certL1R0 = NULL, *certL2R0 = NULL, *certL1R4_sa = NULL, *certL1R4_lm = NULL;
    HITLS_X509_Cert *certL1R0_withSig = NULL;
    HITLS_MTC_TrustStore *ts = NULL, *tsBad = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    uint8_t *spki = NULL, *caSig0 = NULL, *caSig4 = NULL;
    uint32_t spkiLen = 0, caSig0Len = 0, caSig4Len = 0;
    TestDerBuf tbsL1_0 = {0}, tbsL2_0 = {0}, tbsL1_4 = {0};
    TestDerBuf cDer1 = {0}, cDer2 = {0}, cDer3 = {0}, cDer4 = {0}, cDer5 = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL && leafKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(leafKey), CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(leafKey, &spki, &spkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x24 };
    static const uint8_t otherCaId[] = { 0x82, 0xDB, 0x4E, 0x25 };
    uint8_t logId1[32];
    uint32_t logId1Len = sizeof(logId1);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId1, &logId1Len), HITLS_PKI_SUCCESS);

    /* C24-N3: HITLS_MTC_ParseLogIdForCa normalization & strict rejection */
    uint16_t parsedLog = 0;
    ASSERT_EQ(HITLS_MTC_ParseLogIdForCa(caId, sizeof(caId), logId1, logId1Len, &parsedLog), HITLS_PKI_SUCCESS);
    ASSERT_EQ(parsedLog, 1u);
    ASSERT_EQ(HITLS_MTC_ParseLogIdForCa(otherCaId, sizeof(otherCaId), logId1, logId1Len, &parsedLog),
              HITLS_MTC_ERR_INVALID_PARAM);
    uint8_t badMarkerLogId[] = { 0x82, 0xDB, 0x4E, 0x24, 0x01, 0x01 };
    uint8_t zeroLogId[] = { 0x82, 0xDB, 0x4E, 0x24, 0x00, 0x00 };
    uint8_t trailingLogId[] = { 0x82, 0xDB, 0x4E, 0x24, 0x00, 0x01, 0x05 };
    ASSERT_EQ(HITLS_MTC_ParseLogIdForCa(caId, sizeof(caId), badMarkerLogId, sizeof(badMarkerLogId), &parsedLog),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_ParseLogIdForCa(caId, sizeof(caId), zeroLogId, sizeof(zeroLogId), &parsedLog),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_ParseLogIdForCa(caId, sizeof(caId), trailingLogId, sizeof(trailingLogId), &parsedLog),
              HITLS_MTC_ERR_INVALID_PARAM);

    /* Build 3 certs:
     *   - log 1, index 0 in [0, 4)
     *   - log 2, index 0 in [0, 4) (same range, different log!)
     *   - log 1, index 4 in [4, 8) (same log, different range!) */
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 0u, caId, sizeof(caId), spki, spkiLen,
                               NULL, 0, NULL, 0, &tbsL1_0));
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(2) << 48) | 0u, caId, sizeof(caId), spki, spkiLen,
                               NULL, 0, NULL, 0, &tbsL2_0));
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 4u, caId, sizeof(caId), spki, spkiLen,
                               NULL, 0, NULL, 0, &tbsL1_4));

    uint8_t eL1_0[32], eL2_0[32], eL1_4[32];
    uint32_t dLen = 32;
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbsL1_0.data, tbsL1_0.len, NULL, 0, CRYPT_MD_SHA256, eL1_0, &dLen),
              HITLS_PKI_SUCCESS);
    dLen = 32;
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbsL2_0.data, tbsL2_0.len, NULL, 0, CRYPT_MD_SHA256, eL2_0, &dLen),
              HITLS_PKI_SUCCESS);
    dLen = 32;
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbsL1_4.data, tbsL1_4.len, NULL, 0, CRYPT_MD_SHA256, eL1_4, &dLen),
              HITLS_PKI_SUCCESS);

    /* Siblings for 4-leaf subtree [0, 4): distinct sibling hashes for log 1 vs log 2 */
    uint8_t sib1[32], sib23[32], path4[64], path4_l2[64];
    (void)memset(sib1, 0x11, 32);
    (void)memset(sib23, 0x22, 32);
    (void)memcpy(path4, sib1, 32);
    (void)memcpy(path4 + 32, sib23, 32);
    (void)memset(path4_l2, 0x33, 32);
    (void)memset(path4_l2 + 32, 0x44, 32);

    uint8_t rootL1_04[32], rootL2_04[32], rootL1_48[32], rootBad[32];
    uint32_t rLen = 32;
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(eL1_0, 32, path4, 64, 0, 0, 4, CRYPT_MD_SHA256, rootL1_04, &rLen),
              HITLS_PKI_SUCCESS);
    rLen = 32;
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(eL2_0, 32, path4_l2, 64, 0, 0, 4, CRYPT_MD_SHA256, rootL2_04, &rLen),
              HITLS_PKI_SUCCESS);
    rLen = 32;
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(eL1_4, 32, path4, 64, 4, 4, 8, CRYPT_MD_SHA256, rootL1_48, &rLen),
              HITLS_PKI_SUCCESS);
    ASSERT_NE(memcmp(rootL1_04, rootL2_04, 32), 0);
    (void)memcpy(rootBad, rootL1_04, 32);
    rootBad[0] ^= 0xFFu;

    /* Sign rootL1_04 and rootL1_48 with CA key */
    ASSERT_TRUE(SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId1, logId1Len, 0, 4, rootL1_04, 32, &caSig0, &caSig0Len));
    ASSERT_TRUE(SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId1, logId1Len, 4, 8, rootL1_48, 32, &caSig4, &caSig4Len));

    uint8_t pBuf[512];
    uint32_t pLen;
    HITLS_MTC_Proof pLm0 = { .start = 0, .end = 4, .inclusionProof = path4, .inclusionProofLen = 64 };
    pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pLm0, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsL1_0.data, tbsL1_0.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDer1));
    HITLS_MTC_Proof pLm0L2 = { .start = 0, .end = 4, .inclusionProof = path4_l2, .inclusionProofLen = 64 };
    pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pLm0L2, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsL2_0.data, tbsL2_0.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDer2));

    HITLS_MTC_CosignerSig cs0 = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, caSig0, caSig0Len };
    HITLS_MTC_Proof pSa0 = {
        .start = 0, .end = 4, .inclusionProof = path4, .inclusionProofLen = 64,
        .signatures = &cs0, .signatureCount = 1
    };
    pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pSa0, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsL1_0.data, tbsL1_0.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDer5));

    HITLS_MTC_CosignerSig cs4 = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, caSig4, caSig4Len };
    HITLS_MTC_Proof pSa4 = {
        .start = 4, .end = 8, .inclusionProof = path4, .inclusionProofLen = 64,
        .signatures = &cs4, .signatureCount = 1
    };
    pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pSa4, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsL1_4.data, tbsL1_4.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDer3));

    HITLS_MTC_Proof pLm4 = { .start = 4, .end = 8, .inclusionProof = path4, .inclusionProofLen = 64 };
    pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pLm4, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsL1_4.data, tbsL1_4.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDer4));

    BSL_Buffer b1 = { cDer1.data, cDer1.len }, b2 = { cDer2.data, cDer2.len };
    BSL_Buffer b3 = { cDer3.data, cDer3.len }, b4 = { cDer4.data, cDer4.len }, b5 = { cDer5.data, cDer5.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &b1, &certL1R0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &b2, &certL2R0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &b3, &certL1R4_sa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &b4, &certL1R4_lm), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &b5, &certL1R0_withSig), HITLS_PKI_SUCCESS);

    ts = HITLS_MTC_TrustStoreNew();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(ts != NULL && store != NULL);
    int64_t t = 1798761600;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);

    /* C24-N4: Invalid ranges, hashLen, zero logNumber rejected */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 0, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_LOG_NUMBER_ZERO);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 4, 4, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM); /* empty [4,4) */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 1, 3, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM); /* unaligned [1,3) */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 0, UINT64_C(1) << 48, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM); /* end >= 2^48 */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 0, 4, rootL1_04, 16),
              HITLS_MTC_ERR_INVALID_PARAM); /* wrong hashLen */

    /* C24-P1, P2, P4: Add (log=1, [0,4), H1), idempotent re-add, and (log=2, [0,4), H2) */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 0, 4, rootL1_04, 32), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 0, 4, rootL1_04, 32), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 2, 0, 4, rootL2_04, 32), HITLS_PKI_SUCCESS);

    /* C24-N1: Conflicting root hash for same (log=1, [0,4)) rejected atomically */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 0, 4, rootBad, 32),
              HITLS_MTC_ERR_LANDMARK_MISMATCH);

    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certL1R0), HITLS_PKI_SUCCESS); /* C24-P1 & original intact after C24-N1 */
    ASSERT_EQ(VerifySingleMtcCert(store, certL2R0), HITLS_PKI_SUCCESS); /* C24-P2 */

    /* C24-P5 & C24-N6: [4,8) NOT_FOUND -> valid cosigner passes, signatureless landmark fails COSIGNER_VERIFY_FAIL */
    ASSERT_EQ(VerifySingleMtcCert(store, certL1R4_sa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certL1R4_lm), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* C24-P3: Adding distinct range [4,8) on same log 1 now lets signatureless landmark pass */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 4, 8, rootL1_48, 32), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certL1R4_lm), HITLS_PKI_SUCCESS);

    /* C24-N5: HASH_MISMATCH is terminal even when valid CA cosignature is present! */
    tsBad = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsBad != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsBad, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(tsBad, caId, sizeof(caId), 1, 0, 4, rootBad, 32),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, tsBad), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certL1R0_withSig), HITLS_MTC_ERR_LANDMARK_MISMATCH);

    /* C24-N2 & C24-N7: Defensive raw-array conflict & logNumber vs logId alias detection */
    HITLS_MTC_TrustedSubtree rawConflict[2] = {0};
    rawConflict[0].logNumber = 1;
    rawConflict[0].start = 0;
    rawConflict[0].end = 4;
    (void)memcpy(rawConflict[0].hash, rootL1_04, 32);
    rawConflict[0].hashLen = 32;
    /* Second entry aliases same log via logId = caId||0||1 with conflicting hash! */
    rawConflict[1].logNumber = 0;
    rawConflict[1].logId.id = logId1;
    rawConflict[1].logId.idLen = logId1Len;
    rawConflict[1].start = 0;
    rawConflict[1].end = 4;
    (void)memcpy(rawConflict[1].hash, rootBad, 32);
    rawConflict[1].hashLen = 32;

    HITLS_MTC_SubtreeMatchStatus st = MTC_SUBTREE_NOT_FOUND;
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtreeEx(rawConflict, 2, caId, sizeof(caId),
                                              1, logId1, logId1Len, 0, 4, rootL1_04, 32, &st),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(st, MTC_SUBTREE_HASH_MISMATCH);
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtree(rawConflict, 2, 1, logId1, logId1Len, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_LANDMARK_MISMATCH);

    /* Reverse order ([H_bad, H_good]) must also fail closed! */
    HITLS_MTC_TrustedSubtree tmpTs = rawConflict[0];
    rawConflict[0] = rawConflict[1];
    rawConflict[1] = tmpTs;
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtreeEx(rawConflict, 2, caId, sizeof(caId),
                                              1, logId1, logId1Len, 0, 4, rootL1_04, 32, &st),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(st, MTC_SUBTREE_HASH_MISMATCH);

    /* C24 wrapper & ownership boundary: MatchTrustedSubtree rejects missing logId, and only matches
     * bare logNumber when CA ownership (caId) is unambiguous */
    HITLS_MTC_TrustedSubtree bareLogTs = {0};
    bareLogTs.logNumber = 1;
    bareLogTs.start = 0;
    bareLogTs.end = 4;
    (void)memcpy(bareLogTs.hash, rootL1_04, 32);
    bareLogTs.hashLen = 32;

    HITLS_MTC_TrustedSubtree explicitLogTs = {0};
    explicitLogTs.logId.id = logId1;
    explicitLogTs.logId.idLen = logId1Len;
    explicitLogTs.start = 0;
    explicitLogTs.end = 4;
    (void)memcpy(explicitLogTs.hash, rootL1_04, 32);
    explicitLogTs.hashLen = 32;

    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtree(&bareLogTs, 1, 1, NULL, 0, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM);
    /* Without caId, bare logNumber entry must NOT match via MatchTrustedSubtree */
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtree(&bareLogTs, 1, 1, logId1, logId1Len, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
    /* With explicit logId, MatchTrustedSubtree matches (and rejects mismatched hash) */
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtree(&explicitLogTs, 1, 1, logId1, logId1Len, 0, 4, rootL1_04, 32),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtree(&explicitLogTs, 1, 1, logId1, logId1Len, 0, 4, rootBad, 32),
              HITLS_MTC_ERR_LANDMARK_MISMATCH);
    /* MatchTrustedSubtreeEx with caId matches bare logNumber unambiguously, rejects both NULL or inconsistent caId/logId */
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtreeEx(&bareLogTs, 1, caId, sizeof(caId),
                                              1, logId1, logId1Len, 0, 4, rootL1_04, 32, &st),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(st, MTC_SUBTREE_MATCH);
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtreeEx(&bareLogTs, 1, NULL, 0, 1, NULL, 0, 0, 4, rootL1_04, 32, &st),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtreeEx(&bareLogTs, 1, otherCaId, sizeof(otherCaId),
                                              1, logId1, logId1Len, 0, 4, rootL1_04, 32, &st),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_MatchTrustedSubtreeEx(&bareLogTs, 1, caId, sizeof(caId),
                                              2, logId1, logId1Len, 0, 4, rootL1_04, 32, &st),
              HITLS_MTC_ERR_INVALID_PARAM);

    /* TrustStoreAddTrustedSubtree rejects missing/unregistered/ambiguous CA ownership */
    HITLS_MTC_TrustStoreFree(tsBad);
    tsBad = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsBad != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(tsBad, NULL, 0, 1, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(tsBad, otherCaId, sizeof(otherCaId), 1, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsBad, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsBad, otherCaId, sizeof(otherCaId), CRYPT_MD_SHA256, caKey, 0, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(tsBad, NULL, 0, 1, 0, 4, rootL1_04, 32),
              HITLS_MTC_ERR_INVALID_PARAM);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_MTC_TrustStoreFree(tsBad);
    HITLS_X509_CertFree(certL1R0);
    HITLS_X509_CertFree(certL2R0);
    HITLS_X509_CertFree(certL1R4_sa);
    HITLS_X509_CertFree(certL1R4_lm);
    HITLS_X509_CertFree(certL1R0_withSig);
    BSL_SAL_FREE(spki);
    BSL_SAL_FREE(caSig0);
    BSL_SAL_FREE(caSig4);
    DerBufFree(&tbsL1_0);
    DerBufFree(&tbsL2_0);
    DerBufFree(&tbsL1_4);
    DerBufFree(&cDer1);
    DerBufFree(&cDer2);
    DerBufFree(&cDer3);
    DerBufFree(&cDer4);
    DerBufFree(&cDer5);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 15. C07: X.509 CRL Policy Integration for MTC Certificates
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_X509_CRL_POLICY_C07_001
 * @precon PKI MTC, X.509 verification, CRL parsing, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Apply the configured CRL policies to MTC leaves with valid, expired and missing revocation data.
 * @expect Verification observes the requested policy and reports revoked certificates and unusable CRLs.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_X509_CRL_POLICY_C07_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_PKI_X509_CRL_PARSE) || !defined(HITLS_CRYPTO_ED25519) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *caKey = NULL, *wrongKey = NULL, *leafKey = NULL;
    HITLS_X509_Cert *saLeaf = NULL, *lmLeaf = NULL;
    HITLS_X509_Crl *crlGood = NULL, *crlRevoked = NULL;
#if !defined(HITLS_PKI_X509_VFY_CRL_LITE) && !defined(HITLS_PKI_X509_CRL_LITE)
    HITLS_X509_Crl *crlDeltaUnrev = NULL;
    TestDerBuf dDelta = {0};
#endif
    HITLS_X509_Crl *crlBadSig = NULL, *crlExpired = NULL;
    HITLS_MTC_TrustStore *ts = NULL, *tsNoKey = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    TestDerBuf dGood = {0}, dRev = {0}, dBad = {0}, dExp = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    wrongKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL && wrongKey != NULL && leafKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(wrongKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(leafKey), CRYPT_SUCCESS);

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x07 };
    static const uint8_t ed25519Alg[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
    uint64_t serialSa = (UINT64_C(1) << 48) | 11u;
    uint64_t serialLm = (UINT64_C(1) << 48) | 12u;
    uint64_t serialOther = (UINT64_C(1) << 48) | 99u;
    uint8_t lmHash[64];
    uint32_t lmHashLen = 0;

    ASSERT_TRUE(BuildSignedMtcCert(serialSa, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true, NULL, 0, &saLeaf, NULL, NULL));
    ASSERT_TRUE(BuildSignedMtcCert(serialLm, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, false, NULL, 0, &lmLeaf, lmHash, &lmHashLen));

    /* Build CRLs signed by MTC CA cosigner key (draft-09 §5.4 / §7.5) */
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                               "260101000000Z", "360101000000Z", true, serialOther, false, 1, 0, &dGood));
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                               "260101000000Z", "360101000000Z", true, serialSa, false, 1, 0, &dRev));
#if !defined(HITLS_PKI_X509_VFY_CRL_LITE) && !defined(HITLS_PKI_X509_CRL_LITE)
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                               "260201000000Z", "360101000000Z", true, serialSa, true, 2, 1, &dDelta));
#endif
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), wrongKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                               "260101000000Z", "360101000000Z", false, 0, false, 1, 0, &dBad));
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                               "260101000000Z", "260601000000Z", false, 0, false, 1, 0, &dExp));

    BSL_Buffer bGood = { dGood.data, dGood.len }, bRev = { dRev.data, dRev.len };
    BSL_Buffer bBad = { dBad.data, dBad.len }, bExp = { dExp.data, dExp.len };
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bGood, &crlGood), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bRev, &crlRevoked), HITLS_PKI_SUCCESS);
#if !defined(HITLS_PKI_X509_VFY_CRL_LITE) && !defined(HITLS_PKI_X509_CRL_LITE)
    BSL_Buffer bDelta = { dDelta.data, dDelta.len };
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bDelta, &crlDeltaUnrev), HITLS_PKI_SUCCESS);
#endif
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bBad, &crlBadSig), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bExp, &crlExpired), HITLS_PKI_SUCCESS);

    ts = HITLS_MTC_TrustStoreNew();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(ts != NULL && store != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 12, 13, lmHash, lmHashLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);

    int64_t checkTime = 1798761600; /* 2027-01-01 */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &checkTime, sizeof(checkTime)),
              HITLS_PKI_SUCCESS);

    /* C07-N1: CRL_DEV and CRL_ALL with empty CRL store -> CRL_NOT_FOUND */
    int64_t flagDev = HITLS_X509_VFY_FLAG_CRL_DEV;
    int64_t flagAll = HITLS_X509_VFY_FLAG_CRL_ALL;
    int64_t flagLite = HITLS_X509_VFY_FLAG_CRL_LITE;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagDev, sizeof(flagDev)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
    ASSERT_EQ(VerifySingleMtcCert(store, lmLeaf), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagDev, sizeof(flagDev)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagAll, sizeof(flagAll)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);

    /* C07-P1: Valid unrevoked CRL passes for standalone & landmark under both CRL_ALL and CRL_DEV */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlGood, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, lmLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagAll, sizeof(flagAll)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagDev, sizeof(flagDev)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, lmLeaf), HITLS_PKI_SUCCESS);

    /* C07-P2 (part 1): CRL_DEV | CRL_LITE unrevoked passes */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);

    /* C07-N2: Revoked 64-bit MTC serial fails with CERT_REVOKED */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlRevoked, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CERT_REVOKED);
    ASSERT_EQ(VerifySingleMtcCert(store, lmLeaf), HITLS_PKI_SUCCESS);

#if !defined(HITLS_PKI_X509_VFY_CRL_LITE) && !defined(HITLS_PKI_X509_CRL_LITE)
    /* C07-P2 (part 2): Base CRL + Delta CRL with removeFromCRL -> unrevoked! */
    int64_t flagDelta = HITLS_X509_VFY_FLAG_CRL_USE_DELTA;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagDelta, sizeof(flagDelta)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlDeltaUnrev, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagDelta, sizeof(flagDelta)),
              HITLS_PKI_SUCCESS);
#endif

    /* C07-N3: Bad CRL signature -> CRLSIGN_FAIL; Expired CRL -> NEXTUPDATE_EXPIRED (or CRL_NOT_FOUND in Lite mode) */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlBadSig, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CRLSIGN_FAIL);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlExpired, 0), HITLS_PKI_SUCCESS);
#ifdef HITLS_PKI_X509_VFY_CRL_LITE
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
#else
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_NEXTUPDATE_EXPIRED);
#endif

    /* C07-N4: Subtree-only trust store (cosignerPubKey == NULL) + CRL_DEV -> fail closed FUNC_UNSUPPORT */
    tsNoKey = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsNoKey != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsNoKey, caId, sizeof(caId), CRYPT_MD_SHA256, NULL, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(tsNoKey, caId, sizeof(caId), 1, 12, 13, lmHash, lmHashLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, tsNoKey), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, lmLeaf), HITLS_X509_ERR_FUNC_UNSUPPORT);

#ifdef HITLS_PKI_X509_VFY_CB
    /* C07: When verifyCb overrides an MTC cosigner error, CRL check still runs against the matched CA */
    ASSERT_EQ(HITLS_MTC_TrustStoreSetCosignerPolicy(ts, 2u, false), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlRevoked, 0), HITLS_PKI_SUCCESS);
    MtcVerifyCbProbe crlCbProbe = {0};
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &crlCbProbe, sizeof(&crlCbProbe)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB,
                                      (void *)(uintptr_t)OverrideMtcCosignerVerifyCb,
                                      sizeof(X509_STORECTX_VerifyCb)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CERT_REVOKED);
    ASSERT_EQ(crlCbProbe.lastErr, HITLS_X509_ERR_VFY_CERT_REVOKED);
    ASSERT_TRUE(crlCbProbe.errCalls >= 2u);
#endif
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_MTC_TrustStoreFree(tsNoKey);
    HITLS_X509_CrlFree(crlGood);
    HITLS_X509_CrlFree(crlRevoked);
#if !defined(HITLS_PKI_X509_VFY_CRL_LITE) && !defined(HITLS_PKI_X509_CRL_LITE)
    HITLS_X509_CrlFree(crlDeltaUnrev);
    DerBufFree(&dDelta);
#endif
    HITLS_X509_CrlFree(crlBadSig);
    HITLS_X509_CrlFree(crlExpired);
    HITLS_X509_CertFree(saLeaf);
    HITLS_X509_CertFree(lmLeaf);
    DerBufFree(&dGood);
    DerBufFree(&dRev);
    DerBufFree(&dBad);
    DerBufFree(&dExp);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(wrongKey);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 16. C07: Algorithm Strength / Security Bits Policy for MTC
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_X509_SECBITS_POLICY_C07_001
 * @precon PKI MTC, X.509 verification, CRL parsing, ECDSA, RSA-PSS, RSA PKCS#1 v1.5, SHA-1/256/384 are enabled.
 * @brief Apply security thresholds to the leaf, log hash, cosigner signatures and CRL verification.
 * @expect Verification enforces the configured minimum strength for each applicable operation.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_X509_SECBITS_POLICY_C07_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_PKI_X509_CRL_PARSE) || !defined(HITLS_CRYPTO_ECDSA) || !defined(HITLS_CRYPTO_RSA) || \
    !defined(HITLS_CRYPTO_RSA_EMSA_PSS) || !defined(HITLS_CRYPTO_RSA_EMSA_PKCSV15) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA384) || !defined(HITLS_CRYPTO_SHA1)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *ec256Leaf = NULL, *ec384Leaf = NULL, *ec256Ca = NULL, *ec384Ca = NULL;
    CRYPT_EAL_PkeyCtx *ec256Wit = NULL, *rsa1024 = NULL, *rsa2048 = NULL, *rsa3072 = NULL;
    HITLS_X509_Cert *certP3 = NULL, *certWeakLeaf = NULL, *certWeakLogSa = NULL, *certWeakLogLm = NULL;
    HITLS_X509_Cert *certWeakCa = NULL, *certSha1Ca = NULL, *certMgfSha1Ca = NULL;
    HITLS_X509_Cert *certQuorumOk = NULL, *certQuorumFail = NULL, *certLmSha384 = NULL;
    HITLS_X509_Cert *certForgedWeakLogSa = NULL, *certForgedWeakLogLm = NULL, *certForgedWeakCa = NULL;
    HITLS_X509_Cert *caCertSha1 = NULL, *caCertMgfSha1 = NULL;
    HITLS_X509_Crl *crlRsa2048 = NULL, *crlSha1 = NULL;
    HITLS_MTC_TrustStore *ts = NULL;
    HITLS_X509_StoreCtx *store = NULL, *cbStore = NULL;
    TestDerBuf pssMgfSha1Der = {0}, caDer1 = {0}, caDer2 = {0}, crlDer1 = {0}, crlDer2 = {0};
    TestDerBuf tbsQ = {0}, cDerQOk = {0}, cDerQFail = {0};
    uint8_t *rsa3072Spki = NULL, *ec256Spki = NULL;
    uint32_t rsa3072SpkiLen = 0, ec256SpkiLen = 0;
    uint8_t *sigCa = NULL, *sigW1 = NULL, *sigW2 = NULL;
    uint32_t sigCaLen = 0, sigW1Len = 0, sigW2Len = 0;

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ec256Leaf = TestGenEcKey(CRYPT_ECC_NISTP256);
    ec384Leaf = TestGenEcKey(CRYPT_ECC_NISTP384);
    ec256Ca = TestGenEcKey(CRYPT_ECC_NISTP256);
    ec384Ca = TestGenEcKey(CRYPT_ECC_NISTP384);
    ec256Wit = TestGenEcKey(CRYPT_ECC_NISTP256);
    rsa1024 = TestGenRsaKey(1024);
    rsa2048 = TestGenRsaKey(2048);
    rsa3072 = TestGenRsaKey(3072);
    ASSERT_TRUE(ec256Leaf != NULL && ec384Leaf != NULL && ec256Ca != NULL && ec384Ca != NULL &&
                ec256Wit != NULL && rsa1024 != NULL && rsa2048 != NULL && rsa3072 != NULL);
    ASSERT_TRUE(EncodeKeySpkiDer(rsa3072, &rsa3072Spki, &rsa3072SpkiLen));
    ASSERT_TRUE(EncodeKeySpkiDer(ec256Leaf, &ec256Spki, &ec256SpkiLen));

    static const uint8_t caId[] = { 0x0A, 0x01 };
    static const uint8_t witWeakId[] = { 0x0A, 0x02, 0x01 };
    static const uint8_t witStrongId[] = { 0x0A, 0x02, 0x02 };
    static const uint8_t sha1WithRsaDer[] = {
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00
    };
    static const uint8_t sha256WithRsaDer[] = {
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00
    };
    static const uint8_t sha256Oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    static const uint8_t sha1Oid[] = { 0x2B, 0x0E, 0x03, 0x02, 0x1A };

    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    int64_t t = 1798761600;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);

    /* C07-P3: Leaf P-256 (128), SHA-256 log (128), CA P-256 (128) passes at 128 bits & 0 bits */
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, ec256Ca, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 1u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec256Leaf, ec256Ca, CRYPT_MD_SHA256, true, NULL, 0, &certP3, NULL, NULL));
    int32_t bits = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certP3), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certP3), HITLS_PKI_SUCCESS);

    /* C07-N5: Weak leaf key (RSA-2048 = 112 bits) at 128 bits -> SECBITS */
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 2u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   rsa2048, ec256Ca, CRYPT_MD_SHA256, true, NULL, 0, &certWeakLeaf, NULL, NULL));
    ASSERT_EQ(VerifySingleMtcCert(store, certWeakLeaf), HITLS_X509_ERR_VFY_CHECK_SECBITS);

    /* C07-N6: Weak log hash (SHA-256 = 128) with P-384 leaf & P-384/SHA-384 CA (192) -> passes at 128, SECBITS at 192 */
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    uint8_t lmHash256[64];
    uint32_t lmHash256Len = 0;
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 3u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec384Leaf, ec384Ca, CRYPT_MD_SHA384, true, NULL, 0, &certWeakLogSa, NULL, NULL));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 4u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec384Leaf, ec384Ca, CRYPT_MD_SHA384, false, NULL, 0,
                                   &certWeakLogLm, lmHash256, &lmHash256Len));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, NULL, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, caId, sizeof(caId), ec384Ca, CRYPT_MD_SHA384), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 4, 5, lmHash256, lmHash256Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certWeakLogSa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certWeakLogLm), HITLS_PKI_SUCCESS);
    bits = 192;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certWeakLogSa), HITLS_X509_ERR_VFY_CHECK_SECBITS);
    ASSERT_EQ(VerifySingleMtcCert(store, certWeakLogLm), HITLS_X509_ERR_VFY_CHECK_SECBITS);

    /* C07-N7: Weak CA cosigner key (RSA-2048 = 112) with P-256 leaf (128) at 128 bits -> SECBITS */
    ASSERT_TRUE(TestSetRsaPkcs15Param(rsa2048, CRYPT_MD_SHA256));
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, rsa2048, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 5u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec256Leaf, rsa2048, CRYPT_MD_SHA256, true, NULL, 0, &certWeakCa, NULL, NULL));
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certWeakCa), HITLS_X509_ERR_VFY_CHECK_SECBITS);

    /* C07-N8 (part 1): RSA-3072 CA signing via SHA-1 at 112 bits -> SECBITS */
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), rsa3072Spki, rsa3072SpkiLen,
                                  sha1WithRsaDer, sizeof(sha1WithRsaDer),
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caDer1));
    BSL_Buffer cb1 = { caDer1.data, caDer1.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &cb1, &caCertSha1), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCertSha1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestSetRsaPkcs15Param(rsa3072, CRYPT_MD_SHA1));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 6u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec256Leaf, rsa3072, CRYPT_MD_SHA1, true, NULL, 0, &certSha1Ca, NULL, NULL));
    bits = 112;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certSha1Ca), HITLS_X509_ERR_VFY_CHECK_SECBITS);

    /* C07-N8 (part 2): RSA-3072 CA signing via RSA-PSS(SHA-256, MGF1-SHA1) at 112 bits -> SECBITS */
    ASSERT_TRUE(BuildRsaPssAlgIdDer(sha256Oid, sizeof(sha256Oid), sha1Oid, sizeof(sha1Oid), 32, &pssMgfSha1Der));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), rsa3072Spki, rsa3072SpkiLen,
                                  pssMgfSha1Der.data, pssMgfSha1Der.len,
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caDer2));
    BSL_Buffer cb2 = { caDer2.data, caDer2.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &cb2, &caCertMgfSha1), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCertMgfSha1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(TestSetRsaPssParam(rsa3072, CRYPT_MD_SHA256, CRYPT_MD_SHA1, 32));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 7u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec256Leaf, rsa3072, CRYPT_MD_SHA256, true, NULL, 0, &certMgfSha1Ca, NULL, NULL));
    ASSERT_EQ(VerifySingleMtcCert(store, certMgfSha1Ca), HITLS_X509_ERR_VFY_CHECK_SECBITS);

    /* C07-P4 & C07-N9: Weak witness ignored when strong quorum met; weak witness breaks quorum -> SECBITS */
    ASSERT_TRUE(TestSetRsaPkcs15Param(rsa1024, CRYPT_MD_SHA256));
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 8u, caId, sizeof(caId), ec256Spki, ec256SpkiLen,
                               NULL, 0, NULL, 0, &tbsQ));
    uint8_t qHash[32], logId1[32];
    uint32_t qHashLen = sizeof(qHash), logId1Len = sizeof(logId1);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbsQ.data, tbsQ.len, NULL, 0, CRYPT_MD_SHA256, qHash, &qHashLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId1, &logId1Len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SignCosignedSubtree(ec256Ca, CRYPT_MD_SHA256, caId, sizeof(caId),
                                    logId1, logId1Len, 8, 9, qHash, qHashLen, &sigCa, &sigCaLen));
    ASSERT_TRUE(SignCosignedSubtree(rsa1024, CRYPT_MD_SHA256, witWeakId, sizeof(witWeakId),
                                    logId1, logId1Len, 8, 9, qHash, qHashLen, &sigW1, &sigW1Len));
    ASSERT_TRUE(SignCosignedSubtree(ec256Wit, CRYPT_MD_SHA256, witStrongId, sizeof(witStrongId),
                                    logId1, logId1Len, 8, 9, qHash, qHashLen, &sigW2, &sigW2Len));

    HITLS_MTC_CosignerSig sigs3[3] = {
        { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, sigCa, sigCaLen },
        { { (uint8_t *)(uintptr_t)witWeakId, sizeof(witWeakId) }, sigW1, sigW1Len },
        { { (uint8_t *)(uintptr_t)witStrongId, sizeof(witStrongId) }, sigW2, sigW2Len },
    };
    HITLS_MTC_Proof pQOk = { .start = 8, .end = 9, .signatures = sigs3, .signatureCount = 3 };
    HITLS_MTC_Proof pQFail = { .start = 8, .end = 9, .signatures = sigs3, .signatureCount = 2 };
    uint8_t pBuf[1024];
    uint32_t pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pQOk, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsQ.data, tbsQ.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDerQOk));
    pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pQFail, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsQ.data, tbsQ.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &cDerQFail));
    BSL_Buffer bQOk = { cDerQOk.data, cDerQOk.len }, bQFail = { cDerQFail.data, cDerQFail.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bQOk, &certQuorumOk), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bQFail, &certQuorumFail), HITLS_PKI_SUCCESS);

    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, ec256Ca, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witWeakId, sizeof(witWeakId), rsa1024, CRYPT_MD_SHA256),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witStrongId, sizeof(witStrongId), ec256Wit, CRYPT_MD_SHA256),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreSetCosignerPolicy(ts, 2, false), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certQuorumOk), HITLS_PKI_SUCCESS); /* C07-P4 */
    ASSERT_EQ(VerifySingleMtcCert(store, certQuorumFail), HITLS_X509_ERR_VFY_CHECK_SECBITS); /* C07-N9 */

    /* C07-N10: Landmark MTC (P-384 leaf, SHA-384 log) + CRL_DEV with weak CA key / weak CRL hash -> SECBITS */
    uint8_t lmHash384[64];
    uint32_t lmHash384Len = 0;
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 9u, caId, sizeof(caId), CRYPT_MD_SHA384,
                                   ec384Leaf, NULL, CRYPT_MD_SHA384, false, NULL, 0,
                                   &certLmSha384, lmHash384, &lmHash384Len));
    ASSERT_TRUE(TestSetRsaPkcs15Param(rsa2048, CRYPT_MD_SHA256));
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), rsa2048, CRYPT_MD_SHA256,
                               sha256WithRsaDer, sizeof(sha256WithRsaDer),
                               "260101000000Z", "360101000000Z", false, 0, false, 1, 0, &crlDer1));
    BSL_Buffer crlB1 = { crlDer1.data, crlDer1.len };
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &crlB1, &crlRsa2048), HITLS_PKI_SUCCESS);

    int64_t flagDev = HITLS_X509_VFY_FLAG_CRL_DEV;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagDev, sizeof(flagDev)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlRsa2048, 0), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA384, rsa2048, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 9, 10, lmHash384, lmHash384Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certLmSha384), HITLS_X509_ERR_VFY_CHECK_SECBITS); /* weak CA key */

    ASSERT_TRUE(TestSetRsaPkcs15Param(rsa3072, CRYPT_MD_SHA1));
    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), rsa3072, CRYPT_MD_SHA1,
                               sha1WithRsaDer, sizeof(sha1WithRsaDer),
                               "260101000000Z", "360101000000Z", false, 0, false, 1, 0, &crlDer2));
    BSL_Buffer crlB2 = { crlDer2.data, crlDer2.len };
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &crlB2, &crlSha1), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlSha1, 0), HITLS_PKI_SUCCESS);
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA384, rsa3072, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 9, 10, lmHash384, lmHash384Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 112;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, certLmSha384), HITLS_X509_ERR_VFY_CHECK_SECBITS); /* weak SHA-1 CRL */

#ifdef HITLS_PKI_X509_VFY_CB
    /* C07-CB: Overriding SECBITS in verifyCb must only succeed for cryptographically valid MTC proofs. */
    cbStore = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(cbStore != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(cbStore, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    MtcVerifyCbProbe secCbProbe = {0};
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(cbStore, HITLS_X509_STORECTX_SET_USR_DATA, &secCbProbe, sizeof(&secCbProbe)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(cbStore, HITLS_X509_STORECTX_SET_VERIFY_CB,
                                      (void *)(uintptr_t)OverrideMtcSecBitsVerifyCb,
                                      sizeof(X509_STORECTX_VerifyCb)), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 10u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec384Leaf, ec256Ca, CRYPT_MD_SHA256, true, NULL, 0,
                                   &certForgedWeakLogSa, NULL, NULL));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 4u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec384Ca, ec384Ca, CRYPT_MD_SHA384, false, NULL, 0,
                                   &certForgedWeakLogLm, NULL, NULL));
    ASSERT_TRUE(TestSetRsaPkcs15Param(rsa3072, CRYPT_MD_SHA256));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 11u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   ec256Leaf, rsa3072, CRYPT_MD_SHA256, true, NULL, 0,
                                   &certForgedWeakCa, NULL, NULL));

    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, NULL, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, caId, sizeof(caId), ec384Ca, CRYPT_MD_SHA384), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(ts, caId, sizeof(caId), 1, 4, 5, lmHash256, lmHash256Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(cbStore, ts), HITLS_PKI_SUCCESS);
    bits = 192;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(cbStore, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);

    (void)memset(&secCbProbe, 0, sizeof(secCbProbe));
    ASSERT_EQ(VerifySingleMtcCert(cbStore, certWeakLogSa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(secCbProbe.lastErr, HITLS_X509_ERR_VFY_CHECK_SECBITS);

    (void)memset(&secCbProbe, 0, sizeof(secCbProbe));
    ASSERT_EQ(VerifySingleMtcCert(cbStore, certWeakLogLm), HITLS_PKI_SUCCESS);
    ASSERT_EQ(secCbProbe.lastErr, HITLS_X509_ERR_VFY_CHECK_SECBITS);

    (void)memset(&secCbProbe, 0, sizeof(secCbProbe));
    ASSERT_EQ(VerifySingleMtcCert(cbStore, certForgedWeakLogSa), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
    ASSERT_EQ(secCbProbe.lastErr, HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    (void)memset(&secCbProbe, 0, sizeof(secCbProbe));
    ASSERT_EQ(VerifySingleMtcCert(cbStore, certForgedWeakLogLm), HITLS_MTC_ERR_LANDMARK_MISMATCH);
    ASSERT_EQ(secCbProbe.lastErr, HITLS_MTC_ERR_LANDMARK_MISMATCH);

    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, rsa2048, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(cbStore, ts), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(cbStore, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);

    (void)memset(&secCbProbe, 0, sizeof(secCbProbe));
    ASSERT_EQ(VerifySingleMtcCert(cbStore, certWeakCa), HITLS_PKI_SUCCESS);
    ASSERT_EQ(secCbProbe.lastErr, HITLS_X509_ERR_VFY_CHECK_SECBITS);

    (void)memset(&secCbProbe, 0, sizeof(secCbProbe));
    ASSERT_EQ(VerifySingleMtcCert(cbStore, certForgedWeakCa), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
    ASSERT_EQ(secCbProbe.lastErr, HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
#endif
EXIT:
    HITLS_X509_StoreCtxFree(cbStore);
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_X509_CrlFree(crlRsa2048);
    HITLS_X509_CrlFree(crlSha1);
    HITLS_X509_CertFree(caCertSha1);
    HITLS_X509_CertFree(caCertMgfSha1);
    HITLS_X509_CertFree(certP3);
    HITLS_X509_CertFree(certWeakLeaf);
    HITLS_X509_CertFree(certWeakLogSa);
    HITLS_X509_CertFree(certWeakLogLm);
    HITLS_X509_CertFree(certWeakCa);
    HITLS_X509_CertFree(certSha1Ca);
    HITLS_X509_CertFree(certMgfSha1Ca);
    HITLS_X509_CertFree(certQuorumOk);
    HITLS_X509_CertFree(certQuorumFail);
    HITLS_X509_CertFree(certLmSha384);
    HITLS_X509_CertFree(certForgedWeakLogSa);
    HITLS_X509_CertFree(certForgedWeakLogLm);
    HITLS_X509_CertFree(certForgedWeakCa);
    BSL_SAL_FREE(rsa3072Spki);
    BSL_SAL_FREE(ec256Spki);
    BSL_SAL_FREE(sigCa);
    BSL_SAL_FREE(sigW1);
    BSL_SAL_FREE(sigW2);
    DerBufFree(&pssMgfSha1Der);
    DerBufFree(&caDer1);
    DerBufFree(&caDer2);
    DerBufFree(&crlDer1);
    DerBufFree(&crlDer2);
    DerBufFree(&tbsQ);
    DerBufFree(&cDerQOk);
    DerBufFree(&cDerQFail);
    CRYPT_EAL_PkeyFreeCtx(ec256Leaf);
    CRYPT_EAL_PkeyFreeCtx(ec384Leaf);
    CRYPT_EAL_PkeyFreeCtx(ec256Ca);
    CRYPT_EAL_PkeyFreeCtx(ec384Ca);
    CRYPT_EAL_PkeyFreeCtx(ec256Wit);
    CRYPT_EAL_PkeyFreeCtx(rsa1024);
    CRYPT_EAL_PkeyFreeCtx(rsa2048);
    CRYPT_EAL_PkeyFreeCtx(rsa3072);
#endif
}
/* END_CASE */
/* ════════════════════════════════════════════════════════════════════
 * 17. C07 Regressions: Purpose/KU/EKU, Time, Host/IP, verifyCb & C11 Chain
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_X509_POLICIES_REGRESSION_C07_001
 * @precon PKI MTC, X.509 verification, CRL parsing, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Check certificate usage, validity, peer identity, callbacks and the retained chain for MTC leaves.
 * @expect The configured X.509 checks apply and the retained chain contains only the verified leaf.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_X509_POLICIES_REGRESSION_C07_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_PKI_X509_CRL_PARSE) || !defined(HITLS_CRYPTO_ED25519) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *caKey = NULL, *leafKey = NULL;
    HITLS_X509_Cert *leafSrv = NULL, *leafBadKu = NULL, *extraCert = NULL, *leafExpired = NULL;
    HITLS_MTC_TrustStore *ts = NULL, *tsBadHash = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    HITLS_X509_List *twoChain = NULL;
    HITLS_X509_Crl *crlRev = NULL;
    TestDerBuf dRev = {0}, tbsExp = {0}, certExpDer = {0};
    uint8_t *spkiExp = NULL, *sigExp = NULL;

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL && leafKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(leafKey), CRYPT_SUCCESS);

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x17 };
    static const uint8_t ed25519Alg[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };

    /* Extensions for leafSrv:
     *   - BasicConstraints cA=FALSE (critical)
     *   - KeyUsage digitalSignature (critical)
     *   - EKU serverAuth (1.3.6.1.5.5.7.3.1)
     *   - SAN (critical): dNSName="example.com", dNSName="*.sub.example.com", iPAddress=192.0.2.1 */
    static const uint8_t srvExts[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
        0x30, 0x13, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A,
            0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        0x30, 0x32, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x01, 0x01, 0xFF, 0x04, 0x28,
            0x30, 0x26,
            0x82, 0x0B, 'e','x','a','m','p','l','e','.','c','o','m',
            0x82, 0x11, '*','.','s','u','b','.','e','x','a','m','p','l','e','.','c','o','m',
            0x87, 0x04, 192, 0, 2, 1
    };
    /* Extensions for leafBadKu: BasicConstraints cA=FALSE + KeyUsage keyCertSign (0x04, 2 unused) */
    static const uint8_t badKuExts[] = {
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x04
    };

    uint64_t serialSrv = (UINT64_C(1) << 48) | 20u;
    uint8_t srvHash[64];
    uint32_t srvHashLen = 0;
    ASSERT_TRUE(BuildSignedMtcCert(serialSrv, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true,
                                   srvExts, sizeof(srvExts), &leafSrv, srvHash, &srvHashLen));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 21u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true,
                                   badKuExts, sizeof(badKuExts), &leafBadKu, NULL, NULL));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 22u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true,
                                   NULL, 0, &extraCert, NULL, NULL));

    /* Build an actually expired MTC cert (notBefore=2020-01-01, notAfter=2021-01-01) for DISABLE_TIME_CHECK test */
    uint32_t spkiExpLen = 0, sigExpLen = 0, expHashLen = 32, expLogIdLen = 16, expProofLen = 512;
    uint8_t expHash[32], expLogId[16], expProofBuf[512];
    ASSERT_TRUE(EncodeKeySpkiDer(leafKey, &spkiExp, &spkiExpLen));
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 23u, caId, sizeof(caId), spkiExp, spkiExpLen,
                               NULL, 0, NULL, 0, &tbsExp));
    bool patchedExp = false;
    for (uint32_t off = 0; off + sizeof(g_validityDer) <= tbsExp.len; off++) {
        if (memcmp(tbsExp.data + off, g_validityDer, sizeof(g_validityDer)) == 0) {
            static const uint8_t expiredValidityDer[] = {
                0x30, 0x1E,
                0x17, 0x0D, '2','0','0','1','0','1','0','0','0','0','0','0','Z',
                0x17, 0x0D, '2','1','0','1','0','1','0','0','0','0','0','0','Z'
            };
            (void)memcpy(tbsExp.data + off, expiredValidityDer, sizeof(expiredValidityDer));
            patchedExp = true;
            break;
        }
    }
    ASSERT_TRUE(patchedExp);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(tbsExp.data, tbsExp.len, NULL, 0,
                                               CRYPT_MD_SHA256, expHash, &expHashLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, expLogId, &expLogIdLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SignCosignedSubtree(caKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    expLogId, expLogIdLen, 23, 24, expHash, expHashLen, &sigExp, &sigExpLen));
    HITLS_MTC_CosignerSig csExp = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, sigExp, sigExpLen };
    HITLS_MTC_Proof pExp = { .start = 23, .end = 24, .signatures = &csExp, .signatureCount = 1 };
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pExp, expProofBuf, &expProofLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(tbsExp.data, tbsExp.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                expProofBuf, expProofLen, 0, &certExpDer));
    BSL_Buffer bExp = { certExpDer.data, certExpDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bExp, &leafExpired), HITLS_PKI_SUCCESS);

    ts = HITLS_MTC_TrustStoreNew();
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(ts != NULL && store != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);

    /* C07-P6: Validity time regression
     * First test DISABLE_TIME_CHECK against system time (before SET_TIME) on genuinely expired leafExpired */
    int64_t flagDisableTime = HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK;
    ASSERT_EQ(VerifySingleMtcCert(store, leafExpired), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS,
                                      &flagDisableTime, sizeof(flagDisableTime)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafExpired), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS,
                                      &flagDisableTime, sizeof(flagDisableTime)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafExpired), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);

    /* Explicit SET_TIME boundaries on leafSrv (notBefore=2026-01-01, notAfter=2036-01-01) */
    int64_t tBefore = 1735689600; /* 2025-01-01 */
    int64_t tValid = 1798761600;  /* 2027-01-01 */
    int64_t tAfter = 2114380800;  /* 2037-01-01 */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &tBefore, sizeof(tBefore)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_NOTBEFORE_IN_FUTURE);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &tValid, sizeof(tValid)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &tAfter, sizeof(tAfter)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_NOTAFTER_EXPIRED);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &tValid, sizeof(tValid)),
              HITLS_PKI_SUCCESS);

    /* C07-P5: Purpose / KU / EKU regression */
    int32_t purp = HITLS_X509_VFY_PURPOSE_TLS_SERVER;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purp, sizeof(purp)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_PKI_SUCCESS);
    purp = HITLS_X509_VFY_PURPOSE_TLS_CLIENT;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purp, sizeof(purp)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_PURPOSE_UNMATCH);
    purp = HITLS_X509_VFY_PURPOSE_CODE_SIGN;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purp, sizeof(purp)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_PURPOSE_UNMATCH);
    purp = HITLS_X509_VFY_PURPOSE_ANY;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PURPOSE, &purp, sizeof(purp)), HITLS_PKI_SUCCESS);
    /* Non-CA leaf asserting keyCertSign must fail EXT_KU */
    ASSERT_EQ(VerifySingleMtcCert(store, leafBadKu), HITLS_X509_ERR_EXT_KU);

    /* C07-P7: Hostname, wildcard & IP verification regression (empty Subject DN + SAN) */
#ifdef HITLS_PKI_X509_VFY_IDENTITY
    char *peername = NULL;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, (void *)(uintptr_t)"example.com", 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PEERNAME, &peername, sizeof(peername)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(peername != NULL && strcmp(peername, "example.com") == 0);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, (void *)(uintptr_t)"a.sub.example.com", 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_PKI_SUCCESS);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, (void *)(uintptr_t)"wrong.example.com", 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_HOSTNAME_FAIL);

    /* Clear host, test IP match & mismatch */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, (void *)(uintptr_t)"192.0.2.1", 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, (void *)(uintptr_t)"198.51.100.1", 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_IP_FAIL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, NULL, 0), HITLS_PKI_SUCCESS);
#endif

    /* C07-P8 (b) + C11: keepCertChain=1 with [mtc_leaf, extra_cert] retains ONLY [mtc_leaf] (count == 1) */
    int32_t keep = 1;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN, &keep, sizeof(keep)),
              HITLS_PKI_SUCCESS);
    twoChain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    ASSERT_TRUE(twoChain != NULL);
    ASSERT_EQ(BSL_LIST_AddElement(twoChain, leafSrv, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(BSL_LIST_AddElement(twoChain, extraCert, BSL_LIST_POS_END), BSL_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, twoChain), HITLS_PKI_SUCCESS);
    HITLS_X509_List *keptChain = NULL;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &keptChain, sizeof(keptChain)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(keptChain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(keptChain), 1);
    ASSERT_EQ(BSL_LIST_FirstNodeData(keptChain), (void *)leafSrv);

    /* C11 failure path: failing verify MUST clear stale chain and NOT expose an unverified chain */
    int32_t bitsFailChain = 192;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS,
                                      &bitsFailChain, sizeof(bitsFailChain)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertVerify(store, twoChain), HITLS_X509_ERR_VFY_CHECK_SECBITS);
    keptChain = (HITLS_X509_List *)(uintptr_t)0x1;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &keptChain, sizeof(keptChain)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(keptChain == NULL);
    int32_t bitsResetChain = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS,
                                      &bitsResetChain, sizeof(bitsResetChain)), HITLS_PKI_SUCCESS);
    /* Passing verify again restores leaf-only kept chain */
    ASSERT_EQ(HITLS_X509_CertVerify(store, twoChain), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_CERT_CHAIN, &keptChain, sizeof(keptChain)),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(keptChain != NULL && BSL_LIST_COUNT(keptChain) == 1 &&
                BSL_LIST_FirstNodeData(keptChain) == (void *)leafSrv);

    /* C07-P8 (a): verifyCb + GET_ERROR observe SECBITS, LANDMARK_MISMATCH, CRL_NOT_FOUND & CERT_REVOKED */
#ifdef HITLS_PKI_X509_VFY_CB
    MtcVerifyCbProbe cbProbe = {0};
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &cbProbe, sizeof(&cbProbe)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB,
                                      (void *)(uintptr_t)RecordMtcVerifyCb, sizeof(X509_STORECTX_VerifyCb)),
              HITLS_PKI_SUCCESS);

    int32_t getErr = 0;
    int32_t bits192 = 192;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits192, sizeof(bits192)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_CHECK_SECBITS);
    ASSERT_EQ(cbProbe.lastErr, HITLS_X509_ERR_VFY_CHECK_SECBITS);
    ASSERT_EQ(cbProbe.lastCert, leafSrv);
    ASSERT_EQ(cbProbe.lastDepth, 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_ERROR, &getErr, sizeof(getErr)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(getErr, HITLS_X509_ERR_VFY_CHECK_SECBITS);

    int32_t bits0 = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits0, sizeof(bits0)),
              HITLS_PKI_SUCCESS);

    /* LANDMARK_MISMATCH reported through verifyCb + GET_ERROR */
    uint8_t badHash[64];
    (void)memcpy(badHash, srvHash, srvHashLen);
    badHash[0] ^= 0xAAu;
    tsBadHash = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsBadHash != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsBadHash, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(tsBadHash, caId, sizeof(caId), 1, 20, 21, badHash, srvHashLen),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, tsBadHash), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_MTC_ERR_LANDMARK_MISMATCH);
    ASSERT_EQ(cbProbe.lastErr, HITLS_MTC_ERR_LANDMARK_MISMATCH);
    ASSERT_EQ(cbProbe.lastCert, leafSrv);
    ASSERT_EQ(cbProbe.lastDepth, 0);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_ERROR, &getErr, sizeof(getErr)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(getErr, HITLS_MTC_ERR_LANDMARK_MISMATCH);

    /* CRL_NOT_FOUND and CERT_REVOKED reported through verifyCb */
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    int64_t flagDev = HITLS_X509_VFY_FLAG_CRL_DEV;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagDev, sizeof(flagDev)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
    ASSERT_EQ(cbProbe.lastErr, HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
    ASSERT_EQ(cbProbe.lastCert, leafSrv);
    ASSERT_EQ(cbProbe.lastDepth, 0);

    ASSERT_TRUE(BuildMtcCrlDer(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                               "260101000000Z", "360101000000Z", true, serialSrv, false, 1, 0, &dRev));
    BSL_Buffer bRev = { dRev.data, dRev.len };
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bRev, &crlRev), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlRev, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, leafSrv), HITLS_X509_ERR_VFY_CERT_REVOKED);
    ASSERT_EQ(cbProbe.lastErr, HITLS_X509_ERR_VFY_CERT_REVOKED);
    ASSERT_EQ(cbProbe.lastCert, leafSrv);
    ASSERT_EQ(cbProbe.lastDepth, 0);
#endif
EXIT:
    BSL_LIST_DeleteAll(twoChain, TestListNoopFree);
    BSL_SAL_FREE(twoChain);
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_MTC_TrustStoreFree(tsBadHash);
    HITLS_X509_CrlFree(crlRev);
    DerBufFree(&dRev);
    DerBufFree(&tbsExp);
    DerBufFree(&certExpDer);
    BSL_SAL_FREE(spkiExp);
    BSL_SAL_FREE(sigExp);
    HITLS_X509_CertFree(leafExpired);
    HITLS_X509_CertFree(leafSrv);
    HITLS_X509_CertFree(leafBadKu);
    HITLS_X509_CertFree(extraCert);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 18. D2 (C07): MTC CA X.509 Cert SKI vs CRL AKI Matching
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_X509_CRL_AKI_SKI_D2_001
 * @precon PKI MTC, X.509 verification, CRL parsing, Ed25519, SHA-256 and SHA-512 are enabled.
 * @brief Check the CA signing permissions and compare CRL authority and issuer subject key identifiers.
 * @expect Both full and lite CRL verification enforce the applicable key usage and identifier checks.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_X509_CRL_AKI_SKI_D2_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_PKI_X509_CRL_PARSE) || !defined(HITLS_CRYPTO_ED25519) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *caKey = NULL, *leafKey = NULL;
    HITLS_X509_Cert *caCert = NULL, *saLeaf = NULL, *noCrlSignCa = NULL;
    HITLS_X509_Crl *crlNoAki = NULL, *crlMatch = NULL, *crlMatchRev = NULL, *crlMismatch = NULL;
    HITLS_MTC_TrustStore *ts = NULL, *tsDup = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    uint8_t *caSpki = NULL;
    uint32_t caSpkiLen = 0;
    TestDerBuf caCertDer = {0}, dNoAki = {0}, dMatch = {0}, dMatchRev = {0}, dMismatch = {0};
    TestDerBuf noCrlSignDer = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKey != NULL && leafKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(leafKey), CRYPT_SUCCESS);

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x22 };
    static const uint8_t ed25519Alg[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
    static const uint8_t skiA[8] = { 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8 };
    static const uint8_t skiB[8] = { 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8 };
    uint64_t serialSa = (UINT64_C(1) << 48) | 30u;
    uint64_t serialOther = (UINT64_C(1) << 48) | 99u;

    ASSERT_TRUE(EncodeKeySpkiDer(caKey, &caSpki, &caSpkiLen));
    ASSERT_TRUE(BuildMtcCaCertDerEx(caId, sizeof(caId), caSpki, caSpkiLen,
                                    ed25519Alg, sizeof(ed25519Alg),
                                    (UINT64_C(1) << 48), UINT64_MAX,
                                    true, true, true, true, true, skiA, sizeof(skiA), &caCertDer));
    BSL_Buffer bCa = { caCertDer.data, caCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &bCa, &caCert), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildMtcCaCertDerEx(caId, sizeof(caId), caSpki, caSpkiLen, ed25519Alg, sizeof(ed25519Alg),
        (UINT64_C(1) << 48), UINT64_MAX, true, true, true, false, true, skiA, sizeof(skiA), &noCrlSignDer));
    BSL_Buffer noCrlSignBuf = {noCrlSignDer.data, noCrlSignDer.len};
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &noCrlSignBuf, &noCrlSignCa), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(BuildSignedMtcCert(serialSa, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, caKey, CRYPT_MD_SHA512, true, NULL, 0, &saLeaf, NULL, NULL));

    ASSERT_TRUE(BuildMtcCrlDerEx(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                                 "260101000000Z", "360101000000Z", true, serialOther, false, 1, 0,
                                 NULL, 0, &dNoAki));
    ASSERT_TRUE(BuildMtcCrlDerEx(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                                 "260101000000Z", "360101000000Z", true, serialOther, false, 1, 0,
                                 skiA, sizeof(skiA), &dMatch));
    ASSERT_TRUE(BuildMtcCrlDerEx(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                                 "260101000000Z", "360101000000Z", true, serialSa, false, 1, 0,
                                 skiA, sizeof(skiA), &dMatchRev));
    ASSERT_TRUE(BuildMtcCrlDerEx(caId, sizeof(caId), caKey, CRYPT_MD_SHA512, ed25519Alg, sizeof(ed25519Alg),
                                 "260101000000Z", "360101000000Z", true, serialOther, false, 1, 0,
                                 skiB, sizeof(skiB), &dMismatch));

    BSL_Buffer bNoAki = { dNoAki.data, dNoAki.len };
    BSL_Buffer bMatch = { dMatch.data, dMatch.len };
    BSL_Buffer bMatchRev = { dMatchRev.data, dMatchRev.len };
    BSL_Buffer bMismatch = { dMismatch.data, dMismatch.len };
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bNoAki, &crlNoAki), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bMatch, &crlMatch), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bMatchRev, &crlMatchRev), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CrlParseBuff(BSL_FORMAT_ASN1, &bMismatch, &crlMismatch), HITLS_PKI_SUCCESS);

    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, noCrlSignCa), HITLS_PKI_SUCCESS);
    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    int64_t checkTime = 1798761600; /* 2027-01-01 */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &checkTime, sizeof(checkTime)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    int64_t flagDev = HITLS_X509_VFY_FLAG_CRL_DEV;
    int64_t flagLite = HITLS_X509_VFY_FLAG_CRL_LITE;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagDev, sizeof(flagDev)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlNoAki, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_KU_NO_CRLSIGN);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_KU_NO_CRLSIGN);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCert), HITLS_MTC_ERR_CA_CERT_INVALID);
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCert), HITLS_PKI_SUCCESS);
    tsDup = HITLS_MTC_TrustStoreDup(ts);
    ASSERT_TRUE(tsDup != NULL);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, tsDup), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);

    /* 2. CRL with matching AKI == SKI passes in full CRL and CRL Lite */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlMatch, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);

    /* 3. CRL with mismatched AKI != SKI rejected in BOTH full CRL and CRL Lite */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlMismatch, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);

    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);
#ifdef HITLS_PKI_X509_VFY_CB
    MtcVerifyCbProbe cbProbe = {0};
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_USR_DATA, &cbProbe, sizeof(&cbProbe)),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_VERIFY_CB,
                                      (void *)(uintptr_t)RecordMtcVerifyCb, sizeof(X509_STORECTX_VerifyCb)),
              HITLS_PKI_SUCCESS);
#endif
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CRL_NOT_FOUND);
#ifdef HITLS_PKI_X509_VFY_CB
    /* Verify callback observed AKI_SKI_NOT_MATCH before CRL_NOT_FOUND */
    ASSERT_TRUE(cbProbe.errCalls >= 2u);
#endif
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLR_PARAM_FLAGS, &flagLite, sizeof(flagLite)),
              HITLS_PKI_SUCCESS);

    /* 4. Store with both mismatched unrevoked CRL and matching revoking CRL enforces matching CRL */
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, crlMatchRev, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, saLeaf), HITLS_X509_ERR_VFY_CERT_REVOKED);
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_MTC_TrustStoreFree(tsDup);
    HITLS_X509_CrlFree(crlNoAki);
    HITLS_X509_CrlFree(crlMatch);
    HITLS_X509_CrlFree(crlMatchRev);
    HITLS_X509_CrlFree(crlMismatch);
    HITLS_X509_CertFree(caCert);
    HITLS_X509_CertFree(noCrlSignCa);
    HITLS_X509_CertFree(saLeaf);
    BSL_SAL_FREE(caSpki);
    DerBufFree(&caCertDer);
    DerBufFree(&noCrlSignDer);
    DerBufFree(&dNoAki);
    DerBufFree(&dMatch);
    DerBufFree(&dMatchRev);
    DerBufFree(&dMismatch);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 19. C15: Provider Propagation & Isolated Observable Provider Tests
 * ════════════════════════════════════════════════════════════════════ */

#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && \
    defined(HITLS_CRYPTO_PROVIDER) && defined(HITLS_CRYPTO_SHA256) && defined(HITLS_CRYPTO_ED25519)

#define MTC_OBS_PROV_NAME "mtc_obs"
#define MTC_OBS_PROV_ATTR "provider=mtc_obs"
#define MTC_OBS_PARAM_COUNTERS 1

typedef struct {
    uint32_t mdNewOps;
    uint32_t mdInitOps;
    uint32_t mdFinalOps;
    uint32_t pkeyDupOps;
    uint32_t pkeyVerifyOps;
    uint32_t decoderOps;
} MtcObsProvCounters;

typedef struct {
    CRYPT_EAL_MdCtx *inner;
    MtcObsProvCounters *cnt;
} MtcObsMdCtx;

typedef struct {
    CRYPT_EAL_PkeyCtx *inner;
    MtcObsProvCounters *cnt;
} MtcObsPkeyCtx;

#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
typedef struct {
    CRYPT_EAL_LibCtx *libCtx;
    const char *targetAttrName;
    MtcObsProvCounters *cnt;
} MtcObsDecCtx;
#endif

static void *MtcObsMdNewCtx(void *provCtx, int32_t algId)
{
    MtcObsMdCtx *m = (MtcObsMdCtx *)BSL_SAL_Calloc(1, sizeof(MtcObsMdCtx));
    if (m == NULL) {
        return NULL;
    }
    m->inner = CRYPT_EAL_MdNewCtx((CRYPT_MD_AlgId)algId);
    if (m->inner == NULL) {
        BSL_SAL_Free(m);
        return NULL;
    }
    m->cnt = (MtcObsProvCounters *)provCtx;
    if (m->cnt != NULL) {
        m->cnt->mdNewOps++;
    }
    return m;
}

static int32_t MtcObsMdInit(void *ctx, BSL_Param *param)
{
    (void)param;
    MtcObsMdCtx *m = (MtcObsMdCtx *)ctx;
    if (m == NULL || m->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (m->cnt != NULL) {
        m->cnt->mdInitOps++;
    }
    return CRYPT_EAL_MdInit(m->inner);
}

static int32_t MtcObsMdUpdate(void *ctx, const uint8_t *in, uint32_t len)
{
    MtcObsMdCtx *m = (MtcObsMdCtx *)ctx;
    if (m == NULL || m->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    return CRYPT_EAL_MdUpdate(m->inner, in, len);
}

static int32_t MtcObsMdFinal(void *ctx, uint8_t *out, uint32_t *outLen)
{
    MtcObsMdCtx *m = (MtcObsMdCtx *)ctx;
    if (m == NULL || m->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (m->cnt != NULL) {
        m->cnt->mdFinalOps++;
    }
    return CRYPT_EAL_MdFinal(m->inner, out, outLen);
}

static int32_t MtcObsMdDeinit(void *ctx)
{
    MtcObsMdCtx *m = (MtcObsMdCtx *)ctx;
    if (m == NULL || m->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    return CRYPT_EAL_MdDeinit(m->inner);
}

static void *MtcObsMdDupCtx(const void *ctx)
{
    const MtcObsMdCtx *src = (const MtcObsMdCtx *)ctx;
    if (src == NULL || src->inner == NULL) {
        return NULL;
    }
    MtcObsMdCtx *dup = (MtcObsMdCtx *)BSL_SAL_Calloc(1, sizeof(MtcObsMdCtx));
    if (dup == NULL) {
        return NULL;
    }
    dup->inner = CRYPT_EAL_MdDupCtx(src->inner);
    if (dup->inner == NULL) {
        BSL_SAL_Free(dup);
        return NULL;
    }
    dup->cnt = src->cnt;
    return dup;
}

static int32_t MtcObsMdCopyCtx(void *dst, const void *src)
{
    MtcObsMdCtx *d = (MtcObsMdCtx *)dst;
    const MtcObsMdCtx *s = (const MtcObsMdCtx *)src;
    if (d == NULL || s == NULL || d->inner == NULL || s->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    d->cnt = s->cnt;
    return CRYPT_EAL_MdCopyCtx(d->inner, s->inner);
}

static int32_t MtcObsMdGetParam(void *ctx, BSL_Param *param)
{
    (void)ctx;
    if (param == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint16_t mdSize = 32;
    uint16_t blockSize = 64;
    int32_t ret = CRYPT_INVALID_ARG;
    BSL_Param *p = param;
    while (p->key != 0) {
        if (p->key == CRYPT_PARAM_MD_DIGEST_SIZE) {
            ret = BSL_PARAM_SetValue(p, CRYPT_PARAM_MD_DIGEST_SIZE, BSL_PARAM_TYPE_UINT16, &mdSize, sizeof(mdSize));
            if (ret != CRYPT_SUCCESS) {
                return ret;
            }
        } else if (p->key == CRYPT_PARAM_MD_BLOCK_SIZE) {
            ret = BSL_PARAM_SetValue(p, CRYPT_PARAM_MD_BLOCK_SIZE, BSL_PARAM_TYPE_UINT16,
                                     &blockSize, sizeof(blockSize));
            if (ret != CRYPT_SUCCESS) {
                return ret;
            }
        }
        p++;
    }
    return ret;
}

static void MtcObsMdFreeCtx(void *ctx)
{
    MtcObsMdCtx *m = (MtcObsMdCtx *)ctx;
    if (m == NULL) {
        return;
    }
    CRYPT_EAL_MdFreeCtx(m->inner);
    BSL_SAL_Free(m);
}

static const CRYPT_EAL_Func g_mtcObsSha256Funcs[] = {
    {CRYPT_EAL_IMPLMD_NEWCTX, MtcObsMdNewCtx},
    {CRYPT_EAL_IMPLMD_INITCTX, MtcObsMdInit},
    {CRYPT_EAL_IMPLMD_UPDATE, MtcObsMdUpdate},
    {CRYPT_EAL_IMPLMD_FINAL, MtcObsMdFinal},
    {CRYPT_EAL_IMPLMD_DEINITCTX, MtcObsMdDeinit},
    {CRYPT_EAL_IMPLMD_DUPCTX, MtcObsMdDupCtx},
    {CRYPT_EAL_IMPLMD_COPYCTX, MtcObsMdCopyCtx},
    {CRYPT_EAL_IMPLMD_GETPARAM, MtcObsMdGetParam},
    {CRYPT_EAL_IMPLMD_FREECTX, MtcObsMdFreeCtx},
    CRYPT_EAL_FUNC_END,
};

static const CRYPT_EAL_AlgInfo g_mtcObsMds[] = {
    {CRYPT_MD_SHA256, g_mtcObsSha256Funcs, MTC_OBS_PROV_ATTR},
    CRYPT_EAL_ALGINFO_END,
};

static void *MtcObsPkeyNewCtx(void *provCtx, int32_t algId)
{
    if (algId != CRYPT_PKEY_ED25519) {
        return NULL;
    }
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)BSL_SAL_Calloc(1, sizeof(MtcObsPkeyCtx));
    if (k == NULL) {
        return NULL;
    }
    k->inner = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    if (k->inner == NULL) {
        BSL_SAL_Free(k);
        return NULL;
    }
    k->cnt = (MtcObsProvCounters *)provCtx;
    return k;
}

static int32_t MtcObsPkeyGen(void *ctx)
{
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)ctx;
    return (k == NULL || k->inner == NULL) ? CRYPT_NULL_INPUT : CRYPT_EAL_PkeyGen(k->inner);
}

static int32_t MtcObsPkeySetPub(void *ctx, const BSL_Param *param)
{
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)ctx;
    return (k == NULL || k->inner == NULL) ? CRYPT_NULL_INPUT : CRYPT_EAL_PkeySetPubEx(k->inner, param);
}

static int32_t MtcObsPkeyGetPub(const void *ctx, BSL_Param *param)
{
    const MtcObsPkeyCtx *k = (const MtcObsPkeyCtx *)ctx;
    return (k == NULL || k->inner == NULL) ? CRYPT_NULL_INPUT : CRYPT_EAL_PkeyGetPubEx(k->inner, param);
}

static int32_t MtcObsPkeySetPrv(void *ctx, const BSL_Param *param)
{
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)ctx;
    return (k == NULL || k->inner == NULL) ? CRYPT_NULL_INPUT : CRYPT_EAL_PkeySetPrvEx(k->inner, param);
}

static int32_t MtcObsPkeyGetPrv(const void *ctx, BSL_Param *param)
{
    const MtcObsPkeyCtx *k = (const MtcObsPkeyCtx *)ctx;
    return (k == NULL || k->inner == NULL) ? CRYPT_NULL_INPUT : CRYPT_EAL_PkeyGetPrvEx(k->inner, param);
}

static void *MtcObsPkeyDupCtx(const void *ctx)
{
    const MtcObsPkeyCtx *src = (const MtcObsPkeyCtx *)ctx;
    if (src == NULL || src->inner == NULL) {
        return NULL;
    }
    MtcObsPkeyCtx *dup = (MtcObsPkeyCtx *)BSL_SAL_Calloc(1, sizeof(MtcObsPkeyCtx));
    if (dup == NULL) {
        return NULL;
    }
    dup->inner = CRYPT_EAL_PkeyDupCtx(src->inner);
    if (dup->inner == NULL) {
        BSL_SAL_Free(dup);
        return NULL;
    }
    dup->cnt = src->cnt;
    if (dup->cnt != NULL) {
        dup->cnt->pkeyDupOps++;
    }
    return dup;
}

static int32_t MtcObsPkeyCmp(const void *ctx1, const void *ctx2)
{
    const MtcObsPkeyCtx *k1 = (const MtcObsPkeyCtx *)ctx1;
    const MtcObsPkeyCtx *k2 = (const MtcObsPkeyCtx *)ctx2;
    if (k1 == NULL || k2 == NULL || k1->inner == NULL || k2->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    return CRYPT_EAL_PkeyCmp(k1->inner, k2->inner);
}

static int32_t MtcObsPkeyCtrl(void *ctx, int32_t cmd, void *val, uint32_t valLen)
{
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)ctx;
    return (k == NULL || k->inner == NULL) ? CRYPT_NULL_INPUT : CRYPT_EAL_PkeyCtrl(k->inner, cmd, val, valLen);
}

static void MtcObsPkeyFreeCtx(void *ctx)
{
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)ctx;
    if (k == NULL) {
        return;
    }
    CRYPT_EAL_PkeyFreeCtx(k->inner);
    BSL_SAL_Free(k);
}

static int32_t MtcObsPkeySign(void *ctx, int32_t mdAlgId, const uint8_t *data, uint32_t dataLen,
                              uint8_t *sign, uint32_t *signLen)
{
    MtcObsPkeyCtx *k = (MtcObsPkeyCtx *)ctx;
    if (k == NULL || k->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    return CRYPT_EAL_PkeySign(k->inner, (CRYPT_MD_AlgId)mdAlgId, data, dataLen, sign, signLen);
}

static int32_t MtcObsPkeyVerify(const void *ctx, int32_t mdAlgId, const uint8_t *data, uint32_t dataLen,
                                uint8_t *sign, uint32_t signLen)
{
    const MtcObsPkeyCtx *k = (const MtcObsPkeyCtx *)ctx;
    if (k == NULL || k->inner == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (k->cnt != NULL) {
        k->cnt->pkeyVerifyOps++;
    }
    return CRYPT_EAL_PkeyVerify(k->inner, (CRYPT_MD_AlgId)mdAlgId, data, dataLen, sign, signLen);
}

static const CRYPT_EAL_Func g_mtcObsKeyMgmtFuncs[] = {
    {CRYPT_EAL_IMPLPKEYMGMT_NEWCTX, MtcObsPkeyNewCtx},
    {CRYPT_EAL_IMPLPKEYMGMT_GENKEY, MtcObsPkeyGen},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPUB, MtcObsPkeySetPub},
    {CRYPT_EAL_IMPLPKEYMGMT_GETPUB, MtcObsPkeyGetPub},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPRV, MtcObsPkeySetPrv},
    {CRYPT_EAL_IMPLPKEYMGMT_GETPRV, MtcObsPkeyGetPrv},
    {CRYPT_EAL_IMPLPKEYMGMT_DUPCTX, MtcObsPkeyDupCtx},
    {CRYPT_EAL_IMPLPKEYMGMT_COMPARE, MtcObsPkeyCmp},
    {CRYPT_EAL_IMPLPKEYMGMT_CTRL, MtcObsPkeyCtrl},
    {CRYPT_EAL_IMPLPKEYMGMT_FREECTX, MtcObsPkeyFreeCtx},
    CRYPT_EAL_FUNC_END,
};

static const CRYPT_EAL_Func g_mtcObsSignFuncs[] = {
    {CRYPT_EAL_IMPLPKEYSIGN_SIGN, MtcObsPkeySign},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFY, MtcObsPkeyVerify},
    CRYPT_EAL_FUNC_END,
};

static const CRYPT_EAL_AlgInfo g_mtcObsKeyMgmts[] = {
    {CRYPT_PKEY_ED25519, g_mtcObsKeyMgmtFuncs, MTC_OBS_PROV_ATTR},
    CRYPT_EAL_ALGINFO_END,
};

static const CRYPT_EAL_AlgInfo g_mtcObsSigns[] = {
    {CRYPT_PKEY_ED25519, g_mtcObsSignFuncs, MTC_OBS_PROV_ATTR},
    CRYPT_EAL_ALGINFO_END,
};

#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
static void *MtcObsDecNewCtx(void *provCtx)
{
    MtcObsDecCtx *d = (MtcObsDecCtx *)BSL_SAL_Calloc(1, sizeof(MtcObsDecCtx));
    if (d != NULL) {
        d->cnt = (MtcObsProvCounters *)provCtx;
    }
    return d;
}

static int32_t MtcObsDecSetParam(void *ctx, const BSL_Param *param)
{
    MtcObsDecCtx *d = (MtcObsDecCtx *)ctx;
    if (d == NULL || param == NULL) {
        return CRYPT_NULL_INPUT;
    }
    const BSL_Param *libCtxParam = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_DECODE_LIB_CTX);
    if (libCtxParam != NULL && libCtxParam->valueType == BSL_PARAM_TYPE_CTX_PTR) {
        d->libCtx = (CRYPT_EAL_LibCtx *)(uintptr_t)libCtxParam->value;
    }
    const BSL_Param *attrParam = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_DECODE_TARGET_ATTR_NAME);
    if (attrParam != NULL && attrParam->valueType == BSL_PARAM_TYPE_OCTETS_PTR) {
        d->targetAttrName = (const char *)(uintptr_t)attrParam->value;
    }
    return CRYPT_SUCCESS;
}

static int32_t MtcObsDecGetParam(void *ctx, BSL_Param *param)
{
    (void)ctx;
    if (param == NULL) {
        return CRYPT_NULL_INPUT;
    }
    BSL_Param *fmt = BSL_PARAM_FindParam(param, CRYPT_PARAM_DECODE_OUTPUT_FORMAT);
    if (fmt != NULL) {
        fmt->value = (void *)(uintptr_t)"OBJECT";
    }
    BSL_Param *typ = BSL_PARAM_FindParam(param, CRYPT_PARAM_DECODE_OUTPUT_TYPE);
    if (typ != NULL) {
        typ->value = (void *)(uintptr_t)"HIGH_KEY";
    }
    return CRYPT_SUCCESS;
}

static int32_t MtcObsDecDecode(void *ctx, const BSL_Param *inParam, BSL_Param **outParam)
{
    static const uint8_t kEd25519SpkiPrefix[10] = {
        0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    };
    MtcObsDecCtx *d = (MtcObsDecCtx *)ctx;
    if (d == NULL || inParam == NULL || outParam == NULL) {
        return CRYPT_NULL_INPUT;
    }
    const BSL_Param *bufParam = BSL_PARAM_FindConstParam(inParam, CRYPT_PARAM_DECODE_BUFFER_DATA);
    if (bufParam == NULL || bufParam->value == NULL || bufParam->valueLen != 42u) {
        return CRYPT_DECODE_NO_SUPPORT_TYPE;
    }
    const uint8_t *raw = (const uint8_t *)bufParam->value;
    if (memcmp(raw, kEd25519SpkiPrefix, sizeof(kEd25519SpkiPrefix)) != 0) {
        return CRYPT_DECODE_NO_SUPPORT_TYPE;
    }
    CRYPT_EAL_PkeyCtx *pkey = CRYPT_EAL_ProviderPkeyNewCtx(
        d->libCtx, CRYPT_PKEY_ED25519, CRYPT_EAL_PKEY_SIGN_OPERATE, d->targetAttrName);
    if (pkey == NULL) {
        return CRYPT_NOT_SUPPORT;
    }
    BSL_Param pubParam[2] = {
        {CRYPT_PARAM_CURVE25519_PUBKEY, BSL_PARAM_TYPE_OCTETS, (void *)(uintptr_t)(raw + 10u), 32u, 0},
        BSL_PARAM_END
    };
    if (CRYPT_EAL_PkeySetPubEx(pkey, pubParam) != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(pkey);
        return CRYPT_INVALID_ARG;
    }
    BSL_Param *res = (BSL_Param *)BSL_SAL_Calloc(2, sizeof(BSL_Param));
    if (res == NULL) {
        CRYPT_EAL_PkeyFreeCtx(pkey);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)BSL_PARAM_InitValue(&res[0], CRYPT_PARAM_DECODE_OBJECT_DATA, BSL_PARAM_TYPE_CTX_PTR, pkey, 0);
    if (d->cnt != NULL) {
        d->cnt->decoderOps++;
    }
    *outParam = res;
    return CRYPT_SUCCESS;
}

static void MtcObsDecFreeOutData(void *ctx, BSL_Param *outData)
{
    (void)ctx;
    if (outData == NULL) {
        return;
    }
    BSL_Param *obj = BSL_PARAM_FindParam(outData, CRYPT_PARAM_DECODE_OBJECT_DATA);
    if (obj != NULL && obj->valueType == BSL_PARAM_TYPE_CTX_PTR && obj->value != NULL) {
        CRYPT_EAL_PkeyFreeCtx((CRYPT_EAL_PkeyCtx *)obj->value);
    }
    BSL_SAL_Free(outData);
}

static void MtcObsDecFreeCtx(void *ctx)
{
    BSL_SAL_Free(ctx);
}

static const CRYPT_EAL_Func g_mtcObsDecFuncs[] = {
    {CRYPT_DECODER_IMPL_NEWCTX, MtcObsDecNewCtx},
    {CRYPT_DECODER_IMPL_SETPARAM, MtcObsDecSetParam},
    {CRYPT_DECODER_IMPL_GETPARAM, MtcObsDecGetParam},
    {CRYPT_DECODER_IMPL_DECODE, MtcObsDecDecode},
    {CRYPT_DECODER_IMPL_FREEOUTDATA, MtcObsDecFreeOutData},
    {CRYPT_DECODER_IMPL_FREECTX, MtcObsDecFreeCtx},
    CRYPT_EAL_FUNC_END,
};

static const CRYPT_EAL_AlgInfo g_mtcObsDecoders[] = {
    {CRYPT_PKEY_ED25519, g_mtcObsDecFuncs,
     "provider=mtc_obs, inFormat=ASN1, inType=PUBKEY_SUBKEY_WITHOUT_SEQ, outFormat=OBJECT, outType=HIGH_KEY"},
    CRYPT_EAL_ALGINFO_END,
};
#endif

static int32_t MtcObsProvQuery(void *provCtx, int32_t operaId, const CRYPT_EAL_AlgInfo **algInfos)
{
    (void)provCtx;
    *algInfos = NULL;
    switch (operaId) {
        case CRYPT_EAL_OPERAID_HASH:
            *algInfos = g_mtcObsMds;
            return CRYPT_SUCCESS;
        case CRYPT_EAL_OPERAID_KEYMGMT:
            *algInfos = g_mtcObsKeyMgmts;
            return CRYPT_SUCCESS;
        case CRYPT_EAL_OPERAID_SIGN:
            *algInfos = g_mtcObsSigns;
            return CRYPT_SUCCESS;
#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
        case CRYPT_EAL_OPERAID_DECODER:
            *algInfos = g_mtcObsDecoders;
            return CRYPT_SUCCESS;
#endif
        default:
            return CRYPT_NOT_SUPPORT;
    }
}

static void MtcObsProvFree(void *provCtx)
{
    (void)provCtx;
}

static CRYPT_EAL_Func g_mtcObsProvOutFuncs[] = {
    {CRYPT_EAL_PROVCB_QUERY, MtcObsProvQuery},
    {CRYPT_EAL_PROVCB_FREE, MtcObsProvFree},
    {CRYPT_EAL_PROVCB_CTRL, NULL},
    CRYPT_EAL_FUNC_END,
};

static int32_t MtcObsProvInit(CRYPT_EAL_ProvMgrCtx *mgrCtx, BSL_Param *param,
                              CRYPT_EAL_Func *capFuncs, CRYPT_EAL_Func **outFuncs, void **provCtx)
{
    (void)mgrCtx;
    (void)capFuncs;
    *outFuncs = g_mtcObsProvOutFuncs;
    *provCtx = NULL;
    if (param != NULL) {
        BSL_Param *p = BSL_PARAM_FindParam(param, MTC_OBS_PARAM_COUNTERS);
        if (p != NULL && p->valueType == BSL_PARAM_TYPE_CTX_PTR) {
            *provCtx = p->value;
        }
    }
    return CRYPT_SUCCESS;
}

#endif

/**
 * @test UT_PKI_MTC_PROVIDER_PROPAGATION_C15_001
 * @precon PKI MTC, Merkle trees, SHA-256 and Ed25519 are enabled.
 * @brief Track digest and signature operations across log construction, trust store copies and verification.
 * @expect The selected provider handles the operations. An unavailable provider produces an error.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_PROVIDER_PROPAGATION_C15_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_ED25519)
    SKIP_TEST();
#elif !defined(HITLS_CRYPTO_PROVIDER)
    /* T2.5: When HITLS_CRYPTO_PROVIDER is OFF, passing non-NULL attrName MUST fail closed on all Ex APIs
     * (including 0-step inclusion/consistency proofs), while (NULL, NULL) default paths continue to succeed. */
    CRYPT_EAL_PkeyCtx *leafKeyRaw = NULL;
    uint8_t *leafSpki = NULL, *entryDer = NULL, *badEntry = NULL;
    uint32_t leafSpkiLen = 0, entryDerLen = 0, badEntryLen = 0;
    TestDerBuf leafTbs = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    leafKeyRaw = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(leafKeyRaw != NULL && CRYPT_EAL_PkeyGen(leafKeyRaw) == CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(leafKeyRaw, &leafSpki, &leafSpkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x15 };
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 0u, caId, sizeof(caId),
                               leafSpki, leafSpkiLen, NULL, 0, NULL, 0, &leafTbs));

    uint8_t e0[32], hDef[32], sib1[32], sib23[32], path[64], root04[32], sub02[32], outBuf[32];
    uint32_t e0Len = sizeof(e0), hDefLen = sizeof(hDef), rootLen = sizeof(root04), sub02Len = sizeof(sub02);
    uint32_t outLen = sizeof(outBuf);
    (void)memset(sib1, 0x11, sizeof(sib1));
    (void)memset(sib23, 0x22, sizeof(sib23));
    (void)memcpy(path, sib1, sizeof(sib1));
    (void)memcpy(path + 32, sib23, sizeof(sib23));

    /* Default (NULL, NULL) succeeds */
    ASSERT_EQ(HITLS_MTC_BuildLogEntryEx(leafTbs.data, leafTbs.len, CRYPT_MD_SHA256,
                                        NULL, NULL, &entryDer, &entryDerLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, NULL, 0, CRYPT_MD_SHA256,
                                           NULL, NULL, hDef, &hDefLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirectEx(leafTbs.data, leafTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                                 NULL, NULL, e0, &e0Len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(memcmp(hDef, e0, sizeof(e0)), 0);
    ASSERT_EQ(HITLS_MTC_EvalInclusionProofEx(e0, 32, sib1, 32, 0, 0, 2, CRYPT_MD_SHA256,
                                             NULL, NULL, sub02, &sub02Len), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_EvalInclusionProofEx(e0, 32, path, 64, 0, 0, 4, CRYPT_MD_SHA256,
                                             NULL, NULL, root04, &rootLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_VerifySubtreeConsistencyEx(0, 2, 4, sib23, 32, sub02, root04, 32, CRYPT_MD_SHA256,
                                                   NULL, NULL), HITLS_PKI_SUCCESS);

    /* Non-NULL attrName MUST fail closed on every Ex API (no silent default fallback!) */
    static const char *const kAttrs[] = { "provider=default", "provider=nonexistent" };
    for (uint32_t i = 0; i < sizeof(kAttrs) / sizeof(kAttrs[0]); i++) {
        outLen = sizeof(outBuf);
        ASSERT_NE(HITLS_MTC_BuildLogEntryEx(leafTbs.data, leafTbs.len, CRYPT_MD_SHA256,
                                            NULL, kAttrs[i], &badEntry, &badEntryLen), HITLS_PKI_SUCCESS);
        ASSERT_TRUE(badEntry == NULL);
        ASSERT_NE(HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, NULL, 0, CRYPT_MD_SHA256,
                                               NULL, kAttrs[i], outBuf, &outLen), HITLS_PKI_SUCCESS);
        outLen = sizeof(outBuf);
        ASSERT_NE(HITLS_MTC_ComputeEntryHashDirectEx(leafTbs.data, leafTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                                     NULL, kAttrs[i], outBuf, &outLen), HITLS_PKI_SUCCESS);
        outLen = sizeof(outBuf);
        ASSERT_EQ(HITLS_MTC_EvalInclusionProofEx(e0, 32, path, 64, 0, 0, 4, CRYPT_MD_SHA256,
                                                 NULL, kAttrs[i], outBuf, &outLen), CRYPT_NOT_SUPPORT);
        /* 0-step inclusion proof and 0-step consistency proof also fail closed */
        outLen = sizeof(outBuf);
        ASSERT_EQ(HITLS_MTC_EvalInclusionProofEx(e0, 32, NULL, 0, 0, 0, 1, CRYPT_MD_SHA256,
                                                 NULL, kAttrs[i], outBuf, &outLen), CRYPT_NOT_SUPPORT);
        ASSERT_EQ(HITLS_MTC_VerifySubtreeConsistencyEx(0, 2, 4, sib23, 32, sub02, root04, 32, CRYPT_MD_SHA256,
                                                       NULL, kAttrs[i]), CRYPT_NOT_SUPPORT);
        ASSERT_EQ(HITLS_MTC_VerifySubtreeConsistencyEx(0, 4, 4, NULL, 0, root04, root04, 32, CRYPT_MD_SHA256,
                                                       NULL, kAttrs[i]), CRYPT_NOT_SUPPORT);
    }
EXIT:
    BSL_SAL_FREE(badEntry);
    BSL_SAL_FREE(entryDer);
    BSL_SAL_FREE(leafSpki);
    DerBufFree(&leafTbs);
    CRYPT_EAL_PkeyFreeCtx(leafKeyRaw);
#else
    MtcObsProvCounters obs = {0};
    CRYPT_EAL_LibCtx *isoLibCtx = NULL, *emptyLibCtx = NULL;
    CRYPT_EAL_PkeyCtx *leafKeyRaw = NULL;
    uint8_t *leafSpki = NULL, *entryDer = NULL;
    uint32_t leafSpkiLen = 0, entryDerLen = 0;
    TestDerBuf leafTbs = {0};
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_CRYPTO_SHA512)
    CRYPT_EAL_PkeyCtx *caKeyRaw = NULL, *witKeyRaw = NULL;
    CRYPT_EAL_PkeyCtx *caPubIso = NULL, *witPubIso = NULL;
    HITLS_X509_Cert *caCertBuf = NULL, *isoLeaf = NULL, *defLeaf = NULL;
    HITLS_MTC_TrustStore *ts = NULL, *tsDup = NULL, *tsBare = NULL, *tsDef = NULL;
    HITLS_X509_StoreCtx *isoStore1 = NULL, *isoStore2 = NULL;
    HITLS_X509_StoreCtx *bareStore1 = NULL, *bareStore2 = NULL;
    HITLS_X509_StoreCtx *badStore1 = NULL, *badStore2 = NULL, *defStore = NULL;
    uint8_t *caSpki = NULL, *caSig = NULL, *witSig = NULL;
    uint32_t caSpkiLen = 0, caSigLen = 0, witSigLen = 0;
    TestDerBuf caCertDer = {0}, leafCertDer = {0};
#ifdef HITLS_BSL_SAL_FILE
    HITLS_X509_Cert *caCertFile = NULL;
    const char *tmpCaPath = "/tmp/openhitls_mtc_c15_ca.der";
    bool wroteTmpFile = false;
#endif
#endif

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);

    /* Create isolated LibCtx containing ONLY the custom observable provider (NO default provider!) */
    isoLibCtx = CRYPT_EAL_LibCtxNew();
    emptyLibCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(isoLibCtx != NULL && emptyLibCtx != NULL);
    BSL_Param regParam[2] = {
        {MTC_OBS_PARAM_COUNTERS, BSL_PARAM_TYPE_CTX_PTR, &obs, 0, 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_ProviderRegister(isoLibCtx, MTC_OBS_PROV_NAME, MtcObsProvInit, regParam, NULL),
              CRYPT_SUCCESS);

    /* Generate keys and build DER fixtures offline using default keys */
    leafKeyRaw = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(leafKeyRaw != NULL && CRYPT_EAL_PkeyGen(leafKeyRaw) == CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(leafKeyRaw, &leafSpki, &leafSpkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x15 };
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_CRYPTO_SHA512)
    caKeyRaw = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    witKeyRaw = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(caKeyRaw != NULL && witKeyRaw != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKeyRaw), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(witKeyRaw), CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(caKeyRaw, &caSpki, &caSpkiLen));

    uint8_t caRawPub[32] = {0}, witRawPub[32] = {0};
    CRYPT_EAL_PkeyPub tmpPub = {0};
    tmpPub.id = CRYPT_PKEY_ED25519;
    tmpPub.key.curve25519Pub.data = caRawPub;
    tmpPub.key.curve25519Pub.len = sizeof(caRawPub);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(caKeyRaw, &tmpPub), CRYPT_SUCCESS);
    tmpPub.key.curve25519Pub.data = witRawPub;
    tmpPub.key.curve25519Pub.len = sizeof(witRawPub);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(witKeyRaw, &tmpPub), CRYPT_SUCCESS);

    static const uint8_t witId[] = { 0x82, 0xDB, 0x4E, 0x75 };
    static const uint8_t ed25519Alg[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };

    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), caSpki, caSpkiLen, ed25519Alg, sizeof(ed25519Alg),
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &caCertDer));
#ifdef HITLS_BSL_SAL_FILE
    FILE *fp = fopen(tmpCaPath, "wb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_EQ(fwrite(caCertDer.data, 1, caCertDer.len, fp), caCertDer.len);
    (void)fclose(fp);
    wroteTmpFile = true;
#endif
#endif

    /* Build MTC leaf with 2-level inclusion proof [0, 4) and CA + external witness signatures */
    uint64_t serial = (UINT64_C(1) << 48) | 0u;
    ASSERT_TRUE(BuildMtcTbsDer(serial, caId, sizeof(caId), leafSpki, leafSpkiLen, NULL, 0, NULL, 0, &leafTbs));

    uint8_t e0[32], sib1[32], sib23[32], path[64], root04[32], sub02[32];
    uint32_t e0Len = sizeof(e0), rootLen = sizeof(root04), sub02Len = sizeof(sub02);
    (void)memset(sib1, 0x11, sizeof(sib1));
    (void)memset(sib23, 0x22, sizeof(sib23));
    (void)memcpy(path, sib1, sizeof(sib1));
    (void)memcpy(path + 32, sib23, sizeof(sib23));
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(leafTbs.data, leafTbs.len, NULL, 0, CRYPT_MD_SHA256, e0, &e0Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(e0, 32, sib1, 32, 0, 0, 2, CRYPT_MD_SHA256, sub02, &sub02Len),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_EvalInclusionProof(e0, 32, path, 64, 0, 0, 4, CRYPT_MD_SHA256, root04, &rootLen),
              HITLS_PKI_SUCCESS);
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_CRYPTO_SHA512)
    uint8_t logId1[32];
    uint32_t logId1Len = sizeof(logId1);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId1, &logId1Len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(SignCosignedSubtree(caKeyRaw, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId1, logId1Len, 0, 4, root04, 32, &caSig, &caSigLen));
    ASSERT_TRUE(SignCosignedSubtree(witKeyRaw, CRYPT_MD_SHA512, witId, sizeof(witId),
                                    logId1, logId1Len, 0, 4, root04, 32, &witSig, &witSigLen));

    HITLS_MTC_CosignerSig sigs[2] = {
        { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, caSig, caSigLen },
        { { (uint8_t *)(uintptr_t)witId, sizeof(witId) }, witSig, witSigLen },
    };
    HITLS_MTC_Proof pr = {
        .start = 0, .end = 4, .inclusionProof = path, .inclusionProofLen = sizeof(path),
        .signatures = sigs, .signatureCount = 2
    };
    uint8_t pBuf[512];
    uint32_t pLen = sizeof(pBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&pr, pBuf, &pLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(leafTbs.data, leafTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                pBuf, pLen, 0, &leafCertDer));
#endif

    /* 1. Direct MTC Ex APIs run exclusively on isolated provider (observing mdFinalOps) */
    uint8_t hEx1[32], hEx2[32], rootEx[32];
    uint32_t hEx1Len = sizeof(hEx1), hEx2Len = sizeof(hEx2), rootExLen = sizeof(rootEx);
    uint32_t prevFinals = obs.mdFinalOps;
    ASSERT_EQ(HITLS_MTC_BuildLogEntryEx(leafTbs.data, leafTbs.len, CRYPT_MD_SHA256,
                                        isoLibCtx, MTC_OBS_PROV_ATTR, &entryDer, &entryDerLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdFinalOps > prevFinals);

    prevFinals = obs.mdFinalOps;
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, NULL, 0, CRYPT_MD_SHA256,
                                           isoLibCtx, MTC_OBS_PROV_ATTR, hEx1, &hEx1Len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdFinalOps > prevFinals);

    prevFinals = obs.mdFinalOps;
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirectEx(leafTbs.data, leafTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                                 isoLibCtx, MTC_OBS_PROV_ATTR, hEx2, &hEx2Len), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdFinalOps > prevFinals);
    ASSERT_EQ(memcmp(hEx1, e0, 32), 0);
    ASSERT_EQ(memcmp(hEx2, e0, 32), 0);

    prevFinals = obs.mdFinalOps;
    ASSERT_EQ(HITLS_MTC_EvalInclusionProofEx(e0, 32, path, 64, 0, 0, 4, CRYPT_MD_SHA256,
                                             isoLibCtx, MTC_OBS_PROV_ATTR, rootEx, &rootExLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdFinalOps >= prevFinals + 2u);
    ASSERT_EQ(memcmp(rootEx, root04, 32), 0);

    prevFinals = obs.mdFinalOps;
    ASSERT_EQ(HITLS_MTC_VerifySubtreeConsistencyEx(0, 2, 4, sib23, 32, sub02, root04, 32, CRYPT_MD_SHA256,
                                                   isoLibCtx, MTC_OBS_PROV_ATTR), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdFinalOps > prevFinals);

    /* 2. Unavailable provider MUST fail on ALL Ex APIs (no fallback to default implementation!) */
    uint8_t *tmpEntry = NULL;
    uint32_t tmpEntryLen = 0;
    hEx1Len = sizeof(hEx1);
    hEx2Len = sizeof(hEx2);
    rootExLen = sizeof(rootEx);
    ASSERT_NE(HITLS_MTC_BuildLogEntryEx(leafTbs.data, leafTbs.len, CRYPT_MD_SHA256,
                                        emptyLibCtx, NULL, &tmpEntry, &tmpEntryLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(tmpEntry == NULL);
    ASSERT_NE(HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, NULL, 0, CRYPT_MD_SHA256,
                                           emptyLibCtx, NULL, hEx1, &hEx1Len), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_ComputeEntryHashDirectEx(leafTbs.data, leafTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                                 emptyLibCtx, NULL, hEx2, &hEx2Len), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_EvalInclusionProofEx(e0, 32, path, 64, 0, 0, 4, CRYPT_MD_SHA256,
                                             emptyLibCtx, NULL, rootEx, &rootExLen), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_VerifySubtreeConsistencyEx(0, 2, 4, sib23, 32, sub02, root04, 32, CRYPT_MD_SHA256,
                                                   emptyLibCtx, NULL), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_BuildLogEntryEx(leafTbs.data, leafTbs.len, CRYPT_MD_SHA256,
                                        isoLibCtx, "provider=nonexistent", &tmpEntry, &tmpEntryLen),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(tmpEntry == NULL);
    ASSERT_NE(HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, NULL, 0, CRYPT_MD_SHA256,
                                           isoLibCtx, "provider=nonexistent", hEx1, &hEx1Len), HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_ComputeEntryHashDirectEx(leafTbs.data, leafTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                                 isoLibCtx, "provider=nonexistent", hEx2, &hEx2Len),
              HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_EvalInclusionProofEx(e0, 32, path, 64, 0, 0, 4, CRYPT_MD_SHA256,
                                             isoLibCtx, "provider=nonexistent", rootEx, &rootExLen),
              HITLS_PKI_SUCCESS);
    ASSERT_NE(HITLS_MTC_VerifySubtreeConsistencyEx(0, 2, 4, sib23, 32, sub02, root04, 32, CRYPT_MD_SHA256,
                                                   isoLibCtx, "provider=nonexistent"), HITLS_PKI_SUCCESS);

#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_CRYPTO_SHA512)
    /* 3. CA via ProviderCertParseBuff & ProviderCertParseFile + external cosigner via ProviderPkeyNewCtx:
     *    both pubkeys keep isolated provider after TrustStoreDup -> SetTrustStore -> StoreCtxDup -> free originals */
    BSL_Buffer caDerBuf = { caCertDer.data, caCertDer.len };
    BSL_Buffer leafDerBuf = { leafCertDer.data, leafCertDer.len };
    ASSERT_EQ(HITLS_X509_ProviderCertParseBuff(isoLibCtx, MTC_OBS_PROV_ATTR, "ASN1", &caDerBuf, &caCertBuf),
              HITLS_PKI_SUCCESS);
#ifdef HITLS_BSL_SAL_FILE
    ASSERT_EQ(HITLS_X509_ProviderCertParseFile(isoLibCtx, MTC_OBS_PROV_ATTR, "ASN1", tmpCaPath, &caCertFile),
              HITLS_PKI_SUCCESS);
#endif
    ASSERT_EQ(HITLS_X509_ProviderCertParseBuff(isoLibCtx, MTC_OBS_PROV_ATTR, "ASN1", &leafDerBuf, &isoLeaf),
              HITLS_PKI_SUCCESS);
#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
#ifdef HITLS_BSL_SAL_FILE
    ASSERT_TRUE(obs.decoderOps >= 3u);
#else
    ASSERT_TRUE(obs.decoderOps >= 2u);
#endif
#endif

    /* Unavailable provider fails cert parse */
    HITLS_X509_Cert *failParseCert = NULL;
    ASSERT_NE(HITLS_X509_ProviderCertParseBuff(emptyLibCtx, NULL, "ASN1", &caDerBuf, &failParseCert),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(failParseCert == NULL);
    ASSERT_NE(HITLS_X509_ProviderCertParseBuff(isoLibCtx, "provider=nonexistent", "ASN1", &caDerBuf, &failParseCert),
              HITLS_PKI_SUCCESS);
    ASSERT_TRUE(failParseCert == NULL);

    witPubIso = CRYPT_EAL_ProviderPkeyNewCtx(isoLibCtx, CRYPT_PKEY_ED25519,
                                             CRYPT_EAL_PKEY_SIGN_OPERATE, MTC_OBS_PROV_ATTR);
    ASSERT_TRUE(witPubIso != NULL);
    BSL_Param witPubParam[2] = {
        {CRYPT_PARAM_CURVE25519_PUBKEY, BSL_PARAM_TYPE_OCTETS, witRawPub, sizeof(witRawPub), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_PkeySetPubEx(witPubIso, witPubParam), CRYPT_SUCCESS);

    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
#ifdef HITLS_BSL_SAL_FILE
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCertFile), HITLS_PKI_SUCCESS);
#endif
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(ts, caCertBuf), HITLS_PKI_SUCCESS); /* idempotent via ObsPkeyCmp */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), witPubIso, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreSetCosignerPolicy(ts, 2, false), HITLS_PKI_SUCCESS);

    uint32_t dupBefore = obs.pkeyDupOps;
    tsDup = HITLS_MTC_TrustStoreDup(ts);
    ASSERT_TRUE(tsDup != NULL);
    ASSERT_TRUE(obs.pkeyDupOps >= dupBefore + 2u);

    isoStore1 = HITLS_X509_ProviderStoreCtxNew(isoLibCtx, MTC_OBS_PROV_ATTR);
    ASSERT_TRUE(isoStore1 != NULL);
    int64_t t = 1798761600;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(isoStore1, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(isoStore1, tsDup), HITLS_PKI_SUCCESS);
    isoStore2 = HITLS_X509_StoreCtxDup(isoStore1);
    ASSERT_TRUE(isoStore2 != NULL);

    /* Free caller TrustStore, dup TrustStore, original StoreCtx, parsed CA certs, and local witness key */
    HITLS_MTC_TrustStoreFree(ts);
    ts = NULL;
    HITLS_MTC_TrustStoreFree(tsDup);
    tsDup = NULL;
    HITLS_X509_StoreCtxFree(isoStore1);
    isoStore1 = NULL;
    HITLS_X509_CertFree(caCertBuf);
    caCertBuf = NULL;
#ifdef HITLS_BSL_SAL_FILE
    HITLS_X509_CertFree(caCertFile);
    caCertFile = NULL;
#endif
    CRYPT_EAL_PkeyFreeCtx(witPubIso);
    witPubIso = NULL;

    /* Reset counters and verify on dup StoreCtx: observe BOTH digest AND pkey verify ops via mtc_obs! */
    obs.mdInitOps = 0;
    obs.mdFinalOps = 0;
    obs.pkeyVerifyOps = 0;
    ASSERT_EQ(VerifySingleMtcCert(isoStore2, isoLeaf), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdInitOps >= 4u);
    ASSERT_TRUE(obs.mdFinalOps >= 4u);
    ASSERT_EQ(obs.pkeyVerifyOps, 2u); /* CA cert pubkey + external cosigner pubkey */

    /* 4. Bare CA pubkey via CRYPT_EAL_ProviderPkeyNewCtx -> TrustStoreAddCa -> StoreCtxDup */
    caPubIso = CRYPT_EAL_ProviderPkeyNewCtx(isoLibCtx, CRYPT_PKEY_ED25519,
                                            CRYPT_EAL_PKEY_SIGN_OPERATE, MTC_OBS_PROV_ATTR);
    ASSERT_TRUE(caPubIso != NULL);
    BSL_Param caPubParam[2] = {
        {CRYPT_PARAM_CURVE25519_PUBKEY, BSL_PARAM_TYPE_OCTETS, caRawPub, sizeof(caRawPub), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_EAL_PkeySetPubEx(caPubIso, caPubParam), CRYPT_SUCCESS);

    tsBare = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(tsBare != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(tsBare, caId, sizeof(caId), CRYPT_MD_SHA256, caPubIso, 0, 0),
              HITLS_PKI_SUCCESS);
    bareStore1 = HITLS_X509_ProviderStoreCtxNew(isoLibCtx, MTC_OBS_PROV_ATTR);
    ASSERT_TRUE(bareStore1 != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(bareStore1, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(bareStore1, tsBare), HITLS_PKI_SUCCESS);
    bareStore2 = HITLS_X509_StoreCtxDup(bareStore1);
    ASSERT_TRUE(bareStore2 != NULL);
    HITLS_X509_StoreCtxFree(bareStore1);
    bareStore1 = NULL;
    CRYPT_EAL_PkeyFreeCtx(caPubIso);
    caPubIso = NULL;

    obs.mdInitOps = 0;
    obs.mdFinalOps = 0;
    obs.pkeyVerifyOps = 0;
    ASSERT_EQ(VerifySingleMtcCert(bareStore2, isoLeaf), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(obs.mdInitOps >= 4u);
    ASSERT_TRUE(obs.mdFinalOps >= 4u);
    ASSERT_EQ(obs.pkeyVerifyOps, 1u);

    /* 5. StoreCtx with unavailable provider MUST fail MTC cert verify (no default fallback) */
    badStore1 = HITLS_X509_ProviderStoreCtxNew(emptyLibCtx, NULL);
    badStore2 = HITLS_X509_ProviderStoreCtxNew(isoLibCtx, "provider=nonexistent");
    ASSERT_TRUE(badStore1 != NULL && badStore2 != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(badStore1, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(badStore2, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(badStore1, tsBare), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(badStore2, tsBare), HITLS_PKI_SUCCESS);
    ASSERT_NE(VerifySingleMtcCert(badStore1, isoLeaf), HITLS_PKI_SUCCESS);
    ASSERT_NE(VerifySingleMtcCert(badStore2, isoLeaf), HITLS_PKI_SUCCESS);

    /* 6. Default-provider regression for TrustStoreLoadCaBuff & TrustStoreLoadCaFile */
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &leafDerBuf, &defLeaf), HITLS_PKI_SUCCESS);
    tsDef = HITLS_MTC_TrustStoreNew();
    defStore = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(tsDef != NULL && defStore != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(defStore, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreLoadCaBuff(tsDef, &caDerBuf, BSL_FORMAT_ASN1), HITLS_PKI_SUCCESS);
#ifdef HITLS_BSL_SAL_FILE
    ASSERT_EQ(HITLS_MTC_TrustStoreLoadCaFile(tsDef, tmpCaPath, BSL_FORMAT_ASN1), HITLS_PKI_SUCCESS);
#endif
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(defStore, tsDef), HITLS_PKI_SUCCESS);
    obs.mdInitOps = 0;
    obs.mdFinalOps = 0;
    obs.pkeyVerifyOps = 0;
    ASSERT_EQ(VerifySingleMtcCert(defStore, defLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(obs.mdInitOps, 0u);
    ASSERT_EQ(obs.pkeyVerifyOps, 0u);
#endif
EXIT:
#if defined(HITLS_PKI_X509_VFY) && defined(HITLS_CRYPTO_SHA512)
#ifdef HITLS_BSL_SAL_FILE
    if (wroteTmpFile) {
        (void)remove(tmpCaPath);
    }
    HITLS_X509_CertFree(caCertFile);
#endif
    HITLS_X509_StoreCtxFree(isoStore1);
    HITLS_X509_StoreCtxFree(isoStore2);
    HITLS_X509_StoreCtxFree(bareStore1);
    HITLS_X509_StoreCtxFree(bareStore2);
    HITLS_X509_StoreCtxFree(badStore1);
    HITLS_X509_StoreCtxFree(badStore2);
    HITLS_X509_StoreCtxFree(defStore);
    HITLS_MTC_TrustStoreFree(ts);
    HITLS_MTC_TrustStoreFree(tsDup);
    HITLS_MTC_TrustStoreFree(tsBare);
    HITLS_MTC_TrustStoreFree(tsDef);
    HITLS_X509_CertFree(caCertBuf);
    HITLS_X509_CertFree(isoLeaf);
    HITLS_X509_CertFree(defLeaf);
    CRYPT_EAL_PkeyFreeCtx(caPubIso);
    CRYPT_EAL_PkeyFreeCtx(witPubIso);
    CRYPT_EAL_PkeyFreeCtx(caKeyRaw);
    CRYPT_EAL_PkeyFreeCtx(witKeyRaw);
    BSL_SAL_FREE(caSig);
    BSL_SAL_FREE(witSig);
    BSL_SAL_FREE(caSpki);
    DerBufFree(&caCertDer);
    DerBufFree(&leafCertDer);
#endif
    CRYPT_EAL_PkeyFreeCtx(leafKeyRaw);
    BSL_SAL_FREE(entryDer);
    BSL_SAL_FREE(leafSpki);
    DerBufFree(&leafTbs);
    CRYPT_EAL_LibCtxFree(isoLibCtx);
    CRYPT_EAL_LibCtxFree(emptyLibCtx);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 20. C07 (T2.2): sigAlgCid == 0 Policy & Verify Consistency Boundaries
 *     (bare RSA, explicit RSA-PSS, XMSSMT, COMPOSITE sign/KEM)
 * ════════════════════════════════════════════════════════════════════ */

/**
 * @test UT_PKI_MTC_COSIGNER_ALG_BOUNDARY_C07_001
 * @precon PKI MTC, X.509 verification, Ed25519 and SHA-256 are enabled.
 * @brief Exercise the available cosigner key types with explicit and implicit signature parameters.
 * @expect Verification follows the configured algorithm policy and rejects unsupported combinations.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_COSIGNER_ALG_BOUNDARY_C07_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_PKI_X509_VFY) || \
    !defined(HITLS_CRYPTO_ED25519) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *leafKey = NULL;
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && \
    defined(HITLS_CRYPTO_SHA384) && defined(HITLS_CRYPTO_SHA1)
    CRYPT_EAL_PkeyCtx *rsaBare = NULL, *rsaPss384 = NULL, *rsaPssWeakMgf = NULL;
    HITLS_X509_Cert *pssOkLeaf = NULL, *pssWeakLeaf = NULL;
    TestDerBuf bareTbs = {0};
#endif
#ifdef HITLS_CRYPTO_XMSSMT
    CRYPT_EAL_PkeyCtx *xmssmtKey = NULL;
    HITLS_X509_Cert *xmssLeaf = NULL, *xmssBadLeaf = NULL;
    uint8_t *xmssSig = NULL, *xmssProofBuf = NULL;
    TestDerBuf xmssTbs = {0}, xmssCertDer = {0}, xmssBadCertDer = {0};
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_SHA512)
    CRYPT_EAL_PkeyCtx *compKey = NULL;
    HITLS_X509_Cert *compLeaf = NULL, *compBadLeaf = NULL;
    uint8_t *compSig = NULL, *compProofBuf = NULL;
    TestDerBuf compTbs = {0}, compCertDer = {0}, compBadCertDer = {0};
#endif
#ifdef HITLS_CRYPTO_COMPOSITE_KEM
    CRYPT_EAL_PkeyCtx *compKemKey = NULL;
#endif
    HITLS_MTC_TrustStore *ts = NULL;
    HITLS_X509_StoreCtx *store = NULL;
    uint8_t *leafSpki = NULL;
    uint32_t leafSpkiLen = 0;
    int32_t bits = 0;

    (void)bits;
    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    leafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(leafKey != NULL && CRYPT_EAL_PkeyGen(leafKey) == CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(leafKey, &leafSpki, &leafSpkiLen));

    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x20 };
    static const uint8_t witId[] = { 0x82, 0xDB, 0x4E, 0x70 };
    uint8_t logId1[32];
    uint32_t logId1Len = sizeof(logId1);
    ASSERT_EQ(HITLS_MTC_BuildLogId(caId, sizeof(caId), 1, logId1, &logId1Len), HITLS_PKI_SUCCESS);

    store = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(store != NULL);
    int64_t t = 1798761600;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &t, sizeof(t)), HITLS_PKI_SUCCESS);

#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && \
    defined(HITLS_CRYPTO_SHA384) && defined(HITLS_CRYPTO_SHA1)
    rsaBare = TestGenRsaKey(2048);
    rsaPss384 = TestGenRsaKey(3072);
    rsaPssWeakMgf = TestGenRsaKey(3072);
    ASSERT_TRUE(rsaBare != NULL && rsaPss384 != NULL && rsaPssWeakMgf != NULL);

    /* 1. Bare unpadded RSA rejected by AddCa, AddCosigner, and direct VerifyCertPlants (never assumes padding) */
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, rsaBare, 0, 0),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), rsaBare, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);

    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 1u, caId, sizeof(caId), leafSpki, leafSpkiLen,
                               NULL, 0, NULL, 0, &bareTbs));
    uint8_t dummySig[256];
    (void)memset(dummySig, 0xAA, sizeof(dummySig));
    HITLS_MTC_CosignerSig bareCSig = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, dummySig, sizeof(dummySig) };
    HITLS_MTC_Proof barePr = { .start = 1, .end = 2, .signatures = &bareCSig, .signatureCount = 1 };
    uint8_t bareProofBuf[512];
    uint32_t bareProofLen = sizeof(bareProofBuf);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&barePr, bareProofBuf, &bareProofLen), HITLS_PKI_SUCCESS);
    HITLS_MTC_Cosigner bareCos = {
        .cosignerId = { (uint8_t *)(uintptr_t)caId, sizeof(caId) },
        .pubKey = rsaBare,
        .sigAlgCid = 0,
        .mdAlg = CRYPT_MD_SHA256
    };
    HITLS_MTC_VerifyParam bareVp = {0};
    bareVp.caId.id = (uint8_t *)(uintptr_t)caId;
    bareVp.caId.idLen = sizeof(caId);
    bareVp.hashAlg = CRYPT_MD_SHA256;
    bareVp.cosigners = &bareCos;
    bareVp.cosignerCount = 1;
    ASSERT_EQ(HITLS_MTC_VerifyCertPlants(BSL_CID_MTC_PROOF, bareTbs.data, bareTbs.len,
                                         bareProofBuf, bareProofLen, &bareVp),
              HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);

    /* 2. Explicit RSA-PSS (SHA-384, MGF1-SHA384, saltLen=0) with sigAlgCid == 0 on SHA-256 log:
     *    passes at 128 bits, rejects conflicting mdAlg, and weak MGF1-SHA1 rejected by secbits at 112 bits */
    ASSERT_TRUE(TestSetRsaPssParam(rsaPss384, CRYPT_MD_SHA384, CRYPT_MD_SHA384, 0));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 2u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, rsaPss384, CRYPT_MD_SHA384, true, NULL, 0, &pssOkLeaf, NULL, NULL));
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, rsaPss384, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), rsaPss384, CRYPT_MD_SHA256),
              HITLS_MTC_ERR_INVALID_PARAM); /* conflicting mdAlg */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), rsaPss384, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, pssOkLeaf), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(TestSetRsaPssParam(rsaPssWeakMgf, CRYPT_MD_SHA256, CRYPT_MD_SHA1, 32));
    ASSERT_TRUE(BuildSignedMtcCert((UINT64_C(1) << 48) | 3u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                   leafKey, rsaPssWeakMgf, CRYPT_MD_SHA256, true, NULL, 0, &pssWeakLeaf, NULL, NULL));
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, rsaPssWeakMgf, 0, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, pssWeakLeaf), HITLS_PKI_SUCCESS);
    bits = 112;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, pssWeakLeaf), HITLS_X509_ERR_VFY_CHECK_SECBITS);
#endif

#ifdef HITLS_CRYPTO_XMSSMT
    /* 3. CRYPT_PKEY_XMSSMT (sigAlgCid == 0): verifies cleanly at secbits=0, rejects tampered sig,
     *    fails closed at secbits=128 since XMSSMT has no GET_SECBITS */
    xmssmtKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_XMSSMT);
    ASSERT_TRUE(xmssmtKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(xmssmtKey, CRYPT_XMSSMT_SHA2_20_4_256), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(xmssmtKey), CRYPT_SUCCESS);

    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 4u, caId, sizeof(caId), leafSpki, leafSpkiLen,
                               NULL, 0, NULL, 0, &xmssTbs));
    uint8_t xmssHash[32];
    uint32_t xmssHashLen = sizeof(xmssHash);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(xmssTbs.data, xmssTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                               xmssHash, &xmssHashLen), HITLS_PKI_SUCCESS);
    uint32_t xmssSigLen = 0;
    ASSERT_TRUE(SignCosignedSubtree(xmssmtKey, (CRYPT_MD_AlgId)BSL_CID_UNKNOWN, caId, sizeof(caId),
                                    logId1, logId1Len, 4, 5, xmssHash, xmssHashLen, &xmssSig, &xmssSigLen));
    HITLS_MTC_CosignerSig xmssCSig = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, xmssSig, xmssSigLen };
    HITLS_MTC_Proof xmssPr = { .start = 4, .end = 5, .signatures = &xmssCSig, .signatureCount = 1 };
    uint32_t xmssProofLen = 0;
    ASSERT_EQ(HITLS_MTC_ProofEncode(&xmssPr, NULL, &xmssProofLen), HITLS_PKI_SUCCESS);
    xmssProofBuf = (uint8_t *)BSL_SAL_Malloc(xmssProofLen);
    ASSERT_TRUE(xmssProofBuf != NULL);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&xmssPr, xmssProofBuf, &xmssProofLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(xmssTbs.data, xmssTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                xmssProofBuf, xmssProofLen, 0, &xmssCertDer));
    xmssProofBuf[xmssProofLen - 1u] ^= 0x01u;
    ASSERT_TRUE(WrapX509CertDer(xmssTbs.data, xmssTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                xmssProofBuf, xmssProofLen, 0, &xmssBadCertDer));
    BSL_Buffer xmssB1 = { xmssCertDer.data, xmssCertDer.len };
    BSL_Buffer xmssB2 = { xmssBadCertDer.data, xmssBadCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &xmssB1, &xmssLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &xmssB2, &xmssBadLeaf), HITLS_PKI_SUCCESS);

    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, xmssmtKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 0;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, xmssLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, xmssBadLeaf), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, xmssLeaf), HITLS_X509_ERR_VFY_CHECK_SECBITS);
#endif

#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_SHA512)
    /* 4. CRYPT_PKEY_COMPOSITE (MLDSA44_ED25519_SHA512, sigAlgCid == 0) on SHA-256 log:
     *    uses composite pre-hash SHA-512, passes at 128 bits, fails at 192 bits, rejects conflicting mdAlg */
    compKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_COMPOSITE);
    ASSERT_TRUE(compKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(compKey, CRYPT_COMPOSITE_MLDSA44_ED25519_SHA512), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(compKey), CRYPT_SUCCESS);

    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 5u, caId, sizeof(caId), leafSpki, leafSpkiLen,
                               NULL, 0, NULL, 0, &compTbs));
    uint8_t compHash[32];
    uint32_t compHashLen = sizeof(compHash);
    ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirect(compTbs.data, compTbs.len, NULL, 0, CRYPT_MD_SHA256,
                                               compHash, &compHashLen), HITLS_PKI_SUCCESS);
    uint32_t compSigLen = 0;
    ASSERT_TRUE(SignCosignedSubtree(compKey, CRYPT_MD_SHA512, caId, sizeof(caId),
                                    logId1, logId1Len, 5, 6, compHash, compHashLen, &compSig, &compSigLen));
    HITLS_MTC_CosignerSig compCSig = { { (uint8_t *)(uintptr_t)caId, sizeof(caId) }, compSig, compSigLen };
    HITLS_MTC_Proof compPr = { .start = 5, .end = 6, .signatures = &compCSig, .signatureCount = 1 };
    uint32_t compProofLen = 0;
    ASSERT_EQ(HITLS_MTC_ProofEncode(&compPr, NULL, &compProofLen), HITLS_PKI_SUCCESS);
    compProofBuf = (uint8_t *)BSL_SAL_Malloc(compProofLen);
    ASSERT_TRUE(compProofBuf != NULL);
    ASSERT_EQ(HITLS_MTC_ProofEncode(&compPr, compProofBuf, &compProofLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(WrapX509CertDer(compTbs.data, compTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                compProofBuf, compProofLen, 0, &compCertDer));
    compProofBuf[compProofLen - 1u] ^= 0x01u;
    ASSERT_TRUE(WrapX509CertDer(compTbs.data, compTbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                                compProofBuf, compProofLen, 0, &compBadCertDer));
    BSL_Buffer compB1 = { compCertDer.data, compCertDer.len };
    BSL_Buffer compB2 = { compBadCertDer.data, compBadCertDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &compB1, &compLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &compB2, &compBadLeaf), HITLS_PKI_SUCCESS);

    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, compKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), compKey, CRYPT_MD_SHA256),
              HITLS_MTC_ERR_INVALID_PARAM); /* conflicting mdAlg vs SHA-512 */
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), compKey, CRYPT_MD_MAX), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_StoreCtxSetTrustStore(store, ts), HITLS_PKI_SUCCESS);
    bits = 128;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, compLeaf), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, compBadLeaf), HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
    bits = 192;
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SECBITS, &bits, sizeof(bits)), HITLS_PKI_SUCCESS);
    ASSERT_EQ(VerifySingleMtcCert(store, compLeaf), HITLS_X509_ERR_VFY_CHECK_SECBITS);
#endif

#ifdef HITLS_CRYPTO_COMPOSITE_KEM
    /* 5. Composite KEM key is NOT a signing key -> rejected by AddCa & AddCosigner */
    compKemKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_COMPOSITE);
    ASSERT_TRUE(compKemKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(compKemKey, CRYPT_COMPOSITE_MLKEM768_X25519_SHA3_256), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(compKemKey), CRYPT_SUCCESS);
    HITLS_MTC_TrustStoreFree(ts);
    ts = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(ts != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(ts, caId, sizeof(caId), CRYPT_MD_SHA256, compKemKey, 0, 0),
              HITLS_MTC_ERR_INVALID_PARAM);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCosigner(ts, witId, sizeof(witId), compKemKey, CRYPT_MD_MAX),
              HITLS_MTC_ERR_INVALID_PARAM);
#endif
EXIT:
    HITLS_X509_StoreCtxFree(store);
    HITLS_MTC_TrustStoreFree(ts);
#if defined(HITLS_CRYPTO_RSA) && defined(HITLS_CRYPTO_RSA_EMSA_PSS) && \
    defined(HITLS_CRYPTO_SHA384) && defined(HITLS_CRYPTO_SHA1)
    HITLS_X509_CertFree(pssOkLeaf);
    HITLS_X509_CertFree(pssWeakLeaf);
    DerBufFree(&bareTbs);
    CRYPT_EAL_PkeyFreeCtx(rsaBare);
    CRYPT_EAL_PkeyFreeCtx(rsaPss384);
    CRYPT_EAL_PkeyFreeCtx(rsaPssWeakMgf);
#endif
#ifdef HITLS_CRYPTO_XMSSMT
    HITLS_X509_CertFree(xmssLeaf);
    HITLS_X509_CertFree(xmssBadLeaf);
    BSL_SAL_FREE(xmssSig);
    BSL_SAL_FREE(xmssProofBuf);
    DerBufFree(&xmssTbs);
    DerBufFree(&xmssCertDer);
    DerBufFree(&xmssBadCertDer);
    CRYPT_EAL_PkeyFreeCtx(xmssmtKey);
#endif
#if defined(HITLS_CRYPTO_COMPOSITE_SIGN) && defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_SHA512)
    HITLS_X509_CertFree(compLeaf);
    HITLS_X509_CertFree(compBadLeaf);
    BSL_SAL_FREE(compSig);
    BSL_SAL_FREE(compProofBuf);
    DerBufFree(&compTbs);
    DerBufFree(&compCertDer);
    DerBufFree(&compBadCertDer);
    CRYPT_EAL_PkeyFreeCtx(compKey);
#endif
#ifdef HITLS_CRYPTO_COMPOSITE_KEM
    CRYPT_EAL_PkeyFreeCtx(compKemKey);
#endif
    BSL_SAL_FREE(leafSpki);
    CRYPT_EAL_PkeyFreeCtx(leafKey);
#endif
}
/* END_CASE */

/* ════════════════════════════════════════════════════════════════════
 * 21. T2.7: Multi-Hash Same-Input Consistency (SHA-256 / SHA-384 / SHA-512)
 * ════════════════════════════════════════════════════════════════════ */

#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && defined(HITLS_CRYPTO_ED25519) && \
    (defined(HITLS_CRYPTO_SHA256) || defined(HITLS_CRYPTO_SHA384) || defined(HITLS_CRYPTO_SHA512))
static bool TestMultiHashMth(CRYPT_MD_AlgId mdAlg, const uint8_t *leafHashes, uint32_t dLen,
                             uint32_t start, uint32_t end, uint8_t *out)
{
    uint32_t len = end - start;
    if (len == 0) {
        uint32_t oLen = dLen;
        return CRYPT_EAL_Md(mdAlg, NULL, 0, out, &oLen) == CRYPT_SUCCESS && oLen == dLen;
    }
    if (len == 1) {
        (void)memcpy(out, leafHashes + start * dLen, dLen);
        return true;
    }
    uint32_t k = (uint32_t)TestLargestPow2LessThan(len);
    uint8_t buf[1 + 2 * CRYPT_MERKLE_MAX_DIGEST_LEN];
    buf[0] = CRYPT_MERKLE_NODE_PREFIX;
    if (!TestMultiHashMth(mdAlg, leafHashes, dLen, start, start + k, buf + 1) ||
        !TestMultiHashMth(mdAlg, leafHashes, dLen, start + k, end, buf + 1 + dLen)) {
        return false;
    }
    uint32_t oLen = dLen;
    return CRYPT_EAL_Md(mdAlg, buf, 1u + 2u * dLen, out, &oLen) == CRYPT_SUCCESS && oLen == dLen;
}

static bool TestMultiHashBuildIncl(CRYPT_MD_AlgId mdAlg, const uint8_t *leafHashes, uint32_t dLen,
                                   uint32_t start, uint32_t end, uint32_t idx,
                                   uint8_t *proofOut, uint32_t *countOut)
{
    uint32_t len = end - start;
    if (len <= 1) {
        *countOut = 0;
        return true;
    }
    uint32_t k = (uint32_t)TestLargestPow2LessThan(len);
    uint32_t subCnt = 0;
    if (idx < start + k) {
        if (!TestMultiHashBuildIncl(mdAlg, leafHashes, dLen, start, start + k, idx, proofOut, &subCnt) ||
            !TestMultiHashMth(mdAlg, leafHashes, dLen, start + k, end, proofOut + subCnt * dLen)) {
            return false;
        }
    } else {
        if (!TestMultiHashBuildIncl(mdAlg, leafHashes, dLen, start + k, end, idx, proofOut, &subCnt) ||
            !TestMultiHashMth(mdAlg, leafHashes, dLen, start, start + k, proofOut + subCnt * dLen)) {
            return false;
        }
    }
    *countOut = subCnt + 1u;
    return true;
}

static bool TestMultiHashBuildConsSub(CRYPT_MD_AlgId mdAlg, const uint8_t *leafHashes, uint32_t dLen,
                                      uint32_t base, uint32_t start, uint32_t end, uint32_t n,
                                      bool omitFirst, uint8_t *proofOut, uint32_t *countOut)
{
    if (start == 0 && end == n) {
        if (omitFirst) {
            *countOut = 0;
            return true;
        }
        if (!TestMultiHashMth(mdAlg, leafHashes, dLen, base, base + n, proofOut)) {
            return false;
        }
        *countOut = 1u;
        return true;
    }
    uint32_t k = (uint32_t)TestLargestPow2LessThan(n);
    uint32_t subCnt = 0;
    if (end <= k) {
        if (!TestMultiHashBuildConsSub(mdAlg, leafHashes, dLen, base, start, end, k,
                                       omitFirst, proofOut, &subCnt) ||
            !TestMultiHashMth(mdAlg, leafHashes, dLen, base + k, base + n, proofOut + subCnt * dLen)) {
            return false;
        }
    } else if (k <= start) {
        if (!TestMultiHashBuildConsSub(mdAlg, leafHashes, dLen, base + k, start - k, end - k, n - k,
                                       omitFirst, proofOut, &subCnt) ||
            !TestMultiHashMth(mdAlg, leafHashes, dLen, base, base + k, proofOut + subCnt * dLen)) {
            return false;
        }
    } else {
        if (!TestMultiHashBuildConsSub(mdAlg, leafHashes, dLen, base + k, 0, end - k, n - k,
                                       false, proofOut, &subCnt) ||
            !TestMultiHashMth(mdAlg, leafHashes, dLen, base, base + k, proofOut + subCnt * dLen)) {
            return false;
        }
    }
    *countOut = subCnt + 1u;
    return true;
}

static bool TestMultiHashBuildCons(CRYPT_MD_AlgId mdAlg, const uint8_t *leafHashes, uint32_t dLen,
                                   uint32_t start, uint32_t end, uint32_t n,
                                   uint8_t *proofOut, uint32_t *countOut)
{
    if (start == end) {
        *countOut = 0;
        return true;
    }
    return TestMultiHashBuildConsSub(mdAlg, leafHashes, dLen, 0, start, end, n, true, proofOut, countOut);
}
#endif

/**
 * @test UT_PKI_MTC_MULTI_HASH_CONSISTENCY_T27_001
 * @precon PKI MTC, Merkle trees, Ed25519 and at least one of SHA-256, SHA-384 or SHA-512 are enabled.
 * @brief Compare log entry hashes and Merkle inclusion and consistency proofs for each enabled digest.
 * @expect The PKI results match the independent reference computations for the same input and digest.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_MULTI_HASH_CONSISTENCY_T27_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_ED25519) || \
    (!defined(HITLS_CRYPTO_SHA256) && !defined(HITLS_CRYPTO_SHA384) && !defined(HITLS_CRYPTO_SHA512))
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *subKey = NULL;
    uint8_t *spki = NULL, *entryDer = NULL, *manualEntry = NULL;
    uint32_t spkiLen = 0, entryDerLen = 0;
    TestDerBuf tbs = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    subKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(subKey != NULL && CRYPT_EAL_PkeyGen(subKey) == CRYPT_SUCCESS);
    ASSERT_TRUE(EncodeKeySpkiDer(subKey, &spki, &spkiLen));
    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x27 };
    ASSERT_TRUE(BuildMtcTbsDer((UINT64_C(1) << 48) | 3u, caId, sizeof(caId), spki, spkiLen,
                               NULL, 0, NULL, 0, &tbs));

    static const struct {
        CRYPT_MD_AlgId mdAlg;
        uint32_t dLen;
    } kHashes[] = {
#ifdef HITLS_CRYPTO_SHA256
        { CRYPT_MD_SHA256, 32u },
#endif
#ifdef HITLS_CRYPTO_SHA384
        { CRYPT_MD_SHA384, 48u },
#endif
#ifdef HITLS_CRYPTO_SHA512
        { CRYPT_MD_SHA512, 64u },
#endif
    };

    for (uint32_t h = 0; h < sizeof(kHashes) / sizeof(kHashes[0]); h++) {
        CRYPT_MD_AlgId mdAlg = kHashes[h].mdAlg;
        uint32_t dLen = kHashes[h].dLen;

        /* 1. BuildLogEntryEx / ComputeEntryHashEx / ComputeEntryHashDirectEx vs manual RFC 6962 H(0x00 || entry) */
        ASSERT_EQ(HITLS_MTC_BuildLogEntryEx(tbs.data, tbs.len, mdAlg, NULL, NULL, &entryDer, &entryDerLen),
                  HITLS_PKI_SUCCESS);
        uint8_t extBytes[] = { 0x00, 0x01, 0x00, 0x02, 0xAB, 0xCD };
        uint8_t h1[CRYPT_MERKLE_MAX_DIGEST_LEN], h2[CRYPT_MERKLE_MAX_DIGEST_LEN], hRef[CRYPT_MERKLE_MAX_DIGEST_LEN];
        uint32_t h1Len = dLen, h2Len = dLen, hRefLen = dLen;
        ASSERT_EQ(HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, extBytes, sizeof(extBytes),
                                               mdAlg, NULL, NULL, h1, &h1Len), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_MTC_ComputeEntryHashDirectEx(tbs.data, tbs.len, extBytes, sizeof(extBytes),
                                                     mdAlg, NULL, NULL, h2, &h2Len), HITLS_PKI_SUCCESS);
        ASSERT_EQ(h1Len, dLen);
        ASSERT_EQ(h2Len, dLen);
        ASSERT_EQ(memcmp(h1, h2, dLen), 0);

        const uint8_t *contentsOctets = NULL;
        uint32_t contentsLen = 0;
        ASSERT_EQ(HITLS_MTC_ParseDerSequence(entryDer, entryDerLen, &contentsOctets, &contentsLen), HITLS_PKI_SUCCESS);
        uint32_t manualLen = 1u + 2u + (uint32_t)sizeof(extBytes) + 2u + contentsLen;
        manualEntry = (uint8_t *)BSL_SAL_Malloc(manualLen);
        ASSERT_TRUE(manualEntry != NULL);
        manualEntry[0] = CRYPT_MERKLE_LEAF_PREFIX;
        BSL_Uint16ToByte((uint16_t)sizeof(extBytes), manualEntry + 1u);
        (void)memcpy(manualEntry + 3u, extBytes, sizeof(extBytes));
        BSL_Uint16ToByte(1u, manualEntry + 3u + sizeof(extBytes)); /* MTC_ENTRY_TYPE_TBS_CERT */
        (void)memcpy(manualEntry + 5u + sizeof(extBytes), contentsOctets, contentsLen);
        ASSERT_EQ(CRYPT_EAL_Md(mdAlg, manualEntry, manualLen, hRef, &hRefLen), CRYPT_SUCCESS);
        ASSERT_EQ(memcmp(h1, hRef, dLen), 0);
        BSL_SAL_FREE(manualEntry);
        BSL_SAL_FREE(entryDer);

        /* 2. Same-input Merkle tree consistency for sizes n = 1..17 (RFC 6962 H(0x00 || leaf), H(0x01 || L || R)) */
        uint8_t leafHashes[17 * CRYPT_MERKLE_MAX_DIGEST_LEN];
        for (uint32_t i = 0; i < 17u; i++) {
            uint8_t rawLeaf[3] = { CRYPT_MERKLE_LEAF_PREFIX, (uint8_t)(h + 1u), (uint8_t)i };
            uint32_t oLen = dLen;
            ASSERT_EQ(CRYPT_EAL_Md(mdAlg, rawLeaf, sizeof(rawLeaf), leafHashes + i * dLen, &oLen), CRYPT_SUCCESS);
        }

        uint8_t proof[16 * CRYPT_MERKLE_MAX_DIGEST_LEN];
        uint8_t rootExp[CRYPT_MERKLE_MAX_DIGEST_LEN];
        uint8_t rootGot[CRYPT_MERKLE_MAX_DIGEST_LEN];
        uint8_t subExp[CRYPT_MERKLE_MAX_DIGEST_LEN];

        for (uint32_t n = 1u; n <= 17u; n++) {
            ASSERT_TRUE(TestMultiHashMth(mdAlg, leafHashes, dLen, 0, n, rootExp));
            for (uint32_t idx = 0; idx < n; idx++) {
                uint32_t pCnt = 0;
                ASSERT_TRUE(TestMultiHashBuildIncl(mdAlg, leafHashes, dLen, 0, n, idx, proof, &pCnt));
                uint32_t gotLen = dLen;
                ASSERT_EQ(HITLS_MTC_EvalInclusionProofEx(leafHashes + idx * dLen, dLen,
                                                         pCnt > 0 ? proof : NULL, pCnt * dLen,
                                                         idx, 0, n, mdAlg, NULL, NULL, rootGot, &gotLen),
                          HITLS_PKI_SUCCESS);
                ASSERT_EQ(gotLen, dLen);
                ASSERT_EQ(memcmp(rootGot, rootExp, dLen), 0);
            }
            for (uint32_t m = 1u; m <= n; m++) {
                if (!HITLS_MTC_IsValidSubtree(0, m)) {
                    continue;
                }
                uint32_t pCnt = 0;
                ASSERT_TRUE(TestMultiHashMth(mdAlg, leafHashes, dLen, 0, m, subExp));
                ASSERT_TRUE(TestMultiHashBuildCons(mdAlg, leafHashes, dLen, 0, m, n, proof, &pCnt));
                ASSERT_EQ(HITLS_MTC_VerifySubtreeConsistencyEx(0, m, n, pCnt > 0 ? proof : NULL, pCnt * dLen,
                                                               subExp, rootExp, dLen, mdAlg, NULL, NULL),
                          HITLS_PKI_SUCCESS);
                subExp[0] ^= 0x01u;
                ASSERT_NE(HITLS_MTC_VerifySubtreeConsistencyEx(0, m, n, pCnt > 0 ? proof : NULL, pCnt * dLen,
                                                               subExp, rootExp, dLen, mdAlg, NULL, NULL),
                          HITLS_PKI_SUCCESS);
            }
        }
    }
EXIT:
    BSL_SAL_FREE(manualEntry);
    BSL_SAL_FREE(entryDer);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs);
    CRYPT_EAL_PkeyFreeCtx(subKey);
#endif
}
/* END_CASE */
#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && defined(HITLS_TLS_MTC) && defined(HITLS_CRYPTO_ECDSA) && \
    defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_SHA256) && defined(HITLS_CRYPTO_SHA512)

#define MTC_WIRE_LEAF_MAX_LEN 4096u

#ifdef HITLS_TLS_FEATURE_INDICATOR
typedef struct {
    bool sawClientHelloTrustAnchors;
    bool sawEeTrustAnchors;
    bool sawCertMsg;
    uint32_t certEntryCount;
    bool certEntry0HasTrustAnchors;
    uint16_t certEntry0TrustAnchorsLen;
    uint8_t leafCertDer[MTC_WIRE_LEAF_MAX_LEN];
    uint32_t leafCertDerLen;
} TlsWireProbe;

static void ProbeClientWireMsgCb(int writePoint, int tlsVersion, int contentType,
                                 const void *buf, uint32_t len, HITLS_Ctx *ctx, void *arg)
{
    (void)tlsVersion;
    (void)ctx;
    TlsWireProbe *probe = (TlsWireProbe *)arg;
    if (probe == NULL || contentType != 22 || buf == NULL || len < 4u) {
        return;
    }
    const uint8_t *p = (const uint8_t *)buf;
    if (writePoint == 1 && p[0] == 1u) { /* Outgoing CLIENT_HELLO */
        uint32_t off = 4u + 2u + 32u;
        if (off >= len) {
            return;
        }
        uint8_t sidLen = p[off++];
        if (off + sidLen + 2u > len) {
            return;
        }
        off += sidLen;
        uint16_t csLen = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
        off += 2u;
        if (off + csLen + 1u > len) {
            return;
        }
        off += csLen;
        uint8_t compLen = p[off++];
        if (off + compLen + 2u > len) {
            return;
        }
        off += compLen;
        uint16_t extTotal = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
        off += 2u;
        uint32_t extEnd = off + extTotal;
        if (extEnd > len) {
            return;
        }
        while (off + 4u <= extEnd) {
            uint16_t eType = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
            uint16_t eLen = (uint16_t)(((uint16_t)p[off + 2u] << 8) | p[off + 3u]);
            off += 4u;
            if (off + eLen > extEnd) {
                return;
            }
            if (eType == HS_EX_TYPE_TRUST_ANCHORS) {
                probe->sawClientHelloTrustAnchors = true;
            }
            off += eLen;
        }
        return;
    }
    if (writePoint == 0 && p[0] == 8u) { /* Incoming ENCRYPTED_EXTENSIONS */
        if (len < 6u) {
            return;
        }
        uint32_t off = 4u;
        uint16_t extTotal = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
        off += 2u;
        uint32_t extEnd = off + extTotal;
        if (extEnd > len) {
            return;
        }
        while (off + 4u <= extEnd) {
            uint16_t eType = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
            uint16_t eLen = (uint16_t)(((uint16_t)p[off + 2u] << 8) | p[off + 3u]);
            off += 4u;
            if (off + eLen > extEnd) {
                return;
            }
            if (eType == HS_EX_TYPE_TRUST_ANCHORS) {
                probe->sawEeTrustAnchors = true;
            }
            off += eLen;
        }
        return;
    }
    if (writePoint == 0 && p[0] == 11u) { /* Incoming CERTIFICATE */
        probe->sawCertMsg = true;
        if (tlsVersion == HITLS_VERSION_TLS13) {
            if (len < 8u) {
                return;
            }
            uint32_t off = 4u;
            uint8_t reqCtxLen = p[off++];
            if (off + reqCtxLen + 3u > len) {
                return;
            }
            off += reqCtxLen;
            uint32_t listLen = BSL_ByteToUint24(p + off);
            off += 3u;
            uint32_t listEnd = off + listLen;
            if (listEnd > len) {
                return;
            }
            uint32_t idx = 0;
            while (off + 3u <= listEnd) {
                uint32_t cLen = BSL_ByteToUint24(p + off);
                off += 3u;
                if (off + cLen + 2u > listEnd) {
                    return;
                }
                if (idx == 0u && cLen > 0u && cLen <= sizeof(probe->leafCertDer)) {
                    (void)memcpy(probe->leafCertDer, p + off, cLen);
                    probe->leafCertDerLen = cLen;
                }
                off += cLen;
                uint16_t extLen = (uint16_t)(((uint16_t)p[off] << 8) | p[off + 1u]);
                off += 2u;
                uint32_t extEnd = off + extLen;
                if (extEnd > listEnd) {
                    return;
                }
                if (idx == 0u) {
                    uint32_t eOff = off;
                    while (eOff + 4u <= extEnd) {
                        uint16_t eType = (uint16_t)(((uint16_t)p[eOff] << 8) | p[eOff + 1u]);
                        uint16_t eLen = (uint16_t)(((uint16_t)p[eOff + 2u] << 8) | p[eOff + 3u]);
                        eOff += 4u;
                        if (eOff + eLen > extEnd) {
                            return;
                        }
                        if (eType == HS_EX_TYPE_TRUST_ANCHORS) {
                            probe->certEntry0HasTrustAnchors = true;
                            probe->certEntry0TrustAnchorsLen = eLen;
                        }
                        eOff += eLen;
                    }
                }
                off = extEnd;
                idx++;
            }
            probe->certEntryCount = idx;
        } else {
            if (len < 7u) {
                return;
            }
            uint32_t off = 4u;
            uint32_t listLen = BSL_ByteToUint24(p + off);
            off += 3u;
            uint32_t listEnd = off + listLen;
            if (listEnd > len) {
                return;
            }
            uint32_t idx = 0;
            while (off + 3u <= listEnd) {
                uint32_t cLen = BSL_ByteToUint24(p + off);
                off += 3u;
                if (off + cLen > listEnd) {
                    return;
                }
                if (idx == 0u && cLen > 0u && cLen <= sizeof(probe->leafCertDer)) {
                    (void)memcpy(probe->leafCertDer, p + off, cLen);
                    probe->leafCertDerLen = cLen;
                }
                off += cLen;
                idx++;
            }
            probe->certEntryCount = idx;
        }
    }
}
#endif /* HITLS_TLS_FEATURE_INDICATOR */

typedef struct {
    int32_t clientRet;
    int32_t serverRet;
    int32_t serverPreInfoRet;
    int32_t clientPreInfoRet;
    int32_t clientVerifyResultApiRet;
    HITLS_ERROR clientVerifyResult;
    bool serverPreUseMtc;
    bool serverPreUseLandmark;
    bool clientPreUseMtc;
    bool clientPreUseLandmark;
    bool serverUseMtc;
    bool serverUseLandmark;
    bool clientUseMtc;
    bool clientUseLandmark;
    uint16_t serverSignScheme;
    uint16_t negotiatedVersion;
    uint32_t clientPeerChainCount;
    uint32_t clientVerifiedChainCount;
    uint8_t peerLeafDer[MTC_WIRE_LEAF_MAX_LEN];
    uint32_t peerLeafDerLen;
    uint8_t verifiedLeafDer[MTC_WIRE_LEAF_MAX_LEN];
    uint32_t verifiedLeafDerLen;
    uint8_t clientEeIds[128];
    uint32_t clientEeIdsLen;
    bool clientHasEeIds;
    uint8_t serverPeerIds[128];
    uint32_t serverPeerIdsLen;
    bool serverSawHrr;
#ifdef HITLS_TLS_FEATURE_INDICATOR
    TlsWireProbe probe;
#endif
} LocalTlsResult;

static bool CheckLocalTlsWireLeafDer(const LocalTlsResult *res, const TestDerBuf *expected)
{
    if (res == NULL || expected == NULL || expected->data == NULL || expected->len == 0u) {
        return false;
    }
#ifdef HITLS_TLS_FEATURE_INDICATOR
    if (res->probe.leafCertDerLen != expected->len ||
        memcmp(res->probe.leafCertDer, expected->data, expected->len) != 0) {
        return false;
    }
    return true;
#else
    return false;
#endif
}

static bool CheckLocalTlsLeafDer(const LocalTlsResult *res, const TestDerBuf *expected)
{
    if (res == NULL || expected == NULL || expected->data == NULL || expected->len == 0u) {
        return false;
    }
#ifdef HITLS_TLS_FEATURE_INDICATOR
    if (!CheckLocalTlsWireLeafDer(res, expected)) {
        return false;
    }
#endif
    if (res->peerLeafDerLen != expected->len || memcmp(res->peerLeafDer, expected->data, expected->len) != 0) {
        return false;
    }
    if (res->verifiedLeafDerLen > 0u && (res->verifiedLeafDerLen != expected->len ||
                                         memcmp(res->verifiedLeafDer, expected->data, expected->len) != 0)) {
        return false;
    }
    return true;
}

static bool CheckLocalTlsStrictLeafDer(const LocalTlsResult *res, const TestDerBuf *expected)
{
    if (!CheckLocalTlsWireLeafDer(res, expected)) {
        return false;
    }
    if (res->peerLeafDerLen != expected->len || memcmp(res->peerLeafDer, expected->data, expected->len) != 0) {
        return false;
    }
    if (res->verifiedLeafDerLen != expected->len || memcmp(res->verifiedLeafDer, expected->data, expected->len) != 0) {
        return false;
    }
    return true;
}

static CRYPT_EAL_PkeyCtx *TestGenEcKeyForTls(CRYPT_PKEY_ParaId curveId)
{
    CRYPT_EAL_PkeyCtx *key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    if (key == NULL) {
        return NULL;
    }
    if (CRYPT_EAL_PkeySetParaById(key, curveId) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyGen(key) != CRYPT_SUCCESS) {
        CRYPT_EAL_PkeyFreeCtx(key);
        return NULL;
    }
    return key;
}

static bool BuildSelfSignedCertEx(const CRYPT_EAL_PkeyCtx *key, CRYPT_MD_AlgId mdAlg,
                                  const uint8_t *sigAlgDer, uint32_t sigAlgDerLen,
                                  uint64_t serial, TestDerBuf *outCert)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t dnDer[] = {
        0x30, 0x1C, 0x31, 0x1A, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0C, 0x11, 'm', 't', 'c', '-', 'x', '5', '0', '9', '-', 'f', 'a', 'l', 'l', 'b', 'a', 'c', 'k'
    };
    static const uint8_t wideValidity[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
        0x17, 0x0D, '4', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'
    };
    static const uint8_t extsDer[] = {
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x02, 0x84
    };

    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    uint32_t sigCap = CRYPT_EAL_PkeyGetSignLen(key);
    uint8_t *sig = (sigCap > 0u) ? (uint8_t *)BSL_SAL_Malloc(sigCap) : NULL;
    uint32_t sigLen = sigCap;
    TestDerBuf body = {0}, extSeq = {0}, tbs = {0};

    bool ok = (sig != NULL) &&
              EncodeKeySpkiDer(key, &spki, &spkiLen) &&
              DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
              DerAppendU64Int(&body, serial) &&
              DerAppendRaw(&body, sigAlgDer, sigAlgDerLen) &&
              DerAppendRaw(&body, dnDer, sizeof(dnDer)) &&
              DerAppendRaw(&body, wideValidity, sizeof(wideValidity)) &&
              DerAppendRaw(&body, dnDer, sizeof(dnDer)) &&
              DerAppendRaw(&body, spki, spkiLen) &&
              DerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           extsDer, sizeof(extsDer)) &&
              DerAppendTlv(&body, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u,
                           extSeq.data, extSeq.len) &&
              DerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                           body.data, body.len) &&
              CRYPT_EAL_PkeySign(key, mdAlg, tbs.data, tbs.len, sig, &sigLen) == CRYPT_SUCCESS &&
              WrapX509CertDer(tbs.data, tbs.len, sigAlgDer, sigAlgDerLen, sig, sigLen, 0, outCert);
    BSL_SAL_FREE(sig);
    BSL_SAL_FREE(spki);
    DerBufFree(&body);
    DerBufFree(&extSeq);
    DerBufFree(&tbs);
    return ok;
}

static bool BuildMtcLeafCert(const CRYPT_EAL_PkeyCtx *subKey, uint64_t serial,
                             const uint8_t *caId, uint32_t caIdLen,
                             CRYPT_MD_AlgId logHashAlg, bool isLandmark,
                             const CRYPT_EAL_PkeyCtx *caKey, CRYPT_MD_AlgId caSignMd,
                             TestDerBuf *outCertDer, HITLS_X509_Cert **outCert,
                             uint8_t *outEntryHash, uint32_t *outEntryHashLen)
{
    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    uint8_t *caSig = NULL;
    uint32_t caSigLen = 0;
    TestDerBuf tbs = {0};
    uint8_t entryHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t entryHashLen = sizeof(entryHash);
    uint8_t proofBuf[512];
    uint32_t proofLen = sizeof(proofBuf);
    uint8_t logId[32];
    uint32_t logIdLen = sizeof(logId);
    uint64_t idx = serial & UINT64_C(0xFFFFFFFFFFFF);
    uint16_t logNum = (uint16_t)(serial >> 48);
    bool ok = false;

    if (!EncodeKeySpkiDer(subKey, &spki, &spkiLen) ||
        !BuildMtcTbsDer(serial, caId, caIdLen, spki, spkiLen, NULL, 0, NULL, 0, &tbs) ||
        HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, NULL, 0, logHashAlg,
                                         entryHash, &entryHashLen) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }

    if (isLandmark) {
        HITLS_MTC_Proof lmPr = { .start = idx, .end = idx + 1u };
        if (HITLS_MTC_ProofEncode(&lmPr, proofBuf, &proofLen) != HITLS_PKI_SUCCESS) {
            goto EXIT;
        }
    } else {
        if (HITLS_MTC_BuildLogId(caId, caIdLen, logNum, logId, &logIdLen) != HITLS_PKI_SUCCESS ||
            !SignCosignedSubtree(caKey, caSignMd, caId, caIdLen, logId, logIdLen,
                                 idx, idx + 1u, entryHash, entryHashLen, &caSig, &caSigLen)) {
            goto EXIT;
        }
        HITLS_MTC_CosignerSig cs = { { (uint8_t *)(uintptr_t)caId, caIdLen }, caSig, caSigLen };
        HITLS_MTC_Proof saPr = { .start = idx, .end = idx + 1u, .signatures = &cs, .signatureCount = 1u };
        if (HITLS_MTC_ProofEncode(&saPr, proofBuf, &proofLen) != HITLS_PKI_SUCCESS) {
            goto EXIT;
        }
    }

    if (!WrapX509CertDer(tbs.data, tbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer),
                         proofBuf, proofLen, 0, outCertDer)) {
        goto EXIT;
    }
    BSL_Buffer buf = { outCertDer->data, outCertDer->len };
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &buf, outCert) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }
    if (outEntryHash != NULL && outEntryHashLen != NULL) {
        if (*outEntryHashLen < entryHashLen) {
            goto EXIT;
        }
        (void)memcpy(outEntryHash, entryHash, entryHashLen);
        *outEntryHashLen = entryHashLen;
    }
    ok = true;
EXIT:
    BSL_SAL_FREE(caSig);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs);
    return ok;
}

static int32_t RunLocalTlsPairEx(HITLS_Config *sCfg, HITLS_Config *cCfg, LocalTlsResult *res,
    bool mutateOnHrr, const uint8_t *ch2Ids, uint32_t ch2IdsLen)
{
    int fds[2] = {-1, -1};
    HITLS_Ctx *server = NULL;
    HITLS_Ctx *client = NULL;
    BSL_UIO *sUio = NULL;
    BSL_UIO *cUio = NULL;
    int32_t ret = -1;
    bool mutatedAfterHrr = false;

    (void)memset(res, 0, sizeof(*res));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    (void)fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) | O_NONBLOCK);
    (void)fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL, 0) | O_NONBLOCK);

#ifdef HITLS_TLS_FEATURE_INDICATOR
    if (HITLS_CFG_SetMsgCb(cCfg, ProbeClientWireMsgCb) != HITLS_SUCCESS ||
        HITLS_CFG_SetMsgCbArg(cCfg, &res->probe) != HITLS_SUCCESS) {
        goto EXIT;
    }
#endif

    server = HITLS_New(sCfg);
    client = HITLS_New(cCfg);
    sUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    cUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (server == NULL || client == NULL || sUio == NULL || cUio == NULL) {
        goto EXIT;
    }
    (void)BSL_UIO_Ctrl(sUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[0]), &fds[0]);
    (void)BSL_UIO_Ctrl(cUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[1]), &fds[1]);
    if (HITLS_SetUio(server, sUio) != HITLS_SUCCESS || HITLS_SetUio(client, cUio) != HITLS_SUCCESS) {
        goto EXIT;
    }

    HITLS_CERT_Store *activeStore = HITLS_GetVerifyStore(client);
    if (activeStore == NULL) {
        activeStore = HITLS_GetCertStore(client);
    }
    if (activeStore != NULL) {
        int32_t keepChain = 1;
        if (HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)activeStore, HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN,
                                    &keepChain, (uint32_t)sizeof(keepChain)) != HITLS_PKI_SUCCESS) {
            goto EXIT;
        }
    }

    res->serverPreUseMtc = true;
    res->serverPreUseLandmark = true;
    res->clientPreUseMtc = true;
    res->clientPreUseLandmark = true;
    res->serverPreInfoRet = HITLS_GetMtcNegotiatedInfo(server, &res->serverPreUseMtc, &res->serverPreUseLandmark);
    res->clientPreInfoRet = HITLS_GetMtcNegotiatedInfo(client, &res->clientPreUseMtc, &res->clientPreUseLandmark);

    int32_t cRet = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    int32_t sRet = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    for (uint32_t step = 0; step < 64u && (cRet != HITLS_SUCCESS || sRet != HITLS_SUCCESS); step++) {
        if (cRet != HITLS_SUCCESS) {
            cRet = HITLS_Connect(client);
            if (cRet != HITLS_SUCCESS && cRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY &&
                cRet != HITLS_REC_NORMAL_IO_BUSY) {
                res->clientRet = cRet;
                break;
            }
        }
        if (sRet != HITLS_SUCCESS) {
            sRet = HITLS_Accept(server);
            if (server->hsCtx != NULL && server->hsCtx->haveHrr) {
                res->serverSawHrr = true;
                if (mutateOnHrr && !mutatedAfterHrr) {
                    mutatedAfterHrr = true;
                    if (HITLS_SetRequestedTrustAnchorIds(client, ch2Ids, ch2IdsLen) != HITLS_SUCCESS) {
                        res->clientRet = HITLS_INVALID_INPUT;
                        break;
                    }
                }
            }
            if (sRet != HITLS_SUCCESS && sRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY &&
                sRet != HITLS_REC_NORMAL_IO_BUSY) {
                res->serverRet = sRet;
                (void)HITLS_Connect(client);
                break;
            }
        }
    }
    if (res->clientRet == HITLS_SUCCESS && cRet != HITLS_SUCCESS) {
        res->clientRet = cRet;
    }
    if (res->serverRet == HITLS_SUCCESS && sRet != HITLS_SUCCESS) {
        res->serverRet = sRet;
    }
    res->clientVerifyResult = HITLS_INTERNAL_EXCEPTION;
    res->clientVerifyResultApiRet = HITLS_GetVerifyResult(client, &res->clientVerifyResult);

    if (cRet == HITLS_SUCCESS && sRet == HITLS_SUCCESS) {
        const uint8_t *eeIds = NULL;
        uint32_t eeIdsLen = 0;
        const uint8_t *sPeerIds = NULL;
        uint32_t sPeerIdsLen = 0;
        ret = HITLS_SUCCESS;
        if (HITLS_GetMtcNegotiatedInfo(server, &res->serverUseMtc, &res->serverUseLandmark) != HITLS_SUCCESS ||
            HITLS_GetMtcNegotiatedInfo(client, &res->clientUseMtc, &res->clientUseLandmark) != HITLS_SUCCESS ||
            HITLS_GetPeerTrustAnchorIds(client, &eeIds, &eeIdsLen) != HITLS_SUCCESS ||
            HITLS_GetPeerTrustAnchorIds(server, &sPeerIds, &sPeerIdsLen) != HITLS_SUCCESS) {
            ret = -1;
            goto EXIT;
        }
        res->serverSignScheme = server->negotiatedInfo.signScheme;
        res->negotiatedVersion = client->negotiatedInfo.version;
        HITLS_CERT_Chain *peerChain = HITLS_GetPeerCertChain(client);
        res->clientPeerChainCount = (peerChain != NULL) ? (uint32_t)BSL_LIST_COUNT(peerChain) : 0u;
        if (activeStore != NULL) {
            HITLS_X509_List *vfyChain = NULL;
            if (HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)activeStore, HITLS_X509_STORECTX_GET_CERT_CHAIN,
                                        &vfyChain, (uint32_t)sizeof(vfyChain)) == HITLS_PKI_SUCCESS &&
                vfyChain != NULL) {
                res->clientVerifiedChainCount = (uint32_t)BSL_LIST_COUNT(vfyChain);
                HITLS_X509_Cert *vfyLeaf = (HITLS_X509_Cert *)BSL_LIST_FirstNodeData(vfyChain);
                if (vfyLeaf != NULL) {
                    BSL_Buffer vLeafDer = {0};
                    if (HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, vfyLeaf, &vLeafDer) == HITLS_PKI_SUCCESS) {
                        if (vLeafDer.data != NULL && vLeafDer.dataLen > 0u &&
                            vLeafDer.dataLen <= sizeof(res->verifiedLeafDer)) {
                            (void)memcpy(res->verifiedLeafDer, vLeafDer.data, vLeafDer.dataLen);
                            res->verifiedLeafDerLen = vLeafDer.dataLen;
                        }
                        BSL_SAL_FREE(vLeafDer.data);
                    }
                }
            }
        }
        HITLS_CERT_X509 *peerLeaf = HITLS_GetPeerCertificate(client);
        if (peerLeaf != NULL) {
            BSL_Buffer leafDer = {0};
            if (HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, (HITLS_X509_Cert *)peerLeaf, &leafDer) == HITLS_PKI_SUCCESS) {
                if (leafDer.data != NULL && leafDer.dataLen > 0u && leafDer.dataLen <= sizeof(res->peerLeafDer)) {
                    (void)memcpy(res->peerLeafDer, leafDer.data, leafDer.dataLen);
                    res->peerLeafDerLen = leafDer.dataLen;
                }
                BSL_SAL_FREE(leafDer.data);
            }
            HITLS_X509_CertFree((HITLS_X509_Cert *)peerLeaf);
        }
        res->clientHasEeIds = (eeIds != NULL && eeIdsLen > 0u);
        res->clientEeIdsLen = eeIdsLen;
        if (eeIds != NULL && eeIdsLen > 0u && eeIdsLen <= sizeof(res->clientEeIds)) {
            (void)memcpy(res->clientEeIds, eeIds, eeIdsLen);
        }
        res->serverPeerIdsLen = sPeerIdsLen;
        if (sPeerIds != NULL && sPeerIdsLen > 0u && sPeerIdsLen <= sizeof(res->serverPeerIds)) {
            (void)memcpy(res->serverPeerIds, sPeerIds, sPeerIdsLen);
        }
    } else {
        ret = (res->serverRet != HITLS_SUCCESS) ? res->serverRet :
              ((res->clientRet != HITLS_SUCCESS) ? res->clientRet : -1);
    }

EXIT:
    BSL_UIO_Free(sUio);
    BSL_UIO_Free(cUio);
    HITLS_Free(client);
    HITLS_Free(server);
    if (fds[0] >= 0) {
        (void)close(fds[0]);
    }
    if (fds[1] >= 0) {
        (void)close(fds[1]);
    }
    return ret;
}

static int32_t RunLocalTlsPair(HITLS_Config *sCfg, HITLS_Config *cCfg, LocalTlsResult *res)
{
    return RunLocalTlsPairEx(sCfg, cCfg, res, false, NULL, 0);
}

static bool CheckServerCertSelectionOuterMark(HITLS_Config *sCfg, HITLS_Config *cCfg,
    bool expectUseMtc, bool expectUseLandmark, uint16_t expectSignScheme)
{
    int fds[2] = {-1, -1};
    HITLS_Ctx *server = NULL;
    HITLS_Ctx *client = NULL;
    BSL_UIO *sUio = NULL;
    BSL_UIO *cUio = NULL;
    bool ok = false;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return false;
    }
    (void)fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) | O_NONBLOCK);
    (void)fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL, 0) | O_NONBLOCK);

    server = HITLS_New(sCfg);
    client = HITLS_New(cCfg);
    sUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    cUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (server == NULL || client == NULL || sUio == NULL || cUio == NULL) {
        goto EXIT;
    }
#ifdef HITLS_TLS_FEATURE_INDICATOR
    (void)HITLS_SetMsgCb(client, NULL);
    (void)HITLS_SetMsgCbArg(client, NULL);
#endif
    (void)BSL_UIO_Ctrl(sUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[0]), &fds[0]);
    (void)BSL_UIO_Ctrl(cUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[1]), &fds[1]);
    if (HITLS_SetUio(server, sUio) != HITLS_SUCCESS || HITLS_SetUio(client, cUio) != HITLS_SUCCESS) {
        goto EXIT;
    }

    /* Advance server past HS_Init (where UIO_Init -> BSL_UIO_Append uses BSL_ERR_SET_MARK/POP_TO_MARK)
     * so we isolate ClientHello receipt + HS_SelectCertByInfo -> ProbeUsableMtcSlots -> SelectMtcCert
     * -> ServerFlight under caller's outer error mark. */
    int32_t preRet = HITLS_Accept(server);
    if (preRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY && preRet != HITLS_REC_NORMAL_IO_BUSY) {
        goto EXIT;
    }
    if (server->hsCtx == NULL || server->hsCtx->state != TRY_RECV_CLIENT_HELLO) {
        goto EXIT;
    }

    int32_t cStepRet = HITLS_Connect(client);
    if (cStepRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY && cStepRet != HITLS_REC_NORMAL_IO_BUSY) {
        goto EXIT;
    }

    BSL_ERR_ClearError();
    BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
    if (BSL_ERR_SetMark() != BSL_SUCCESS) {
        goto EXIT;
    }
    int32_t sStepRet = HITLS_Accept(server);
    if (sStepRet != HITLS_SUCCESS && sStepRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY &&
        sStepRet != HITLS_REC_NORMAL_IO_BUSY) {
        goto EXIT;
    }
    if (server->negotiatedInfo.useMtc != expectUseMtc ||
        server->negotiatedInfo.useLandmark != expectUseLandmark ||
        server->negotiatedInfo.signScheme != expectSignScheme ||
        server->hsCtx == NULL || server->hsCtx->state == TRY_RECV_CLIENT_HELLO) {
        goto EXIT;
    }
    if (BSL_ERR_PeekLastError() != HITLS_INVALID_INPUT) {
        goto EXIT;
    }
    BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_SELECT_CERTIFICATE);
    if (BSL_ERR_PopToMark() != BSL_SUCCESS ||
        BSL_ERR_GetLastError() != HITLS_INVALID_INPUT ||
        BSL_ERR_PeekLastError() != BSL_SUCCESS) {
        goto EXIT;
    }
    ok = true;

EXIT:
    BSL_UIO_Free(sUio);
    BSL_UIO_Free(cUio);
    HITLS_Free(client);
    HITLS_Free(server);
    if (fds[0] >= 0) {
        (void)close(fds[0]);
    }
    if (fds[1] >= 0) {
        (void)close(fds[1]);
    }
    return ok;
}

static bool CheckSelectCertByInfoOuterMark(HITLS_Config *sCfg,
    const uint8_t *peerAnchorIds, uint32_t peerAnchorIdsLen,
    uint16_t *sigAlgs, uint32_t sigAlgsSize,
    bool expectUseMtc, bool expectUseLandmark,
    uint32_t expectCertKeyType, uint16_t expectSignScheme)
{
    HITLS_Ctx *server = HITLS_New(sCfg);
    HS_Ctx dummyHs = {0};
    bool ok = false;
    if (server == NULL) {
        return false;
    }
    server->isClient = false;
    server->negotiatedInfo.version = HITLS_VERSION_TLS13;
    server->negotiatedInfo.peerTrustAnchors = true;
    if (peerAnchorIds != NULL && peerAnchorIdsLen > 0u) {
        server->negotiatedInfo.peerTrustAnchorIds = (uint8_t *)BSL_SAL_Dump(peerAnchorIds, peerAnchorIdsLen);
        if (server->negotiatedInfo.peerTrustAnchorIds == NULL) {
            goto EXIT;
        }
        server->negotiatedInfo.peerTrustAnchorIdsLen = peerAnchorIdsLen;
    }
    server->hsCtx = &dummyHs;

    CERT_ExpectInfo expectInfo = {0};
    expectInfo.certType = CERT_TYPE_UNKNOWN;
    expectInfo.signSchemeList = sigAlgs;
    expectInfo.signSchemeNum = sigAlgsSize;

    BSL_ERR_ClearError();
    BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
    if (BSL_ERR_SetMark() != BSL_SUCCESS) {
        goto EXIT;
    }
    if (HS_SelectCertByInfo(server, &expectInfo) != HITLS_SUCCESS) {
        goto EXIT;
    }
    if (server->negotiatedInfo.useMtc != expectUseMtc ||
        server->negotiatedInfo.useLandmark != expectUseLandmark ||
        dummyHs.mtcTrustAnchorMatched != expectUseMtc ||
        (!expectUseMtc && dummyHs.mtcUsableSlotMask != 0u) ||
        server->config.tlsConfig.certMgrCtx == NULL ||
        server->config.tlsConfig.certMgrCtx->currentCertKeyType != expectCertKeyType ||
        server->negotiatedInfo.signScheme != expectSignScheme) {
        goto EXIT;
    }
    if (BSL_ERR_PeekLastError() != HITLS_INVALID_INPUT) {
        goto EXIT;
    }
    BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_SELECT_CERTIFICATE);
    if (BSL_ERR_PopToMark() != BSL_SUCCESS ||
        BSL_ERR_GetLastError() != HITLS_INVALID_INPUT ||
        BSL_ERR_PeekLastError() != BSL_SUCCESS) {
        goto EXIT;
    }
    ok = true;

EXIT:
    server->hsCtx = NULL;
    HITLS_Free(server);
    return ok;
}
#endif

/**
 * @test UT_PKI_MTC_TLS_SELECTION_AND_MATCH_T31_001
 * @brief Verify Phase 3 T3.1 (C03, D5, C11): MTC certificate selection priority, actual match marker,
 *        regular-slot MTC exclusion, standalone issuer-derived CA ID fallback vs landmark missing-props rejection,
 *        and send/receive leaf-only MTC chain handling.
 * @precon HITLS_PKI_MTC, HITLS_CRYPTO_MERKLE, HITLS_TLS_MTC, ECDSA, Ed25519, SHA-256/384/512 enabled.
 * @expect
 *    1. Landmark > standalone > X.509 priority; empty trust_anchors on CertificateEntry[0] emitted only on real match.
 *    2. Regular-slot MTC (via SetCertificate) is never selected as X.509 or MTC; regular-slot-only server fails cert selection.
 *    3. Standalone without properties matches issuer CA ID; landmark without properties fails with HITLS_MTC_ERR_PROPS_ABSENT
 *       and preserves the previously installed landmark slot.
 *    4. MTC sends leaf-only even with extraChain/chainStore/needCheckChainSigAlg; receive-side SAL_CERT_ParseCertChain
 *       ignores extra unverified certs appended after an MTC leaf.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TLS_SELECTION_AND_MATCH_T31_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_TLS_MTC) || \
    !defined(HITLS_CRYPTO_ECDSA) || !defined(HITLS_CRYPTO_ED25519) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA384) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    static const uint8_t ecdsaSha256Alg[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    static const uint8_t saPat[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x00, 0x80, 0x00, 0x80
    };
    static const uint8_t lmPat[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x01, 0x01, 0x2A, 0x80
    };
    static const uint8_t reqCaOnly[] = { 6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    static const uint8_t reqLmGrp[] = { 9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A };
    static const uint8_t reqCaThenLm[] = {
        6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03,
        9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A
    };
    static const uint8_t reqMiss[] = { 3, 0x09, 0x09, 0x09 };
    static const uint8_t emptyMarker = 0;

    CRYPT_EAL_PkeyCtx *edX509Key = NULL, *p256Key = NULL, *extraKey = NULL, *caKey = NULL, *mtcKey = NULL;
    HITLS_X509_Cert *edX509Cert = NULL, *p256Cert = NULL, *extraCert = NULL, *saCert = NULL, *lmCert = NULL;
    HITLS_X509_StoreCtx *chainStore = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    HITLS_Config *sCfg = NULL, *cCfg = NULL;
    HITLS_Ctx *parseCtx = NULL;
    CERT_Pair *parsedPair = NULL;
    TestDerBuf edX509Der = {0}, p256Der = {0}, extraDer = {0}, saDer = {0}, lmDer = {0};
    TestDerBuf saProps = {0}, lmProps = {0};
    uint8_t lmAnchorId[32], lmHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t lmAnchorIdLen = sizeof(lmAnchorId), lmHashLen = sizeof(lmHash);
    LocalTlsResult res = {0};
    char tmpSaPath[] = "/tmp/openhitls_mtc_t31_reg_XXXXXX";
    int tmpSaFd = -1;
    bool createdTmpSaFile = false;

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();

    edX509Key = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    mtcKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    p256Key = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    extraKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    ASSERT_TRUE(edX509Key != NULL && caKey != NULL && mtcKey != NULL && p256Key != NULL && extraKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(edX509Key), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(mtcKey), CRYPT_SUCCESS);

    ASSERT_TRUE(BuildSelfSignedEd25519Cert(edX509Key, &edX509Der));
    ASSERT_TRUE(BuildSelfSignedCertEx(p256Key, CRYPT_MD_SHA256, ecdsaSha256Alg, sizeof(ecdsaSha256Alg), 11u, &p256Der));
    ASSERT_TRUE(BuildSelfSignedCertEx(extraKey, CRYPT_MD_SHA256, ecdsaSha256Alg, sizeof(ecdsaSha256Alg), 12u, &extraDer));
    BSL_Buffer edX509Buf = { edX509Der.data, edX509Der.len };
    BSL_Buffer p256Buf = { p256Der.data, p256Der.len };
    BSL_Buffer extraBuf = { extraDer.data, extraDer.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &edX509Buf, &edX509Cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &p256Buf, &p256Cert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &extraBuf, &extraCert), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(BuildMtcLeafCert(mtcKey, (UINT64_C(1) << 48) | 1u, caId, sizeof(caId),
                                 CRYPT_MD_SHA256, false, caKey, CRYPT_MD_SHA512,
                                 &saDer, &saCert, NULL, NULL));
    ASSERT_TRUE(BuildMtcLeafCert(mtcKey, (UINT64_C(1) << 48) | 2u, caId, sizeof(caId),
                                 CRYPT_MD_SHA256, true, NULL, CRYPT_MD_SHA512,
                                 &lmDer, &lmCert, lmHash, &lmHashLen));
    ASSERT_EQ(HITLS_MTC_BuildLandmarkId(caId, sizeof(caId), 1u, 42u, lmAnchorId, &lmAnchorIdLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildCertPropsBlob(caId, sizeof(caId), saPat, sizeof(saPat), &saProps));
    ASSERT_TRUE(BuildCertPropsBlob(lmAnchorId, lmAnchorIdLen, lmPat, sizeof(lmPat), &lmProps));

    mtcStore = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u,
                                                    lmHash, lmHashLen), HITLS_PKI_SUCCESS);

    /* 1. Priority & mtcTrustAnchorMatched marker (no-ext, empty-list, miss, both IDs, standalone-only) */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, edX509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, edX509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, saCert, mtcKey,
                                         saProps.data, saProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, edX509Der.data, edX509Der.len, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p256Der.data, p256Der.len, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);

    /* 1a. No client trust_anchors extension -> X.509, no EE ext, no cert marker */
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.serverUseLandmark && !res.clientUseMtc && !res.clientUseLandmark);
    ASSERT_TRUE(!res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &edX509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawClientHelloTrustAnchors && !res.probe.sawEeTrustAnchors);
    ASSERT_TRUE(res.probe.sawCertMsg && !res.probe.certEntry0HasTrustAnchors);
#endif

    /* 1b. Empty client trust_anchors query -> X.509 fallback, EE advertises anchors, NO cert marker */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, &emptyMarker, 0u), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &edX509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.sawClientHelloTrustAnchors && res.probe.sawEeTrustAnchors &&
                !res.probe.certEntry0HasTrustAnchors);
#endif

    /* 1c. Non-overlapping ID -> X.509 fallback, EE advertises anchors, NO cert marker */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &edX509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);
#endif

    /* 1d. Both CA ID and landmark ID (CA listed first) -> prefers landmark + empty cert marker */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaThenLm, sizeof(reqCaThenLm)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &lmDer));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.certEntry0HasTrustAnchors && res.probe.certEntry0TrustAnchorsLen == 0u);
#endif

    /* 1e. Standalone CA ID only -> standalone + empty cert marker */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &saDer));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.certEntry0HasTrustAnchors && res.probe.certEntry0TrustAnchorsLen == 0u);
#endif

    HITLS_CFG_FreeConfig(sCfg);
    sCfg = NULL;

    /* 2. D5 regular-slot MTC exclusion:
     *    2a. Regular-slot Ed25519 MTC (via SetCertificate) + coexisting P-256 X.509; client prefers Ed25519 first
     *        AND requests CA ID. Server must skip regular-slot MTC and select P-256 X.509 with no EE/cert marker. */
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, saCert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, mtcKey, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256Key, true), HITLS_SUCCESS);

    uint16_t prefEdThenP256[] = { CERT_SIG_SCHEME_ED25519, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256 };
    ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, prefEdThenP256, 2u), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);
#endif
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = NULL;

    /* 2b. ONLY regular-slot MTC loaded (via SetCertificate) -> fails cert selection (isMtcSupport=false & true).
     *     Load with isMtcSupport=true so CheckCertSecuritylevel permits regular-slot install, then
     *     verify handshake-time D5 exclusion under both isMtcSupport=true and toggled false. */
    for (int mtcOn = 0; mtcOn <= 1; mtcOn++) {
        sCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(sCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, saCert, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, mtcKey, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, mtcOn != 0), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
#ifdef HITLS_TLS_FEATURE_INDICATOR
        ASSERT_TRUE(!res.probe.sawCertMsg);
#endif
        HITLS_CFG_FreeConfig(sCfg);
        sCfg = NULL;
    }

    /* 2c. Regular-slot MTC loaded via HITLS_CFG_LoadCertFile (D5): skipped when X.509 coexists, fails when alone. */
    tmpSaFd = mkstemp(tmpSaPath);
    ASSERT_TRUE(tmpSaFd >= 0);
    createdTmpSaFile = true;
    ASSERT_EQ(write(tmpSaFd, saDer.data, saDer.len), (ssize_t)saDer.len);
    (void)close(tmpSaFd);
    tmpSaFd = -1;

    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, tmpSaPath, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, mtcKey, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256Key, true), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);
#endif
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = NULL;

    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadCertFile(sCfg, tmpSaPath, TLS_PARSE_FORMAT_ASN1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, mtcKey, true), HITLS_SUCCESS);
    ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawCertMsg);
#endif
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = NULL;

    /* 3. Standalone without explicit properties (issuer-derived CA ID) + landmark without properties rejected */
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, saCert, mtcKey,
                                         NULL, 0u, true), HITLS_SUCCESS);

    /* 3a. Client requests CA ID -> hits standalone, EE advertises issuer-derived CA ID */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &saDer));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.certEntry0HasTrustAnchors && res.probe.certEntry0TrustAnchorsLen == 0u);
#endif
    ASSERT_EQ(res.clientEeIdsLen, sizeof(reqCaOnly));
    ASSERT_EQ(memcmp(res.clientEeIds, reqCaOnly, sizeof(reqCaOnly)), 0);

    /* 3b. Client requests unknown ID -> falls back to X.509, no cert marker, EE still advertises CA ID */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.certEntry0HasTrustAnchors);
#endif
    ASSERT_EQ(res.clientEeIdsLen, sizeof(reqCaOnly));
    ASSERT_EQ(memcmp(res.clientEeIds, reqCaOnly, sizeof(reqCaOnly)), 0);

    /* 3c. Landmark without properties fails with HITLS_MTC_ERR_PROPS_ABSENT and preserves valid landmark slot */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, mtcKey,
                                         NULL, 0u, true), HITLS_MTC_ERR_PROPS_ABSENT);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &lmDer));

    /* 4. C11 send-side & receive-side leaf-only chain handling:
     *    Attach extraChain + chainStore + needCheckChainSigAlg=true on server. */
    chainStore = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(chainStore != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(chainStore, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, extraCert, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetChainStore(sCfg, chainStore, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddExtraChainCert(sCfg, extraCert), HITLS_SUCCESS);
    extraCert = NULL; /* Ownership transferred to sCfg extraChain */
    ASSERT_EQ(HITLS_CFG_SetChainSigAlgCheck(sCfg, true), HITLS_SUCCESS);

    /* 4a. MTC match sends strictly leaf-only (1 entry on wire & peerChain) */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && res.clientUseMtc);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &saDer));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_EQ(res.probe.certEntryCount, 1u);
#endif
    ASSERT_EQ(res.clientPeerChainCount, 1u);

    /* 4b. X.509 fallback still sends extraChain (2 entries on wire & peerChain) */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_EQ(res.probe.certEntryCount, 2u);
#endif
    ASSERT_EQ(res.clientPeerChainCount, 2u);

    /* 4c. Receive-side C11: SAL_CERT_ParseCertChain drops unverified extra certs appended after an MTC leaf */
    parseCtx = HITLS_New(cCfg);
    ASSERT_TRUE(parseCtx != NULL);
    parseCtx->isClient = true;
    parseCtx->negotiatedInfo.version = HITLS_VERSION_TLS13;
    CERT_Item extraItem = { .dataSize = extraDer.len, .data = extraDer.data, .next = NULL };
    CERT_Item leafItem = { .dataSize = saDer.len, .data = saDer.data, .next = &extraItem };
    ASSERT_EQ(SAL_CERT_ParseCertChain(parseCtx, &leafItem, &parsedPair), HITLS_SUCCESS);
    ASSERT_TRUE(parsedPair != NULL && parsedPair->cert != NULL && parsedPair->chain != NULL);
    ASSERT_EQ(BSL_LIST_COUNT(parsedPair->chain), 1);

    /* 5. TAI draft-08 Appendix B / B.1 vectors & 255/256-byte pattern length boundary */
    static const uint8_t appBPat[] = {
        0x81u, 0xfdu, 0x59u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x83u, 0x48u, 0x86u, 0x15u, 0x80u
    };
    TLS_MtcTrustAnchorPattern appBPattern = { (uint8_t *)(uintptr_t)appBPat, sizeof(appBPat) };
    ASSERT_EQ(TLS_MtcValidateTrustAnchorPattern(appBPat, sizeof(appBPat)), HITLS_PKI_SUCCESS);
    static const uint8_t appBValidId1[] = { 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x15u };
    static const uint8_t appBValidId2[] = { 0x81u, 0xfdu, 0x59u, 0x83u, 0x48u, 0x86u, 0x15u };
    ASSERT_TRUE(TLS_MtcTrustAnchorPatternContains(&appBPattern, appBValidId1, sizeof(appBValidId1)));
    ASSERT_TRUE(TLS_MtcTrustAnchorPatternContains(&appBPattern, appBValidId2, sizeof(appBValidId2)));

    /* All 7 Appendix B non-contained / invalid IDs against 32473.{123-456}.{789-} */
    static const uint8_t appBTooFew[] = { 0x81u, 0xfdu, 0x59u, 0x7bu };
    static const uint8_t appBTooMany[] = { 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x15u, 0x00u };
    static const uint8_t appBComp1Out[] = { 0x81u, 0xfdu, 0x5au, 0x7bu, 0x86u, 0x15u };
    static const uint8_t appBComp2Out[] = { 0x81u, 0xfdu, 0x59u, 0x83u, 0x74u, 0x86u, 0x15u };
    static const uint8_t appBComp3Out[] = { 0x81u, 0xfdu, 0x59u, 0x7bu, 0x85u, 0x3cu };
    static const uint8_t appBNonMinimalId[] = { 0x80u, 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x15u };
    static const uint8_t appBTruncId[] = { 0x81u, 0xfdu, 0x59u, 0x7bu, 0x86u, 0x95u };
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBTooFew, sizeof(appBTooFew)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBTooMany, sizeof(appBTooMany)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBComp1Out, sizeof(appBComp1Out)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBComp2Out, sizeof(appBComp2Out)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBComp3Out, sizeof(appBComp3Out)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBNonMinimalId, sizeof(appBNonMinimalId)));
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&appBPattern, appBTruncId, sizeof(appBTruncId)));
    ASSERT_TRUE(!TLS_MtcIsCanonicalOid(appBNonMinimalId, sizeof(appBNonMinimalId)));
    ASSERT_TRUE(!TLS_MtcIsCanonicalOid(appBTruncId, sizeof(appBTruncId)));

    /* All 4 Appendix B.1 invalid patterns: odd components, truncated min, truncated max, infinity min */
    static const uint8_t b1PatOdd[] = { 0x81u, 0xfdu, 0x59u };
    static const uint8_t b1PatTruncMin[] = { 0x81u, 0xfdu };
    static const uint8_t b1PatTruncMax[] = { 0x81u, 0xfdu, 0x59u, 0x81u, 0xffu, 0xffu };
    static const uint8_t b1PatInfMin[] = { 0x80u, 0x42u };
    static const uint8_t id32473[] = { 0x81u, 0xfdu, 0x59u };
    static const uint8_t idZero[] = { 0x00u };
    const struct {
        const uint8_t *pat;
        uint32_t patLen;
        const uint8_t *id;
        uint32_t idLen;
    } b1InvalidPatterns[] = {
        { b1PatOdd, sizeof(b1PatOdd), id32473, sizeof(id32473) },
        { b1PatTruncMin, sizeof(b1PatTruncMin), id32473, sizeof(id32473) },
        { b1PatTruncMax, sizeof(b1PatTruncMax), id32473, sizeof(id32473) },
        { b1PatInfMin, sizeof(b1PatInfMin), idZero, sizeof(idZero) },
    };
    for (uint32_t i = 0; i < sizeof(b1InvalidPatterns) / sizeof(b1InvalidPatterns[0]); i++) {
        ASSERT_EQ(TLS_MtcValidateTrustAnchorPattern(b1InvalidPatterns[i].pat, b1InvalidPatterns[i].patLen),
                  HITLS_MTC_ERR_PROPS_RANGE);
        TLS_MtcTrustAnchorPattern badPat = {
            (uint8_t *)(uintptr_t)b1InvalidPatterns[i].pat, b1InvalidPatterns[i].patLen
        };
        ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&badPat, b1InvalidPatterns[i].id,
                                                       b1InvalidPatterns[i].idLen));
    }

    /* Exact 255-byte valid pattern accepted & matches vs 256-byte pattern rejected */
    uint8_t pat255[255];
    uint8_t pat256[256];
    pat255[0] = 0x01u;
    (void)memset(pat255 + 1u, 0x81u, 253u);
    pat255[254] = 0x01u;
    pat256[0] = 0x01u;
    (void)memset(pat256 + 1u, 0x81u, 254u);
    pat256[255] = 0x01u;
    static const uint8_t idOne[] = { 0x01u };
    ASSERT_EQ(TLS_MtcValidateTrustAnchorPattern(pat255, sizeof(pat255)), HITLS_PKI_SUCCESS);
    TLS_MtcTrustAnchorPattern p255 = { pat255, sizeof(pat255) };
    ASSERT_TRUE(TLS_MtcTrustAnchorPatternContains(&p255, idOne, sizeof(idOne)));
    ASSERT_EQ(TLS_MtcValidateTrustAnchorPattern(pat256, sizeof(pat256)), HITLS_MTC_ERR_PROPS_RANGE);
    TLS_MtcTrustAnchorPattern p256 = { pat256, sizeof(pat256) };
    ASSERT_TRUE(!TLS_MtcTrustAnchorPatternContains(&p256, idOne, sizeof(idOne)));

EXIT:
    if (tmpSaFd >= 0) {
        (void)close(tmpSaFd);
    }
    if (createdTmpSaFile) {
        (void)remove(tmpSaPath);
    }
    if (parseCtx != NULL && parsedPair != NULL) {
        SAL_CERT_PairFree(parseCtx->config.tlsConfig.certMgrCtx, parsedPair);
    }
    HITLS_Free(parseCtx);
    HITLS_CFG_FreeConfig(sCfg);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_X509_StoreCtxFree(chainStore);
    HITLS_X509_CertFree(edX509Cert);
    HITLS_X509_CertFree(p256Cert);
    HITLS_X509_CertFree(extraCert);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(lmCert);
    CRYPT_EAL_PkeyFreeCtx(edX509Key);
    CRYPT_EAL_PkeyFreeCtx(p256Key);
    CRYPT_EAL_PkeyFreeCtx(extraKey);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(mtcKey);
    DerBufFree(&edX509Der);
    DerBufFree(&p256Der);
    DerBufFree(&extraDer);
    DerBufFree(&saDer);
    DerBufFree(&lmDer);
    DerBufFree(&saProps);
    DerBufFree(&lmProps);
#endif
}
/* END_CASE */

/**
 * @test UT_PKI_MTC_TLS_USABILITY_PRIORITY_AND_SCOPE_T32_001
 * @brief Verify Phase 3 T3.2 (C04, C05, C14): candidate usability filtering (signature_algorithms & security level),
 *        shared usable slot mask with EE trust_anchors omission, single-landmark server, isMtcSupport=false isolation,
 *        and TLS 1.2 protocol-version boundary.
 * @precon HITLS_PKI_MTC, HITLS_CRYPTO_MERKLE, HITLS_TLS_MTC, ECDSA, Ed25519, SHA-256/384/512 enabled.
 * @expect
 *    1. Mixed-alg server (Ed25519 landmark + P-256 standalone + P-256 X.509) filters unusable Ed25519 landmark when
 *       client allows only P-256, selects P-256 standalone, and advertises only standalone ID in EE.
 *    2. When no MTC slot is usable, server falls back to X.509 and omits EE trust_anchors extension completely.
 *    3. At security level 4, unusable P-256 landmark is silently dropped without fatal alert in favor of P-384
 *       standalone or P-384 X.509 fallback (with EE extension omitted when no usable MTC slot remains).
 *    4. Single-landmark-only server succeeds on match and fails cleanly on miss; isMtcSupport=false and TLS 1.2
 *       never negotiate MTC or advertise trust_anchors.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TLS_USABILITY_PRIORITY_AND_SCOPE_T32_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_TLS_MTC) || \
    !defined(HITLS_CRYPTO_ECDSA) || !defined(HITLS_CRYPTO_ED25519) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA384) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    static const uint8_t ecdsaSha256Alg[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t caId[] = { 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    static const uint8_t saPat[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x00, 0x80, 0x00, 0x80
    };
    static const uint8_t lmPat[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x03, 0x03,
        0x02, 0x02, 0x01, 0x01, 0x2A, 0x80
    };
    static const uint8_t reqBoth[] = {
        9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A,
        6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03
    };
    static const uint8_t reqCaOnly[] = { 6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03 };
    static const uint8_t reqLmGrp[] = { 9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A };
    static const uint8_t reqMiss[] = { 3, 0x09, 0x09, 0x09 };

    CRYPT_EAL_PkeyCtx *caKey = NULL, *edKey = NULL, *p256Key = NULL, *p256X509Key = NULL;
    HITLS_X509_Cert *p256X509Cert = NULL, *edLmCert = NULL, *edSaCert = NULL, *p256SaCert = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    HITLS_Config *sCfg = NULL, *cCfg = NULL;
    HITLS_Ctx *tls12Ctx = NULL;
    CERT_Pair *tls12Pair = NULL;
    TestDerBuf p256X509Der = {0}, edLmDer = {0}, edSaDer = {0}, p256SaDer = {0};
    TestDerBuf saProps = {0}, lmProps = {0};
    uint8_t lmAnchorId[32], edLmHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t lmAnchorIdLen = sizeof(lmAnchorId), edLmHashLen = sizeof(edLmHash);
#ifdef HITLS_TLS_FEATURE_SECURITY
    static const uint8_t ecdsaSha384Alg[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    static const uint8_t caId384[] = { 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x04 };
    static const uint8_t saPat384[] = {
        0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01, 0x01, 0x04, 0x04,
        0x02, 0x02, 0x00, 0x80, 0x00, 0x80
    };
    static const uint8_t reqLmAndCa384[] = {
        9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A,
        6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x04
    };
    static const uint8_t expCa384[] = { 6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x04 };
    CRYPT_EAL_PkeyCtx *ca384Key = NULL, *p384Key = NULL, *p384X509Key = NULL;
    HITLS_X509_Cert *p384X509Cert = NULL, *p256LmCert = NULL, *p384SaCert = NULL;
    HITLS_MTC_TrustStore *mtcStore384 = NULL;
    TestDerBuf p384X509Der = {0}, p256LmDer = {0}, p384SaDer = {0}, saProps384 = {0};
    uint8_t p256LmHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t p256LmHashLen = sizeof(p256LmHash);
#endif
    LocalTlsResult res = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();

    caKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    edKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    p256Key = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    p256X509Key = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    ASSERT_TRUE(caKey != NULL && edKey != NULL && p256Key != NULL && p256X509Key != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(caKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(edKey), CRYPT_SUCCESS);

    ASSERT_TRUE(BuildSelfSignedCertEx(p256X509Key, CRYPT_MD_SHA256, ecdsaSha256Alg, sizeof(ecdsaSha256Alg),
                                      21u, &p256X509Der));
    BSL_Buffer p256X509Buf = { p256X509Der.data, p256X509Der.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &p256X509Buf, &p256X509Cert), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(BuildMtcLeafCert(edKey, (UINT64_C(1) << 48) | 2u, caId, sizeof(caId),
                                 CRYPT_MD_SHA256, true, NULL, CRYPT_MD_SHA512,
                                 &edLmDer, &edLmCert, edLmHash, &edLmHashLen));
    ASSERT_TRUE(BuildMtcLeafCert(edKey, (UINT64_C(1) << 48) | 1u, caId, sizeof(caId),
                                 CRYPT_MD_SHA256, false, caKey, CRYPT_MD_SHA512,
                                 &edSaDer, &edSaCert, NULL, NULL));
    ASSERT_TRUE(BuildMtcLeafCert(p256Key, (UINT64_C(1) << 48) | 3u, caId, sizeof(caId),
                                 CRYPT_MD_SHA256, false, caKey, CRYPT_MD_SHA512,
                                 &p256SaDer, &p256SaCert, NULL, NULL));
    ASSERT_EQ(HITLS_MTC_BuildLandmarkId(caId, sizeof(caId), 1u, 42u, lmAnchorId, &lmAnchorIdLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildCertPropsBlob(caId, sizeof(caId), saPat, sizeof(saPat), &saProps));
    ASSERT_TRUE(BuildCertPropsBlob(lmAnchorId, lmAnchorIdLen, lmPat, sizeof(lmPat), &lmProps));

    mtcStore = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u,
                                                    edLmHash, edLmHashLen), HITLS_PKI_SUCCESS);

    /* 1. Mixed-algorithm server: Ed25519 landmark + P-256 standalone + P-256 X.509 */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256X509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256X509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, edLmCert, edKey,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, p256SaCert, p256Key,
                                         saProps.data, saProps.len, true), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p256X509Der.data, p256X509Der.len, TLS_PARSE_FORMAT_ASN1),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqBoth, sizeof(reqBoth)), HITLS_SUCCESS);

    /* 1a. Client accepts P-256 only -> skips unusable Ed25519 landmark, picks P-256 standalone,
     *     EE advertises ONLY standalone CA ID (excludes unusable landmark ID). */
    uint16_t onlyP256[] = { CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256 };
    ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, onlyP256, 1u), HITLS_SUCCESS);
    BSL_ERR_ClearError();
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256SaDer));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.sawEeTrustAnchors && res.probe.certEntry0HasTrustAnchors);
#endif
    ASSERT_EQ(res.clientEeIdsLen, sizeof(reqCaOnly));
    ASSERT_EQ(memcmp(res.clientEeIds, reqCaOnly, sizeof(reqCaOnly)), 0);
    ASSERT_TRUE(CheckServerCertSelectionOuterMark(sCfg, cCfg, true, false,
        CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256));

    /* 1b. Client accepts P-256 and Ed25519 (P-256 listed first) -> prefers Ed25519 landmark,
     *     EE advertises BOTH IDs in preference order (landmark first, standalone second). */
    uint16_t p256ThenEd[] = { CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256, CERT_SIG_SCHEME_ED25519 };
    ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, p256ThenEd, 2u), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ED25519);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &edLmDer));
    ASSERT_EQ(res.clientEeIdsLen, (1u + lmAnchorIdLen) + (1u + (uint32_t)sizeof(caId)));
    ASSERT_EQ(res.clientEeIds[0], (uint8_t)lmAnchorIdLen);
    ASSERT_EQ(memcmp(res.clientEeIds + 1u, lmAnchorId, lmAnchorIdLen), 0);
    ASSERT_EQ(res.clientEeIds[1u + lmAnchorIdLen], (uint8_t)sizeof(caId));
    ASSERT_EQ(memcmp(res.clientEeIds + 2u + lmAnchorIdLen, caId, sizeof(caId)), 0);

    /* 1c. Missing private key on landmark slot (C04): excluded from selection and EE advertisement
     *     without blocking usable P-256 standalone; if standalone also lacks key, falls back to X.509 & omits EE. */
    CERT_Pair *lmSlotPair = NULL;
    CERT_Pair *saSlotPair = NULL;
    ASSERT_EQ(BSL_HASH_At(sCfg->certMgrCtx->certPairs, (uintptr_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK,
        (uintptr_t *)&lmSlotPair), HITLS_SUCCESS);
    ASSERT_TRUE(lmSlotPair != NULL && lmSlotPair->privateKey != NULL);
    SAL_CERT_KeyFree(sCfg->certMgrCtx, lmSlotPair->privateKey);
    lmSlotPair->privateKey = NULL;
    ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, p256ThenEd, 2u), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256SaDer));
    ASSERT_EQ(res.clientEeIdsLen, sizeof(reqCaOnly));
    ASSERT_EQ(memcmp(res.clientEeIds, reqCaOnly, sizeof(reqCaOnly)), 0);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.sawEeTrustAnchors && res.probe.certEntry0HasTrustAnchors);
#endif

    ASSERT_EQ(BSL_HASH_At(sCfg->certMgrCtx->certPairs, (uintptr_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE,
        (uintptr_t *)&saSlotPair), HITLS_SUCCESS);
    ASSERT_TRUE(saSlotPair != NULL && saSlotPair->privateKey != NULL);
    SAL_CERT_KeyFree(sCfg->certMgrCtx, saSlotPair->privateKey);
    saSlotPair->privateKey = NULL;
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds && res.clientEeIdsLen == 0u);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256X509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);
#endif

    /* Restore Ed25519 landmark + Ed25519 standalone for 1d (no usable MTC candidate due to signature_algorithms) */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, edLmCert, edKey,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);

    /* 1d. No usable MTC candidate (both MTC slots Ed25519, client allows P-256 only) ->
     *     X.509 fallback AND server omits EE trust_anchors extension completely. */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, edSaCert, edKey,
                                         saProps.data, saProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, onlyP256, 1u), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256X509Der));
    ASSERT_TRUE(!res.clientHasEeIds && res.clientEeIdsLen == 0u);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);
#endif

    HITLS_CFG_FreeConfig(sCfg);
    HITLS_CFG_FreeConfig(cCfg);
    sCfg = NULL;
    cCfg = NULL;

#ifdef HITLS_TLS_FEATURE_SECURITY
    /* 2. Security-level 4 filtering without premature fatal alert */
    ca384Key = TestGenEcKeyForTls(CRYPT_ECC_NISTP384);
    p384Key = TestGenEcKeyForTls(CRYPT_ECC_NISTP384);
    p384X509Key = TestGenEcKeyForTls(CRYPT_ECC_NISTP384);
    ASSERT_TRUE(ca384Key != NULL && p384Key != NULL && p384X509Key != NULL);
    ASSERT_TRUE(BuildSelfSignedCertEx(p384X509Key, CRYPT_MD_SHA384, ecdsaSha384Alg, sizeof(ecdsaSha384Alg),
                                      22u, &p384X509Der));
    BSL_Buffer p384X509Buf = { p384X509Der.data, p384X509Der.len };
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &p384X509Buf, &p384X509Cert), HITLS_PKI_SUCCESS);

    ASSERT_TRUE(BuildMtcLeafCert(p256Key, (UINT64_C(1) << 48) | 4u, caId, sizeof(caId),
                                 CRYPT_MD_SHA256, true, NULL, CRYPT_MD_SHA256,
                                 &p256LmDer, &p256LmCert, p256LmHash, &p256LmHashLen));
    ASSERT_TRUE(BuildMtcLeafCert(p384Key, (UINT64_C(1) << 48) | 5u, caId384, sizeof(caId384),
                                 CRYPT_MD_SHA384, false, ca384Key, CRYPT_MD_SHA384,
                                 &p384SaDer, &p384SaCert, NULL, NULL));
    ASSERT_TRUE(BuildCertPropsBlob(caId384, sizeof(caId384), saPat384, sizeof(saPat384), &saProps384));

    mtcStore384 = HITLS_MTC_TrustStoreNew();
    ASSERT_TRUE(mtcStore384 != NULL);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore384, caId, sizeof(caId), CRYPT_MD_SHA256, caKey, 0, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore384, caId, sizeof(caId), 1u, 4u, 5u,
                                                    p256LmHash, p256LmHashLen), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_MTC_TrustStoreAddCa(mtcStore384, caId384, sizeof(caId384), CRYPT_MD_SHA384, ca384Key, 0, 0),
              HITLS_PKI_SUCCESS);

    /* 2a. Server loads P-256 landmark + P-384 standalone + P-384 X.509 at level 3, then raises to level 4.
     *     ProbeUsableMtcSlots must drop P-256 landmark without fatal alert and select P-384 standalone. */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSecurityLevel(sCfg, HITLS_SECURITY_LEVEL_THREE), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p384X509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p384X509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, p256LmCert, p256Key,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, p384SaCert, p384Key,
                                         saProps384.data, saProps384.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSecurityLevel(sCfg, HITLS_SECURITY_LEVEL_FOUR), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSecurityLevel(cCfg, HITLS_SECURITY_LEVEL_FOUR), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p384X509Der.data, p384X509Der.len, TLS_PARSE_FORMAT_ASN1),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore384), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmAndCa384, sizeof(reqLmAndCa384)), HITLS_SUCCESS);

    BSL_ERR_ClearError();
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP384R1_SHA384);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p384SaDer));
    ASSERT_EQ(res.clientEeIdsLen, sizeof(expCa384));
    ASSERT_EQ(memcmp(res.clientEeIds, expCa384, sizeof(expCa384)), 0);

    /* Verify caller's prior error and outer BSL_ERR_SetMark survive server-side secbits-4 candidate probe */
    ASSERT_TRUE(CheckServerCertSelectionOuterMark(sCfg, cCfg, true, false,
        CERT_SIG_SCHEME_ECDSA_SECP384R1_SHA384));
    HITLS_CFG_FreeConfig(sCfg);
    sCfg = NULL;

    /* 2b. Only P-256 landmark + P-384 X.509 at level 4 -> no fatal alert, zero error noise, X.509 fallback & no EE */
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSecurityLevel(sCfg, HITLS_SECURITY_LEVEL_THREE), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p384X509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p384X509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, p256LmCert, p256Key,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetSecurityLevel(sCfg, HITLS_SECURITY_LEVEL_FOUR), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);

    BSL_ERR_ClearError();
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(BSL_ERR_PeekLastError(), BSL_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP384R1_SHA384);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p384X509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);
#endif
    /* Isolate HS_SelectCertByInfo for X.509 fallback (X.509 chain-build in ServerFlight uses its own
     * PKI BSL_ERR_SET_MARK/POP_TO_MARK) to verify ProbeUsableMtcSlots + X.509 selection preserve outer mark. */
    uint16_t p384SigAlgs[] = { CERT_SIG_SCHEME_ECDSA_SECP384R1_SHA384 };
    ASSERT_TRUE(CheckSelectCertByInfoOuterMark(sCfg, reqLmGrp, sizeof(reqLmGrp), p384SigAlgs, 1u,
        false, false, (uint32_t)TLS_CERT_KEY_TYPE_ECDSA, CERT_SIG_SCHEME_ECDSA_SECP384R1_SHA384));

    HITLS_CFG_FreeConfig(sCfg);
    HITLS_CFG_FreeConfig(cCfg);
    sCfg = NULL;
    cCfg = NULL;
#endif

    /* 3. Single-landmark-only server (no X.509, no standalone) */
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, edLmCert, edKey,
                                         lmProps.data, lmProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);

    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &edLmDer));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.certEntry0HasTrustAnchors && res.probe.certEntry0TrustAnchorsLen == 0u);
#endif

    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
    ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_ERR_NO_SERVER_CERTIFICATE);
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawCertMsg);
#endif

    /* C03: MTC-only server with isMtcSupport=false must not report TLS 1.3 cert availability */
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);
    ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_UNSUPPORT_VERSION);

    /* 4. isMtcSupport == false isolation (server-off and client-off) */
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256X509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256X509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p256X509Der.data, p256X509Der.len, TLS_PARSE_FORMAT_ASN1),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);

    /* 4a. Server isMtcSupport=false */
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256X509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(res.probe.sawClientHelloTrustAnchors && !res.probe.sawEeTrustAnchors &&
                !res.probe.certEntry0HasTrustAnchors);
#endif

    /* 4b. Client isMtcSupport=false (with requested anchors configured) */
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256X509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawClientHelloTrustAnchors && !res.probe.sawEeTrustAnchors &&
                !res.probe.certEntry0HasTrustAnchors);
#endif

    HITLS_CFG_FreeConfig(sCfg);
    HITLS_CFG_FreeConfig(cCfg);
    sCfg = NULL;
    cCfg = NULL;

#ifdef HITLS_TLS_PROTO_TLS12
    /* 5. TLS 1.2 protocol scope boundary:
     *    5a. Pure TLS 1.2 client + server with MTC enabled & matching slots -> omits trust_anchors, X.509 completes */
    sCfg = HITLS_CFG_NewTLS12Config();
    cCfg = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256X509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256X509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, p256SaCert, p256Key,
                                         saProps.data, saProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p256X509Der.data, p256X509Der.len, TLS_PARSE_FORMAT_ASN1),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);

    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(res.negotiatedVersion, HITLS_VERSION_TLS12);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256X509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawClientHelloTrustAnchors && !res.probe.sawEeTrustAnchors);
#endif

    /* 5b. Dual-version TLS 1.2/1.3 client -> TLS 1.2-only server with MTC enabled -> downgrades cleanly to TLS 1.2 */
    HITLS_CFG_FreeConfig(cCfg);
    cCfg = HITLS_CFG_NewTLSConfig();
    ASSERT_TRUE(cCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p256X509Der.data, p256X509Der.len, TLS_PARSE_FORMAT_ASN1),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);

    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_EQ(res.negotiatedVersion, HITLS_VERSION_TLS12);
    ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && !res.clientHasEeIds);
    ASSERT_TRUE(CheckLocalTlsLeafDer(&res, &p256X509Der));
#ifdef HITLS_TLS_FEATURE_INDICATOR
    ASSERT_TRUE(!res.probe.sawEeTrustAnchors);
#endif

    /* 5c. TLS 1.2 peer sending an MTC leaf cert is rejected at both parse and verify even when
     *     isMtcSupport=true and a valid mtcTrustStore is configured on a dual-version client. */
    tls12Ctx = HITLS_New(cCfg);
    ASSERT_TRUE(tls12Ctx != NULL);
    tls12Ctx->isClient = true;
    tls12Ctx->negotiatedInfo.version = HITLS_VERSION_TLS12;
    CERT_Item tls12MtcItem = { .dataSize = p256SaDer.len, .data = p256SaDer.data, .next = NULL };
    ASSERT_EQ(SAL_CERT_ParseCertChain(tls12Ctx, &tls12MtcItem, &tls12Pair), HITLS_CERT_CTRL_ERR_GET_SIGN_ALGO);
    ASSERT_TRUE(tls12Pair == NULL);

    /* Positive control: exact same cert and trust store succeed under TLS 1.3 with isMtcSupport=true */
    tls12Ctx->negotiatedInfo.version = HITLS_VERSION_TLS13;
    ASSERT_EQ(SAL_CERT_ParseCertChain(tls12Ctx, &tls12MtcItem, &tls12Pair), HITLS_SUCCESS);
    ASSERT_TRUE(tls12Pair != NULL);
    ASSERT_EQ(SAL_CERT_VerifyCertChain(tls12Ctx, tls12Pair, false), HITLS_SUCCESS);

    /* Defense-in-depth: SAL_CERT_VerifyCertChain rejects MTC under TLS 1.2 or isMtcSupport=false */
    HITLS_ERROR vfyRes = HITLS_X509_V_OK;
    tls12Ctx->negotiatedInfo.version = HITLS_VERSION_TLS12;
    ASSERT_EQ(SAL_CERT_VerifyCertChain(tls12Ctx, tls12Pair, false), HITLS_CERT_ERR_VERIFY_CERT_CHAIN);
    ASSERT_EQ(HITLS_GetVerifyResult(tls12Ctx, &vfyRes), HITLS_SUCCESS);
    ASSERT_EQ(vfyRes, HITLS_CERT_ERR_VERIFY_CERT_CHAIN);

    tls12Ctx->negotiatedInfo.version = HITLS_VERSION_TLS13;
    tls12Ctx->config.tlsConfig.isMtcSupport = false;
    ASSERT_EQ(SAL_CERT_VerifyCertChain(tls12Ctx, tls12Pair, false), HITLS_CERT_ERR_VERIFY_CERT_CHAIN);
#endif

    /* 6. HelloRetryRequest trust_anchors invariance (RFC 8446 §4.1.2):
     *    Client proposes [SECP384R1, SECP256R1], server restricts to [SECP256R1] to force HRR. */
    HITLS_CFG_FreeConfig(sCfg);
    HITLS_CFG_FreeConfig(cCfg);
    sCfg = HITLS_CFG_NewTLS13Config();
    cCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL && cCfg != NULL);
    static const uint16_t hrrServerGroups[] = { HITLS_EC_GROUP_SECP256R1 };
    static const uint16_t hrrClientGroups[] = { HITLS_EC_GROUP_SECP384R1, HITLS_EC_GROUP_SECP256R1 };
    ASSERT_EQ(HITLS_CFG_SetGroups(sCfg, hrrServerGroups, 1u), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetGroups(cCfg, hrrClientGroups, 2u), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, p256X509Cert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, p256X509Key, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, p256SaCert, p256Key,
                                         saProps.data, saProps.len, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, p256X509Der.data, p256X509Der.len, TLS_PARSE_FORMAT_ASN1),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);

    /* 6a. Unchanged trust_anchors across HRR completes MTC handshake cleanly */
    ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverSawHrr && res.serverUseMtc && res.clientUseMtc);

    /* 6b. Modified trust_anchors in CH2 rejected with illegal_parameter / handshake failure */
    ASSERT_NE(RunLocalTlsPairEx(sCfg, cCfg, &res, true, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverSawHrr);
    ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);

    /* 6c. Omitted trust_anchors in CH2 rejected */
    ASSERT_NE(RunLocalTlsPairEx(sCfg, cCfg, &res, true, NULL, 0), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverSawHrr);
    ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);

    /* 6d. Added trust_anchors in CH2 (absent in CH1) rejected */
    ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, NULL, 0), HITLS_SUCCESS);
    ASSERT_NE(RunLocalTlsPairEx(sCfg, cCfg, &res, true, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
    ASSERT_TRUE(res.serverSawHrr);
    ASSERT_EQ(res.serverRet, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);

EXIT:
    if (tls12Pair != NULL && cCfg != NULL) {
        SAL_CERT_PairFree(cCfg->certMgrCtx, tls12Pair);
    }
    HITLS_Close(tls12Ctx);
    HITLS_Free(tls12Ctx);
    HITLS_CFG_FreeConfig(sCfg);
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_X509_CertFree(p256X509Cert);
    HITLS_X509_CertFree(edLmCert);
    HITLS_X509_CertFree(edSaCert);
    HITLS_X509_CertFree(p256SaCert);
    CRYPT_EAL_PkeyFreeCtx(caKey);
    CRYPT_EAL_PkeyFreeCtx(edKey);
    CRYPT_EAL_PkeyFreeCtx(p256Key);
    CRYPT_EAL_PkeyFreeCtx(p256X509Key);
    DerBufFree(&p256X509Der);
    DerBufFree(&edLmDer);
    DerBufFree(&edSaDer);
    DerBufFree(&p256SaDer);
    DerBufFree(&saProps);
    DerBufFree(&lmProps);
#ifdef HITLS_TLS_FEATURE_SECURITY
    HITLS_MTC_TrustStoreFree(mtcStore384);
    HITLS_X509_CertFree(p384X509Cert);
    HITLS_X509_CertFree(p256LmCert);
    HITLS_X509_CertFree(p384SaCert);
    CRYPT_EAL_PkeyFreeCtx(ca384Key);
    CRYPT_EAL_PkeyFreeCtx(p384Key);
    CRYPT_EAL_PkeyFreeCtx(p384X509Key);
    DerBufFree(&p384X509Der);
    DerBufFree(&p256LmDer);
    DerBufFree(&p384SaDer);
    DerBufFree(&saProps384);
#endif
#endif
}
/* END_CASE */

#if defined(HITLS_PKI_MTC) && defined(HITLS_CRYPTO_MERKLE) && defined(HITLS_TLS_MTC) && defined(HITLS_CRYPTO_ECDSA) && \
    defined(HITLS_CRYPTO_ED25519) && defined(HITLS_CRYPTO_SHA256) && defined(HITLS_CRYPTO_SHA512)
static bool BuildCaSignedX509CertEx(const CRYPT_EAL_PkeyCtx *caKey, const CRYPT_EAL_PkeyCtx *leafKey,
                                    CRYPT_MD_AlgId mdAlg, const uint8_t *sigAlgDer, uint32_t sigAlgDerLen,
                                    const uint8_t *issuerDn, uint32_t issuerDnLen, const uint8_t *subjectDn,
                                    uint32_t subjectDnLen, bool isCa, uint64_t serial, TestDerBuf *outCert)
{
    static const uint8_t v3Der[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    static const uint8_t wideValidity[] = {0x30, 0x1E, 0x17, 0x0D, '2', '0', '0',  '1',  '0', '1', '0',
                                           '0',  '0',  '0',  '0',  '0', 'Z', 0x17, 0x0D, '4', '0', '0',
                                           '1',  '0',  '1',  '0',  '0', '0', '0',  '0',  '0', 'Z'};
    static const uint8_t leafExtsDer[] = {
        /* BasicConstraints cA=FALSE (critical) */
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
        /* KeyUsage digitalSignature (critical) */
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
        /* EKU serverAuth */
        0x30, 0x13, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05,
        0x07, 0x03, 0x01,
        /* SAN DNS:mtc.example.test */
        0x30, 0x1B, 0x06, 0x03, 0x55, 0x1D, 0x11, 0x04, 0x14, 0x30, 0x12, 0x82, 0x10, 'm', 't', 'c', '.', 'e', 'x', 'a',
        'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't'};
    static const uint8_t caExtsDer[] = {
        /* BasicConstraints cA=TRUE (critical) */
        0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
        /* KeyUsage keyCertSign + cRLSign (critical) */
        0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06};
    const uint8_t *exts = isCa ? caExtsDer : leafExtsDer;
    uint32_t extsLen = isCa ? (uint32_t)sizeof(caExtsDer) : (uint32_t)sizeof(leafExtsDer);

    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    uint32_t sigCap = CRYPT_EAL_PkeyGetSignLen(caKey);
    uint8_t *sig = (sigCap > 0u) ? (uint8_t *)BSL_SAL_Malloc(sigCap) : NULL;
    uint32_t sigLen = sigCap;
    TestDerBuf body = {0}, extSeq = {0}, tbs = {0};

    bool ok =
        (sig != NULL) && EncodeKeySpkiDer(leafKey, &spki, &spkiLen) && DerAppendRaw(&body, v3Der, sizeof(v3Der)) &&
        DerAppendU64Int(&body, serial) && DerAppendRaw(&body, sigAlgDer, sigAlgDerLen) &&
        DerAppendRaw(&body, issuerDn, issuerDnLen) && DerAppendRaw(&body, wideValidity, sizeof(wideValidity)) &&
        DerAppendRaw(&body, subjectDn, subjectDnLen) && DerAppendRaw(&body, spki, spkiLen) &&
        DerAppendTlv(&extSeq, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, exts, extsLen) &&
        DerAppendTlv(&body, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u, extSeq.data, extSeq.len) &&
        DerAppendTlv(&tbs, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, body.data, body.len) &&
        CRYPT_EAL_PkeySign(caKey, mdAlg, tbs.data, tbs.len, sig, &sigLen) == CRYPT_SUCCESS &&
        WrapX509CertDer(tbs.data, tbs.len, sigAlgDer, sigAlgDerLen, sig, sigLen, 0, outCert);
    BSL_SAL_FREE(sig);
    BSL_SAL_FREE(spki);
    DerBufFree(&body);
    DerBufFree(&extSeq);
    DerBufFree(&tbs);
    return ok;
}

static bool BuildCaSignedX509ServerCert(const CRYPT_EAL_PkeyCtx *caKey, const CRYPT_EAL_PkeyCtx *leafKey,
                                        CRYPT_MD_AlgId mdAlg, const uint8_t *sigAlgDer, uint32_t sigAlgDerLen,
                                        uint64_t serial, TestDerBuf *outCert)
{
    static const uint8_t issuerDnDer[] = {0x30, 0x1C, 0x31, 0x1A, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04,
                                          0x03, 0x0C, 0x11, 'm',  't',  'c',  '-',  'x',  '5',  '0',
                                          '9',  '-',  'f',  'a',  'l',  'l',  'b',  'a',  'c',  'k'};
    static const uint8_t subjectDnDer[] = {0x30, 0x1B, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
                                           0x03, 0x0C, 0x10, 'm',  't',  'c',  '.',  'e',  'x',  'a',
                                           'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    return BuildCaSignedX509CertEx(caKey, leafKey, mdAlg, sigAlgDer, sigAlgDerLen, issuerDnDer, sizeof(issuerDnDer),
                                   subjectDnDer, sizeof(subjectDnDer), false, serial, outCert);
}

static bool BuildTamperedStandaloneMtcCert(const CRYPT_EAL_PkeyCtx *subKey, uint64_t serial, const uint8_t *caId,
                                           uint32_t caIdLen, CRYPT_MD_AlgId logHashAlg, const CRYPT_EAL_PkeyCtx *caKey,
                                           CRYPT_MD_AlgId caSignMd, bool corruptProofHash, TestDerBuf *outCertDer,
                                           HITLS_X509_Cert **outCert)
{
    uint8_t *spki = NULL;
    uint32_t spkiLen = 0;
    uint8_t *caSig = NULL;
    uint32_t caSigLen = 0;
    TestDerBuf tbs = {0};
    uint8_t entryHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t entryHashLen = sizeof(entryHash);
    uint8_t siblingHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint8_t rootHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t rootHashLen = sizeof(rootHash);
    uint8_t proofBuf[512];
    uint32_t proofLen = sizeof(proofBuf);
    uint8_t logId[32];
    uint32_t logIdLen = sizeof(logId);
    uint64_t idx = serial & UINT64_C(0xFFFFFFFFFFFF);
    uint16_t logNum = (uint16_t)(serial >> 48);
    bool ok = false;

    if (!EncodeKeySpkiDer(subKey, &spki, &spkiLen) ||
        !BuildMtcTbsDer(serial, caId, caIdLen, spki, spkiLen, NULL, 0, NULL, 0, &tbs) ||
        HITLS_MTC_ComputeEntryHashDirect(tbs.data, tbs.len, NULL, 0, logHashAlg, entryHash, &entryHashLen) !=
            HITLS_PKI_SUCCESS ||
        HITLS_MTC_BuildLogId(caId, caIdLen, logNum, logId, &logIdLen) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }

    if (corruptProofHash) {
        /* 2-leaf [0, 2) subtree where idx == 0: sign genuine root, then tamper sibling hash in proof. */
        (void)memset(siblingHash, 0x5Au, entryHashLen);
        if (HITLS_MTC_EvalInclusionProof(entryHash, entryHashLen, siblingHash, entryHashLen, 0u, 0u, 2u, logHashAlg,
                                         rootHash, &rootHashLen) != HITLS_PKI_SUCCESS ||
            !SignCosignedSubtree(caKey, caSignMd, caId, caIdLen, logId, logIdLen, 0u, 2u, rootHash, rootHashLen, &caSig,
                                 &caSigLen)) {
            goto EXIT;
        }
        siblingHash[0] ^= 0xFFu;
        HITLS_MTC_CosignerSig cs = {{(uint8_t *)(uintptr_t)caId, caIdLen}, caSig, caSigLen};
        HITLS_MTC_Proof saPr = {.start = 0u,
                                .end = 2u,
                                .inclusionProof = siblingHash,
                                .inclusionProofLen = entryHashLen,
                                .signatures = &cs,
                                .signatureCount = 1u};
        if (HITLS_MTC_ProofEncode(&saPr, proofBuf, &proofLen) != HITLS_PKI_SUCCESS) {
            goto EXIT;
        }
    } else {
        if (!SignCosignedSubtree(caKey, caSignMd, caId, caIdLen, logId, logIdLen, idx, idx + 1u, entryHash,
                                 entryHashLen, &caSig, &caSigLen) ||
            caSigLen == 0u) {
            goto EXIT;
        }
        caSig[0] ^= 0x80u;
        HITLS_MTC_CosignerSig cs = {{(uint8_t *)(uintptr_t)caId, caIdLen}, caSig, caSigLen};
        HITLS_MTC_Proof saPr = {.start = idx, .end = idx + 1u, .signatures = &cs, .signatureCount = 1u};
        if (HITLS_MTC_ProofEncode(&saPr, proofBuf, &proofLen) != HITLS_PKI_SUCCESS) {
            goto EXIT;
        }
    }

    if (!WrapX509CertDer(tbs.data, tbs.len, g_mtcProofAlgDer, sizeof(g_mtcProofAlgDer), proofBuf, proofLen, 0,
                         outCertDer)) {
        goto EXIT;
    }
    BSL_Buffer buf = {outCertDer->data, outCertDer->len};
    if (HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &buf, outCert) != HITLS_PKI_SUCCESS) {
        goto EXIT;
    }
    ok = true;
EXIT:
    BSL_SAL_FREE(caSig);
    BSL_SAL_FREE(spki);
    DerBufFree(&tbs);
    return ok;
}
#endif

/**
 * @test UT_PKI_MTC_TLS_STRICT_VERIFY_T51_001
 * @brief Verify Phase 5 T5.1 (C03-C05, C11, C14, C20, C31, C33): strict TLS 1.3 verification with real CA-signed
 *        X.509 and draft-09 MTC CA certs, hostname checking, both default certStore and independent verifyStore paths
 *        (including store replacement), mixed-alg selection with extraChain/chainStore, and strict negative
 *        verification errors (untrusted CA, wrong hostname, tampered proof/cosig, wrong/missing subtree root).
 * @precon HITLS_PKI_MTC, HITLS_CRYPTO_MERKLE, HITLS_TLS_MTC, HITLS_TLS_FEATURE_INDICATOR, ECDSA, Ed25519, SHA-256,
 *         SHA-512 enabled.
 * @expect
 *    1. Both default certStore and independent verifyStore paths strictly verify X.509 fallback, standalone MTC, and
 *       landmark MTC with matching hostname, exact T5.1 negotiated-info tuples, peer trust anchors, and match markers.
 *    2. Mixed-alg server (Ed25519 landmark + P-256 standalone + P-256 X.509 + extraChain/chainStore) selects standalone
 *       for P-256-only clients and landmark when Ed25519 is enabled, sending leaf-only chains for MTC and full chains
 *       for X.509.
 *    3. Wrong hostname, untrusted MTC CA, tampered proof/cosignature, wrong subtree root, missing subtree, and
 *       unconfigured replacement verifyStore fail strictly with the exact expected HITLS_GetVerifyResult error code.
 */
/* BEGIN_CASE */
void UT_PKI_MTC_TLS_STRICT_VERIFY_T51_001(void)
{
#if !defined(HITLS_PKI_MTC) || !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_TLS_MTC) ||                     \
    !defined(HITLS_TLS_FEATURE_INDICATOR) || !defined(HITLS_CRYPTO_ECDSA) || !defined(HITLS_CRYPTO_ED25519) || \
    !defined(HITLS_CRYPTO_SHA256) || !defined(HITLS_CRYPTO_SHA512)
    SKIP_TEST();
#else
    static const uint8_t ecdsaSha256Alg[] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};
    static const uint8_t ed25519AlgDer[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    static const uint8_t caId[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t untrustedCaId[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x09};
    static const uint8_t saPat[] = {0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01,
                                    0x01, 0x03, 0x03, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80};
    static const uint8_t lmPat[] = {0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01,
                                    0x01, 0x03, 0x03, 0x02, 0x02, 0x01, 0x01, 0x2A, 0x80};
    static const uint8_t untrustedSaPat[] = {0x82, 0xDB, 0x4E, 0x82, 0xDB, 0x4E, 0x03, 0x03, 0x01,
                                             0x01, 0x09, 0x09, 0x02, 0x02, 0x00, 0x80, 0x00, 0x80};
    static const uint8_t reqCaOnly[] = {6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t reqLmGrp[] = {9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A};
    static const uint8_t reqBoth[] = {9,    0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01,
                                      0x2A, 6,    0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t rootDnDer[] = {0x30, 0x1C, 0x31, 0x1A, 0x30, 0x18, 0x06, 0x03, 0x55, 0x04,
                                        0x03, 0x0C, 0x11, 'm',  't',  'c',  '-',  'x',  '5',  '0',
                                        '9',  '-',  'f',  'a',  'l',  'l',  'b',  'a',  'c',  'k'};
    static const uint8_t interDnDer[] = {0x30, 0x1A, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04,
                                         0x03, 0x0C, 0x0F, 'm',  't',  'c',  '-',  'x',  '5',  '0',
                                         '9',  '-',  'i',  'n',  't',  'e',  'r',  '1'};
    static const uint8_t leafDnDer[] = {0x30, 0x1B, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
                                        0x03, 0x0C, 0x10, 'm',  't',  'c',  '.',  'e',  'x',  'a',
                                        'm',  'p',  'l',  'e',  '.',  't',  'e',  's',  't'};
    static const uint8_t reqUntrusted[] = {6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x09};
    static const uint8_t reqMiss[] = {3, 0x09, 0x09, 0x09};
    static const uint8_t emptyMarker = 0;

    CRYPT_EAL_PkeyCtx *x509CaKey = NULL, *x509InterKey = NULL, *x509LeafKey = NULL, *x509InterLeafKey = NULL;
    CRYPT_EAL_PkeyCtx *extraKey = NULL;
    CRYPT_EAL_PkeyCtx *mtcCaKey = NULL, *untrustedCaKey = NULL, *saLeafKey = NULL, *lmLeafKey = NULL;
    HITLS_X509_Cert *x509CaCert = NULL, *x509InterCert = NULL, *x509LeafCert = NULL, *x509InterLeafCert = NULL;
    HITLS_X509_Cert *extraCert = NULL, *mtcCaCert = NULL;
    HITLS_X509_Cert *saCert = NULL, *lmCert = NULL;
    HITLS_X509_Cert *badSigSaCert = NULL, *badProofSaCert = NULL, *untrustedSaCert = NULL;
    HITLS_X509_StoreCtx *chainStore = NULL, *verifyStore = NULL, *replacementStore = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL, *wrongRootStore = NULL, *noSubtreeStore = NULL;
    HITLS_Config *sCfg = NULL, *sChainStoreCfg = NULL, *sNoChainCfg = NULL, *negSCfg = NULL, *cCfg = NULL;
    TestDerBuf x509CaDer = {0}, x509InterDer = {0}, x509LeafDer = {0}, x509InterLeafDer = {0};
    TestDerBuf extraDer = {0}, mtcCaDer = {0};
    TestDerBuf saDer = {0}, lmDer = {0}, badSigSaDer = {0}, badProofSaDer = {0}, untrustedSaDer = {0};
    TestDerBuf saProps = {0}, lmProps = {0}, untrustedProps = {0};
    uint8_t *mtcCaSpki = NULL;
    uint32_t mtcCaSpkiLen = 0;
    uint8_t lmAnchorId[32], lmHash[CRYPT_MERKLE_MAX_DIGEST_LEN], wrongLmHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t lmAnchorIdLen = sizeof(lmAnchorId), lmHashLen = sizeof(lmHash);
    uint8_t expectedBothEeIds[64];
    uint32_t expectedBothEeIdsLen = 0;
    LocalTlsResult res = {0};

    (void)CRYPT_EAL_ProviderRandInitCtx(NULL, CRYPT_RAND_SHA256, "provider=default", NULL, 0, NULL);
    ASSERT_EQ(HITLS_CertMethodInit(), HITLS_SUCCESS);
    HITLS_CryptMethodInit();

    x509CaKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    x509InterKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    x509LeafKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    x509InterLeafKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    extraKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    saLeafKey = TestGenEcKeyForTls(CRYPT_ECC_NISTP256);
    mtcCaKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    untrustedCaKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    lmLeafKey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ED25519);
    ASSERT_TRUE(x509CaKey != NULL && x509InterKey != NULL && x509LeafKey != NULL && x509InterLeafKey != NULL &&
                extraKey != NULL && saLeafKey != NULL && mtcCaKey != NULL && untrustedCaKey != NULL &&
                lmLeafKey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(mtcCaKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(untrustedCaKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(lmLeafKey), CRYPT_SUCCESS);

    /* Real X.509 root CA, direct leaf (for extraChain server), intermediate CA + leaf (for chainStore-only server) */
    ASSERT_TRUE(
        BuildSelfSignedCertEx(x509CaKey, CRYPT_MD_SHA256, ecdsaSha256Alg, sizeof(ecdsaSha256Alg), 100u, &x509CaDer));
    ASSERT_TRUE(BuildCaSignedX509ServerCert(x509CaKey, x509LeafKey, CRYPT_MD_SHA256, ecdsaSha256Alg,
                                            sizeof(ecdsaSha256Alg), 101u, &x509LeafDer));
    ASSERT_TRUE(
        BuildSelfSignedCertEx(extraKey, CRYPT_MD_SHA256, ecdsaSha256Alg, sizeof(ecdsaSha256Alg), 102u, &extraDer));
    ASSERT_TRUE(BuildCaSignedX509CertEx(x509CaKey, x509InterKey, CRYPT_MD_SHA256, ecdsaSha256Alg,
                                        sizeof(ecdsaSha256Alg), rootDnDer, sizeof(rootDnDer), interDnDer,
                                        sizeof(interDnDer), true, 103u, &x509InterDer));
    ASSERT_TRUE(BuildCaSignedX509CertEx(x509InterKey, x509InterLeafKey, CRYPT_MD_SHA256, ecdsaSha256Alg,
                                        sizeof(ecdsaSha256Alg), interDnDer, sizeof(interDnDer), leafDnDer,
                                        sizeof(leafDnDer), false, 104u, &x509InterLeafDer));
    BSL_Buffer x509CaBuf = {x509CaDer.data, x509CaDer.len};
    BSL_Buffer x509InterBuf = {x509InterDer.data, x509InterDer.len};
    BSL_Buffer x509LeafBuf = {x509LeafDer.data, x509LeafDer.len};
    BSL_Buffer x509InterLeafBuf = {x509InterLeafDer.data, x509InterLeafDer.len};
    BSL_Buffer extraBuf = {extraDer.data, extraDer.len};
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &x509CaBuf, &x509CaCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &x509InterBuf, &x509InterCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &x509LeafBuf, &x509LeafCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &x509InterLeafBuf, &x509InterLeafCert), HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &extraBuf, &extraCert), HITLS_PKI_SUCCESS);

    /* Real draft-09 RFC 9925 unsigned MTC CA certificate */
    ASSERT_TRUE(EncodeKeySpkiDer(mtcCaKey, &mtcCaSpki, &mtcCaSpkiLen));
    ASSERT_TRUE(BuildMtcCaCertDer(caId, sizeof(caId), mtcCaSpki, mtcCaSpkiLen, ed25519AlgDer, sizeof(ed25519AlgDer),
                                  MTC_MIN_SERIAL, MTC_MAX_SERIAL, true, true, true, true, &mtcCaDer));
    BSL_Buffer mtcCaBuf = {mtcCaDer.data, mtcCaDer.len};
    ASSERT_EQ(HITLS_X509_CertParseBuff(BSL_FORMAT_ASN1, &mtcCaBuf, &mtcCaCert), HITLS_PKI_SUCCESS);

    /* Positive MTC certs: P-256 standalone (signed by MTC CA) + Ed25519 landmark (subtree [2, 3)) */
    ASSERT_TRUE(BuildMtcLeafCert(saLeafKey, (UINT64_C(1) << 48) | 1u, caId, sizeof(caId), CRYPT_MD_SHA256, false,
                                 mtcCaKey, CRYPT_MD_SHA512, &saDer, &saCert, NULL, NULL));
    ASSERT_TRUE(BuildMtcLeafCert(lmLeafKey, (UINT64_C(1) << 48) | 2u, caId, sizeof(caId), CRYPT_MD_SHA256, true, NULL,
                                 CRYPT_MD_SHA512, &lmDer, &lmCert, lmHash, &lmHashLen));
    /* Negative MTC certs: tampered cosig, tampered inclusion-proof sibling hash, untrusted MTC CA */
    ASSERT_TRUE(BuildTamperedStandaloneMtcCert(saLeafKey, (UINT64_C(1) << 48) | 3u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                               mtcCaKey, CRYPT_MD_SHA512, false, &badSigSaDer, &badSigSaCert));
    ASSERT_TRUE(BuildTamperedStandaloneMtcCert(saLeafKey, (UINT64_C(1) << 48) | 0u, caId, sizeof(caId), CRYPT_MD_SHA256,
                                               mtcCaKey, CRYPT_MD_SHA512, true, &badProofSaDer, &badProofSaCert));
    ASSERT_TRUE(BuildMtcLeafCert(saLeafKey, (UINT64_C(1) << 48) | 4u, untrustedCaId, sizeof(untrustedCaId),
                                 CRYPT_MD_SHA256, false, untrustedCaKey, CRYPT_MD_SHA512, &untrustedSaDer,
                                 &untrustedSaCert, NULL, NULL));

    ASSERT_EQ(HITLS_MTC_BuildLandmarkId(caId, sizeof(caId), 1u, 42u, lmAnchorId, &lmAnchorIdLen), HITLS_PKI_SUCCESS);
    ASSERT_TRUE(BuildCertPropsBlob(caId, sizeof(caId), saPat, sizeof(saPat), &saProps));
    ASSERT_TRUE(BuildCertPropsBlob(lmAnchorId, lmAnchorIdLen, lmPat, sizeof(lmPat), &lmProps));
    ASSERT_TRUE(BuildCertPropsBlob(untrustedCaId, sizeof(untrustedCaId), untrustedSaPat, sizeof(untrustedSaPat),
                                   &untrustedProps));
    expectedBothEeIds[0] = (uint8_t)lmAnchorIdLen;
    (void)memcpy(expectedBothEeIds + 1u, lmAnchorId, lmAnchorIdLen);
    expectedBothEeIds[1u + lmAnchorIdLen] = (uint8_t)sizeof(caId);
    (void)memcpy(expectedBothEeIds + 2u + lmAnchorIdLen, caId, sizeof(caId));
    expectedBothEeIdsLen = 2u + lmAnchorIdLen + (uint32_t)sizeof(caId);

    /* Server 1 (extraChain-only, NO chainStore): verifies extraChain does not leak onto MTC */
    sCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sCfg, x509LeafCert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sCfg, x509LeafKey, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_AddExtraChainCert(sCfg, extraCert), HITLS_SUCCESS);
    extraCert = NULL; /* transferred to sCfg extraChain */
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, saCert, saLeafKey, saProps.data,
                                         saProps.len, true),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, lmLeafKey, lmProps.data,
                                         lmProps.len, true),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sCfg, true), HITLS_SUCCESS);

    /* Server 2 (chainStore-only with real intermediate CA, NO extraChain): exercises EncodeCertStore path */
    sChainStoreCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sChainStoreCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sChainStoreCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sChainStoreCfg, x509InterLeafCert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sChainStoreCfg, x509InterLeafKey, true), HITLS_SUCCESS);
    chainStore = HITLS_X509_StoreCtxNew();
    ASSERT_TRUE(chainStore != NULL);
    ASSERT_EQ(HITLS_X509_StoreCtxCtrl(chainStore, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, x509InterCert, 0),
              HITLS_PKI_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetChainStore(sChainStoreCfg, chainStore, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sChainStoreCfg, HITLS_MTC_CERT_MODE_STANDALONE, saCert, saLeafKey,
                                         saProps.data, saProps.len, true),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(sChainStoreCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmCert, lmLeafKey, lmProps.data,
                                         lmProps.len, true),
              HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetMtcSupport(sChainStoreCfg, true), HITLS_SUCCESS);

    /* Control server with x509InterLeafCert but NO chainStore: X.509 must fail without intermediate issuer */
    sNoChainCfg = HITLS_CFG_NewTLS13Config();
    ASSERT_TRUE(sNoChainCfg != NULL);
    ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(sNoChainCfg, false), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCertificate(sNoChainCfg, x509InterLeafCert, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPrivateKey(sNoChainCfg, x509InterLeafKey, true), HITLS_SUCCESS);

    /* Test BOTH D7 client verify-store paths:
     *   path == 0: default certStore via HITLS_CFG_LoadVerifyBuffer + HITLS_MTC_TrustStoreAddCaCert
     *   path == 1: independent verifyStore via HITLS_CFG_SetVerifyStore + HITLS_CFG_AddCertToStore
     *              + HITLS_MTC_TrustStoreLoadCaBuff */
    for (int path = 0; path < 2; path++) {
        cCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(cCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(cCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetVerifyNoneSupport(cCfg, false), HITLS_SUCCESS);

        if (path == 0) {
            ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, x509CaDer.data, x509CaDer.len, TLS_PARSE_FORMAT_ASN1),
                      HITLS_SUCCESS);
        } else {
            verifyStore = HITLS_X509_StoreCtxNew();
            ASSERT_TRUE(verifyStore != NULL);
            ASSERT_EQ(HITLS_CFG_SetVerifyStore(cCfg, verifyStore, true), HITLS_SUCCESS);
            HITLS_X509_StoreCtxFree(verifyStore);
            verifyStore = NULL;
            ASSERT_EQ(HITLS_CFG_AddCertToStore(cCfg, x509CaCert, TLS_CERT_STORE_TYPE_VERIFY, true), HITLS_SUCCESS);
        }
        /* D7: set host & MTC trust snapshot AFTER verify store is in place */
        ASSERT_EQ(HITLS_CFG_SetHost(cCfg, "mtc.example.test"), HITLS_SUCCESS);

        mtcStore = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(mtcStore != NULL);
        if (path == 0) {
            ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, mtcCaCert), HITLS_PKI_SUCCESS);
        } else {
            ASSERT_EQ(HITLS_MTC_TrustStoreLoadCaBuff(mtcStore, &mtcCaBuf, BSL_FORMAT_ASN1), HITLS_PKI_SUCCESS);
        }
        ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u, lmHash, lmHashLen),
                  HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;

        /* Positive 1: No trust_anchors ext -> strict X.509 (peerChain=2 w/ extraCert, verifiedChain=2 [leaf,CA]) */
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.serverPreInfoRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientPreInfoRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(!res.serverPreUseMtc && !res.serverPreUseLandmark && !res.clientPreUseMtc &&
                    !res.clientPreUseLandmark);
        ASSERT_TRUE(!res.serverUseMtc && !res.serverUseLandmark && !res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_TRUE(!res.clientHasEeIds && res.serverPeerIdsLen == 0u);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &x509LeafDer));
        ASSERT_EQ(res.clientPeerChainCount, 2u);
        ASSERT_EQ(res.clientVerifiedChainCount, 2u);
        ASSERT_TRUE(!res.probe.sawClientHelloTrustAnchors && !res.probe.sawEeTrustAnchors &&
                    !res.probe.certEntry0HasTrustAnchors);
        ASSERT_EQ(res.probe.certEntryCount, 2u);

        /* Positive 2: Empty trust_anchors query -> strict X.509 fallback, EE advertises complete [lm, ca] list */
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, &emptyMarker, 0u), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(!res.serverUseMtc && !res.serverUseLandmark && !res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_TRUE(res.clientHasEeIds && res.clientEeIdsLen == expectedBothEeIdsLen);
        ASSERT_EQ(memcmp(res.clientEeIds, expectedBothEeIds, expectedBothEeIdsLen), 0);
        ASSERT_EQ(res.serverPeerIdsLen, 0u);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &x509LeafDer));
        ASSERT_EQ(res.clientPeerChainCount, 2u);
        ASSERT_EQ(res.clientVerifiedChainCount, 2u);
        ASSERT_TRUE(res.probe.sawClientHelloTrustAnchors && res.probe.sawEeTrustAnchors &&
                    !res.probe.certEntry0HasTrustAnchors);

        /* Positive 3: Non-matching ID -> strict X.509 fallback, EE matches complete [lm, ca], no cert marker */
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc && res.clientHasEeIds);
        ASSERT_EQ(res.clientEeIdsLen, expectedBothEeIdsLen);
        ASSERT_EQ(memcmp(res.clientEeIds, expectedBothEeIds, expectedBothEeIdsLen), 0);
        ASSERT_EQ(res.serverPeerIdsLen, sizeof(reqMiss));
        ASSERT_EQ(memcmp(res.serverPeerIds, reqMiss, sizeof(reqMiss)), 0);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &x509LeafDer));
        ASSERT_EQ(res.clientPeerChainCount, 2u);
        ASSERT_EQ(res.clientVerifiedChainCount, 2u);
        ASSERT_TRUE(res.probe.sawEeTrustAnchors && !res.probe.certEntry0HasTrustAnchors);

        /* Positive 3b: chainStore-only server (NO extraChain) vs no-chain control */
        ASSERT_NE(RunLocalTlsPair(sNoChainCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &x509InterLeafDer));

        ASSERT_EQ(RunLocalTlsPair(sChainStoreCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(!res.serverUseMtc && !res.clientUseMtc);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &x509InterLeafDer));
        ASSERT_EQ(res.clientPeerChainCount, 2u);
        ASSERT_EQ(res.clientVerifiedChainCount, 3u);
        ASSERT_EQ(res.probe.certEntryCount, 2u);

        /* Positive 4: Mixed-alg (P-256-only client requesting both landmark + standalone) ->
         *             skips Ed25519 landmark, selects P-256 standalone, leaf-only peer & verified chains */
        uint16_t onlyP256[] = {CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256};
        ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, onlyP256, 1u), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqBoth, sizeof(reqBoth)), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &saDer));
        ASSERT_EQ(res.clientPeerChainCount, 1u);
        ASSERT_EQ(res.clientVerifiedChainCount, 1u);
        ASSERT_EQ(res.clientEeIdsLen, sizeof(reqCaOnly));
        ASSERT_EQ(memcmp(res.clientEeIds, reqCaOnly, sizeof(reqCaOnly)), 0);
        ASSERT_TRUE(res.probe.sawEeTrustAnchors && res.probe.certEntry0HasTrustAnchors &&
                    res.probe.certEntry0TrustAnchorsLen == 0u);
        ASSERT_EQ(res.probe.certEntryCount, 1u);

        /* Positive 4b: standalone MTC on chainStore-only server is also leaf-only */
        ASSERT_EQ(RunLocalTlsPair(sChainStoreCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &saDer));
        ASSERT_EQ(res.clientPeerChainCount, 1u);
        ASSERT_EQ(res.clientVerifiedChainCount, 1u);
        ASSERT_EQ(res.probe.certEntryCount, 1u);

        /* Positive 5: Ed25519 + P-256 client requesting both -> prefers Ed25519 landmark (leaf-only) */
        uint16_t bothSigAlgs[] = {CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256, CERT_SIG_SCHEME_ED25519};
        ASSERT_EQ(HITLS_CFG_SetSignature(cCfg, bothSigAlgs, 2u), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqBoth, sizeof(reqBoth)), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_EQ(res.serverSignScheme, CERT_SIG_SCHEME_ED25519);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &lmDer));
        ASSERT_EQ(res.clientPeerChainCount, 1u);
        ASSERT_EQ(res.clientVerifiedChainCount, 1u);
        ASSERT_EQ(res.clientEeIdsLen, expectedBothEeIdsLen);
        ASSERT_EQ(memcmp(res.clientEeIds, expectedBothEeIds, expectedBothEeIdsLen), 0);
        ASSERT_TRUE(res.probe.sawEeTrustAnchors && res.probe.certEntry0HasTrustAnchors &&
                    res.probe.certEntry0TrustAnchorsLen == 0u);
        ASSERT_EQ(res.probe.certEntryCount, 1u);

        /* Positive 5b: landmark MTC on chainStore-only server is also leaf-only */
        ASSERT_EQ(RunLocalTlsPair(sChainStoreCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &lmDer));
        ASSERT_EQ(res.clientPeerChainCount, 1u);
        ASSERT_EQ(res.clientVerifiedChainCount, 1u);
        ASSERT_EQ(res.probe.certEntryCount, 1u);

        /* Negative 1: Wrong hostname fails strictly on X.509, standalone MTC, and landmark MTC (assert served DER) */
        ASSERT_EQ(HITLS_CFG_SetHost(cCfg, "wrong.example.test"), HITLS_SUCCESS);
        const struct {
            const uint8_t *req;
            uint32_t reqLen;
            const TestDerBuf *expectDer;
        } hostNegCases[] = {
            {reqMiss, sizeof(reqMiss), &x509LeafDer},
            {reqCaOnly, sizeof(reqCaOnly), &saDer},
            {reqLmGrp, sizeof(reqLmGrp), &lmDer},
        };
        for (uint32_t i = 0; i < sizeof(hostNegCases) / sizeof(hostNegCases[0]); i++) {
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, hostNegCases[i].req, hostNegCases[i].reqLen),
                      HITLS_SUCCESS);
            ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
            ASSERT_NE(res.clientRet, HITLS_SUCCESS);
            ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
            ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
            ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, hostNegCases[i].expectDer));
        }
        ASSERT_EQ(HITLS_CFG_SetHost(cCfg, "mtc.example.test"), HITLS_SUCCESS);

        /* Negative 2: Untrusted MTC CA rejected strictly with HITLS_MTC_ERR_PROOF_VERIFY_FAIL */
        negSCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(negSCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(negSCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(negSCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(negSCfg, HITLS_MTC_CERT_MODE_STANDALONE, untrustedSaCert, saLeafKey,
                                             untrustedProps.data, untrustedProps.len, true),
                  HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqUntrusted, sizeof(reqUntrusted)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(negSCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &untrustedSaDer));
        HITLS_CFG_FreeConfig(negSCfg);
        negSCfg = NULL;

        /* Negative 3a: Tampered cosigner signature rejected strictly with HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL */
        negSCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(negSCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(negSCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(negSCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(negSCfg, HITLS_MTC_CERT_MODE_STANDALONE, badSigSaCert, saLeafKey,
                                             saProps.data, saProps.len, true),
                  HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(negSCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &badSigSaDer));
        HITLS_CFG_FreeConfig(negSCfg);
        negSCfg = NULL;

        /* Negative 3b: Tampered inclusion proof sibling hash rejected with HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL */
        negSCfg = HITLS_CFG_NewTLS13Config();
        ASSERT_TRUE(negSCfg != NULL);
        ASSERT_EQ(HITLS_CFG_SetClientVerifySupport(negSCfg, false), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcSupport(negSCfg, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcCertAndKey(negSCfg, HITLS_MTC_CERT_MODE_STANDALONE, badProofSaCert, saLeafKey,
                                             saProps.data, saProps.len, true),
                  HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(negSCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &badProofSaDer));
        HITLS_CFG_FreeConfig(negSCfg);
        negSCfg = NULL;

        /* Negative 4: Wrong trusted subtree root hash rejected strictly with HITLS_MTC_ERR_LANDMARK_MISMATCH */
        (void)memcpy(wrongLmHash, lmHash, lmHashLen);
        wrongLmHash[0] ^= 0x55u;
        wrongRootStore = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(wrongRootStore != NULL);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(wrongRootStore, mtcCaCert), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(wrongRootStore, caId, sizeof(caId), 1u, 2u, 3u, wrongLmHash,
                                                        lmHashLen),
                  HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, wrongRootStore), HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(wrongRootStore);
        wrongRootStore = NULL;
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_MTC_ERR_LANDMARK_MISMATCH);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &lmDer));

        /* Negative 5: Missing trusted subtree for signatureless landmark -> HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL */
        noSubtreeStore = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(noSubtreeStore != NULL);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(noSubtreeStore, mtcCaCert), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, noSubtreeStore), HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(noSubtreeStore);
        noSubtreeStore = NULL;
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &lmDer));

        /* D7 store replacement check on BOTH path == 0 (certStore) and path == 1 (verifyStore):
         * Replacing active store clears prior CA + host + MTC snapshot; reconfiguring restores strict verify. */
        replacementStore = HITLS_X509_StoreCtxNew();
        ASSERT_TRUE(replacementStore != NULL);
        if (path == 0) {
            ASSERT_EQ(HITLS_CFG_SetCertStore(cCfg, replacementStore, true), HITLS_SUCCESS);
        } else {
            ASSERT_EQ(HITLS_CFG_SetVerifyStore(cCfg, replacementStore, true), HITLS_SUCCESS);
        }
        HITLS_X509_StoreCtxFree(replacementStore);
        replacementStore = NULL;

        /* Fresh unconfigured store rejects standalone MTC (no MTC snapshot) and X.509 (untrusted self-signed root) */
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_MTC_ERR_INVALID_PARAM);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &saDer));

        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
        ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_NE(res.clientRet, HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_X509_ERR_VFY_SELF_SIGNED_CERT_IN_CHAIN);
        ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, &x509LeafDer));

        /* Re-configure CA + host + MTC trust snapshot on replaced store */
        if (path == 0) {
            ASSERT_EQ(HITLS_CFG_LoadVerifyBuffer(cCfg, x509CaDer.data, x509CaDer.len, TLS_PARSE_FORMAT_ASN1),
                      HITLS_SUCCESS);
        } else {
            ASSERT_EQ(HITLS_CFG_AddCertToStore(cCfg, x509CaCert, TLS_CERT_STORE_TYPE_VERIFY, true), HITLS_SUCCESS);
        }
        ASSERT_EQ(HITLS_CFG_SetHost(cCfg, "mtc.example.test"), HITLS_SUCCESS);
        mtcStore = HITLS_MTC_TrustStoreNew();
        ASSERT_TRUE(mtcStore != NULL);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddCaCert(mtcStore, mtcCaCert), HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u, lmHash, lmHashLen),
                  HITLS_PKI_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore), HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;

        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &x509LeafDer));
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(res.serverUseMtc && !res.serverUseLandmark && res.clientUseMtc);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &saDer));
        ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)), HITLS_SUCCESS);
        ASSERT_EQ(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
        ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
        ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_SUCCESS);
        ASSERT_TRUE(res.serverUseMtc && res.serverUseLandmark && res.clientUseMtc && !res.clientUseLandmark);
        ASSERT_TRUE(CheckLocalTlsStrictLeafDer(&res, &lmDer));

        /* Wrong hostname after store replacement still fails strictly across all 3 modes */
        ASSERT_EQ(HITLS_CFG_SetHost(cCfg, "wrong.example.test"), HITLS_SUCCESS);
        for (uint32_t i = 0; i < sizeof(hostNegCases) / sizeof(hostNegCases[0]); i++) {
            ASSERT_EQ(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, hostNegCases[i].req, hostNegCases[i].reqLen),
                      HITLS_SUCCESS);
            ASSERT_NE(RunLocalTlsPair(sCfg, cCfg, &res), HITLS_SUCCESS);
            ASSERT_NE(res.clientRet, HITLS_SUCCESS);
            ASSERT_EQ(res.clientVerifyResultApiRet, HITLS_SUCCESS);
            ASSERT_EQ((int32_t)res.clientVerifyResult, HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
            ASSERT_TRUE(CheckLocalTlsWireLeafDer(&res, hostNegCases[i].expectDer));
        }

        HITLS_CFG_FreeConfig(cCfg);
        cCfg = NULL;
    }

EXIT:
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(negSCfg);
    HITLS_CFG_FreeConfig(sNoChainCfg);
    HITLS_CFG_FreeConfig(sChainStoreCfg);
    HITLS_CFG_FreeConfig(sCfg);
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_MTC_TrustStoreFree(wrongRootStore);
    HITLS_MTC_TrustStoreFree(noSubtreeStore);
    HITLS_X509_StoreCtxFree(chainStore);
    HITLS_X509_StoreCtxFree(verifyStore);
    HITLS_X509_StoreCtxFree(replacementStore);
    HITLS_X509_CertFree(x509CaCert);
    HITLS_X509_CertFree(x509InterCert);
    HITLS_X509_CertFree(x509LeafCert);
    HITLS_X509_CertFree(x509InterLeafCert);
    HITLS_X509_CertFree(extraCert);
    HITLS_X509_CertFree(mtcCaCert);
    HITLS_X509_CertFree(saCert);
    HITLS_X509_CertFree(lmCert);
    HITLS_X509_CertFree(badSigSaCert);
    HITLS_X509_CertFree(badProofSaCert);
    HITLS_X509_CertFree(untrustedSaCert);
    CRYPT_EAL_PkeyFreeCtx(x509CaKey);
    CRYPT_EAL_PkeyFreeCtx(x509InterKey);
    CRYPT_EAL_PkeyFreeCtx(x509LeafKey);
    CRYPT_EAL_PkeyFreeCtx(x509InterLeafKey);
    CRYPT_EAL_PkeyFreeCtx(extraKey);
    CRYPT_EAL_PkeyFreeCtx(mtcCaKey);
    CRYPT_EAL_PkeyFreeCtx(untrustedCaKey);
    CRYPT_EAL_PkeyFreeCtx(saLeafKey);
    CRYPT_EAL_PkeyFreeCtx(lmLeafKey);
    BSL_SAL_FREE(mtcCaSpki);
    DerBufFree(&x509CaDer);
    DerBufFree(&x509InterDer);
    DerBufFree(&x509LeafDer);
    DerBufFree(&x509InterLeafDer);
    DerBufFree(&extraDer);
    DerBufFree(&mtcCaDer);
    DerBufFree(&saDer);
    DerBufFree(&lmDer);
    DerBufFree(&badSigSaDer);
    DerBufFree(&badProofSaDer);
    DerBufFree(&untrustedSaDer);
    DerBufFree(&saProps);
    DerBufFree(&lmProps);
    DerBufFree(&untrustedProps);
#endif
}
/* END_CASE */
