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
#include <string.h>
#include "crypt_eal_md.h"
#include "crypt_errno.h"
#include "crypt_algid.h"
#include "bsl_sal.h"
#include "bsl_err.h"
#include "bsl_params.h"
#include "crypt_params_key.h"
#include "crypt_merkle.h"
#include "crypto_test_util.h"
#ifdef HITLS_CRYPTO_PROVIDER
#include "crypt_eal_provider.h"
#include "crypt_eal_implprovider.h"
#endif
/* END_HEADER */

#if defined(HITLS_CRYPTO_MERKLE) && defined(HITLS_CRYPTO_SHA256)

#define MERKLE_MAX_DIGEST_LEN 64

static int32_t ComputePrefixedHash(CRYPT_MD_AlgId mdAlgId, uint8_t prefix,
                                   const uint8_t *a, uint32_t aLen,
                                   const uint8_t *b, uint32_t bLen,
                                   uint8_t *out, uint32_t outLen)
{
    CRYPT_EAL_MdCtx *mdCtx = CRYPT_EAL_MdNewCtx(mdAlgId);
    if (mdCtx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    uint32_t finalLen = outLen;
    int32_t ret = CRYPT_EAL_MdInit(mdCtx);
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1);
    }
    if (ret == CRYPT_SUCCESS && aLen > 0) {
        ret = CRYPT_EAL_MdUpdate(mdCtx, a, aLen);
    }
    if (ret == CRYPT_SUCCESS && bLen > 0) {
        ret = CRYPT_EAL_MdUpdate(mdCtx, b, bLen);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdFinal(mdCtx, out, &finalLen);
    }
    CRYPT_EAL_MdFreeCtx(mdCtx);
    if (ret == CRYPT_SUCCESS && finalLen != outLen) {
        return CRYPT_INVALID_ARG;
    }
    return ret;
}

static int32_t EvalDraft09InclusionProof(CRYPT_MD_AlgId mdAlgId, uint32_t digestLen,
                                         const uint8_t *leafHash,
                                         const uint8_t *proofNodes, uint32_t pathLen,
                                         uint64_t index, uint64_t leafCount,
                                         uint8_t *rootOut)
{
    if (leafCount == 0 || index >= leafCount) {
        return CRYPT_INVALID_ARG;
    }
    uint64_t fn = index;
    uint64_t sn = leafCount - 1;
    uint8_t r[MERKLE_MAX_DIGEST_LEN];
    (void)memcpy(r, leafHash, digestLen);
    for (uint32_t i = 0; i < pathLen; i++) {
        if (sn == 0) {
            return CRYPT_INVALID_ARG;
        }
        const uint8_t *p = proofNodes + (uint64_t)i * digestLen;
        int32_t ret;
        if ((fn & 1u) != 0 || fn == sn) {
            ret = ComputePrefixedHash(mdAlgId, CRYPT_MERKLE_NODE_PREFIX,
                                      p, digestLen, r, digestLen, r, digestLen);
            while ((fn & 1u) == 0 && fn != 0) {
                fn >>= 1;
                sn >>= 1;
            }
        } else {
            ret = ComputePrefixedHash(mdAlgId, CRYPT_MERKLE_NODE_PREFIX,
                                      r, digestLen, p, digestLen, r, digestLen);
        }
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        fn >>= 1;
        sn >>= 1;
    }
    if (sn != 0) {
        return CRYPT_INVALID_ARG;
    }
    (void)memcpy(rootOut, r, digestLen);
    return CRYPT_SUCCESS;
}

#ifdef HITLS_CRYPTO_PROVIDER
#define MERKLE_OBS_PROV_NAME "merkle_obs"
#define MERKLE_OBS_PROV_ATTR "provider=merkle_obs"

typedef struct {
    uint32_t newCount;
    uint32_t initCount;
    uint32_t updateCount;
    uint32_t finalCount;
    uint32_t freeCount;
    uint32_t failOnInitAt;
    int32_t getParamRet;
    int32_t failRet;
} MerkleObsState;

static MerkleObsState g_merkleObs = { 0 };

static void MerkleObsReset(void)
{
    (void)memset(&g_merkleObs, 0, sizeof(g_merkleObs));
}

static void *MerkleObsMdNewCtx(void *provCtx, int32_t algId)
{
    (void)provCtx;
    if (algId != CRYPT_MD_SHA256) {
        return NULL;
    }
    g_merkleObs.newCount++;
    return CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
}

static int32_t MerkleObsMdInit(void *ctx, BSL_Param *param)
{
    (void)param;
    g_merkleObs.initCount++;
    if (g_merkleObs.failOnInitAt != 0 && g_merkleObs.initCount == g_merkleObs.failOnInitAt) {
        return g_merkleObs.failRet;
    }
    return CRYPT_EAL_MdInit((CRYPT_EAL_MdCtx *)ctx);
}

static int32_t MerkleObsMdUpdate(void *ctx, const uint8_t *input, uint32_t len)
{
    g_merkleObs.updateCount++;
    return CRYPT_EAL_MdUpdate((CRYPT_EAL_MdCtx *)ctx, input, len);
}

static int32_t MerkleObsMdFinal(void *ctx, uint8_t *out, uint32_t *outLen)
{
    g_merkleObs.finalCount++;
    return CRYPT_EAL_MdFinal((CRYPT_EAL_MdCtx *)ctx, out, outLen);
}

static int32_t MerkleObsMdDeinit(void *ctx)
{
    return CRYPT_EAL_MdDeinit((CRYPT_EAL_MdCtx *)ctx);
}

static void *MerkleObsMdDupCtx(const void *ctx)
{
    return CRYPT_EAL_MdDupCtx((const CRYPT_EAL_MdCtx *)ctx);
}

static int32_t MerkleObsMdCopyCtx(void *dst, const void *src)
{
    return CRYPT_EAL_MdCopyCtx((CRYPT_EAL_MdCtx *)dst, (const CRYPT_EAL_MdCtx *)src);
}

static void MerkleObsMdFreeCtx(void *ctx)
{
    g_merkleObs.freeCount++;
    CRYPT_EAL_MdFreeCtx((CRYPT_EAL_MdCtx *)ctx);
}

static int32_t MerkleObsMdGetParam(void *ctx, BSL_Param *param)
{
    (void)ctx;
    if (g_merkleObs.getParamRet != CRYPT_SUCCESS) {
        return g_merkleObs.getParamRet;
    }
    if (param == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint16_t mdSize = 32;
    uint16_t blockSize = 64;
    int32_t ret = CRYPT_INVALID_ARG;
    for (BSL_Param *p = param; p->key != 0; p++) {
        if (p->key == CRYPT_PARAM_MD_DIGEST_SIZE) {
            ret = BSL_PARAM_SetValue(p, CRYPT_PARAM_MD_DIGEST_SIZE, BSL_PARAM_TYPE_UINT16,
                                     &mdSize, sizeof(mdSize));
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
    }
    return ret;
}

static const CRYPT_EAL_Func g_merkleObsSha256Funcs[] = {
    { CRYPT_EAL_IMPLMD_NEWCTX, MerkleObsMdNewCtx },
    { CRYPT_EAL_IMPLMD_INITCTX, MerkleObsMdInit },
    { CRYPT_EAL_IMPLMD_UPDATE, MerkleObsMdUpdate },
    { CRYPT_EAL_IMPLMD_FINAL, MerkleObsMdFinal },
    { CRYPT_EAL_IMPLMD_DEINITCTX, MerkleObsMdDeinit },
    { CRYPT_EAL_IMPLMD_DUPCTX, MerkleObsMdDupCtx },
    { CRYPT_EAL_IMPLMD_COPYCTX, MerkleObsMdCopyCtx },
    { CRYPT_EAL_IMPLMD_GETPARAM, MerkleObsMdGetParam },
    { CRYPT_EAL_IMPLMD_FREECTX, MerkleObsMdFreeCtx },
    CRYPT_EAL_FUNC_END,
};

static const CRYPT_EAL_AlgInfo g_merkleObsMds[] = {
    { CRYPT_MD_SHA256, g_merkleObsSha256Funcs, MERKLE_OBS_PROV_ATTR },
    CRYPT_EAL_ALGINFO_END,
};

static int32_t MerkleObsProvQuery(void *provCtx, int32_t operaId, const CRYPT_EAL_AlgInfo **algInfos)
{
    (void)provCtx;
    if (operaId == CRYPT_EAL_OPERAID_HASH) {
        *algInfos = g_merkleObsMds;
        return CRYPT_SUCCESS;
    }
    return CRYPT_NOT_SUPPORT;
}

static void MerkleObsProvFree(void *provCtx)
{
    (void)provCtx;
}

static CRYPT_EAL_Func g_merkleObsProvOutFuncs[] = {
    { CRYPT_EAL_PROVCB_QUERY, MerkleObsProvQuery },
    { CRYPT_EAL_PROVCB_FREE, MerkleObsProvFree },
    { CRYPT_EAL_PROVCB_CTRL, NULL },
    CRYPT_EAL_FUNC_END,
};

static int32_t MerkleObsProvInit(CRYPT_EAL_ProvMgrCtx *mgrCtx, BSL_Param *param,
                                 CRYPT_EAL_Func *capFuncs, CRYPT_EAL_Func **outFuncs, void **provCtx)
{
    (void)mgrCtx;
    (void)param;
    (void)capFuncs;
    *outFuncs = g_merkleObsProvOutFuncs;
    *provCtx = NULL;
    return CRYPT_SUCCESS;
}
#endif /* HITLS_CRYPTO_PROVIDER */

/**
 * Helper: build a Merkle tree from simple byte-string leaves and retrieve the root.
 * Returns CRYPT_SUCCESS on success and fills root/rootLen.
 */
static int32_t BuildTreeAndGetRoot(CRYPT_MD_AlgId mdAlgId,
                                   const uint8_t **leaves, const uint32_t *leafLens,
                                   uint32_t leafCount,
                                   uint8_t *root, uint32_t *rootLen)
{
    CRYPT_MERKLE_Ctx *ctx = CRYPT_MERKLE_NewCtx(mdAlgId);
    if (ctx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_MERKLE_Build(ctx, leaves, leafLens, leafCount);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_MERKLE_FreeCtx(ctx);
        return ret;
    }
    ret = CRYPT_MERKLE_GetRoot(ctx, root, rootLen);
    CRYPT_MERKLE_FreeCtx(ctx);
    return ret;
}

#endif

/**
 * @test   UT_CRYPTO_MERKLE_001
 * @title  Build tree with single leaf, verify root.
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief
 *    1.Create Merkle tree context with SHA-256, expected result 1.
 *    2.Build tree with a single leaf "hello", expected result 2.
 *    3.Get root hash, expected result 3.
 *    4.Root should equal H(0x00 || "hello"), expected result 4.
 * @expect
 *    1.Context is not NULL.
 *    2.Return CRYPT_SUCCESS.
 *    3.Return CRYPT_SUCCESS, rootLen == 32.
 *    4.Root matches the expected leaf hash.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_001(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;
    CRYPT_EAL_MdCtx *mdCtx = NULL;

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);

    /* Build tree with single leaf */
    const uint8_t leaf[] = "hello";
    const uint8_t *leaves[] = { leaf };
    const uint32_t leafLens[] = { 5 };

    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 1), CRYPT_SUCCESS);

    /* Get root */
    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen, 32);

    /* Manually compute H(0x00 || "hello") */
    mdCtx = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(mdCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    uint8_t prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaf, 5), CRYPT_SUCCESS);
    uint8_t expectedRoot[32];
    uint32_t expectedLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, expectedRoot, &expectedLen), CRYPT_SUCCESS);

    /* For a single-leaf tree, root == leaf hash */
    ASSERT_COMPARE("single leaf root", root, rootLen, expectedRoot, expectedLen);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
    CRYPT_EAL_MdFreeCtx(mdCtx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_002
 * @title  Build tree with power-of-two leaves (4 leaves).
 * @precon nan
 * @brief
 *    1.Create Merkle tree context with SHA-256, expected result 1.
 *    2.Build tree with 4 leaves, expected result 2.
 *    3.Get root, expected result 3.
 *    4.Rebuild same tree and verify roots match, expected result 4.
 * @expect
 *    1.Context is not NULL.
 *    2.Return CRYPT_SUCCESS.
 *    3.Return CRYPT_SUCCESS, rootLen == 32.
 *    4.Roots are identical.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_002(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx1 = NULL;
    CRYPT_MERKLE_Ctx *ctx2 = NULL;

    const uint8_t leaf0[] = "leaf0";
    const uint8_t leaf1[] = "leaf1";
    const uint8_t leaf2[] = "leaf2";
    const uint8_t leaf3[] = "leaf3";
    const uint8_t *leaves[] = { leaf0, leaf1, leaf2, leaf3 };
    const uint32_t leafLens[] = { 5, 5, 5, 5 };

    ctx1 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx1 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx1, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t root1[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen1 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx1, root1, &rootLen1), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen1, 32);

    /* Build the same tree again and verify determinism */
    ctx2 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx2 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx2, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t root2[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen2 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx2, root2, &rootLen2), CRYPT_SUCCESS);

    ASSERT_COMPARE("deterministic root", root1, rootLen1, root2, rootLen2);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx1);
    CRYPT_MERKLE_FreeCtx(ctx2);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_002B
 * @title  Build tree with various power-of-two leaf counts (8, 16).
 * @precon nan
 * @brief
 *    1.Build tree with 8 leaves, expected result 1.
 *    2.Build tree with 16 leaves, expected result 2.
 *    3.Root hashes have correct length, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_SUCCESS.
 *    3.rootLen == 32 for SHA-256.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_002B(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    /* Test with 8 leaves */
    const uint8_t *leaves8[8];
    uint32_t leafLens8[8];
    uint8_t leafData8[8][8];
    for (uint32_t i = 0; i < 8; i++) {
        (void)memset(leafData8[i], (int)i, 8);
        leaves8[i] = leafData8[i];
        leafLens8[i] = 8;
    }

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves8, leafLens8, 8), CRYPT_SUCCESS);

    uint8_t root8[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen8 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root8, &rootLen8), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen8, 32);
    CRYPT_MERKLE_FreeCtx(ctx);
    ctx = NULL;

    /* Test with 16 leaves */
    const uint8_t *leaves16[16];
    uint32_t leafLens16[16];
    uint8_t leafData16[16][8];
    for (uint32_t i = 0; i < 16; i++) {
        (void)memset(leafData16[i], (int)i, 8);
        leaves16[i] = leafData16[i];
        leafLens16[i] = 8;
    }

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves16, leafLens16, 16), CRYPT_SUCCESS);

    uint8_t root16[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen16 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root16, &rootLen16), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen16, 32);

    /* Roots of 8-leaf and 16-leaf trees should differ */
    ASSERT_TRUE(memcmp(root8, root16, 32) != 0);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_003
 * @title  Build tree with non-power-of-two leaves (3, 7).
 * @precon nan
 * @brief
 *    1.Build tree with 3 leaves, expected result 1.
 *    2.Build tree with 7 leaves, expected result 2.
 *    3.Verify distinct roots for different leaf counts, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_SUCCESS.
 *    3.Root hashes differ.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_003(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    /* 3 leaves */
    const uint8_t l0[] = "a";
    const uint8_t l1[] = "b";
    const uint8_t l2[] = "c";
    const uint8_t *leaves3[] = { l0, l1, l2 };
    const uint32_t lens3[] = { 1, 1, 1 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves3, lens3, 3), CRYPT_SUCCESS);

    uint8_t root3[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen3 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root3, &rootLen3), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen3, 32);
    CRYPT_MERKLE_FreeCtx(ctx);
    ctx = NULL;

    /* 7 leaves */
    const uint8_t *leaves7[7];
    uint32_t lens7[7];
    uint8_t ldata7[7][4];
    for (uint32_t i = 0; i < 7; i++) {
        (void)memset(ldata7[i], (int)(i + 0x41), 4);
        leaves7[i] = ldata7[i];
        lens7[i] = 4;
    }

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves7, lens7, 7), CRYPT_SUCCESS);

    uint8_t root7[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen7 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root7, &rootLen7), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen7, 32);

    /* Different leaf counts must produce different roots */
    ASSERT_TRUE(memcmp(root3, root7, 32) != 0);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_004
 * @title  Generate and verify proof for each leaf in a 16-leaf tree.
 * @precon nan
 * @brief
 *    1.Build tree with 16 leaves, expected result 1.
 *    2.For each leaf index 0..15, generate proof, expected result 2.
 *    3.Verify each proof against the tree root, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.GenProof returns CRYPT_SUCCESS.
 *    3.VerifyProof returns CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_004(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    /* Build a 16-leaf tree */
    const uint8_t *leaves[16];
    uint32_t leafLens[16];
    uint8_t leafData[16][16];
    for (uint32_t i = 0; i < 16; i++) {
        (void)memset(leafData[i], (int)i, 16);
        leaves[i] = leafData[i];
        leafLens[i] = 16;
    }

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 16), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    /* Generate and verify proof for every leaf */
    for (uint32_t i = 0; i < 16; i++) {
        CRYPT_MERKLE_Proof proof;
        (void)memset(&proof, 0, sizeof(proof));
        ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, i, &proof), CRYPT_SUCCESS);
        ASSERT_EQ(proof.leafIndex, i);
        ASSERT_EQ(proof.leafCount, 16);
        ASSERT_TRUE(proof.pathLen > 0);

        /* Verify with raw leaf data */
        ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256,
                  leafData[i], 16, &proof, root, rootLen), CRYPT_SUCCESS);

        CRYPT_MERKLE_FreeProof(&proof);
    }

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_004B
 * @title  Generate and verify proof for each leaf in a non-power-of-two tree (5 leaves).
 * @precon nan
 * @brief
 *    1.Build tree with 5 leaves, expected result 1.
 *    2.For each leaf index 0..4, generate and verify proof, expected result 2.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.GenProof and VerifyProof return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_004B(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t *leaves[5];
    uint32_t leafLens[5];
    uint8_t leafData[5][8];
    for (uint32_t i = 0; i < 5; i++) {
        (void)memset(leafData[i], (int)(i + 0x30), 8);
        leaves[i] = leafData[i];
        leafLens[i] = 8;
    }

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 5), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    for (uint32_t i = 0; i < 5; i++) {
        CRYPT_MERKLE_Proof proof;
        (void)memset(&proof, 0, sizeof(proof));
        ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, i, &proof), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256,
                  leafData[i], 8, &proof, root, rootLen), CRYPT_SUCCESS);
        CRYPT_MERKLE_FreeProof(&proof);
    }

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_005
 * @title  Verify proof with wrong root hash (expect failure).
 * @precon nan
 * @brief
 *    1.Build tree with 4 leaves, expected result 1.
 *    2.Generate proof for leaf 0, expected result 2.
 *    3.Corrupt root hash and verify, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_SUCCESS.
 *    3.VerifyProof returns error (CRYPT_INVALID_ARG).
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_005(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "data0";
    const uint8_t l1[] = "data1";
    const uint8_t l2[] = "data2";
    const uint8_t l3[] = "data3";
    const uint8_t *leaves[] = { l0, l1, l2, l3 };
    const uint32_t leafLens[] = { 5, 5, 5, 5 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    /* Corrupt the root */
    uint8_t wrongRoot[MERKLE_MAX_DIGEST_LEN];
    (void)memcpy(wrongRoot, root, rootLen);
    wrongRoot[0] ^= 0xFF;

    /* Verification should fail */
    ASSERT_TRUE(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256,
                l0, 5, &proof, wrongRoot, rootLen) != CRYPT_SUCCESS);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_006
 * @title  Verify proof with corrupted auth path (expect failure).
 * @precon nan
 * @brief
 *    1.Build tree with 4 leaves and generate proof for leaf 0, expected result 1.
 *    2.Corrupt first byte of the auth path, expected result 2.
 *    3.Verify the corrupted proof, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Path is modified.
 *    3.VerifyProof returns error.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_006(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "item0";
    const uint8_t l1[] = "item1";
    const uint8_t l2[] = "item2";
    const uint8_t l3[] = "item3";
    const uint8_t *leaves[] = { l0, l1, l2, l3 };
    const uint32_t leafLens[] = { 5, 5, 5, 5 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);
    ASSERT_TRUE(proof.path != NULL);
    ASSERT_TRUE(proof.pathLen > 0);

    /* Corrupt the authentication path */
    proof.path[0] ^= 0xFF;

    /* Verification should fail with corrupted path */
    ASSERT_TRUE(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256,
                l0, 5, &proof, root, rootLen) != CRYPT_SUCCESS);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_007
 * @title  Verify proof with wrong leaf data (expect failure).
 * @precon nan
 * @brief
 *    1.Build tree with 4 leaves, expected result 1.
 *    2.Generate proof for leaf 0, expected result 2.
 *    3.Verify proof using wrong leaf data, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_SUCCESS.
 *    3.VerifyProof returns error.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_007(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "realdata0";
    const uint8_t l1[] = "realdata1";
    const uint8_t l2[] = "realdata2";
    const uint8_t l3[] = "realdata3";
    const uint8_t *leaves[] = { l0, l1, l2, l3 };
    const uint32_t leafLens[] = { 9, 9, 9, 9 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    /* Verify with wrong leaf data (use leaf 1 data instead of leaf 0) */
    const uint8_t wrongLeaf[] = "fakedata0";
    ASSERT_TRUE(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256,
                wrongLeaf, 9, &proof, root, rootLen) != CRYPT_SUCCESS);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_008
 * @title  NULL parameter handling for all APIs.
 * @precon nan
 * @brief
 *    1.CRYPT_MERKLE_NewCtx with invalid alg ID, expected result 1.
 *    2.CRYPT_MERKLE_Build with NULL ctx, expected result 2.
 *    3.CRYPT_MERKLE_Build with NULL leaves, expected result 3.
 *    4.CRYPT_MERKLE_Build with NULL leafLens, expected result 4.
 *    5.CRYPT_MERKLE_Build with leafCount=0, expected result 5.
 *    6.CRYPT_MERKLE_BuildFromHashes with NULL ctx, expected result 6.
 *    7.CRYPT_MERKLE_BuildFromHashes with NULL leafHashes, expected result 7.
 *    8.CRYPT_MERKLE_BuildFromHashes with leafCount=0, expected result 8.
 *    9.CRYPT_MERKLE_GetRoot with NULL ctx, expected result 9.
 *    10.CRYPT_MERKLE_GetRoot with NULL root, expected result 10.
 *    11.CRYPT_MERKLE_GetRoot with NULL rootLen, expected result 11.
 *    12.CRYPT_MERKLE_GetRoot before build, expected result 12.
 *    13.CRYPT_MERKLE_GenProof with NULL ctx, expected result 13.
 *    14.CRYPT_MERKLE_GenProof with NULL proof, expected result 14.
 *    15.CRYPT_MERKLE_GenProof before build, expected result 15.
 *    16.CRYPT_MERKLE_GenProof with out-of-range index, expected result 16.
 *    17.CRYPT_MERKLE_VerifyProof with NULL proof, expected result 17.
 *    18.CRYPT_MERKLE_VerifyProof with NULL root, expected result 18.
 *    19.CRYPT_MERKLE_VerifyProofFromHash with NULL leafHash, expected result 19.
 *    20.CRYPT_MERKLE_FreeCtx(NULL) should not crash.
 *    21.CRYPT_MERKLE_FreeProof(NULL) should not crash.
 *    22.CRYPT_MERKLE_GetDigestLen(NULL) returns 0.
 * @expect
 *    1.Return NULL.
 *    2-19.Return appropriate error code.
 *    20-21.No crash.
 *    22.Return 0.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_008(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    /* 1. Invalid algorithm ID */
    ASSERT_TRUE(CRYPT_MERKLE_NewCtx(CRYPT_MD_MAX) == NULL);
    ASSERT_TRUE(CRYPT_MERKLE_NewCtx(-1) == NULL);

    /* Create a valid context for further tests */
    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);

    /* 2-5. CRYPT_MERKLE_Build NULL/invalid args */
    const uint8_t leaf[] = "x";
    const uint8_t *leavesArr[] = { leaf };
    const uint32_t leafLensArr[] = { 1 };

    ASSERT_EQ(CRYPT_MERKLE_Build(NULL, leavesArr, leafLensArr, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, NULL, leafLensArr, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leavesArr, NULL, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leavesArr, leafLensArr, 0), CRYPT_INVALID_ARG);

    /* 6-8. CRYPT_MERKLE_BuildFromHashes NULL/invalid args */
    uint8_t dummyHash[32] = {0};
    ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(NULL, dummyHash, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(ctx, NULL, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(ctx, dummyHash, 0), CRYPT_INVALID_ARG);

    /* 9-12. CRYPT_MERKLE_GetRoot NULL/invalid args */
    uint8_t rootBuf[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(NULL, rootBuf, &rootLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, NULL, &rootLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, rootBuf, NULL), CRYPT_NULL_INPUT);
    /* Tree not built yet */
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, rootBuf, &rootLen), CRYPT_INVALID_ARG);

    /* 13-16. CRYPT_MERKLE_GenProof NULL/invalid args */
    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(NULL, 0, &proof), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, NULL), CRYPT_NULL_INPUT);
    /* Tree not built */
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_INVALID_ARG);

    /* Now build the tree to test index bounds */
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leavesArr, leafLensArr, 1), CRYPT_SUCCESS);
    /* Out of range index (only 1 leaf, index 1 is out of range) */
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 1, &proof), CRYPT_INVALID_ARG);

    /* 17-18. CRYPT_MERKLE_VerifyProof with NULL args */
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaf, 1, NULL, rootBuf, 32), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaf, 1, &proof, NULL, 32), CRYPT_NULL_INPUT);

    /* 19. CRYPT_MERKLE_VerifyProofFromHash with NULL leafHash */
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_SHA256, NULL, 32, &proof, rootBuf, 32), CRYPT_NULL_INPUT);

    /* 20-21. Free with NULL should not crash */
    CRYPT_MERKLE_FreeCtx(NULL);
    CRYPT_MERKLE_FreeProof(NULL);

    /* 22. GetDigestLen with NULL */
    ASSERT_EQ(CRYPT_MERKLE_GetDigestLen(NULL), 0);

    /* GetDigestLen with valid ctx */
    ASSERT_EQ(CRYPT_MERKLE_GetDigestLen(ctx), 32);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_009
 * @title  Build with different hash algorithms (SHA-256, SHA-384, SM3).
 * @precon nan
 * @brief
 *    1.Build and verify with SHA-256, expected result 1.
 *    2.Build and verify with SHA-384, expected result 2.
 *    3.Build and verify with SM3, expected result 3.
 *    4.Roots from different algorithms differ, expected result 4.
 * @expect
 *    1.CRYPT_SUCCESS, rootLen == 32.
 *    2.CRYPT_SUCCESS, rootLen == 48.
 *    3.CRYPT_SUCCESS, rootLen == 32.
 *    4.Roots are different.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_009(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctxSha256 = NULL;
    CRYPT_MERKLE_Ctx *ctxSha384 = NULL;
    CRYPT_MERKLE_Ctx *ctxSm3 = NULL;
#ifdef HITLS_CRYPTO_SHA384
    CRYPT_MERKLE_Proof proof384 = { 0 };
#endif

    const uint8_t l0[] = "test0";
    const uint8_t l1[] = "test1";
    const uint8_t l2[] = "test2";
    const uint8_t l3[] = "test3";
    const uint8_t *leaves[] = { l0, l1, l2, l3 };
    const uint32_t leafLens[] = { 5, 5, 5, 5 };

    /* SHA-256 */
    ctxSha256 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctxSha256 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_GetDigestLen(ctxSha256), 32);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxSha256, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t rootSha256[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLenSha256 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxSha256, rootSha256, &rootLenSha256), CRYPT_SUCCESS);
    ASSERT_EQ(rootLenSha256, 32);

    /* SHA-384 */
#ifdef HITLS_CRYPTO_SHA384
    ctxSha384 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA384);
    ASSERT_TRUE(ctxSha384 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_GetDigestLen(ctxSha384), 48);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxSha384, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t rootSha384[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLenSha384 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxSha384, rootSha384, &rootLenSha384), CRYPT_SUCCESS);
    ASSERT_EQ(rootLenSha384, 48);
    ASSERT_TRUE(rootLenSha256 != rootLenSha384);

    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxSha384, 2, &proof384), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA384, l2, 5, &proof384, rootSha384, rootLenSha384), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof384);
#else
    ctxSha384 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA384);
    ASSERT_TRUE(ctxSha384 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxSha384, leaves, leafLens, 4), CRYPT_EAL_ERR_ALGID);
#endif

    /* SM3 */
#ifdef HITLS_CRYPTO_SM3
    ctxSm3 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SM3);
    ASSERT_TRUE(ctxSm3 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_GetDigestLen(ctxSm3), 32);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxSm3, leaves, leafLens, 4), CRYPT_SUCCESS);

    uint8_t rootSm3[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLenSm3 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxSm3, rootSm3, &rootLenSm3), CRYPT_SUCCESS);
    ASSERT_EQ(rootLenSm3, 32);

    /* SHA-256 root and SM3 root should differ (same data, different algorithm) */
    ASSERT_TRUE(memcmp(rootSha256, rootSm3, 32) != 0);
#else
    ctxSm3 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SM3);
    ASSERT_TRUE(ctxSm3 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxSm3, leaves, leafLens, 4), CRYPT_EAL_ERR_ALGID);
#endif

EXIT:
#ifdef HITLS_CRYPTO_SHA384
    CRYPT_MERKLE_FreeProof(&proof384);
#endif
    CRYPT_MERKLE_FreeCtx(ctxSha256);
    CRYPT_MERKLE_FreeCtx(ctxSha384);
    CRYPT_MERKLE_FreeCtx(ctxSm3);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_010
 * @title  Medium-size tree (256 leaves) build and proof verification.
 * @precon nan
 * @brief
 *    1.Build tree with 256 leaves, expected result 1.
 *    2.Generate and verify proof for first, last, and a middle leaf, expected result 2.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.All proofs verify successfully.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_010(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;
    uint8_t *leafBuf = NULL;

    /* We use 256 leaves, each 4 bytes, to keep runtime reasonable in all environments. */
    const uint32_t numLeaves = 256;
    const uint32_t leafSize = 4;

    leafBuf = BSL_SAL_Malloc(numLeaves * leafSize);
    ASSERT_TRUE(leafBuf != NULL);

    const uint8_t *leaves[256];
    uint32_t leafLens[256];
    for (uint32_t i = 0; i < numLeaves; i++) {
        leafBuf[i * leafSize + 0] = (uint8_t)((i >> 24) & 0xFF);
        leafBuf[i * leafSize + 1] = (uint8_t)((i >> 16) & 0xFF);
        leafBuf[i * leafSize + 2] = (uint8_t)((i >> 8) & 0xFF);
        leafBuf[i * leafSize + 3] = (uint8_t)(i & 0xFF);
        leaves[i] = leafBuf + i * leafSize;
        leafLens[i] = leafSize;
    }

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, numLeaves), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    /* Verify proof for leaf 0 (first) */
    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaves[0], leafSize,
              &proof, root, rootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);

    /* Verify proof for leaf 255 (last) */
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, numLeaves - 1, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaves[numLeaves - 1], leafSize,
              &proof, root, rootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);

    /* Verify proof for leaf 128 (middle) */
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 128, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaves[128], leafSize,
              &proof, root, rootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
    BSL_SAL_Free(leafBuf);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_011
 * @title  Pre-hashed leaf build matches raw leaf build.
 * @precon nan
 * @brief
 *    1.Build tree from raw leaves using CRYPT_MERKLE_Build, expected result 1.
 *    2.Manually compute leaf hashes H(0x00||leaf), expected result 2.
 *    3.Build tree from pre-hashed leaves using CRYPT_MERKLE_BuildFromHashes, expected result 3.
 *    4.Compare root hashes, expected result 4.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.All hashes computed successfully.
 *    3.Return CRYPT_SUCCESS.
 *    4.Roots are identical.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_011(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx1 = NULL;
    CRYPT_MERKLE_Ctx *ctx2 = NULL;
    uint8_t *preHashedLeaves = NULL;

    const uint8_t l0[] = "alpha";
    const uint8_t l1[] = "beta";
    const uint8_t l2[] = "gamma";
    const uint8_t *leaves[] = { l0, l1, l2 };
    const uint32_t leafLens[] = { 5, 4, 5 };
    const uint32_t numLeaves = 3;

    /* Build from raw leaves */
    ctx1 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx1 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx1, leaves, leafLens, numLeaves), CRYPT_SUCCESS);

    uint8_t root1[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen1 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx1, root1, &rootLen1), CRYPT_SUCCESS);

    /* Manually compute leaf hashes: H(0x00 || leaf_data) */
    const uint32_t digestLen = 32;
    preHashedLeaves = BSL_SAL_Malloc(numLeaves * digestLen);
    ASSERT_TRUE(preHashedLeaves != NULL);

    for (uint32_t i = 0; i < numLeaves; i++) {
        CRYPT_EAL_MdCtx *mdCtx = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
        ASSERT_TRUE(mdCtx != NULL);
        ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
        uint8_t prefix = 0x00;
        ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaves[i], leafLens[i]), CRYPT_SUCCESS);
        uint32_t outLen = digestLen;
        ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, preHashedLeaves + i * digestLen, &outLen), CRYPT_SUCCESS);
        CRYPT_EAL_MdFreeCtx(mdCtx);
    }

    /* Build from pre-hashed leaves */
    ctx2 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx2 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(ctx2, preHashedLeaves, numLeaves), CRYPT_SUCCESS);

    uint8_t root2[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen2 = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx2, root2, &rootLen2), CRYPT_SUCCESS);

    /* Roots must match */
    ASSERT_COMPARE("raw vs pre-hashed root", root1, rootLen1, root2, rootLen2);

    /* Additionally verify proofs from the pre-hashed tree using VerifyProofFromHash */
    for (uint32_t i = 0; i < numLeaves; i++) {
        CRYPT_MERKLE_Proof proof;
        (void)memset(&proof, 0, sizeof(proof));
        ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx2, i, &proof), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_SHA256,
                  preHashedLeaves + i * digestLen, digestLen,
                  &proof, root2, rootLen2), CRYPT_SUCCESS);
        CRYPT_MERKLE_FreeProof(&proof);
    }

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx1);
    CRYPT_MERKLE_FreeCtx(ctx2);
    BSL_SAL_Free(preHashedLeaves);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_012
 * @title  Free proof, free context - no leaks (basic sanity, ASan).
 * @precon nan
 * @brief
 *    1.Build tree, generate proof, free proof, free context, expected result 1.
 *    2.Rebuild tree on the same context (re-use), expected result 2.
 *    3.Free everything, expected result 3.
 * @expect
 *    1.No crash, no leak.
 *    2.Return CRYPT_SUCCESS.
 *    3.No crash, no leak.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_012(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "mem0";
    const uint8_t l1[] = "mem1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 4, 4 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);

    /* Double free of proof should be safe (path is NULL after first free) */
    CRYPT_MERKLE_FreeProof(&proof);

    /* Re-build tree on the same context (tests internal cleanup of old tree) */
    const uint8_t l2[] = "mem2";
    const uint8_t l3[] = "mem3";
    const uint8_t l4[] = "mem4";
    const uint8_t *leaves2[] = { l2, l3, l4 };
    const uint32_t leafLens2[] = { 4, 4, 4 };
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves2, leafLens2, 3), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen, 32);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MERKLE_001
 * @title  RFC 6962 Section 2.1 structure verification: 2-leaf tree manual computation.
 * @precon nan
 * @brief
 *    1.Build tree with 2 leaves, expected result 1.
 *    2.Manually compute: H(0x01 || H(0x00||leaf0) || H(0x00||leaf1)), expected result 2.
 *    3.Compare roots, expected result 3.
 *    4.Generate and verify proofs for both leaves, expected result 4.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Manual computation succeeds.
 *    3.Roots match.
 *    4.Both proofs verify.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MERKLE_001(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;
    CRYPT_EAL_MdCtx *mdCtx = NULL;

    const uint8_t leaf0[] = { 0x00, 0x01, 0x02, 0x03 };
    const uint8_t leaf1[] = { 0x04, 0x05, 0x06, 0x07 };
    const uint8_t *leaves[] = { leaf0, leaf1 };
    const uint32_t leafLens[] = { 4, 4 };

    /* Build tree via API */
    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t apiRoot[MERKLE_MAX_DIGEST_LEN];
    uint32_t apiRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, apiRoot, &apiRootLen), CRYPT_SUCCESS);

    /* Manual computation per RFC 6962: */
    /* leafHash0 = H(0x00 || leaf0) */
    uint8_t leafHash0[32];
    uint8_t leafHash1[32];
    uint32_t hashLen = 32;
    uint8_t prefix;

    mdCtx = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(mdCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaf0, 4), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, leafHash0, &hashLen), CRYPT_SUCCESS);

    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaf1, 4), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, leafHash1, &hashLen), CRYPT_SUCCESS);

    /* rootHash = H(0x01 || leafHash0 || leafHash1) */
    uint8_t manualRoot[32];
    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x01;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leafHash0, 32), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leafHash1, 32), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, manualRoot, &hashLen), CRYPT_SUCCESS);

    /* Compare API root with manually computed root */
    ASSERT_COMPARE("RFC 6962 2-leaf root", apiRoot, apiRootLen, manualRoot, hashLen);

    /* Verify proofs for both leaves */
    CRYPT_MERKLE_Proof proof0;
    (void)memset(&proof0, 0, sizeof(proof0));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof0), CRYPT_SUCCESS);
    ASSERT_EQ(proof0.pathLen, 1);
    /* The sibling in the path should be leafHash1 */
    ASSERT_COMPARE("proof0 sibling", proof0.path, 32, leafHash1, 32);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaf0, 4,
              &proof0, apiRoot, apiRootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof0);

    CRYPT_MERKLE_Proof proof1;
    (void)memset(&proof1, 0, sizeof(proof1));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 1, &proof1), CRYPT_SUCCESS);
    ASSERT_EQ(proof1.pathLen, 1);
    /* The sibling in the path should be leafHash0 */
    ASSERT_COMPARE("proof1 sibling", proof1.path, 32, leafHash0, 32);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaf1, 4,
              &proof1, apiRoot, apiRootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof1);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
    CRYPT_EAL_MdFreeCtx(mdCtx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MERKLE_002
 * @title  RFC 6962 Section 2.1 structure verification: 3-leaf tree manual computation.
 * @precon nan
 * @brief
 *    1.Build tree with 3 leaves, expected result 1.
 *    2.Manually compute using RFC 6962 split: k=2, left=MTH(d0,d1), right=MTH(d2),
 *      root = H(0x01 || MTH(d0,d1) || MTH(d2)), expected result 2.
 *    3.Compare roots, expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Manual computation succeeds.
 *    3.Roots match.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MERKLE_002(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;
    CRYPT_EAL_MdCtx *mdCtx = NULL;

    const uint8_t leaf0[] = { 0xAA };
    const uint8_t leaf1[] = { 0xBB };
    const uint8_t leaf2[] = { 0xCC };
    const uint8_t *leaves[] = { leaf0, leaf1, leaf2 };
    const uint32_t leafLens[] = { 1, 1, 1 };

    /* Build tree via API */
    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 3), CRYPT_SUCCESS);

    uint8_t apiRoot[MERKLE_MAX_DIGEST_LEN];
    uint32_t apiRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, apiRoot, &apiRootLen), CRYPT_SUCCESS);

    /* Manual computation per RFC 6962 for 3 leaves:
     * k = largest power of 2 < 3 = 2
     * Left  = MTH(leaf0, leaf1) = H(0x01 || H(0x00||leaf0) || H(0x00||leaf1))
     * Right = MTH(leaf2)        = H(0x00||leaf2)
     * Root  = H(0x01 || Left || Right)
     */
    mdCtx = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(mdCtx != NULL);
    uint8_t prefix;
    uint32_t hashLen;

    /* Compute leaf hashes */
    uint8_t lh0[32], lh1[32], lh2[32];

    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaf0, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, lh0, &hashLen), CRYPT_SUCCESS);

    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaf1, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, lh1, &hashLen), CRYPT_SUCCESS);

    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leaf2, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, lh2, &hashLen), CRYPT_SUCCESS);

    /* Left subtree: H(0x01 || lh0 || lh1) */
    uint8_t leftHash[32];
    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x01;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, lh0, 32), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, lh1, 32), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, leftHash, &hashLen), CRYPT_SUCCESS);

    /* Right subtree: just lh2 (single leaf) */
    /* Root: H(0x01 || leftHash || lh2) */
    uint8_t manualRoot[32];
    hashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    prefix = 0x01;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, leftHash, 32), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, lh2, 32), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, manualRoot, &hashLen), CRYPT_SUCCESS);

    /* Compare */
    ASSERT_COMPARE("RFC 6962 3-leaf root", apiRoot, apiRootLen, manualRoot, hashLen);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
    CRYPT_EAL_MdFreeCtx(mdCtx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_013
 * @title  GetRoot with insufficient buffer length.
 * @precon nan
 * @brief
 *    1.Build tree with SHA-256 (digestLen=32), expected result 1.
 *    2.Call GetRoot with rootLen=16 (too small), expected result 2.
 *    3.Call GetRoot with rootLen=32 (sufficient), expected result 3.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_INVALID_ARG.
 *    3.Return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_013(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "buftest";
    const uint8_t *leaves[] = { l0 };
    const uint32_t leafLens[] = { 7 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 1), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen;

    /* Too small buffer */
    rootLen = 16;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_INVALID_ARG);

    /* Exactly right size */
    rootLen = 32;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen, 32);

    /* Larger buffer is also fine */
    rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    ASSERT_EQ(rootLen, 32);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_014
 * @title  VerifyProof with invalid algorithm ID.
 * @precon nan
 * @brief
 *    1.Build tree with SHA-256, generate proof, expected result 1.
 *    2.Call VerifyProof with CRYPT_MD_MAX (invalid alg), expected result 2.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_ERR_ALGID.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_014(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "algtest0";
    const uint8_t l1[] = "algtest1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 8, 8 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    /* Verify with invalid algorithm */
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_MAX, l0, 8,
              &proof, root, rootLen), CRYPT_ERR_ALGID);

    /* VerifyProofFromHash with invalid algorithm */
    uint8_t fakeHash[32] = {0};
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_MAX, fakeHash, 32,
              &proof, root, rootLen), CRYPT_ERR_ALGID);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_015
 * @title  VerifyProofFromHash with wrong hash length.
 * @precon nan
 * @brief
 *    1.Build tree with SHA-256, generate proof, expected result 1.
 *    2.Call VerifyProofFromHash with leafHashLen=16 (wrong), expected result 2.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_INVALID_ARG.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_015(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "hashlen0";
    const uint8_t l1[] = "hashlen1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 8, 8 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    /* Wrong hash length */
    uint8_t shortHash[16] = {0};
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_SHA256, shortHash, 16,
              &proof, root, rootLen), CRYPT_INVALID_ARG);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_016
 * @title  Single leaf tree: proof has empty path, verify succeeds.
 * @precon nan
 * @brief
 *    1.Build tree with 1 leaf, expected result 1.
 *    2.Generate proof for leaf 0, expected result 2.
 *    3.Proof pathLen == 0 and path == NULL, expected result 3.
 *    4.Verify proof succeeds, expected result 4.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_SUCCESS.
 *    3.pathLen == 0, path == NULL.
 *    4.Return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_016(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t leaf[] = "solitary";
    const uint8_t *leaves[] = { leaf };
    const uint32_t leafLens[] = { 8 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 1), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(proof.pathLen, 0);
    ASSERT_TRUE(proof.path == NULL);
    ASSERT_EQ(proof.leafIndex, 0);
    ASSERT_EQ(proof.leafCount, 1);

    /* Verify the single-leaf proof */
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaf, 8,
              &proof, root, rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_017
 * @title  VerifyProof with mismatched root length.
 * @precon nan
 * @brief
 *    1.Build tree with SHA-256, generate proof, expected result 1.
 *    2.Call VerifyProof with rootLen=48 (mismatch with SHA-256 digestLen=32), expected result 2.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_INVALID_ARG.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_017(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;

    const uint8_t l0[] = "rootlen0";
    const uint8_t l1[] = "rootlen1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 8, 8 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    /* Wrong root length */
    ASSERT_TRUE(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, 8,
                &proof, root, 48) != CRYPT_SUCCESS);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test   UT_CRYPTO_MERKLE_018
 * @title  Cross-verify: proof from CRYPT_MERKLE_Build verified with CRYPT_MERKLE_VerifyProofFromHash.
 * @precon nan
 * @brief
 *    1.Build tree from raw leaves, expected result 1.
 *    2.Generate proof for leaf 1, expected result 2.
 *    3.Compute leaf hash manually, expected result 3.
 *    4.Verify proof using VerifyProofFromHash, expected result 4.
 * @expect
 *    1.Return CRYPT_SUCCESS.
 *    2.Return CRYPT_SUCCESS.
 *    3.Manual hash computed successfully.
 *    4.Return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_018(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx = NULL;
    CRYPT_EAL_MdCtx *mdCtx = NULL;

    const uint8_t l0[] = "cross0";
    const uint8_t l1[] = "cross1";
    const uint8_t l2[] = "cross2";
    const uint8_t *leaves[] = { l0, l1, l2 };
    const uint32_t leafLens[] = { 6, 6, 6 };

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 3), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 1, &proof), CRYPT_SUCCESS);

    /* Manually compute leaf hash for leaf1: H(0x00 || "cross1") */
    mdCtx = CRYPT_EAL_MdNewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(mdCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_MdInit(mdCtx), CRYPT_SUCCESS);
    uint8_t prefix = 0x00;
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MdUpdate(mdCtx, l1, 6), CRYPT_SUCCESS);
    uint8_t leafHash[32];
    uint32_t leafHashLen = 32;
    ASSERT_EQ(CRYPT_EAL_MdFinal(mdCtx, leafHash, &leafHashLen), CRYPT_SUCCESS);

    /* Verify using pre-hashed API */
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_SHA256, leafHash, 32,
              &proof, root, rootLen), CRYPT_SUCCESS);

    CRYPT_MERKLE_FreeProof(&proof);

EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
    CRYPT_EAL_MdFreeCtx(mdCtx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_019
 * @title Reject a proof whose path contains extra nodes.
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Extend a valid two-leaf proof by one node and verify the resulting path.
 * @expect Return CRYPT_INVALID_ARG instead of accepting a valid prefix.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_019(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    const uint8_t l0[] = "path-extra-0";
    const uint8_t l1[] = "path-extra-1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 12, 12 };
    CRYPT_MERKLE_Ctx *ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof malformed = proof;
    malformed.pathLen++;
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, sizeof(l0) - 1,
        &malformed, root, rootLen), CRYPT_INVALID_ARG);

    CRYPT_MERKLE_FreeProof(&proof);
EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_020
 * @title Reject null and truncated paths for a multi-leaf proof.
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Verify a multi-leaf proof with a missing path and then with too few nodes.
 * @expect Return an error without dereferencing the path.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_020(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    const uint8_t l0[] = "path-null-0";
    const uint8_t l1[] = "path-null-1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 11, 11 };
    CRYPT_MERKLE_Ctx *ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    CRYPT_MERKLE_Proof proof;
    (void)memset(&proof, 0, sizeof(proof));
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);

    CRYPT_MERKLE_Proof malformed = proof;
    malformed.path = NULL;
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, sizeof(l0) - 1,
        &malformed, root, rootLen), CRYPT_NULL_INPUT);
    malformed = proof;
    malformed.pathLen = 0;
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, sizeof(l0) - 1,
        &malformed, root, rootLen), CRYPT_INVALID_ARG);

    CRYPT_MERKLE_FreeProof(&proof);
EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_021
 * @title Handle leaf counts around the uint32 split overflow boundary.
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Verify synthetic paths for leaf counts at and above 2^31.
 * @expect Reject an incorrect root without overflowing or looping forever.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_021(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    static const uint32_t counts[] = { 0x80000000U, 0x80000001U, UINT32_MAX };
    static const uint32_t pathLens[] = { 31, 32, 32 };
    uint8_t leafHash[32] = { 0 };
    uint8_t root[32] = { 0 };
    uint8_t path[CRYPT_MERKLE_MAX_HEIGHT * sizeof(leafHash)] = { 0 };

    for (uint32_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        CRYPT_MERKLE_Proof proof = {
            .leafIndex = 0,
            .leafCount = counts[i],
            .pathLen = pathLens[i],
            .path = path,
            .digestLen = sizeof(leafHash),
        };
        ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_SHA256, leafHash, sizeof(leafHash),
            &proof, root, sizeof(root)), CRYPT_INVALID_ARG);
    }
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_022
 * @title Preserve the previous tree when a rebuild fails.
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Compare the root before and after a failed rebuild from leaf hashes.
 * @expect The original root remains readable and unchanged.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_022(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    const uint8_t l0[] = "rebuild-0";
    const uint8_t l1[] = "rebuild-1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 9, 9 };
    CRYPT_MERKLE_Ctx *ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);

    uint8_t originalRoot[MERKLE_MAX_DIGEST_LEN];
    uint32_t originalRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, originalRoot, &originalRootLen), CRYPT_SUCCESS);

    uint8_t leafHash[32] = { 0 };
    ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(ctx, leafHash, UINT32_MAX), CRYPT_MEM_ALLOC_FAIL);

    uint8_t currentRoot[MERKLE_MAX_DIGEST_LEN];
    uint32_t currentRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, currentRoot, &currentRootLen), CRYPT_SUCCESS);
    ASSERT_EQ(currentRootLen, originalRootLen);
    ASSERT_EQ(memcmp(currentRoot, originalRoot, originalRootLen), 0);
EXIT:
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_023
 * @title Verify leaf-to-root proof node ordering for right-subtree leaves.
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Generate a proof for leaf 2 and compare the siblings against independently computed hashes.
 * @expect For leaf 2 of a 4-leaf tree, path[0] is H(leaf3) and path[1] is H(leaf0, leaf1).
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_023(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    const uint8_t l0[] = "order-0";
    const uint8_t l1[] = "order-1";
    const uint8_t l2[] = "order-2";
    const uint8_t l3[] = "order-3";
    const uint8_t *leaves[] = { l0, l1, l2, l3 };
    const uint32_t leafLens[] = { 7, 7, 7, 7 };
    CRYPT_MERKLE_Ctx *ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    CRYPT_MERKLE_Proof proof2 = { 0 };
    CRYPT_MERKLE_Proof proof3 = { 0 };
    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
    uint8_t h01[MERKLE_MAX_DIGEST_LEN];
    uint32_t h01Len = MERKLE_MAX_DIGEST_LEN;
    uint8_t h2[MERKLE_MAX_DIGEST_LEN];
    uint32_t h2Len = MERKLE_MAX_DIGEST_LEN;
    uint8_t h3[MERKLE_MAX_DIGEST_LEN];
    uint32_t h3Len = MERKLE_MAX_DIGEST_LEN;

    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 4), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    ASSERT_EQ(BuildTreeAndGetRoot(CRYPT_MD_SHA256, leaves, leafLens, 2, h01, &h01Len), CRYPT_SUCCESS);
    ASSERT_EQ(BuildTreeAndGetRoot(CRYPT_MD_SHA256, &leaves[2], &leafLens[2], 1, h2, &h2Len), CRYPT_SUCCESS);
    ASSERT_EQ(BuildTreeAndGetRoot(CRYPT_MD_SHA256, &leaves[3], &leafLens[3], 1, h3, &h3Len), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 2, &proof2), CRYPT_SUCCESS);
    ASSERT_EQ(proof2.pathLen, 2u);
    ASSERT_COMPARE("leaf2 sibling 0 is H(leaf3)", proof2.path, 32, h3, h3Len);
    ASSERT_COMPARE("leaf2 sibling 1 is H(0,1)", proof2.path + 32, 32, h01, h01Len);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l2, 7, &proof2, root, rootLen), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 3, &proof3), CRYPT_SUCCESS);
    ASSERT_EQ(proof3.pathLen, 2u);
    ASSERT_COMPARE("leaf3 sibling 0 is H(leaf2)", proof3.path, 32, h2, h2Len);
    ASSERT_COMPARE("leaf3 sibling 1 is H(0,1)", proof3.path + 32, 32, h01, h01Len);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l3, 7, &proof3, root, rootLen), CRYPT_SUCCESS);
EXIT:
    CRYPT_MERKLE_FreeProof(&proof2);
    CRYPT_MERKLE_FreeProof(&proof3);
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_024
 * @title Verify NewCtxEx owns attrName copy (C15) and failed GenProof preserves output (C22).
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Check provider arguments at context creation and preserve a valid proof across a failed request.
 * @expect The context retains its provider selection. Builds without provider support reject explicit provider
 *         arguments with CRYPT_NOT_SUPPORT. Failed proof generation leaves the previous proof unchanged.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_024(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    char attrBuf[32] = "provider=default";
    const uint8_t l0[] = "attr-0";
    const uint8_t l1[] = "attr-1";
    const uint8_t *leaves[] = { l0, l1 };
    const uint32_t leafLens[] = { 6, 6 };
    CRYPT_MERKLE_Ctx *ctx = NULL;
    CRYPT_MERKLE_Proof proof = { 0 };
    uint8_t root[MERKLE_MAX_DIGEST_LEN];
    uint32_t rootLen = MERKLE_MAX_DIGEST_LEN;
#ifdef HITLS_CRYPTO_PROVIDER
    ctx = CRYPT_MERKLE_NewCtxEx(NULL, CRYPT_MD_SHA256, attrBuf);
    ASSERT_TRUE(ctx != NULL);
    /* Mutate caller's stack attrName after NewCtxEx; ctx must retain its owned copy. */
    (void)memcpy(attrBuf, "provider=invalid", 17);
#else
    /* Without HITLS_CRYPTO_PROVIDER, non-NULL attrName or libCtx must fail closed (no default fallback). */
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    ctx = CRYPT_MERKLE_NewCtxEx(NULL, CRYPT_MD_SHA256, attrBuf);
    ASSERT_TRUE(ctx == NULL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_NOT_SUPPORT);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);
#endif
    ctx = CRYPT_MERKLE_NewCtxEx(attrBuf, CRYPT_MD_SHA256, NULL);
    ASSERT_TRUE(ctx == NULL);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_NOT_SUPPORT);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);
#endif

    ctx = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx != NULL);
#endif
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx, leaves, leafLens, 2), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx, root, &rootLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 0, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, 6, &proof, root, rootLen), CRYPT_SUCCESS);
#ifndef HITLS_CRYPTO_PROVIDER
    uint8_t dummyHash[32] = { 0 };
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(NULL, CRYPT_MD_SHA256, attrBuf, l0, 6, &proof, root, rootLen),
              CRYPT_NOT_SUPPORT);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(attrBuf, CRYPT_MD_SHA256, NULL, l0, 6, &proof, root, rootLen),
              CRYPT_NOT_SUPPORT);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHashEx(NULL, CRYPT_MD_SHA256, attrBuf, dummyHash, sizeof(dummyHash),
                                                 &proof, root, rootLen),
              CRYPT_NOT_SUPPORT);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHashEx(attrBuf, CRYPT_MD_SHA256, NULL, dummyHash, sizeof(dummyHash),
                                                 &proof, root, rootLen),
              CRYPT_NOT_SUPPORT);
#endif

    /* Failed GenProof must not clobber existing valid proof. */
    uint8_t *savedPath = proof.path;
    uint32_t savedPathLen = proof.pathLen;
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx, 99, &proof), CRYPT_INVALID_ARG);
    ASSERT_EQ(proof.path, savedPath);
    ASSERT_EQ(proof.pathLen, savedPathLen);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, 6, &proof, root, rootLen), CRYPT_SUCCESS);
EXIT:
    CRYPT_MERKLE_FreeProof(&proof);
    CRYPT_MERKLE_FreeCtx(ctx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_025
 * @title Isolated custom provider build/gen/verify and unavailable-provider error discipline (C15).
 * @precon Merkle trees, providers and SHA-256 are enabled.
 * @brief Track digest calls while building a tree, generating a proof and verifying it with a selected provider.
 * @expect The selected provider handles each operation and an unavailable provider produces an error.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_025(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    MerkleObsReset();
    CRYPT_EAL_LibCtx *libCtx = NULL;
    CRYPT_EAL_LibCtx *emptyLibCtx = NULL;
    CRYPT_MERKLE_Ctx *ctxDef = NULL;
    CRYPT_MERKLE_Ctx *ctxProv = NULL;
    CRYPT_MERKLE_Ctx *ctxBad = NULL;
    CRYPT_MERKLE_Proof proofDef = { 0 };
    CRYPT_MERKLE_Proof proofProv = { 0 };

    const uint8_t l0[] = "prov-leaf-0";
    const uint8_t l1[] = "prov-leaf-1";
    const uint8_t l3[] = "prov-leaf-3";
    const uint8_t l4[] = "prov-leaf-4";
    const uint8_t *leaves[5] = { l0, l1, NULL, l3, l4 };
    const uint32_t leafLens[5] = { 11, 11, 0, 11, 11 };
    uint8_t preHashed[5 * 32];
    for (uint32_t i = 0; i < 5; i++) {
        ASSERT_EQ(ComputePrefixedHash(CRYPT_MD_SHA256, CRYPT_MERKLE_LEAF_PREFIX,
                                      leaves[i], leafLens[i], NULL, 0,
                                      preHashed + i * 32, 32),
                  CRYPT_SUCCESS);
    }

    /* Reference default tree */
    ctxDef = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctxDef != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxDef, leaves, leafLens, 5), CRYPT_SUCCESS);
    uint8_t defRoot[MERKLE_MAX_DIGEST_LEN];
    uint32_t defRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxDef, defRoot, &defRootLen), CRYPT_SUCCESS);
    ASSERT_EQ(defRootLen, 32u);

    /* Isolated libCtx with ONLY custom observable SHA-256 provider (no default provider) */
    libCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_ProviderRegister(libCtx, MERKLE_OBS_PROV_NAME, MerkleObsProvInit, NULL, NULL),
              CRYPT_SUCCESS);

    /* Deep-copy attrName check on isolated provider */
    char attrBuf[32] = MERKLE_OBS_PROV_ATTR;
    ctxProv = CRYPT_MERKLE_NewCtxEx(libCtx, CRYPT_MD_SHA256, attrBuf);
    ASSERT_TRUE(ctxProv != NULL);
    (void)memcpy(attrBuf, "provider=invalid", 17);

    /* 1. Build via isolated provider: 5 leaves + 4 internal nodes = 9 hashes */
    MerkleObsReset();
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxProv, leaves, leafLens, 5), CRYPT_SUCCESS);
    ASSERT_EQ(g_merkleObs.finalCount, 9u);
    ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);
    uint8_t provRoot[MERKLE_MAX_DIGEST_LEN];
    uint32_t provRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxProv, provRoot, &provRootLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("isolated provider root matches default", provRoot, provRootLen, defRoot, defRootLen);

    /* 2. BuildFromHashes via isolated provider: 4 internal nodes */
    MerkleObsReset();
    ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(ctxProv, preHashed, 5), CRYPT_SUCCESS);
    ASSERT_EQ(g_merkleObs.finalCount, 4u);
    ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);
    provRootLen = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxProv, provRoot, &provRootLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("provider BuildFromHashes root matches default", provRoot, provRootLen, defRoot, defRootLen);

    /* 3. GenProof + VerifyProofEx + VerifyProofFromHashEx for every leaf (including empty leaf 2) */
    for (uint32_t i = 0; i < 5; i++) {
        ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxDef, i, &proofDef), CRYPT_SUCCESS);

        MerkleObsReset();
        ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxProv, i, &proofProv), CRYPT_SUCCESS);
        ASSERT_EQ(g_merkleObs.finalCount, 4u);
        ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);
        ASSERT_EQ(proofProv.pathLen, proofDef.pathLen);
        ASSERT_COMPARE("provider proof path matches default",
                       proofProv.path, proofProv.pathLen * 32u,
                       proofDef.path, proofDef.pathLen * 32u);

        MerkleObsReset();
        ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                             leaves[i], leafLens[i], &proofProv,
                                             provRoot, provRootLen),
                  CRYPT_SUCCESS);
        ASSERT_EQ(g_merkleObs.finalCount, 1u + proofProv.pathLen);
        ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);

        MerkleObsReset();
        ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHashEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                                     preHashed + i * 32, 32, &proofProv,
                                                     provRoot, provRootLen),
                  CRYPT_SUCCESS);
        ASSERT_EQ(g_merkleObs.finalCount, proofProv.pathLen);
        ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);

        CRYPT_MERKLE_FreeProof(&proofDef);
        CRYPT_MERKLE_FreeProof(&proofProv);
    }

    /* Prepare a multi-leaf proof for negative provider tests */
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxDef, 0, &proofDef), CRYPT_SUCCESS);

    /* 4. Unavailable provider in empty libCtx must fail without default fallback or CRYPT_MEM_ALLOC_FAIL */
    emptyLibCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(emptyLibCtx != NULL);
    ctxBad = CRYPT_MERKLE_NewCtxEx(emptyLibCtx, CRYPT_MD_SHA256, NULL);
    ASSERT_TRUE(ctxBad != NULL);
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    int32_t ret = CRYPT_MERKLE_Build(ctxBad, leaves, leafLens, 2);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
#ifdef HITLS_BSL_ERR
    int32_t err;
    while ((err = BSL_ERR_GetError()) != BSL_SUCCESS) {
        ASSERT_NE(err, CRYPT_MEM_ALLOC_FAIL);
    }
#endif
    ret = CRYPT_MERKLE_BuildFromHashes(ctxBad, preHashed, 2);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
    ret = CRYPT_MERKLE_VerifyProofEx(emptyLibCtx, CRYPT_MD_SHA256, NULL,
                                     l0, 11, &proofDef, defRoot, defRootLen);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
    ret = CRYPT_MERKLE_VerifyProofFromHashEx(emptyLibCtx, CRYPT_MD_SHA256, NULL,
                                             preHashed, 32, &proofDef, defRoot, defRootLen);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
    CRYPT_MERKLE_FreeCtx(ctxBad);
    ctxBad = NULL;

    /* 5. Wrong attrName and unsupported algorithm on isolated libCtx must fail (no fallback) */
    ctxBad = CRYPT_MERKLE_NewCtxEx(libCtx, CRYPT_MD_SHA256, "provider=nonexistent");
    ASSERT_TRUE(ctxBad != NULL);
    ret = CRYPT_MERKLE_Build(ctxBad, leaves, leafLens, 2);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
    CRYPT_MERKLE_FreeCtx(ctxBad);
    ctxBad = NULL;

    ctxBad = CRYPT_MERKLE_NewCtxEx(libCtx, CRYPT_MD_SHA384, MERKLE_OBS_PROV_ATTR);
    ASSERT_TRUE(ctxBad != NULL);
    ret = CRYPT_MERKLE_Build(ctxBad, leaves, leafLens, 2);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
    CRYPT_MERKLE_FreeCtx(ctxBad);
    ctxBad = NULL;

    /* 6. Pre-existing caller error preserved & consecutive identical provider failures avoid double push */
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(NULL, NULL, NULL), CRYPT_NULL_INPUT);
    ret = CRYPT_MERKLE_VerifyProofEx(emptyLibCtx, CRYPT_MD_SHA256, NULL,
                                     l0, 11, &proofDef, defRoot, defRootLen);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL && ret != CRYPT_NULL_INPUT);
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_NULL_INPUT);
    uint32_t singleFailCnt = 0;
    while ((err = BSL_ERR_GetError()) != BSL_SUCCESS) {
        ASSERT_NE(err, CRYPT_MEM_ALLOC_FAIL);
        singleFailCnt++;
    }
    ASSERT_TRUE(singleFailCnt >= 1u);

    BSL_ERR_ClearError();
    int32_t ret1 = CRYPT_MERKLE_VerifyProofEx(emptyLibCtx, CRYPT_MD_SHA256, NULL,
                                              l0, 11, &proofDef, defRoot, defRootLen);
    int32_t ret2 = CRYPT_MERKLE_VerifyProofEx(emptyLibCtx, CRYPT_MD_SHA256, NULL,
                                              l0, 11, &proofDef, defRoot, defRootLen);
    ASSERT_TRUE(ret1 != CRYPT_SUCCESS && ret1 != CRYPT_MEM_ALLOC_FAIL);
    ASSERT_EQ(ret2, ret1);
    uint32_t doubleFailCnt = 0;
    while ((err = BSL_ERR_GetError()) != BSL_SUCCESS) {
        ASSERT_NE(err, CRYPT_MEM_ALLOC_FAIL);
        doubleFailCnt++;
    }
    ASSERT_EQ(doubleFailCnt, singleFailCnt * 2u);

    /* Nested caller BSL_ERR_SetMark() must survive both successful and failing Merkle operations */
    BSL_ERR_ClearError();
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(NULL, NULL, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
    MerkleObsReset();
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l0, 11, &proofDef, defRoot, defRootLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_NULL_INPUT);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);

    BSL_ERR_ClearError();
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(NULL, NULL, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(BSL_ERR_SetMark(), BSL_SUCCESS);
    ret = CRYPT_MERKLE_VerifyProofEx(emptyLibCtx, CRYPT_MD_SHA256, NULL,
                                     l0, 11, &proofDef, defRoot, defRootLen);
    ASSERT_TRUE(ret != CRYPT_SUCCESS && ret != CRYPT_MEM_ALLOC_FAIL);
    ASSERT_EQ(BSL_ERR_PopToMark(), BSL_SUCCESS);
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_NULL_INPUT);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);
#endif

    /* 7. Mid-hash provider failure pushes exact single error (both EAL_REPORT=ON and OFF) */
    MerkleObsReset();
    g_merkleObs.failOnInitAt = 1;
    g_merkleObs.failRet = CRYPT_INVALID_ARG;
#ifdef HITLS_BSL_ERR
    BSL_ERR_ClearError();
#endif
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l0, 11, &proofDef, defRoot, defRootLen),
              CRYPT_INVALID_ARG);
    ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);
#ifdef HITLS_BSL_ERR
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);

    /* Consecutive identical mid-hash failures push one entry each while preserving caller stack */
    BSL_ERR_ClearError();
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(NULL, NULL, NULL), CRYPT_NULL_INPUT);
    MerkleObsReset();
    g_merkleObs.failOnInitAt = 1;
    g_merkleObs.failRet = CRYPT_INVALID_ARG;
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l0, 11, &proofDef, defRoot, defRootLen),
              CRYPT_INVALID_ARG);
    MerkleObsReset();
    g_merkleObs.failOnInitAt = 1;
    g_merkleObs.failRet = CRYPT_INVALID_ARG;
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l0, 11, &proofDef, defRoot, defRootLen),
              CRYPT_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_NULL_INPUT);
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);
#endif

    /* 8. NULL leafData with non-zero length is rejected */
    MerkleObsReset();
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         NULL, 5, &proofDef, defRoot, defRootLen),
              CRYPT_NULL_INPUT);

EXIT:
    MerkleObsReset();
    CRYPT_MERKLE_FreeProof(&proofDef);
    CRYPT_MERKLE_FreeProof(&proofProv);
    CRYPT_MERKLE_FreeCtx(ctxDef);
    CRYPT_MERKLE_FreeCtx(ctxProv);
    CRYPT_MERKLE_FreeCtx(ctxBad);
    CRYPT_EAL_LibCtxFree(libCtx);
    CRYPT_EAL_LibCtxFree(emptyLibCtx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_027
 * @brief Check repeated provider lookup errors and initialization errors matching a caller error.
 * @precon Merkle, SHA-256, provider support and the BSL error stack are enabled.
 * @expect Each failure returns its original code and adds exactly one error after the caller's error.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_027(int failGetParam)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_CRYPTO_SHA256) || \
    !defined(HITLS_BSL_ERR)
    (void)failGetParam;
    SKIP_TEST();
#else
    TestMemInit();
    MerkleObsReset();
    CRYPT_MERKLE_Ctx *tree = NULL;
    CRYPT_EAL_LibCtx *libCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_ProviderRegister(libCtx, MERKLE_OBS_PROV_NAME, MerkleObsProvInit, NULL, NULL), CRYPT_SUCCESS);
    tree = CRYPT_MERKLE_NewCtxEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR);
    ASSERT_TRUE(tree != NULL);
    const uint8_t *leaves[] = { (const uint8_t *)"leaf" };
    const uint32_t lengths[] = { 4 };
    uint8_t root[32];
    uint32_t rootLen = sizeof(root);
    BSL_ERR_ClearError();
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(tree, root, &rootLen), CRYPT_INVALID_ARG);
    for (uint32_t attempt = 0; attempt < 3; attempt++) {
        if (failGetParam) {
            g_merkleObs.getParamRet = CRYPT_INVALID_ARG;
        } else {
            g_merkleObs.failOnInitAt = attempt + 1;
            g_merkleObs.failRet = CRYPT_INVALID_ARG;
        }
        ASSERT_EQ(CRYPT_MERKLE_Build(tree, leaves, lengths, 1), CRYPT_INVALID_ARG);
    }
    ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);
    for (uint32_t attempt = 0; attempt < 3; attempt++) {
        ASSERT_EQ(BSL_ERR_GetLastError(), CRYPT_INVALID_ARG);
    }
    ASSERT_EQ(BSL_ERR_GetError(), CRYPT_INVALID_ARG);
    ASSERT_EQ(BSL_ERR_GetError(), BSL_SUCCESS);
EXIT:
    BSL_ERR_ClearError();
    MerkleObsReset();
    CRYPT_MERKLE_FreeCtx(tree);
    CRYPT_EAL_LibCtxFree(libCtx);
#endif
}
/* END_CASE */

/**
 * @test UT_CRYPTO_MERKLE_026
 * @title Verify CRYPT_MERKLE_GenProof reuse-after-clean, reuse-after-fail (pre/post-alloc), and no leaks (C22).
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Reuse a proof after cleanup and after generation fails at different stages.
 * @expect Cleanup leaves the proof empty and a subsequent valid request succeeds.
 */
/* BEGIN_CASE */
void UT_CRYPTO_MERKLE_026(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctx5 = NULL;
    CRYPT_MERKLE_Ctx *ctx1 = NULL;
    CRYPT_MERKLE_Proof proof = { 0 };
#ifdef HITLS_CRYPTO_PROVIDER
    CRYPT_EAL_LibCtx *libCtx = NULL;
    CRYPT_MERKLE_Ctx *ctxProv = NULL;
    MerkleObsReset();
#endif

    const uint8_t l0[] = "c22-leaf-0";
    const uint8_t l1[] = "c22-leaf-1";
    const uint8_t l2[] = "c22-leaf-2";
    const uint8_t l3[] = "c22-leaf-3";
    const uint8_t l4[] = "c22-leaf-4";
    const uint8_t *leaves[5] = { l0, l1, l2, l3, l4 };
    const uint32_t leafLens[5] = { 10, 10, 10, 10, 10 };

    ctx5 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx5 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx5, leaves, leafLens, 5), CRYPT_SUCCESS);
    uint8_t root5[MERKLE_MAX_DIGEST_LEN];
    uint32_t root5Len = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx5, root5, &root5Len), CRYPT_SUCCESS);

    ctx1 = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctx1 != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctx1, leaves, leafLens, 1), CRYPT_SUCCESS);
    uint8_t root1[MERKLE_MAX_DIGEST_LEN];
    uint32_t root1Len = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctx1, root1, &root1Len), CRYPT_SUCCESS);

    /* 1. Reuse-after-clean across different leaves and tree sizes (multi-leaf <-> single-leaf) */
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx5, 0, &proof), CRYPT_SUCCESS);
    ASSERT_TRUE(proof.path != NULL && proof.pathLen == 3u);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, 10, &proof, root5, root5Len), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);
    ASSERT_TRUE(proof.path == NULL && proof.pathLen == 0u);

    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx5, 4, &proof), CRYPT_SUCCESS);
    ASSERT_TRUE(proof.path != NULL && proof.pathLen == 1u);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l4, 10, &proof, root5, root5Len), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);
    ASSERT_TRUE(proof.path == NULL && proof.pathLen == 0u);

    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx1, 0, &proof), CRYPT_SUCCESS);
    ASSERT_TRUE(proof.path == NULL && proof.pathLen == 0u);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l0, 10, &proof, root1, root1Len), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);

    /* 2. Reuse-after-fail on empty proof (pre-allocation invalid index) */
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx5, 99, &proof), CRYPT_INVALID_ARG);
    ASSERT_TRUE(proof.path == NULL && proof.pathLen == 0u);
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctx5, 2, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, l2, 10, &proof, root5, root5Len), CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);

#ifdef HITLS_CRYPTO_PROVIDER
    /* 3. Post-allocation mid-hash failure: cleans tmp.path, preserves output, allows reuse */
    libCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_ProviderRegister(libCtx, MERKLE_OBS_PROV_NAME, MerkleObsProvInit, NULL, NULL),
              CRYPT_SUCCESS);
    ctxProv = CRYPT_MERKLE_NewCtxEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR);
    ASSERT_TRUE(ctxProv != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxProv, leaves, leafLens, 5), CRYPT_SUCCESS);

    /* 3a. Empty proof fails mid-hash after tmp.path allocation -> stays empty, then succeeds on reuse */
    MerkleObsReset();
    g_merkleObs.failOnInitAt = 2;
    g_merkleObs.failRet = CRYPT_INVALID_ARG;
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxProv, 3, &proof), CRYPT_INVALID_ARG);
    ASSERT_TRUE(proof.path == NULL && proof.pathLen == 0u);
    ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);

    MerkleObsReset();
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxProv, 3, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l3, 10, &proof, root5, root5Len),
              CRYPT_SUCCESS);

    /* 3b. Existing valid proof preserved across post-alloc mid-hash failure, then freed & reused */
    uint8_t *savedPath = proof.path;
    uint32_t savedPathLen = proof.pathLen;
    uint32_t savedLeafIdx = proof.leafIndex;
    MerkleObsReset();
    g_merkleObs.failOnInitAt = 2;
    g_merkleObs.failRet = CRYPT_INVALID_ARG;
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxProv, 1, &proof), CRYPT_INVALID_ARG);
    ASSERT_EQ(proof.path, savedPath);
    ASSERT_EQ(proof.pathLen, savedPathLen);
    ASSERT_EQ(proof.leafIndex, savedLeafIdx);
    ASSERT_EQ(g_merkleObs.newCount, g_merkleObs.freeCount);

    MerkleObsReset();
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l3, 10, &proof, root5, root5Len),
              CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);
    ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxProv, 1, &proof), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                         l1, 10, &proof, root5, root5Len),
              CRYPT_SUCCESS);
    CRYPT_MERKLE_FreeProof(&proof);
#endif

EXIT:
#ifdef HITLS_CRYPTO_PROVIDER
    MerkleObsReset();
    CRYPT_MERKLE_FreeCtx(ctxProv);
    CRYPT_EAL_LibCtxFree(libCtx);
#endif
    CRYPT_MERKLE_FreeProof(&proof);
    CRYPT_MERKLE_FreeCtx(ctx5);
    CRYPT_MERKLE_FreeCtx(ctx1);
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_MERKLE_003
 * @title Same-input hash and proof consistency across default, provider, and draft-09 fn/sn evaluator (T2.7).
 * @precon Merkle trees and SHA-256 are enabled.
 * @brief Build trees from leaves and precomputed hashes and check each generated path with the reference evaluator.
 * @expect All enabled implementations produce the same root and verify the same paths.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MERKLE_003(void)
{
#if !defined(HITLS_CRYPTO_MERKLE) || !defined(HITLS_CRYPTO_SHA256)
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_MERKLE_Ctx *ctxDef = NULL;
    CRYPT_MERKLE_Ctx *ctxHash = NULL;
    CRYPT_MERKLE_Proof proofDef = { 0 };
#ifdef HITLS_CRYPTO_PROVIDER
    CRYPT_EAL_LibCtx *libCtx = NULL;
    CRYPT_MERKLE_Ctx *ctxProv = NULL;
    CRYPT_MERKLE_Proof proofProv = { 0 };
    MerkleObsReset();
    libCtx = CRYPT_EAL_LibCtxNew();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_ProviderRegister(libCtx, MERKLE_OBS_PROV_NAME, MerkleObsProvInit, NULL, NULL),
              CRYPT_SUCCESS);
#endif

    /* Draft-09 leaf convention: leaf[i] = { (uint8_t)i } for n = 1..16 */
    uint8_t leafBytes[16];
    const uint8_t *leaves[16];
    uint32_t leafLens[16];
    uint8_t leafHashes[16 * 32];
    for (uint32_t i = 0; i < 16; i++) {
        leafBytes[i] = (uint8_t)i;
        leaves[i] = &leafBytes[i];
        leafLens[i] = 1;
        ASSERT_EQ(ComputePrefixedHash(CRYPT_MD_SHA256, CRYPT_MERKLE_LEAF_PREFIX,
                                      leaves[i], 1, NULL, 0,
                                      leafHashes + i * 32, 32),
                  CRYPT_SUCCESS);
    }

    ctxDef = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ctxHash = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA256);
    ASSERT_TRUE(ctxDef != NULL && ctxHash != NULL);
#ifdef HITLS_CRYPTO_PROVIDER
    ctxProv = CRYPT_MERKLE_NewCtxEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR);
    ASSERT_TRUE(ctxProv != NULL);
#endif

    for (uint32_t n = 1; n <= 16; n++) {
        ASSERT_EQ(CRYPT_MERKLE_Build(ctxDef, leaves, leafLens, n), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_MERKLE_BuildFromHashes(ctxHash, leafHashes, n), CRYPT_SUCCESS);

        uint8_t rootDef[MERKLE_MAX_DIGEST_LEN];
        uint8_t rootHash[MERKLE_MAX_DIGEST_LEN];
        uint32_t rootDefLen = MERKLE_MAX_DIGEST_LEN;
        uint32_t rootHashLen = MERKLE_MAX_DIGEST_LEN;
        ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxDef, rootDef, &rootDefLen), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxHash, rootHash, &rootHashLen), CRYPT_SUCCESS);
        ASSERT_COMPARE("Build vs BuildFromHashes root", rootDef, rootDefLen, rootHash, rootHashLen);

#ifdef HITLS_CRYPTO_PROVIDER
        ASSERT_EQ(CRYPT_MERKLE_Build(ctxProv, leaves, leafLens, n), CRYPT_SUCCESS);
        uint8_t rootProv[MERKLE_MAX_DIGEST_LEN];
        uint32_t rootProvLen = MERKLE_MAX_DIGEST_LEN;
        ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxProv, rootProv, &rootProvLen), CRYPT_SUCCESS);
        ASSERT_COMPARE("default vs provider root", rootDef, rootDefLen, rootProv, rootProvLen);
#endif

        for (uint32_t idx = 0; idx < n; idx++) {
            ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxDef, idx, &proofDef), CRYPT_SUCCESS);
            ASSERT_EQ(CRYPT_MERKLE_VerifyProof(CRYPT_MD_SHA256, leaves[idx], 1,
                                               &proofDef, rootDef, rootDefLen),
                      CRYPT_SUCCESS);
            ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_SHA256, leafHashes + idx * 32, 32,
                                                       &proofDef, rootDef, rootDefLen),
                      CRYPT_SUCCESS);

            /* Iterative draft-09 fn/sn evaluator (identical to PKI EvalInclusionProof) must match root */
            uint8_t evalRoot[MERKLE_MAX_DIGEST_LEN];
            ASSERT_EQ(EvalDraft09InclusionProof(CRYPT_MD_SHA256, 32, leafHashes + idx * 32,
                                                proofDef.path, proofDef.pathLen, idx, n, evalRoot),
                      CRYPT_SUCCESS);
            ASSERT_COMPARE("Crypto proof matches draft-09 fn/sn root", evalRoot, 32, rootDef, rootDefLen);

#ifdef HITLS_CRYPTO_PROVIDER
            ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxProv, idx, &proofProv), CRYPT_SUCCESS);
            ASSERT_EQ(proofProv.pathLen, proofDef.pathLen);
            if (proofDef.pathLen > 0) {
                ASSERT_COMPARE("default vs provider proof path",
                               proofDef.path, proofDef.pathLen * 32u,
                               proofProv.path, proofProv.pathLen * 32u);
            }
            ASSERT_EQ(CRYPT_MERKLE_VerifyProofEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                                 leaves[idx], 1, &proofProv, rootDef, rootDefLen),
                      CRYPT_SUCCESS);
            ASSERT_EQ(CRYPT_MERKLE_VerifyProofFromHashEx(libCtx, CRYPT_MD_SHA256, MERKLE_OBS_PROV_ATTR,
                                                         leafHashes + idx * 32, 32, &proofProv,
                                                         rootDef, rootDefLen),
                      CRYPT_SUCCESS);
            CRYPT_MERKLE_FreeProof(&proofProv);
#endif
            CRYPT_MERKLE_FreeProof(&proofDef);
        }
    }

#ifdef HITLS_CRYPTO_SHA384
    /* SHA-384 (48-byte digest) same-input consistency with draft-09 fn/sn evaluator */
    CRYPT_MERKLE_FreeCtx(ctxDef);
    ctxDef = CRYPT_MERKLE_NewCtx(CRYPT_MD_SHA384);
    ASSERT_TRUE(ctxDef != NULL);
    ASSERT_EQ(CRYPT_MERKLE_Build(ctxDef, leaves, leafLens, 5), CRYPT_SUCCESS);
    uint8_t root384[MERKLE_MAX_DIGEST_LEN];
    uint32_t root384Len = MERKLE_MAX_DIGEST_LEN;
    ASSERT_EQ(CRYPT_MERKLE_GetRoot(ctxDef, root384, &root384Len), CRYPT_SUCCESS);
    ASSERT_EQ(root384Len, 48u);
    for (uint32_t idx = 0; idx < 5; idx++) {
        uint8_t lh384[48];
        uint8_t eval384[48];
        ASSERT_EQ(ComputePrefixedHash(CRYPT_MD_SHA384, CRYPT_MERKLE_LEAF_PREFIX,
                                      leaves[idx], 1, NULL, 0, lh384, 48),
                  CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_MERKLE_GenProof(ctxDef, idx, &proofDef), CRYPT_SUCCESS);
        ASSERT_EQ(EvalDraft09InclusionProof(CRYPT_MD_SHA384, 48, lh384,
                                            proofDef.path, proofDef.pathLen, idx, 5, eval384),
                  CRYPT_SUCCESS);
        ASSERT_COMPARE("SHA-384 Crypto proof matches draft-09 fn/sn root", eval384, 48, root384, root384Len);
        CRYPT_MERKLE_FreeProof(&proofDef);
    }
#endif

EXIT:
#ifdef HITLS_CRYPTO_PROVIDER
    MerkleObsReset();
    CRYPT_MERKLE_FreeProof(&proofProv);
    CRYPT_MERKLE_FreeCtx(ctxProv);
    CRYPT_EAL_LibCtxFree(libCtx);
#endif
    CRYPT_MERKLE_FreeProof(&proofDef);
    CRYPT_MERKLE_FreeCtx(ctxDef);
    CRYPT_MERKLE_FreeCtx(ctxHash);
#endif
}
/* END_CASE */
