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

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "hitls_build.h"
#include "bsl_err.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_pkey.h"
#include "crypt_algid.h"
#include "crypt_mldsa.h"
#include "ml_dsa_local.h"
#include "crypt_eal_pkey.h"
#include "eal_pkey_local.h"
#include "crypto_test_util.h"
/* END_HEADER */

/**
 * @test   SDV_CRYPTO_MLDSA_ARMV8_ABI_TC001
 * @title  ML-DSA Armv8 vector operations preserve the AAPCS64 callee-saved registers.
 * @precon nan
 * @brief
 *    Set distinct canaries in d8-d15 and x19-x28, call each vector operation,
 *    and verify that every callee-saved register retains its value.
 * @expect
 *    MLDSA_VectorsAdd, MLDSA_VectorsSub, and MLDSA_VectorsAddQ preserve the canaries.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MLDSA_ARMV8_ABI_TC001(void)
{
#if !defined(__aarch64__) || !defined(HITLS_CRYPTO_MLDSA_ARMV8)
    SKIP_TEST();
#else
    int32_t t[256] = {0};
    int32_t a[256] = {0};
    int32_t b[256] = {0};

    {
        AARCH64_PUT_CANARY();
        MLDSA_VectorsAdd(t, a, b);
        AARCH64_CHECK_CANARY();
    }
    {
        AARCH64_PUT_CANARY();
        MLDSA_VectorsSub(t, a, b);
        AARCH64_CHECK_CANARY();
    }
    {
        AARCH64_PUT_CANARY();
        MLDSA_VectorsAddQ(t, a, b);
        AARCH64_CHECK_CANARY();
    }
EXIT:
    return;
#endif
}
/* END_CASE */

/* @
* @test  SDV_CRYPTO_MLDSA_ARMV8_USEHINT_TC001
* @spec  -
* @title ML-DSA Armv8 UseHint stays within each polynomial buffer
@ */
/* BEGIN_CASE */
void SDV_CRYPTO_MLDSA_ARMV8_USEHINT_TC001(void)
{
#if !defined(__aarch64__) || !defined(HITLS_CRYPTO_MLDSA_ARMV8)
    SKIP_TEST();
#else
    /* One polynomial is MLDSA_N int32 (1024 bytes, 16 x 64-byte chunks). The
     * Armv8 pipeline used to emit a 17th chunk store, so a canary is placed
     * right after the last w polynomial to catch an out-of-bounds write. */
    static CRYPT_ML_DSA_Info info88 = {
        .paramId = CRYPT_MLDSA_TYPE_MLDSA_44, .k = 4, .l = 4, .eta = 2, .tau = 39,
        .beta = 78, .gamma1 = 131072, .gamma2 = 95232, .omega = 80, .secBits = 128,
    };
    static CRYPT_ML_DSA_Info info32 = {
        .paramId = CRYPT_MLDSA_TYPE_MLDSA_87, .k = 8, .l = 7, .eta = 2, .tau = 49,
        .beta = 196, .gamma1 = 524288, .gamma2 = 261888, .omega = 55, .secBits = 192,
    };
    const CRYPT_ML_DSA_Info *infos[2] = {&info88, &info32};
    const uint32_t canaryBytes = 256;
    const int32_t canaryWord = (int32_t)0xAAAAAAAA;

    for (uint32_t v = 0; v < 2; v++) {
        const CRYPT_ML_DSA_Info *info = infos[v];
        uint8_t k = info->k;
        uint32_t bufWords = k * MLDSA_N + canaryBytes / sizeof(int32_t);
        int32_t *wBuf = BSL_SAL_Malloc(bufWords * sizeof(int32_t));
        int32_t *hBuf = BSL_SAL_Malloc(bufWords * sizeof(int32_t));
        ASSERT_TRUE(wBuf != NULL && hBuf != NULL);

        int32_t *w[MLDSA_K_MAX] = {0};
        int32_t *h[MLDSA_K_MAX] = {0};
        for (uint8_t i = 0; i < k; i++) {
            w[i] = wBuf + (uint32_t)i * MLDSA_N;
            h[i] = hBuf + (uint32_t)i * MLDSA_N;
        }
        for (uint32_t j = 0; j < k * MLDSA_N; j++) {
            wBuf[j] = (int32_t)(rand() % (2 * MLDSA_Q)) - (int32_t)MLDSA_Q;
            hBuf[j] = (int32_t)(rand() & 1);
        }
        /* Guard the last polynomial and the post-buffer region. */
        int32_t *canary = wBuf + (uint32_t)k * MLDSA_N;
        for (uint32_t j = 0; j < canaryBytes / sizeof(int32_t); j++) {
            canary[j] = canaryWord;
        }

        CRYPT_ML_DSA_Ctx ctx = {0};
        ctx.info = info;
        MLDSA_UseHint(&ctx, h, w);

        for (uint32_t j = 0; j < canaryBytes / sizeof(int32_t); j++) {
            ASSERT_EQ(canary[j], canaryWord);
        }
        BSL_SAL_Free(wBuf);
        BSL_SAL_Free(hBuf);
    }
EXIT:
    return;
#endif
}
/* END_CASE */

/* @
* @test  SDV_CRYPTO_MLDSA_CHECK_KEYPAIR_TC001
* @spec  -
* @title Key pair generation function test
@ */
/* BEGIN_CASE */
void SDV_CRYPTO_MLDSA_CHECK_KEYPAIR_TC001(int type)
{
#if !defined(HITLS_CRYPTO_MLDSA_CHECK)
    (void)type;
    SKIP_TEST();
#else
    TestMemInit();
    TestRandInit();
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyCtx *pubCtx = NULL;
    CRYPT_EAL_PkeyCtx *prvCtx = NULL;
    CRYPT_EAL_PkeyPrv prvKey = {0};
    CRYPT_EAL_PkeyPub pubKey = {0};
    uint32_t prvKeyLen = 4896; // max len = 4896
    uint32_t pubKeyLen = 2592; // max len = 2592
    uint8_t *prvKeyBuf = BSL_SAL_Malloc(prvKeyLen);
    uint8_t *pubKeyBuf = BSL_SAL_Malloc(pubKeyLen);
#ifdef HITLS_CRYPTO_PROVIDER
    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
    pubCtx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
    prvCtx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
#else
    ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    pubCtx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    prvCtx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
#endif
    ASSERT_TRUE(pubKeyBuf != NULL);
    ASSERT_TRUE(prvKeyBuf != NULL);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(pubCtx != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    prvKey.id = CRYPT_PKEY_ML_DSA;
    pubKey.id = CRYPT_PKEY_ML_DSA;

    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ctx, type), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pubCtx, type), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(prvCtx, type), CRYPT_SUCCESS);
    prvKey.key.mldsaPrv.len = prvKeyLen;
    prvKey.key.mldsaPrv.data = prvKeyBuf;
    pubKey.key.mldsaPub.len = pubKeyLen;
    pubKey.key.mldsaPub.data = pubKeyBuf;

    ASSERT_EQ(CRYPT_EAL_PkeyGen(ctx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(ctx, ctx), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(ctx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(ctx, &pubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &pubKey), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(prvCtx, pubCtx), CRYPT_MLDSA_INVALID_PRVKEY); // pub prv mismatch
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, pubCtx), CRYPT_MLDSA_INVALID_PRVKEY); // no prv
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    BSL_SAL_Free(prvKeyBuf);
    BSL_SAL_Free(pubKeyBuf);
    TestRandDeInit();
#endif
}
/* END_CASE */

/* @
* @test  SDV_CRYPTO_MLDSA_CHECK_KEYPAIR_TC002
* @spec  -
* @title Key pair generation function invalid test
@ */
/* BEGIN_CASE */
void SDV_CRYPTO_MLDSA_CHECK_KEYPAIR_TC002(void)
{
#if !defined(HITLS_CRYPTO_MLDSA_CHECK)
    SKIP_TEST();
#else
    TestMemInit();
    TestRandInit();
    int32_t bits1 = CRYPT_MLDSA_TYPE_MLDSA_44;
    int32_t bits2 = CRYPT_MLDSA_TYPE_MLDSA_65;
    CRYPT_EAL_PkeyCtx *ctx1 = NULL;
    CRYPT_EAL_PkeyCtx *ctx2 = NULL;
    CRYPT_EAL_PkeyCtx *ctx3 = NULL;

#ifdef HITLS_CRYPTO_PROVIDER
    ctx1 = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
    ctx2 = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
    ctx3 = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
#else
    ctx1 = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    ctx2 = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    ctx3 = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
#endif
    ASSERT_TRUE(ctx1 != NULL);
    ASSERT_TRUE(ctx2 != NULL);
    ASSERT_TRUE(ctx3 != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(NULL, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(ctx1, ctx2), CRYPT_MLDSA_KEYINFO_NOT_SET); // different key-info
    TestErrClear();

    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ctx1, bits1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ctx2, bits1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ctx3, bits2), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(ctx1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(ctx2), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(ctx1, ctx1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(ctx2, ctx2), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(ctx1, ctx2), CRYPT_MLDSA_PAIRWISE_CHECK_FAIL);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx1);
    CRYPT_EAL_PkeyFreeCtx(ctx2);
    CRYPT_EAL_PkeyFreeCtx(ctx3);
    TestRandDeInit();
#endif
}
/* END_CASE */

/* @
* @test  SDV_CRYPTO_MLDSA_CHECK_PRVKEY_TC001
* @spec  -
* @title Key generation and check prv key
@ */
/* BEGIN_CASE */
void SDV_CRYPTO_MLDSA_CHECK_PRVKEY_TC001(int type)
{
#if !defined(HITLS_CRYPTO_MLDSA_CHECK)
    (void)type;
    SKIP_TEST();
#else
    TestMemInit();
    TestRandInit();
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyCtx *prvCtx = NULL;
    CRYPT_EAL_PkeyPrv sk = {0};
    uint32_t skLen = 0;
    CRYPT_ML_DSA_Ctx *tmp = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
    prvCtx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_ML_DSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default");
#else
    ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
    prvCtx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ML_DSA);
#endif
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    uint32_t val = (uint32_t)type;
    sk.id = CRYPT_PKEY_ML_DSA;

    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(prvCtx), CRYPT_MLDSA_KEYINFO_NOT_SET);

    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ctx, val), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(prvCtx, val), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_GET_PRVKEY_LEN, &skLen, sizeof(skLen)), CRYPT_SUCCESS);
    sk.key.mldsaPrv.len = skLen;
    sk.key.mldsaPrv.data = BSL_SAL_Malloc(skLen);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(ctx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(ctx, &sk), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(prvCtx), CRYPT_MLDSA_INVALID_PRVKEY); // no dk
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &sk), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(prvCtx), CRYPT_SUCCESS); // dk is set

    tmp = (CRYPT_ML_DSA_Ctx *)prvCtx->key;
    tmp->prvLen = 1;
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(prvCtx), CRYPT_MLDSA_INVALID_PRVKEY); // dk is set

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    BSL_SAL_Free(sk.key.mldsaPrv.data);
    TestRandDeInit();
#endif
}
/* END_CASE */

/* @
* @test  SDV_CRYPTO_MLDSA_SET_PRVKEY_RANGE_TC001
* @spec  NIST.FIPS.204 Section 7.2
* @title  Private keys with out-of-range s1 or s2 fields are rejected
* @precon  nan
* @brief
* 1. Generate a private key from a fixed seed and export the key blob.
* 2. Overwrite one packed s1 or s2 field with a value above 2*eta. The field
*    is the first field of s1 or s2, a cross-byte field of s1, or the last
*    field of s2.
* 3. Set the modified blob with CRYPT_ML_DSA_SetPrvKey or CRYPT_ML_DSA_SetPrvKeyEx.
* @expect
* 1. A field value up to 2*eta is accepted.
* 2. A field value above 2*eta returns CRYPT_MLDSA_INVALID_PRVKEY.
* 3. The error is pushed on the error stack exactly once.
* @prior  nan
* @auto  FALSE
@ */
/* BEGIN_CASE */
void SDV_CRYPTO_MLDSA_SET_PRVKEY_RANGE_TC001(int type, int region, int field, int path, int ret)
{
#if !defined(HITLS_CRYPTO_MLDSA)
    (void)type;
    (void)region;
    (void)field;
    (void)path;
    (void)ret;
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_ML_DSA_Ctx *gen = CRYPT_ML_DSA_NewCtx();
    CRYPT_ML_DSA_Ctx *ctx = CRYPT_ML_DSA_NewCtx();
    uint8_t seed[MLDSA_SEED_BYTES_LEN] = {0};
    uint8_t *prv = NULL;
    uint32_t bitLen = 0;
    uint32_t off = 0;
    int32_t keyType = (int32_t)type;
    CRYPT_MlDsaPrv prvKey = {0};

    ASSERT_TRUE(gen != NULL && ctx != NULL);
    ASSERT_EQ(CRYPT_ML_DSA_Ctrl(gen, CRYPT_CTRL_SET_PARA_BY_ID, &keyType, sizeof(keyType)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_ML_DSA_Ctrl(ctx, CRYPT_CTRL_SET_PARA_BY_ID, &keyType, sizeof(keyType)), CRYPT_SUCCESS);

    for (uint32_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(i + 1);
    }
    BSL_Param seedParam[] = {
        {CRYPT_PARAM_ML_DSA_PRVKEY_SEED, BSL_PARAM_TYPE_OCTETS, seed, sizeof(seed), 0},
        BSL_PARAM_END
    };
    ASSERT_EQ(CRYPT_ML_DSA_SetPrvKeyEx(gen, seedParam), CRYPT_SUCCESS);

    prv = BSL_SAL_Malloc(gen->info->privateKeyLen);
    ASSERT_TRUE(prv != NULL);
    prvKey.data = prv;
    prvKey.len = gen->info->privateKeyLen;
    ASSERT_EQ(CRYPT_ML_DSA_GetPrvKey(gen, &prvKey), CRYPT_SUCCESS);

    // region 0 targets the first s1 field, region 1 the first s2 field,
    // region 2 keeps the blob unchanged, region 3 the s1 field that crosses
    // the first byte boundary (field 2, eta = 2 only), and region 4 the last
    // field of the last s2 polynomial.
    bitLen = (gen->info->eta == 2) ? 3 : 4;
    off = MLDSA_PUBLIC_SEED_LEN + MLDSA_SIGNING_SEED_LEN + MLDSA_PRIVATE_SEED_LEN;
    if (region == 1) {
        off += (uint32_t)gen->info->l * MLDSA_N_BYTE * bitLen;
    }
    if (region == 3) {
        ASSERT_TRUE(bitLen == 3);
        prv[off] = (uint8_t)((prv[off] & 0x3F) | (((uint8_t)field & 0x3u) << 6));
        prv[off + 1] = (uint8_t)((prv[off + 1] & 0xFE) | ((uint8_t)field >> 2));
    } else if (region == 4) {
        off += ((uint32_t)gen->info->l + gen->info->k - 1) * MLDSA_N_BYTE * bitLen + MLDSA_N_BYTE * bitLen - 1;
        if (bitLen == 3) {
            prv[off] = (uint8_t)((prv[off] & 0x1F) | ((uint8_t)field << 5));
        } else {
            prv[off] = (uint8_t)((prv[off] & 0x0F) | ((uint8_t)field << 4));
        }
    } else if (region != 2) {
        prv[off] = (uint8_t)((prv[off] & (uint8_t)(0xFFu << bitLen)) | (uint8_t)field);
    }

    if (path == 0) {
        ASSERT_EQ(CRYPT_ML_DSA_SetPrvKey(ctx, &prvKey), ret);
    } else {
        BSL_Param prvParam[] = {
            {CRYPT_PARAM_ML_DSA_PRVKEY, BSL_PARAM_TYPE_OCTETS, prv, prvKey.len, 0},
            BSL_PARAM_END
        };
        ASSERT_EQ(CRYPT_ML_DSA_SetPrvKeyEx(ctx, prvParam), ret);
    }
    if (ret != CRYPT_SUCCESS) {
#ifdef HITLS_BSL_ERR
        // The error must be pushed exactly once: the first pop returns it and the second finds an empty stack.
        ASSERT_EQ(BSL_ERR_GetLastError(), ret);
        ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
#endif
        TestErrClear();
    }

EXIT:
    CRYPT_ML_DSA_FreeCtx(gen);
    CRYPT_ML_DSA_FreeCtx(ctx);
    BSL_SAL_Free(prv);
#endif
}
/* END_CASE */
