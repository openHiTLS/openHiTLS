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
/* INCLUDE_BASE test_suite_sdv_eal_ecc */

/* BEGIN_HEADER */
#include "crypt_ecc.h"
#include "ecc_local.h"
#include "bsl_bytes.h"
/* END_HEADER */
#define ECDH_MAX_BIT_LEN 521

#ifdef HITLS_CRYPTO_CURVE_MONT
static bool UsesMontPointMul(const ECC_Para *para)
{
#ifdef STUB_PLATFORM_WINDOWS
    /* The method table holds the DLL entry address. The EXE may see an import thunk. */
    return (SdvRealProc)para->method->pointMul == SdvLookupReal("ECP_PointMulMont");
#else
    return para->method->pointMul == ECP_PointMulMont;
#endif
}
#endif

/* BEGIN_CASE */
void SDV_CRYPTO_ECP_MONT_CT_TC001(int paraId)
{
#if !defined(HITLS_CRYPTO_CURVE_MONT)
    (void)paraId;
    SKIP_TEST();
#else
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ECC_Para *para = ECC_NewPara(paraId);
    if (para != NULL && !UsesMontPointMul(para)) {
        ECC_FreePara(para);
        SKIP_TEST();
    }
    ECC_Point *result = NULL;
    ECC_Point *expected = NULL;
    BN_BigNum *scalar = BN_Create(0);
    ASSERT_TRUE(para != NULL && scalar != NULL);
    result = ECC_NewPoint(para);
    expected = ECC_NewPoint(para);
    ASSERT_TRUE(result != NULL && expected != NULL);
    ASSERT_EQ(BN_SetLimb(scalar, 5), CRYPT_SUCCESS);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_MARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_MARK(&scalar->size, sizeof(scalar->size));
#endif
    int32_t ret = ECP_PointMulMont(para, result, scalar, NULL);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_UNMARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&scalar->size, sizeof(scalar->size));
    HITLS_CT_SECRET_UNMARK(result->x.data, result->x.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(result->y.data, result->y.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(result->z.data, result->z.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&result->x.size, sizeof(result->x.size));
    HITLS_CT_SECRET_UNMARK(&result->y.size, sizeof(result->y.size));
    HITLS_CT_SECRET_UNMARK(&result->z.size, sizeof(result->z.size));
#endif
    ASSERT_EQ(ret, CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulFast(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, result, expected), CRYPT_SUCCESS);

    // k = n - 1 returns -G. Build the known result directly instead of another scalar multiply.
    ASSERT_EQ(BN_Copy(scalar, para->n), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SubLimb(scalar, scalar, 1), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Copy(&expected->x, para->x), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Copy(&expected->y, para->y), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Sub(&expected->y, para->p, &expected->y), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetLimb(&expected->z, 1), CRYPT_SUCCESS);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_MARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_MARK(&scalar->size, sizeof(scalar->size));
#endif
    ret = ECP_PointMulMont(para, result, scalar, NULL);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_UNMARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&scalar->size, sizeof(scalar->size));
    HITLS_CT_SECRET_UNMARK(result->x.data, result->x.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(result->y.data, result->y.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(result->z.data, result->z.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&result->x.size, sizeof(result->x.size));
    HITLS_CT_SECRET_UNMARK(&result->y.size, sizeof(result->y.size));
    HITLS_CT_SECRET_UNMARK(&result->z.size, sizeof(result->z.size));
#endif
    ASSERT_EQ(ret, CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, result, expected), CRYPT_SUCCESS);

    // Exceptional outcomes stay under taint: k = 0 and k = n both give infinity.
    // Prepare the scalar before marking it: BN_Zeroize and BN_Copy cleanse by size.
    ASSERT_EQ(BN_Zeroize(scalar), CRYPT_SUCCESS);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_MARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_MARK(&scalar->size, sizeof(scalar->size));
#endif
    ret = ECP_PointMulMont(para, result, scalar, NULL);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_UNMARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&scalar->size, sizeof(scalar->size));
    HITLS_CT_SECRET_UNMARK(result->z.data, result->z.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&result->z.size, sizeof(result->z.size));
#endif
    ASSERT_EQ(ret, CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointAtInfinity(para, result), CRYPT_ECC_POINT_AT_INFINITY);

    ASSERT_EQ(BN_Copy(scalar, para->n), CRYPT_SUCCESS);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_MARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_MARK(&scalar->size, sizeof(scalar->size));
#endif
    ret = ECP_PointMulMont(para, result, scalar, NULL);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_UNMARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&scalar->size, sizeof(scalar->size));
    HITLS_CT_SECRET_UNMARK(result->z.data, result->z.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&result->z.size, sizeof(result->z.size));
#endif
    ASSERT_EQ(ret, CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointAtInfinity(para, result), CRYPT_ECC_POINT_AT_INFINITY);
EXIT:
    ECC_FreePoint(expected);
    ECC_FreePoint(result);
    BN_Destroy(scalar);
    ECC_FreePara(para);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECP_MONT_CT_TC002
 * @title  ECDH shared-X export from a secret scalar runs constant time.
 * @precon Curves with field sizes above eight limbs reached the recursive comba kernel.
 * @brief
 *    1. Mark a scalar secret, multiply the generator, then export the affine X.
 *    2. Compare the exported bytes with the reference result.
 * @expect
 *    1. No branch or memory index depends on the marked scalar.
 *    2. The exported X equals the reference X.
 */
/**
 * @test   SDV_CRYPTO_ECP_MONT_CT_TC003
 * @title  A reused output point gives the same result as a fresh one for short coordinates.
 * @precon The fixed-width Montgomery kernels read the whole buffer, not just size limbs.
 * @brief
 *    1. Take a base point whose coordinates are marked shorter than the buffer width.
 *    2. Multiply into an output point that already holds a full-width earlier result.
 *    3. Compare with the result in a fresh output point.
 * @expect
 *    1. Both results agree; no stale high limb from the earlier result survives.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECP_MONT_CT_TC003(int paraId)
{
#if !defined(HITLS_CRYPTO_CURVE_MONT)
    (void)paraId;
    SKIP_TEST();
#else
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ECC_Para *para = ECC_NewPara(paraId);
    if (para != NULL && !UsesMontPointMul(para)) {
        ECC_FreePara(para);
        SKIP_TEST();
    }
    BN_BigNum *k = BN_Create(0);
    ECC_Point *gen = NULL;
    ECC_Point *base = NULL;
    ECC_Point *fresh = NULL;
    ECC_Point *reused = NULL;
    ECC_Point *wide = NULL;
    ASSERT_TRUE(para != NULL && k != NULL);
    ASSERT_EQ(BN_SetLimb(k, 5), CRYPT_SUCCESS);
    gen = ECC_GetGFromPara(para);
    ASSERT_TRUE(gen != NULL);
    base = ECC_DupPoint(gen);
    ECC_FreePoint(gen);
    gen = NULL;
    fresh = ECC_NewPoint(para);
    reused = ECC_NewPoint(para);
    ASSERT_TRUE(base != NULL && fresh != NULL && reused != NULL);
    /* Report the coordinates as one-limb values while the buffers keep their contents. */
    base->x.size = 1;
    base->y.size = 1;

    /* Fill the reused point with a full-width earlier result, then poison every limb
     * above the coordinates' reported size so a stale-limb dependence would show. */
    ASSERT_EQ(ECP_PointMulMont(para, reused, k, NULL), CRYPT_SUCCESS);
    for (uint32_t i = 0; i < reused->x.room; i++) {
        reused->x.data[i] = (BN_UINT)0xA5A5A5A5A5A5A5A5;
        reused->y.data[i] = (BN_UINT)0xA5A5A5A5A5A5A5A5;
        reused->z.data[i] = (BN_UINT)0xA5A5A5A5A5A5A5A5;
    }
    ASSERT_EQ(ECP_PointMulMont(para, reused, k, base), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulMont(para, fresh, k, base), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, reused, fresh), CRYPT_SUCCESS);

    /* A caller point whose buffers are wider than the ladder registers must also work:
     * the ladder normalizes the base instead of copying between different rooms. */
    wide = ECC_GetGFromPara(para);
    ASSERT_TRUE(wide != NULL);
    ASSERT_EQ(BN_Extend(&wide->x, wide->x.room + 4), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Extend(&wide->y, wide->y.room + 4), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulMont(para, fresh, k, wide), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulMont(para, reused, k, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, fresh, reused), CRYPT_SUCCESS);
EXIT:
    ECC_FreePoint(wide);
    ECC_FreePoint(gen);
    ECC_FreePoint(base);
    ECC_FreePoint(fresh);
    ECC_FreePoint(reused);
    BN_Destroy(k);
    ECC_FreePara(para);
#endif
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_CRYPTO_ECP_MONT_CT_TC002(int paraId)
{
#if !defined(HITLS_CRYPTO_CURVE_MONT)
    (void)paraId;
    SKIP_TEST();
#else
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ECC_Para *para = ECC_NewPara(paraId);
    if (para != NULL && !UsesMontPointMul(para)) {
        ECC_FreePara(para);
        SKIP_TEST();
    }
    ECC_Point *result = NULL;
    ECC_Point *reference = NULL;
    BN_BigNum *scalar = BN_Create(0);
    uint8_t xBuf[ECC_MAX_BIT_LEN / 8 + 1];
    uint8_t refBuf[ECC_MAX_BIT_LEN / 8 + 1];
    CRYPT_Data x = {0};
    CRYPT_Data ref = {0};
    ASSERT_TRUE(para != NULL && scalar != NULL);
    result = ECC_NewPoint(para);
    reference = ECC_NewPoint(para);
    ASSERT_TRUE(result != NULL && reference != NULL);
    ASSERT_EQ(BN_SetLimb(scalar, 5), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulFast(para, reference, scalar, NULL), CRYPT_SUCCESS);
    ref.data = refBuf;
    ref.len = sizeof(refBuf);
    ASSERT_EQ(ECC_GetPoint(para, reference, &ref, NULL), CRYPT_SUCCESS);
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_MARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_MARK(&scalar->size, sizeof(scalar->size));
#endif
    int32_t ret = ECP_PointMulMont(para, result, scalar, NULL);
    x.data = xBuf;
    x.len = sizeof(xBuf);
    if (ret == CRYPT_SUCCESS) {
        ret = ECC_GetPoint(para, result, &x, NULL);
    }
#ifdef HITLS_CT_VALIDATION
    HITLS_CT_SECRET_UNMARK(scalar->data, scalar->room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&scalar->size, sizeof(scalar->size));
    HITLS_CT_SECRET_UNMARK(xBuf, sizeof(xBuf));
    HITLS_CT_SECRET_UNMARK(result->x.data, result->x.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(result->y.data, result->y.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(result->z.data, result->z.room * sizeof(BN_UINT));
    HITLS_CT_SECRET_UNMARK(&result->x.size, sizeof(result->x.size));
    HITLS_CT_SECRET_UNMARK(&result->y.size, sizeof(result->y.size));
    HITLS_CT_SECRET_UNMARK(&result->z.size, sizeof(result->z.size));
#endif
    ASSERT_EQ(ret, CRYPT_SUCCESS);
    ASSERT_EQ(x.len, ref.len);
    ASSERT_EQ(memcmp(xBuf, refBuf, x.len), 0);
EXIT:
    ECC_FreePoint(reference);
    ECC_FreePoint(result);
    BN_Destroy(scalar);
    ECC_FreePara(para);
#endif
}
/* END_CASE */



/**
 * @test   SDV_CRYPTO_ECDH_NEW_CTX_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyNewCtx test.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Call the CRYPT_EAL_PkeyNewCtx method to create a pkey structure, algId is CRYPT_PKEY_ECDH, expected result 1
 *    2. Releases the pkey structure, expected result 2
 * @expect
 *    1. Success, and the structure is not NULL.
 *    2. No memory leakage occurs.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_NEW_CTX_API_TC001(void)
{
    ASSERT_TRUE(EAL_PkeyNewCtx_Api_TC001(CRYPT_PKEY_ECDH) == SUCCESS);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_SET_PARA_BY_ID_API_TC001
 * @title  ECDH CRYPT_EAL_PkeySetParaById: Test the validity of input parameters.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeySetParaById method:
 *       (1) context = NULL, expected result 2.
 *       (2) CRYPT_PKEY_ParaId = CRYPT_ECC_NISTP192, expected result 3.
 *       (3) CRYPT_PKEY_ParaId = CRYPT_ECC_NISTP224, expected result 3.
 *       (4) CRYPT_PKEY_ParaId = CRYPT_ECC_NISTP256, expected result 3.
 *       (5) CRYPT_PKEY_ParaId = CRYPT_ECC_NISTP384, expected result 3.
 *       (6) CRYPT_PKEY_ParaId = CRYPT_ECC_NISTP521, expected result 3.
 *       (7) CRYPT_PKEY_ParaId = CRYPT_ECC_BRAINPOOLP256R1, expected result 3.
 *       (8) CRYPT_PKEY_ParaId = CRYPT_ECC_BRAINPOOLP384R1, expected result 3.
 *       (9) CRYPT_PKEY_ParaId = CRYPT_ECC_BRAINPOOLP512R1, expected result 3.
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_NULL_INPUT
 *    3. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_SET_PARA_BY_ID_API_TC001(void)
{
    ASSERT_TRUE(EAL_PkeySetParaById_Api_TC001(CRYPT_PKEY_ECDH) == SUCCESS);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_EXCH_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyComputeShareKey: Test the validity of parameters.
 * @precon Registering memory-related functions.
 *         Test Vectors for ECDH : public key, private key, share secret
 * @brief
 *    1. Create two contexts(ecdhPkey, ecdhPkey2, peerEcdhPkey) of the ECDH algorithm, expected result 1
 *    2. ecdhPkey: Set elliptic curve type and private key, expected result 2
 *    3. peerEcdhPkey: Set elliptic curve type and public key, expected result 3
 *    4. Call the CRYPT_EAL_PkeyComputeShareKey method before init the drbg, expected result 4:
 *    5. Call the CRYPT_EAL_PkeyComputeShareKey method:
 *       (1) pkey = NULL, expected result 5
 *       (2) pubPkey = NULL, expected result 6
 *       (3) share = NULL, shareLen != 0, expected result 7
 *       (4) share != NULL, shareLen = NULL, expected result 8
 *       (5) share != NULL, shareLen = 1, expected result 9
 *       (6) all parameters are valid, but the local ctx does not have a private key, expected result 10
 *       (7) pkey.id != pubPkey.id, expected result 11
 *       (8) all parameters are valid, expected result 12
 * @expect
 *    1. Success, and contexts are not NULL.
 *    2-3. CRYPT_SUCCESS
 *    4. CRYPT_NO_REGIST_RAND
 *    5-8. CRYPT_NULL_INPUT
 *    9. CRYPT_ECC_BUFF_LEN_NOT_ENOUGH
 *    10. CRYPT_ECDH_ERR_EMPTY_KEY
 *    11. CRYPT_EAL_ERR_ALGID
 *    12. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_EXCH_API_TC001(Hex *prvKeyVector, Hex *peerPubKeyVector, Hex *shareKeyVector)
{
    CRYPT_EAL_PkeyCtx *ecdhPkey = NULL;
    CRYPT_EAL_PkeyCtx *ecdhPkey2 = NULL;
    CRYPT_EAL_PkeyCtx *peerEcdhPkey = NULL;
    CRYPT_EAL_PkeyPrv ecdhPrvkey = {0};
    CRYPT_EAL_PkeyPub peerEcdhPubkey;
    uint8_t *shareKey = NULL;
    uint32_t shareKeyLen;

    TestMemInit();

    ecdhPkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    ecdhPkey2 = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    peerEcdhPkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    ASSERT_TRUE(ecdhPkey != NULL && ecdhPkey2 != NULL && peerEcdhPkey != NULL);

    /* Local: Set elliptic curve type and private key. */
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ecdhPkey, CRYPT_ECC_NISTP256), CRYPT_SUCCESS);
    Ecc_SetPrvKey(&ecdhPrvkey, CRYPT_PKEY_ECDH, prvKeyVector->x, prvKeyVector->len);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(ecdhPkey, &ecdhPrvkey), CRYPT_SUCCESS);

    /* Peer: Set elliptic curve type and public key. */
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(peerEcdhPkey, CRYPT_ECC_NISTP256), CRYPT_SUCCESS);
    Ecc_SetPubKey(&peerEcdhPubkey, CRYPT_PKEY_ECDH, peerPubKeyVector->x, peerPubKeyVector->len);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(peerEcdhPkey, &peerEcdhPubkey), CRYPT_SUCCESS);

    /* Input parameter test of CRYPT_EAL_PkeyComputeShareKey. */
    shareKey = (uint8_t *)malloc(shareKeyVector->len);
    ASSERT_TRUE(shareKey != NULL);
    shareKeyLen = shareKeyVector->len;
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(NULL, peerEcdhPkey, shareKey, &shareKeyLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, NULL, shareKey, &shareKeyLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, peerEcdhPkey, NULL, &shareKeyLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, peerEcdhPkey, shareKey, NULL), CRYPT_NULL_INPUT);

    shareKeyLen = 1;  // 1 is invalid
    ASSERT_EQ(
        CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, peerEcdhPkey, shareKey, &shareKeyLen), CRYPT_ECC_BUFF_LEN_NOT_ENOUGH);
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey2, peerEcdhPkey, shareKey, &shareKeyLen), CRYPT_ECDH_ERR_EMPTY_KEY);

    ecdhPkey->id = CRYPT_PKEY_DH;
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, peerEcdhPkey, shareKey, &shareKeyLen), CRYPT_EAL_ERR_ALGID);
    ecdhPkey->id = CRYPT_PKEY_ECDH;
    shareKeyLen = shareKeyVector->len;
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, peerEcdhPkey, shareKey, &shareKeyLen), CRYPT_SUCCESS);
EXIT:
    free(shareKey);
    CRYPT_EAL_PkeyFreeCtx(ecdhPkey);
    CRYPT_EAL_PkeyFreeCtx(ecdhPkey2);
    CRYPT_EAL_PkeyFreeCtx(peerEcdhPkey);
    TestRandDeInit();
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_CTRL_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyCtrl: Test the validity of opt.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeyCtrl method:
 *       (1) opt = CRYPT_CTRL_SET_RSA_RSAES_PKCSV15, expected result 2
 *       (2) opt = CRYPT_CTRL_SET_ECC_POINT_FORMAT, expected result 3
 *       (3) opt = CRYPT_CTRL_SET_ECC_USE_COFACTOR_MODE, expected result 4
 *       (4) opt = CRYPT_CTRL_SET_SM2_USER_ID, expected result 5
 *       (5) opt = CRYPT_CTRL_SET_RSA_PADDING, expected result 6
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_ECC_PKEY_ERR_UNSUPPORTED_CTRL_OPTION
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_SUCCESS
 *    5. CRYPT_ECC_PKEY_ERR_UNSUPPORTED_CTRL_OPTION
 *    6. CRYPT_ECC_PKEY_ERR_UNSUPPORTED_CTRL_OPTION
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_CTRL_API_TC001(int type, int expect)
{
    ASSERT_TRUE(EAL_PkeyCtrl_Api_TC001(CRYPT_PKEY_ECDH, type, expect) == SUCCESS);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_CTRL_API_TC002
 * @title  ECDH CRYPT_EAL_PkeyCtrl: Test the validity of pkey and value.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeyCtrl method:
 *       (1) pkey = null, expected result 2
 *       (2) val = null, len = 0, expected result 3
 *       (3) val = null, len != 0, expected result 4
 *       (4) val != null, len = 0, expected result 5
 *       (5) PointFormat = CRYPT_POINT_MAX, expected result 6
 *       (6) PointFormat = CRYPT_POINT_COMPRESSED, expected result 7
 *       (7) PointFormat = CRYPT_POINT_UNCOMPRESSED, expected result 8
 *       (8) PointFormat = CRYPT_POINT_HYBRID, expected result 9
 * @expect
 *    1. Success, and the context is not NULL.
 *    2-4. CRYPT_NULL_INPUT
 *    5. CRYPT_ECC_PKEY_ERR_CTRL_LEN
 *    6. CRYPT_ECC_PKEY_ERR_INVALID_POINT_FORMAT
 *    7-9. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_CTRL_API_TC002(void)
{
    ASSERT_TRUE(EAL_PkeyCtrl_Api_TC002(CRYPT_PKEY_ECDH) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_CTRL_API_TC003
 * @title  ECDH CRYPT_EAL_PkeyCtrl: Test the effect of the point format on the key.
 * @precon Registering memory-related functions.
 *         public key point
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-192/224/256/384/512, bp256r1/384r1/512/r1), expected result 2
 *    3. Convert the format of the public key vector to COMPRESSED, expected result 3
 *    4. Set the public key, expected result 4
 *    5. Call the CRYPT_EAL_PkeyCtrl method to set point format to COMPRESSED, expected result 5
 *    6. Call the CRYPT_EAL_PkeyCtrl method to set point format to HYBRID, expected result 6
 *    7. Get the public key, expected result 7
 *    8. Convert the format of the public key vector to HYBRID, expected result 8
 *    9. Compare the output of the preceding two steps, expected result 9
 * @expect
 *    1. Success, and the context is not NULL.
 *    2-8. CRYPT_SUCCESS
 *    9. The two are same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_CTRL_API_TC003(int eccId, Hex *pubKeyX, Hex *pubKeyY)
{
    if (IsCurveDisabled(eccId)) {
        SKIP_TEST();
    }
    ASSERT_TRUE(EAL_PkeyCtrl_Api_TC003(CRYPT_PKEY_ECDH, eccId, pubKeyX, pubKeyY) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GET_PRV_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyGetPrv: Test the validity of parameters.
 * @precon Registering memory-related functions.
 *         private key
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-224), expected result 2
 *    3. Get the private key when there is no private key, expected result 3
 *    4. Set the private key, expected result 4
 *    5. Call the CRYPT_EAL_PkeyGetPrv method:
 *       (1) pkey = null, expected result 5
 *       (2) prv = null, expected result 6
 *       (3) pkey.id != prv.id, expected result 7
 *       (4) Correct parameters., expected result 8
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_ECC_PKEY_ERR_EMPTY_KEY
 *    4. CRYPT_SUCCESS
 *    5-6. CRYPT_NULL_INPUT
 *    7. CRYPT_EAL_ERR_ALGID
 *    8. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GET_PRV_API_TC001(Hex *prvKey)
{
    ASSERT_TRUE(EAL_PkeyGetPrv_Api_TC001(CRYPT_PKEY_ECDH, prvKey) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GET_PUB_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyGetPub: Test the validity of parameters.
 * @precon Registering memory-related functions.
 *         public key point
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-224), expected result 2
 *    3. Get the public key when there is no public key, expected result 3
 *    4. Set the public key, expected result 4
 *    5. Call the CRYPT_EAL_PkeyGetPub method:
 *       (1) pkey = null, expected result 5
 *       (2) pub = null, expected result 6
 *       (3) pkey.id != pub.id, expected result 7
 *       (4) Correct parameters, expected result 8
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_ECC_PKEY_ERR_EMPTY_KEY
 *    4. CRYPT_SUCCESS
 *    5-6. CRYPT_NULL_INPUT
 *    7. CRYPT_EAL_ERR_ALGID
 *    8. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GET_PUB_API_TC001(Hex *pubKeyX, Hex *pubKeyY)
{
    ASSERT_TRUE(EAL_PkeyGetPub_Api_TC001(CRYPT_PKEY_ECDH, pubKeyX, pubKeyY) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_SET_PRV_API_TC001
 * @title  ECDH CRYPT_EAL_PkeySetPrv: Test the validity of parameters.
 * @precon Registering memory-related functions.
 *         Prepare valid private key and invalid private key.
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the the valid private key before setting the curve, expected result 2
 *    3. Set the para by eccId(p-224), expected result 3
 *    4. Call the CRYPT_EAL_PkeySetPrv method:
 *       (1) pkey = null, expected result 4
 *       (2) prv = null, expected result 5
 *       (3) pkey.id != prv.id, expected result 6
 *       (4) Set the valid private key, expected result 7
 *       (5) Set the invalid private key, expected result 8
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_NULL_INPUT
 *    3. CRYPT_SUCCESS
 *    4-5. CRYPT_NULL_INPUT
 *    6. CRYPT_EAL_ERR_ALGID
 *    7. CRYPT_SUCCESS
 *    8. CRYPT_ECC_PKEY_ERR_INVALID_PRIVATE_KEY
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_SET_PRV_API_TC001(Hex *prvKey, Hex *errorPrvKey)
{
    ASSERT_TRUE(EAL_PkeySetPrv_Api_TC001(CRYPT_PKEY_ECDH, prvKey, errorPrvKey) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_SET_PRV_API_TC002
 * @title  Check whether the public key is cleared when the private key is set.
 * @precon Registering memory-related functions.
 *         private key, public key point
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-224), expected result 2
 *    3. Set the the public key, expected result 3
 *    4. Set the the private key, expected result 4
 *    5. Get the the public key, expected result 5
 * @expect
 *    1. Success, and the context is not NULL.
 *    2-5. CRYPT_SUCCESSY
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_SET_PRV_API_TC002(Hex *prvKey, Hex *pubKeyX, Hex *pubKeyY)
{
    ASSERT_TRUE(EAL_PkeySetPrv_Api_TC002(CRYPT_PKEY_ECDH, prvKey, pubKeyX, pubKeyY) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_SET_PUB_API_TC001
 * @title  ECDH CRYPT_EAL_PkeySetPub: Test the validity of parameters.
 * @precon Prepare valid public key.
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the the public key before setting the curve, expected result 2
 *    3. Set the para by eccId(p-224), expected result 3
 *    4. Call the CRYPT_EAL_PkeySetPub method:
 *       (1) pkey = null, expected result 4
 *       (2) pub = null, expected result 5
 *       (3) pkey.id != pub.id, expected result 6
 *       (4) Set the valid public key, expected result 7
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_NULL_INPUT
 *    3. CRYPT_SUCCESS
 *    4-5. CRYPT_NULL_INPUT
 *    6. CRYPT_EAL_ERR_ALGID
 *    7. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_SET_PUB_API_TC001(Hex *pubKeyVector)
{
    ASSERT_TRUE(EAL_PkeySetPub_Api_TC001(CRYPT_PKEY_ECDH, pubKeyVector) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_SET_PUB_API_TC002
 * @title  Check whether the private key is cleared when the public key is set.
 * @precon Registering memory-related functions.
 *         public key, private key
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-224), expected result 2
 *    3. Set the the private key, expected result 3
 *    4. Set the the public key, expected result 4
 *    5. Get the the private key, expected result 5
 * @expect
 *    1. Success, and the context is not NULL.
 *    2-5. CRYPT_SUCCESSY
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_SET_PUB_API_TC002(Hex *prvKey, Hex *pubKey)
{
    ASSERT_TRUE(EAL_PkeySetPub_Api_TC002(CRYPT_PKEY_ECDH, prvKey, pubKey) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_SET_PUB_API_TC003
 * @title  Test the function of setting public keys of different lengths.
 * @precon Public keys of different lengths.
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-192/224/256/384/512, bp256r1/384r1/512/r1), expected result 2
 *    3. Set public keys of different lengths, expected result 3
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_SUCCESSY
 *    3. CRYPT_ECC_ERR_POINT_CODE
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_SET_PUB_API_TC003(int eccId, Hex *pubKey, Hex *errorPubKey, int isProvider)
{
    ASSERT_TRUE(EAL_PkeySetPub_Api_TC003(CRYPT_PKEY_ECDH, eccId, pubKey, errorPubKey, isProvider) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GET_PARA_ID_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyGetParaId test.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Get para id before creating context, expected result 1
 *    1. Create the context of the ecdh algorithm, expected result 2
 *    2. Set para id(p-192/224/256/384/512), expected result 3
 *    3. Get para id, expected result 4
 * @expect
 *    1. CRYPT_PKEY_PARAID_MAX
 *    2. Success, and the context is not NULL.
 *    3. CRYPT_SUCCESS
 *    4. The obtained id is the same as the set id.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GET_PARA_ID_API_TC001(int id)
{
    ASSERT_TRUE(EAL_PkeyGetParaId_Api_TC001(CRYPT_PKEY_ECDH, id) == 0);

EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_DUP_CTX_API_TC001
 * @title  ECDH CRYPT_EAL_PkeyDupCtx test.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create the context(pKeyCtx) of the ecdh algorithm, expected result 1
 *    2. Set the para by eccId(p-192/224/256/384/512, bp256r1/384r1/512/r1), expected result 2
 *    3. Call the CRYPT_EAL_PkeyDupCtx to dup context where the parameter is null, expected result 3
 *    4. Call the CRYPT_EAL_PkeyDupCtx to dup context(newCtx), expected result 4
 *    5. Get the reference count, expected result 5
 *    6. Compare the pkey ids obtained from pKeyCtx and newCtx, , expected result 6
 *    7. Compare the curve ids obtained from pKeyCtx and newCtx, expected result 7
 *    8. Compute the shared key with pKeyCtx and newCtx, expected result 8
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_SUCCESSY
 *    3. Return null.
 *    4. Return non-null.
 *    5. The reference count is 1.
 *    6-7. Both are the same.
 *    8. The two shared keys are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_DUP_CTX_API_TC001(int paraId, int isProvider)
{
    if (isProvider) {
        ASSERT_EQ(TestRandInitSelfCheck(), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    }
    uint8_t shareKey1[1030];
    uint32_t shareKeyLen1 = sizeof(shareKey1);
    uint8_t shareKey2[1030];
    uint32_t shareKeyLen2 = sizeof(shareKey2);

    CRYPT_EAL_PkeyCtx *pKeyCtx = NULL;
    CRYPT_EAL_PkeyCtx *newCtx = NULL;

    pKeyCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH, CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pKeyCtx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeySetParaById(pKeyCtx, (CRYPT_PKEY_ParaId)paraId) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyDupCtx(NULL) == NULL);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pKeyCtx), CRYPT_SUCCESS);

    newCtx = CRYPT_EAL_PkeyDupCtx(pKeyCtx);
    ASSERT_TRUE(newCtx != NULL);

    ASSERT_EQ(newCtx->references.count, 1);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetId(pKeyCtx) == CRYPT_EAL_PkeyGetId(newCtx));
    ASSERT_TRUE(CRYPT_EAL_PkeyGetParaId(pKeyCtx) == CRYPT_EAL_PkeyGetParaId(newCtx));

    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(pKeyCtx, newCtx, shareKey1, &shareKeyLen1), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(newCtx, pKeyCtx, shareKey2, &shareKeyLen2), CRYPT_SUCCESS);
    ASSERT_COMPARE("shared key", shareKey1, shareKeyLen1, shareKey2, shareKeyLen2);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pKeyCtx);
    CRYPT_EAL_PkeyFreeCtx(newCtx);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_CMP_FUNC_TC001
 * @title  ECDH: CRYPT_EAL_PkeyCmp test.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create the contexts(ctx1, ctx2) of the ecdh algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 2
 *    3. Set para id CRYPT_ECC_NISTP224 and public key for ctx1, expected result 3
 *    4. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 4
 *    5. Set para id CRYPT_ECC_NISTP256 for ctx2, expected result 5
 *    6. Set public key for ctx2, expected result 6
 *    7. Set para id CRYPT_ECC_NISTP224 and public key for ctx2, expected result 7
 *    8. Call the CRYPT_EAL_PkeyCmp to compare ctx1 and ctx2, expected result 8
 * @expect
 *    1. Success, and contexts are not NULL.
 *    2. CRYPT_ECC_KEY_PUBKEY_NOT_EQUAL
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_ECC_KEY_PUBKEY_NOT_EQUAL
 *    5. CRYPT_SUCCESS
 *    6. CRYPT_ECC_ERR_POINT_CODE
 *    7. CRYPT_SUCCESS
 *    8. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_CMP_FUNC_TC001(Hex *pubKeyX, Hex *pubKeyY)
{
    ASSERT_TRUE(EAL_PkeyCmp_Api_TC001(CRYPT_PKEY_ECDH, pubKeyX, pubKeyY) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_EXCH_FUNC_TC001
 * @title  ECDH key exchange test: set the key and exchange the key.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create two contexts(ecdhPkey, peerEcdhPubPkey) of the ECDH algorithm, expected result 1
 *    2. Init the drbg, expected result 2
 *    3. ecdhPkey: Set elliptic curve type(p-192/224/256/384/512, bp256r1/384r1/512/r1) and private key,
 *       expected result 3
 *    4. peerEcdhPubPkey: Set elliptic curve type(p-192/224/256/384/512, bp256r1/384r1/512/r1)
 *       and public key(compressed/uncompressed/hybrid), expected result 4
 *    5. Compute the shared key, expected result 5
 *    6. Compare the output shared secret and shared secret vector, expected result 6
 * @expect
 *    1. Success, and two contexts are not NULL.
 *    2-5. CRYPT_SUCCESS
 *    6. The two shared secrets are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_EXCH_FUNC_TC001(
    int eccId, Hex *prvKeyVector, Hex *pubKeyX, Hex *pubKeyY, int pointFormat, Hex *shareKeyVector, int isProvider)
{
    if (IsCurveDisabled(eccId)) {
        SKIP_TEST();
    }
    int ret;
    CRYPT_EAL_PkeyCtx *ecdhPkey = NULL;
    CRYPT_EAL_PkeyCtx *peerEcdhPubPkey = NULL;
    CRYPT_EAL_PkeyPrv ecdhPrvkey = {0};
    CRYPT_EAL_PkeyPub peerEcdhPubkey;
    KeyData pubKeyVector = {{0}, KEY_MAX_LEN};
    uint8_t *shareKey = NULL;
    uint32_t shareKeyLen;

    TestMemInit();
    if (isProvider) {
        ASSERT_EQ(TestRandInitSelfCheck(), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    }

    ecdhPkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_EXCH_OPERATE, "provider=default", isProvider);
    peerEcdhPubPkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    ASSERT_TRUE(ecdhPkey != NULL && peerEcdhPubPkey != NULL);

    /* Local: Set elliptic curve type and private key. */
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(ecdhPkey, eccId), CRYPT_SUCCESS);
    Ecc_SetPrvKey(&ecdhPrvkey, CRYPT_PKEY_ECDH, prvKeyVector->x, prvKeyVector->len);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(ecdhPkey, &ecdhPrvkey), CRYPT_SUCCESS);

    /* Peer: Set elliptic curve type and public key. */
    /* Create a key structure to store the public key. */
    ret = EccPointToBuffer(pubKeyX, pubKeyY, pointFormat, &pubKeyVector);
    ASSERT_TRUE_AND_LOG("EccPointToVector", ret == CRYPT_SUCCESS);
    Ecc_SetPubKey(&peerEcdhPubkey, CRYPT_PKEY_ECDH, pubKeyVector.data, pubKeyVector.len);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(peerEcdhPubPkey, eccId), CRYPT_SUCCESS);
    CRYPT_RandRegistEx(TestSimpleRandEx);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(peerEcdhPubPkey, &peerEcdhPubkey), CRYPT_SUCCESS);
    if (isProvider) {
        CRYPT_RandRegistEx(TestSimpleRandExSelfCheck);
    }

    /* Compute share secret. */
    shareKeyLen = CRYPT_EAL_PkeyGetKeyLen(ecdhPkey);
    ASSERT_TRUE(shareKeyLen > shareKeyVector->len);
    shareKey = (uint8_t *)malloc(shareKeyVector->len);
    ASSERT_TRUE(shareKey != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeyComputeShareKey(ecdhPkey, peerEcdhPubPkey, shareKey, &shareKeyLen), CRYPT_SUCCESS);
    ASSERT_TRUE_AND_LOG("Compare ShareKey Len", shareKeyLen == shareKeyVector->len);
    ASSERT_COMPARE("Compare ShareKey", shareKey, shareKeyLen, shareKeyVector->x, shareKeyVector->len);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ecdhPkey);
    CRYPT_EAL_PkeyFreeCtx(peerEcdhPubPkey);
    TestRandDeInit();
    free(shareKey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GET_PARA_FUNC_TC001
 * @title  ECDH CRYPT_EAL_PkeyGetPara test.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create context of the ECDH algorithm, expected result 1
 *    2. Set para, expected result 2
 *    3. Get para, expected result 3
 *    4. Check whether the set parameters and the obtained parameters are the same, expected result 4
 * @expect
 *    1. Success, and two contexts are not NULL.
 *    2-3. CRYPT_SUCCESS
 *    4. The parameters are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GET_PARA_FUNC_TC001(Hex *p, Hex *a, Hex *b, Hex *x, Hex *y, Hex *n, Hex *h)
{
    ASSERT_TRUE(EAL_PkeyGetPara_Func_TC001(CRYPT_PKEY_ECDH, p, a, b, x, y, n, h) == 0);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GEN_KEY_FUNC_TC001
 * @title  ECDH CRYPT_EAL_PkeyGen test.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create context of the ECDH algorithm, expected result 1
 *    2. Set elliptic curve type, expected result 2
 *    3. Mock BN_RandRange to STUB_RandRangeK, expected result 3
 *    4. Init the drbg, expected result 4
 *    5. Call the CRYPT_EAL_PkeyGen method to generate a key pair, expected result 5
 *    6. Get public key and private key, expected result 6
 *    7. Compare the getted key and vector, expected result 7
 * @expect
 *    1. Success, and two contexts are not NULL.
 *    2. CRYPT_SUCCESS
 *    3. SUccess.
 *    4-6. CRYPT_SUCCESS
 *    7. The getted key and vector are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GEN_KEY_FUNC_TC001(
    int eccId, Hex *prvKeyVector, Hex *pubKeyX, Hex *pubKeyY, int pointFormat, int isProvider)
{
    if (IsCurveDisabled(eccId)) {
        SKIP_TEST();
    }
    Ecc_GenKey(CRYPT_PKEY_ECDH, eccId, prvKeyVector, pubKeyX, pubKeyY, pointFormat, isProvider);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GET_KEY_BITS_FUNC_TC001
 * @title  ECDH: get key bits.
 * @brief
 *    1. Create a context of the ECDH algorithm, expected result 1
 *    2. Get key bits, expected result 2
 * @expect
 *    1. Success, and context is not NULL.
 *    2. Equal to keyBits.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GET_KEY_BITS_FUNC_TC001(int paraid, int keyBits, int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pkey, paraid), CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetKeyBits(pkey) == (uint32_t)keyBits);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_GET_SEC_BITS_FUNC_TC001
 * @title  ECDH CRYPT_EAL_PkeyGetSecurityBits test.
 * @precon nan
 * @brief
 *    1. Create the context of the ecdh algorithm, expected result 1
 *    2. Set ecdh para, expected result 2
 *    3. Call the CRYPT_EAL_PkeyGetSecurityBits Obtains secbits, expected result 3
 * @expect
 *    1. Success, and the context is not null.
 *    2. CRYPT_SUCCESS
 *    3. The return value is secBits.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_GET_SEC_BITS_FUNC_TC001(int paraid, int secBits)
{
    CRYPT_EAL_PkeyCtx *pkey = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pkey, paraid), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetSecurityBits(pkey), secBits);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_CHECK_KEYPAIR_FUNC_TC001
 * @title  ECDH CRYPT_EAL_PkeyPairCheck test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_CHECK_KEYPAIR_FUNC_TC001(int paraid, int isProvider)
{
#if !defined(HITLS_CRYPTO_ECDH_CHECK)
    (void)paraid;
    (void)isProvider;
    SKIP_TEST();
#else
    TestMemInit();
    uint8_t wrong[KEY_MAX_LEN] = {1};
    CRYPT_EAL_PkeyPub ecdhPubKey = {0};
    CRYPT_EAL_PkeyPrv ecdhPrvKey = {0};

    KeyData pubKeyVector = {{0}, KEY_MAX_LEN};
    KeyData prvKeyVector = {{0}, KEY_MAX_LEN};
    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *pubCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(pubCtx != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    if (isProvider) {
        ASSERT_EQ(TestRandInitSelfCheck(), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    }

    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pkey, paraid), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pubCtx, paraid), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(prvCtx, paraid), CRYPT_SUCCESS);

    Ecc_SetPubKey(&ecdhPubKey, CRYPT_PKEY_ECDH, pubKeyVector.data, pubKeyVector.len);
    Ecc_SetPrvKey(&ecdhPrvKey, CRYPT_PKEY_ECDH, prvKeyVector.data, prvKeyVector.len);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey, pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &ecdhPubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &ecdhPrvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &ecdhPubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &ecdhPrvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_SUCCESS);

    ecdhPrvKey.key.eccPrv.data = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &ecdhPrvKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_ECDH_PAIRWISE_CHECK_FAIL);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_CHECK_PRVKEY_FUNC_TC001
 * @title  ECDH CRYPT_EAL_PkeyPrvCheck test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_CHECK_PRVKEY_FUNC_TC001(int paraid, int isProvider)
{
#if !defined(HITLS_CRYPTO_ECDH_CHECK)
    (void)paraid;
    (void)isProvider;
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_EAL_PkeyPrv ecdhPrvKey = {0};
    CRYPT_ECDH_Ctx *ctx = NULL;
    BN_BigNum *n = NULL;
    BN_BigNum *prvKey = NULL;

    KeyData prvKeyVector = {{0}, KEY_MAX_LEN};
    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_ECDH,
         CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    if (isProvider) {
        ASSERT_EQ(TestRandInitSelfCheck(), CRYPT_SUCCESS);
    } else {
        ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    }

    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(pkey, paraid), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetParaById(prvCtx, paraid), CRYPT_SUCCESS);

    Ecc_SetPrvKey(&ecdhPrvKey, CRYPT_PKEY_ECDH, prvKeyVector.data, prvKeyVector.len);

    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_ECC_PKEY_ERR_EMPTY_KEY);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    ctx = (CRYPT_ECDH_Ctx *)pkey->key;
    prvKey = ctx->prvkey;
    n = ECC_GetParaN(ctx->para);

    (void)BN_Copy(prvKey, n);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_ECDH_INVALID_PRVKEY);

    (void)BN_SubLimb(prvKey, prvKey, 1); // key = n - 1
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    (void)BN_Zeroize(prvKey); // key = 0
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_ECDH_INVALID_PRVKEY);
EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    BN_Destroy(n);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_MUL_CAL_TEST_FUNC_TC001
 * @title  ECDH SDV_CRYPTO_ECC_MUL_CAL_TEST_FUNC_TC001 test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_MUL_CAL_TEST_FUNC_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ASSERT_TRUE(para != NULL);
    BN_BigNum *N = ECC_GetParaN(para);
    ASSERT_TRUE(N != NULL);
    BN_BigNum *rand = BN_Create(0);
    ASSERT_TRUE(rand != NULL);
    ASSERT_EQ(BN_RandRange(rand, N), CRYPT_SUCCESS);

    ECC_Point *point1 = ECC_NewPoint(para);
    ASSERT_TRUE(point1 != NULL);
    ECC_Point *point2 = ECC_NewPoint(para);
    ASSERT_TRUE(point2 != NULL);
    ECC_Point *point3 = ECC_NewPoint(para);
    ASSERT_TRUE(point3 != NULL);

    // cal N*G
    ASSERT_EQ(ECC_PointMul(para, point1, N, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulFast(para, point2, N, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, point1, point2), CRYPT_SUCCESS);
    // cal random*G
    ASSERT_EQ(ECC_PointMul(para, point1, rand, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulFast(para, point2, rand, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, point1, point2), CRYPT_SUCCESS);
    // cal random*Point
    ASSERT_EQ(ECC_PointMul(para, point2, rand, point1), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulFast(para, point3, rand, point1), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, point2, point3), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(point1);
    ECC_FreePoint(point2);
    ECC_FreePoint(point3);
    BN_Destroy(rand);
    BN_Destroy(N);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_ADD_CAL_TEST_FUNC_TC001
 * @title  ECDH SDV_CRYPTO_ECC_ADD_CAL_TEST_FUNC_TC001 test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_ADD_CAL_TEST_FUNC_TC001(int paraId, Hex *bk1, Hex *bk2, Hex *bk3)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ECC_Point *twoG = ECC_NewPoint(para);
    ECC_Point *pt1 = ECC_NewPoint(para);
    ECC_Point *pt2 = ECC_NewPoint(para);
    ECC_Point *r1 = ECC_NewPoint(para);
    ECC_Point *r2 = ECC_NewPoint(para);

    BN_BigNum *bnk1 = BN_Create(0);
    BN_BigNum *bnk2 = BN_Create(0);
    BN_BigNum *bnk3 = BN_Create(0);

    ASSERT_TRUE(bnk1 != NULL);
    ASSERT_TRUE(bnk2 != NULL);
    ASSERT_TRUE(bnk3 != NULL);
    ASSERT_TRUE(twoG != NULL);
    ASSERT_TRUE(pt1 != NULL);
    ASSERT_TRUE(pt2 != NULL);
    ASSERT_TRUE(r1 != NULL);
    ASSERT_TRUE(r2 != NULL);

    ASSERT_EQ(BN_Bin2Bn(bnk1, bk1->x, bk1->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(bnk2, bk2->x, bk2->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(bnk3, bk3->x, bk3->len), CRYPT_SUCCESS);
    // cal 2*G
    ASSERT_EQ(ECP_PointMulFast(para, twoG, bnk3, NULL), CRYPT_SUCCESS);

    ASSERT_EQ(ECP_PointMulFast(para, pt1, bnk1, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMulFast(para, pt2, bnk2, twoG), CRYPT_SUCCESS);

    ASSERT_EQ(ECC_PointAddAffine(para, r1, pt1, pt2), CRYPT_SUCCESS);

    ASSERT_EQ(ECC_PointMulAdd(para, r2, bnk1, bnk2, twoG), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, r1, r2), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(twoG);
    ECC_FreePoint(pt1);
    ECC_FreePoint(pt2);
    ECC_FreePoint(r1);
    ECC_FreePoint(r2);
    BN_Destroy(bnk1);
    BN_Destroy(bnk2);
    BN_Destroy(bnk3);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_POINTMUL_ZERO_K_TC001
 * @title  ECC_PointMul and ECC_PointMulAdd with k=0 should not crash.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_POINTMUL_ZERO_K_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ASSERT_TRUE(para != NULL);

    BN_BigNum *zero = BN_Create(0);
    ASSERT_TRUE(zero != NULL);
    BN_BigNum *one = BN_Create(0);
    ASSERT_TRUE(one != NULL);
    ASSERT_EQ(BN_SetLimb(one, 1), CRYPT_SUCCESS);

    ECC_Point *r = ECC_NewPoint(para);
    ASSERT_TRUE(r != NULL);
    ECC_Point *G = ECC_NewPoint(para);
    ASSERT_TRUE(G != NULL);

    // Get generator point: 1*G
    ASSERT_EQ(ECC_PointMul(para, G, one, NULL), CRYPT_SUCCESS);

    // ECC_PointMul with k=0 should return infinity
    ASSERT_EQ(ECC_PointMul(para, r, zero, NULL), CRYPT_SUCCESS);

    // ECC_PointMul with k=0 and explicit point should return infinity
    ASSERT_EQ(ECC_PointMul(para, r, zero, G), CRYPT_SUCCESS);

    // ECC_PointMulAdd: k1=0, k2=0 should return infinity
    ASSERT_EQ(ECC_PointMulAdd(para, r, zero, zero, G), CRYPT_SUCCESS);

    // ECC_PointMulAdd: k1=0, k2!=0 should return k2*pt
    ASSERT_EQ(ECC_PointMulAdd(para, r, zero, one, G), CRYPT_SUCCESS);
    // Verify result equals G (since 0*G + 1*G = G)
    ASSERT_EQ(ECC_PointCmp(para, r, G), CRYPT_SUCCESS);

    // ECC_PointMulAdd: k1!=0, k2=0 should return k1*G
    ASSERT_EQ(ECC_PointMulAdd(para, r, one, zero, G), CRYPT_SUCCESS);
    // Verify result equals G (since 1*G + 0*G = G)
    ASSERT_EQ(ECC_PointCmp(para, r, G), CRYPT_SUCCESS);

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(r);
    ECC_FreePoint(G);
    BN_Destroy(zero);
    BN_Destroy(one);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_SM2_POINTMUL_ORDER_PLUS_TC001
 * @brief  Check the fixed-base multiplier when a Booth digit equals the accumulator.
 * @expect (n + 26)G equals 26G.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_SM2_POINTMUL_ORDER_PLUS_TC001(void)
{
    if (IsCurveDisabled(CRYPT_ECC_SM2)) {
        SKIP_TEST();
    }
    TestMemInit();
    ECC_Para *para = NULL;
    ECC_Point *result = NULL;
    ECC_Point *expected = NULL;
    BN_BigNum *order = NULL;
    BN_BigNum *orderPlus26 = NULL;
    BN_BigNum *scalar26 = NULL;
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    result = ECC_NewPoint(para);
    expected = ECC_NewPoint(para);
    order = ECC_GetParaN(para);
    orderPlus26 = BN_Create(0);
    scalar26 = BN_Create(0);
    ASSERT_TRUE(result != NULL);
    ASSERT_TRUE(expected != NULL);
    ASSERT_TRUE(order != NULL);
    ASSERT_TRUE(orderPlus26 != NULL);
    ASSERT_TRUE(scalar26 != NULL);
    ASSERT_EQ(BN_AddLimb(orderPlus26, order, 26), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetLimb(scalar26, 26), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointMul(para, result, orderPlus26, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointMul(para, expected, scalar26, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, result, expected), CRYPT_SUCCESS);
EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(result);
    ECC_FreePoint(expected);
    BN_Destroy(order);
    BN_Destroy(orderPlus26);
    BN_Destroy(scalar26);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_MODORDERINV_ZERO_TC001
 * @brief  ECC_ModOrderInv with zero input keeps the curve-specific error code.
 * @expect CRYPT_ECC_INVERSE_INPUT_ZERO for assembly-accelerated P-256, CRYPT_BN_ERR_DIVISOR_ZERO otherwise.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_MODORDERINV_ZERO_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ECC_Para *para = ECC_NewPara(paraId);
    BN_BigNum *r = BN_Create(256);
    BN_BigNum *a = BN_Create(256);
    ASSERT_TRUE(para != NULL && r != NULL && a != NULL);
    int32_t expected = CRYPT_BN_ERR_DIVISOR_ZERO;
#if defined(HITLS_CRYPTO_CURVE_NISTP256) && defined(HITLS_CRYPTO_CURVE_NISTP256_ASM) && \
    defined(HITLS_CRYPTO_NIST_ECC_ACCELERATE)
    if (paraId == CRYPT_ECC_NISTP256) {
        expected = CRYPT_ECC_INVERSE_INPUT_ZERO;
    }
#endif
    ASSERT_EQ(ECC_ModOrderInv(para, r, a), expected);
EXIT:
    TestErrClear();
    BN_Destroy(a);
    BN_Destroy(r);
    ECC_FreePara(para);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_SM2_MODINV_BOUNDARY_TC001
 * @brief  Convert scaled SM2 generators to affine coordinates and check order inverses at boundary values.
 * @expect Affine conversion recovers the generator; zero scale returns infinity; order inverses match BN_ModInv.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_SM2_MODINV_BOUNDARY_TC001(Hex *value, int expectedRet)
{
#ifndef HITLS_CRYPTO_CURVE_SM2_ASM
    if (expectedRet == CRYPT_BN_SPACE_NOT_ENOUGH) {
        SKIP_TEST();
    }
#endif
    ECC_Para *para = NULL;
    ECC_Point *scaled = NULL;
    ECC_Point *affine = NULL;
    BN_BigNum *input = NULL;
    BN_BigNum *inverse = NULL;
    BN_BigNum *reference = NULL;
    BN_Optimizer *opt = NULL;

    TestMemInit();
    para = ECC_NewPara(CRYPT_ECC_SM2);
    input = BN_Create(256);
    inverse = BN_Create(256);
    reference = BN_Create(256);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(para != NULL && input != NULL && inverse != NULL && reference != NULL && opt != NULL);
    scaled = ECC_NewPoint(para);
    affine = ECC_NewPoint(para);
    ASSERT_TRUE(scaled != NULL && affine != NULL);
    ASSERT_EQ(BN_Bin2Bn(input, value->x, value->len), CRYPT_SUCCESS);

    ASSERT_EQ(BN_Mod(&scaled->z, input, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModSqr(inverse, &scaled->z, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModMul(reference, inverse, &scaled->z, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModMul(&scaled->x, para->x, inverse, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModMul(&scaled->y, para->y, reference, para->p, opt), CRYPT_SUCCESS);
    if (BN_IsZero(&scaled->z)) {
        ASSERT_EQ(ECC_GetPoint2Bn(para, scaled, inverse, reference), CRYPT_ECC_POINT_AT_INFINITY);
        TestErrClear();
    } else {
        ASSERT_EQ(para->method->point2Affine(para, affine, scaled), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(&affine->x, para->x), 0);
        ASSERT_EQ(BN_Cmp(&affine->y, para->y), 0);
        ASSERT_TRUE(BN_IsOne(&affine->z));
        ASSERT_EQ(para->method->point2Affine(para, scaled, scaled), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(&scaled->x, para->x), 0);
        ASSERT_EQ(BN_Cmp(&scaled->y, para->y), 0);
        ASSERT_TRUE(BN_IsOne(&scaled->z));
    }
#if defined(HITLS_CRYPTO_CURVE_SM2_ASM) && defined(HITLS_SIXTY_FOUR_BITS)
    if (BN_IsZero(input) || BN_IsNegative(input) || BN_Cmp(input, para->n) >= 0) {
        goto EXIT;
    }
#endif
    ASSERT_EQ(ECC_ModOrderInv(para, inverse, input), expectedRet);
    if (expectedRet == CRYPT_SUCCESS) {
        ASSERT_EQ(BN_ModInv(reference, input, para->n, opt), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(inverse, reference), 0);
    }
EXIT:
    ECC_FreePoint(affine);
    ECC_FreePoint(scaled);
    BN_OptimizerDestroy(opt);
    BN_Destroy(reference);
    BN_Destroy(inverse);
    BN_Destroy(input);
    ECC_FreePara(para);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_SM2_MODINV_BUFFER_TC001
 * @brief  Check minimal input capacity, output expansion, and input/output aliasing.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_SM2_MODINV_BUFFER_TC001(int bits, int alias)
{
    ECC_Para *para = NULL;
    BN_BigNum *input = NULL;
    BN_BigNum *result = NULL;
    BN_BigNum *reference = NULL;
    BN_Optimizer *opt = NULL;

    TestMemInit();
    para = ECC_NewPara(CRYPT_ECC_SM2);
    input = BN_Create(bits);
    result = BN_Create(0);
    reference = BN_Create(256);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(para != NULL && input != NULL && result != NULL && reference != NULL && opt != NULL);
    ASSERT_EQ(BN_SetBit(input, bits - 1), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModInv(reference, input, para->n, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetFlag(input, CRYPT_BN_FLAG_CONSTTIME), CRYPT_SUCCESS);
    BN_BigNum *out = alias ? input : result;
    ASSERT_EQ(ECC_ModOrderInv(para, out, input), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Cmp(out, reference), 0);
    ASSERT_TRUE(!BN_IsNegative(out) && !BN_IsZero(out) && BN_Cmp(out, para->n) < 0);
    if (!alias) {
        ASSERT_EQ(BN_Zeroize(reference), CRYPT_SUCCESS);
        ASSERT_EQ(BN_SetBit(reference, bits - 1), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(input, reference), 0);
    }

EXIT:
    BN_OptimizerDestroy(opt);
    BN_Destroy(reference);
    BN_Destroy(result);
    BN_Destroy(input);
    ECC_FreePara(para);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_MUL_INFINITY_POINT_TC001
 * @brief  Compute 0*G to produce the point at infinity, then verify point operations do not hang.
 * @expect 0*G is at infinity; ECC_GetPoint returns CRYPT_ECC_POINT_AT_INFINITY without hanging.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_MUL_INFINITY_POINT_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ASSERT_TRUE(para != NULL);
    BN_BigNum *zero = BN_Create(0);
    ASSERT_TRUE(zero != NULL);

    ECC_Point *inf = ECC_NewPoint(para);
    ASSERT_TRUE(inf != NULL);
    ASSERT_EQ(ECC_PointMul(para, inf, zero, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointAtInfinity(para, inf), CRYPT_ECC_POINT_AT_INFINITY);

    CRYPT_Data x = {0};
    CRYPT_Data y = {0};
    uint8_t xBuf[ECC_MAX_BIT_LEN / 8 + 1];
    uint8_t yBuf[ECC_MAX_BIT_LEN / 8 + 1];
    x.data = xBuf;
    x.len = sizeof(xBuf);
    y.data = yBuf;
    y.len = sizeof(yBuf);
    ASSERT_EQ(ECC_GetPoint(para, inf, &x, &y), CRYPT_ECC_POINT_AT_INFINITY);

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(inf);
    BN_Destroy(zero);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_MULADD_INFINITY_POINT_TC001
 * @brief  ECC_PointMulAdd with k2=0 produces infinity; verify ECC_GetPoint does not hang.
 * @expect k1*G + 0*pt = k1*G is a valid point (not infinity).
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_MULADD_INFINITY_POINT_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ASSERT_TRUE(para != NULL);
    BN_BigNum *N = ECC_GetParaN(para);
    ASSERT_TRUE(N != NULL);
    ECC_Point *G = ECC_GetGFromPara(para);
    ASSERT_TRUE(G != NULL);
    BN_BigNum *k1 = BN_Create(0);
    BN_BigNum *k2 = BN_Create(0);
    ASSERT_TRUE(k1 != NULL);
    ASSERT_TRUE(k2 != NULL);
    ASSERT_EQ(BN_Bin2Bn(k1, (const uint8_t *)"\x02", 1), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Zeroize(k2), CRYPT_SUCCESS);

    ECC_Point *r = ECC_NewPoint(para);
    ASSERT_TRUE(r != NULL);
    ASSERT_EQ(ECC_PointMulAdd(para, r, k1, k2, G), CRYPT_SUCCESS);

    CRYPT_Data x = {0};
    CRYPT_Data y = {0};
    uint8_t xBuf[ECC_MAX_BIT_LEN / 8 + 1];
    uint8_t yBuf[ECC_MAX_BIT_LEN / 8 + 1];
    x.data = xBuf;
    x.len = sizeof(xBuf);
    y.data = yBuf;
    y.len = sizeof(yBuf);
    ASSERT_EQ(ECC_GetPoint(para, r, &x, &y), CRYPT_SUCCESS);

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(G);
    ECC_FreePoint(r);
    BN_Destroy(k1);
    BN_Destroy(k2);
    BN_Destroy(N);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_POINTADD_INFINITY_POINT_TC001
 * @brief  ECC_PointAddAffine with an infinity input point returns the other point without hanging.
 * @expect Adding infinity to a valid point returns the valid point.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_POINTADD_INFINITY_POINT_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ASSERT_TRUE(para != NULL);
    BN_BigNum *zero = BN_Create(0);
    BN_BigNum *k = BN_Create(0);
    ASSERT_TRUE(zero != NULL);
    ASSERT_TRUE(k != NULL);
    ASSERT_EQ(BN_Bin2Bn(k, (const uint8_t *)"\x02", 1), CRYPT_SUCCESS);

    ECC_Point *P = ECC_NewPoint(para);
    ECC_Point *inf = ECC_NewPoint(para);
    ECC_Point *result = ECC_NewPoint(para);
    ASSERT_TRUE(P != NULL);
    ASSERT_TRUE(inf != NULL);
    ASSERT_TRUE(result != NULL);
    ASSERT_EQ(ECC_PointMul(para, P, k, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointMul(para, inf, zero, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointAtInfinity(para, inf), CRYPT_ECC_POINT_AT_INFINITY);

    ASSERT_EQ(ECC_PointAddAffine(para, result, inf, P), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointAtInfinity(para, result), CRYPT_SUCCESS);

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(P);
    ECC_FreePoint(inf);
    ECC_FreePoint(result);
    BN_Destroy(zero);
    BN_Destroy(k);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECC_MULADD_INFINITY_RESULT_TC001
 * @brief  ECC_PointMulAdd with k1=1, k2=N-1, pt=G produces infinity (z=0); verify PointToAffineCore handles infinity without hang.
 * @expect ECC_PointMulAdd returns CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_MULADD_INFINITY_RESULT_TC001(int paraId)
{
    if (IsCurveDisabled(paraId)) {
        SKIP_TEST();
    }
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ECC_Para *para = ECC_NewPara(paraId);
    ASSERT_TRUE(para != NULL);
    BN_BigNum *N = ECC_GetParaN(para);
    ASSERT_TRUE(N != NULL);
    ECC_Point *G = ECC_GetGFromPara(para);
    ASSERT_TRUE(G != NULL);

    BN_BigNum *k1 = BN_Create(0);
    BN_BigNum *k2 = BN_Create(0);
    BN_BigNum *one = BN_Create(0);
    ASSERT_TRUE(k1 != NULL);
    ASSERT_TRUE(k2 != NULL);
    ASSERT_TRUE(one != NULL);
    ASSERT_EQ(BN_Bin2Bn(k1, (const uint8_t *)"\x01", 1), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(one, (const uint8_t *)"\x01", 1), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Copy(k2, N), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Sub(k2, k2, one), CRYPT_SUCCESS);

    ECC_Point *r = ECC_NewPoint(para);
    ASSERT_TRUE(r != NULL);
    ASSERT_EQ(ECC_PointMulAdd(para, r, k1, k2, G), CRYPT_SUCCESS);

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(G);
    ECC_FreePoint(r);
    BN_Destroy(N);
    BN_Destroy(k1);
    BN_Destroy(k2);
    BN_Destroy(one);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_DUP_REF_INIT_FAIL_TC001
 * @title  ECDH duplication must not consume a failed reference lock output.
 * @precon Thread-lock based reference counting is enabled.
 * @brief  Fail the ECC duplicate's reference-lock creation with a poison output, then release all contexts.
 * @expect Duplication fails without writing or freeing the poison lock.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_DUP_REF_INIT_FAIL_TC001(void)
{
#ifndef HITLS_ATOMIC_THREAD_LOCK
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *src = NULL;
    CRYPT_EAL_PkeyCtx *dup = NULL;
    bool dupFailed = false;
    uint32_t poisonWriteCalls = 0;
    uint32_t poisonFreeCalls = 0;

    TestMemInit();
    ASSERT_EQ(TestThreadLockFailureStart(), BSL_SUCCESS);
    src = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    ASSERT_TRUE(src != NULL);

    TestThreadLockFailureSetIndex(0);
    dup = CRYPT_EAL_PkeyDupCtx(src);
    dupFailed = (dup == NULL);

    TestThreadLockFailureSetIndex(-1);
    CRYPT_EAL_PkeyFreeCtx(dup);
    dup = NULL;
    CRYPT_EAL_PkeyFreeCtx(src);
    src = NULL;
    poisonWriteCalls = TestThreadLockFailureGetWriteCalls();
    poisonFreeCalls = TestThreadLockFailureGetFreeCalls();
    TestThreadLockFailureStop();

    ASSERT_TRUE(dupFailed);
    ASSERT_EQ(poisonWriteCalls, 0);
    ASSERT_EQ(poisonFreeCalls, 0);
EXIT:
    TestThreadLockFailureSetIndex(-1);
    CRYPT_EAL_PkeyFreeCtx(dup);
    CRYPT_EAL_PkeyFreeCtx(src);
    TestThreadLockFailureStop();
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_ECDH_COPY_REF_INIT_FAIL_TC001
 * @title  PkeyCopyCtx remains transactional when reference-lock creation fails.
 * @precon Thread-lock based reference counting is enabled.
 * @brief  Fail the outer Pkey reference-lock creation after the ECC key has been duplicated.
 * @expect Copy fails, the destination retains its original key and lock, and no poison lock is consumed.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECDH_COPY_REF_INIT_FAIL_TC001(void)
{
#ifndef HITLS_ATOMIC_THREAD_LOCK
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *src = NULL;
    CRYPT_EAL_PkeyCtx *dst = NULL;
    void *oldKey = NULL;
    BSL_SAL_ThreadLockHandle oldRefLock = NULL;
    int32_t ret = CRYPT_SUCCESS;
    bool dstPreserved = false;
    uint32_t poisonWriteCalls = 0;
    uint32_t poisonFreeCalls = 0;

    TestMemInit();
    ASSERT_EQ(TestThreadLockFailureStart(), BSL_SUCCESS);
    src = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    dst = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDH);
    ASSERT_TRUE(src != NULL);
    ASSERT_TRUE(dst != NULL);
    oldKey = dst->key;
    oldRefLock = dst->references.lock;

    TestThreadLockFailureSetIndex(1);
    ret = CRYPT_EAL_PkeyCopyCtx(dst, src);
    dstPreserved = (dst->key == oldKey && dst->references.lock == oldRefLock);

    TestThreadLockFailureSetIndex(-1);
    CRYPT_EAL_PkeyFreeCtx(dst);
    dst = NULL;
    CRYPT_EAL_PkeyFreeCtx(src);
    src = NULL;
    poisonWriteCalls = TestThreadLockFailureGetWriteCalls();
    poisonFreeCalls = TestThreadLockFailureGetFreeCalls();
    TestThreadLockFailureStop();

    ASSERT_EQ(ret, CRYPT_MEM_ALLOC_FAIL);
    ASSERT_TRUE(dstPreserved);
    ASSERT_EQ(poisonWriteCalls, 0);
    ASSERT_EQ(poisonFreeCalls, 0);
EXIT:
    TestThreadLockFailureSetIndex(-1);
    CRYPT_EAL_PkeyFreeCtx(dst);
    CRYPT_EAL_PkeyFreeCtx(src);
    TestThreadLockFailureStop();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_ECC_SM2_COORDINATE_WIDTH_TC001
 * @brief Check affine conversion and multiplication with different coordinate widths.
 * @expect Results match the original affine point.
 * @precon SM2 enabled.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_ECC_SM2_COORDINATE_WIDTH_TC001(Hex *point, Hex *scale)
{
#ifndef HITLS_CRYPTO_CURVE_SM2
    (void)point;
    (void)scale;
    SKIP_TEST();
#else
    ECC_Para *para = NULL;
    ECC_Point *expected = NULL;
    ECC_Point *input = NULL;
    ECC_Point *result = NULL;
    BN_BigNum *power = NULL;
    BN_BigNum *one = NULL;
    BN_BigNum *zero = NULL;
    BN_Optimizer *opt = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    expected = ECC_NewPoint(para);
    input = ECC_NewPoint(para);
    result = ECC_NewPoint(para);
    power = BN_Create(256);
    one = BN_Create(256);
    zero = BN_Create(256);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(expected != NULL && input != NULL && result != NULL);
    ASSERT_TRUE(power != NULL && one != NULL && zero != NULL && opt != NULL);
    ASSERT_EQ(ECC_DecodePoint(para, expected, point->x, point->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(&input->z, scale->x, scale->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModSqr(power, &input->z, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModMul(&input->x, &expected->x, power, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModMul(power, power, &input->z, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModMul(&input->y, &expected->y, power, para->p, opt), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetLimb(one, 1), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->point2Affine(para, result, input), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->point2Affine(para, result, result), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Cmp(&result->x, &expected->x), 0);
    ASSERT_EQ(BN_Cmp(&result->y, &expected->y), 0);
    ASSERT_TRUE(BN_IsOne(&result->z));

    ASSERT_EQ(ECC_PointMul(para, result, one, input), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->point2Affine(para, result, result), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Cmp(&result->x, &expected->x), 0);
    ASSERT_EQ(BN_Cmp(&result->y, &expected->y), 0);
    ASSERT_TRUE(BN_IsOne(&result->z));

    ASSERT_EQ(ECC_PointMulAdd(para, result, zero, one, input), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->point2Affine(para, result, result), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Cmp(&result->x, &expected->x), 0);
    ASSERT_EQ(BN_Cmp(&result->y, &expected->y), 0);
    ASSERT_TRUE(BN_IsOne(&result->z));
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BN_OptimizerDestroy(opt);
    BN_Destroy(zero);
    BN_Destroy(one);
    BN_Destroy(power);
    ECC_FreePoint(result);
    ECC_FreePoint(input);
    ECC_FreePoint(expected);
    ECC_FreePara(para);
    TestRandDeInit();
#endif
}
/* END_CASE */
