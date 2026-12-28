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
/* INCLUDE_BASE test_suite_sdv_eal_sm2 */

/* BEGIN_HEADER */

#include <string.h>
#include "asm_ecp_sm2.h"
#include "ecp_sm2.h"
#include "crypt_eal_pkey.h"
#include "eal_pkey_local.h"
#include "eal_md_local.h"
#include "crypt_bn.h"
#include "crypt_ecc.h"
#include "ecc_local.h"
#include "crypt_errno.h"
#include "crypt_sm2.h"
#include "sm2_local.h"
#include "bsl_bytes.h"
#include "bsl_err_internal.h"

#define SM2_SIGN_MAX_LEN 72
#define SM2_PRVKEY_MAX_LEN 32
#define SM2_PUBKEY_LEN 65

STUB_DEFINE_RET3(int32_t, ECC_ModOrderInv, const ECC_Para *, BN_BigNum *, const BN_BigNum *);
STUB_DEFINE_RET1(BN_BigNum *, BN_Dup, const BN_BigNum *);

#define SM2_INV_EDGE_RANDOM 32U
#define SM2_INV_EDGE_COUNT  (32U + 32U + 256U + 256U + 64U + SM2_INV_EDGE_RANDOM)

/* Value number index of the inversion edge set for a 256-bit m, in [1, m): 1..32, m-32..m-1, 2^j, m - 2^j, m - 1
 * with every fourth bit cleared in turn, and from SM2_INV_EDGE_COUNT - SM2_INV_EDGE_RANDOM on pseudo-random values. */
static int32_t Sm2InvEdgeValue(BN_BigNum *r, const BN_BigNum *m, uint32_t index, BN_Optimizer *opt)
{
    int32_t ret;
    uint32_t j = index;
    if (j < 32) {
        return BN_SetLimb(r, (BN_UINT)j + 1);
    }
    j -= 32;
    if (j < 32) {
        return BN_SubLimb(r, m, (BN_UINT)j + 1);
    }
    j -= 32;
    if (j < 512) {
        ret = BN_Zeroize(r);
        if (ret == CRYPT_SUCCESS) {
            ret = BN_SetBit(r, j % 256);
        }
        if (ret == CRYPT_SUCCESS && j >= 256) {
            ret = BN_Sub(r, m, r);
        }
        return ret;
    }
    j -= 512;
    if (j < 64) {
        ret = BN_SubLimb(r, m, 1);
        if (ret == CRYPT_SUCCESS) {
            ret = BN_ClrBit(r, 4 * j);
        }
        return ret;
    }
    j -= 64;
    uint8_t buf[32];
    uint64_t state = UINT64_C(0x9e3779b97f4a7c15) + j;
    for (uint32_t i = 0; i < sizeof(buf); i++) {
        state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        buf[i] = (uint8_t)(state >> 56);
    }
    ret = BN_Bin2Bn(r, buf, sizeof(buf));
    if (ret == CRYPT_SUCCESS) {
        ret = BN_Mod(r, r, m, opt);
    }
    if (ret == CRYPT_SUCCESS && BN_IsZero(r)) {
        ret = BN_SetLimb(r, 1);
    }
    return ret;
}

static const BN_BigNum *g_bnDupFailTarget = NULL;

static uint32_t g_modOrderInvFailCalls = 0;

static int32_t STUB_ECC_ModOrderInvFail(const ECC_Para *para, BN_BigNum *r, const BN_BigNum *a)
{
    (void)para;
    (void)r;
    (void)a;
    g_modOrderInvFailCalls++;
    BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
    return CRYPT_MEM_ALLOC_FAIL;
}

static BN_BigNum *STUB_BN_DupFailTarget(const BN_BigNum *a)
{
    if (a == g_bnDupFailTarget) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }

    real_BN_Dup_func_t realFunc = get_real_BN_Dup();
    return realFunc == NULL ? NULL : realFunc(a);
}

static uint32_t g_kSeqDraws = 0;
static const BN_BigNum *g_kSeqOrder = NULL;

/* Deliver the 32-byte nonces in g_RandOutput one per draw below the order n, repeating the last one, and count those
 * draws. Other draws, such as the coordinate blinding of the generic C curve, get a fixed non-zero value. */
static int32_t STUB_RandRangeKSeq(void *libCtx, BN_BigNum *r, const BN_BigNum *p)
{
    (void)libCtx;
    if (g_kSeqOrder == NULL || BN_Cmp(p, g_kSeqOrder) != 0) {
        return BN_SetLimb(r, 0x5a5a5a5a);
    }
    uint32_t count = g_RandBufLen / SM2_PRVKEY_MAX_LEN;
    uint32_t index = (g_kSeqDraws < count) ? g_kSeqDraws : count - 1;
    g_kSeqDraws++;
    return BN_Bin2Bn(r, g_RandOutput + index * SM2_PRVKEY_MAX_LEN, SM2_PRVKEY_MAX_LEN);
}

/* True when ctx->prvInv holds (1 + d)^-1 mod n. */
static bool Sm2PrvInvMatches(const CRYPT_SM2_Ctx *ctx)
{
    bool match = false;
    const BN_BigNum *order = ECC_GetParaRawN(ctx->pkey->para);
    BN_BigNum *dPlusOne = BN_Create(SM2_PRVKEY_MAX_LEN * 8 + 1);
    BN_BigNum *expected = BN_Create(SM2_PRVKEY_MAX_LEN * 8);
    BN_Optimizer *opt = BN_OptimizerCreate();
    ASSERT_TRUE(ctx->prvInv != NULL && dPlusOne != NULL && expected != NULL && opt != NULL);
    ASSERT_EQ(BN_AddLimb(dPlusOne, ctx->pkey->prvkey, 1), CRYPT_SUCCESS);
    ASSERT_EQ(BN_ModInv(expected, dPlusOne, order, opt), CRYPT_SUCCESS);
    match = BN_Cmp(ctx->prvInv, expected) == 0;
EXIT:
    BN_Destroy(dPlusOne);
    BN_Destroy(expected);
    BN_OptimizerDestroy(opt);
    return match;
}
/* END_HEADER */

/**
 * @test   SDV_CRYPTO_SM2_GET_PUB_API_TC001
 * @title  SM2 CRYPT_EAL_PkeyGetPub: Test the validity of parameters.
 * @precon Prepare valid public key.
 * @brief
 *    1. Create the context of the sm2 algorithm, expected result 1
 *    2. Set the valid public key, expected result 2
 *    3. Call the CRYPT_EAL_PkeyGetPub method to set public key:
 *       (1) pub.data = NULL,  expected result 3
 *       (2) pub.len is invalid (pubKey.len - 1),  expected result 4
 *       (3) all parameters are valid, expected result 5
 *       (4) pub.len = prvKey.len + 1, expected result 6
 *    4. Compare the getted key and vector, expected result 7
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_NULL_INPUT
 *    4. CRYPT_ECC_BUFF_LEN_NOT_ENOUGH
 *    5. CRYPT_SUCCESS
 *    6. CRYPT_SUCCESS
 *    7. Both are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_GET_PUB_API_TC001(Hex *pubKey, int isProvider)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    uint8_t buf[SM2_PUBKEY_LEN];
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    CRYPT_EAL_PkeyPub pub, pubOut;
    SetSm2PubKey(&pub, pubKey->x, pubKey->len);
    SetSm2PubKey(&pubOut, NULL, sizeof(buf));

    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);
    ASSERT_TRUE_AND_LOG("NULL pubKey buffer", CRYPT_EAL_PkeyGetPub(ctx, &pubOut) == CRYPT_NULL_INPUT);

    pubOut.key.eccPub.data = buf;
    pubOut.key.eccPub.len = sizeof(buf) - 1;
    ASSERT_TRUE_AND_LOG("64 len pubKey buffer", CRYPT_EAL_PkeyGetPub(ctx, &pubOut) == CRYPT_ECC_BUFF_LEN_NOT_ENOUGH);

    pubOut.key.eccPub.data = buf;
    pubOut.key.eccPub.len = sizeof(buf);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(ctx, &pubOut) == CRYPT_SUCCESS);

    pubOut.key.eccPub.data = buf;
    pubOut.key.eccPub.len = sizeof(buf) + 1;
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPub(ctx, &pubOut) == CRYPT_SUCCESS);

    ASSERT_TRUE(pubOut.key.eccPub.len == SM2_PUBKEY_LEN);
    ASSERT_TRUE(memcmp(buf, pubKey->x, pubKey->len) == 0);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_GET_PRV_API_TC001
 * @title  SM2 CRYPT_EAL_PkeyGetPrv: Test the validity of parameters.
 * @precon Prepare valid private key.
 * @brief
 *    1. Create the context of the sm2 algorithm, expected result 1
 *    2. Set the valid private key, expected result 2
 *    3. Call the CRYPT_EAL_PkeyGetPrv method to get private key:
 *       (1) prv.data = NULL,  expected result 3
 *       (2) prv.len is invalid (prvKey.len - 1),  expected result 4
 *       (3) all parameters are valid, expected result 5
 *       (4) prv.len = prvKey.len + 1, expected result 6
 *    4. Compare the exported key and vector, expected result 7
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_NULL_INPUT
 *    4. CRYPT_BN_BUFF_LEN_NOT_ENOUGH
 *    5. CRYPT_SUCCESS
 *    6. CRYPT_SUCCESS
 *    7. Both are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_GET_PRV_API_TC001(Hex *prvKey, int isProvider)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    uint8_t buf[SM2_PRVKEY_MAX_LEN];
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    CRYPT_EAL_PkeyPrv prv, prvOut;
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);
    SetSm2PrvKey(&prvOut, NULL, prvKey->len);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(ctx, &prvOut) == CRYPT_NULL_INPUT);

    prvOut.key.eccPrv.data = buf;
    prvOut.key.eccPrv.len = prvKey->len - 1;
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(ctx, &prvOut) == CRYPT_BN_BUFF_LEN_NOT_ENOUGH);

    prvOut.key.eccPrv.data = buf;
    prvOut.key.eccPrv.len = prvKey->len;
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(ctx, &prvOut) == CRYPT_SUCCESS);

    prvOut.key.eccPrv.data = buf;
    prvOut.key.eccPrv.len = prvKey->len + 1;
    ASSERT_TRUE(CRYPT_EAL_PkeyGetPrv(ctx, &prvOut) == CRYPT_SUCCESS);

    ASSERT_TRUE(prvOut.key.eccPrv.len == prvKey->len);
    ASSERT_TRUE(memcmp(buf, prvKey->x, prvKey->len) == 0);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SET_PUB_API_TC001
 * @title  SM2 CRYPT_EAL_PkeySetPub: Test the validity of parameters.
 * @precon Prepare valid public key.
 * @brief
 *    1. Create the context of the sm2 algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeySetPrv method to set private key:
 *       (1) pub.len is invalid (pubKey.len - 1),  expected result 2
 *       (2) pub.len is invalid (pubKey.len + 1),  expected result 3
 *       (3) public key is all 0x00,  expected result 4
 *       (4) ctx.id != pub.id,  expected result 5
 * @expect
 *    1. Success, and the context is not NULL.
 *    2-4. CRYPT_ECC_ERR_POINT_CODE
 *    5. CRYPT_EAL_ERR_ALGID
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SET_PUB_API_TC001(Hex *pubKey, int isProvider)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    CRYPT_EAL_PkeyPub pub = {0};
    uint8_t zero[SM2_PUBKEY_LEN] = {0};

    SetSm2PubKey(&pub, pubKey->x, pubKey->len - 1);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_ECC_ERR_POINT_CODE);

    pub.key.eccPub.len = pubKey->len + 1;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_ECC_ERR_POINT_CODE);

    pub.key.eccPub.len = pubKey->len;
    pub.key.eccPub.data = zero;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_ECC_ERR_POINT_CODE);

    pub.id = CRYPT_PKEY_ED25519;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_EAL_ERR_ALGID);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SET_PRV_API_TC001
 * @title  SM2 CRYPT_EAL_PkeySetPrv: Test the validity of parameters.
 * @precon Prepare valid private key.
 * @brief
 *    1. Create the context of the sm2 algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeySetPrv method to set private key:
 *       (1) prv.len is invalid (prvKey.len + 1),  expected result 2
 *       (2) private key is all 0x00,  expected result 2
 *       (3) private key is all 0xFF,  expected result 2
 *       (4) value of private key  == order(curve_sm2) - 1,  expected result 2
 *       (5) ctx id is wrong,  expected result 3
 * @expect
 *    1. Success, and the context is not NULL.
 *    2. CRYPT_ECC_PKEY_ERR_INVALID_PRIVATE_KEY
 *    3. CRYPT_EAL_ERR_ALGID
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SET_PRV_API_TC001(Hex *prvKey, int isProvider)
{
    uint8_t zero[SM2_PRVKEY_MAX_LEN] = {0};
    uint8_t fullF[SM2_PRVKEY_MAX_LEN];
    uint8_t prvKeyCopy[SM2_PRVKEY_MAX_LEN + 1] = {0};
    CRYPT_EAL_PkeyPrv prv = {0};

    memset(fullF, 0xff, sizeof(fullF));

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(prvKey->len <= (SM2_PRVKEY_MAX_LEN + 1));
    memcpy(prvKeyCopy, prvKey->x, prvKey->len);
    SetSm2PrvKey(&prv, prvKeyCopy, prvKey->len + 1);
    ASSERT_TRUE_AND_LOG("invalid prv len", CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_ECC_PKEY_ERR_INVALID_PRIVATE_KEY);

    prv.key.eccPrv.len = prvKey->len;
    prv.key.eccPrv.data = zero;
    ASSERT_TRUE_AND_LOG("zero data key", CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_ECC_PKEY_ERR_INVALID_PRIVATE_KEY);
    prv.key.eccPrv.data = fullF;
    ASSERT_TRUE_AND_LOG("full 1 key", CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_ECC_PKEY_ERR_INVALID_PRIVATE_KEY);

    prv.id = CRYPT_PKEY_SM2;
    prv.key.eccPrv.data = prvKey->x;
    prv.key.eccPrv.len = prvKey->len;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_ECC_PKEY_ERR_INVALID_PRIVATE_KEY);

    prv.id = CRYPT_PKEY_ED25519;
    prv.key.eccPrv.data = prvKey->x;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_EAL_ERR_ALGID);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_GET_SIGN_LEN_API_TC001
 * @title  SM2: CRYPT_EAL_PkeyGetSignLen test.
 * @precon nan
 * @brief
 *    1. Create the context of the sm2 algorithm, expected result 1.
 *    2. Call the CRYPT_EAL_PkeyGetSignLen method, where pkey is NULL, expected result 2.
 *    3. Call the CRYPT_EAL_PkeyGetSignLen method, where pkey is valid, expected result 3.
 * @expect
 *    1. Success, and context is not NULL.
 *    2. Reutrn 0.
 *    3. Return SM2_SIGN_MAX_LEN(72)
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_GET_SIGN_LEN_API_TC001(int isProvider)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetSignLen(NULL) == 0);
    ASSERT_EQ(CRYPT_EAL_PkeyGetSignLen(ctx), SM2_SIGN_MAX_LEN);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_GET_KEY_LEN_API_TC001
 * @title  SM2: CRYPT_EAL_PkeyGetKeyLen test.
 * @precon nan
 * @brief
 *    1. Create the context of the sm2 algorithm, expected result 1.
 *    2. Call the CRYPT_EAL_PkeyGetKeyLen method, where pkey is NULL, expected result 2.
 *    3. Call the CRYPT_EAL_PkeyGetKeyLen method, where pkey is valid, expected result 3.
 * @expect
 *    1. Success, and context is not NULL.
 *    2. Reutrn 0.
 *    3. Return SM2_PUBKEY_LEN(65)
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_GET_KEY_LEN_API_TC001(int isProvider)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetKeyLen(NULL) == 0);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetKeyLen(ctx) == SM2_PUBKEY_LEN);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_GEN_API_TC001
 * @title  SM2: CRYPT_EAL_PkeyGen test.
 * @precon nan
 * @brief
 *    1. Create the context(pkey) of the sm2 algorithm, expected result 1.
 *    2. Call the CRYPT_EAL_PkeyGen method, expected result 2
 *    3. Register wrong rand method: FakeRandFunc(The random number it generated is 0), expected result 3
 *    4. Call the CRYPT_EAL_PkeyGen method, expected result 4
 * @expect
 *    1. Success, and context is not NULL.
 *    2. CRYPT_NO_REGIST_RAND
 *    3. CRYPT_ECC_PKEY_ERR_TRY_CNT
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_GEN_API_TC001(int isProvider)
{
    TestMemInit();
    uint8_t zero[RAND_BUF_LEN] = {0};
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeyGen(ctx) == CRYPT_NO_REGIST_RAND);

    ASSERT_TRUE(SetFakeRandOutput(zero, sizeof(zero)) == CRYPT_SUCCESS);
    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_TRUE(CRYPT_EAL_PkeyGen(ctx) == CRYPT_ECC_PKEY_ERR_TRY_CNT);

    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    ASSERT_TRUE(CRYPT_EAL_PkeyGen(ctx) == CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_API_TC001
 * @title  SM2: CRYPT_EAL_PkeySign test.
 * @precon Vertor: private key.
 * @brief
 *    1. Init the DRBG.
 *    2. Create the context of the SM2 algorithm, expected result 1.
 *    3. Call the CRYPT_EAL_PkeyCtrl method to set userId, expected result 2.
 *    4. Call the CRYPT_EAL_PkeySign method, where all parameters are valid, expected result 3.
 *    5. Free the context and create a new context of the SM2 algorithm, expected result 4.
 *    6. Call the CRYPT_EAL_PkeySetPrv method to set private key, expected result 5.
 *    7. Call the CRYPT_EAL_PkeyCtrl method to set userId, expected result 6.
 *    8. Call the CRYPT_EAL_PkeySign method, where other parameters are valid, but:
 *        (1) signLen is not enough, expected result 7
 *        (2) sign = NULL, signLen != 0, expected result 8
 *        (3) msg = NULL, msgLen != 0, expected result 9
 *        (4) msg = NULL, msgLen = 0, expected result 10
 *        (5) mdId != CRYPT_MD_SM3, msg = NULL, msgLen = 0, expected result 11
 * @expect
 *    1. Success, and context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_SM2_NO_PRVKEY
 *    4. Success, and context is not NULL.
 *    5. CRYPT_SUCCESS
 *    6. CRYPT_SUCCESS
 *    7. CRYPT_SM2_BUFF_LEN_NOT_ENOUGH
 *    8-9. CRYPT_NULL_INPUT
 *    10. CRYPT_SUCCESS
 *    11. CRYPT_EAL_ERR_ALGID
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_API_TC001(Hex *prvKey, int isProvider)
{
    uint8_t userId[SM2_PRVKEY_MAX_LEN] = {0};  // legal id
    uint8_t msg[SM2_PRVKEY_MAX_LEN] = {0};
    uint8_t signBuf[SM2_SIGN_MAX_LEN];
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPrv prv = {0};
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);

    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    if (isProvider) {
        CRYPT_RandRegistEx(RandFuncExSelfCheck);
    } else {
        CRYPT_RandRegistEx(RandFuncEx);
    }
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, &signLen) == CRYPT_SM2_NO_PRVKEY);

    CRYPT_EAL_PkeyFreeCtx(ctx);
    ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    signLen -= 1;
    ASSERT_TRUE(
        CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, &signLen) == CRYPT_SM2_BUFF_LEN_NOT_ENOUGH);

    signLen = sizeof(signBuf);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), NULL, &signLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, NULL, sizeof(msg), signBuf, &signLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, NULL, 0, signBuf, &signLen) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SHA256, NULL, 0, signBuf, &signLen) == CRYPT_EAL_ERR_ALGID);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_DATA_API_TC001
 * @title  SM2: CRYPT_EAL_PkeySignData test.
 * @precon Vertor: private key.
 * @brief
 *    1. Create the context of the SM2 algorithm, expected result 1.
 *    2. Set userId and private key, expected result 2.
 *    3. Call the CRYPT_EAL_PkeySignData method, where all parameters are valid, expected result 3.
 * @expect
 *    1. Success, and context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_EAL_ALG_NOT_SUPPORT
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_DATA_API_TC001(Hex *prvKey, int isProvider)
{
    uint8_t userId[SM2_PRVKEY_MAX_LEN] = {0};  // legal id
    uint8_t msg[SM2_PRVKEY_MAX_LEN] = {0};
    uint8_t signBuf[SM2_SIGN_MAX_LEN];
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPrv prv = {0};
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);

    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySignData(ctx, msg, sizeof(msg), signBuf, &signLen) == CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_API_TC002
 * @title  SM2: CRYPT_EAL_PkeySign test: Random number error.
 * @precon Vertor: private key.
 * @brief
 *    1. Create the context of the SM2 algorithm, expected result 1.
 *    2. Set userId and private key, expected result 2.
 *    3. Call the CRYPT_EAL_PkeySign method, where all parameters are valid, expected result 3.
 *    4. Register wrong rand method: FakeRandFunc(The random number it generated is 0), expected result 4.
 *    5. Call the CRYPT_EAL_PkeySign method, where all parameters are valid, expected result 5.
 *    6. Register correct rand method and Call the CRYPT_EAL_PkeySign method to signature, expected result 6.
 * @expect
 *    1. Success, and context is not NULL.
 *    2. CRYPT_SUCCESS
 *    3. CRYPT_NO_REGIST_RAND
 *    4. CRYPT_SUCCESS
 *    5. CRYPT_SM2_ERR_TRY_CNT or CRYPT_ECC_POINT_BLIND_WITH_ZERO
 *    6. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_API_TC002(Hex *prvKey, int isProvider)
{
    uint8_t zero[RAND_BUF_LEN] = {0};
    uint8_t userId[SM2_PRVKEY_MAX_LEN] = {0};  // legal id
    uint8_t signBuf[SM2_SIGN_MAX_LEN];
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPrv prv = {0};

    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, NULL, 0, signBuf, &signLen) == CRYPT_NO_REGIST_RAND);

    ASSERT_TRUE(SetFakeRandOutput(zero, sizeof(zero)) == CRYPT_SUCCESS);
    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    int32_t ret = CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, NULL, 0, signBuf, &signLen);
    /* When assembly is enabled, the error code is CRYPT_SM2_ERR_TRY_CNT. Otherwise, the error code is
     * CRYPT_ECC_POINT_BLIND_WITH_ZERO. */
    ASSERT_TRUE(ret == CRYPT_SM2_ERR_TRY_CNT || ret == CRYPT_ECC_POINT_BLIND_WITH_ZERO);

    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, NULL, 0, signBuf, &signLen) == CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_VERIFY_API_TC001
 * @title  SM2 verify: parameter validation and basic verify flow
 * @precon Vectors: public key, userId, msg, signature.
 * @brief
 *    Test CRYPT_EAL_PkeyVerify with various invalid and valid parameter combinations,
 *    including missing public key, invalid sign length, NULL pointers, and wrong mdId.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_VERIFY_API_TC001(Hex *pubKey, Hex *userId, Hex *msg, Hex *sign, int isProvider)
{
    CRYPT_EAL_PkeyPub pub = {0};
    uint8_t bigSign[SM2_SIGN_MAX_LEN + 1] = {0};

    SetSm2PubKey(&pub, pubKey->x, pubKey->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len) == CRYPT_SM2_NO_PUBKEY);

    CRYPT_EAL_PkeyFreeCtx(ctx);
    ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(sign->len <= (SM2_SIGN_MAX_LEN + 1));
    memcpy(bigSign, sign->x, sign->len);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len - 1),
        BSL_ASN1_ERR_DECODE_LEN);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, bigSign, SM2_SIGN_MAX_LEN + 1),
        CRYPT_DECODE_ASN1_BUFF_FAILED);

    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, NULL, msg->len, sign->x, sign->len) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, NULL, sign->len) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(
        CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SHA256, msg->x, msg->len, sign->x, sign->len) == CRYPT_EAL_ERR_ALGID);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_CTRL_API_TC001
 * @title  SM2 CRYPT_EAL_PkeyCtrl: Test set user id.
 * @precon vector: valid R.
 * @brief
 *    1. Create the context of the SM2 algorithm, expected result 1
 *    2. Call the CRYPT_EAL_PkeyCtrl, opt = CRYPT_CTRL_SET_SM2_USER_ID:
 *       (1) userId = null, idLen = 8191, and other parameters are valid, expected result 2
 *       (2) userId = null, idLen = 0, and other parameters are valid, expected result 3
 *       (3) userId != null, idLen = 8192, and other parameters are valid, expected result 4
 *       (4) userId != null, idLen = 8191, and other parameters are valid, expected result 5
 *       (5) userId != null, idLen = 1, and other parameters are valid, expected result 6
 * @expect
 *    1. Success, and context is not NULL.
 *    2. CRYPT_NULL_INPUT
 *    3-4. CRYPT_ECC_PKEY_ERR_CTRL_LEN
 *    5-6. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_CTRL_API_TC001(int isProvider)
{
    uint8_t userId[8192] = {0};  // max id len 8191, plus one for test
    uint32_t idLen = sizeof(userId) - 1;

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, NULL, idLen) == CRYPT_NULL_INPUT);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, 0) == CRYPT_ECC_PKEY_ERR_CTRL_LEN);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, idLen + 1) == CRYPT_ECC_PKEY_ERR_CTRL_LEN);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, idLen) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, 1) == CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_FUNC_TC001
 * @title  ED25519 signature test: set the key or duplicate the context, and sign.
 * @precon private key, userId, random number k, msg, signature.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Set the userId and private key for ctx, expected result 2
 *    3. Mock BN_RandRange to generate k, expected result 3
 *    4. Call the CRYPT_EAL_PkeySign method to compute signature, expected result 4
 *    5. Compare the signgures of HiTLS and vector, expected result 5
 *    6. Call the CRYPT_EAL_PkeyDupCtx method to dup sm2 context, expected result 6
 *    7. Call the CRYPT_EAL_PkeySign method to compute signature, expected result 7
 *    8. Compare the signgures of HiTLS and vector, expected result 8
 * @expect
 *    1. Success, and context is not NULL.
 *    2-4. CRYPT_SUCCESS
 *    5. Both are the same.
 *    6. Success, and context is not NULL.
 *    7. CRYPT_SUCCESS
 *    8. Both are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_FUNC_TC001(Hex *prvKey, Hex *userId, Hex *k, Hex *msg, Hex *sign, int isProvider)
{
    uint8_t signBuf[100];
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyCtx *dupCtx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);

    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_TRUE(SetFakeRandOutput(k->x, k->len) == CRYPT_SUCCESS);

    STUB_REPLACE(BN_RandRangeEx, STUB_RandRangeK);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg->x, msg->len, signBuf, &signLen) == CRYPT_SUCCESS);

    ASSERT_TRUE(signLen == sign->len);
    ASSERT_TRUE(memcmp(signBuf, sign->x, sign->len) == 0);

    dupCtx = CRYPT_EAL_PkeyDupCtx(ctx);
    ASSERT_TRUE(dupCtx != NULL);

    signLen = sizeof(signBuf);
    ASSERT_EQ(CRYPT_EAL_PkeySign(dupCtx, CRYPT_MD_SM3, msg->x, msg->len, signBuf, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(signLen, sign->len);
    ASSERT_TRUE(memcmp(signBuf, sign->x, sign->len) == 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    STUB_RESTORE(BN_RandRangeEx);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(dupCtx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_FUNC_TC002
 * @title  SM2 EAL layer signature function test.
 * @precon prvKeyTmp, private key, userId, random number k, msg, signature.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Repeatedly set the userId and private key of ctx, expected result 2
 *    3. Mock BN_RandRange to generate k, expected result 3
 *    4. Call the CRYPT_EAL_PkeySign method to compute signature, expected result 4
 *    5. Compare the signgures of HiTLS and vector, expected result 5
 * @expect
 *    1. Success, and context is not NULL.
 *    2-4. CRYPT_SUCCESS
 *    5. Both are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_FUNC_TC002(
    Hex *prvKeyTmp, Hex *prvKey, Hex *userId, Hex *k, Hex *msg, Hex *sign, int isProvider)
{
    uint8_t signBuf[100];
    uint8_t userIdBuf[100] = {0};
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPrv prv = {0};
    SetSm2PrvKey(&prv, prvKeyTmp->x, prvKeyTmp->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userIdBuf, sizeof(userIdBuf)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);
    prv.key.eccPrv.data = prvKey->x;
    prv.key.eccPrv.len = prvKey->len;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);

    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_TRUE(SetFakeRandOutput(k->x, k->len) == CRYPT_SUCCESS);

    STUB_REPLACE(BN_RandRangeEx, STUB_RandRangeK);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg->x, msg->len, signBuf, &signLen) == CRYPT_SUCCESS);

    ASSERT_TRUE(signLen == sign->len);
    ASSERT_TRUE(memcmp(signBuf, sign->x, sign->len) == 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    STUB_RESTORE(BN_RandRangeEx);
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_FUNC_TC003
 * @title  SM2 signature test: multi-set private key, copy context, and sign.
 * @precon prvKeyTmp, private key, userId, random number k, msg, signature.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Repeatedly set the userId and private key of ctx, expected result 2
 *    3. Copy ctx to cpyCtx, expected result 3
 *    4. Mock BN_RandRange to generate k, expected result 4
 *    5. Call the CRYPT_EAL_PkeySign method on cpyCtx, expected result 5
 *    6. Compare the signatures of HiTLS and vector, expected result 6
 * @expect
 *    1. Success, and context is not NULL.
 *    2-5. CRYPT_SUCCESS
 *    3. Success, and context is not NULL.
 *    6. Both are the same.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_FUNC_TC003(
    Hex *prvKeyTmp, Hex *prvKey, Hex *userId, Hex *k, Hex *msg, Hex *sign, int isProvider)
{
    uint8_t signBuf[100];
    uint8_t userIdBuf[100] = {0};
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyCtx *cpyCtx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    SetSm2PrvKey(&prv, prvKeyTmp->x, prvKeyTmp->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userIdBuf, sizeof(userIdBuf)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);
    prv.key.eccPrv.data = prvKey->x;
    prv.key.eccPrv.len = prvKey->len;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);

    cpyCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(cpyCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyCopyCtx(cpyCtx, ctx), CRYPT_SUCCESS);

    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_TRUE(SetFakeRandOutput(k->x, k->len) == CRYPT_SUCCESS);

    STUB_REPLACE(BN_RandRangeEx, STUB_RandRangeK);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(cpyCtx, CRYPT_MD_SM3, msg->x, msg->len, signBuf, &signLen) == CRYPT_SUCCESS);

    ASSERT_TRUE(signLen == sign->len);
    ASSERT_TRUE(memcmp(signBuf, sign->x, sign->len) == 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    STUB_RESTORE(BN_RandRangeEx);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(cpyCtx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_FUNC_TC004
 * @title  SM2 signature inverse cache failure is best-effort.
 * @precon private key.
 * @brief
 *    1. Stub ECC_ModOrderInv and ECC_ModOrderInv to fail, expected result 1
 *    2. Call CRYPT_EAL_PkeySetPrv, expected result 2
 *    3. Call CRYPT_EAL_PkeyGen, expected result 3
 *    4. Stub BN_Dup to fail while copying private inverse cache, expected result 4
 *    5. Call CRYPT_EAL_PkeyCopyCtx, expected result 5
 * @expect
 *    1-5. CRYPT_SUCCESS, and error stack is empty.
 *    2. The inverse stub was called and the cache is empty.
 *    3. The cache is empty.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_FUNC_TC004(Hex *prvKey, int isProvider)
{
    CRYPT_EAL_PkeyCtx *setCtx = NULL;
    CRYPT_EAL_PkeyCtx *genCtx = NULL;
    CRYPT_EAL_PkeyCtx *srcCtx = NULL;
    CRYPT_EAL_PkeyCtx *cpyCtx = NULL;
    CRYPT_SM2_Ctx *sm2Ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);

    TestMemInit();

    setCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(setCtx != NULL);

    g_modOrderInvFailCalls = 0;
    STUB_REPLACE(ECC_ModOrderInv, STUB_ECC_ModOrderInvFail);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(setCtx, &prv), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    STUB_RESTORE(ECC_ModOrderInv);
    ASSERT_TRUE(g_modOrderInvFailCalls > 0);
    ASSERT_TRUE(((CRYPT_SM2_Ctx *)setCtx->key)->prvInv == NULL);

    genCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(genCtx != NULL);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(genCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_TRUE(((CRYPT_SM2_Ctx *)genCtx->key)->prvInv == NULL);

    srcCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(srcCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(srcCtx, &prv), CRYPT_SUCCESS);
    sm2Ctx = (CRYPT_SM2_Ctx *)srcCtx->key;
    ASSERT_TRUE(sm2Ctx != NULL);
    ASSERT_TRUE(sm2Ctx->prvInv != NULL);

    cpyCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(cpyCtx != NULL);

    g_bnDupFailTarget = sm2Ctx->prvInv;
    STUB_REPLACE(BN_Dup, STUB_BN_DupFailTarget);
    ASSERT_EQ(CRYPT_EAL_PkeyCopyCtx(cpyCtx, srcCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    STUB_RESTORE(ECC_ModOrderInv);
    STUB_RESTORE(BN_Dup);
    g_bnDupFailTarget = NULL;
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    CRYPT_EAL_PkeyFreeCtx(setCtx);
    CRYPT_EAL_PkeyFreeCtx(genCtx);
    CRYPT_EAL_PkeyFreeCtx(srcCtx);
    CRYPT_EAL_PkeyFreeCtx(cpyCtx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_VERIFY_FUNC_TC001
 * @title  SM2 verify test: set public key or duplicate the context, and verify.
 * @precon public key, userId, msg, signature.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Set the userId and public key of ctx, expected result 2
 *    3. Call the CRYPT_EAL_PkeyVerify method to verify, expected result 3
 *    4. Call the CRYPT_EAL_PkeyDupCtx method to dup sm2 context, expected result 4
 *    5. Call the CRYPT_EAL_PkeyVerify method to verify, expected result 5
 * @expect
 *    1. Success, and context is not NULL.
 *    2-3. CRYPT_SUCCESS
 *    4. Success, and context is not NULL.
 *    5. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_VERIFY_FUNC_TC001(Hex *pubKey, Hex *userId, Hex *msg, Hex *sign, int isProvider)
{
    TestMemInit();

    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    CRYPT_EAL_PkeyPub pub = {0};

    SetSm2PubKey(&pub, pubKey->x, pubKey->len);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len) == CRYPT_SUCCESS);

    CRYPT_EAL_PkeyCtx *dupCtx = CRYPT_EAL_PkeyDupCtx(ctx);
    ASSERT_TRUE(dupCtx != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(dupCtx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(dupCtx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_VERIFY_FUNC_TC002
 * @title  SM2 verify test: Repeatedly set public key, and verify.
 * @precon public key, userId, msg, signature.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Repeatedly set the userId and public key of ctx, expected result 2
 *    3. Call the CRYPT_EAL_PkeyVerify method to verify, expected result 3
 * @expect
 *    1. Success, and context is not NULL.
 *    2-3. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_VERIFY_FUNC_TC002(
    Hex *pubKeyTmp, Hex *pubKey, Hex *userId, Hex *msg, Hex *sign, int isProvider)
{
    TestMemInit();

    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    CRYPT_EAL_PkeyPub pub = {0};

    SetSm2PubKey(&pub, pubKeyTmp->x, pubKeyTmp->len);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);
    pub.key.eccPub.data = pubKey->x;
    pub.key.eccPub.len = pubKey->len;
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_VERIFY_FUNC_TC001
 * @title  SM2: Generate a key pair for signature and verify.
 * @precon nan
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Initialize the DRBG, expected result 2
 *    3. Call the CRYPT_EAL_PkeyGen to generate a key pair, expected result 3
 *    4. Set the userId for ctx, expected result 4
 *    5. Call the CRYPT_EAL_PkeySign method to compute signature, expected result 5
 *    6. Call the CRYPT_EAL_PkeyVerify method to verify signature, expected result 6
 *    7. Call the CRYPT_EAL_PkeyDupCtx method to dup sm2 context, expected result 7
 *    8. Call the CRYPT_EAL_PkeySign method to compute signature, expected result 8
 *    9. Call the CRYPT_EAL_PkeyVerify method to verify signature, expected result 9
 *    10. Call the CRYPT_EAL_PkeyCpyCtx method to dup sm2 context, expected result 10
 *    11. Call the CRYPT_EAL_PkeySign method to compute signature, expected result 11
 *    12. Call the CRYPT_EAL_PkeyVerify method to verify signature, expected result 12
 * @expect
 *    1. Success, and context is not NULL.
 *    2-6. CRYPT_SUCCESS
 *    7. Success, and context is not NULL.
 *    8-12. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_VERIFY_FUNC_TC001(int isProvider)
{
    uint8_t userId[SM2_PRVKEY_MAX_LEN] = {0};  // legal id
    uint8_t signBuf[SM2_SIGN_MAX_LEN];
    uint8_t msg[SM2_PRVKEY_MAX_LEN] = {0};
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyCtx *dupCtx = NULL;
    CRYPT_EAL_PkeyCtx *cpyCtx = NULL;

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    ASSERT_TRUE(CRYPT_EAL_PkeyGen(ctx) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, &signLen) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, signLen) == CRYPT_SUCCESS);

    dupCtx = CRYPT_EAL_PkeyDupCtx(ctx);
    ASSERT_TRUE(dupCtx != NULL);
    ASSERT_EQ(dupCtx->references.count, 1);
    signLen = sizeof(signBuf);
    ASSERT_EQ(CRYPT_EAL_PkeySign(dupCtx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, &signLen), CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(dupCtx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, signLen) == CRYPT_SUCCESS);

    cpyCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(cpyCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyCopyCtx(cpyCtx, ctx), CRYPT_SUCCESS);
    signLen = sizeof(signBuf);
    ASSERT_EQ(CRYPT_EAL_PkeySign(cpyCtx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(cpyCtx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, signLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(dupCtx);
    CRYPT_EAL_PkeyFreeCtx(cpyCtx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_VERIFY_FUNC_TC003
 * @title  SM2: Test verification failure scenario.
 * @precon public key, userId, msg, signature, one of the vectors is wrong.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Repeatedly set the userId and public key of ctx, expected result 2
 *    3. Call the CRYPT_EAL_PkeyVerify method to verify, expected result 3
 * @expect
 *    1. Success, and context is not NULL.
 *    2-3. Not CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_VERIFY_FUNC_TC003(Hex *pubKey, Hex *userId, Hex *msg, Hex *sign, int isProvider)
{
    CRYPT_EAL_PkeyPub pub = {0};
    SetSm2PubKey(&pub, pubKey->x, pubKey->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId->x, userId->len) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    // Different errors will return different error codes.
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg->x, msg->len, sign->x, sign->len) != CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_VERIFY_FUNC_TC002
 * @title  SM2: The private/public key is not cleaned up when setting the public/private key.
 * @precon public key, userId, msg, signature, one of the vectors is wrong.
 * @brief
 *    1. Create the context(ctx) of the sm2 algorithm, expected result 1
 *    2. Repeatedly set the userId, public key and private key of ctx, expected result 2
 *    3. Call the CRYPT_EAL_PkeySign method to signature, expected result 3
 *    4. Call the CRYPT_EAL_PkeyVerify method to verify, expected result 4
 * @expect
 *    1. Success, and context is not NULL.
 *    2-4. CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_VERIFY_FUNC_TC002(Hex *pubKey, Hex *prvKey, int isProvider)
{
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    uint8_t userId[SM2_PRVKEY_MAX_LEN] = {0};  // legal id
    uint8_t signBuf[SM2_SIGN_MAX_LEN];
    uint8_t msg[SM2_PRVKEY_MAX_LEN] = {0};
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPub pub = {0};
    CRYPT_EAL_PkeyPrv prv = {0};

    SetSm2PubKey(&pub, pubKey->x, pubKey->len);
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_TRUE(CRYPT_EAL_PkeySetPrv(ctx, &prv) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySetPub(ctx, &pub) == CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, &signLen) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, sizeof(msg), signBuf, signLen) == CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_KEY_PAIR_CHECK_FUNC_TC001
 * @title  SM2: key pair check.
 * @precon Registering memory-related functions.
 * @brief
 *    1. Create two contexts(pubCtx, prvCtx) of the sm2 algorithm, expected result 1
 *    2. Set public key for pubCtx, expected result 2
 *    3. Set private key for prvCtx, expected result 3
 *    4. Set userId for pubCtx and prvCtx, expected result 4
 *    5. Init the drbg, expected result 5
 *    6. Check whether the public key matches the private key, expected result 6
 * @expect
 *    1. Success, and contexts are not NULL.
 *    2-5. CRYPT_SUCCESS
 *    6. Return CRYPT_SUCCESS when expect is 1, CRYPT_SM2_VERIFY_FAIL otherwise.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_KEY_PAIR_CHECK_FUNC_TC001(Hex *pubKey, Hex *prvKey, Hex *userId, int expect, int isProvider)
{
#if !defined(HITLS_CRYPTO_SM2_CHECK)
    (void)pubKey;
    (void)prvKey;
    (void)userId;
    (void)expect;
    (void)isProvider;
    SKIP_TEST();
#else
    CRYPT_EAL_PkeyCtx *pubCtx = NULL;
    CRYPT_EAL_PkeyCtx *prvCtx = NULL;
    CRYPT_EAL_PkeyPub pub = {0};
    CRYPT_EAL_PkeyPrv prv = {0};
    int expectRet = expect == 1 ? CRYPT_SUCCESS : CRYPT_SM2_PAIRWISE_CHECK_FAIL;

    SetSm2PubKey(&pub, pubKey->x, pubKey->len);
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);

    TestMemInit();

    pubCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pubCtx != NULL && prvCtx != NULL);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &prv), CRYPT_SUCCESS);

    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(pubCtx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);
    ASSERT_TRUE(CRYPT_EAL_PkeyCtrl(prvCtx, CRYPT_CTRL_SET_SM2_USER_ID, userId, sizeof(userId)) == CRYPT_SUCCESS);

    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), expectRet);
    if (expectRet == CRYPT_SUCCESS) {
        ASSERT_TRUE(TestIsErrStackEmpty());
    }

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_GET_KEY_BITS_FUNC_TC001
 * @title  SM2: get key bits.
 * @brief
 *    1. Create a context of the SM2 algorithm, expected result 1
 *    2. Get key bits, expected result 2
 * @expect
 *    1. Success, and context is not NULL.
 *    2. Equal to keyBits.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_GET_KEY_BITS_FUNC_TC001(int id, int keyBits, int isProvider)
{
    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, id,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(CRYPT_EAL_PkeyGetKeyBits(pkey) == (uint32_t)keyBits);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(pkey);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_CHECK_KEYPAIR_FUNC_TC001
 * @title  SM2 CRYPT_EAL_PkeyPairCheck test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_CHECK_KEYPAIR_FUNC_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_SM2_CHECK)
    (void)isProvider;
    SKIP_TEST();
#else
    TestMemInit();
    uint8_t wrong[100] = {1};
    CRYPT_EAL_PkeyPub sm2PubKey = {0};
    CRYPT_EAL_PkeyPrv sm2PrvKey = {0};
    uint8_t pubKeyVector[100];
    uint32_t pubKeyVectorLen = sizeof(pubKeyVector);
    uint8_t prvKeyVector[100];
    uint32_t prvKeyVectorLen = sizeof(prvKeyVector);
    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *pubCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(pubCtx != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    SetSm2PubKey(&sm2PubKey, pubKeyVector, pubKeyVectorLen);
    SetSm2PrvKey(&sm2PrvKey, prvKeyVector, prvKeyVectorLen);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pkey, pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyGetPub(pkey, &sm2PubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyGetPrv(pkey, &sm2PrvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(pubCtx, &sm2PubKey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &sm2PrvKey), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_SUCCESS);

    sm2PrvKey.key.eccPrv.data = wrong;
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(prvCtx, &sm2PrvKey), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    ASSERT_EQ(CRYPT_EAL_PkeyPairCheck(pubCtx, prvCtx), CRYPT_SM2_PAIRWISE_CHECK_FAIL);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(pubCtx);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_CHECK_PRVKEY_FUNC_TC001
 * @title  SM2 CRYPT_EAL_PkeyPrvCheck test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_CHECK_PRVKEY_FUNC_TC001(int isProvider)
{
#if !defined(HITLS_CRYPTO_SM2_CHECK)
    (void)isProvider;
    SKIP_TEST();
#else
    TestMemInit();
    CRYPT_EAL_PkeyPrv sm2PrvKey = {0};
    CRYPT_SM2_Ctx *ctx = NULL;
    BN_BigNum *n = NULL;
    BN_BigNum *prvKey = NULL;

    uint8_t prvKeyVector[100];
    uint32_t prvKeyVectorLen = sizeof(prvKeyVector);
    CRYPT_EAL_PkeyCtx *pkey = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    CRYPT_EAL_PkeyCtx *prvCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(pkey != NULL);
    ASSERT_TRUE(prvCtx != NULL);
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);

    SetSm2PrvKey(&sm2PrvKey, prvKeyVector, prvKeyVectorLen);

    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_ECC_PKEY_ERR_EMPTY_KEY);

    ASSERT_EQ(CRYPT_EAL_PkeyGen(pkey), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    ctx = (CRYPT_SM2_Ctx *)pkey->key;
    prvKey = ctx->pkey->prvkey;
    n = ECC_GetParaN(ctx->pkey->para);

    (void)BN_Copy(prvKey, n); // key = n
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SM2_INVALID_PRVKEY);

    (void)BN_SubLimb(prvKey, prvKey, 1); // key = n - 1
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SM2_INVALID_PRVKEY);

    (void)BN_SubLimb(prvKey, prvKey, 1); // key = n - 2
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SUCCESS);

    (void)BN_Zeroize(prvKey); // key = 0
    ASSERT_EQ(CRYPT_EAL_PkeyPrvCheck(pkey), CRYPT_SM2_INVALID_PRVKEY);

EXIT:
    TestRandDeInit();
    CRYPT_EAL_PkeyFreeCtx(pkey);
    CRYPT_EAL_PkeyFreeCtx(prvCtx);
    BN_Destroy(n);
#endif
}
/* END_CASE */

#ifdef HITLS_CRYPTO_KEY_DECODE_CHAIN
static int32_t ImportSm2Pkey(const BSL_Param *param, void *args)
{
    CRYPT_SM2_Ctx *importSm2Ctx = CRYPT_SM2_NewCtx();
    if (importSm2Ctx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_SM2_Import(importSm2Ctx, param);
    if (ret != CRYPT_SUCCESS) {
        CRYPT_SM2_FreeCtx(importSm2Ctx);
        return ret;
    }
    *((CRYPT_SM2_Ctx **)args) = importSm2Ctx;
    return CRYPT_SUCCESS;
}
#endif

/**
 * @test   SDV_CRYPTO_SM2_Import_Export_FUNC_TC001
 * @title  SM2 CRYPT_SM2_Import and CRYPT_SM2_Export test.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_Import_Export_FUNC_TC001(void)
{
#ifndef HITLS_CRYPTO_KEY_DECODE_CHAIN
    SKIP_TEST();
#else
    CRYPT_SM2_Ctx *srcSm2Ctx = NULL;
    CRYPT_SM2_Ctx *dstSm2Ctx = NULL;
    uint8_t msg[2] = {1, 2};
    uint8_t sign[128];
    uint32_t signLen = sizeof(sign);
    BSL_Param param[3] = {
        {CRYPT_PARAM_PKEY_PROCESS_FUNC, BSL_PARAM_TYPE_FUNC_PTR, ImportSm2Pkey, 0, 0},
        {CRYPT_PARAM_PKEY_PROCESS_ARGS, BSL_PARAM_TYPE_CTX_PTR, &dstSm2Ctx, 0, 0},
        BSL_PARAM_END
    };
    
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    srcSm2Ctx = CRYPT_SM2_NewCtx();
    ASSERT_TRUE(srcSm2Ctx != NULL);
    ASSERT_EQ(CRYPT_SM2_Gen(srcSm2Ctx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SM2_Export(srcSm2Ctx, param), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_SM2_Sign(srcSm2Ctx, CRYPT_MD_SM3, msg, sizeof(msg), sign, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SM2_Verify(dstSm2Ctx, CRYPT_MD_SM3, msg, sizeof(msg), sign, signLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_SM2_FreeCtx(srcSm2Ctx);
    CRYPT_SM2_FreeCtx(dstSm2Ctx);
#endif
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_DATA_FUNC_TC001
 * @title  Test SM2 signing and verifying hash values.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_DATA_FUNC_TC001(int mdId, Hex *pubKey, Hex *prvKey, int isProvider)
{
    TestMemInit();
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);

    uint8_t signBuf[SM2_SIGN_MAX_LEN] = {0};  // legal id
    uint8_t msg[SM2_PRVKEY_MAX_LEN] = {0};
    uint32_t signLen = SM2_SIGN_MAX_LEN;
    CRYPT_EAL_PkeyPub pub = {0};
    CRYPT_EAL_PkeyPrv prv = {0};

    SetSm2PubKey(&pub, pubKey->x, pubKey->len);
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);
    CRYPT_EAL_PkeyCtx *ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_UNKNOWN_OPERATE, "provider=default", isProvider);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx, &pub), CRYPT_SUCCESS);

    const EAL_MdMethod *mdMethod = EAL_MdFindDefaultMethod(CRYPT_MD_SM3);
    ASSERT_TRUE(mdMethod != NULL);
    void *mdCtx = mdMethod->newCtx(NULL, CRYPT_MD_SM3);
    ASSERT_TRUE(mdCtx != NULL);

    uint8_t hashData[MAX_MD_SIZE];
    uint32_t hashLen = MAX_MD_SIZE;

    ASSERT_EQ(Sm2ComputeZDigest((CRYPT_SM2_Ctx *)ctx->key, hashData, &hashLen), CRYPT_SUCCESS);
    ASSERT_EQ(mdMethod->init(mdCtx, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(mdMethod->update(mdCtx, hashData, hashLen), CRYPT_SUCCESS);
    ASSERT_EQ(mdMethod->update(mdCtx, msg, sizeof(msg)), CRYPT_SUCCESS);
    hashLen = MAX_MD_SIZE;
    ASSERT_EQ(mdMethod->final(mdCtx, hashData, &hashLen), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(ctx, &prv), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_PkeySignData(ctx, hashData, hashLen, signBuf, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(ctx, hashData, hashLen, signBuf, signLen), CRYPT_SUCCESS);

    if (mdId == CRYPT_MD_SM3) {
        ASSERT_EQ(CRYPT_EAL_PkeyVerify(ctx, mdId, msg, sizeof(msg), signBuf, signLen), CRYPT_SUCCESS);
    }
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    mdMethod->freeCtx(mdCtx);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_VERIFY_DATA_FUNC_TC001
 * @title  SM2 CRYPT_EAL_PkeyVerifyData rejects a signature whose r + s is the group order.
 * @precon A valid SM2 public key and a DER-encoded signature with r = 1 and s = n - 1. expect verify fail.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_VERIFY_DATA_FUNC_TC001(Hex *pubKey, Hex *hashData, Hex *sign, int isProvider)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPub pub = {0};

    TestMemInit();
    SetSm2PubKey(&pub, pubKey->x, pubKey->len);
    ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(ctx, hashData->x, hashData->len, sign->x, sign->len),
        CRYPT_SM2_VERIFY_FAIL);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_COMB_SCALAR_MUL_TC001
 * @brief Compare both fixed-base paths with the generic C point multiplier.
 * @expect All scalar boundary and deterministic random vectors produce equal points.
 * @precon SM2 assembly is enabled.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_COMB_SCALAR_MUL_TC001(void)
{
#if !defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) && !defined(HITLS_CRYPTO_CURVE_SM2_X8664)
    SKIP_TEST();
#else
    ECC_Para *para = NULL;
    ECC_Point *actual = NULL;
    ECC_Point *expected = NULL;
    BN_BigNum *order = NULL;
    BN_BigNum *scalar = NULL;
    static const uint8_t randomScalar[32] = {
        0x7d, 0x12, 0x93, 0xa7, 0x4f, 0x20, 0xe6, 0x81, 0x39, 0x5b, 0x0a, 0xd4, 0xc2, 0x6f, 0x18, 0x55,
        0x91, 0xe3, 0x47, 0x2c, 0xb0, 0x68, 0xfa, 0x33, 0x6d, 0x84, 0x1f, 0x09, 0xa5, 0x72, 0x3c, 0xde,
    };

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    actual = ECC_NewPoint(para);
    expected = ECC_NewPoint(para);
    order = ECC_GetParaN(para);
    scalar = BN_Create(0);
    ASSERT_TRUE(actual != NULL && expected != NULL && order != NULL && scalar != NULL);

    ASSERT_EQ(BN_Zeroize(scalar), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_TRUE(BN_IsZero(&actual->z) && BN_IsZero(&expected->z));
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_TRUE(BN_IsZero(&actual->z));

    ASSERT_EQ(BN_SetLimb(scalar, 1), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);

    ASSERT_EQ(BN_SubLimb(scalar, order, 1), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);

    ASSERT_EQ(BN_Copy(scalar, order), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);

    ASSERT_EQ(BN_AddLimb(scalar, order, 26), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);

    ASSERT_EQ(BN_SetLimb(scalar, 32), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);

    ASSERT_EQ(BN_Bin2Bn(scalar, randomScalar, sizeof(randomScalar)), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_PointMul(para, expected, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECP_Sm2PointMul(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
    ASSERT_EQ(para->method->pointMulFast(para, actual, scalar, NULL), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, actual, expected), CRYPT_SUCCESS);
EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(actual);
    ECC_FreePoint(expected);
    BN_Destroy(order);
    BN_Destroy(scalar);
    TestRandDeInit();
#endif
}
/* END_CASE */

#if defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) || defined(HITLS_CRYPTO_CURVE_SM2_X8664)
static const uint8_t g_shortCoordScalar[32] = {
    0x7e, 0x21, 0xd4, 0x93, 0x0a, 0xb6, 0x5f, 0xc8, 0x31, 0x6d, 0xe2, 0x47, 0x9c, 0x15, 0xa8, 0xf3,
    0x5b, 0x02, 0xc9, 0x76, 0x1e, 0xd0, 0x8a, 0x34, 0xbf, 0x63, 0x0d, 0xe8, 0x52, 0x97, 0x2c, 0xa1,
};

static int32_t Sm2CheckAsmMulOf(ECC_Para *para, const ECC_Point *pt)
{
    int32_t ret = CRYPT_MEM_ALLOC_FAIL;
    ECC_Point *result = ECC_NewPoint(para);
    ECC_Point *expected = ECC_NewPoint(para);
    ECC_Point *generator = ECC_GetGFromPara(para);
    BN_BigNum *k = BN_Create(SM2_BITS);
    BN_BigNum *one = BN_Create(SM2_BITS);
    if (result == NULL || expected == NULL || generator == NULL || k == NULL || one == NULL) {
        goto EXIT;
    }
    if ((ret = BN_Bin2Bn(k, g_shortCoordScalar, sizeof(g_shortCoordScalar))) != CRYPT_SUCCESS ||
        (ret = BN_SetLimb(one, 1)) != CRYPT_SUCCESS || (ret = ECP_PointMul(para, expected, k, pt)) != CRYPT_SUCCESS) {
        goto EXIT;
    }
    if ((ret = ECC_PointMul(para, result, k, pt)) != CRYPT_SUCCESS ||
        (ret = ECC_PointCmp(para, result, expected)) != CRYPT_SUCCESS) {
        goto EXIT;
    }
    if ((ret = ECC_PointAddAffine(para, expected, expected, generator)) != CRYPT_SUCCESS ||
        (ret = ECC_PointMulAdd(para, result, one, k, pt)) != CRYPT_SUCCESS ||
        (ret = ECC_PointCmp(para, result, expected)) != CRYPT_SUCCESS) {
        goto EXIT;
    }
    ret = CRYPT_SUCCESS;
EXIT:
    ECC_FreePoint(result);
    ECC_FreePoint(expected);
    ECC_FreePoint(generator);
    BN_Destroy(k);
    BN_Destroy(one);
    return ret;
}
#endif

/**
 * @test SDV_CRYPTO_SM2_SHORT_COORD_POINT_TC001
 * @brief An affine SM2 point whose x has fewer than four 64-bit limbs (x = 1) goes through every asm-backed operation.
 * @expect Multiplications match the generic implementation, encryption succeeds and verification rejects a bad signature.
 * @precon SM2 assembly is enabled.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SHORT_COORD_POINT_TC001(Hex *point)
{
#if !defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) && !defined(HITLS_CRYPTO_CURVE_SM2_X8664)
    (void)point;
    SKIP_TEST();
#else
    static const uint8_t wrongSign[] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
    uint8_t msg[32] = {0x5a};
    uint8_t cipher[256];
    uint32_t cipherLen = sizeof(cipher);
    ECC_Para *para = NULL;
    ECC_Point *pt = NULL;
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPub pub = {0};

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    pt = ECC_NewPoint(para);
    ASSERT_TRUE(pt != NULL);
    ASSERT_EQ(ECC_DecodePoint(para, pt, point->x, point->len), CRYPT_SUCCESS);
    ASSERT_TRUE(BN_Bits(&pt->x) <= 3 * 64);
    ASSERT_EQ(Sm2CheckAsmMulOf(para, pt), CRYPT_SUCCESS);

    ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
    ASSERT_TRUE(ctx != NULL);
    SetSm2PubKey(&pub, point->x, point->len);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, sizeof(msg), wrongSign, sizeof(wrongSign)),
              CRYPT_SM2_VERIFY_FAIL);
#ifdef HITLS_CRYPTO_SM2_CRYPT
    ASSERT_EQ(CRYPT_EAL_PkeyEncrypt(ctx, msg, sizeof(msg), cipher, &cipherLen), CRYPT_SUCCESS);
#else
    (void)cipher;
    (void)cipherLen;
#endif
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    ECC_FreePoint(pt);
    ECC_FreePara(para);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_SHORT_COORD_JACOBIAN_TC001
 * @brief Jacobian forms of x = 1 include a short X, Z or Y coordinate.
 * @expect Affine normalization returns the point and asm multiplications match the generic implementation.
 * @precon SM2 assembly is enabled.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SHORT_COORD_JACOBIAN_TC001(Hex *x, Hex *y, Hex *z, Hex *affine)
{
#if !defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) && !defined(HITLS_CRYPTO_CURVE_SM2_X8664)
    (void)x;
    (void)y;
    (void)z;
    (void)affine;
    SKIP_TEST();
#else
    ECC_Para *para = NULL;
    ECC_Point *jacobian = NULL;
    ECC_Point *expected = NULL;
    ECC_Point *normalized = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    jacobian = ECC_NewPoint(para);
    expected = ECC_NewPoint(para);
    normalized = ECC_NewPoint(para);
    ASSERT_TRUE(jacobian != NULL && expected != NULL && normalized != NULL);
    ASSERT_EQ(ECC_DecodePoint(para, expected, affine->x, affine->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(&jacobian->x, x->x, x->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(&jacobian->y, y->x, y->len), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Bin2Bn(&jacobian->z, z->x, z->len), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_PointCmp(para, jacobian, expected), CRYPT_SUCCESS);

    ASSERT_EQ(ECP_Sm2Point2Affine(para, normalized, jacobian), CRYPT_SUCCESS);
    ASSERT_EQ(BN_Cmp(&normalized->x, &expected->x), 0);
    ASSERT_EQ(BN_Cmp(&normalized->y, &expected->y), 0);
    ASSERT_TRUE(BN_IsOne(&normalized->z));
    ASSERT_EQ(Sm2CheckAsmMulOf(para, jacobian), CRYPT_SUCCESS);
EXIT:
    ECC_FreePoint(jacobian);
    ECC_FreePoint(expected);
    ECC_FreePoint(normalized);
    ECC_FreePara(para);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_MONT_MUL_TC001
 * @brief Compare the exported Montgomery multiply and square with the plain modular routines.
 * @expect FromMont(MontMul(ToMont(a), ToMont(b))) equals Mul(a, b); the same holds for squares.
 * @precon SM2 assembly is enabled.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_MONT_MUL_TC001(void)
{
#if !defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) && !defined(HITLS_CRYPTO_CURVE_SM2_X8664)
    SKIP_TEST();
#else
    static const BN_UINT vectors[][SM2_LIMBS] = {
        {0, 0, 0, 0},
        {1, 0, 0, 0},
        {2, 0, 0, 0},
        {UINT64_C(0xfffffffffffffffe), UINT64_C(0xffffffff00000000), UINT64_MAX, UINT64_C(0xfffffffeffffffff)},
        {UINT64_C(0x715a4589334c74c7), UINT64_C(0x8fe30bbff2660be1), UINT64_C(0x5f9904466a39c994),
         UINT64_C(0x32c4ae2c1f198119)},
        {UINT64_C(0x02df32e52139f0a0), UINT64_C(0xd0a9877cc62a4740), UINT64_C(0x59bdcee36b692153),
         UINT64_C(0xbc3736a2f4f6779c)},
        {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_C(0x7fffffffffffffff)},
        {UINT64_C(0x0123456789abcdef), UINT64_C(0xfedcba9876543210), UINT64_C(0x0f0f0f0f0f0f0f0f),
         UINT64_C(0x00000000ffffffff)},
    };
    const uint32_t count = sizeof(vectors) / sizeof(vectors[0]);
    BN_UINT aMont[SM2_LIMBS] = {0};
    BN_UINT bMont[SM2_LIMBS] = {0};
    BN_UINT actual[SM2_LIMBS] = {0};
    BN_UINT expected[SM2_LIMBS] = {0};

    TestMemInit();
    for (uint32_t i = 0; i < count; i++) {
        ECP_Sm2ToMont(aMont, vectors[i]);
        ECP_Sm2MontSqr(actual, aMont);
        ECP_Sm2FromMont(actual, actual);
        ECP_Sm2Sqr(expected, vectors[i]);
        ASSERT_EQ(memcmp(actual, expected, sizeof(actual)), 0);
        memcpy(actual, aMont, sizeof(actual)); /* in-place squaring, as the table conversion uses it */
        ECP_Sm2MontSqr(actual, actual);
        ECP_Sm2FromMont(actual, actual);
        ASSERT_EQ(memcmp(actual, expected, sizeof(actual)), 0);
        for (uint32_t j = 0; j < count; j++) {
            ECP_Sm2ToMont(bMont, vectors[j]);
            ECP_Sm2MontMul(actual, aMont, bMont);
            ECP_Sm2FromMont(actual, actual);
            ECP_Sm2Mul(expected, vectors[i], vectors[j]);
            ASSERT_EQ(memcmp(actual, expected, sizeof(actual)), 0);
            ECP_Sm2MontMul(actual, bMont, aMont);
            ECP_Sm2FromMont(actual, actual);
            ASSERT_EQ(memcmp(actual, expected, sizeof(actual)), 0);
            memcpy(actual, aMont, sizeof(actual)); /* r aliases a */
            ECP_Sm2MontMul(actual, actual, bMont);
            ECP_Sm2FromMont(actual, actual);
            ASSERT_EQ(memcmp(actual, expected, sizeof(actual)), 0);
            memcpy(actual, bMont, sizeof(actual)); /* r aliases b */
            ECP_Sm2MontMul(actual, aMont, actual);
            ECP_Sm2FromMont(actual, actual);
            ASSERT_EQ(memcmp(actual, expected, sizeof(actual)), 0);
        }
    }
EXIT:
    return;
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_ORDER_INV_VECTORS_TC001
 * @brief Invert boundary values modulo the SM2 group order, including inputs above n.
 * @expect Every inverse matches BN_ModInv of the reduced value and multiplies back to one. The 64-bit SM2
 *         assembly path inverts the reduced value because its callback requires 0 < a < n.
 * @precon None.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_ORDER_INV_VECTORS_TC001(void)
{
    ECC_Para *para = NULL;
    BN_BigNum *order = NULL;
    BN_BigNum *value = NULL;
    BN_BigNum *reduced = NULL;
    BN_BigNum *inverse = NULL;
    BN_BigNum *expected = NULL;
    BN_BigNum *product = NULL;
    BN_Optimizer *opt = NULL;
    uint8_t maxValue[32];

    TestMemInit();
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    order = ECC_GetParaN(para);
    value = BN_Create(257);
    reduced = BN_Create(257);
    inverse = BN_Create(257);
    expected = BN_Create(257);
    product = BN_Create(512);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(order != NULL && value != NULL && reduced != NULL && inverse != NULL && expected != NULL &&
                product != NULL && opt != NULL);

    for (uint32_t i = 0; i < 14; i++) {
        switch (i) {
            case 0:
                ASSERT_EQ(BN_SetLimb(value, 1), CRYPT_SUCCESS);
                break;
            case 1:
                ASSERT_EQ(BN_SetLimb(value, 2), CRYPT_SUCCESS);
                break;
            case 2:
                ASSERT_EQ(BN_SetLimb(value, 3), CRYPT_SUCCESS);
                break;
            case 3:
                ASSERT_EQ(BN_SubLimb(value, order, 1), CRYPT_SUCCESS);
                break;
            case 4:
                ASSERT_EQ(BN_SubLimb(value, order, 2), CRYPT_SUCCESS);
                break;
            case 5:
                ASSERT_EQ(BN_Zeroize(value), CRYPT_SUCCESS);
                ASSERT_EQ(BN_SetBit(value, 255), CRYPT_SUCCESS);
                break;
            case 6:
                ASSERT_EQ(BN_SetLimb(value, 1), CRYPT_SUCCESS);
                ASSERT_EQ(BN_SetBit(value, 128), CRYPT_SUCCESS);
                break;
            case 7:
                ASSERT_EQ(BN_AddLimb(value, order, 1), CRYPT_SUCCESS);
                ASSERT_EQ(BN_Rshift(value, value, 1), CRYPT_SUCCESS); /* (n + 1) / 2 */
                break;
            case 8:
                memset(maxValue, 0xff, sizeof(maxValue));
                ASSERT_EQ(BN_Bin2Bn(value, maxValue, sizeof(maxValue)), CRYPT_SUCCESS);
                ASSERT_EQ(BN_Sub(value, value, order), CRYPT_SUCCESS); /* 2^256 - 1 - n */
                break;
            case 9:
                memset(maxValue, 0x5a, 8);
                ASSERT_EQ(BN_Bin2Bn(value, maxValue, 8), CRYPT_SUCCESS); /* 0x5a5a5a5a5a5a5a5a */
                break;
            case 10:
                ASSERT_EQ(BN_SetLimb(value, 1), CRYPT_SUCCESS);
                ASSERT_EQ(BN_SetBit(value, 64), CRYPT_SUCCESS);
                ASSERT_EQ(BN_SetBit(value, 200), CRYPT_SUCCESS);
                break;
            case 11:
                ASSERT_EQ(BN_AddLimb(value, order, 1), CRYPT_SUCCESS); /* n + 1 */
                break;
            case 12:
                memset(maxValue, 0xff, sizeof(maxValue));
                ASSERT_EQ(BN_Bin2Bn(value, maxValue, sizeof(maxValue)), CRYPT_SUCCESS); /* 2^256 - 1 */
                break;
            default:
                ASSERT_EQ(BN_SubLimb(value, order, 1), CRYPT_SUCCESS);
                ASSERT_EQ(BN_Rshift(value, value, 1), CRYPT_SUCCESS); /* (n - 1) / 2 */
                break;
        }
        ASSERT_EQ(BN_Mod(reduced, value, order, opt), CRYPT_SUCCESS);
#if defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) || defined(HITLS_CRYPTO_CURVE_SM2_X8664)
        ASSERT_EQ(ECC_ModOrderInv(para, inverse, reduced), CRYPT_SUCCESS);
#else
        ASSERT_EQ(ECC_ModOrderInv(para, inverse, value), CRYPT_SUCCESS);
#endif
        ASSERT_EQ(BN_ModInv(expected, reduced, order, opt), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(inverse, expected), 0);
        ASSERT_EQ(BN_ModMul(product, inverse, reduced, order, opt), CRYPT_SUCCESS);
        ASSERT_TRUE(BN_IsOne(product));
    }
EXIT:
    ECC_FreePara(para);
    BN_Destroy(order);
    BN_Destroy(value);
    BN_Destroy(reduced);
    BN_Destroy(inverse);
    BN_Destroy(expected);
    BN_Destroy(product);
    BN_OptimizerDestroy(opt);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_DATA_FIXED_K_FUNC_TC001
 * @title  SM2 SignData with a fixed nonce reproduces signatures from an independent reference.
 * @precon Private key, public key, nonce k, 32-byte digest and the expected DER signature. The vectors cover
 *         k = 1, k = n - 1, nonces with zero top limbs, digests at or above n, and both outcomes of the
 *         k + r >= n and (1 + d)^-1 * (k + r) < r selections inside the constant-time signing arithmetic.
 * @brief
 *    1. Create an SM2 context and set the private key, expected result 1
 *    2. Stub BN_RandRangeEx so that the nonce is k, expected result 2
 *    3. Call CRYPT_EAL_PkeySignData on the digest, expected result 3
 *    4. Compare the signature with the reference, expected result 4
 *    5. Set the public key and call CRYPT_EAL_PkeyVerifyData, expected result 5
 * @expect
 *    1-3. CRYPT_SUCCESS
 *    4. The signatures are identical.
 *    5. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_DATA_FIXED_K_FUNC_TC001(Hex *prvKey, Hex *pubKey, Hex *k, Hex *digest, Hex *sign,
                                                 int isProvider)
{
    uint8_t signBuf[SM2_SIGN_MAX_LEN] = {0};
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPrv prv = {0};
    CRYPT_EAL_PkeyPub pub = {0};
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);
    SetSm2PubKey(&pub, pubKey->x, pubKey->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx =
        TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(ctx, &prv), CRYPT_SUCCESS);

    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_EQ(SetFakeRandOutput(k->x, k->len), CRYPT_SUCCESS);
    STUB_REPLACE(BN_RandRangeEx, STUB_RandRangeK);
    ASSERT_EQ(CRYPT_EAL_PkeySignData(ctx, digest->x, digest->len, signBuf, &signLen), CRYPT_SUCCESS);
    STUB_RESTORE(BN_RandRangeEx);

    ASSERT_EQ(signLen, sign->len);
    ASSERT_EQ(memcmp(signBuf, sign->x, sign->len), 0);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(ctx, digest->x, digest->len, signBuf, signLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    STUB_RESTORE(BN_RandRangeEx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_SIGN_DATA_KSEQ_FUNC_TC001
 * @title  SM2 SignData with a sequence of nonces: edge-case encodings, every restart rule and the retry limit.
 * @precon Private key, public key, 32-byte nonces (the last one repeats), a 32-byte digest, and the DER signature,
 *         nonce count and return code from an independent reference. Crafted vectors give r and s from 1 to 33
 *         bytes (DER lengths 8 to 72, with and without the 0x00 prefix), and digests that make a nonce hit
 *         r == 0, r + k == n or s == 0.
 * @brief
 *    1. Create an SM2 context and set the private key, expected result 1
 *    2. Stub BN_RandRangeEx to deliver the nonces and call CRYPT_EAL_PkeySignData, expected result 2
 *    3. Compare the number of nonces drawn and the signature with the reference, expected result 3
 *    4. Set the public key and call CRYPT_EAL_PkeyVerifyData, expected result 4
 * @expect
 *    1. CRYPT_SUCCESS
 *    2. The expected return code; on failure it is the first error on the stack.
 *    3. Both are identical.
 *    4. CRYPT_SUCCESS when a signature is expected.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SIGN_DATA_KSEQ_FUNC_TC001(Hex *prvKey, Hex *pubKey, Hex *kSeq, Hex *digest, Hex *sign, int draws,
                                              int expectRet, int isProvider)
{
    uint8_t signBuf[SM2_SIGN_MAX_LEN] = {0};
    uint32_t signLen = sizeof(signBuf);
    CRYPT_EAL_PkeyPrv prv = {0};
    CRYPT_EAL_PkeyPub pub = {0};
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);
    SetSm2PubKey(&pub, pubKey->x, pubKey->len);

    TestMemInit();
    CRYPT_EAL_PkeyCtx *ctx =
        TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(ctx, &prv), CRYPT_SUCCESS);

    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_TRUE(kSeq->len != 0 && kSeq->len % SM2_PRVKEY_MAX_LEN == 0);
    ASSERT_EQ(SetFakeRandOutput(kSeq->x, kSeq->len), CRYPT_SUCCESS);
    g_kSeqDraws = 0;
    g_kSeqOrder = ECC_GetParaRawN(((CRYPT_SM2_Ctx *)ctx->key)->pkey->para);
    STUB_REPLACE(BN_RandRangeEx, STUB_RandRangeKSeq);
    ASSERT_EQ(CRYPT_EAL_PkeySignData(ctx, digest->x, digest->len, signBuf, &signLen), expectRet);
    STUB_RESTORE(BN_RandRangeEx);
    ASSERT_EQ(g_kSeqDraws, draws);
    if (expectRet != CRYPT_SUCCESS) {
        ASSERT_EQ(BSL_ERR_GetError(), expectRet);
        BSL_ERR_ClearError();
        goto EXIT;
    }

    ASSERT_EQ(signLen, sign->len);
    ASSERT_EQ(memcmp(signBuf, sign->x, sign->len), 0);
    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(ctx, digest->x, digest->len, signBuf, signLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    STUB_RESTORE(BN_RandRangeEx);
    g_kSeqOrder = NULL;
    BSL_ERR_ClearError();
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    CRYPT_EAL_PkeyFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_SM2_PRV_INV_CACHE_FUNC_TC001
 * @title  The cached signing inverse holds (1 + d)^-1 mod n and signing without the cache gives the same signature.
 * @precon Private key, public key, a nonce k and a 32-byte digest.
 * @brief
 *    1. Set the private key, duplicate the context and generate a key in a third context, expected result 1
 *    2. Compare prvInv of each context with (1 + d)^-1 mod n from BN_ModInv, expected result 2
 *    3. Sign the digest with the fixed nonce, expected result 3
 *    4. Set the private key in a fourth context while ECC_ModOrderInv fails, then sign with the same nonce,
 *       expected result 4
 *    5. Verify the signature, expected result 5
 * @expect
 *    1. CRYPT_SUCCESS
 *    2. Equal
 *    3. CRYPT_SUCCESS
 *    4. CRYPT_SUCCESS; the fourth context has no cache and its signature equals the one from step 3.
 *    5. CRYPT_SUCCESS
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_PRV_INV_CACHE_FUNC_TC001(Hex *prvKey, Hex *pubKey, Hex *k, Hex *digest, int isProvider)
{
    uint8_t signBuf[SM2_SIGN_MAX_LEN] = {0};
    uint8_t noCacheBuf[SM2_SIGN_MAX_LEN] = {0};
    uint32_t signLen = sizeof(signBuf);
    uint32_t noCacheLen = sizeof(noCacheBuf);
    CRYPT_EAL_PkeyPrv prv = {0};
    CRYPT_EAL_PkeyPub pub = {0};
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyCtx *dupCtx = NULL;
    CRYPT_EAL_PkeyCtx *genCtx = NULL;
    CRYPT_EAL_PkeyCtx *noCacheCtx = NULL;
    SetSm2PrvKey(&prv, prvKey->x, prvKey->len);
    SetSm2PubKey(&pub, pubKey->x, pubKey->len);

    TestMemInit();
    ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    genCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    noCacheCtx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL && genCtx != NULL && noCacheCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(ctx, &prv), CRYPT_SUCCESS);
    dupCtx = CRYPT_EAL_PkeyDupCtx(ctx);
    ASSERT_TRUE(dupCtx != NULL);
    CRYPT_RandRegist(RandFunc);
    CRYPT_RandRegistEx(RandFuncEx);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(genCtx), CRYPT_SUCCESS);
    ASSERT_TRUE(((CRYPT_SM2_Ctx *)genCtx->key)->prvInv == NULL);
    {
        uint8_t genSign[SM2_SIGN_MAX_LEN] = {0};
        uint32_t genSignLen = sizeof(genSign);
        ASSERT_EQ(CRYPT_EAL_PkeySignData(genCtx, digest->x, digest->len, genSign, &genSignLen), CRYPT_SUCCESS);
    }
    ASSERT_TRUE(Sm2PrvInvMatches((CRYPT_SM2_Ctx *)genCtx->key));
    ASSERT_TRUE(Sm2PrvInvMatches((CRYPT_SM2_Ctx *)ctx->key));
    ASSERT_TRUE(Sm2PrvInvMatches((CRYPT_SM2_Ctx *)dupCtx->key));

    CRYPT_RandRegist(FakeRandFunc);
    CRYPT_RandRegistEx(FakeRandFuncEx);
    ASSERT_EQ(SetFakeRandOutput(k->x, k->len), CRYPT_SUCCESS);
    STUB_REPLACE(BN_RandRangeEx, STUB_RandRangeK);
    ASSERT_EQ(CRYPT_EAL_PkeySignData(ctx, digest->x, digest->len, signBuf, &signLen), CRYPT_SUCCESS);

    g_modOrderInvFailCalls = 0;
    STUB_REPLACE(ECC_ModOrderInv, STUB_ECC_ModOrderInvFail);
    ASSERT_EQ(CRYPT_EAL_PkeySetPrv(noCacheCtx, &prv), CRYPT_SUCCESS);
    STUB_RESTORE(ECC_ModOrderInv);
    ASSERT_TRUE(g_modOrderInvFailCalls > 0);
    ASSERT_TRUE(((CRYPT_SM2_Ctx *)noCacheCtx->key)->prvInv == NULL);
    ASSERT_EQ(CRYPT_EAL_PkeySignData(noCacheCtx, digest->x, digest->len, noCacheBuf, &noCacheLen), CRYPT_SUCCESS);
    STUB_RESTORE(BN_RandRangeEx);
    ASSERT_EQ(noCacheLen, signLen);
    ASSERT_EQ(memcmp(noCacheBuf, signBuf, signLen), 0);

    ASSERT_EQ(CRYPT_EAL_PkeySetPub(ctx, &pub), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerifyData(ctx, digest->x, digest->len, signBuf, signLen), CRYPT_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    STUB_RESTORE(ECC_ModOrderInv);
    STUB_RESTORE(BN_RandRangeEx);
    CRYPT_RandRegist(NULL);
    CRYPT_RandRegistEx(NULL);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    CRYPT_EAL_PkeyFreeCtx(dupCtx);
    CRYPT_EAL_PkeyFreeCtx(genCtx);
    CRYPT_EAL_PkeyFreeCtx(noCacheCtx);
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_ORDER_INV_CONSTTIME_TC001
 * @brief The constant-time order inverse agrees with the curve method and rejects non-invertible inputs.
 * @expect Inverses match for boundary and random inputs; 0 and n are rejected; n + 5 inverts like 5.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_ORDER_INV_CONSTTIME_TC001(void)
{
    ECC_Para *para = NULL;
    BN_BigNum *order = NULL;
    BN_BigNum *a = NULL;
    BN_BigNum *expected = NULL;
    BN_BigNum *actual = NULL;
    BN_BigNum *check = NULL;
    BN_Optimizer *opt = NULL;
    uint8_t buf[32] = {0};

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    order = ECC_GetParaN(para);
    a = BN_Create(256 + BN_UINT_BITS);
    expected = BN_Create(256);
    actual = BN_Create(256);
    check = BN_Create(256);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(order != NULL && a != NULL && expected != NULL && actual != NULL && check != NULL && opt != NULL);

    for (uint32_t round = 0; round < 8; round++) {
        if (round == 0) {
            ASSERT_EQ(BN_SetLimb(a, 1), CRYPT_SUCCESS);
        } else if (round == 1) {
            ASSERT_EQ(BN_SubLimb(a, order, 1), CRYPT_SUCCESS);
        } else if (round == 2) {
            ASSERT_EQ(BN_SetLimb(a, 2), CRYPT_SUCCESS);
        } else {
            ASSERT_EQ(CRYPT_EAL_RandbytesEx(NULL, buf, sizeof(buf)), CRYPT_SUCCESS);
            ASSERT_EQ(BN_Bin2Bn(a, buf, sizeof(buf)), CRYPT_SUCCESS);
            if (BN_IsZero(a) || BN_Cmp(a, order) >= 0) {
                continue;
            }
        }
        ASSERT_EQ(ECC_ModOrderInv(para, expected, a), CRYPT_SUCCESS);
        ASSERT_EQ(BN_SetFlag(a, CRYPT_BN_FLAG_CONSTTIME), CRYPT_SUCCESS);
        ASSERT_EQ(ECC_ModOrderInv(para, actual, a), CRYPT_SUCCESS);
        a->flag &= (~CRYPT_BN_FLAG_CONSTTIME);
        ASSERT_EQ(BN_Cmp(expected, actual), 0);
        ASSERT_EQ(BN_ModMul(check, actual, a, order, opt), CRYPT_SUCCESS);
        ASSERT_TRUE(BN_IsOne(check));
    }

    /* n + 5 reduces to 5 before the inversion on the flagged path. */
    ASSERT_EQ(BN_SetLimb(a, 5), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_ModOrderInv(para, expected, a), CRYPT_SUCCESS);
    ASSERT_EQ(BN_AddLimb(a, order, 5), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetFlag(a, CRYPT_BN_FLAG_CONSTTIME), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_ModOrderInv(para, actual, a), CRYPT_SUCCESS);
    a->flag &= (~CRYPT_BN_FLAG_CONSTTIME);
    ASSERT_EQ(BN_Cmp(expected, actual), 0);

    ASSERT_EQ(BN_Zeroize(a), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetFlag(a, CRYPT_BN_FLAG_CONSTTIME), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_ModOrderInv(para, actual, a), CRYPT_BN_ERR_DIVISOR_ZERO);
    a->flag &= (~CRYPT_BN_FLAG_CONSTTIME);
    ASSERT_EQ(BN_Copy(a, order), CRYPT_SUCCESS);
    ASSERT_EQ(BN_SetFlag(a, CRYPT_BN_FLAG_CONSTTIME), CRYPT_SUCCESS);
    ASSERT_EQ(ECC_ModOrderInv(para, actual, a), CRYPT_BN_ERR_NO_INVERSE);
    a->flag &= (~CRYPT_BN_FLAG_CONSTTIME);
    ASSERT_EQ(ECC_ModOrderInv(NULL, actual, order), CRYPT_NULL_INPUT);
    ASSERT_EQ(ECC_ModOrderInv(para, NULL, order), CRYPT_NULL_INPUT);
    ASSERT_EQ(ECC_ModOrderInv(para, actual, NULL), CRYPT_NULL_INPUT);
    BSL_ERR_ClearError();
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_ERR_ClearError();
    ECC_FreePara(para);
    BN_Destroy(order);
    BN_Destroy(a);
    BN_Destroy(expected);
    BN_Destroy(actual);
    BN_Destroy(check);
    BN_OptimizerDestroy(opt);
    TestRandDeInit();
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_ORDER_INV_EDGE_TC001
 * @brief Invert modulo the SM2 group order values that stress the Safegcd: 1..32, n-32..n-1, every power of two,
 *        n - 2^j, n - 1 with single bits cleared, and pseudo-random values.
 * @expect Every inverse matches BN_ModInv and multiplies back to one.
 * @precon None.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_ORDER_INV_EDGE_TC001(void)
{
    ECC_Para *para = NULL;
    BN_BigNum *order = NULL;
    BN_BigNum *value = NULL;
    BN_BigNum *inverse = NULL;
    BN_BigNum *expected = NULL;
    BN_BigNum *product = NULL;
    BN_Optimizer *opt = NULL;

    TestMemInit();
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    order = ECC_GetParaN(para);
    value = BN_Create(256);
    inverse = BN_Create(256);
    expected = BN_Create(256);
    product = BN_Create(512);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(order != NULL && value != NULL && inverse != NULL && expected != NULL && product != NULL &&
                opt != NULL);
    for (uint32_t i = 0; i < SM2_INV_EDGE_COUNT; i++) {
        ASSERT_EQ(Sm2InvEdgeValue(value, order, i, opt), CRYPT_SUCCESS);
        ASSERT_TRUE(!BN_IsZero(value) && BN_Cmp(value, order) < 0);
        ASSERT_EQ(ECC_ModOrderInv(para, inverse, value), CRYPT_SUCCESS);
        ASSERT_EQ(BN_ModInv(expected, value, order, opt), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(inverse, expected), 0);
        ASSERT_EQ(BN_ModMul(product, inverse, value, order, opt), CRYPT_SUCCESS);
        ASSERT_TRUE(BN_IsOne(product));
    }
EXIT:
    ECC_FreePara(para);
    BN_Destroy(order);
    BN_Destroy(value);
    BN_Destroy(inverse);
    BN_Destroy(expected);
    BN_Destroy(product);
    BN_OptimizerDestroy(opt);
}
/* END_CASE */

#if defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) || defined(HITLS_CRYPTO_CURVE_SM2_X8664)
/* jacobian = (x * z^2, y * z^3, z) for the affine point (x, y). */
static int32_t Sm2ToJacobian(ECC_Point *jacobian, const ECC_Point *affine, const BN_BigNum *z, const BN_BigNum *p,
                             BN_BigNum *tmp, BN_Optimizer *opt)
{
    int32_t ret = BN_ModSqr(tmp, z, p, opt);
    if (ret == CRYPT_SUCCESS) {
        ret = BN_ModMul(&jacobian->x, &affine->x, tmp, p, opt);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = BN_ModMul(tmp, tmp, z, p, opt);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = BN_ModMul(&jacobian->y, &affine->y, tmp, p, opt);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = BN_Copy(&jacobian->z, z);
    }
    return ret;
}
#endif

/**
 * @test SDV_CRYPTO_SM2_SAFEGCD_POINT_TC001
 * @brief Run the field Safegcd through the public paths: normalize Jacobian forms (x Z^2, y Z^3, Z) of G whose Z
 *        covers 1..32, p-32..p-1, every power of two, p - 2^j, p - 1 with single bits cleared and pseudo-random
 *        values.
 * @expect ECP_Sm2Point2Affine returns G with z = 1 for every Z.
 * @precon SM2 assembly is enabled.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_SAFEGCD_POINT_TC001(void)
{
#if !defined(HITLS_CRYPTO_CURVE_SM2_ARMV8) && !defined(HITLS_CRYPTO_CURVE_SM2_X8664)
    SKIP_TEST();
#else
    ECC_Para *para = NULL;
    ECC_Point *generator = NULL;
    ECC_Point *jacobian = NULL;
    ECC_Point *normalized = NULL;
    BN_BigNum *order = NULL;
    BN_BigNum *z = NULL;
    BN_BigNum *tmp = NULL;
    BN_Optimizer *opt = NULL;

    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    para = ECC_NewPara(CRYPT_ECC_SM2);
    ASSERT_TRUE(para != NULL);
    generator = ECC_GetGFromPara(para);
    jacobian = ECC_NewPoint(para);
    normalized = ECC_NewPoint(para);
    order = ECC_GetParaN(para);
    z = BN_Create(SM2_BITS);
    tmp = BN_Create(2 * SM2_BITS);
    opt = BN_OptimizerCreate();
    ASSERT_TRUE(generator != NULL && jacobian != NULL && normalized != NULL && order != NULL && z != NULL &&
                tmp != NULL && opt != NULL);

    for (uint32_t i = 0; i < SM2_INV_EDGE_COUNT; i++) {
        ASSERT_EQ(Sm2InvEdgeValue(z, para->p, i, opt), CRYPT_SUCCESS);
        ASSERT_EQ(Sm2ToJacobian(jacobian, generator, z, para->p, tmp, opt), CRYPT_SUCCESS);
        ASSERT_EQ(ECP_Sm2Point2Affine(para, normalized, jacobian), CRYPT_SUCCESS);
        ASSERT_EQ(BN_Cmp(&normalized->x, &generator->x), 0);
        ASSERT_EQ(BN_Cmp(&normalized->y, &generator->y), 0);
        ASSERT_TRUE(BN_IsOne(&normalized->z));
    }

EXIT:
    ECC_FreePara(para);
    ECC_FreePoint(generator);
    ECC_FreePoint(jacobian);
    ECC_FreePoint(normalized);
    BN_Destroy(order);
    BN_Destroy(z);
    BN_Destroy(tmp);
    BN_OptimizerDestroy(opt);
    TestRandDeInit();
#endif
}
/* END_CASE */

/**
 * @test SDV_CRYPTO_SM2_Z_POINT_FORMAT_TC001
 * @brief Verify that point output format does not change the signing Z digest and the maximum ID is usable.
 * @expect A signature remains valid after switching point format; 8191-byte ID signing succeeds.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SM2_Z_POINT_FORMAT_TC001(void)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    TestMemInit();
    ASSERT_EQ(TestRandInit(), CRYPT_SUCCESS);
    uint8_t id[8191] = {0};
    uint8_t msg[3] = {1, 2, 3};
    uint8_t sign[SM2_SIGN_MAX_LEN];
    uint32_t signLen = sizeof(sign);
    uint32_t format = CRYPT_POINT_COMPRESSED;
    ctx = TestPkeyNewCtx(NULL, CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=default", 0);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_PkeyGen(ctx), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, id, 16), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), sign, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_ECC_POINT_FORMAT, &format, sizeof(format)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, sizeof(msg), sign, signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, id, sizeof(id)), CRYPT_SUCCESS);
    signLen = sizeof(sign);
    ASSERT_EQ(CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, sizeof(msg), sign, &signLen), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, sizeof(msg), sign, signLen), CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    TestRandDeInit();
}
/* END_CASE */
