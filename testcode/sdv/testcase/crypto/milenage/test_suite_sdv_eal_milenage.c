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
#include <stdint.h>
#include <string.h>
#include "bsl_bytes.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_milenage.h"

#define MILENAGE_TEST_MAX_LEN  32
#define MILENAGE_TEST_SQN_LEN  CRYPT_MILENAGE_256_MAX_SQN_LEN
#define MILENAGE_TEST_AUTN_LEN CRYPT_MILENAGE_256_MAX_AUTN_LEN
#define MILENAGE_TEST_AUTS_LEN CRYPT_MILENAGE_256_MAX_AUTS_LEN
#define MILENAGE_TEST_GUARD    0xA5

/* Lengths used by a test and the range of the constants of the algorithm set. */
typedef struct {
    uint32_t keyLen;
    uint32_t opLen;
    uint32_t randLen;
    uint32_t sqnLen;
    uint32_t macLen;
    uint32_t resLen;
    uint32_t ckLen;
    uint32_t ikLen;
    uint32_t akLen;
    uint32_t autnLen;
    uint32_t autsLen;
    uint32_t constFirst;
    uint32_t constLast;
    uint32_t maxRot;
} MilenageTestLen;

typedef struct {
    uint8_t autn[MILENAGE_TEST_AUTN_LEN];
    uint8_t auts[MILENAGE_TEST_AUTS_LEN];
    uint8_t sqn[MILENAGE_TEST_SQN_LEN];
    uint8_t res[MILENAGE_TEST_MAX_LEN];
    uint8_t ck[MILENAGE_TEST_MAX_LEN];
    uint8_t ik[MILENAGE_TEST_MAX_LEN];
    uint8_t ak[MILENAGE_TEST_SQN_LEN];
} MilenageTestVector;

/* The call has to reject the length when it is below the shortest and above the longest permitted value. */
#define ASSERT_BAD_LEN(call, field)                      \
    do {                                                 \
        bad = lo;                                        \
        bad.field--;                                     \
        ASSERT_EQ(call, CRYPT_MILENAGE_ERR_INVALID_LEN); \
        bad = hi;                                        \
        bad.field++;                                     \
        ASSERT_EQ(call, CRYPT_MILENAGE_ERR_INVALID_LEN); \
    } while (0)
/* END_HEADER */

static const uint8_t g_testKey[MILENAGE_TEST_MAX_LEN] = {
    0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc,
    0x03, 0x96, 0xeb, 0x31, 0x7b, 0x6d, 0x1c, 0x36, 0xf1, 0x9c, 0x1c, 0x84, 0xcd, 0x6f, 0xfd, 0x16,
};
static const uint8_t g_testOp[MILENAGE_TEST_MAX_LEN] = {
    0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3, 0x18,
    0xff, 0x53, 0xba, 0xde, 0x17, 0xdf, 0x5d, 0x4e, 0x79, 0x30, 0x73, 0xce, 0x9d, 0x75, 0x79, 0xfa,
};
static const uint8_t g_testRand[MILENAGE_TEST_MAX_LEN] = {
    0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35,
    0xc0, 0x0d, 0x60, 0x31, 0x03, 0xdc, 0xee, 0x52, 0xc4, 0x47, 0x81, 0x19, 0x49, 0x42, 0x02, 0xe8,
};
static const uint8_t g_testSqn[MILENAGE_TEST_SQN_LEN] = {
    0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07, 0xfd, 0x8e, 0xef, 0x40, 0xdf, 0x7d,
};
static const uint8_t g_testAmf[CRYPT_MILENAGE_AMF_LEN] = {0xb9, 0xb9};

/* The shortest or the longest permitted length of every value. */
static int32_t GetTestLen(int algId, int longest, MilenageTestLen *len)
{
    if (algId == CRYPT_MILENAGE_128) {
        len->keyLen = CRYPT_MILENAGE_128_KEY_LEN;
        len->opLen = CRYPT_MILENAGE_128_OP_LEN;
        len->randLen = CRYPT_MILENAGE_128_RAND_LEN;
        len->sqnLen = CRYPT_MILENAGE_128_SQN_LEN;
        len->macLen = CRYPT_MILENAGE_128_MAC_LEN;
        len->resLen = CRYPT_MILENAGE_128_RES_LEN;
        len->ckLen = CRYPT_MILENAGE_128_CK_LEN;
        len->ikLen = CRYPT_MILENAGE_128_IK_LEN;
        len->akLen = CRYPT_MILENAGE_128_AK_LEN;
        len->constFirst = 1;
        len->constLast = 5;
        len->maxRot = 127;
    } else if (algId == CRYPT_MILENAGE_256) {
        len->keyLen = longest ? CRYPT_MILENAGE_256_MAX_KEY_LEN : CRYPT_MILENAGE_256_MIN_KEY_LEN;
        len->opLen = CRYPT_MILENAGE_256_OP_LEN;
        len->randLen = longest ? CRYPT_MILENAGE_256_MAX_RAND_LEN : CRYPT_MILENAGE_256_MIN_RAND_LEN;
        len->sqnLen = longest ? CRYPT_MILENAGE_256_MAX_SQN_LEN : CRYPT_MILENAGE_256_MIN_SQN_LEN;
        len->macLen = longest ? CRYPT_MILENAGE_256_MAX_MAC_LEN : CRYPT_MILENAGE_256_MIN_MAC_LEN;
        len->resLen = longest ? CRYPT_MILENAGE_256_MAX_RES_LEN : CRYPT_MILENAGE_256_MIN_RES_LEN;
        len->ckLen = longest ? CRYPT_MILENAGE_256_MAX_CK_LEN : CRYPT_MILENAGE_256_MIN_CK_LEN;
        len->ikLen = longest ? CRYPT_MILENAGE_256_MAX_IK_LEN : CRYPT_MILENAGE_256_MIN_IK_LEN;
        len->akLen = longest ? CRYPT_MILENAGE_256_MAX_AK_LEN : CRYPT_MILENAGE_256_MIN_AK_LEN;
        len->constFirst = 0;
        len->constLast = 7;
        len->maxRot = 0;
    } else {
        return CRYPT_MILENAGE_ERR_ALG_ID;
    }
    len->autnLen = len->sqnLen + CRYPT_MILENAGE_AMF_LEN + len->macLen;
    len->autsLen = len->sqnLen + len->macLen;
    return CRYPT_SUCCESS;
}

static CRYPT_EAL_MilenageCtx *NewKeyedCtx(int algId, const MilenageTestLen *len)
{
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(algId);
    if (ctx == NULL) {
        return NULL;
    }
    if (CRYPT_EAL_MilenageSetKey(ctx, g_testKey, len->keyLen, CRYPT_MILENAGE_OP, g_testOp, len->opLen) !=
        CRYPT_SUCCESS) {
        CRYPT_EAL_MilenageFreeCtx(ctx);
        return NULL;
    }
    return ctx;
}

static int32_t TestF1(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, uint8_t *mac)
{
    return CRYPT_EAL_MilenageF1(ctx, g_testRand, len->randLen, g_testSqn, len->sqnLen, g_testAmf, mac, len->macLen);
}

static int32_t TestF1Star(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, uint8_t *mac)
{
    return CRYPT_EAL_MilenageF1Star(ctx, g_testRand, len->randLen, g_testSqn, len->sqnLen, g_testAmf, mac, len->macLen);
}

static int32_t TestF2345(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, MilenageTestVector *vec)
{
    return CRYPT_EAL_MilenageF2345(ctx, g_testRand, len->randLen, vec->res, len->resLen, vec->ck, len->ckLen, vec->ik,
                                   len->ikLen, vec->ak, len->akLen);
}

static int32_t TestF5Star(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, uint8_t *ak)
{
    return CRYPT_EAL_MilenageF5Star(ctx, g_testRand, len->randLen, ak, len->akLen);
}

/* f5** over the first bytes of the test key as MAC-S. */
static int32_t TestF5StarStar(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, uint8_t *ak)
{
    return CRYPT_EAL_MilenageF5StarStar(ctx, g_testRand, len->randLen, g_testKey, len->macLen, ak, len->akLen);
}

static int32_t TestGenAuthVector(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, MilenageTestVector *vec)
{
    return CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, len->randLen, g_testSqn, len->sqnLen, g_testAmf, vec->autn,
                                           len->autnLen, vec->res, len->resLen, vec->ck, len->ckLen, vec->ik,
                                           len->ikLen);
}

static int32_t TestVerifyAutn(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, const uint8_t *autn,
                              MilenageTestVector *out)
{
    return CRYPT_EAL_MilenageVerifyAutn(ctx, g_testRand, len->randLen, autn, len->autnLen, out->sqn, len->sqnLen,
                                        out->res, len->resLen, out->ck, len->ckLen, out->ik, len->ikLen);
}

static int32_t TestGenAuts(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, uint8_t *auts)
{
    return CRYPT_EAL_MilenageGenAuts(ctx, g_testRand, len->randLen, g_testSqn, len->sqnLen, auts, len->autsLen);
}

static int32_t TestVerifyAuts(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, const uint8_t *auts,
                              uint8_t *sqn)
{
    return CRYPT_EAL_MilenageVerifyAuts(ctx, g_testRand, len->randLen, auts, len->autsLen, sqn, len->sqnLen);
}

static int32_t GenTestVector(const CRYPT_EAL_MilenageCtx *ctx, const MilenageTestLen *len, MilenageTestVector *vec)
{
    int32_t ret = TestGenAuthVector(ctx, len, vec);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    return TestGenAuts(ctx, len, vec->auts);
}

/**
 * @test   SDV_CRYPTO_MILENAGE_API_TC001
 * @title  MILENAGE context creation and release.
 * @brief  1. Create a context with a valid algorithm ID.
 *         2. Create a context with an invalid algorithm ID.
 *         3. Release a NULL context.
 * @expect 1. A context is returned.
 *         2. NULL is returned.
 *         3. No crash.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_API_TC001(int algId)
{
    TestMemInit();
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    CRYPT_EAL_MilenageFreeCtx(ctx);
    ctx = CRYPT_EAL_MilenageNewCtx((CRYPT_MILENAGE_AlgId)0x7fff);
    ASSERT_TRUE(ctx == NULL);
    CRYPT_EAL_MilenageFreeCtx(NULL);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_API_TC002
 * @title  Parameter check of the key, OPc and constant interfaces.
 * @brief  1. Call SetKey with NULL pointers, an invalid OP type and invalid lengths.
 *         2. Call GetOpc before a key is set, with NULL pointers and with a short buffer.
 *         3. Call SetConst with NULL pointers, an invalid index, length and rotation.
 *         4. Call the interfaces with valid parameters.
 * @expect 1-3. The matching error code is returned.
 *         4. CRYPT_SUCCESS is returned and OPc has the length of OP.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_API_TC002(int algId)
{
    MilenageTestLen lo = {0};
    MilenageTestLen hi = {0};
    uint8_t opc[MILENAGE_TEST_MAX_LEN + 1];
    uint8_t c[MILENAGE_TEST_MAX_LEN] = {0};
    uint32_t opcLen = sizeof(opc);
    uint32_t wrongOpLen = (algId == CRYPT_MILENAGE_128) ? CRYPT_MILENAGE_256_OP_LEN : CRYPT_MILENAGE_128_OP_LEN;
    TestMemInit();
    ASSERT_EQ(GetTestLen(algId, 0, &lo), CRYPT_SUCCESS);
    ASSERT_EQ(GetTestLen(algId, 1, &hi), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, &opcLen), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(NULL, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, NULL, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, NULL, hi.opLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, (CRYPT_MILENAGE_OpType)2, g_testOp, hi.opLen),
              CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, lo.keyLen - 1, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_MILENAGE_ERR_KEY_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, lo.keyLen + 1, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_MILENAGE_ERR_KEY_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, lo.keyLen + 8, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_MILENAGE_ERR_KEY_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen + 1, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_MILENAGE_ERR_KEY_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, 0, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_MILENAGE_ERR_KEY_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen - 1),
              CRYPT_MILENAGE_ERR_OP_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OPC, g_testOp, hi.opLen + 1),
              CRYPT_MILENAGE_ERR_OP_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OPC, g_testOp, wrongOpLen),
              CRYPT_MILENAGE_ERR_OP_LEN);
    /* A rejected SetKey leaves the context without a key. */
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, &opcLen), CRYPT_MILENAGE_ERR_NO_KEY);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, lo.keyLen, CRYPT_MILENAGE_OP, g_testOp, lo.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OPC, g_testOp, hi.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(NULL, opc, &opcLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, NULL, &opcLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, NULL), CRYPT_NULL_INPUT);
    opcLen = hi.opLen - 1;
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, &opcLen), CRYPT_MILENAGE_ERR_INVALID_LEN);
    opcLen = sizeof(opc);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, &opcLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("OPc passed as OPc", opc, opcLen, g_testOp, hi.opLen);

    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(NULL, hi.constFirst, c, CRYPT_MILENAGE_CONST_LEN, 0), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst, NULL, CRYPT_MILENAGE_CONST_LEN, 0), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst - 1, c, CRYPT_MILENAGE_CONST_LEN, 0),
              CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constLast + 1, c, CRYPT_MILENAGE_CONST_LEN, 0),
              CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst, c, CRYPT_MILENAGE_CONST_LEN - 1, 0),
              CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst, c, CRYPT_MILENAGE_CONST_LEN + 1, 0),
              CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst, c, 2 * CRYPT_MILENAGE_CONST_LEN, 0),
              CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst, c, CRYPT_MILENAGE_CONST_LEN, hi.maxRot + 1),
              CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constFirst, c, CRYPT_MILENAGE_CONST_LEN, hi.maxRot), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, hi.constLast, c, CRYPT_MILENAGE_CONST_LEN, 0), CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_API_TC003
 * @title  Parameter check of f1, f1*, f2345 and f5*.
 * @brief  1. Call the functions on a context without a key.
 *         2. Call the functions with NULL pointers.
 *         3. Call the functions with every length below its minimum and above its maximum, and with an odd RAND
 *            length.
 *         4. Call the functions with the shortest and the longest lengths.
 * @expect 1. CRYPT_MILENAGE_ERR_NO_KEY is returned.
 *         2. CRYPT_NULL_INPUT is returned.
 *         3. CRYPT_MILENAGE_ERR_INVALID_LEN is returned. The length of an output that is not requested is ignored.
 *         4. CRYPT_SUCCESS is returned.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_API_TC003(int algId)
{
    MilenageTestLen lo = {0};
    MilenageTestLen hi = {0};
    MilenageTestLen bad = {0};
    MilenageTestVector v = {0};
    uint8_t out[MILENAGE_TEST_MAX_LEN + 1];
    TestMemInit();
    ASSERT_EQ(GetTestLen(algId, 0, &lo), CRYPT_SUCCESS);
    ASSERT_EQ(GetTestLen(algId, 1, &hi), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(TestF1(ctx, &hi, out), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(TestF1Star(ctx, &hi, out), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(TestF2345(ctx, &hi, &v), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(TestF5Star(ctx, &hi, out), CRYPT_MILENAGE_ERR_NO_KEY);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_SUCCESS);

    ASSERT_EQ(TestF1(NULL, &hi, out), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestF1(ctx, &hi, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, NULL, hi.randLen, g_testSqn, hi.sqnLen, g_testAmf, out, hi.macLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, g_testRand, hi.randLen, NULL, hi.sqnLen, g_testAmf, out, hi.macLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, g_testRand, hi.randLen, g_testSqn, hi.sqnLen, NULL, out, hi.macLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(TestF1Star(NULL, &hi, out), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestF1Star(ctx, &hi, NULL), CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestF1(ctx, &bad, out), randLen);
    ASSERT_BAD_LEN(TestF1(ctx, &bad, out), sqnLen);
    ASSERT_BAD_LEN(TestF1(ctx, &bad, out), macLen);
    ASSERT_BAD_LEN(TestF1Star(ctx, &bad, out), randLen);
    ASSERT_BAD_LEN(TestF1Star(ctx, &bad, out), sqnLen);
    ASSERT_BAD_LEN(TestF1Star(ctx, &bad, out), macLen);
    bad = lo;
    bad.randLen++;
    ASSERT_EQ(TestF1(ctx, &bad, out), CRYPT_MILENAGE_ERR_INVALID_LEN);
    bad = lo;
    bad.macLen = 0;
    ASSERT_EQ(TestF1Star(ctx, &bad, out), CRYPT_MILENAGE_ERR_INVALID_LEN);

    ASSERT_EQ(TestF2345(NULL, &hi, &v), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, NULL, hi.randLen, out, hi.resLen, NULL, 0, NULL, 0, NULL, 0),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, g_testRand, hi.randLen, NULL, hi.resLen, NULL, hi.ckLen, NULL, hi.ikLen,
                                      NULL, hi.akLen),
              CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestF2345(ctx, &bad, &v), randLen);
    ASSERT_BAD_LEN(TestF2345(ctx, &bad, &v), resLen);
    ASSERT_BAD_LEN(TestF2345(ctx, &bad, &v), ckLen);
    ASSERT_BAD_LEN(TestF2345(ctx, &bad, &v), ikLen);
    ASSERT_BAD_LEN(TestF2345(ctx, &bad, &v), akLen);
    bad = lo;
    bad.randLen++;
    ASSERT_EQ(TestF2345(ctx, &bad, &v), CRYPT_MILENAGE_ERR_INVALID_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, g_testRand, hi.randLen, NULL, 0, out, hi.ckLen, NULL, 0, NULL, 0),
              CRYPT_SUCCESS);
    ASSERT_EQ(
        CRYPT_EAL_MilenageF2345(ctx, g_testRand, hi.randLen, NULL, 0xffff, NULL, 0xffff, NULL, 0xffff, out, hi.akLen),
        CRYPT_SUCCESS);

    ASSERT_EQ(TestF5Star(NULL, &hi, out), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestF5Star(ctx, &hi, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF5Star(ctx, NULL, hi.randLen, out, hi.akLen), CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestF5Star(ctx, &bad, out), randLen);
    ASSERT_BAD_LEN(TestF5Star(ctx, &bad, out), akLen);
    bad = lo;
    bad.randLen = 0;
    ASSERT_EQ(TestF5Star(ctx, &bad, out), CRYPT_MILENAGE_ERR_INVALID_LEN);

    ASSERT_EQ(TestF1(ctx, &hi, out), CRYPT_SUCCESS);
    ASSERT_EQ(TestF1Star(ctx, &hi, out), CRYPT_SUCCESS);
    ASSERT_EQ(TestF2345(ctx, &hi, &v), CRYPT_SUCCESS);
    ASSERT_EQ(TestF5Star(ctx, &hi, out), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, lo.keyLen, CRYPT_MILENAGE_OP, g_testOp, lo.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(TestF1(ctx, &lo, out), CRYPT_SUCCESS);
    ASSERT_EQ(TestF1Star(ctx, &lo, out), CRYPT_SUCCESS);
    ASSERT_EQ(TestF2345(ctx, &lo, &v), CRYPT_SUCCESS);
    ASSERT_EQ(TestF5Star(ctx, &lo, out), CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_API_TC004
 * @title  Parameter check of the authentication vector and re-synchronisation interfaces.
 * @brief  1. Call the interfaces on a context without a key.
 *         2. Call the interfaces with NULL pointers.
 *         3. Call the interfaces with every length below its minimum and above its maximum, with an odd RAND
 *            length and with tokens that are shorter than their fixed part.
 * @expect 1. CRYPT_MILENAGE_ERR_NO_KEY is returned.
 *         2. CRYPT_NULL_INPUT is returned.
 *         3. CRYPT_MILENAGE_ERR_INVALID_LEN is returned.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_API_TC004(int algId)
{
    MilenageTestLen lo = {0};
    MilenageTestLen hi = {0};
    MilenageTestLen bad = {0};
    MilenageTestVector v = {0};
    MilenageTestVector w = {0};
    TestMemInit();
    ASSERT_EQ(GetTestLen(algId, 0, &lo), CRYPT_SUCCESS);
    ASSERT_EQ(GetTestLen(algId, 1, &hi), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(TestGenAuthVector(ctx, &hi, &v), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(TestVerifyAutn(ctx, &hi, v.autn, &w), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(TestGenAuts(ctx, &hi, v.auts), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(TestVerifyAuts(ctx, &hi, v.auts, w.sqn), CRYPT_MILENAGE_ERR_NO_KEY);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(GenTestVector(ctx, &hi, &v), CRYPT_SUCCESS);

    ASSERT_EQ(TestGenAuthVector(NULL, &hi, &w), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, NULL, hi.randLen, g_testSqn, hi.sqnLen, g_testAmf, w.autn,
                                              hi.autnLen, w.res, hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, hi.randLen, NULL, hi.sqnLen, g_testAmf, w.autn,
                                              hi.autnLen, w.res, hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, hi.randLen, g_testSqn, hi.sqnLen, NULL, w.autn,
                                              hi.autnLen, w.res, hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, hi.randLen, g_testSqn, hi.sqnLen, g_testAmf, NULL,
                                              hi.autnLen, w.res, hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, hi.randLen, g_testSqn, hi.sqnLen, g_testAmf, w.autn,
                                              hi.autnLen, NULL, hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, hi.randLen, g_testSqn, hi.sqnLen, g_testAmf, w.autn,
                                              hi.autnLen, w.res, hi.resLen, NULL, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, g_testRand, hi.randLen, g_testSqn, hi.sqnLen, g_testAmf, w.autn,
                                              hi.autnLen, w.res, hi.resLen, w.ck, hi.ckLen, NULL, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestGenAuthVector(ctx, &bad, &w), randLen);
    ASSERT_BAD_LEN(TestGenAuthVector(ctx, &bad, &w), sqnLen);
    ASSERT_BAD_LEN(TestGenAuthVector(ctx, &bad, &w), autnLen);
    ASSERT_BAD_LEN(TestGenAuthVector(ctx, &bad, &w), resLen);
    ASSERT_BAD_LEN(TestGenAuthVector(ctx, &bad, &w), ckLen);
    ASSERT_BAD_LEN(TestGenAuthVector(ctx, &bad, &w), ikLen);
    bad = lo;
    bad.randLen++;
    ASSERT_EQ(TestGenAuthVector(ctx, &bad, &w), CRYPT_MILENAGE_ERR_INVALID_LEN);
    bad = lo;
    bad.autnLen = bad.sqnLen + CRYPT_MILENAGE_AMF_LEN - 1;
    ASSERT_EQ(TestGenAuthVector(ctx, &bad, &w), CRYPT_MILENAGE_ERR_INVALID_LEN);
    bad.autnLen = 0;
    ASSERT_EQ(TestGenAuthVector(ctx, &bad, &w), CRYPT_MILENAGE_ERR_INVALID_LEN);

    ASSERT_EQ(TestVerifyAutn(NULL, &hi, v.autn, &w), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestVerifyAutn(ctx, &hi, NULL, &w), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, NULL, hi.randLen, v.autn, hi.autnLen, w.sqn, hi.sqnLen, w.res,
                                           hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, g_testRand, hi.randLen, v.autn, hi.autnLen, NULL, hi.sqnLen, w.res,
                                           hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, g_testRand, hi.randLen, v.autn, hi.autnLen, w.sqn, hi.sqnLen, NULL,
                                           hi.resLen, w.ck, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, g_testRand, hi.randLen, v.autn, hi.autnLen, w.sqn, hi.sqnLen, w.res,
                                           hi.resLen, NULL, hi.ckLen, w.ik, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, g_testRand, hi.randLen, v.autn, hi.autnLen, w.sqn, hi.sqnLen, w.res,
                                           hi.resLen, w.ck, hi.ckLen, NULL, hi.ikLen),
              CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestVerifyAutn(ctx, &bad, v.autn, &w), randLen);
    ASSERT_BAD_LEN(TestVerifyAutn(ctx, &bad, v.autn, &w), sqnLen);
    ASSERT_BAD_LEN(TestVerifyAutn(ctx, &bad, v.autn, &w), autnLen);
    ASSERT_BAD_LEN(TestVerifyAutn(ctx, &bad, v.autn, &w), resLen);
    ASSERT_BAD_LEN(TestVerifyAutn(ctx, &bad, v.autn, &w), ckLen);
    ASSERT_BAD_LEN(TestVerifyAutn(ctx, &bad, v.autn, &w), ikLen);
    bad = lo;
    bad.autnLen = bad.sqnLen + CRYPT_MILENAGE_AMF_LEN - 1;
    ASSERT_EQ(TestVerifyAutn(ctx, &bad, v.autn, &w), CRYPT_MILENAGE_ERR_INVALID_LEN);

    ASSERT_EQ(TestGenAuts(NULL, &hi, w.auts), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestGenAuts(ctx, &hi, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, NULL, hi.randLen, g_testSqn, hi.sqnLen, w.auts, hi.autsLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, g_testRand, hi.randLen, NULL, hi.sqnLen, w.auts, hi.autsLen),
              CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestGenAuts(ctx, &bad, w.auts), randLen);
    ASSERT_BAD_LEN(TestGenAuts(ctx, &bad, w.auts), sqnLen);
    ASSERT_BAD_LEN(TestGenAuts(ctx, &bad, w.auts), autsLen);
    bad = lo;
    bad.autsLen = bad.sqnLen - 1;
    ASSERT_EQ(TestGenAuts(ctx, &bad, w.auts), CRYPT_MILENAGE_ERR_INVALID_LEN);

    ASSERT_EQ(TestVerifyAuts(NULL, &hi, v.auts, w.sqn), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestVerifyAuts(ctx, &hi, NULL, w.sqn), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestVerifyAuts(ctx, &hi, v.auts, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAuts(ctx, NULL, hi.randLen, v.auts, hi.autsLen, w.sqn, hi.sqnLen),
              CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestVerifyAuts(ctx, &bad, v.auts, w.sqn), randLen);
    ASSERT_BAD_LEN(TestVerifyAuts(ctx, &bad, v.auts, w.sqn), sqnLen);
    ASSERT_BAD_LEN(TestVerifyAuts(ctx, &bad, v.auts, w.sqn), autsLen);
    bad = lo;
    bad.autsLen = 0;
    ASSERT_EQ(TestVerifyAuts(ctx, &bad, v.auts, w.sqn), CRYPT_MILENAGE_ERR_INVALID_LEN);

    ASSERT_EQ(TestVerifyAutn(ctx, &hi, v.autn, &w), CRYPT_SUCCESS);
    ASSERT_EQ(TestVerifyAuts(ctx, &hi, v.auts, w.sqn), CRYPT_SUCCESS);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_API_TC005
 * @title  MILENAGE: identical pairs of the constants (ci, ri).
 * @brief  1. Set the pairs 2 and 3 to the same value.
 *         2. Call every function that computes with the constants.
 *         3. Give pair 3 another rotation and compute again.
 *         4. Set the key again while two pairs are identical, then compute.
 * @expect 1. CRYPT_SUCCESS is returned.
 *         2. CRYPT_MILENAGE_ERR_CONST is returned.
 *         3. CRYPT_SUCCESS is returned.
 *         4. SetKey returns CRYPT_SUCCESS, the computation returns CRYPT_MILENAGE_ERR_CONST.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_API_TC005(void)
{
    MilenageTestLen len = {0};
    MilenageTestVector v = {0};
    MilenageTestVector w = {0};
    uint8_t out[MILENAGE_TEST_AUTN_LEN];
    uint8_t c[CRYPT_MILENAGE_CONST_LEN] = {0x5a};
    TestMemInit();
    ASSERT_EQ(GetTestLen(CRYPT_MILENAGE_128, 0, &len), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = NewKeyedCtx(CRYPT_MILENAGE_128, &len);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(GenTestVector(ctx, &len, &v), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, 2, c, sizeof(c), 7), CRYPT_SUCCESS);
    ASSERT_EQ(TestF2345(ctx, &len, &w), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, 3, c, sizeof(c), 7), CRYPT_SUCCESS);

    ASSERT_EQ(TestF1(ctx, &len, out), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestF1Star(ctx, &len, out), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestF2345(ctx, &len, &w), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestF5Star(ctx, &len, out), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestGenAuthVector(ctx, &len, &w), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestVerifyAutn(ctx, &len, v.autn, &w), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestGenAuts(ctx, &len, out), CRYPT_MILENAGE_ERR_CONST);
    ASSERT_EQ(TestVerifyAuts(ctx, &len, v.auts, w.sqn), CRYPT_MILENAGE_ERR_CONST);

    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, 3, c, sizeof(c), 8), CRYPT_SUCCESS);
    ASSERT_EQ(TestF2345(ctx, &len, &w), CRYPT_SUCCESS);
    ASSERT_EQ(TestF1(ctx, &len, out), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, 5, c, sizeof(c), 7), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, len.keyLen, CRYPT_MILENAGE_OP, g_testOp, len.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(TestF5Star(ctx, &len, out), CRYPT_MILENAGE_ERR_CONST);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_API_TC006
 * @title  Parameter check of the algorithm name, the AK* function selection and f5**.
 * @brief  1. Call SetAlgoName, SetAutsAkFunc and F5StarStar with NULL pointers and invalid values on a
 *            MILENAGE-256 context.
 *         2. Call F5StarStar without a key and with every length below its minimum and above its maximum.
 *         3. Call the three interfaces with valid parameters.
 *         4. Call the three interfaces on a MILENAGE context.
 * @expect 1. The matching error code is returned and the algorithm name is unchanged.
 *         2. CRYPT_MILENAGE_ERR_NO_KEY and CRYPT_MILENAGE_ERR_INVALID_LEN are returned.
 *         3. CRYPT_SUCCESS is returned.
 *         4. CRYPT_MILENAGE_ERR_NOT_SUPPORT is returned, except for the selection of f5*.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_API_TC006(void)
{
    MilenageTestLen lo = {0};
    MilenageTestLen hi = {0};
    MilenageTestLen bad = {0};
    MilenageTestLen len128 = {0};
    uint8_t name[CRYPT_MILENAGE_256_MAX_ALGONAME_LEN + 1];
    uint8_t opc[MILENAGE_TEST_MAX_LEN];
    uint8_t opc2[MILENAGE_TEST_MAX_LEN];
    uint8_t ak[MILENAGE_TEST_SQN_LEN + 1];
    uint32_t opcLen = sizeof(opc);
    CRYPT_EAL_MilenageCtx *ctx128 = NULL;
    TestMemInit();
    ASSERT_EQ(GetTestLen(CRYPT_MILENAGE_256, 0, &lo), CRYPT_SUCCESS);
    ASSERT_EQ(GetTestLen(CRYPT_MILENAGE_256, 1, &hi), CRYPT_SUCCESS);
    ASSERT_EQ(GetTestLen(CRYPT_MILENAGE_128, 0, &len128), CRYPT_SUCCESS);
    (void)memset(name, 'a', sizeof(name));
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(CRYPT_MILENAGE_256);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(TestF5StarStar(ctx, &hi, ak), CRYPT_MILENAGE_ERR_NO_KEY);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, &opcLen), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(NULL, name, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, NULL, 1), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, name, sizeof(name)), CRYPT_MILENAGE_ERR_INVALID_LEN);
    name[3] = 0;
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, name, 4), CRYPT_INVALID_ARG);
    name[3] = 0x80;
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, name, 4), CRYPT_INVALID_ARG);
    name[3] = 'a';
    /* The rejected names have not replaced the default name. */
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, hi.keyLen, CRYPT_MILENAGE_OP, g_testOp, hi.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc2, &opcLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("OPc with the default name", opc2, opcLen, opc, sizeof(opc));
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, name, CRYPT_MILENAGE_256_MAX_ALGONAME_LEN), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, NULL, 0), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(NULL, CRYPT_MILENAGE_AUTS_F5STAR), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, (CRYPT_MILENAGE_AutsAkFunc)2), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, CRYPT_MILENAGE_AUTS_F5STARSTAR), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, CRYPT_MILENAGE_AUTS_F5STAR), CRYPT_SUCCESS);

    ASSERT_EQ(TestF5StarStar(NULL, &hi, ak), CRYPT_NULL_INPUT);
    ASSERT_EQ(TestF5StarStar(ctx, &hi, NULL), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF5StarStar(ctx, NULL, hi.randLen, g_testKey, hi.macLen, ak, hi.akLen),
              CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_MilenageF5StarStar(ctx, g_testRand, hi.randLen, NULL, hi.macLen, ak, hi.akLen),
              CRYPT_NULL_INPUT);
    ASSERT_BAD_LEN(TestF5StarStar(ctx, &bad, ak), randLen);
    ASSERT_BAD_LEN(TestF5StarStar(ctx, &bad, ak), macLen);
    ASSERT_BAD_LEN(TestF5StarStar(ctx, &bad, ak), akLen);
    bad = lo;
    bad.randLen++;
    ASSERT_EQ(TestF5StarStar(ctx, &bad, ak), CRYPT_MILENAGE_ERR_INVALID_LEN);
    ASSERT_EQ(TestF5StarStar(ctx, &lo, ak), CRYPT_SUCCESS);
    ASSERT_EQ(TestF5StarStar(ctx, &hi, ak), CRYPT_SUCCESS);

    ctx128 = NewKeyedCtx(CRYPT_MILENAGE_128, &len128);
    ASSERT_TRUE(ctx128 != NULL);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx128, name, 1), CRYPT_MILENAGE_ERR_NOT_SUPPORT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx128, CRYPT_MILENAGE_AUTS_F5STARSTAR), CRYPT_MILENAGE_ERR_NOT_SUPPORT);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx128, CRYPT_MILENAGE_AUTS_F5STAR), CRYPT_SUCCESS);
    ASSERT_EQ(TestF5StarStar(ctx128, &len128, ak), CRYPT_MILENAGE_ERR_NOT_SUPPORT);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
    CRYPT_EAL_MilenageFreeCtx(ctx128);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC001
 * @title  Known answer test of f1, f1*, f2, f3, f4, f5, f5* and f5**.
 * @brief  1. Set the constants if the vector has its own, set K and OP, read OPc back.
 *         2. Compute f1, f1*, f2345 and f5*, all outputs at once and one output at a time, and f5** if the vector
 *            has it.
 *         3. Generate the authentication vector and AUTS, verify both. With f5**, generate and verify AUTS again
 *            after selecting f5**.
 *         4. Set K and OPc on the same context and compute f1 again.
 *         K, OP and SQN are marked as secret for the constant-time validation build.
 * @expect 1. OPc matches the vector.
 *         2. All outputs match the vector.
 *         3. AUTN is (SQN ^ AK) || AMF || MAC-A, AUTS is (SQN ^ AK*) || MAC-S, verification returns the inputs.
 *         4. f1 matches the vector.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC001(int algId, Hex *k, Hex *op, Hex *opc, Hex *rnd, Hex *sqn, Hex *amf, Hex *c, Hex *f1,
                                    Hex *f1Star, Hex *f2, Hex *f3, Hex *f4, Hex *f5, Hex *f5Star, Hex *f5StarStar)
{
    MilenageTestVector v = {0};
    MilenageTestVector w = {0};
    uint8_t expAutn[MILENAGE_TEST_AUTN_LEN];
    uint8_t expAuts[MILENAGE_TEST_AUTS_LEN];
    uint8_t sqnPlain[MILENAGE_TEST_SQN_LEN];
    uint8_t mac[MILENAGE_TEST_MAX_LEN];
    uint8_t zeroAmf[CRYPT_MILENAGE_AMF_LEN] = {0};
    uint8_t opcOut[MILENAGE_TEST_MAX_LEN];
    uint32_t opcLen = sizeof(opcOut);
    uint32_t autnLen = sqn->len + amf->len + f1->len;
    uint32_t autsLen = sqn->len + f1Star->len;
    TestMemInit();
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(sqn->len <= sizeof(sqnPlain) && amf->len == CRYPT_MILENAGE_AMF_LEN);
    ASSERT_TRUE(autnLen <= sizeof(expAutn) && autsLen <= sizeof(expAuts));
    (void)memcpy(sqnPlain, sqn->x, sqn->len);
    for (uint32_t i = 0; i * CRYPT_MILENAGE_CONST_LEN < c->len; i++) {
        ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, i, c->x + i * CRYPT_MILENAGE_CONST_LEN, CRYPT_MILENAGE_CONST_LEN, 0),
                  CRYPT_SUCCESS);
    }

    HITLS_CT_SECRET_MARK(k->x, k->len);
    HITLS_CT_SECRET_MARK(op->x, op->len);
    HITLS_CT_SECRET_MARK(sqn->x, sqn->len);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OP, op->x, op->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opcOut, &opcLen), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(opcOut, sizeof(opcOut));
    ASSERT_COMPARE("OPc", opcOut, opcLen, opc->x, opc->len);

    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, mac, f1->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_COMPARE("f1", mac, f1->len, f1->x, f1->len);
    ASSERT_EQ(CRYPT_EAL_MilenageF1Star(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, mac, f1Star->len),
              CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_COMPARE("f1*", mac, f1Star->len, f1Star->x, f1Star->len);

    ASSERT_EQ(
        CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, v.res, f2->len, v.ck, f3->len, v.ik, f4->len, v.ak, f5->len),
        CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(&v, sizeof(v));
    ASSERT_COMPARE("f2", v.res, f2->len, f2->x, f2->len);
    ASSERT_COMPARE("f3", v.ck, f3->len, f3->x, f3->len);
    ASSERT_COMPARE("f4", v.ik, f4->len, f4->x, f4->len);
    ASSERT_COMPARE("f5", v.ak, f5->len, f5->x, f5->len);

    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, w.res, f2->len, NULL, 0, NULL, 0, NULL, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, NULL, 0, w.ck, f3->len, NULL, 0, NULL, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, NULL, 0, NULL, 0, w.ik, f4->len, NULL, 0), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, NULL, 0, NULL, 0, NULL, 0, w.ak, f5->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(&w, sizeof(w));
    ASSERT_COMPARE("f2 alone", w.res, f2->len, f2->x, f2->len);
    ASSERT_COMPARE("f3 alone", w.ck, f3->len, f3->x, f3->len);
    ASSERT_COMPARE("f4 alone", w.ik, f4->len, f4->x, f4->len);
    ASSERT_COMPARE("f5 alone", w.ak, f5->len, f5->x, f5->len);

    ASSERT_EQ(CRYPT_EAL_MilenageF5Star(ctx, rnd->x, rnd->len, w.ak, f5Star->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(w.ak, sizeof(w.ak));
    ASSERT_COMPARE("f5*", w.ak, f5Star->len, f5Star->x, f5Star->len);
    if (f5StarStar->len != 0) {
        ASSERT_EQ(CRYPT_EAL_MilenageF5StarStar(ctx, rnd->x, rnd->len, f1Star->x, f1Star->len, w.ak, f5StarStar->len),
                  CRYPT_SUCCESS);
        HITLS_CT_SECRET_UNMARK(w.ak, sizeof(w.ak));
        ASSERT_COMPARE("f5**", w.ak, f5StarStar->len, f5StarStar->x, f5StarStar->len);
    }

    /* AUTN conceals SQN with an AK of the same length. */
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, NULL, 0, NULL, 0, NULL, 0, w.ak, sqn->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(w.ak, sizeof(w.ak));
    for (uint32_t i = 0; i < sqn->len; i++) {
        expAutn[i] = sqnPlain[i] ^ w.ak[i];
    }
    (void)memcpy(expAutn + sqn->len, amf->x, amf->len);
    (void)memcpy(expAutn + sqn->len + amf->len, f1->x, f1->len);
    (void)memset(&v, 0, sizeof(v));
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, v.autn, autnLen, v.res,
                                              f2->len, v.ck, f3->len, v.ik, f4->len),
              CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(&v, sizeof(v));
    ASSERT_COMPARE("AUTN", v.autn, autnLen, expAutn, autnLen);
    ASSERT_COMPARE("XRES", v.res, f2->len, f2->x, f2->len);
    ASSERT_COMPARE("CK", v.ck, f3->len, f3->x, f3->len);
    ASSERT_COMPARE("IK", v.ik, f4->len, f4->x, f4->len);

    (void)memset(&w, 0, sizeof(w));
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, rnd->x, rnd->len, v.autn, autnLen, w.sqn, sqn->len, w.res, f2->len,
                                           w.ck, f3->len, w.ik, f4->len),
              CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(&w, sizeof(w));
    ASSERT_COMPARE("SQN", w.sqn, sqn->len, sqnPlain, sqn->len);
    ASSERT_COMPARE("RES", w.res, f2->len, f2->x, f2->len);
    ASSERT_COMPARE("CK of the USIM", w.ck, f3->len, f3->x, f3->len);
    ASSERT_COMPARE("IK of the USIM", w.ik, f4->len, f4->x, f4->len);

    /* MAC-S of AUTS is computed over an all-zero AMF, AK* has the length of SQN. */
    ASSERT_EQ(CRYPT_EAL_MilenageF1Star(ctx, rnd->x, rnd->len, sqn->x, sqn->len, zeroAmf, mac, f1Star->len),
              CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_EQ(CRYPT_EAL_MilenageF5Star(ctx, rnd->x, rnd->len, w.ak, sqn->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(w.ak, sizeof(w.ak));
    for (uint32_t i = 0; i < sqn->len; i++) {
        expAuts[i] = sqnPlain[i] ^ w.ak[i];
    }
    (void)memcpy(expAuts + sqn->len, mac, f1Star->len);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, rnd->x, rnd->len, sqn->x, sqn->len, v.auts, autsLen), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(v.auts, sizeof(v.auts));
    ASSERT_COMPARE("AUTS", v.auts, autsLen, expAuts, autsLen);
    (void)memset(w.sqn, 0, sizeof(w.sqn));
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAuts(ctx, rnd->x, rnd->len, v.auts, autsLen, w.sqn, sqn->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(w.sqn, sizeof(w.sqn));
    ASSERT_COMPARE("SQNms", w.sqn, sqn->len, sqnPlain, sqn->len);

    if (f5StarStar->len != 0) {
        ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, CRYPT_MILENAGE_AUTS_F5STARSTAR), CRYPT_SUCCESS);
        ASSERT_EQ(CRYPT_EAL_MilenageF5StarStar(ctx, rnd->x, rnd->len, mac, f1Star->len, w.ak, sqn->len), CRYPT_SUCCESS);
        HITLS_CT_SECRET_UNMARK(w.ak, sizeof(w.ak));
        for (uint32_t i = 0; i < sqn->len; i++) {
            expAuts[i] = sqnPlain[i] ^ w.ak[i];
        }
        ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, rnd->x, rnd->len, sqn->x, sqn->len, v.auts, autsLen), CRYPT_SUCCESS);
        HITLS_CT_SECRET_UNMARK(v.auts, sizeof(v.auts));
        ASSERT_COMPARE("AUTS with f5**", v.auts, autsLen, expAuts, autsLen);
        (void)memset(w.sqn, 0, sizeof(w.sqn));
        ASSERT_EQ(CRYPT_EAL_MilenageVerifyAuts(ctx, rnd->x, rnd->len, v.auts, autsLen, w.sqn, sqn->len), CRYPT_SUCCESS);
        HITLS_CT_SECRET_UNMARK(w.sqn, sizeof(w.sqn));
        ASSERT_COMPARE("SQNms with f5**", w.sqn, sqn->len, sqnPlain, sqn->len);
    }

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OPC, opc->x, opc->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, mac, f1->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_COMPARE("f1 with OPc", mac, f1->len, f1->x, f1->len);
EXIT:
    HITLS_CT_SECRET_UNMARK(k->x, k->len);
    HITLS_CT_SECRET_UNMARK(op->x, op->len);
    HITLS_CT_SECRET_UNMARK(sqn->x, sqn->len);
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC002
 * @title  MILENAGE: known answer test with operator-specific constants c1..c5 and r1..r5.
 * @brief  1. Set the five constant pairs, then K and OPc.
 *         2. Compute f1, f1*, f2345 and f5*.
 *         3. Set K and OPc again and compute f1.
 * @expect 1. CRYPT_SUCCESS is returned.
 *         2. All outputs match the vector.
 *         3. The constants are kept: f1 matches the vector.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC002(Hex *k, Hex *opc, Hex *rnd, Hex *sqn, Hex *amf, Hex *c, int r1, int r2, int r3,
                                    int r4, int r5, Hex *f1, Hex *f1Star, Hex *f2, Hex *f3, Hex *f4, Hex *f5,
                                    Hex *f5Star)
{
    MilenageTestVector v = {0};
    uint8_t mac[MILENAGE_TEST_MAX_LEN];
    int r[] = {r1, r2, r3, r4, r5};
    uint32_t constNum = sizeof(r) / sizeof(r[0]);
    TestMemInit();
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(CRYPT_MILENAGE_128);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_TRUE(c->len == constNum * CRYPT_MILENAGE_CONST_LEN);

    for (uint32_t i = 0; i < constNum; i++) {
        ASSERT_EQ(CRYPT_EAL_MilenageSetConst(ctx, i + 1, c->x + i * CRYPT_MILENAGE_CONST_LEN, CRYPT_MILENAGE_CONST_LEN,
                                             (uint32_t)r[i]),
                  CRYPT_SUCCESS);
    }
    HITLS_CT_SECRET_MARK(k->x, k->len);
    HITLS_CT_SECRET_MARK(opc->x, opc->len);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OPC, opc->x, opc->len), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, mac, f1->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_COMPARE("f1", mac, f1->len, f1->x, f1->len);
    ASSERT_EQ(CRYPT_EAL_MilenageF1Star(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, mac, f1Star->len),
              CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_COMPARE("f1*", mac, f1Star->len, f1Star->x, f1Star->len);
    ASSERT_EQ(
        CRYPT_EAL_MilenageF2345(ctx, rnd->x, rnd->len, v.res, f2->len, v.ck, f3->len, v.ik, f4->len, v.ak, f5->len),
        CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(&v, sizeof(v));
    ASSERT_COMPARE("f2", v.res, f2->len, f2->x, f2->len);
    ASSERT_COMPARE("f3", v.ck, f3->len, f3->x, f3->len);
    ASSERT_COMPARE("f4", v.ik, f4->len, f4->x, f4->len);
    ASSERT_COMPARE("f5", v.ak, f5->len, f5->x, f5->len);
    ASSERT_EQ(CRYPT_EAL_MilenageF5Star(ctx, rnd->x, rnd->len, v.ak, f5Star->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(v.ak, sizeof(v.ak));
    ASSERT_COMPARE("f5*", v.ak, f5Star->len, f5Star->x, f5Star->len);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OPC, opc->x, opc->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, rnd->x, rnd->len, sqn->x, sqn->len, amf->x, mac, f1->len), CRYPT_SUCCESS);
    HITLS_CT_SECRET_UNMARK(mac, sizeof(mac));
    ASSERT_COMPARE("f1 after re-keying", mac, f1->len, f1->x, f1->len);
EXIT:
    HITLS_CT_SECRET_UNMARK(k->x, k->len);
    HITLS_CT_SECRET_UNMARK(opc->x, opc->len);
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC003
 * @title  Rejection of a modified AUTN or AUTS.
 * @brief  1. Generate AUTN and AUTS, flip every single bit in turn and verify.
 *         2. Verify the unmodified tokens with another RAND and with another key.
 *         3. MILENAGE-256: verify the unmodified AUTS after selecting the other AK* function.
 * @expect 1. CRYPT_MILENAGE_ERR_MAC_VERIFY is returned and the outputs are not written.
 *         2. CRYPT_MILENAGE_ERR_MAC_VERIFY is returned.
 *         3. CRYPT_MILENAGE_ERR_MAC_VERIFY is returned.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC003(int algId, int longest, int autsAkFunc)
{
    MilenageTestLen len = {0};
    MilenageTestVector v = {0};
    MilenageTestVector out;
    MilenageTestVector guard;
    uint8_t rnd[MILENAGE_TEST_MAX_LEN];
    TestMemInit();
    ASSERT_EQ(GetTestLen(algId, longest, &len), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = NewKeyedCtx(algId, &len);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, autsAkFunc), CRYPT_SUCCESS);
    ASSERT_EQ(GenTestVector(ctx, &len, &v), CRYPT_SUCCESS);
    (void)memset(&guard, MILENAGE_TEST_GUARD, sizeof(guard));
    (void)memset(&out, MILENAGE_TEST_GUARD, sizeof(out));

    for (uint32_t i = 0; i < len.autnLen * 8; i++) {
        v.autn[i / 8] ^= (uint8_t)(1u << (i % 8));
        ASSERT_EQ(TestVerifyAutn(ctx, &len, v.autn, &out), CRYPT_MILENAGE_ERR_MAC_VERIFY);
        v.autn[i / 8] ^= (uint8_t)(1u << (i % 8));
    }
    for (uint32_t i = 0; i < len.autsLen * 8; i++) {
        v.auts[i / 8] ^= (uint8_t)(1u << (i % 8));
        ASSERT_EQ(TestVerifyAuts(ctx, &len, v.auts, out.sqn), CRYPT_MILENAGE_ERR_MAC_VERIFY);
        v.auts[i / 8] ^= (uint8_t)(1u << (i % 8));
    }

    (void)memcpy(rnd, g_testRand, sizeof(rnd));
    rnd[len.randLen - 1] ^= 1;
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, rnd, len.randLen, v.autn, len.autnLen, out.sqn, len.sqnLen, out.res,
                                           len.resLen, out.ck, len.ckLen, out.ik, len.ikLen),
              CRYPT_MILENAGE_ERR_MAC_VERIFY);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAuts(ctx, rnd, len.randLen, v.auts, len.autsLen, out.sqn, len.sqnLen),
              CRYPT_MILENAGE_ERR_MAC_VERIFY);

    if (algId == CRYPT_MILENAGE_256) {
        ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, (autsAkFunc == CRYPT_MILENAGE_AUTS_F5STAR) ?
                                                           CRYPT_MILENAGE_AUTS_F5STARSTAR :
                                                           CRYPT_MILENAGE_AUTS_F5STAR),
                  CRYPT_SUCCESS);
        ASSERT_EQ(TestVerifyAuts(ctx, &len, v.auts, out.sqn), CRYPT_MILENAGE_ERR_MAC_VERIFY);
        ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, autsAkFunc), CRYPT_SUCCESS);
    }
    ASSERT_EQ(TestVerifyAutn(ctx, &len, v.autn, &v), CRYPT_SUCCESS);
    ASSERT_EQ(TestVerifyAuts(ctx, &len, v.auts, v.sqn), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testOp, len.keyLen, CRYPT_MILENAGE_OP, g_testOp, len.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(TestVerifyAutn(ctx, &len, v.autn, &out), CRYPT_MILENAGE_ERR_MAC_VERIFY);
    ASSERT_EQ(TestVerifyAuts(ctx, &len, v.auts, out.sqn), CRYPT_MILENAGE_ERR_MAC_VERIFY);
    ASSERT_COMPARE("outputs untouched", &out, sizeof(out), &guard, sizeof(guard));
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC004
 * @title  Re-keying of a context and overlapping input and output buffers.
 * @brief  1. Compute an authentication vector and AUTS with a fresh context.
 *         2. Key another context with a different key first, re-key it and compute the same values.
 *         3. Compute f1, f2, AUTN and AUTS with the outputs written over the inputs.
 *         4. Read back the bytes behind the outputs.
 *         5. Verify AUTN and AUTS with SQN written over the token.
 * @expect 1. CRYPT_SUCCESS is returned.
 *         2. The outputs are identical to step 1.
 *         3. The outputs are identical to step 1.
 *         4. Nothing is written beyond the output lengths.
 *         5. SQN is returned.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC004(int algId, int longest)
{
    MilenageTestLen len = {0};
    MilenageTestVector v = {0};
    MilenageTestVector w = {0};
    uint8_t mac[MILENAGE_TEST_MAX_LEN];
    uint8_t in[MILENAGE_TEST_AUTN_LEN + MILENAGE_TEST_MAX_LEN];
    uint8_t buf[sizeof(in)];
    uint8_t *sqn = NULL;
    uint8_t *amf = NULL;
    CRYPT_EAL_MilenageCtx *ctx2 = NULL;
    TestMemInit();
    ASSERT_EQ(GetTestLen(algId, longest, &len), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = NewKeyedCtx(algId, &len);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(GenTestVector(ctx, &len, &v), CRYPT_SUCCESS);
    ASSERT_EQ(TestF1(ctx, &len, mac), CRYPT_SUCCESS);

    ctx2 = CRYPT_EAL_MilenageNewCtx(algId);
    ASSERT_TRUE(ctx2 != NULL);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx2, g_testRand, len.keyLen, CRYPT_MILENAGE_OPC, g_testKey, len.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(GenTestVector(ctx2, &len, &w), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(&v, &w, sizeof(v)) != 0);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx2, g_testKey, len.keyLen, CRYPT_MILENAGE_OP, g_testOp, len.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(GenTestVector(ctx2, &len, &w), CRYPT_SUCCESS);
    ASSERT_COMPARE("re-keyed context", &w, sizeof(w), &v, sizeof(v));

    /* in = RAND || SQN || AMF || guard. The functions read buf, a copy of in, and write to its start. */
    sqn = buf + len.randLen;
    amf = sqn + len.sqnLen;
    (void)memset(in, MILENAGE_TEST_GUARD, sizeof(in));
    (void)memcpy(in, g_testRand, len.randLen);
    (void)memcpy(in + len.randLen, g_testSqn, len.sqnLen);
    (void)memcpy(in + len.randLen + len.sqnLen, g_testAmf, CRYPT_MILENAGE_AMF_LEN);

    (void)memcpy(buf, in, sizeof(buf));
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, buf, len.randLen, sqn, len.sqnLen, amf, buf, len.macLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("f1 over RAND", buf, len.macLen, mac, len.macLen);
    ASSERT_COMPARE("behind f1", buf + len.macLen, sizeof(buf) - len.macLen, in + len.macLen, sizeof(in) - len.macLen);

    (void)memcpy(buf, in, sizeof(buf));
    ASSERT_EQ(CRYPT_EAL_MilenageF2345(ctx, buf, len.randLen, buf, len.resLen, NULL, 0, NULL, 0, NULL, 0),
              CRYPT_SUCCESS);
    ASSERT_COMPARE("f2 over RAND", buf, len.resLen, v.res, len.resLen);
    ASSERT_COMPARE("behind f2", buf + len.resLen, sizeof(buf) - len.resLen, in + len.resLen, sizeof(in) - len.resLen);

    (void)memcpy(buf, in, sizeof(buf));
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuthVector(ctx, buf, len.randLen, sqn, len.sqnLen, amf, buf, len.autnLen, w.res,
                                              len.resLen, w.ck, len.ckLen, w.ik, len.ikLen),
              CRYPT_SUCCESS);
    ASSERT_COMPARE("AUTN over the inputs", buf, len.autnLen, v.autn, len.autnLen);
    ASSERT_COMPARE("behind AUTN", buf + len.autnLen, sizeof(buf) - len.autnLen, in + len.autnLen,
                   sizeof(in) - len.autnLen);

    (void)memcpy(buf, in, sizeof(buf));
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, buf, len.randLen, sqn, len.sqnLen, buf, len.autsLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("AUTS over the inputs", buf, len.autsLen, v.auts, len.autsLen);
    ASSERT_COMPARE("behind AUTS", buf + len.autsLen, sizeof(buf) - len.autsLen, in + len.autsLen,
                   sizeof(in) - len.autsLen);

    /* The tokens are verified in place: SQN is written over the token. */
    (void)memcpy(buf, v.autn, len.autnLen);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAutn(ctx, g_testRand, len.randLen, buf, len.autnLen, buf, len.sqnLen, w.res,
                                           len.resLen, w.ck, len.ckLen, w.ik, len.ikLen),
              CRYPT_SUCCESS);
    ASSERT_COMPARE("SQN over AUTN", buf, len.sqnLen, g_testSqn, len.sqnLen);
    ASSERT_COMPARE("behind SQN", buf + len.sqnLen, len.autnLen - len.sqnLen, v.autn + len.sqnLen,
                   len.autnLen - len.sqnLen);
    (void)memcpy(buf, v.auts, len.autsLen);
    ASSERT_EQ(CRYPT_EAL_MilenageVerifyAuts(ctx, g_testRand, len.randLen, buf, len.autsLen, buf, len.sqnLen),
              CRYPT_SUCCESS);
    ASSERT_COMPARE("SQNms over AUTS", buf, len.sqnLen, g_testSqn, len.sqnLen);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
    CRYPT_EAL_MilenageFreeCtx(ctx2);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC005
 * @title  MILENAGE-256: authentication and re-synchronisation with every combination of lengths.
 * @brief  1. For both key lengths, every RAND, SQN and MAC length and changing RES, CK and IK lengths generate an
 *            authentication vector and verify AUTN.
 *         2. Compare the fields of AUTN with the outputs of f1 and f5.
 *         3. Generate and verify AUTS with f5* and with f5**.
 * @expect 1. Verification returns SQN, RES, CK and IK of the authentication vector.
 *         2. AUTN is (SQN ^ AK) || AMF || MAC-A.
 *         3. Verification returns SQN.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC005(void)
{
    MilenageTestLen len = {0};
    MilenageTestVector v = {0};
    MilenageTestVector w = {0};
    uint8_t mac[MILENAGE_TEST_MAX_LEN];
    uint8_t exp[MILENAGE_TEST_AUTN_LEN];
    uint32_t n = 0;
    TestMemInit();
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(CRYPT_MILENAGE_256);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(GetTestLen(CRYPT_MILENAGE_256, 0, &len), CRYPT_SUCCESS);

    for (len.keyLen = CRYPT_MILENAGE_256_MIN_KEY_LEN; len.keyLen <= CRYPT_MILENAGE_256_MAX_KEY_LEN;
         len.keyLen += CRYPT_MILENAGE_256_MIN_KEY_LEN) {
        ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, g_testKey, len.keyLen, CRYPT_MILENAGE_OP, g_testOp, len.opLen),
                  CRYPT_SUCCESS);
        for (len.randLen = CRYPT_MILENAGE_256_MIN_RAND_LEN; len.randLen <= CRYPT_MILENAGE_256_MAX_RAND_LEN;
             len.randLen += 2) {
            for (len.sqnLen = CRYPT_MILENAGE_256_MIN_SQN_LEN; len.sqnLen <= CRYPT_MILENAGE_256_MAX_SQN_LEN;
                 len.sqnLen++) {
                for (len.macLen = CRYPT_MILENAGE_256_MIN_MAC_LEN; len.macLen <= CRYPT_MILENAGE_256_MAX_MAC_LEN;
                     len.macLen++, n++) {
                    len.resLen = CRYPT_MILENAGE_256_MIN_RES_LEN + n % 29;
                    len.ckLen = CRYPT_MILENAGE_256_MIN_CK_LEN + n % 17;
                    len.ikLen = CRYPT_MILENAGE_256_MIN_IK_LEN + (n / 17) % 17;
                    len.akLen = len.sqnLen;
                    len.autnLen = len.sqnLen + CRYPT_MILENAGE_AMF_LEN + len.macLen;
                    len.autsLen = len.sqnLen + len.macLen;

                    ASSERT_EQ(TestGenAuthVector(ctx, &len, &v), CRYPT_SUCCESS);
                    ASSERT_EQ(TestVerifyAutn(ctx, &len, v.autn, &w), CRYPT_SUCCESS);
                    ASSERT_COMPARE("SQN", w.sqn, len.sqnLen, g_testSqn, len.sqnLen);
                    ASSERT_COMPARE("RES", w.res, len.resLen, v.res, len.resLen);
                    ASSERT_COMPARE("CK", w.ck, len.ckLen, v.ck, len.ckLen);
                    ASSERT_COMPARE("IK", w.ik, len.ikLen, v.ik, len.ikLen);
                    ASSERT_EQ(TestF1(ctx, &len, mac), CRYPT_SUCCESS);
                    ASSERT_EQ(TestF2345(ctx, &len, &w), CRYPT_SUCCESS);
                    for (uint32_t i = 0; i < len.sqnLen; i++) {
                        exp[i] = g_testSqn[i] ^ w.ak[i];
                    }
                    (void)memcpy(exp + len.sqnLen, g_testAmf, CRYPT_MILENAGE_AMF_LEN);
                    (void)memcpy(exp + len.sqnLen + CRYPT_MILENAGE_AMF_LEN, mac, len.macLen);
                    ASSERT_COMPARE("AUTN", v.autn, len.autnLen, exp, len.autnLen);
                    ASSERT_COMPARE("RES of f2345", w.res, len.resLen, v.res, len.resLen);

                    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, CRYPT_MILENAGE_AUTS_F5STAR), CRYPT_SUCCESS);
                    ASSERT_EQ(TestGenAuts(ctx, &len, v.auts), CRYPT_SUCCESS);
                    ASSERT_EQ(TestVerifyAuts(ctx, &len, v.auts, w.sqn), CRYPT_SUCCESS);
                    ASSERT_COMPARE("SQNms with f5*", w.sqn, len.sqnLen, g_testSqn, len.sqnLen);
                    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, CRYPT_MILENAGE_AUTS_F5STARSTAR), CRYPT_SUCCESS);
                    ASSERT_EQ(TestGenAuts(ctx, &len, w.auts), CRYPT_SUCCESS);
                    ASSERT_EQ(TestVerifyAuts(ctx, &len, w.auts, w.sqn), CRYPT_SUCCESS);
                    ASSERT_COMPARE("SQNms with f5**", w.sqn, len.sqnLen, g_testSqn, len.sqnLen);
                    ASSERT_COMPARE("MAC-S", w.auts + len.sqnLen, len.macLen, v.auts + len.sqnLen, len.macLen);
                    ASSERT_TRUE(memcmp(w.auts, v.auts, len.sqnLen) != 0);
                }
            }
        }
    }
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC006
 * @title  MILENAGE-256: the lengths are inputs of the functions, and f5** binds AK* to MAC-S.
 * @brief  1. Compute RES, CK, IK, AK, AK* and MAC-A with the shortest length and with one more byte.
 *         2. Compute MAC-A for an SQN and a RAND that are extended by zero bytes.
 *         3. Set a 128-bit K and the same K extended to 256 bits by zero bytes, compare OPc and RES.
 *         4. Generate AUTS for two sequence numbers with the same RAND, with f5* and with f5**.
 * @expect 1. The shorter output is not the beginning of the longer one.
 *         2. The MAC-A values differ.
 *         3. OPc and RES differ.
 *         4. With f5* the concealed sequence numbers differ by the difference of the sequence numbers, with f5**
 *            they do not.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC006(void)
{
    MilenageTestLen len = {0};
    MilenageTestLen ext = {0};
    MilenageTestVector v = {0};
    MilenageTestVector w = {0};
    uint8_t in[MILENAGE_TEST_MAX_LEN + MILENAGE_TEST_SQN_LEN + 1] = {0};
    uint8_t opc[MILENAGE_TEST_MAX_LEN];
    uint8_t opc2[MILENAGE_TEST_MAX_LEN];
    uint8_t mac[MILENAGE_TEST_MAX_LEN];
    uint8_t mac2[MILENAGE_TEST_MAX_LEN];
    uint8_t ak[MILENAGE_TEST_SQN_LEN];
    uint8_t ak2[MILENAGE_TEST_SQN_LEN];
    uint8_t sqn2[MILENAGE_TEST_SQN_LEN];
    uint8_t *sqn = in + MILENAGE_TEST_MAX_LEN;
    uint32_t opcLen = sizeof(opc);
    uint32_t diff = 0;
    uint32_t diff2 = 0;
    TestMemInit();
    ASSERT_EQ(GetTestLen(CRYPT_MILENAGE_256, 0, &len), CRYPT_SUCCESS);
    CRYPT_EAL_MilenageCtx *ctx = NewKeyedCtx(CRYPT_MILENAGE_256, &len);
    ASSERT_TRUE(ctx != NULL);

    ext = len;
    ext.resLen++;
    ext.ckLen++;
    ext.ikLen++;
    ext.akLen++;
    ext.macLen++;
    ASSERT_EQ(TestF2345(ctx, &len, &v), CRYPT_SUCCESS);
    ASSERT_EQ(TestF2345(ctx, &ext, &w), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(v.res, w.res, len.resLen) != 0);
    ASSERT_TRUE(memcmp(v.ck, w.ck, len.ckLen) != 0);
    ASSERT_TRUE(memcmp(v.ik, w.ik, len.ikLen) != 0);
    ASSERT_TRUE(memcmp(v.ak, w.ak, len.akLen) != 0);
    ASSERT_EQ(TestF5Star(ctx, &len, ak), CRYPT_SUCCESS);
    ASSERT_EQ(TestF5Star(ctx, &ext, ak2), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(ak, ak2, len.akLen) != 0);
    ASSERT_EQ(TestF1(ctx, &len, mac), CRYPT_SUCCESS);
    ASSERT_EQ(TestF1(ctx, &ext, mac2), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(mac, mac2, len.macLen) != 0);

    (void)memcpy(in, g_testRand, len.randLen);
    (void)memcpy(sqn, g_testSqn, len.sqnLen);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, in, len.randLen, sqn, len.sqnLen + 1, g_testAmf, mac2, len.macLen),
              CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(mac, mac2, len.macLen) != 0);
    ASSERT_EQ(CRYPT_EAL_MilenageF1(ctx, in, len.randLen + 2, sqn, len.sqnLen, g_testAmf, mac2, len.macLen),
              CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(mac, mac2, len.macLen) != 0);

    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc, &opcLen), CRYPT_SUCCESS);
    (void)memset(in, 0, sizeof(in));
    (void)memcpy(in, g_testKey, CRYPT_MILENAGE_256_MIN_KEY_LEN);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, in, CRYPT_MILENAGE_256_MAX_KEY_LEN, CRYPT_MILENAGE_OP, g_testOp, len.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, opc2, &opcLen), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(opc, opc2, sizeof(opc)) != 0);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, in, CRYPT_MILENAGE_256_MAX_KEY_LEN, CRYPT_MILENAGE_OPC, opc, len.opLen),
              CRYPT_SUCCESS);
    ASSERT_EQ(TestF2345(ctx, &len, &w), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(v.res, w.res, len.resLen) != 0);

    (void)memcpy(sqn2, g_testSqn, sizeof(sqn2));
    sqn2[len.sqnLen - 1] ^= 1;
    ASSERT_EQ(TestGenAuts(ctx, &len, v.auts), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, g_testRand, len.randLen, sqn2, len.sqnLen, w.auts, len.autsLen),
              CRYPT_SUCCESS);
    for (uint32_t i = 0; i < len.sqnLen; i++) {
        diff |= (uint32_t)(v.auts[i] ^ w.auts[i] ^ g_testSqn[i] ^ sqn2[i]);
    }
    ASSERT_EQ(diff, 0);
    ASSERT_EQ(CRYPT_EAL_MilenageSetAutsAkFunc(ctx, CRYPT_MILENAGE_AUTS_F5STARSTAR), CRYPT_SUCCESS);
    ASSERT_EQ(TestGenAuts(ctx, &len, v.auts), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGenAuts(ctx, g_testRand, len.randLen, sqn2, len.sqnLen, w.auts, len.autsLen),
              CRYPT_SUCCESS);
    for (uint32_t i = 0; i < len.sqnLen; i++) {
        diff2 |= (uint32_t)(v.auts[i] ^ w.auts[i] ^ g_testSqn[i] ^ sqn2[i]);
    }
    ASSERT_TRUE(diff2 != 0);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test   SDV_CRYPTO_MILENAGE_FUNC_TC007
 * @title  MILENAGE-256: algorithm name in the derivation of OPc.
 * @brief  1. Set the algorithm name, then K and OP, and read OPc back.
 *         2. Set another algorithm name and read OPc back, then set K and OP again and read OPc back.
 *         3. Set K and OPc and read OPc back.
 * @expect 1. OPc matches the vector.
 *         2. OPc is unchanged until the key is set again, then it differs from the vector.
 *         3. OPc is the value that was set.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_CRYPTO_MILENAGE_FUNC_TC007(Hex *k, Hex *op, Hex *name, Hex *opc)
{
    uint8_t other[] = {'o', 't', 'h', 'e', 'r'};
    uint8_t out[MILENAGE_TEST_MAX_LEN];
    uint32_t outLen = sizeof(out);
    TestMemInit();
    CRYPT_EAL_MilenageCtx *ctx = CRYPT_EAL_MilenageNewCtx(CRYPT_MILENAGE_256);
    ASSERT_TRUE(ctx != NULL);

    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, name->x, name->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OP, op->x, op->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, out, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("OPc", out, outLen, opc->x, opc->len);

    ASSERT_EQ(CRYPT_EAL_MilenageSetAlgoName(ctx, other, sizeof(other)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, out, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("OPc before re-keying", out, outLen, opc->x, opc->len);
    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OP, op->x, op->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, out, &outLen), CRYPT_SUCCESS);
    ASSERT_TRUE(memcmp(out, opc->x, opc->len) != 0);

    ASSERT_EQ(CRYPT_EAL_MilenageSetKey(ctx, k->x, k->len, CRYPT_MILENAGE_OPC, opc->x, opc->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_MilenageGetOpc(ctx, out, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("OPc passed as OPc", out, outLen, opc->x, opc->len);
EXIT:
    CRYPT_EAL_MilenageFreeCtx(ctx);
}
/* END_CASE */
