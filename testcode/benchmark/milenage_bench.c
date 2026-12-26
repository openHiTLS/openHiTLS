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

#ifdef HITLS_CRYPTO_MILENAGE

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "crypt_algid.h"
#include "crypt_errno.h"
#include "crypt_eal_milenage.h"
#include "benchmark.h"

#define MILENAGE_BENCH_MAX_LEN 32

typedef struct {
    CRYPT_EAL_MilenageCtx *ctx;
    const char *name;
    uint32_t keyLen;
    uint32_t opLen;
    uint32_t randLen;
    uint32_t sqnLen;
    uint32_t resLen;
    uint32_t ckLen;
    uint32_t ikLen;
    uint32_t autnLen;
    uint32_t autsLen;
    uint8_t sqn[CRYPT_MILENAGE_256_MAX_SQN_LEN];
    uint8_t amf[CRYPT_MILENAGE_AMF_LEN];
    uint8_t autn[CRYPT_MILENAGE_256_MAX_AUTN_LEN];
    uint8_t auts[CRYPT_MILENAGE_256_MAX_AUTS_LEN];
    uint8_t res[MILENAGE_BENCH_MAX_LEN];
    uint8_t ck[MILENAGE_BENCH_MAX_LEN];
    uint8_t ik[MILENAGE_BENCH_MAX_LEN];
} MilenageBenchCtx;

/* MILENAGE-256 is measured with a 256-bit K, CK and IK. Its cost does not depend on the lengths. */
static int32_t MilenageBenchSetLen(MilenageBenchCtx *bench, int32_t paraId)
{
    if (paraId == CRYPT_MILENAGE_128) {
        bench->name = "milenage-128";
        bench->keyLen = CRYPT_MILENAGE_128_KEY_LEN;
        bench->opLen = CRYPT_MILENAGE_128_OP_LEN;
        bench->randLen = CRYPT_MILENAGE_128_RAND_LEN;
        bench->sqnLen = CRYPT_MILENAGE_128_SQN_LEN;
        bench->resLen = CRYPT_MILENAGE_128_RES_LEN;
        bench->ckLen = CRYPT_MILENAGE_128_CK_LEN;
        bench->ikLen = CRYPT_MILENAGE_128_IK_LEN;
        bench->autnLen = CRYPT_MILENAGE_128_AUTN_LEN;
        bench->autsLen = CRYPT_MILENAGE_128_AUTS_LEN;
    } else if (paraId == CRYPT_MILENAGE_256) {
        bench->name = "milenage-256";
        bench->keyLen = CRYPT_MILENAGE_256_MAX_KEY_LEN;
        bench->opLen = CRYPT_MILENAGE_256_OP_LEN;
        bench->randLen = CRYPT_MILENAGE_256_MIN_RAND_LEN;
        bench->sqnLen = CRYPT_MILENAGE_256_MIN_SQN_LEN;
        bench->resLen = CRYPT_MILENAGE_256_MAX_RES_LEN / 2;
        bench->ckLen = CRYPT_MILENAGE_256_MAX_CK_LEN;
        bench->ikLen = CRYPT_MILENAGE_256_MAX_IK_LEN;
        bench->autnLen = bench->sqnLen + CRYPT_MILENAGE_AMF_LEN + CRYPT_MILENAGE_256_MIN_MAC_LEN;
        bench->autsLen = bench->sqnLen + CRYPT_MILENAGE_256_MIN_MAC_LEN;
    } else {
        return CRYPT_MILENAGE_ERR_ALG_ID;
    }
    return CRYPT_SUCCESS;
}

static int32_t MilenageBenchSetKey(MilenageBenchCtx *bench)
{
    return CRYPT_EAL_MilenageSetKey(bench->ctx, BENCH_KEY, bench->keyLen, CRYPT_MILENAGE_OPC, BENCH_PLAIN,
                                    bench->opLen);
}

static int32_t MilenageBenchGenAuthVector(MilenageBenchCtx *bench)
{
    return CRYPT_EAL_MilenageGenAuthVector(bench->ctx, BENCH_IV, bench->randLen, bench->sqn, bench->sqnLen, bench->amf,
                                           bench->autn, bench->autnLen, bench->res, bench->resLen, bench->ck,
                                           bench->ckLen, bench->ik, bench->ikLen);
}

static void MilenageTearDown(void *ctx)
{
    MilenageBenchCtx *bench = ctx;
    if (bench == NULL) {
        return;
    }
    CRYPT_EAL_MilenageFreeCtx(bench->ctx);
    free(bench);
}

static int32_t MilenageSetUp(void **ctx, const Operation *op, int32_t algId, int32_t paraId)
{
    (void)op;
    (void)algId;
    MilenageBenchCtx *bench = calloc(1, sizeof(MilenageBenchCtx));
    if (bench == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = MilenageBenchSetLen(bench, paraId);
    if (ret != CRYPT_SUCCESS) {
        free(bench);
        return ret;
    }
    bench->ctx = CRYPT_EAL_MilenageNewCtx((CRYPT_MILENAGE_AlgId)paraId);
    if (bench->ctx == NULL) {
        free(bench);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    if ((ret = MilenageBenchSetKey(bench)) != CRYPT_SUCCESS ||
        (ret = MilenageBenchGenAuthVector(bench)) != CRYPT_SUCCESS ||
        (ret = CRYPT_EAL_MilenageGenAuts(bench->ctx, BENCH_IV, bench->randLen, bench->sqn, bench->sqnLen, bench->auts,
                                         bench->autsLen)) != CRYPT_SUCCESS) {
        printf("Failed to prepare the milenage benchmark.\n");
        MilenageTearDown(bench);
        return ret;
    }
    *ctx = bench;
    return CRYPT_SUCCESS;
}

/* Per-subscriber cost: key expansion with K and OPc on an existing context. */
static int32_t MilenageSetKey(void *ctx, const BenchExecOptions *opts)
{
    int rc = CRYPT_SUCCESS;
    MilenageBenchCtx *bench = ctx;
    BENCH_RUN_VA(MilenageBenchSetKey(bench), rc, CRYPT_SUCCESS, -1, opts, "%s setKey", bench->name);
    return rc;
}

/* Network side: f1, f2, f3, f4 and f5, giving AUTN, XRES, CK and IK. */
static int32_t MilenageGenAuthVector(void *ctx, const BenchExecOptions *opts)
{
    int rc = CRYPT_SUCCESS;
    MilenageBenchCtx *bench = ctx;
    BENCH_RUN_VA(MilenageBenchGenAuthVector(bench), rc, CRYPT_SUCCESS, -1, opts, "%s genAuthVector", bench->name);
    return rc;
}

/* USIM side: f5, f1 with a constant-time MAC check, f2, f3 and f4. */
static int32_t MilenageVerifyAutn(void *ctx, const BenchExecOptions *opts)
{
    int rc = CRYPT_SUCCESS;
    MilenageBenchCtx *bench = ctx;
    uint8_t sqn[sizeof(bench->sqn)];
    BENCH_RUN_VA(CRYPT_EAL_MilenageVerifyAutn(bench->ctx, BENCH_IV, bench->randLen, bench->autn, bench->autnLen, sqn,
                                              bench->sqnLen, bench->res, bench->resLen, bench->ck, bench->ckLen,
                                              bench->ik, bench->ikLen),
                 rc, CRYPT_SUCCESS, -1, opts, "%s verifyAutn", bench->name);
    return rc;
}

static int32_t MilenageGenAuts(void *ctx, const BenchExecOptions *opts)
{
    int rc = CRYPT_SUCCESS;
    MilenageBenchCtx *bench = ctx;
    uint8_t auts[sizeof(bench->auts)];
    BENCH_RUN_VA(CRYPT_EAL_MilenageGenAuts(bench->ctx, BENCH_IV, bench->randLen, bench->sqn, bench->sqnLen, auts,
                                           bench->autsLen),
                 rc, CRYPT_SUCCESS, -1, opts, "%s genAuts", bench->name);
    return rc;
}

static int32_t MilenageVerifyAuts(void *ctx, const BenchExecOptions *opts)
{
    int rc = CRYPT_SUCCESS;
    MilenageBenchCtx *bench = ctx;
    uint8_t sqn[sizeof(bench->sqn)];
    BENCH_RUN_VA(CRYPT_EAL_MilenageVerifyAuts(bench->ctx, BENCH_IV, bench->randLen, bench->auts, bench->autsLen, sqn,
                                              bench->sqnLen),
                 rc, CRYPT_SUCCESS, -1, opts, "%s verifyAuts", bench->name);
    return rc;
}

static int32_t g_paraIds[] = {
    CRYPT_MILENAGE_128,
    CRYPT_MILENAGE_256,
};

enum {
    Milenage_OPS_NUM = COUNT_OPS(DEFINE_OPER(KEY_GEN_ID, MilenageSetKey), DEFINE_OPER(SIGN_ID, MilenageGenAuthVector),
                                 DEFINE_OPER(VERIFY_ID, MilenageVerifyAutn), DEFINE_OPER(ENC_ID, MilenageGenAuts),
                                 DEFINE_OPER(DEC_ID, MilenageVerifyAuts))
};

static const CtxOps MilenageCtxOps = {
    .algId = CRYPT_MILENAGE_128,
    .hashId = CRYPT_MD_MAX,
    .opsNum = Milenage_OPS_NUM,
    .setUp = MilenageSetUp,
    .tearDown = MilenageTearDown,
    .ops =
        {
            DEFINE_OPER(KEY_GEN_ID, MilenageSetKey),
            DEFINE_OPER(SIGN_ID, MilenageGenAuthVector),
            DEFINE_OPER(VERIFY_ID, MilenageVerifyAutn),
            DEFINE_OPER(ENC_ID, MilenageGenAuts),
            DEFINE_OPER(DEC_ID, MilenageVerifyAuts),
        },
};

DEFINE_BENCH_CTX_PARA_TIMES_FIXLEN(Milenage, g_paraIds, SIZEOF(g_paraIds), 100000);

#endif /* HITLS_CRYPTO_MILENAGE */
