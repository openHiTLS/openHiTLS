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
#ifdef HITLS_CRYPTO_SNOW3G

#include <stddef.h>
#include <string.h>
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "crypt_utils.h"
#include "crypt_errno.h"
#include "crypt_snow.h"
#include "snow_local.h"

#define KEYSET       0x01
#define IVSET        0x02
#define SNOW3G_WORDS 4

#ifdef HITLS_CRYPTO_SNOW3G_ARMV8
// The assembly code addresses the context by fixed offsets: the build fails here if the layout changes.
#define SNOW3G_CTX_OFFSET_CHECK(member, offset) \
    typedef char Snow3gCtxOffset_##member[(offsetof(CRYPT_SNOW3G_Ctx, member) == (offset)) ? 1 : -1]
SNOW3G_CTX_OFFSET_CHECK(lfsr, 0);
SNOW3G_CTX_OFFSET_CHECK(fsm, 64);
#endif

int32_t CRYPT_SNOW3G_SetKey(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *key, uint32_t keyLen)
{
    if (ctx == NULL || key == NULL || keyLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (keyLen != SNOW3G_KEYLEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_KEYLEN_ERROR);
        return CRYPT_SNOW_KEYLEN_ERROR;
    }
    // A state initialized with the previous key must not be used any more.
    BSL_SAL_CleanseData(ctx, sizeof(CRYPT_SNOW3G_Ctx));
    (void)memcpy(ctx->key, key, SNOW3G_KEYLEN);
    ctx->set = KEYSET;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SNOW3G_SetIv(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *iv, uint32_t ivLen)
{
    if (iv == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (ivLen != SNOW3G_IVLEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_IVLEN_ERROR);
        return CRYPT_SNOW_IVLEN_ERROR;
    }
    if ((ctx->set & KEYSET) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_NO_KEYINFO);
        return CRYPT_SNOW_NO_KEYINFO;
    }
    uint32_t *s = ctx->lfsr;
    uint32_t i;
    /*
     * ETSI/SAGE SNOW 3G specification, 4.1: with the key words k0..k3 and the IV words IV0..IV3
     *   s0..s3 = ~k0..~k3, s4..s7 = k0..k3, s8 = ~k0, s9 = ~k1 ^ IV3, s10 = ~k2 ^ IV2, s11 = ~k3,
     *   s12 = k0 ^ IV1, s13 = k1, s14 = k2, s15 = k3 ^ IV0.
     * The byte strings are k3 || k2 || k1 || k0 and IV3 || IV2 || IV1 || IV0, each word big-endian.
     */
    for (i = 0; i < SNOW3G_WORDS; i++) {
        uint32_t k = GET_UINT32_BE(ctx->key, (SNOW3G_WORDS - 1 - i) * sizeof(uint32_t));
        s[i] = ~k;
        s[i + 4] = k;
        s[i + 8] = ~k;
        s[i + 12] = k;
    }
    s[9] ^= GET_UINT32_BE(iv, 0);
    s[10] ^= GET_UINT32_BE(iv, 4);
    s[12] ^= GET_UINT32_BE(iv, 8);
    s[15] ^= GET_UINT32_BE(iv, 12);
    for (i = 0; i < SNOW3G_FSM_WORDS; i++) {
        ctx->fsm[i] = 0;
    }
    SNOW3G_InitCore(ctx);
    BSL_SAL_CleanseData(ctx->last, sizeof(ctx->last));
    ctx->lastLen = 0;
    ctx->set |= IVSET;
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SNOW3G_Update(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t len)
{
    if (ctx == NULL || out == NULL || in == NULL || len == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if ((ctx->set & KEYSET) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_NO_KEYINFO);
        return CRYPT_SNOW_NO_KEYINFO;
    }
    if ((ctx->set & IVSET) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_NO_IVINFO);
        return CRYPT_SNOW_NO_IVINFO;
    }
    uint32_t i;
    const uint8_t *offIn = in;
    uint8_t *offOut = out;
    uint32_t tLen = len;
    if (ctx->lastLen != 0) {
        uint32_t num = (tLen < ctx->lastLen) ? tLen : ctx->lastLen;
        uint8_t *tLast = ctx->last + SNOW3G_BLOCKSIZE - ctx->lastLen;
        for (i = 0; i < num; i++) {
            offOut[i] = tLast[i] ^ offIn[i];
            tLast[i] = 0;
        }
        offIn += num;
        offOut += num;
        tLen -= num;
        ctx->lastLen -= (uint8_t)num;
    }
    uint32_t blocks = tLen / SNOW3G_BLOCKSIZE;
    if (blocks > 0) {
        SNOW3G_CryptBlocks(ctx, offIn, offOut, blocks);
        offIn += blocks * SNOW3G_BLOCKSIZE;
        offOut += blocks * SNOW3G_BLOCKSIZE;
        tLen -= blocks * SNOW3G_BLOCKSIZE;
    }
    if (tLen > 0) {
        (void)memset(ctx->last, 0, SNOW3G_BLOCKSIZE);
        SNOW3G_CryptBlocks(ctx, ctx->last, ctx->last, 1);
        for (i = 0; i < tLen; i++) {
            offOut[i] = ctx->last[i] ^ offIn[i];
            ctx->last[i] = 0;
        }
        ctx->lastLen = (uint8_t)(SNOW3G_BLOCKSIZE - tLen);
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SNOW3G_Ctrl(CRYPT_SNOW3G_Ctx *ctx, int32_t opt, void *val, uint32_t len)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    switch (opt) {
        case CRYPT_CTRL_SET_IV:
            return CRYPT_SNOW3G_SetIv(ctx, val, len);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_SNOW_CTRLTYPE_ERROR);
            return CRYPT_SNOW_CTRLTYPE_ERROR;
    }
}

void CRYPT_SNOW3G_Clean(CRYPT_SNOW3G_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    BSL_SAL_CleanseData(ctx, sizeof(CRYPT_SNOW3G_Ctx));
}

#endif // HITLS_CRYPTO_SNOW3G
