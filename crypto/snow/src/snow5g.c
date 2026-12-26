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
#ifdef HITLS_CRYPTO_SNOW5G

#include <stddef.h>
#include <string.h>
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "crypt_utils.h"
#include "crypt_errno.h"
#include "crypt_snow.h"
#include "snow_local.h"

#define KEYSET 0x01
#define IVSET  0x02
// The keystream of one key and IV pair is limited to 2^64 bits, that is 2^57 blocks of 128 bits.
#define SNOW5G_MAX_BLOCKS ((uint64_t)1 << 57)

#ifdef HITLS_CRYPTO_SNOW5G_ARMV8
// The assembly code addresses the context by fixed offsets: the build fails here if the layout changes.
#define SNOW5G_CTX_OFFSET_CHECK(member, offset) \
    typedef char Snow5gCtxOffset_##member[(offsetof(CRYPT_SNOW5G_Ctx, member) == (offset)) ? 1 : -1]
SNOW5G_CTX_OFFSET_CHECK(lfsrA, 0);
SNOW5G_CTX_OFFSET_CHECK(lfsrB, 32);
SNOW5G_CTX_OFFSET_CHECK(r1, 64);
SNOW5G_CTX_OFFSET_CHECK(r2, 80);
SNOW5G_CTX_OFFSET_CHECK(r3, 96);
SNOW5G_CTX_OFFSET_CHECK(key, 112);
#endif

int32_t CRYPT_SNOW5G_SetKey(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *key, uint32_t keyLen)
{
    if (ctx == NULL || key == NULL || keyLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (keyLen != SNOW5G_KEYLEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_KEYLEN_ERROR);
        return CRYPT_SNOW_KEYLEN_ERROR;
    }
    // A state initialized with the previous key must not be used any more.
    BSL_SAL_CleanseData(ctx, sizeof(CRYPT_SNOW5G_Ctx));
    (void)memcpy(ctx->key, key, SNOW5G_KEYLEN);
    ctx->set = KEYSET;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SNOW5G_SetIv(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *iv, uint32_t ivLen)
{
    if (iv == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (ivLen != SNOW5G_IVLEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_IVLEN_ERROR);
        return CRYPT_SNOW_IVLEN_ERROR;
    }
    if ((ctx->set & KEYSET) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_NO_KEYINFO);
        return CRYPT_SNOW_NO_KEYINFO;
    }
    /*
     * (a15..a8) = key[0..15], (a7..a0) = IV, (b15..b8) = key[16..31], (b7..b0) = 0 and R1 = R2 = R3 = 0,
     * every 16-bit cell is read in little-endian order.
     */
    for (uint32_t i = 0; i < SNOW5G_LFSR_WORDS / 2; i++) {
        ctx->lfsrA[i] = GET_UINT16_LE(iv, 2 * i);
        ctx->lfsrA[i + 8] = GET_UINT16_LE(ctx->key, 2 * i);
        ctx->lfsrB[i] = 0;
        ctx->lfsrB[i + 8] = GET_UINT16_LE(ctx->key, 2 * i + SNOW5G_KEYLEN / 2);
    }
    (void)memset(ctx->r1, 0, sizeof(ctx->r1));
    (void)memset(ctx->r2, 0, sizeof(ctx->r2));
    (void)memset(ctx->r3, 0, sizeof(ctx->r3));
    SNOW5G_InitCore(ctx);
    BSL_SAL_CleanseData(ctx->last, sizeof(ctx->last));
    ctx->lastLen = 0;
    ctx->blocks = 0;
    ctx->set |= IVSET;
    return CRYPT_SUCCESS;
}

static int32_t CheckKeystreamLen(const CRYPT_SNOW5G_Ctx *ctx, uint32_t len)
{
    uint64_t need = 0;
    if (len > ctx->lastLen) {
        need = ((uint64_t)(len - ctx->lastLen) + SNOW5G_BLOCKSIZE - 1) / SNOW5G_BLOCKSIZE;
    }
    if (ctx->blocks > SNOW5G_MAX_BLOCKS || need > SNOW5G_MAX_BLOCKS - ctx->blocks) {
        BSL_ERR_PUSH_ERROR(CRYPT_SNOW_KEYSTREAM_OVERFLOW);
        return CRYPT_SNOW_KEYSTREAM_OVERFLOW;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SNOW5G_Update(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t len)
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
    int32_t ret = CheckKeystreamLen(ctx, len);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    uint32_t i;
    const uint8_t *offIn = in;
    uint8_t *offOut = out;
    uint32_t tLen = len;
    if (ctx->lastLen != 0) {
        uint32_t num = (tLen < ctx->lastLen) ? tLen : ctx->lastLen;
        uint8_t *tLast = ctx->last + SNOW5G_BLOCKSIZE - ctx->lastLen;
        for (i = 0; i < num; i++) {
            offOut[i] = tLast[i] ^ offIn[i];
            tLast[i] = 0;
        }
        offIn += num;
        offOut += num;
        tLen -= num;
        ctx->lastLen -= (uint8_t)num;
    }
    uint32_t blocks = tLen / SNOW5G_BLOCKSIZE;
    if (blocks > 0) {
        SNOW5G_CryptBlocks(ctx, offIn, offOut, blocks);
        ctx->blocks += blocks;
        offIn += blocks * SNOW5G_BLOCKSIZE;
        offOut += blocks * SNOW5G_BLOCKSIZE;
        tLen -= blocks * SNOW5G_BLOCKSIZE;
    }
    if (tLen > 0) {
        (void)memset(ctx->last, 0, SNOW5G_BLOCKSIZE);
        SNOW5G_CryptBlocks(ctx, ctx->last, ctx->last, 1);
        ctx->blocks++;
        for (i = 0; i < tLen; i++) {
            offOut[i] = ctx->last[i] ^ offIn[i];
            ctx->last[i] = 0;
        }
        ctx->lastLen = (uint8_t)(SNOW5G_BLOCKSIZE - tLen);
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SNOW5G_Ctrl(CRYPT_SNOW5G_Ctx *ctx, int32_t opt, void *val, uint32_t len)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    switch (opt) {
        case CRYPT_CTRL_SET_IV:
            return CRYPT_SNOW5G_SetIv(ctx, val, len);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_SNOW_CTRLTYPE_ERROR);
            return CRYPT_SNOW_CTRLTYPE_ERROR;
    }
}

void CRYPT_SNOW5G_Clean(CRYPT_SNOW5G_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    BSL_SAL_CleanseData(ctx, sizeof(CRYPT_SNOW5G_Ctx));
}

#endif // HITLS_CRYPTO_SNOW5G
