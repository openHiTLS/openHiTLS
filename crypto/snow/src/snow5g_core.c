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
#if defined(HITLS_CRYPTO_SNOW5G) && !defined(HITLS_CRYPTO_SNOW5G_ARMV8)

#include "bsl_sal.h"
#include "crypt_utils.h"
#include "snow_local.h"

/*
 * Portable SNOW 5G core (3GPP TS 35.240): two 16-stage LFSRs over GF(2^16) and an FSM built from two AES rounds
 * and additions modulo 2^16. The AES rounds are bitsliced, so the code is free of data dependent table lookups
 * and branches.
 */

#define SNOW5G_INIT_ROUNDS 16
#define SNOW5G_LFSR_STEPS  8
#define SNOW5G_WORDS       4
#define MULX_A             0x4a6du
#define MULX_B             0xcc87u

static void SwapMove(uint32_t *a, uint32_t *b, uint32_t mask, uint32_t shift)
{
    uint32_t t = ((*a >> shift) ^ *b) & mask;
    *b ^= t;
    *a ^= t << shift;
}

// Bit i of byte m of word k <-> bit (8m + k) of word i. The transformation is an involution.
static void Transpose(uint32_t q[8])
{
    uint32_t i;
    for (i = 0; i < 8; i += 2) {
        SwapMove(&q[i], &q[i + 1], 0x55555555u, 1);
    }
    for (i = 0; i < 2; i++) {
        SwapMove(&q[i], &q[i + 2], 0x33333333u, 2);
        SwapMove(&q[i + 4], &q[i + 6], 0x33333333u, 2);
    }
    for (i = 0; i < 4; i++) {
        SwapMove(&q[i], &q[i + 4], 0x0f0f0f0fu, 4);
    }
}

// One AES round with an all-zero round key on two states at once; a state is four little-endian column words.
static void AesRound2(uint32_t x[SNOW5G_WORDS], uint32_t y[SNOW5G_WORDS])
{
    uint32_t q[8];
    uint32_t t[8];
    uint32_t i;
    // ShiftRows
    for (i = 0; i < SNOW5G_WORDS; i++) {
        q[i] = (x[i] & 0x000000ffu) | (x[(i + 1) & 3] & 0x0000ff00u) | (x[(i + 2) & 3] & 0x00ff0000u) |
               (x[(i + 3) & 3] & 0xff000000u);
        q[i + 4] = (y[i] & 0x000000ffu) | (y[(i + 1) & 3] & 0x0000ff00u) | (y[(i + 2) & 3] & 0x00ff0000u) |
                   (y[(i + 3) & 3] & 0xff000000u);
    }
    Transpose(q);
    SNOW_AesSubBytes(q);
    // MixColumns: a rotation by 8 bits moves every row of the state up by one.
    for (i = 0; i < 8; i++) {
        uint32_t r = ROTL32(q[i], 24);
        t[i] = q[i] ^ r;
        q[i] = r ^ ROTL32(t[i], 16);
    }
    q[7] ^= t[6];
    q[6] ^= t[5];
    q[5] ^= t[4];
    q[4] ^= t[3] ^ t[7];
    q[3] ^= t[2] ^ t[7];
    q[2] ^= t[1];
    q[1] ^= t[0] ^ t[7];
    q[0] ^= t[7];
    Transpose(q);
    for (i = 0; i < SNOW5G_WORDS; i++) {
        x[i] = q[i];
        y[i] = q[i + 4];
    }
}

// Two independent additions modulo 2^16.
static uint32_t Add16(uint32_t x, uint32_t y)
{
    return ((x & 0x7fff7fffu) + (y & 0x7fff7fffu)) ^ ((x ^ y) & 0x80008000u);
}

static uint16_t MulX16(uint16_t v, uint32_t poly)
{
    uint32_t w = v;
    return (uint16_t)((w << 1) ^ ((0u - (w >> 15)) & poly));
}

// Advance the cipher by one round (eight LFSR steps) and return the 128-bit FSM output.
static void Round(CRYPT_SNOW5G_Ctx *ctx, uint32_t z[SNOW5G_WORDS])
{
    uint16_t *a = ctx->lfsrA;
    uint16_t *b = ctx->lfsrB;
    uint32_t t[SNOW5G_WORDS];
    uint16_t na[SNOW5G_LFSR_STEPS];
    uint16_t nb[SNOW5G_LFSR_STEPS];
    uint32_t i;

    for (i = 0; i < SNOW5G_WORDS; i++) {
        uint32_t t1 = (uint32_t)b[8 + 2 * i] | ((uint32_t)b[9 + 2 * i] << 16);
        uint32_t t2 = (uint32_t)a[8 + 2 * i] | ((uint32_t)a[9 + 2 * i] << 16);
        z[i] = Add16(ctx->r1[i], t1) ^ ctx->r2[i];
        t[i] = Add16(ctx->r2[i], ctx->r3[i] ^ t2);
    }
    // The byte permutation sigma transposes the 4x4 byte matrix.
    SwapMove(&t[0], &t[1], 0x00ff00ffu, 8);
    SwapMove(&t[2], &t[3], 0x00ff00ffu, 8);
    SwapMove(&t[0], &t[2], 0x0000ffffu, 16);
    SwapMove(&t[1], &t[3], 0x0000ffffu, 16);

    AesRound2(ctx->r1, ctx->r2);
    for (i = 0; i < SNOW5G_WORDS; i++) {
        ctx->r3[i] = ctx->r2[i];
        ctx->r2[i] = ctx->r1[i];
        ctx->r1[i] = t[i];
    }

    for (i = 0; i < SNOW5G_LFSR_STEPS; i++) {
        na[i] = MulX16(a[i], MULX_A) ^ b[i] ^ a[i + 7];
        nb[i] = MulX16(b[i], MULX_B) ^ a[i] ^ b[i + 8];
    }
    for (i = 0; i < SNOW5G_LFSR_STEPS; i++) {
        a[i] = a[i + 8];
        b[i] = b[i + 8];
        a[i + 8] = na[i];
        b[i + 8] = nb[i];
    }
}

void SNOW5G_InitCore(CRYPT_SNOW5G_Ctx *ctx)
{
    uint32_t z[SNOW5G_WORDS];
    uint32_t i;
    for (uint32_t round = 0; round < SNOW5G_INIT_ROUNDS; round++) {
        Round(ctx, z);
        for (i = 0; i < SNOW5G_WORDS; i++) {
            ctx->lfsrA[8 + 2 * i] ^= (uint16_t)z[i];
            ctx->lfsrA[9 + 2 * i] ^= (uint16_t)(z[i] >> 16);
        }
        if (round >= SNOW5G_INIT_ROUNDS - 2) {
            const uint8_t *half = ctx->key + (round - (SNOW5G_INIT_ROUNDS - 2)) * (SNOW5G_KEYLEN / 2);
            for (i = 0; i < SNOW5G_WORDS; i++) {
                ctx->r1[i] ^= GET_UINT32_LE(half, 4 * i);
            }
        }
    }
    BSL_SAL_CleanseData(z, sizeof(z));
}

void SNOW5G_CryptBlocks(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t blocks)
{
    uint32_t z[SNOW5G_WORDS];
    const uint8_t *offIn = in;
    uint8_t *offOut = out;
    for (uint32_t n = blocks; n > 0; n--) {
        Round(ctx, z);
        for (uint32_t i = 0; i < SNOW5G_WORDS; i++) {
            z[i] ^= GET_UINT32_LE(offIn, 4 * i);
            PUT_UINT32_LE(z[i], offOut, 4 * i);
        }
        offIn += SNOW5G_BLOCKSIZE;
        offOut += SNOW5G_BLOCKSIZE;
    }
    BSL_SAL_CleanseData(z, sizeof(z));
}

#endif // HITLS_CRYPTO_SNOW5G && !HITLS_CRYPTO_SNOW5G_ARMV8
