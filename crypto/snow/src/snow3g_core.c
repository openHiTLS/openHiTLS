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
#if defined(HITLS_CRYPTO_SNOW3G) && !defined(HITLS_CRYPTO_SNOW3G_ARMV8)

#include "crypt_utils.h"
#include "snow_local.h"

/*
 * Portable SNOW 3G core (ETSI/SAGE UEA2 & UIA2 specification, document 2).
 * The S-boxes SR and SQ and the multiplications by alpha are evaluated arithmetically on four bytes packed in one
 * word instead of being read from tables, so no memory address and no branch depends on the cipher state.
 */

#define SNOW3G_INIT_CLOCKS 32
#define BYTE_LSB           0x01010101u
#define BYTE_MSB           0x80808080u
#define POLY_SR            0x1b1b1b1bu // x^8 + x^4 + x^3 + x + 1
#define POLY_SQ            0x69696969u // x^8 + x^6 + x^5 + x^3 + 1
#define SQ_CONST           0x25252525u

// MULalpha and DIValpha are GF(2)-linear in their 8-bit argument: entry i is the image of (1 << i).
static const uint32_t MUL_ALPHA[8] = {0xe19fcf13, 0x6b973726, 0xd6876e4c, 0x05a7dc98,
                                      0x0ae71199, 0x1467229b, 0x28ce449f, 0x50358897};
static const uint32_t DIV_ALPHA[8] = {0x180f40cd, 0x301e8033, 0x603ca966, 0xc078fbcc,
                                      0x29f05f31, 0x5249be62, 0xa492d5c4, 0xe18d0321};
// x^8, x^10, x^12, x^14 modulo x^8 + x^6 + x^5 + x^3 + 1, in every byte.
static const uint32_t SQUARE_HIGH[4] = {0x69696969u, 0xcdcdcdcdu, 0x8f8f8f8fu, 0xeeeeeeeeu};

static uint32_t LinearMap(uint32_t c, const uint32_t image[8])
{
    uint32_t r = 0;
    for (uint32_t i = 0; i < 8; i++) {
        r ^= (0u - ((c >> i) & 1u)) & image[i];
    }
    return r;
}

// 0xff in every byte of v whose least significant bit is set, 0x00 in the others.
static uint32_t ByteMask(uint32_t v)
{
    uint32_t lsb = v & BYTE_LSB;
    return (lsb << 8) - lsb;
}

// Multiply each of the four bytes by x in GF(2^8); poly holds the reduction polynomial in every byte.
static uint32_t MulX(uint32_t v, uint32_t poly)
{
    uint32_t msb = v & BYTE_MSB;
    return ((v ^ msb) << 1) ^ ((msb - (msb >> 7)) & poly);
}

// q = q0 || q1 || q2 || q3 -> (2q0 + q1 + q2 + 3q3) || (3q0 + 2q1 + q2 + q3) || ...
static uint32_t MixColumn(uint32_t q, uint32_t poly)
{
    uint32_t r8 = ROTL32(q, 24);
    return MulX(q ^ r8, poly) ^ r8 ^ ROTL32(q, 16) ^ ROTL32(q, 8);
}

static uint32_t S1(uint32_t w)
{
    uint32_t q[8];
    uint32_t r = 0;
    uint32_t i;
    for (i = 0; i < 8; i++) {
        q[i] = (w >> i) & BYTE_LSB;
    }
    SNOW_AesSubBytes(q);
    for (i = 0; i < 8; i++) {
        r |= (q[i] & BYTE_LSB) << i;
    }
    return MixColumn(r, POLY_SR);
}

static uint32_t GfSquare(uint32_t a)
{
    uint32_t r = a & 0x0f0f0f0fu;
    r = (r | (r << 2)) & 0x33333333u;
    r = (r | (r << 1)) & 0x55555555u;
    for (uint32_t i = 0; i < 4; i++) {
        r ^= ByteMask(a >> (i + 4)) & SQUARE_HIGH[i];
    }
    return r;
}

// xPow[i] = x * X^i, the result is x * b in every byte.
static uint32_t GfMul(const uint32_t xPow[8], uint32_t b)
{
    uint32_t r = 0;
    for (uint32_t i = 0; i < 8; i++) {
        r ^= xPow[i] & ByteMask(b >> i);
    }
    return r;
}

// Dickson polynomial D7(x) = x^7 + x^5 + x = x * (x^3 + x^2 + 1)^2 over GF(2^8).
static uint32_t Dickson7(uint32_t x)
{
    uint32_t xPow[8];
    uint32_t x2 = GfSquare(x);
    uint32_t k;
    xPow[0] = x;
    for (uint32_t i = 1; i < 8; i++) {
        xPow[i] = MulX(xPow[i - 1], POLY_SQ);
    }
    k = GfMul(xPow, x2) ^ x2 ^ BYTE_LSB;
    return GfMul(xPow, GfSquare(k));
}

// SQ(x) = D49(x) + 0x25 and D49 = D7 o D7.
static uint32_t S2(uint32_t w)
{
    return MixColumn(Dickson7(Dickson7(w)) ^ SQ_CONST, POLY_SQ);
}

static uint32_t ClockFsm(CRYPT_SNOW3G_Ctx *ctx)
{
    uint32_t *r = ctx->fsm;
    uint32_t f = (ctx->lfsr[15] + r[0]) ^ r[1];
    uint32_t t = r[1] + (r[2] ^ ctx->lfsr[5]);
    r[2] = S2(r[1]);
    r[1] = S1(r[0]);
    r[0] = t;
    return f;
}

static void ClockLfsr(CRYPT_SNOW3G_Ctx *ctx, uint32_t feedback)
{
    uint32_t *s = ctx->lfsr;
    uint32_t v = (s[0] << 8) ^ LinearMap(s[0] >> 24, MUL_ALPHA) ^ s[2] ^ (s[11] >> 8) ^
                 LinearMap(s[11] & 0xffu, DIV_ALPHA) ^ feedback;
    for (uint32_t i = 0; i < SNOW3G_LFSR_WORDS - 1; i++) {
        s[i] = s[i + 1];
    }
    s[SNOW3G_LFSR_WORDS - 1] = v;
}

void SNOW3G_InitCore(CRYPT_SNOW3G_Ctx *ctx)
{
    for (uint32_t i = 0; i < SNOW3G_INIT_CLOCKS; i++) {
        uint32_t f = ClockFsm(ctx);
        ClockLfsr(ctx, f);
    }
    (void)ClockFsm(ctx);
    ClockLfsr(ctx, 0);
}

void SNOW3G_CryptBlocks(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t blocks)
{
    const uint8_t *offIn = in;
    uint8_t *offOut = out;
    for (uint32_t n = blocks * (SNOW3G_BLOCKSIZE / sizeof(uint32_t)); n > 0; n--) {
        uint32_t z = ClockFsm(ctx) ^ ctx->lfsr[0];
        ClockLfsr(ctx, 0);
        z ^= GET_UINT32_BE(offIn, 0);
        PUT_UINT32_BE(z, offOut, 0);
        offIn += sizeof(uint32_t);
        offOut += sizeof(uint32_t);
    }
}

#endif // HITLS_CRYPTO_SNOW3G && !HITLS_CRYPTO_SNOW3G_ARMV8
