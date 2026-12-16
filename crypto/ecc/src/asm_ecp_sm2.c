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
#if defined(HITLS_CRYPTO_CURVE_SM2) && defined(HITLS_SIXTY_FOUR_BITS)

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "crypt_ecc.h"
#include "ecc_local.h"
#include "bn_bincal.h"
#include "crypt_utils.h"
#include "crypt_errno.h"
#include "bsl_sal.h"
#include "bsl_err_internal.h"
#include "bsl_util_internal.h"
#include "asm_ecp_sm2.h"

#define SM2_MASK2 0xff
#define WINDOW_SIZE 4
#define PRECOMPUTED_TABLE_SIZE (1 << WINDOW_SIZE)
#define SM2_POINT_WINDOW_COUNT (SM2_BITS / WINDOW_SIZE)
#define SM2_TABLE_ENTRY_LIMBS  (2U * (uint32_t)SM2_LIMBS)
#define SM2_PRE_TABLE_ENTRIES (SM2_MASK2 + 1)

static const BN_UINT g_one[SM2_LIMBS] = {1, 0, 0, 0};
/* 2^256 mod p, the Montgomery form of 1. */
static const BN_UINT g_sm2OneMont[SM2_LIMBS] = {UINT64_C(1), UINT64_C(0xffffffff), 0, UINT64_C(0x100000000)};
/* 2^512 mod p. As a division numerator it turns the inverse of a Montgomery-form
 * value z*R into z^-1*R, the Montgomery form of the inverse. */
static const BN_UINT g_sm2R2[SM2_LIMBS] = {UINT64_C(0x200000003), UINT64_C(0x2ffffffff), UINT64_C(0x100000001), UINT64_C(0x400000002)};

static uint32_t IsZero(BN_UINT a)
{
    BN_UINT t = a;
    t |= (0 - t);
    t = ~t;
    t >>= (BN_UNIT_BITS - 1);
    return (uint32_t)t;
}

static uint32_t IsEqual(const BN_UINT *a, const BN_UINT *b)
{
    BN_UINT res = a[0] ^ b[0];
    for (uint32_t i = 1; i < SM2_LIMBS; i++) {
        res |= a[i] ^ b[i];
    }
    return IsZero(res);
}

static const BN_UINT g_sm2Zero[SM2_LIMBS] = {0};

#ifdef HITLS_PLATFORM_INT128
typedef int128_t Sm2SgWide;
typedef uint128_t Sm2SgUWide;
#define SM2_SG_BITS   60
#define SM2_SG_LIMBS  5
#define SM2_SG_ROUNDS 13
#else
typedef int64_t Sm2SgWide;
typedef uint64_t Sm2SgUWide;
#define SM2_SG_BITS   30
#define SM2_SG_LIMBS  9
#define SM2_SG_ROUNDS 25
#endif

#define SM2_SG_MASK ((((uint64_t)1) << SM2_SG_BITS) - 1)

typedef struct {
    int64_t value[SM2_SG_LIMBS];
    uint64_t inverse;
} Sm2SgModulus;

/* Radix-2^SM2_SG_BITS modulus and its inverse modulo 2^64. */
static const Sm2SgModulus g_sm2p = {
#ifdef HITLS_PLATFORM_INT128
    {0xfffffffffffffff, 0xffffff00000000f, 0xfffffffffffffff, 0xfffefffffffffff, 0xffff},
#else
    {0x3fffffff, 0x3fffffff, 0xf, 0x3fffffc0, 0x3fffffff, 0x3fffffff, 0x3fffffff, 0x3fffbfff, 0xffff},
#endif
    0xffffffffffffffff};

static const Sm2SgModulus g_sm2ord = {
#ifdef HITLS_PLATFORM_INT128
    {0x3bbf40939d54123, 0x3df6b21c6052b5, 0xfffffffffffff72, 0xfffefffffffffff, 0xffff},
#else
    {0x39d54123, 0xeefd024, 0x1c6052b5, 0xf7dac8, 0x3fffff72, 0x3fffffff, 0x3fffffff, 0x3fffbfff, 0xffff},
#endif
    0xcd8061778dcaf68b};

static int64_t Sm2Divsteps(int64_t eta, uint64_t f, uint64_t g, int64_t *outU, int64_t *outV, int64_t *outS,
                           int64_t *outT)
{
    uint64_t u = 1;
    uint64_t v = 0;
    uint64_t s = 0;
    uint64_t t = 1;
    for (uint32_t i = 0; i < SM2_SG_BITS; i++) {
        uint64_t neg = (uint64_t)(eta >> 63); /* Mask: eta < 0 ? 0xff..fff : 0. */
        uint64_t odd = (uint64_t)0 - (g & 1);
        g += (((f ^ neg) - neg) & odd); /* g += q*(eta < 0 ? -f : f). */
        s += (((u ^ neg) - neg) & odd); /* s += q*(eta < 0 ? -u : u). */
        t += (((v ^ neg) - neg) & odd); /* t += q*(eta < 0 ? -v : v). */
        neg &= odd; /* Swap mask: eta_old < 0 and q = 1. */
        eta = (int64_t)((uint64_t)eta ^ (uint64_t)neg) - 1; /* eta' = swap ? -eta_old-2 : eta_old-1. */
        f += g & neg; /* If swapping: f_old + (g_old - f_old) = g_old. */
        u += s & neg; /* If swapping: u_old + (s_old - u_old) = s_old. */
        v += t & neg; /* If swapping: v_old + (t_old - v_old) = t_old. */
        g >>= 1; /* g' = (g_old + q*(eta_old < 0 ? -f_old : f_old))/2, retaining low bits. */
        u <<= 1; /* Scale u by 2 to share the new denominator 2^(i+1). */
        v <<= 1; /* Scale v by 2 to share the new denominator 2^(i+1). */
    }
    *outU = (int64_t)u;
    *outV = (int64_t)v;
    *outS = (int64_t)s;
    *outT = (int64_t)t;
    return eta;
}

static void Sm2UpdateFg(int64_t *f, int64_t *g, int64_t u, int64_t v, int64_t s, int64_t t)
{
    Sm2SgWide cf = ((Sm2SgWide)u * f[0] + (Sm2SgWide)v * g[0]) >> SM2_SG_BITS;
    Sm2SgWide cg = ((Sm2SgWide)s * f[0] + (Sm2SgWide)t * g[0]) >> SM2_SG_BITS;
    for (uint32_t i = 1; i < SM2_SG_LIMBS; i++) {
        cf += (Sm2SgWide)u * f[i] + (Sm2SgWide)v * g[i]; /* Add limb i products to the signed carry. */
        cg += (Sm2SgWide)s * f[i] + (Sm2SgWide)t * g[i]; /* Add limb i products to the signed carry. */
        f[i - 1] = (int64_t)((Sm2SgUWide)cf & SM2_SG_MASK); /* Division by 2^k moves limb i to i-1. */
        g[i - 1] = (int64_t)((Sm2SgUWide)cg & SM2_SG_MASK); /* Store the quotient limb's low k bits. */
        cf >>= SM2_SG_BITS; /* Propagate the signed carry to the next limb. */
        cg >>= SM2_SG_BITS; /* Propagate the signed carry to the next limb. */
    }
    f[SM2_SG_LIMBS - 1] = (int64_t)cf; /* Keep the signed top limb of (u*f_old+v*g_old)/2^k. */
    g[SM2_SG_LIMBS - 1] = (int64_t)cg; /* Keep the signed top limb of (s*f_old+t*g_old)/2^k. */
}

/* B = 2^SM2_SG_BITS, N = sum(modulus[i]*B^i), inverse*N = 1 (mod B).
 * Preserve f = d*a (mod N), g = e*a (mod N) for the original input a:
 * d_new = (u*d_old + v*e_old + md*N)/B; e_new = (s*d_old + t*e_old + me*N)/B.
 */
static void Sm2UpdateDe(int64_t *d, int64_t *e, int64_t u, int64_t v, int64_t s, int64_t t, const int64_t *modulus,
                        uint64_t inverse)
{
    int64_t sd = d[SM2_SG_LIMBS - 1] >> 63; /* sd = d < 0 ? -1 : 0. */
    int64_t se = e[SM2_SG_LIMBS - 1] >> 63; /* se = e < 0 ? -1 : 0. */
    int64_t md = (u & sd) + (v & se); /* md = (d < 0 ? u : 0) + (e < 0 ? v : 0). */
    int64_t me = (s & sd) + (t & se); /* me = (d < 0 ? s : 0) + (e < 0 ? t : 0). */
    Sm2SgWide cd = (Sm2SgWide)u * d[0] + (Sm2SgWide)v * e[0];
    Sm2SgWide ce = (Sm2SgWide)s * d[0] + (Sm2SgWide)t * e[0];
    md -= (int64_t)((inverse * (uint64_t)cd + (uint64_t)md) & SM2_SG_MASK);
    me -= (int64_t)((inverse * (uint64_t)ce + (uint64_t)me) & SM2_SG_MASK);
    cd = (cd + (Sm2SgWide)modulus[0] * md) >> SM2_SG_BITS;
    ce = (ce + (Sm2SgWide)modulus[0] * me) >> SM2_SG_BITS;
    for (uint32_t i = 1; i < SM2_SG_LIMBS; i++) {
        cd += (Sm2SgWide)u * d[i] + (Sm2SgWide)v * e[i] + (Sm2SgWide)modulus[i] * md;
        ce += (Sm2SgWide)s * d[i] + (Sm2SgWide)t * e[i] + (Sm2SgWide)modulus[i] * me;
        d[i - 1] = (int64_t)((Sm2SgUWide)cd & SM2_SG_MASK);
        e[i - 1] = (int64_t)((Sm2SgUWide)ce & SM2_SG_MASK);
        cd >>= SM2_SG_BITS;
        ce >>= SM2_SG_BITS;
    }
    d[SM2_SG_LIMBS - 1] = (int64_t)cd;
    e[SM2_SG_LIMBS - 1] = (int64_t)ce;
}

static void Sm2Normalize(int64_t *r, int64_t sign, const int64_t *modulus)
{
    int64_t addMask = r[SM2_SG_LIMBS - 1] >> 63; /* addMask = r < 0 ? -1 : 0; initially -2N < r < N. */
    for (uint32_t i = 0; i < SM2_SG_LIMBS; i++) {
        r[i] += modulus[i] & addMask; /* r += (r_old < 0 ? N : 0), giving -N < r < N. */
    }
    int64_t negMask = sign >> 63; /* negMask = sign < 0 ? -1 : 0. */
    for (uint32_t i = 0; i < SM2_SG_LIMBS; i++) {
        r[i] = (r[i] ^ negMask) - negMask; /* r[i] = sign < 0 ? -r[i] : r[i]; still -N < r < N. */
    }
    for (uint32_t i = 0; i < SM2_SG_LIMBS - 1; i++) {
        r[i + 1] += r[i] >> SM2_SG_BITS; /* r[i+1] += floor(r[i]/2^k), k = SM2_SG_BITS. */
        r[i] = (int64_t)((uint64_t)r[i] & SM2_SG_MASK); /* r[i] = r[i] mod 2^k, in [0, 2^k). */
    }
    addMask = r[SM2_SG_LIMBS - 1] >> 63; /* addMask = r < 0 ? -1 : 0 after carry propagation. */
    for (uint32_t i = 0; i < SM2_SG_LIMBS; i++) {
        r[i] += modulus[i] & addMask; /* r += (r_old < 0 ? N : 0), giving 0 <= r < N. */
    }
    for (uint32_t i = 0; i < SM2_SG_LIMBS - 1; i++) {
        r[i + 1] += r[i] >> SM2_SG_BITS; /* r[i+1] += floor(r[i]/2^k). */
        r[i] = (int64_t)((uint64_t)r[i] & SM2_SG_MASK); /* r[i] = r[i] mod 2^k, preserving the full value. */
    }
}

static void Sm2ToRadix(int64_t *r, const BN_UINT *a)
{
    for (uint32_t i = 0; i < SM2_SG_LIMBS; i++) {
        uint32_t bit = i * SM2_SG_BITS;
        uint32_t word = bit / 64;
        uint32_t shift = bit % 64;
        BN_UINT value = a[word] >> shift;
        if (shift != 0 && word + 1 < SM2_LIMBS) {
            value |= a[word + 1] << (64 - shift);
        }
        r[i] = (int64_t)((uint64_t)value & SM2_SG_MASK);
    }
}

static void Sm2FromRadix(BN_UINT *a, const int64_t *r)
{
    memset(a, 0, SM2_BYTES_NUM);
    for (uint32_t i = 0; i < SM2_SG_LIMBS; i++) {
        uint32_t bit = i * SM2_SG_BITS;
        uint32_t word = bit / 64;
        uint32_t shift = bit % 64;
        BN_UINT value = (BN_UINT)((uint64_t)r[i] & SM2_SG_MASK);
        a[word] |= value << shift;
        if (shift != 0 && word + 1 < SM2_LIMBS) {
            a[word + 1] |= value >> (64 - shift);
        }
    }
}

/* Bernstein and Yang, https://gcd.cr.yp.to/safegcd-20190413.pdf; half-delta needs 590 60-bit or 600 30-bit steps for reduced 256-bit inputs.
 * (libsecp256k1, Theorem 11.2: plain divsteps need 741.) d*in=f*num and e*in=g*num; final f=+/-1 yields num/in. */
static void ECP_Sm2SafegcdDiv(BN_UINT *out, const BN_UINT *num, const BN_UINT *in, const Sm2SgModulus *modulus)
{
    int64_t d[SM2_SG_LIMBS] = {0};
    int64_t e[SM2_SG_LIMBS];
    int64_t f[SM2_SG_LIMBS];
    int64_t g[SM2_SG_LIMBS];
    const int64_t *mod = modulus->value;
    int64_t u;
    int64_t v;
    int64_t s;
    int64_t t;
    int64_t eta = -1;
    memcpy(f, mod, sizeof(f));
    Sm2ToRadix(g, in);
    Sm2ToRadix(e, num);

    for (uint32_t i = 0; i < SM2_SG_ROUNDS; i++) {
        eta = Sm2Divsteps(eta, (uint64_t)f[0], (uint64_t)g[0], &u, &v, &s, &t);
        Sm2UpdateFg(f, g, u, v, s, t);
        Sm2UpdateDe(d, e, u, v, s, t, mod, modulus->inverse);
    }
    Sm2Normalize(d, f[SM2_SG_LIMBS - 1], mod);
    Sm2FromRadix(out, d);
    /* d holds the result and e, f, g derive from the inputs, which may be secret; clear them before returning. */
    BSL_SAL_CleanseData(d, sizeof(d));
    BSL_SAL_CleanseData(e, sizeof(e));
    BSL_SAL_CleanseData(f, sizeof(f));
    BSL_SAL_CleanseData(g, sizeof(g));
}

static void ECP_Sm2SafegcdInv(BN_UINT *out, const BN_UINT *in, const Sm2SgModulus *modulus)
{
    ECP_Sm2SafegcdDiv(out, g_one, in, modulus);
}

static int32_t ECP_Sm2Point2Array(SM2_point *r, const ECC_Point *p)
{
    int32_t ret;
    GOTO_ERR_IF_EX(BN_Bn2ArrayConstTime(&p->x, r->x, SM2_LIMBS), ret);
    GOTO_ERR_IF_EX(BN_Bn2ArrayConstTime(&p->y, r->y, SM2_LIMBS), ret);
    GOTO_ERR_IF_EX(BN_Bn2ArrayConstTime(&p->z, r->z, SM2_LIMBS), ret);
ERR:
    return ret;
}

static int32_t ECP_Sm2Array2Point(ECC_Point *r, const SM2_point *a)
{
    int32_t ret;
    GOTO_ERR_IF_EX(BN_U64Array2Bn(&r->x, (const BN_UINT *)a->x, SM2_LIMBS), ret);
    GOTO_ERR_IF_EX(BN_U64Array2Bn(&r->y, (const BN_UINT *)a->y, SM2_LIMBS), ret);
    GOTO_ERR_IF_EX(BN_U64Array2Bn(&r->z, (const BN_UINT *)a->z, SM2_LIMBS), ret);
ERR:
    return ret;
}

int32_t ECP_Sm2GetAffine(SM2_AffinePoint *r, const SM2_point *a)
{
    BN_UINT zInv3[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT zInv2[SM2_LIMBS] ALIGN32 = {0};
    if (IsEqual(a->z, g_one) != 0) {
        memcpy(r->x, a->x, sizeof(r->x));
        memcpy(r->y, a->y, sizeof(r->x));
        return CRYPT_SUCCESS;
    }

    ECP_Sm2SafegcdInv(zInv3, a->z, &g_sm2p);
    ECP_Sm2Sqr(zInv2, zInv3);
    ECP_Sm2Mul(r->x, a->x, zInv2);
    ECP_Sm2Mul(zInv3, zInv3, zInv2);
    ECP_Sm2Mul(r->y, a->y, zInv3);

    return CRYPT_SUCCESS;
}

int32_t ECP_Sm2Point2Affine(const ECC_Para *para, ECC_Point *r, const ECC_Point *a)
{
    (void)para;
    SM2_point temp = {0};
    SM2_AffinePoint rTemp = {0};
    int32_t ret;
    GOTO_ERR_IF_EX(ECP_Sm2Point2Array(&temp, a), ret);
    GOTO_ERR_IF_EX(ECP_Sm2GetAffine(&rTemp, &temp), ret);
    GOTO_ERR_IF_EX(BN_Array2BN(&r->x, rTemp.x, SM2_LIMBS), ret);
    GOTO_ERR_IF_EX(BN_Array2BN(&r->y, rTemp.y, SM2_LIMBS), ret);
    GOTO_ERR_IF_EX(BN_SetLimb(&r->z, 1), ret);

ERR:
    return ret;
}

int32_t ECP_Sm2PointDouble(const ECC_Para *para, ECC_Point *r, const ECC_Point *a)
{
    return ECP_NistPointDouble(para, r, a);
}

int32_t ECP_Sm2PointAddAffine(const ECC_Para *para, ECC_Point *r, const ECC_Point *a, const ECC_Point *b)
{
    return ECP_NistPointAddAffine(para, r, a, b);
}

/* Scan every flat BN_UINT table entry so the scalar digit does not select a memory address. Entries
 * are entryStride limbs apart and each holds x[SM2_LIMBS] followed by y[SM2_LIMBS]. */
static void ECP_Sm2SelectAffine(SM2_AffinePoint *r, const BN_UINT *table, uint32_t index, uint32_t entries,
                                uint32_t entryStride)
{
    memset(r, 0, sizeof(*r));
    for (uint32_t entry = 0; entry < entries; entry++) {
        BN_UINT mask = (BN_UINT)0 - (BN_UINT)IsZero((BN_UINT)(index ^ entry));
        const BN_UINT *point = table + entry * entryStride;
        for (uint32_t limb = 0; limb < SM2_LIMBS; limb++) {
            r->x[limb] |= point[limb] & mask;
            r->y[limb] |= point[SM2_LIMBS + limb] & mask;
        }
    }
}

/* Scan every SM2_AffinePoint entry by struct fields, so array indexing never crosses member bounds. */
static void ECP_Sm2SelectAffinePoints(SM2_AffinePoint *r, const SM2_AffinePoint *table,
    uint32_t index, uint32_t entries)
{
    memset(r, 0, sizeof(*r));
    for (uint32_t entry = 0; entry < entries; entry++) {
        BN_UINT mask = (BN_UINT)0 - (BN_UINT)IsZero((BN_UINT)(index ^ entry));
        for (uint32_t limb = 0; limb < SM2_LIMBS; limb++) {
            r->x[limb] |= table[entry].x[limb] & mask;
            r->y[limb] |= table[entry].y[limb] & mask;
        }
    }
}

static void ECP_Sm2PointAddAffineMasked(SM2_point *r, const SM2_AffinePoint *point, uint32_t index)
{
    BN_UINT z2[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT z3[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT x2[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT y2[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT pointNonZero = 0;
    SM2_point sum = {0};
    SM2_point doubled = {0};
    ECP_Sm2PointAddAffineMont(&sum, r, point);
    ECP_Sm2MontSqr(z2, r->z);
    ECP_Sm2MontMul(z3, z2, r->z);
    ECP_Sm2MontMul(x2, point->x, z2);
    ECP_Sm2MontMul(y2, point->y, z3);
    for (uint32_t i = 0; i < SM2_LIMBS; i++) {
        pointNonZero |= point->x[i] | point->y[i];
    }
    uint32_t same = IsEqual(r->x, x2) & IsEqual(r->y, y2) & (IsEqual(r->z, g_sm2Zero) ^ 1U) &
                    (IsZero(pointNonZero) ^ 1U) & (IsZero((BN_UINT)index) ^ 1U);
    ECP_Sm2PointDoubleMont(&doubled, r);
    BN_UINT sameMask = (BN_UINT)0 - (BN_UINT)same;
    BN_UINT noAddMask = (BN_UINT)0 - (BN_UINT)IsZero((BN_UINT)index);
    for (uint32_t i = 0; i < SM2_LIMBS; i++) {
        BN_UINT addX = (sum.x[i] & ~sameMask) | (doubled.x[i] & sameMask);
        BN_UINT addY = (sum.y[i] & ~sameMask) | (doubled.y[i] & sameMask);
        BN_UINT addZ = (sum.z[i] & ~sameMask) | (doubled.z[i] & sameMask);
        r->x[i] = (r->x[i] & noAddMask) | (addX & ~noAddMask);
        r->y[i] = (r->y[i] & noAddMask) | (addY & ~noAddMask);
        r->z[i] = (r->z[i] & noAddMask) | (addZ & ~noAddMask);
    }
    BSL_SAL_CleanseData(z2, sizeof(z2));
    BSL_SAL_CleanseData(z3, sizeof(z3));
    BSL_SAL_CleanseData(x2, sizeof(x2));
    BSL_SAL_CleanseData(y2, sizeof(y2));
    BSL_SAL_CleanseData(&sum, sizeof(sum));
    BSL_SAL_CleanseData(&doubled, sizeof(doubled));
}

static inline void Sm2AffineFromInverse(SM2_AffinePoint *r, const SM2_point *point,
    const BN_UINT *zInv, BN_UINT *zPower)
{
    ECP_Sm2MontSqr(zPower, zInv);
    ECP_Sm2MontMul(r->x, point->x, zPower);
    ECP_Sm2MontMul(zPower, zPower, zInv);
    ECP_Sm2MontMul(r->y, point->y, zPower);
}

static void ECP_Sm2GetAffineConsttime(SM2_AffinePoint *r, const SM2_point *point)
{
    BN_UINT zInv[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT zPower[SM2_LIMBS] ALIGN32 = {0};
    ECP_Sm2SafegcdDiv(zInv, g_sm2R2, point->z, &g_sm2p);
    Sm2AffineFromInverse(r, point, zInv, zPower);
    BN_UINT infinityMask = (BN_UINT)0 - (BN_UINT)IsEqual(point->z, g_sm2Zero);
    for (uint32_t i = 0; i < SM2_LIMBS; i++) {
        r->x[i] &= ~infinityMask;
        r->y[i] &= ~infinityMask;
    }
    BSL_SAL_CleanseData(zInv, sizeof(zInv));
    BSL_SAL_CleanseData(zPower, sizeof(zPower));
}

static void ECP_Sm2PointAddConsttime(SM2_point *r, const SM2_point *a, const SM2_point *b)
{
    SM2_AffinePoint affineB = {0};
    SM2_point sum = *a;
    ECP_Sm2GetAffineConsttime(&affineB, b);
    ECP_Sm2PointAddAffineMasked(&sum, &affineB, 1);
    *r = sum;
    BSL_SAL_CleanseData(&affineB, sizeof(affineB));
    BSL_SAL_CleanseData(&sum, sizeof(sum));
}

/* Montgomery's trick in the Montgomery domain: prefix[i] holds the form of Z_1*...*Z_i. The R^2
 * numerator of the division turns its inverse into the Montgomery form of (Z_1*...*Z_i)^-1. */
static void ECP_Sm2BatchAffineTable(SM2_AffinePoint *affineTable, const SM2_point *precomputed, uint32_t entries)
{
    BN_UINT prefix[PRECOMPUTED_TABLE_SIZE][SM2_LIMBS] ALIGN64 = {0};
    BN_UINT u[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT zInv[SM2_LIMBS] ALIGN32 = {0};
    BN_UINT zPower[SM2_LIMBS] ALIGN32 = {0};
    (void)memcpy(prefix[1], precomputed[1].z, sizeof(prefix[1]));
    for (uint32_t i = 2; i < entries; i++) {
        ECP_Sm2MontMul(prefix[i], prefix[i - 1], precomputed[i].z);
    }
    ECP_Sm2SafegcdDiv(u, g_sm2R2, prefix[entries - 1], &g_sm2p);
    for (uint32_t i = entries - 1; i >= 1; i--) {
        if (i > 1) {
            ECP_Sm2MontMul(zInv, u, prefix[i - 1]);
            ECP_Sm2MontMul(u, u, precomputed[i].z);
        } else {
            (void)memcpy(zInv, u, sizeof(zInv));
        }
        Sm2AffineFromInverse(&affineTable[i], &precomputed[i], zInv, zPower);
    }
    BSL_SAL_CleanseData(prefix, sizeof(prefix));
    BSL_SAL_CleanseData(u, sizeof(u));
    BSL_SAL_CleanseData(zInv, sizeof(zInv));
    BSL_SAL_CleanseData(zPower, sizeof(zPower));
}

static inline void Sm2PointToMont(SM2_point *r, const SM2_point *p)
{
    ECP_Sm2ToMont(r->x, p->x);
    ECP_Sm2ToMont(r->y, p->y);
    ECP_Sm2ToMont(r->z, p->z);
}

static inline int32_t Sm2WritePoint(ECC_Point *r, SM2_point *p)
{
    ECP_Sm2FromMont(p->x, p->x);
    ECP_Sm2FromMont(p->y, p->y);
    ECP_Sm2FromMont(p->z, p->z);
    return ECP_Sm2Array2Point(r, p);
}

/* Build multiples in Jacobian Montgomery form. Use mixed additions for an affine base. */
static void ECP_Sm2PointTable(SM2_point *precomputed, const SM2_point *point, uint32_t entries)
{
    SM2_AffinePoint base = {0};
    Sm2PointToMont(&precomputed[1], point);
    /* The base point is public, so its Montgomery z may select the table-building formula. */
    if (IsEqual(precomputed[1].z, g_sm2OneMont) == 0) {
        for (uint32_t i = 2; i < entries; i++) {
            ECP_Sm2PointAddMont(&precomputed[i], &precomputed[i - 1], &precomputed[1]);
        }
        return;
    }
    (void)memcpy(base.x, precomputed[1].x, sizeof(base.x));
    (void)memcpy(base.y, precomputed[1].y, sizeof(base.y));
    ECP_Sm2PointDoubleMont(&precomputed[2], &precomputed[1]);
    for (uint32_t i = 3; i < entries; i++) {
        ECP_Sm2PointAddAffineMont(&precomputed[i], &precomputed[i - 1], &base);
    }
}

/* Multiply G by k with the precomputed table, without a branch or a memory access that depends on k:
 * every byte scans its whole subtable and selects the entry by mask, and every add runs the masked
 * mixed addition that also covers the equal-point case. */
static void ECP_Sm2ScalarMulG(SM2_point *r, const BN_UINT *k)
{
    const BN_UINT *precomputed = ECP_Sm2Precomputed();
    SM2_AffinePoint selected = {0};
    uint32_t index;
    memset(r, 0, sizeof(*r));
    for (int32_t i = SM2_BYTES_NUM - 1; i >= 0; --i) {
        index = (k[i / sizeof(BN_UINT)] >> (SM2_BITSOFBYTES * (i % sizeof(BN_UINT)))) & SM2_MASK2;
#ifndef HITLS_SM2_PRECOMPUTE_512K_TBL
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
#endif
        const BN_UINT *row = precomputed;
#ifdef HITLS_SM2_PRECOMPUTE_512K_TBL
        row += (uint32_t)i * SM2_PRE_TABLE_ENTRIES * SM2_TABLE_ENTRY_LIMBS;
#endif
        ECP_Sm2SelectAffine(&selected, row, index, SM2_PRE_TABLE_ENTRIES, SM2_TABLE_ENTRY_LIMBS);
        ECP_Sm2PointAddAffineMasked(r, &selected, index);
    }
    BSL_SAL_CleanseData(&selected, sizeof(selected));
}

static inline uint32_t Sm2SelectPointWindow(SM2_AffinePoint *selected, const SM2_AffinePoint *table,
    const BN_UINT *k, uint32_t window)
{
    uint32_t bit = (SM2_POINT_WINDOW_COUNT - 1 - window) * WINDOW_SIZE;
    uint32_t index = (uint32_t)((k[bit / BN_UNIT_BITS] >> (bit % BN_UNIT_BITS)) & (PRECOMPUTED_TABLE_SIZE - 1));
    ECP_Sm2SelectAffinePoints(selected, table, index, PRECOMPUTED_TABLE_SIZE);
    return index;
}

static void ECP_Sm2PointMulConsttime(SM2_point *r, const BN_UINT *k, const SM2_point *point)
{
    SM2_point precomputed[PRECOMPUTED_TABLE_SIZE] ALIGN64 = {0};
    SM2_AffinePoint affineTable[PRECOMPUTED_TABLE_SIZE] ALIGN64 = {0};
    SM2_AffinePoint selected = {0};
    ECP_Sm2PointTable(precomputed, point, PRECOMPUTED_TABLE_SIZE);
    ECP_Sm2BatchAffineTable(affineTable, precomputed, PRECOMPUTED_TABLE_SIZE);

    memset(r, 0, sizeof(*r));
    for (uint32_t window = 0; window < SM2_POINT_WINDOW_COUNT; window++) {
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        ECP_Sm2PointDoubleMont(r, r);
        uint32_t index = Sm2SelectPointWindow(&selected, affineTable, k, window);
        ECP_Sm2PointAddAffineMasked(r, &selected, index);
    }
    BSL_SAL_CleanseData(precomputed, sizeof(precomputed));
    BSL_SAL_CleanseData(affineTable, sizeof(affineTable));
    BSL_SAL_CleanseData(&selected, sizeof(selected));
}

int32_t ECP_Sm2PointMul(ECC_Para *para, ECC_Point *r, const BN_BigNum *scalar, const ECC_Point *pt)
{
    (void)para;
    if (BN_Bits(scalar) > SM2_BITS) {
        BSL_ERR_PUSH_ERROR(CRYPT_ECC_POINT_MUL_ERR_K_LEN);
        return CRYPT_ECC_POINT_MUL_ERR_K_LEN;
    }
    int32_t ret;
    BN_UINT k[SM2_LIMBS] = {0};
    SM2_point re = {0};
    SM2_point sm2Pt = {0};
    GOTO_ERR_IF_EX(BN_Bn2ArrayConstTime(scalar, k, SM2_LIMBS), ret);
    if (pt == NULL) {
        // calculate k*G
        ECP_Sm2ScalarMulG(&re, k);
    } else {
        // point 2 affine
        GOTO_ERR_IF_EX(ECP_Sm2Point2Array(&sm2Pt, pt), ret);
        ECP_Sm2PointMulConsttime(&re, k, &sm2Pt);
    }
    ret = Sm2WritePoint(r, &re);
ERR:
    BSL_SAL_CleanseData(k, sizeof(k));
    BSL_SAL_CleanseData(&re, sizeof(re));
    BSL_SAL_CleanseData(&sm2Pt, sizeof(sm2Pt));
    return ret;
}


int32_t ECP_Sm2PointMulFast(ECC_Para *para, ECC_Point *r, const BN_BigNum *k, const ECC_Point *pt)
{
    return ECP_Sm2PointMul(para, r, k, pt);
}

int32_t ECP_Sm2OrderInv(const ECC_Para *para, BN_BigNum *r, const BN_BigNum *a)
{
    (void)para;
    BN_UINT input[SM2_LIMBS] = {0};
    int32_t ret = BN_Bn2ArrayConstTime(a, input, SM2_LIMBS);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = BN_Extend(r, SM2_LIMBS);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_CleanseData(input, sizeof(input));
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ECP_Sm2SafegcdInv(r->data, input, &g_sm2ord);
    BSL_SAL_CleanseData(input, sizeof(input));
    r->size = SM2_LIMBS;
    r->sign = false;
    BN_FixSize(r);
    if (BN_IsZero(r)) {
        BSL_ERR_PUSH_ERROR(CRYPT_BN_ERR_NO_INVERSE);
        return CRYPT_BN_ERR_NO_INVERSE;
    }
    return CRYPT_SUCCESS;
}

// r = k1 * G + k2 * pt
int32_t ECP_Sm2PointMulAdd(ECC_Para *para, ECC_Point *r, const BN_BigNum *k1, const BN_BigNum *k2, const ECC_Point *pt)
{
    (void)para;
    if (BN_Bits(k1) > SM2_BITS || BN_Bits(k2) > SM2_BITS) {
        BSL_ERR_PUSH_ERROR(CRYPT_ECC_POINT_MUL_ERR_K_LEN);
        return CRYPT_ECC_POINT_MUL_ERR_K_LEN;
    }
    int32_t ret;
    BN_UINT k1Uint[SM2_LIMBS] = {0};
    uint32_t k1Len = SM2_LIMBS;
    BN_UINT k2Uint[SM2_LIMBS] = {0};
    uint32_t k2Len = SM2_LIMBS;
    SM2_point k1G = {0};
    SM2_point k2Pt = {0};
    SM2_point sm2Pt = {0};
    GOTO_ERR_IF_EX(BN_Bn2U64Array(k1, k1Uint, &k1Len), ret);
    GOTO_ERR_IF_EX(BN_Bn2U64Array(k2, k2Uint, &k2Len), ret);
    GOTO_ERR_IF_EX(ECP_Sm2Point2Array(&sm2Pt, pt), ret);

    // k1 * G
    ECP_Sm2ScalarMulG(&k1G, k1Uint);
    // k2 * pt
    ECP_Sm2PointMulConsttime(&k2Pt, k2Uint, &sm2Pt);
    ECP_Sm2PointAddConsttime(&k2Pt, &k1G, &k2Pt);

    ret = Sm2WritePoint(r, &k2Pt);
ERR:
    BSL_SAL_CleanseData(k1Uint, SM2_LIMBS * sizeof(BN_UINT));
    BSL_SAL_CleanseData(k2Uint, sizeof(k2Uint));
    BSL_SAL_CleanseData(&k1G, sizeof(k1G));
    BSL_SAL_CleanseData(&k2Pt, sizeof(k2Pt));
    BSL_SAL_CleanseData(&sm2Pt, sizeof(sm2Pt));
    return ret;
}

#endif
