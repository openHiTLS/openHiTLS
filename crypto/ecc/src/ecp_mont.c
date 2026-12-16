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

#ifdef HITLS_CRYPTO_ECC

#include "bsl_sal.h"
#include "bsl_bytes.h"
#include "bsl_err_internal.h"
#include "crypt_utils.h"
#include "crypt_errno.h"
#include "ecc_local.h"

#ifdef HITLS_CRYPTO_CURVE_MONT_NIST

// Jacobian coordinate double the point
int32_t ECP_NistPointDoubleMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a)
{
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)OptimizerStart(opt);
    int32_t ret = CRYPT_MEM_ALLOC_FAIL;
    BN_BigNum *halfP = ECP_HalfPGet(para->p);
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *t3;
    BN_BigNum *bns[3]; // get 3 BNs
    if (halfP == NULL || (ret = OptimizerGetXBn(opt, a->x.room, 3, bns)) != CRYPT_SUCCESS) { // get 3 BNs
        goto ERR;
    }
    t1 = bns[0]; // 0th bn
    t2 = bns[1]; // 1st bn
    t3 = bns[2]; // 2nd bn

    GOTO_ERR_IF(para->method->bnMontEnc(halfP, para->montP, opt, false), ret);

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &a->z, para->montP, opt), ret);

    (void)BN_ModSubQuick(t2, &a->x, t1, para->p);
    (void)BN_ModAddQuick(t1, &a->x, t1, para->p);
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t2, t1, para->montP, opt), ret);
    (void)BN_ModAddQuick(t3, t2, t2, para->p);
    (void)BN_ModAddQuick(t2, t3, t2, para->p); // t2 = 3*t2
    (void)BN_ModAddQuick(&r->y, &a->y, &a->y, para->p);
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &r->y, &a->z, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->y, &r->y, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, &r->y, &a->x, para->montP, opt), ret);

    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, t2, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->y, &r->y, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, halfP, para->montP, opt), ret);
    (void)BN_ModAddQuick(t1, t3, t3, para->p);
    (void)BN_ModSubQuick(&r->x, &r->x, t1, para->p);

    (void)BN_ModSubQuick(t1, t3, &r->x, para->p);
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t1, t2, para->montP, opt), ret);
    (void)BN_ModSubQuick(&r->y, t1, &r->y, para->p);
ERR:
    BN_OptimizerDestroy(opt);
    BN_Destroy(halfP);
    return ret;
}

// Jacobian coordinate multi-double the point: r = (2^m) * pt
int32_t ECP_NistPointMultDoubleMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a, uint32_t m)
{
    uint32_t tm = m;
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_MEM_ALLOC_FAIL;
    (void)OptimizerStart(opt);
    BN_BigNum *halfP = ECP_HalfPGet(para->p);
    BN_BigNum *ta;
    BN_BigNum *tb;
    BN_BigNum *tc;
    BN_BigNum *tw;
    BN_BigNum *bns[4]; // get 4 BNs
    if (halfP == NULL || (ret = OptimizerGetXBn(opt, a->x.room, 4, bns)) != CRYPT_SUCCESS) { // get 4 BNs
        goto ERR;
    }
    ta = bns[0]; // 0th bn
    tb = bns[1]; // 1st bn
    tc = bns[2]; // 2nd bn
    tw = bns[3]; // 3rd bn
    (void)BN_Copy(&r->x, &a->x);
    (void)BN_ModAddQuick(&r->y, &a->y, &a->y, para->p);
    (void)BN_Copy(&r->z, &a->z);

    GOTO_ERR_IF(para->method->bnModNistEccSqr(tw, &a->z, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(tw, tw, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnMontEnc(halfP, para->montP, opt, false), ret);

    while (tm > 0) {
        // 3.1
        // ta = 3*(x^2 - tw)
        GOTO_ERR_IF(para->method->bnModNistEccSqr(ta, &r->x, para->montP, opt), ret);
        (void)BN_ModSubQuick(tc, ta, tw, para->p);
        (void)BN_ModAddQuick(ta, tc, tc, para->p);
        (void)BN_ModAddQuick(ta, ta, tc, para->p);
        // tb = x*(y^2)
        GOTO_ERR_IF(para->method->bnModNistEccSqr(tc, &r->y, para->montP, opt), ret);
        GOTO_ERR_IF(para->method->bnModNistEccMul(tb, tc, &r->x, para->montP, opt), ret);

        // 3.2
        // x = ta^2 - 2*tb
        GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, ta, para->montP, opt), ret);
        (void)BN_ModSubQuick(&r->x, &r->x, tb, para->p);
        (void)BN_ModSubQuick(&r->x, &r->x, tb, para->p);
        // z = zy
        GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &r->z, &r->y, para->montP, opt), ret);

        // 3.3
        // tc = y^4
        GOTO_ERR_IF(para->method->bnModNistEccSqr(tc, &r->y, para->montP, opt), ret);
        GOTO_ERR_IF(para->method->bnModNistEccSqr(tc, tc, para->montP, opt), ret);
        // m = m - 1, if bit > 0, tw = tw * (y^4)
        tm--;
        if (tm > 0) {
            GOTO_ERR_IF(para->method->bnModNistEccMul(tw, tw, tc, para->montP, opt), ret);
        }
        // 3.4
        // y = 2*ta*(tb - x) - (y^4)
        (void)BN_ModSubQuick(&r->y, tb, &r->x, para->p);
        GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, ta, para->montP, opt), ret);
        (void)BN_ModAddQuick(&r->y, &r->y, &r->y, para->p);
        (void)BN_ModSubQuick(&r->y, &r->y, tc, para->p);
    }
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, halfP, para->montP, opt), ret);
ERR:
    BN_Destroy(halfP);
    BN_OptimizerDestroy(opt); // no need to end opt.
    return ret;
}

// Point addition calculation (Jacobian point a plus Jacobian point b)
// https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#addition-add-1998-cmo
int32_t ECP_NistPointAddMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a, const ECC_Point *b)
{
    if (BN_IsZero(&a->z)) {
        // If point a is an infinity point, r = b
        return ECC_CopyPoint(r, b);
    }
    if (BN_IsZero(&b->z)) {
        // If point b is an infinity point, r = a
        return ECC_CopyPoint(r, a);
    }
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)OptimizerStart(opt);
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *t3;
    BN_BigNum *t5;
    BN_BigNum *t6;
    BN_BigNum *bns[5]; // get 5 BNs
    int32_t ret = OptimizerGetXBn(opt, a->x.room, 5, bns); // get 5 BNs
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    t1 = bns[0]; // 0th bn
    t2 = bns[1]; // 1st bn
    t3 = bns[2]; // 2nd bn
    t5 = bns[3]; // 3rd bn
    t6 = bns[4]; // 4th bn

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &b->z, para->montP, opt), ret); // Z2^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t1, &b->z, para->montP, opt), ret); // Z2^3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t5, t1, &a->x, para->montP, opt), ret); // U1 = X1*Z2^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t6, t2, &a->y, para->montP, opt), ret); // S1 = Y1*Z2^3
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t3, &a->z, para->montP, opt), ret); // T3 = Z1^2

    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &a->z, &b->y, para->montP, opt), ret); // r->y = Y2*Z1
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &a->z, &b->z, para->montP, opt), ret); // r->z = Z2*Z1
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, t3, &r->y, para->montP, opt), ret); // S2 = Y2 * Z1^3
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->x, t3, &b->x, para->montP, opt), ret); // U2 = Z1^2 * X2

    (void)BN_ModSubQuick(t1, &r->x, t5, para->p); // H = U2 - U1
    (void)BN_ModSubQuick(t2, &r->y, t6, para->p); // r = S2 - S1
    if (BN_IsZero(t1) && BN_IsZero(t2)) {
        GOTO_ERR_IF(para->method->pointDouble(para, r, b), ret);
        goto ERR;
    }
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, t1, &r->z, para->montP, opt), ret); // r->z = H * Z2*Z1
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t3, t1, para->montP, opt), ret); // t3 = H^2

    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t1, t3, para->montP, opt), ret); // t1 = H^3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, t3, t5, para->montP, opt), ret); // t3 = H^2 * U1
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, t2, para->montP, opt), ret); // r->x = r ^ 2

    (void)BN_ModSubQuick(&r->x, &r->x, t3, para->p); // r ^ 2 - H^2*U1
    (void)BN_ModSubQuick(&r->x, &r->x, t3, para->p); // r ^ 2 - 2*H^2 * U1
    (void)BN_ModSubQuick(&r->x, &r->x, t1, para->p); // r ^ 2 - 2*H^2*U1 - H^3
    (void)BN_ModSubQuick(t3, t3, &r->x, para->p); // H^2 * U1 - X3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, t2, t3, para->montP, opt), ret); // r * (H^2 * U1 - X3)
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t1, t6, para->montP, opt), ret); // t1 = H^3 * S1
    (void)BN_ModSubQuick(&r->y, t3, t1, para->p); // r * (H^2 * U1 - X3) - H^3 * S1
ERR:
    BN_OptimizerDestroy(opt); // no need to end opt.
    return ret;
}

// cal r = a + b (b->z = 1)
// https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#addition-madd-2004-hmv
int32_t ECP_NistPointAddAffineMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a, const ECC_Point *b)
{
    // Whether a is the point at infinity, kept as a plain flag. The full-width
    // BN_UINT mask required by BN_CopyWithMask() is built at the point of use so
    // that the timing does not depend on whether a is the infinity point.
    bool bnIsZero = BN_IsZero(&a->z);
    uint32_t aIsInfinity = (uint32_t)bnIsZero;
    uint32_t t1IsZero = 0;
    uint32_t t2IsZero = 0;
    uint32_t equal = 0;
    BN_UINT aIsInfinityMask = 0;
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *t3;
    BN_BigNum *t4;
    (void)OptimizerStart(opt);
    BN_BigNum *bns[4]; // get 4 BNs
    int32_t ret = OptimizerGetXBn(opt, a->x.room, 4, bns); // get 4 BNs
    if (ret != CRYPT_SUCCESS) { // get 4 BNs
        goto ERR;
    }
    t1 = bns[0]; // 0th bn
    t2 = bns[1]; // 1st bn
    t3 = bns[2]; // 2nd bn
    t4 = bns[3]; // 3rd bn

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &a->z, para->montP, opt), ret); // T1 = Z1^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t1, &a->z, para->montP, opt), ret); // T2 = Z1^3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t1, &b->x, para->montP, opt), ret); // T1 = X2*T1
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t2, &b->y, para->montP, opt), ret); // T2 = Y2*T2
    (void)BN_ModSubQuick(t1, t1, &a->x, para->p); // T1 = T1-X1
    (void)BN_ModSubQuick(t2, t2, &a->y, para->p); // T2 = T2-Y1

    // t1 == 0 and t2 == 0 means the two finite points are equal: double the point
    // below instead. The opposite-point case (t1 == 0, t2 != 0) is handled by the
    // formulas, which yield the point at infinity (z = a->z * t1 == 0). The
    // bitwise AND keeps both BN_IsZero calls unconditional.
    bnIsZero = BN_IsZero(t1);
    t1IsZero = (uint32_t)0 - (uint32_t)bnIsZero;
    bnIsZero = BN_IsZero(t2);
    t2IsZero = (uint32_t)0 - (uint32_t)bnIsZero;
    equal = t1IsZero & t2IsZero & ~((uint32_t)0 - aIsInfinity);
    if (equal != 0) {
        GOTO_ERR_IF(para->method->pointDouble(para, r, b), ret);
        goto ERR;
    }
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &a->z, t1, para->montP, opt), ret); // Z3 = Z1 * T1

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t3, t1, para->montP, opt), ret); // T3 = T1 ^ 2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, t1, t3, para->montP, opt), ret); // T4 = T3 * T1
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, t3, &a->x, para->montP, opt), ret); // T3 = T3 * X1
    (void)BN_ModAddQuick(t1, t3, t3, para->p); // T1 = 2 * T3
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, t2, para->montP, opt), ret); // X3 = T2 ^ 2
    (void)BN_ModSubQuick(&r->x, &r->x, t1, para->p); // X3 = X3 - T1
    (void)BN_ModSubQuick(&r->x, &r->x, t4, para->p); // X3 = X3 - T4
    (void)BN_ModSubQuick(t3, t3, &r->x, para->p); // T3 = T3 - X3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, t3, t2, para->montP, opt), ret); // T3 = T3 * T2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, t4, &a->y, para->montP, opt), ret); // T4 = T4 * Y1
    (void)BN_ModSubQuick(&r->y, t3, t4, para->p); // Y3 = T3 - T4

    // If a is the point at infinity, r = b. Select b with a full-width BN_UINT
    // mask instead of an early return so that the timing does not depend on a->z.
    aIsInfinityMask = (BN_UINT)0 - (BN_UINT)aIsInfinity;
    (void)BN_CopyWithMask(&r->x, &r->x, &b->x, aIsInfinityMask);
    (void)BN_CopyWithMask(&r->y, &r->y, &b->y, aIsInfinityMask);
    (void)BN_CopyWithMask(&r->z, &r->z, &b->z, aIsInfinityMask);
ERR:
    BN_OptimizerDestroy(opt); // no need to end opt.
    return ret;
}
#endif

#ifdef HITLS_CRYPTO_CURVE_MONT_PRIME
/*
 prime curves point multi-double r = (2^m)*a
 Calculation procedure:
    1. If the point is an infinity point, return the infinity point.
    2. Y = 2*Y, W = Z^4
    3. If m > 0, repeat the following steps:
            A = 3*X^2 + a*W
            B = X*Y^2
            X = A^2 - 2*B
            Z = Z*Y
            m = m - 1
            if m > 0 then W = W*Y^4
            Y = 2*A*(B-X)-Y^4
    4. Return (X, Y/2, Z)
*/
int32_t ECP_PrimePointDoubleMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a)
{
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_MEM_ALLOC_FAIL;
    (void)OptimizerStart(opt);
    BN_BigNum *halfP = ECP_HalfPGet(para->p);
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *t3;
    BN_BigNum *bns[3]; // get 3 BNs
    if (halfP == NULL || (ret = OptimizerGetXBn(opt, a->x.room, 3, bns)) != CRYPT_SUCCESS) { // get 3 BNs
        goto ERR;
    }
    t1 = bns[0]; // 0th bn
    t2 = bns[1]; // 1st bn
    t3 = bns[2]; // 2nd bn

    GOTO_ERR_IF(para->method->bnMontEnc(halfP, para->montP, opt, false), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &a->z, para->montP, opt), ret); // Z1^2
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t2, t1, para->montP, opt), ret); // Z1^4
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t2, para->a, para->montP, opt), ret); // a*Z1^4
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t2, &a->x, para->montP, opt), ret); // X1^2
    (void)BN_ModAddQuick(t3, t2, t2, para->p); // 2*X1^2
    (void)BN_ModAddQuick(t2, t3, t2, para->p); // 3*X1^2
    (void)BN_ModAddQuick(t2, t1, t2, para->p); // t2 = 3*X1^2 + a*Z1^4
    (void)BN_ModAddQuick(&r->y, &a->y, &a->y, para->p);
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &r->y, &a->z, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->y, &r->y, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, &r->y, &a->x, para->montP, opt), ret);

    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->y, &r->y, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, halfP, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, t2, para->montP, opt), ret);
    (void)BN_ModAddQuick(t1, t3, t3, para->p);
    (void)BN_ModSubQuick(&r->x, &r->x, t1, para->p);

    (void)BN_ModSubQuick(t1, t3, &r->x, para->p);
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t1, t2, para->montP, opt), ret);
    (void)BN_ModSubQuick(&r->y, t1, &r->y, para->p);
ERR:
    BN_Destroy(halfP);
    BN_OptimizerDestroy(opt); // no need to end opt.
    return ret;
}

// Point addition calculation (Jacobian point a plus Jacobian point b)
// https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html#addition-add-2007-bl
int32_t ECP_PrimePointAddMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a,
    const ECC_Point *b)
{
    if (BN_IsZero(&a->z)) {
        return ECC_CopyPoint(r, b);
    }
    if (BN_IsZero(&b->z)) {
        return ECC_CopyPoint(r, a);
    }
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)OptimizerStart(opt);
    BN_BigNum *t0;
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *t3;
    BN_BigNum *t4;
    BN_BigNum *t5;
    BN_BigNum *bns[6]; // get 6 BNs
    int32_t ret = OptimizerGetXBn(opt, a->x.room, 6, bns); // get 6 BNs
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    t0 = bns[0]; // 0th bn
    t1 = bns[1]; // 1st bn
    t2 = bns[2]; // 2nd bn
    t3 = bns[3]; // 3rd bn
    t4 = bns[4]; // 4th bn
    t5 = bns[5]; // 5th bn

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t0, &a->z, para->montP, opt), ret); // z1z1 = z1^2
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t5, &b->z, para->montP, opt), ret); // z2z2 = z2^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, &a->x, t5, para->montP, opt), ret); // u1 = x1*z2z2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, &b->x, t0, para->montP, opt), ret); // u2 = x2*z1z1

    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, &b->z, t5, para->montP, opt), ret); // z2 * z2z2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, &a->y, t2, para->montP, opt), ret); // s1 = y1 * z2 * z2z2

    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, &a->z, t0, para->montP, opt), ret); // z1 * z1z1
    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, &b->y, t4, para->montP, opt), ret); // s2 = y2 * z1 * z1z1

    (void)BN_ModAddQuick(t0, t0, t5, para->p); // z1z1 + z2z2
    (void)BN_ModSubQuick(t3, t3, t1, para->p); // h = u2 - u1
    (void)BN_ModSubQuick(t4, t4, t2, para->p); // s2 - s1
    if (BN_IsZero(t3) && BN_IsZero(t4)) {
        GOTO_ERR_IF(para->method->pointDouble(para, r, b), ret);
        goto ERR;
    }
    (void)BN_ModAddQuick(t5, t3, t3, para->p); // 2h
    (void)BN_ModAddQuick(&r->y, t4, t4, para->p); // r = 2(s2 - s1)
    GOTO_ERR_IF(para->method->bnModNistEccSqr(t5, t5, para->montP, opt), ret); // i = (2h)^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, t3, t5, para->montP, opt), ret); // j = h*i

    GOTO_ERR_IF(para->method->bnModNistEccMul(t5, t1, t5, para->montP, opt), ret); // v = u1 * i
    (void)BN_ModAddQuick(t1, t5, t5, para->p); // 2 * v
    (void)BN_ModAddQuick(t1, t1, t4, para->p); // 2 * v + j
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, &r->y, para->montP, opt), ret); // rr ^ 2
    (void)BN_ModSubQuick(&r->x, &r->x, t1, para->p); // r->x = rr ^ 2 - j - z * v

    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t2, t4, para->montP, opt), ret); // s1 * j
    (void)BN_ModAddQuick(t2, t2, t2, para->p); // 2 * s1 * j
    (void)BN_ModSubQuick(t5, t5, &r->x, para->p); // v = v - x3
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, t5, para->montP, opt), ret); // r * (v - x3)
    (void)BN_ModSubQuick(&r->y, &r->y, t2, para->p); // r * (v - x3) - 2 * s1 * j

    (void)BN_ModAddQuick(&r->z, &a->z, &b->z, para->p); // z1 + z2
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->z, &r->z, para->montP, opt), ret); // (z1 + z2) ^ 2
    (void)BN_ModSubQuick(&r->z, &r->z, t0, para->p); // (z1 + z2) ^ 2 - z1z1 - z2z2
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &r->z, t3, para->montP, opt), ret); // r->z * h

ERR:
    BN_OptimizerDestroy(opt); // no need to end opt.
    return ret;
}

// Jacobian coordinate multi-double the point: r = (2^m) * pt
int32_t ECP_PrimePointMultDoubleMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a, uint32_t m)
{
    uint32_t tm = m;
    int32_t ret = CRYPT_MEM_ALLOC_FAIL;
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (opt == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)OptimizerStart(opt);
    BN_BigNum *halfP = ECP_HalfPGet(para->p);
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *ta;
    BN_BigNum *tb;
    BN_BigNum *tw;
    BN_BigNum *bns[5]; // get 5 BNs
    if (halfP == NULL || (ret = OptimizerGetXBn(opt, a->x.room, 5, bns)) != CRYPT_SUCCESS) { // get 5 BNs
        goto ERR;
    }
    t1 = bns[0]; // 0th bn
    t2 = bns[1]; // 1st bn
    ta = bns[2]; // 2nd bn
    tb = bns[3]; // 3rd bn
    tw = bns[4]; // 4th bn

    (void)BN_Copy(&r->x, &a->x);
    (void)BN_ModAddQuick(&r->y, &a->y, &a->y, para->p);
    (void)BN_Copy(&r->z, &a->z);
    GOTO_ERR_IF(para->method->bnMontEnc(halfP, para->montP, opt, false), ret);

    GOTO_ERR_IF(para->method->bnModNistEccSqr(tw, &a->z, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(tw, tw, para->montP, opt), ret); // Z^4

    while (tm > 0) {
        // A = 3*X^2 + a*W
        GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &r->x, para->montP, opt), ret); // X^2
        (void)BN_ModAddQuick(ta, t1, t1, para->p);
        (void)BN_ModAddQuick(ta, ta, t1, para->p); // 3*X^2
        GOTO_ERR_IF(para->method->bnModNistEccMul(t2, para->a, tw, para->montP, opt), ret); // a*W
        (void)BN_ModAddQuick(ta, ta, t2, para->p); // A = 3*X^2 + a*W

        GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &r->y, para->montP, opt), ret); // t1 = Y^2
        GOTO_ERR_IF(para->method->bnModNistEccMul(tb, t1, &r->x, para->montP, opt), ret); // B = X*Y^2

        GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, t1, para->montP, opt), ret); // t1 = Y^4

        GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, ta, para->montP, opt), ret); // A^2
        (void)BN_ModAddQuick(t2, tb, tb, para->p); // 2*B
        (void)BN_ModSubQuick(&r->x, &r->x, t2, para->p); // X = A^2 - 2*B

        GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &r->z, &r->y, para->montP, opt), ret);

        // m = m - 1
        tm--;
        if (tm > 0) {
            GOTO_ERR_IF(para->method->bnModNistEccMul(tw, tw, t1, para->montP, opt), ret);
        }
        (void)BN_ModSubQuick(&r->y, tb, &r->x, para->p);
        GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, ta, para->montP, opt), ret);
        (void)BN_ModAddQuick(&r->y, &r->y, &r->y, para->p);
        (void)BN_ModSubQuick(&r->y, &r->y, t1, para->p);
    }
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &r->y, halfP, para->montP, opt), ret);
ERR:
    BN_Destroy(halfP);
    BN_OptimizerDestroy(opt);
    return ret;
}

/*
 prime curve point addition r = a + b, , depending on the method->pointDouble point operation.
 Calculation formula:
    X3 = (Y2*Z1^3-Y1)^2 - (X2*Z1^2-X1)^2 * (X1+X2*Z1^2)
    Y3 = (Y2*Z1^3-Y1) * (X1*(X2*Z1^2-X1)^2-X3) - Y1 * (X2*Z1^2-X1)^3
    Z3 = (X2*Z1^2-X1) * Z1
*/
int32_t ECP_PrimePointAddAffineMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *a, const ECC_Point *b)
{
    if (BN_IsZero(&a->z)) { // if point a is an infinity point, r = b,
        return ECC_CopyPoint(r, b);
    }
    BN_Optimizer *op = BN_OptimizerCreate();
    if (op == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)OptimizerStart(op);
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *t3;
    BN_BigNum *t4;
    BN_BigNum *bns[4]; // get 4 BNs
    int32_t ret = OptimizerGetXBn(op, a->x.room, 4, bns); // get 4 BNs
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    t1 = bns[0]; // 0th bn
    t2 = bns[1]; // 1st bn
    t3 = bns[2]; // 2nd bn
    t4 = bns[3]; // 3rd bn

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t1, &a->z, para->montP, op), ret); // Z1^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t1, &a->z, para->montP, op), ret); // Z1^3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t1, t1, &b->x, para->montP, op), ret); // X2*Z1^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t2, t2, &b->y, para->montP, op), ret); // Y2*Z1^3
    (void)BN_ModSubQuick(t1, t1, &a->x, para->p); // X2*Z1^2 - X1
    (void)BN_ModSubQuick(t2, t2, &a->y, para->p); // Y2*Z1^3 - Y1

    if (BN_IsZero(t1)) {
        if (BN_IsZero(t2)) {
            // If two points are equal, use double for calculation.
            GOTO_ERR_IF(para->method->pointDouble(para, r, b), ret);
        } else {
            // Obtain the infinite point.
            (void)BN_SetLimb(&r->z, 0);
        }
        goto ERR;
    }
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->z, &a->z, t1, para->montP, op), ret); // Z3 = (X2*Z1^2 - X1)*Z1

    GOTO_ERR_IF(para->method->bnModNistEccSqr(t3, t1, para->montP, op), ret); // (X2*Z1^2 - X1)^2
    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, t1, t3, para->montP, op), ret); // (X2*Z1^2 - X1)^3
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, t3, &a->x, para->montP, op), ret); // X1*(X2*Z1^2 - X1)^2
    (void)BN_ModAddQuick(t1, t3, t3, para->p); // 2*X1*(X2*Z1^2 - X1)^2
    GOTO_ERR_IF(para->method->bnModNistEccSqr(&r->x, t2, para->montP, op), ret); // (Y2*Z1^3 - Y1)^2
    (void)BN_ModSubQuick(&r->x, &r->x, t1, para->p); // (Y2*Z1^3-Y1)^2 - 2*X1*(X2*Z1^2-X1)^2
    (void)BN_ModSubQuick(&r->x, &r->x, t4, para->p); // X3
    (void)BN_ModSubQuick(t3, t3, &r->x, para->p); // X1*(X2*Z1^2-X1)^2 - X3
    // (Y2*Z1^3-Y1)*(X1*(X2*Z1^2-X1)^2-X3)
    GOTO_ERR_IF(para->method->bnModNistEccMul(t3, t3, t2, para->montP, op), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(t4, t4, &a->y, para->montP, op), ret); // Y1*(X2*Z1^2 - X1)^3
    (void)BN_ModSubQuick(&r->y, t3, t4, para->p); // Y3
ERR:
    BN_OptimizerDestroy(op);
    return ret;
}
#endif

int32_t ECP_Point2AffineMont(const ECC_Para *para, ECC_Point *r, const ECC_Point *pt)
{
    uint32_t bits = BN_Bits(para->p);
    BN_BigNum *inv = BN_Create(bits);
    BN_BigNum *zz = BN_Create(bits);
    BN_Optimizer *opt = BN_OptimizerCreate();
    ECC_Point *base = ECC_DupPoint(pt);
    int32_t ret;
    if (inv == NULL || zz == NULL || opt == NULL || base == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }
    GOTO_ERR_IF(BN_ModInv(inv, &base->z, para->p, opt), ret);
    GOTO_ERR_IF(para->method->bnMontEnc(&base->x, para->montP, opt, false), ret);
    GOTO_ERR_IF(para->method->bnMontEnc(&base->y, para->montP, opt, false), ret);
    GOTO_ERR_IF(para->method->bnMontEnc(inv, para->montP, opt, false), ret);
    GOTO_ERR_IF(para->method->bnModNistEccSqr(zz, inv, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->x, &base->x, zz, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(zz, zz, inv, para->montP, opt), ret);
    GOTO_ERR_IF(para->method->bnModNistEccMul(&r->y, &base->y, zz, para->montP, opt), ret);
    (void)BN_SetLimb(&r->z, 1);
    para->method->bnMontDec(&r->x, para->montP);
    para->method->bnMontDec(&r->y, para->montP);
ERR:
    BN_Destroy(zz);
    BN_Destroy(inv);
    ECC_FreePoint(base);
    BN_OptimizerDestroy(opt);
    return ret;
}

/*
 * Izu-Takagi differential addition, followed by doubling; x = X/Z.
 * https://hyperelliptic.org/EFD/g1p/auto-shortw-xz.html#diffadd-mdadd-2002-it-4
 * https://hyperelliptic.org/EFD/g1p/auto-shortw-xz.html#doubling-dbl-2002-bj-3
 * Input: affine p, x(r1-r0) = p->x. Output: (r0, r1) = (2*r0, r0+r1).
 */
static int32_t MontLadderDoubleAndAdd(ECC_Para *para, ECC_Point *r0, ECC_Point *r1, ECC_Point *p, BN_Optimizer *opt)
{
    (void)OptimizerStart(opt);
    BN_BigNum *bns[4];
    int32_t ret = OptimizerGetXBn(opt, p->x.room, 4, bns);
    if (ret != CRYPT_SUCCESS) {
        OptimizerEnd(opt);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    BN_BigNum *t0 = bns[0];
    BN_BigNum *t1 = bns[1];
    BN_BigNum *t2 = bns[2];
    BN_BigNum *t3 = bns[3];

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t0, &r0->x, &r1->x, para->montP, opt), ret); // T1 = X0*X1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t1, &r0->z, &r1->z, para->montP, opt), ret); // T2 = Z0*Z1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, &r0->x, &r1->z, para->montP, opt), ret); // T3 = X0*Z1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t3, &r0->z, &r1->x, para->montP, opt), ret); // T4 = Z0*X1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->x, para->a, t1, para->montP, opt), ret); // X1 = a*T2
    GOTO_ERR_IF_EX(BN_ModAddQuick(&r1->x, t0, &r1->x, para->p), ret); // X1 = T1 + X1
    GOTO_ERR_IF_EX(BN_ModAddQuick(t0, t2, t3, para->p), ret); // T1 = T3 + T4
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->x, &r1->x, t0, para->montP, opt), ret); // X1 = X1*T1
    GOTO_ERR_IF_EX(BN_ModAddQuick(&r1->x, &r1->x, &r1->x, para->p), ret); // X1 = X1 + X1
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(t0, t1, para->montP, opt), ret); // T1 = T2^2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t0, t0, para->b, para->montP, opt), ret); // T1 = b*T1
    GOTO_ERR_IF_EX(BN_ModAddQuick(t0, t0, t0, para->p), ret); // T1 = T1 + T1
    GOTO_ERR_IF_EX(BN_ModAddQuick(t0, t0, t0, para->p), ret); // T1 = T1 + T1
    GOTO_ERR_IF_EX(BN_ModAddQuick(&r1->x, &r1->x, t0, para->p), ret); // X1 = X1 + T1
    GOTO_ERR_IF_EX(BN_ModSubQuick(t2, t2, t3, para->p), ret); // T3 = T3 - T4
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(&r1->z, t2, para->montP, opt), ret); // Z1' = T3^2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, &p->x, &r1->z, para->montP, opt), ret); // T3 = x*Z1'
    GOTO_ERR_IF_EX(BN_ModSubQuick(&r1->x, &r1->x, t2, para->p), ret); // X1' = X1 - T3

    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(t0, &r0->x, para->montP, opt), ret); // T1 = X0^2
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(t1, &r0->z, para->montP, opt), ret); // T2 = Z0^2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, &r0->x, &r0->z, para->montP, opt), ret); // T3 = X0*Z0
    GOTO_ERR_IF_EX(BN_ModAddQuick(t2, t2, t2, para->p), ret); // T3 = T3 + T3
    GOTO_ERR_IF_EX(BN_ModAddQuick(t2, t2, t2, para->p), ret); // T3 = T3 + T3
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t3, para->a, t1, para->montP, opt), ret); // T4 = a*T2
    GOTO_ERR_IF_EX(BN_ModSubQuick(&r0->x, t0, t3, para->p), ret); // X0 = T1 - T4
    GOTO_ERR_IF_EX(BN_ModAddQuick(&r0->z, t0, t3, para->p), ret); // Z0 = T1 + T4
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r0->z, t2, &r0->z, para->montP, opt), ret); // Z0 = T3*Z0
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t3, t2, t1, para->montP, opt), ret); // T4 = T3*T2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t3, t3, para->b, para->montP, opt), ret); // T4 = b*T4
    GOTO_ERR_IF_EX(BN_ModAddQuick(t3, t3, t3, para->p), ret); // T4 = T4 + T4
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(&r0->x, &r0->x, para->montP, opt), ret); // X0 = X0^2
    GOTO_ERR_IF_EX(BN_ModSubQuick(&r0->x, &r0->x, t3, para->p), ret); // X0' = X0 - T4
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(t3, t1, para->montP, opt), ret); // T4 = T2^2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t3, t3, para->b, para->montP, opt), ret); // T4 = b*T4
    GOTO_ERR_IF_EX(BN_ModAddQuick(t3, t3, t3, para->p), ret); // T4 = T4 + T4
    GOTO_ERR_IF_EX(BN_ModAddQuick(t3, t3, t3, para->p), ret); // T4 = T4 + T4
    GOTO_ERR_IF_EX(BN_ModAddQuick(&r0->z, &r0->z, t3, para->p), ret); // Z0' = Z0 + T4
ERR:
    OptimizerEnd(opt);
    return ret;
}

// All-ones BN_UINT mask when the first words limbs of a are all zero; no branch on the data.
static BN_UINT EcpBnZeroMaskCt(const BN_BigNum *a, uint32_t words)
{
    BN_UINT orAll = 0;
    for (uint32_t i = 0; i < words; i++) {
        orAll |= a->data[i];
    }
    return BN_IsZeroUintConsttime(orAll);
}

// r = mask ? b : a, constant-time point select (mask is all ones or all zeros).
static int32_t ECP_PointCopyWithMask(ECC_Point *r, const ECC_Point *a, const ECC_Point *b, BN_UINT mask)
{
    int32_t ret;
    GOTO_ERR_IF_EX(BN_CopyWithMask(&r->x, &a->x, &b->x, mask), ret);
    GOTO_ERR_IF_EX(BN_CopyWithMask(&r->y, &a->y, &b->y, mask), ret);
    GOTO_ERR_IF_EX(BN_CopyWithMask(&r->z, &a->z, &b->z, mask), ret);
ERR:
    return ret;
}

// r = a ^ (p - 2) mod p in Montgomery form; r = 0 when a = 0. r and a must not alias.
// The exponent is public curve data; the secret base runs the constant-time Montgomery kernels.
static int32_t EcpMontInvFermatCt(ECC_Para *para, BN_BigNum *r, const BN_BigNum *a, BN_Optimizer *opt)
{
    int32_t ret;
    uint32_t words = BITS_TO_BN_UNIT(BN_Bits(para->p));
    BN_BigNum *exp = OptimizerGetBn(opt, words);
    if (exp == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_BN_OPTIMIZER_GET_FAIL);
        return CRYPT_BN_OPTIMIZER_GET_FAIL;
    }
    GOTO_ERR_IF_EX(BN_SubLimb(exp, para->p, 2), ret); // exp = p - 2
    // Fixed-width copy: the Montgomery-form buffers are zero-padded, so words limbs are exact.
    for (uint32_t i = 0; i < words; i++) {
        r->data[i] = a->data[i];
    }
    r->size = a->size;
    (void)BN_SetFlag(r, CRYPT_BN_FLAG_CONSTTIME);
    // Square-and-multiply below the highest bit of p - 2; the exponent bits are public.
    for (int32_t i = (int32_t)BN_Bits(exp) - 2; i >= 0; i--) {
        GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(r, r, para->montP, opt), ret);
        if (BN_GetBit(exp, (uint32_t)i) != 0) {
            GOTO_ERR_IF_EX(para->method->bnModNistEccMul(r, r, a, para->montP, opt), ret);
        }
    }
    return CRYPT_SUCCESS;
ERR:
    return ret;
}

/*
 * ref <Weierstraß Elliptic Curves and side-Channel Attacks> formula 8.
 * The exceptional results (z1 = 0 gives infinity, z2 = 0 gives -p) are selected
 * by masks so that no branch depends on the secret state.
 */
static int32_t MontLadderRecoverAffine(ECC_Para *para, ECC_Point *r1, ECC_Point *r2, ECC_Point *p,
    BN_UINT infinityMask, BN_Optimizer *opt)
{
    int32_t ret;
    BN_BigNum *t0;
    BN_BigNum *t1;
    BN_BigNum *t2;
    BN_BigNum *one;
    ECC_Point *negP = NULL;
    ECC_Point *inf = NULL;
    uint32_t words = p->x.room;
    // Check the ladder state before the formula changes the registers.
    infinityMask |= EcpBnZeroMaskCt(&r1->z, words);
    BN_UINT z2Zero = EcpBnZeroMaskCt(&r2->z, words);
    ret = OptimizerStart(opt);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    BN_BigNum *bns[4]; // get 4 BNs
    if (OptimizerGetXBn(opt, p->x.room, 4, bns) != CRYPT_SUCCESS) { // get 4 BNs
        OptimizerEnd(opt);
        BSL_ERR_PUSH_ERROR(CRYPT_BN_OPTIMIZER_GET_FAIL);
        return CRYPT_BN_OPTIMIZER_GET_FAIL;  // Other bn do not need to be released. They are managed by the opt.
    }
    t0 = bns[0]; // 0th bn
    t1 = bns[1]; // 1st bn
    t2 = bns[2]; // 2nd bn
    one = bns[3]; // 3rd bn, the plain value 1 for the constant-time decode
    negP = ECC_NewPoint(para);
    inf = ECC_NewPoint(para);
    if (negP == NULL || inf == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }
    // -p = (p->x, modulus - p->y) in Montgomery form and the infinity point are public.
    GOTO_ERR_IF_EX(BN_Copy(&negP->x, &p->x), ret);
    GOTO_ERR_IF_EX(BN_Sub(&negP->y, para->p, &p->y), ret);
    GOTO_ERR_IF_EX(BN_SetLimb(&negP->z, 1), ret);
    GOTO_ERR_IF_EX(BN_SetLimb(one, 1), ret);

    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(t0, &r1->z, para->montP, opt), ret); // t0 = z1 ^ 2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t0, t0, &r2->z, para->montP, opt), ret); // t0 = z2 * z1^2

    GOTO_ERR_IF_EX(BN_ModAddQuick(t1, para->b, para->b, para->p), ret); // 2b
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t1, t0, t1, para->montP, opt), ret); // t1 = 2b*z2*z1^2

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, para->a, &r1->z, para->montP, opt), ret); // t2 = a*z1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r2->y, &p->x, &r1->x, para->montP, opt), ret); // r2->y = x*x1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->y, &p->x, &r1->z, para->montP, opt), ret); // t4 = x*z1
    GOTO_ERR_IF_EX(BN_ModAddQuick(t2, t2, &r2->y, para->p), ret); // a*z1 + x*x1
    GOTO_ERR_IF_EX(BN_ModAddQuick(&r1->y, &r1->y, &r1->x, para->p), ret); // x*z1 + x1
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, t2, &r2->z, para->montP, opt), ret); // (a*z1 + x*x1) * z2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, t2, &r1->y, para->montP, opt), ret); // t2=(a*z1+x*x1)*z2*(x*z1+x1)

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r2->y, &p->x, &r1->z, para->montP, opt), ret); // x * z1
    GOTO_ERR_IF_EX(BN_ModSubQuick(&r2->y, &r2->y, &r1->x, para->p), ret); // x * z1 - x1
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(&r2->y, &r2->y, para->montP, opt), ret); // (x * z1 - x1) ^ 2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r2->y, &r2->y, &r2->x, para->montP, opt), ret); // x2*(x*z1-x1)^2
    GOTO_ERR_IF_EX(BN_ModAddQuick(t1, t1, t2, para->p), ret); // 2b*z2*z1^2 + t2
    GOTO_ERR_IF_EX(BN_ModSubQuick(t1, t1, &r2->y, para->p), ret); // 2b*z2*z1^2 + t2 - r2->y
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t1, t1, &r1->z, para->montP, opt), ret); // (...) * z1

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, t0, &p->y, para->montP, opt), ret); // t2 = z2 * z1^2 * y
    GOTO_ERR_IF_EX(BN_ModAddQuick(t2, t2, t2, para->p), ret); // 2 * y * z2 * z1^2

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t0, &r1->x, t2, para->montP, opt), ret); // x * (2 * y * z2 * z1^2)
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t2, t2, &r1->z, para->montP, opt), ret); // (2 * y * z2 * z1^2) * z1

    // r2->y is dead after the y formula above; reuse it as the inverse output.
    // Inverse by Fermat's little theorem; constant time and 0 when t2 = 0.
    GOTO_ERR_IF_EX(EcpMontInvFermatCt(para, &r2->y, t2, opt), ret);

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->x, t0, &r2->y, para->montP, opt), ret); // x1 / z1
    // (2b*z2*z1^2 - t2 - t3) * ((2 * y * z2 * z1^2)
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->y, t1, &r2->y, para->montP, opt), ret);
    // z2 = 0 means the result is -p; select it while still in Montgomery form.
    GOTO_ERR_IF_EX(ECP_PointCopyWithMask(r1, r1, negP, z2Zero), ret);
    // Decode from Montgomery form by multiplying with the plain value 1.
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->x, &r1->x, one, para->montP, opt), ret);
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r1->y, &r1->y, one, para->montP, opt), ret);
    // z = 1 (affine) written at fixed width: BN_SetLimb would cleanse by the secret size.
    r1->z.data[0] = 1;
    for (uint32_t i = 1; i < words; i++) {
        r1->z.data[i] = 0;
    }
    r1->z.size = 1;
    r1->z.sign = false;
    GOTO_ERR_IF_EX(ECP_PointCopyWithMask(r1, r1, inf, infinityMask), ret);
ERR:
    ECC_FreePoint(inf);
    ECC_FreePoint(negP);
    OptimizerEnd(opt);
    return ret;
}

/*
 * XZ coordinates for short Weierstrass curves
 * 2M + 5S + 1*b2 + 1*a + 1*b4
 * https://hyperelliptic.org/EFD/g1p/auto-shortw-xz.html#doubling-dbl-2002-bj-3
 * p->z = 1, the above formula can reduce the calculation amount.
 * MontLadderDouble return:
 *    r = 2 * p
*/
static int32_t MontLadderDouble(const ECC_Para *para, ECC_Point *r, ECC_Point *p, BN_Optimizer *opt)
{
    int32_t ret;
    (void)OptimizerStart(opt);
    BN_BigNum *t0 = OptimizerGetBn(opt, p->x.room);
    if (t0 == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(t0, &p->x, para->montP, opt), ret); // x^2
    (void)BN_ModAddQuick(&r->y, &p->x, &p->x, para->p); // 2 * x
    (void)BN_ModAddQuick(&r->y, &r->y, &r->y, para->p); // ry = 4 * x * z = 4 * x (z = 1)

    (void)BN_ModSubQuick(&r->x, t0, para->a, para->p); // t0 - a
    (void)BN_ModAddQuick(&r->z, t0, para->a, para->p); // t0 + a

    GOTO_ERR_IF_EX(para->method->bnModNistEccSqr(&r->x, &r->x, para->montP, opt), ret); // (t0 - a)^2
    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(t0, para->b, &r->y, para->montP, opt), ret); // b * ry
    (void)BN_ModSubQuick(&r->x, &r->x, t0, para->p); // (t0 - a)^2 - b * ry
    (void)BN_ModSubQuick(&r->x, &r->x, t0, para->p); // (t0 - a)^2 - 2 * b * ry

    GOTO_ERR_IF_EX(para->method->bnModNistEccMul(&r->z, &r->y, &r->z, para->montP, opt), ret); // ry * (t0 + a)
    (void)BN_ModAddQuick(t0, para->b, para->b, para->p); // 2 * b
    (void)BN_ModAddQuick(t0, t0, t0, para->p); // 4 * b
    (void)BN_ModAddQuick(&r->z, &r->z, t0, para->p); // ry * (t0 + a) + 4 * b

ERR:
    OptimizerEnd(opt);
    return ret;
}

static int32_t ECP_PointSwapWithMask(ECC_Point *a, ECC_Point *b, BN_UINT mask)
{
    int32_t ret;
    GOTO_ERR_IF_EX(BN_SwapWithMask(&a->x, &b->x, mask), ret);
    GOTO_ERR_IF_EX(BN_SwapWithMask(&a->y, &b->y, mask), ret);
    GOTO_ERR_IF_EX(BN_SwapWithMask(&a->z, &b->z, mask), ret);
ERR:
    return ret;
}

static int32_t MontLadderReadScalar(const BN_BigNum *k, BN_UINT *scalar, uint32_t bits)
{
    /* Declared before the first goto so no jump skips an initialization. */
    uint32_t words = BITS_TO_BN_UNIT(bits);
    uint32_t topBit = (bits - 1) % BN_UINT_BITS;
    BN_UINT excess;
    int32_t ret;
    // Only whether the scalar fits in the public order width is disclosed.
    RETURN_RET_IF(Uint32ConstTimeGt(k->size, words) != 0, CRYPT_ECC_POINT_MUL_ERR_K_LEN);
    GOTO_ERR_IF_EX(BN_Bn2ArrayConstTime(k, scalar, words), ret);
    excess = (scalar[words - 1] >> topBit) >> 1;
    RETURN_RET_IF(BN_IsZeroUintConsttime(excess) == 0, CRYPT_ECC_POINT_MUL_ERR_K_LEN);
ERR:
    return ret;
}

static void MontLadderSetConstTime(ECC_Point *p)
{
    (void)BN_SetFlag(&p->x, CRYPT_BN_FLAG_CONSTTIME);
    (void)BN_SetFlag(&p->y, CRYPT_BN_FLAG_CONSTTIME);
    (void)BN_SetFlag(&p->z, CRYPT_BN_FLAG_CONSTTIME);
}

/* ref <Weierstraß Elliptic Curves and side-Channel Attacks> */
int32_t ECP_PointMulMont(ECC_Para *para, ECC_Point *r, const BN_BigNum *k, const ECC_Point *pt)
{
    int32_t ret;
    uint32_t bits = BN_Bits(para->n);
    RETURN_RET_IF(bits == 0 || bits > ECC_MAX_BIT_LEN, CRYPT_ECC_POINT_MUL_ERR_K_LEN);
    BN_UINT scalar[BITS_TO_BN_UNIT(ECC_MAX_BIT_LEN)] ALIGN64;
    BN_UINT activeMask = 0;
    BN_UINT pendingMask = 0;
    ECC_Point *base = (pt == NULL) ? ECC_GetGFromPara(para) : ECC_NewPoint(para);
    ECC_Point *next = ECC_NewPoint(para);
    ECC_Point *twice = ECC_NewPoint(para);
    BN_Optimizer *opt = BN_OptimizerCreate();
    if (base == NULL || next == NULL || twice == NULL || opt == NULL) {
        ret = CRYPT_MEM_ALLOC_FAIL;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }
    GOTO_ERR_IF_EX(MontLadderReadScalar(k, scalar, bits), ret);

    // Copy the input into a point with the same coordinate capacity as the ladder registers.
    if (pt != NULL) {
        GOTO_ERR_IF_EX(ECC_CopyPoint(base, pt), ret);
        if (!BN_IsOne(&base->z)) {
            GOTO_ERR_IF_EX(ECP_Point2Affine(para, base, base), ret);
        }
    }
    GOTO_ERR_IF_EX(ECC_PointToMont(para, base, opt), ret);
    GOTO_ERR_IF_EX(MontLadderDouble(para, twice, base, opt), ret);

    MontLadderSetConstTime(r);
    MontLadderSetConstTime(next);
    // Copy the full width to clear any stale limbs in the output.
    GOTO_ERR_IF_EX(ECP_PointCopyWithMask(r, r, base, BN_MASK), ret);
    GOTO_ERR_IF_EX(ECP_PointCopyWithMask(next, next, twice, BN_MASK), ret);

    // Process the public order width and keep (P, 2P) through the first set bit.
    for (uint32_t i = bits; i > 0; i--) {
        uint32_t idx = i - 1;
        BN_UINT bit = (scalar[idx / BN_UINT_BITS] >> (idx % BN_UINT_BITS)) & 1;
        BN_UINT mask = (BN_UINT)0 - bit;
        // Merge the swap back of the previous round with the swap of this round.
        GOTO_ERR_IF_EX(ECP_PointSwapWithMask(r, next, pendingMask ^ mask), ret);
        GOTO_ERR_IF_EX(MontLadderDoubleAndAdd(para, r, next, base, opt), ret);
        GOTO_ERR_IF_EX(ECP_PointCopyWithMask(r, r, base, ~activeMask), ret);
        GOTO_ERR_IF_EX(ECP_PointCopyWithMask(next, next, twice, ~activeMask), ret);
        pendingMask = mask & activeMask;
        activeMask |= mask;
    }
    GOTO_ERR_IF_EX(ECP_PointSwapWithMask(r, next, pendingMask), ret);
    // No set bit means the result is infinity.
    GOTO_ERR_IF_EX(MontLadderRecoverAffine(para, r, next, base, ~activeMask, opt), ret);
ERR:
    BSL_SAL_CleanseData(scalar, sizeof(scalar));
    BN_OptimizerDestroy(opt);
    ECC_FreePoint(twice);
    ECC_FreePoint(next);
    ECC_FreePoint(base);
    return ret;
}

#endif /* HITLS_CRYPTO_ECC */
