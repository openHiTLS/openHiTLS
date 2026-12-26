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
#ifdef HITLS_CRYPTO_MILENAGE

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "bsl_sal.h"
#include "bsl_bytes.h"
#include "bsl_err_internal.h"
#include "crypt_errno.h"
#include "crypt_utils.h"
#include "crypt_eal_milenage.h"
#include "milenage_local.h"
#ifdef HITLS_CRYPTO_MILENAGE_ARMV8
#include "crypt_arm.h"
#endif

/*
 * MILENAGE, 3GPP TS 35.206 clause 4.1, with the AES-128 kernel E_K on 128-bit blocks:
 *     OPc  = OP ^ E_K(OP)
 *     TEMP = E_K(RAND ^ OPc)
 *     IN1  = SQN || AMF || SQN || AMF
 *     OUT1 = E_K(TEMP ^ rot(IN1 ^ OPc, r1) ^ c1) ^ OPc
 *     OUTi = E_K(rot(TEMP ^ OPc, ri) ^ ci) ^ OPc,    i = 2..5
 *     f1 = OUT1[0..63], f1* = OUT1[64..127], f5 = OUT2[0..47], f2 = OUT2[64..127], f3 = OUT3, f4 = OUT4,
 *     f5* = OUT5[0..47]
 *
 * MILENAGE-256, 3GPP TS 35.235 clause 8, with the Rijndael-256-256 kernel E_K on 256-bit blocks, a 128-bit K being
 * extended with zero bytes. The functions f1*, f1, f2, f3, f4, f5, f5*, f5** have the indices i = 0..7:
 *     OPc  = OP ^ E_K(E_K(OP) ^ V),    V = (1 for a 256-bit K, else 0) || ALGONAME || 0 .. 0
 *     TEMP = E_K(RAND ^ OPc) ^ OPc,    RAND extended with zero bytes
 *     INi  = INS || SIZE || DATA || ci, INS and SIZE being one byte each that encode i and the lengths of K, RAND,
 *            SQN, MAC-S and the output; DATA is AMF || SQN for f1 and f1*, zero for the others, and for f5** the
 *            first 30 bytes of MAC-S are XORed onto the block behind SIZE
 *     OUTi = E_K(TEMP ^ INi) ^ OPc, and the output of the function is the beginning of OUTi
 *
 * Side channels: K, OP, OPc and every intermediate value are only processed by the constant-time kernel, by XOR
 * and by rotations and copies whose amounts, lengths and addresses are public. Intermediate values are wiped
 * before the functions return, and MAC-A and MAC-S are compared in constant time. With the ARMv8 assembly,
 * PSTATE.DIT is set while secret data is processed if the detected CPU capabilities include FEAT_DIT.
 */

#define MILENAGE_MAX_BLOCK  MILENAGE_R256_BLOCK_SIZE
#define MILENAGE_MAX_CONST  8
#define MILENAGE_WORD_BYTES 8
#define MILENAGE_WORD_BITS  64

/* The functions, numbered like the f-index of MILENAGE-256. */
#define MILENAGE_F1S      0u
#define MILENAGE_F1       1u
#define MILENAGE_F2       2u
#define MILENAGE_F3       3u
#define MILENAGE_F4       4u
#define MILENAGE_F5       5u
#define MILENAGE_F5S      6u
#define MILENAGE_F5SS     7u
#define MILENAGE_FUNC_NUM 8u
#define MILENAGE_SEL(f)   (1u << (f))

#define MILENAGE_128_WORDS     (MILENAGE_AES128_BLOCK_SIZE / MILENAGE_WORD_BYTES)
#define MILENAGE_128_CONST_NUM 5
#define MILENAGE_128_OUT1      0x01u
#define MILENAGE_128_OUT2      0x02u
#define MILENAGE_128_OUT3      0x04u
#define MILENAGE_128_OUT4      0x08u
#define MILENAGE_128_OUT5      0x10u
#define MILENAGE_128_HALF      8 /* f1* and f2 are the second half of their block. */

#define MILENAGE_256_CONST_NUM   8
#define MILENAGE_256_IN_SIZE     1
#define MILENAGE_256_IN_DATA     2
#define MILENAGE_256_IN_SQN      (MILENAGE_256_IN_DATA + CRYPT_MILENAGE_AMF_LEN)
#define MILENAGE_256_IN_CONST    16
#define MILENAGE_256_IN_MACS_MAX (MILENAGE_R256_BLOCK_SIZE - MILENAGE_256_IN_DATA)

enum {
    MILENAGE_LEN_RAND,
    MILENAGE_LEN_SQN,
    MILENAGE_LEN_MAC,
    MILENAGE_LEN_RES,
    MILENAGE_LEN_CK,
    MILENAGE_LEN_IK,
    MILENAGE_LEN_AK,
    MILENAGE_LEN_NUM,
};

/* Smallest and largest permitted length of every value, indexed by CRYPT_MILENAGE_AlgId. */
static const uint8_t MILENAGE_LEN_RANGE[][MILENAGE_LEN_NUM][2] = {
    {
        {CRYPT_MILENAGE_128_RAND_LEN, CRYPT_MILENAGE_128_RAND_LEN},
        {CRYPT_MILENAGE_128_SQN_LEN, CRYPT_MILENAGE_128_SQN_LEN},
        {CRYPT_MILENAGE_128_MAC_LEN, CRYPT_MILENAGE_128_MAC_LEN},
        {CRYPT_MILENAGE_128_RES_LEN, CRYPT_MILENAGE_128_RES_LEN},
        {CRYPT_MILENAGE_128_CK_LEN, CRYPT_MILENAGE_128_CK_LEN},
        {CRYPT_MILENAGE_128_IK_LEN, CRYPT_MILENAGE_128_IK_LEN},
        {CRYPT_MILENAGE_128_AK_LEN, CRYPT_MILENAGE_128_AK_LEN},
    },
    {
        {CRYPT_MILENAGE_256_MIN_RAND_LEN, CRYPT_MILENAGE_256_MAX_RAND_LEN},
        {CRYPT_MILENAGE_256_MIN_SQN_LEN, CRYPT_MILENAGE_256_MAX_SQN_LEN},
        {CRYPT_MILENAGE_256_MIN_MAC_LEN, CRYPT_MILENAGE_256_MAX_MAC_LEN},
        {CRYPT_MILENAGE_256_MIN_RES_LEN, CRYPT_MILENAGE_256_MAX_RES_LEN},
        {CRYPT_MILENAGE_256_MIN_CK_LEN, CRYPT_MILENAGE_256_MAX_CK_LEN},
        {CRYPT_MILENAGE_256_MIN_IK_LEN, CRYPT_MILENAGE_256_MAX_IK_LEN},
        {CRYPT_MILENAGE_256_MIN_AK_LEN, CRYPT_MILENAGE_256_MAX_AK_LEN},
    },
};

struct CRYPT_EAL_MilenageCtx {
    MILENAGE_RoundKey rk;
    uint8_t opc[MILENAGE_MAX_BLOCK];
    uint8_t c[MILENAGE_MAX_CONST][CRYPT_MILENAGE_CONST_LEN]; /* MILENAGE: c1..c5, MILENAGE-256: c0..c7 */
    uint8_t r[MILENAGE_128_CONST_NUM]; /* MILENAGE: r1..r5 in bits */
    uint8_t algoName[CRYPT_MILENAGE_256_MAX_ALGONAME_LEN];
    uint32_t algoNameLen;
    CRYPT_MILENAGE_AlgId id;
    CRYPT_MILENAGE_AutsAkFunc autsAkFunc;
    uint32_t blockLen;
    uint32_t keyLen;
    bool hasKey;
    bool hwKernel; /* The round keys have the layout of the ARMv8 Crypto Extension kernel. */
    bool constDup; /* MILENAGE: two of the pairs (ci, ri) are identical. */
};

/* Inputs of the functions besides RAND, and the lengths of their outputs. */
typedef struct {
    const uint8_t *sqn; /* f1, f1* */
    const uint8_t *amf; /* f1, f1* */
    const uint8_t *macS; /* f5** */
    uint32_t sqnLen;
    uint32_t macSLen;
    uint32_t rndLen;
    uint32_t len[MILENAGE_FUNC_NUM];
} MilenageArgs;

/* Last byte of c1..c5 of MILENAGE and of c0..c7 of MILENAGE-256; the other bytes are zero. */
static const uint8_t MILENAGE_DEFAULT_C[MILENAGE_MAX_CONST] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};
static const uint8_t MILENAGE_DEFAULT_R[MILENAGE_128_CONST_NUM] = {64, 0, 32, 64, 96};
static const uint8_t MILENAGE_DEFAULT_ALGONAME[] = {'M', 'I', 'L', 'E', 'N', 'A', 'G', 'E', '2', '.', '0'};
static const uint8_t MILENAGE_RESYNC_AMF[CRYPT_MILENAGE_AMF_LEN] = {0};

static void MilenageKernelSetKey(CRYPT_EAL_MilenageCtx *ctx, const uint8_t *key)
{
#ifdef HITLS_CRYPTO_MILENAGE_ARMV8
    ctx->hwKernel = (g_cryptArmCpuInfo & CRYPT_ARM_AES) != 0;
    if (ctx->hwKernel) {
        if (ctx->id == CRYPT_MILENAGE_256) {
            MILENAGE_R256SetKeyArmv8(ctx->rk.bytes, key);
        } else {
            MILENAGE_Aes128SetKeyArmv8(ctx->rk.bytes, key);
        }
        return;
    }
#endif
    if (ctx->id == CRYPT_MILENAGE_256) {
        MILENAGE_R256SetKeyBs(&ctx->rk, key);
    } else {
        MILENAGE_Aes128SetKeyBs(&ctx->rk, key);
    }
}

static void MilenageKernelEncrypt(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *in, uint8_t *out, uint32_t blocks)
{
#ifdef HITLS_CRYPTO_MILENAGE_ARMV8
    if (ctx->hwKernel) {
        if (ctx->id == CRYPT_MILENAGE_256) {
            MILENAGE_R256EncryptArmv8(ctx->rk.bytes, in, out, blocks);
        } else {
            MILENAGE_Aes128EncryptArmv8(ctx->rk.bytes, in, out, blocks);
        }
        return;
    }
#endif
    if (ctx->id == CRYPT_MILENAGE_256) {
        MILENAGE_R256EncryptBs(&ctx->rk, in, out, blocks);
    } else {
        MILENAGE_Aes128EncryptBs(&ctx->rk, in, out, blocks);
    }
}

static inline uint64_t MilenageDitEnter(void)
{
#ifdef HITLS_CRYPTO_MILENAGE_ARMV8
    if ((g_cryptArmCpuInfo & CRYPT_ARM_DIT) != 0) {
        return MILENAGE_DitEnableArmv8();
    }
#endif
    return 0;
}

static inline void MilenageDitLeave(uint64_t dit)
{
#ifdef HITLS_CRYPTO_MILENAGE_ARMV8
    if (dit != 0) {
        MILENAGE_DitRestoreArmv8(dit);
    }
#else
    (void)dit;
#endif
}

static inline void Milenage128Load(uint64_t *w, const uint8_t *in)
{
    for (uint32_t i = 0; i < MILENAGE_128_WORDS; i++) {
        w[i] = Uint64FromBeBytes(in + MILENAGE_WORD_BYTES * i);
    }
}

static inline void Milenage128Store(uint8_t *out, const uint64_t *w)
{
    for (uint32_t i = 0; i < MILENAGE_128_WORDS; i++) {
        Uint64ToBeBytes(w[i], out + MILENAGE_WORD_BYTES * i);
    }
}

/*
 * out = rot(in, r) ^ c: cyclic rotation by r bits towards the most significant bit; r is a public constant.
 * out and in must not overlap.
 */
static inline void Milenage128RotXor(uint64_t *out, const uint64_t *in, uint32_t r, const uint8_t *c)
{
    uint32_t wordShift = r / MILENAGE_WORD_BITS;
    uint32_t bitShift = r % MILENAGE_WORD_BITS;
    for (uint32_t i = 0; i < MILENAGE_128_WORDS; i++) {
        uint64_t hi = in[(i + wordShift) % MILENAGE_128_WORDS];
        uint64_t lo = in[(i + wordShift + 1) % MILENAGE_128_WORDS];
        uint64_t rot = (bitShift == 0) ? hi : ((hi << bitShift) | (lo >> (MILENAGE_WORD_BITS - bitShift)));
        out[i] = rot ^ Uint64FromBeBytes(c + MILENAGE_WORD_BYTES * i);
    }
}

/*
 * MILENAGE: compute the blocks OUTi selected by sel with one parallel pass of the kernel and write them to out in
 * ascending order of i. sqn and amf are only read for OUT1.
 */
static void Milenage128Out(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *temp, const uint8_t *sqn,
                           const uint8_t *amf, uint32_t sel, uint8_t *out)
{
    uint64_t opc[MILENAGE_128_WORDS];
    uint64_t t[MILENAGE_128_WORDS];
    uint64_t x[MILENAGE_128_WORDS];
    uint64_t y[MILENAGE_128_WORDS];
    uint8_t in1[MILENAGE_WORD_BYTES];
    uint32_t n = 0;

    Milenage128Load(opc, ctx->opc);
    Milenage128Load(t, temp);
    if ((sel & MILENAGE_128_OUT1) != 0) {
        (void)memcpy(in1, sqn, CRYPT_MILENAGE_128_SQN_LEN);
        (void)memcpy(in1 + CRYPT_MILENAGE_128_SQN_LEN, amf, CRYPT_MILENAGE_AMF_LEN);
        for (uint32_t i = 0; i < MILENAGE_128_WORDS; i++) {
            y[i] = Uint64FromBeBytes(in1) ^ opc[i];
        }
        Milenage128RotXor(x, y, ctx->r[0], ctx->c[0]);
        for (uint32_t i = 0; i < MILENAGE_128_WORDS; i++) {
            x[i] ^= t[i];
        }
        Milenage128Store(out, x);
        n++;
    }
    for (uint32_t i = 0; i < MILENAGE_128_WORDS; i++) {
        t[i] ^= opc[i];
    }
    for (uint32_t i = 1; i < MILENAGE_128_CONST_NUM; i++) {
        if ((sel & (1u << i)) != 0) {
            Milenage128RotXor(x, t, ctx->r[i], ctx->c[i]);
            Milenage128Store(out + MILENAGE_AES128_BLOCK_SIZE * n, x);
            n++;
        }
    }
    MilenageKernelEncrypt(ctx, out, out, n);
    for (uint32_t i = 0; i < n; i++) {
        uint8_t *blk = out + MILENAGE_AES128_BLOCK_SIZE * i;
        DATA64_XOR(blk, ctx->opc, blk, MILENAGE_AES128_BLOCK_SIZE);
    }
    BSL_SAL_CleanseData(opc, sizeof(opc));
    BSL_SAL_CleanseData(t, sizeof(t));
    BSL_SAL_CleanseData(x, sizeof(x));
    BSL_SAL_CleanseData(y, sizeof(y));
    BSL_SAL_CleanseData(in1, sizeof(in1));
}

static void Milenage128Funcs(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *temp, uint32_t sel,
                             const MilenageArgs *args, uint8_t (*out)[MILENAGE_MAX_BLOCK])
{
    uint8_t blk[MILENAGE_128_CONST_NUM * MILENAGE_AES128_BLOCK_SIZE];
    const uint8_t *p = blk;
    uint32_t sel128 = 0;

    sel128 |= ((sel & (MILENAGE_SEL(MILENAGE_F1) | MILENAGE_SEL(MILENAGE_F1S))) != 0) ? MILENAGE_128_OUT1 : 0;
    sel128 |= ((sel & (MILENAGE_SEL(MILENAGE_F2) | MILENAGE_SEL(MILENAGE_F5))) != 0) ? MILENAGE_128_OUT2 : 0;
    sel128 |= ((sel & MILENAGE_SEL(MILENAGE_F3)) != 0) ? MILENAGE_128_OUT3 : 0;
    sel128 |= ((sel & MILENAGE_SEL(MILENAGE_F4)) != 0) ? MILENAGE_128_OUT4 : 0;
    sel128 |= ((sel & MILENAGE_SEL(MILENAGE_F5S)) != 0) ? MILENAGE_128_OUT5 : 0;
    Milenage128Out(ctx, temp, args->sqn, args->amf, sel128, blk);
    if ((sel128 & MILENAGE_128_OUT1) != 0) {
        (void)memcpy(out[MILENAGE_F1], p, MILENAGE_128_HALF);
        (void)memcpy(out[MILENAGE_F1S], p + MILENAGE_128_HALF, MILENAGE_128_HALF);
        p += MILENAGE_AES128_BLOCK_SIZE;
    }
    if ((sel128 & MILENAGE_128_OUT2) != 0) {
        (void)memcpy(out[MILENAGE_F5], p, MILENAGE_128_HALF);
        (void)memcpy(out[MILENAGE_F2], p + MILENAGE_128_HALF, MILENAGE_128_HALF);
        p += MILENAGE_AES128_BLOCK_SIZE;
    }
    if ((sel128 & MILENAGE_128_OUT3) != 0) {
        (void)memcpy(out[MILENAGE_F3], p, MILENAGE_AES128_BLOCK_SIZE);
        p += MILENAGE_AES128_BLOCK_SIZE;
    }
    if ((sel128 & MILENAGE_128_OUT4) != 0) {
        (void)memcpy(out[MILENAGE_F4], p, MILENAGE_AES128_BLOCK_SIZE);
        p += MILENAGE_AES128_BLOCK_SIZE;
    }
    if ((sel128 & MILENAGE_128_OUT5) != 0) {
        (void)memcpy(out[MILENAGE_F5S], p, MILENAGE_AES128_BLOCK_SIZE);
    }
    BSL_SAL_CleanseData(blk, sizeof(blk));
}

/* MILENAGE-256: XOR INf onto the block x. All lengths are public and were checked by the caller. */
static void Milenage256AddIn(const CRYPT_EAL_MilenageCtx *ctx, uint32_t f, const MilenageArgs *args, uint8_t *x)
{
    uint32_t size;

    if (f == MILENAGE_F1S || f == MILENAGE_F1) {
        size = ((args->sqnLen - 5) << 5) | (args->len[f] - 1);
        DATA_XOR(x + MILENAGE_256_IN_DATA, args->amf, x + MILENAGE_256_IN_DATA, CRYPT_MILENAGE_AMF_LEN);
        DATA_XOR(x + MILENAGE_256_IN_SQN, args->sqn, x + MILENAGE_256_IN_SQN, args->sqnLen);
    } else if (f == MILENAGE_F5SS) {
        uint32_t n = (args->macSLen < MILENAGE_256_IN_MACS_MAX) ? args->macSLen : MILENAGE_256_IN_MACS_MAX;
        size = ((args->macSLen - 1) << 3) | (args->len[f] - 5);
        DATA_XOR(x + MILENAGE_256_IN_DATA, args->macS, x + MILENAGE_256_IN_DATA, n);
    } else if (f == MILENAGE_F5 || f == MILENAGE_F5S) {
        size = args->len[f] - 5;
    } else {
        size = args->len[f] - 1;
    }
    x[0] ^= (uint8_t)((f << 5) | (args->rndLen - 2) | (ctx->keyLen >> 5));
    x[MILENAGE_256_IN_SIZE] ^= (uint8_t)size;
    DATA64_XOR(x + MILENAGE_256_IN_CONST, ctx->c[f], x + MILENAGE_256_IN_CONST, CRYPT_MILENAGE_CONST_LEN);
}

static void Milenage256Funcs(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *temp, uint32_t sel,
                             const MilenageArgs *args, uint8_t (*out)[MILENAGE_MAX_BLOCK])
{
    uint8_t blk[MILENAGE_FUNC_NUM * MILENAGE_R256_BLOCK_SIZE];
    uint32_t idx[MILENAGE_FUNC_NUM];
    uint32_t n = 0;

    for (uint32_t f = 0; f < MILENAGE_FUNC_NUM; f++) {
        if ((sel & MILENAGE_SEL(f)) != 0) {
            uint8_t *x = blk + MILENAGE_R256_BLOCK_SIZE * n;
            (void)memcpy(x, temp, MILENAGE_R256_BLOCK_SIZE);
            Milenage256AddIn(ctx, f, args, x);
            idx[n] = f;
            n++;
        }
    }
    MilenageKernelEncrypt(ctx, blk, blk, n);
    for (uint32_t i = 0; i < n; i++) {
        DATA64_XOR(blk + MILENAGE_R256_BLOCK_SIZE * i, ctx->opc, out[idx[i]], MILENAGE_R256_BLOCK_SIZE);
    }
    BSL_SAL_CleanseData(blk, sizeof(blk));
}

/* MILENAGE: TEMP = E_K(RAND ^ OPc). MILENAGE-256: TEMP = E_K(RAND ^ OPc) ^ OPc. */
static void MilenageTemp(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, uint8_t *temp)
{
    (void)memcpy(temp, ctx->opc, ctx->blockLen);
    DATA_XOR(temp, rnd, temp, rndLen);
    MilenageKernelEncrypt(ctx, temp, temp, 1);
    if (ctx->id == CRYPT_MILENAGE_256) {
        DATA64_XOR(temp, ctx->opc, temp, ctx->blockLen);
    }
}

/*
 * Compute the functions selected by sel with one parallel pass of the kernel. out[f] receives the output of
 * function f, which more bytes of its block may follow: the caller has to wipe all of out.
 */
static void MilenageFuncs(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *temp, uint32_t sel, const MilenageArgs *args,
                          uint8_t (*out)[MILENAGE_MAX_BLOCK])
{
    if (ctx->id == CRYPT_MILENAGE_256) {
        Milenage256Funcs(ctx, temp, sel, args, out);
    } else {
        Milenage128Funcs(ctx, temp, sel, args, out);
    }
}

/*
 * MILENAGE: identical pairs (ci, ri) and (cj, rj) make OUTi equal to OUTj for i, j >= 2, and OUT1 equal to OUTj
 * whenever rot(IN1, r1) = TEMP ^ rot(TEMP, r1), for example for an all-zero SQN and AMF if r1 = 0. 3GPP TS 35.206
 * clause 5.3 therefore requires the pairs to differ. The constants are public.
 */
static bool Milenage128ConstDup(const CRYPT_EAL_MilenageCtx *ctx)
{
    for (uint32_t i = 0; i < MILENAGE_128_CONST_NUM; i++) {
        for (uint32_t j = i + 1; j < MILENAGE_128_CONST_NUM; j++) {
            if (ctx->r[i] == ctx->r[j] && memcmp(ctx->c[i], ctx->c[j], sizeof(ctx->c[i])) == 0) {
                return true;
            }
        }
    }
    return false;
}

static bool MilenageLenValid(const CRYPT_EAL_MilenageCtx *ctx, uint32_t type, uint32_t len)
{
    const uint8_t *range = MILENAGE_LEN_RANGE[ctx->id][type];
    return len >= range[0] && len <= range[1];
}

/* A token is SQN ^ AK, fixedLen further bytes and a MAC: get the length of the MAC. */
static int32_t MilenageTokenMacLen(const CRYPT_EAL_MilenageCtx *ctx, uint32_t tokenLen, uint32_t sqnLen,
                                   uint32_t fixedLen, uint32_t *macLen)
{
    RETURN_RET_IF(!MilenageLenValid(ctx, MILENAGE_LEN_SQN, sqnLen) || tokenLen < sqnLen + fixedLen ||
                      !MilenageLenValid(ctx, MILENAGE_LEN_MAC, tokenLen - sqnLen - fixedLen),
                  CRYPT_MILENAGE_ERR_INVALID_LEN);
    *macLen = tokenLen - sqnLen - fixedLen;
    return CRYPT_SUCCESS;
}

static int32_t MilenageCheckInput(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen)
{
    RETURN_RET_IF(ctx == NULL || rnd == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(!ctx->hasKey, CRYPT_MILENAGE_ERR_NO_KEY);
    RETURN_RET_IF(ctx->constDup, CRYPT_MILENAGE_ERR_CONST);
    RETURN_RET_IF(!MilenageLenValid(ctx, MILENAGE_LEN_RAND, rndLen) || (rndLen & 1) != 0,
                  CRYPT_MILENAGE_ERR_INVALID_LEN);
    return CRYPT_SUCCESS;
}

CRYPT_EAL_MilenageCtx *CRYPT_EAL_MilenageNewCtx(CRYPT_MILENAGE_AlgId id)
{
    if (id != CRYPT_MILENAGE_128 && id != CRYPT_MILENAGE_256) {
        BSL_ERR_PUSH_ERROR(CRYPT_MILENAGE_ERR_ALG_ID);
        return NULL;
    }
    CRYPT_EAL_MilenageCtx *ctx = BSL_SAL_Calloc(1, sizeof(CRYPT_EAL_MilenageCtx));
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }
    ctx->id = id;
    ctx->blockLen = (id == CRYPT_MILENAGE_256) ? MILENAGE_R256_BLOCK_SIZE : MILENAGE_AES128_BLOCK_SIZE;
    ctx->autsAkFunc = CRYPT_MILENAGE_AUTS_F5STAR;
    for (uint32_t i = 0; i < MILENAGE_MAX_CONST; i++) {
        ctx->c[i][CRYPT_MILENAGE_CONST_LEN - 1] = MILENAGE_DEFAULT_C[i];
    }
    (void)memcpy(ctx->r, MILENAGE_DEFAULT_R, sizeof(ctx->r));
    (void)memcpy(ctx->algoName, MILENAGE_DEFAULT_ALGONAME, sizeof(MILENAGE_DEFAULT_ALGONAME));
    ctx->algoNameLen = sizeof(MILENAGE_DEFAULT_ALGONAME);
    return ctx;
}

void CRYPT_EAL_MilenageFreeCtx(CRYPT_EAL_MilenageCtx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    BSL_SAL_ClearFree(ctx, sizeof(CRYPT_EAL_MilenageCtx));
}

static void MilenageDeriveOpc(CRYPT_EAL_MilenageCtx *ctx, const uint8_t *op)
{
    uint8_t t[MILENAGE_MAX_BLOCK];

    MilenageKernelEncrypt(ctx, op, t, 1);
    if (ctx->id == CRYPT_MILENAGE_256) {
        t[0] ^= (uint8_t)(ctx->keyLen >> 5);
        DATA_XOR(t + 1, ctx->algoName, t + 1, ctx->algoNameLen);
        MilenageKernelEncrypt(ctx, t, t, 1);
    }
    DATA64_XOR(t, op, ctx->opc, ctx->blockLen);
    BSL_SAL_CleanseData(t, sizeof(t));
}

int32_t CRYPT_EAL_MilenageSetKey(CRYPT_EAL_MilenageCtx *ctx, const uint8_t *key, uint32_t keyLen,
                                 CRYPT_MILENAGE_OpType opType, const uint8_t *op, uint32_t opLen)
{
    uint8_t k[MILENAGE_MAX_BLOCK] = {0};

    RETURN_RET_IF(ctx == NULL || key == NULL || op == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(opType != CRYPT_MILENAGE_OP && opType != CRYPT_MILENAGE_OPC, CRYPT_INVALID_ARG);
    RETURN_RET_IF(keyLen != CRYPT_MILENAGE_128_KEY_LEN &&
                      (ctx->id != CRYPT_MILENAGE_256 || keyLen != CRYPT_MILENAGE_256_MAX_KEY_LEN),
                  CRYPT_MILENAGE_ERR_KEY_LEN);
    RETURN_RET_IF(opLen != ctx->blockLen, CRYPT_MILENAGE_ERR_OP_LEN);

    uint64_t dit = MilenageDitEnter();
    (void)memcpy(k, key, keyLen);
    MilenageKernelSetKey(ctx, k);
    ctx->keyLen = keyLen;
    if (opType == CRYPT_MILENAGE_OP) {
        MilenageDeriveOpc(ctx, op);
    } else {
        (void)memcpy(ctx->opc, op, opLen);
    }
    ctx->hasKey = true;
    BSL_SAL_CleanseData(k, sizeof(k));
    MilenageDitLeave(dit);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageGetOpc(const CRYPT_EAL_MilenageCtx *ctx, uint8_t *opc, uint32_t *opcLen)
{
    RETURN_RET_IF(ctx == NULL || opc == NULL || opcLen == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(!ctx->hasKey, CRYPT_MILENAGE_ERR_NO_KEY);
    RETURN_RET_IF(*opcLen < ctx->blockLen, CRYPT_MILENAGE_ERR_INVALID_LEN);
    (void)memcpy(opc, ctx->opc, ctx->blockLen);
    *opcLen = ctx->blockLen;
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageSetConst(CRYPT_EAL_MilenageCtx *ctx, uint32_t index, const uint8_t *c, uint32_t cLen,
                                   uint32_t r)
{
    RETURN_RET_IF(ctx == NULL || c == NULL, CRYPT_NULL_INPUT);
    if (ctx->id == CRYPT_MILENAGE_256) {
        RETURN_RET_IF(index >= MILENAGE_256_CONST_NUM || cLen != CRYPT_MILENAGE_CONST_LEN || r != 0,
                      CRYPT_MILENAGE_ERR_CONST);
        (void)memcpy(ctx->c[index], c, cLen);
        return CRYPT_SUCCESS;
    }
    RETURN_RET_IF(index < 1 || index > MILENAGE_128_CONST_NUM || cLen != CRYPT_MILENAGE_CONST_LEN ||
                      r >= MILENAGE_AES128_BLOCK_SIZE * 8,
                  CRYPT_MILENAGE_ERR_CONST);
    (void)memcpy(ctx->c[index - 1], c, cLen);
    ctx->r[index - 1] = (uint8_t)r;
    ctx->constDup = Milenage128ConstDup(ctx);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageSetAlgoName(CRYPT_EAL_MilenageCtx *ctx, const uint8_t *name, uint32_t nameLen)
{
    RETURN_RET_IF(ctx == NULL || (name == NULL && nameLen != 0), CRYPT_NULL_INPUT);
    RETURN_RET_IF(ctx->id != CRYPT_MILENAGE_256, CRYPT_MILENAGE_ERR_NOT_SUPPORT);
    RETURN_RET_IF(nameLen > CRYPT_MILENAGE_256_MAX_ALGONAME_LEN, CRYPT_MILENAGE_ERR_INVALID_LEN);
    for (uint32_t i = 0; i < nameLen; i++) {
        RETURN_RET_IF(name[i] == 0 || name[i] > 0x7f, CRYPT_INVALID_ARG);
    }
    for (uint32_t i = 0; i < nameLen; i++) {
        ctx->algoName[i] = name[i];
    }
    ctx->algoNameLen = nameLen;
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageSetAutsAkFunc(CRYPT_EAL_MilenageCtx *ctx, CRYPT_MILENAGE_AutsAkFunc func)
{
    RETURN_RET_IF(ctx == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(func != CRYPT_MILENAGE_AUTS_F5STAR && func != CRYPT_MILENAGE_AUTS_F5STARSTAR, CRYPT_INVALID_ARG);
    RETURN_RET_IF(func == CRYPT_MILENAGE_AUTS_F5STARSTAR && ctx->id != CRYPT_MILENAGE_256,
                  CRYPT_MILENAGE_ERR_NOT_SUPPORT);
    ctx->autsAkFunc = func;
    return CRYPT_SUCCESS;
}

static int32_t MilenageMac(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, const uint8_t *sqn,
                           uint32_t sqnLen, const uint8_t *amf, uint8_t *mac, uint32_t macLen, uint32_t f)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    MilenageArgs args = {0};

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(sqn == NULL || amf == NULL || mac == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(!MilenageLenValid(ctx, MILENAGE_LEN_SQN, sqnLen) || !MilenageLenValid(ctx, MILENAGE_LEN_MAC, macLen),
                  CRYPT_MILENAGE_ERR_INVALID_LEN);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.sqn = sqn;
    args.sqnLen = sqnLen;
    args.amf = amf;
    args.len[f] = macLen;
    MilenageTemp(ctx, rnd, rndLen, temp);
    MilenageFuncs(ctx, temp, MILENAGE_SEL(f), &args, out);
    (void)memcpy(mac, out[f], macLen);
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    MilenageDitLeave(dit);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageF1(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, const uint8_t *sqn,
                             uint32_t sqnLen, const uint8_t *amf, uint8_t *mac, uint32_t macLen)
{
    return MilenageMac(ctx, rnd, rndLen, sqn, sqnLen, amf, mac, macLen, MILENAGE_F1);
}

int32_t CRYPT_EAL_MilenageF1Star(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                 const uint8_t *sqn, uint32_t sqnLen, const uint8_t *amf, uint8_t *mac, uint32_t macLen)
{
    return MilenageMac(ctx, rnd, rndLen, sqn, sqnLen, amf, mac, macLen, MILENAGE_F1S);
}

int32_t CRYPT_EAL_MilenageF2345(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, uint8_t *res,
                                uint32_t resLen, uint8_t *ck, uint32_t ckLen, uint8_t *ik, uint32_t ikLen, uint8_t *ak,
                                uint32_t akLen)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    MilenageArgs args = {0};
    uint32_t sel = 0;

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(res == NULL && ck == NULL && ik == NULL && ak == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF((res != NULL && !MilenageLenValid(ctx, MILENAGE_LEN_RES, resLen)) ||
                      (ck != NULL && !MilenageLenValid(ctx, MILENAGE_LEN_CK, ckLen)) ||
                      (ik != NULL && !MilenageLenValid(ctx, MILENAGE_LEN_IK, ikLen)) ||
                      (ak != NULL && !MilenageLenValid(ctx, MILENAGE_LEN_AK, akLen)),
                  CRYPT_MILENAGE_ERR_INVALID_LEN);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.len[MILENAGE_F2] = resLen;
    args.len[MILENAGE_F3] = ckLen;
    args.len[MILENAGE_F4] = ikLen;
    args.len[MILENAGE_F5] = akLen;
    sel |= (res != NULL) ? MILENAGE_SEL(MILENAGE_F2) : 0;
    sel |= (ck != NULL) ? MILENAGE_SEL(MILENAGE_F3) : 0;
    sel |= (ik != NULL) ? MILENAGE_SEL(MILENAGE_F4) : 0;
    sel |= (ak != NULL) ? MILENAGE_SEL(MILENAGE_F5) : 0;
    MilenageTemp(ctx, rnd, rndLen, temp);
    MilenageFuncs(ctx, temp, sel, &args, out);
    if (res != NULL) {
        (void)memcpy(res, out[MILENAGE_F2], resLen);
    }
    if (ck != NULL) {
        (void)memcpy(ck, out[MILENAGE_F3], ckLen);
    }
    if (ik != NULL) {
        (void)memcpy(ik, out[MILENAGE_F4], ikLen);
    }
    if (ak != NULL) {
        (void)memcpy(ak, out[MILENAGE_F5], akLen);
    }
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    MilenageDitLeave(dit);
    return CRYPT_SUCCESS;
}

/* f5* and f5**; macS is NULL for f5*. */
static int32_t MilenageResyncAk(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                const uint8_t *macS, uint32_t macSLen, uint8_t *ak, uint32_t akLen)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    MilenageArgs args = {0};
    uint32_t f = (macS != NULL) ? MILENAGE_F5SS : MILENAGE_F5S;

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(ak == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(!MilenageLenValid(ctx, MILENAGE_LEN_AK, akLen) ||
                      (macS != NULL && !MilenageLenValid(ctx, MILENAGE_LEN_MAC, macSLen)),
                  CRYPT_MILENAGE_ERR_INVALID_LEN);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.macS = macS;
    args.macSLen = macSLen;
    args.len[f] = akLen;
    MilenageTemp(ctx, rnd, rndLen, temp);
    MilenageFuncs(ctx, temp, MILENAGE_SEL(f), &args, out);
    (void)memcpy(ak, out[f], akLen);
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    MilenageDitLeave(dit);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageF5Star(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, uint8_t *ak,
                                 uint32_t akLen)
{
    return MilenageResyncAk(ctx, rnd, rndLen, NULL, 0, ak, akLen);
}

int32_t CRYPT_EAL_MilenageF5StarStar(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                     const uint8_t *macS, uint32_t macSLen, uint8_t *ak, uint32_t akLen)
{
    RETURN_RET_IF(ctx == NULL || macS == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF(ctx->id != CRYPT_MILENAGE_256, CRYPT_MILENAGE_ERR_NOT_SUPPORT);
    return MilenageResyncAk(ctx, rnd, rndLen, macS, macSLen, ak, akLen);
}

int32_t CRYPT_EAL_MilenageGenAuthVector(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                        const uint8_t *sqn, uint32_t sqnLen, const uint8_t *amf, uint8_t *autn,
                                        uint32_t autnLen, uint8_t *res, uint32_t resLen, uint8_t *ck, uint32_t ckLen,
                                        uint8_t *ik, uint32_t ikLen)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    uint8_t token[CRYPT_MILENAGE_256_MAX_AUTN_LEN];
    MilenageArgs args = {0};
    uint32_t macLen;

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(sqn == NULL || amf == NULL || autn == NULL || res == NULL || ck == NULL || ik == NULL,
                  CRYPT_NULL_INPUT);
    RETURN_RET_IF_ERR_EX(MilenageTokenMacLen(ctx, autnLen, sqnLen, CRYPT_MILENAGE_AMF_LEN, &macLen), ret);
    RETURN_RET_IF(!MilenageLenValid(ctx, MILENAGE_LEN_RES, resLen) || !MilenageLenValid(ctx, MILENAGE_LEN_CK, ckLen) ||
                      !MilenageLenValid(ctx, MILENAGE_LEN_IK, ikLen),
                  CRYPT_MILENAGE_ERR_INVALID_LEN);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.sqn = sqn;
    args.sqnLen = sqnLen;
    args.amf = amf;
    args.len[MILENAGE_F1] = macLen;
    args.len[MILENAGE_F2] = resLen;
    args.len[MILENAGE_F3] = ckLen;
    args.len[MILENAGE_F4] = ikLen;
    args.len[MILENAGE_F5] = sqnLen;
    MilenageTemp(ctx, rnd, rndLen, temp);
    MilenageFuncs(ctx, temp,
                  MILENAGE_SEL(MILENAGE_F1) | MILENAGE_SEL(MILENAGE_F2) | MILENAGE_SEL(MILENAGE_F3) |
                      MILENAGE_SEL(MILENAGE_F4) | MILENAGE_SEL(MILENAGE_F5),
                  &args, out);
    DATA_XOR(sqn, out[MILENAGE_F5], token, sqnLen);
    (void)memcpy(token + sqnLen, amf, CRYPT_MILENAGE_AMF_LEN);
    (void)memcpy(token + sqnLen + CRYPT_MILENAGE_AMF_LEN, out[MILENAGE_F1], macLen);
    (void)memcpy(autn, token, autnLen);
    (void)memcpy(res, out[MILENAGE_F2], resLen);
    (void)memcpy(ck, out[MILENAGE_F3], ckLen);
    (void)memcpy(ik, out[MILENAGE_F4], ikLen);
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    MilenageDitLeave(dit);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageVerifyAutn(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                     const uint8_t *autn, uint32_t autnLen, uint8_t *sqn, uint32_t sqnLen, uint8_t *res,
                                     uint32_t resLen, uint8_t *ck, uint32_t ckLen, uint8_t *ik, uint32_t ikLen)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    uint8_t sqnBuf[CRYPT_MILENAGE_256_MAX_SQN_LEN];
    MilenageArgs args = {0};
    uint32_t macLen;
    uint32_t match;

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(autn == NULL || sqn == NULL || res == NULL || ck == NULL || ik == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF_ERR_EX(MilenageTokenMacLen(ctx, autnLen, sqnLen, CRYPT_MILENAGE_AMF_LEN, &macLen), ret);
    RETURN_RET_IF(!MilenageLenValid(ctx, MILENAGE_LEN_RES, resLen) || !MilenageLenValid(ctx, MILENAGE_LEN_CK, ckLen) ||
                      !MilenageLenValid(ctx, MILENAGE_LEN_IK, ikLen),
                  CRYPT_MILENAGE_ERR_INVALID_LEN);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.sqn = sqnBuf;
    args.sqnLen = sqnLen;
    args.amf = autn + sqnLen;
    args.len[MILENAGE_F1] = macLen;
    args.len[MILENAGE_F2] = resLen;
    args.len[MILENAGE_F3] = ckLen;
    args.len[MILENAGE_F4] = ikLen;
    args.len[MILENAGE_F5] = sqnLen;
    MilenageTemp(ctx, rnd, rndLen, temp);
    MilenageFuncs(ctx, temp,
                  MILENAGE_SEL(MILENAGE_F2) | MILENAGE_SEL(MILENAGE_F3) | MILENAGE_SEL(MILENAGE_F4) |
                      MILENAGE_SEL(MILENAGE_F5),
                  &args, out);
    DATA_XOR(autn, out[MILENAGE_F5], sqnBuf, sqnLen);
    MilenageFuncs(ctx, temp, MILENAGE_SEL(MILENAGE_F1), &args, out);
    match = ConstTimeMemcmp(out[MILENAGE_F1], autn + sqnLen + CRYPT_MILENAGE_AMF_LEN, macLen);
    /* The outcome of the verification is public. */
    HITLS_CT_SECRET_UNMARK(&match, sizeof(match));
    if (match != 0) {
        (void)memcpy(sqn, sqnBuf, sqnLen);
        (void)memcpy(res, out[MILENAGE_F2], resLen);
        (void)memcpy(ck, out[MILENAGE_F3], ckLen);
        (void)memcpy(ik, out[MILENAGE_F4], ikLen);
        ret = CRYPT_SUCCESS;
    } else {
        BSL_ERR_PUSH_ERROR(CRYPT_MILENAGE_ERR_MAC_VERIFY);
        ret = CRYPT_MILENAGE_ERR_MAC_VERIFY;
    }
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    BSL_SAL_CleanseData(sqnBuf, sizeof(sqnBuf));
    MilenageDitLeave(dit);
    return ret;
}

int32_t CRYPT_EAL_MilenageGenAuts(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                  const uint8_t *sqnMs, uint32_t sqnLen, uint8_t *auts, uint32_t autsLen)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    uint8_t token[CRYPT_MILENAGE_256_MAX_AUTS_LEN];
    MilenageArgs args = {0};
    uint32_t macLen;
    uint32_t f = MILENAGE_F5S;

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(sqnMs == NULL || auts == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF_ERR_EX(MilenageTokenMacLen(ctx, autsLen, sqnLen, 0, &macLen), ret);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.sqn = sqnMs;
    args.sqnLen = sqnLen;
    args.amf = MILENAGE_RESYNC_AMF;
    args.len[MILENAGE_F1S] = macLen;
    args.len[MILENAGE_F5S] = sqnLen;
    args.len[MILENAGE_F5SS] = sqnLen;
    MilenageTemp(ctx, rnd, rndLen, temp);
    if (ctx->autsAkFunc == CRYPT_MILENAGE_AUTS_F5STARSTAR) {
        f = MILENAGE_F5SS;
        MilenageFuncs(ctx, temp, MILENAGE_SEL(MILENAGE_F1S), &args, out);
        args.macS = out[MILENAGE_F1S];
        args.macSLen = macLen;
        MilenageFuncs(ctx, temp, MILENAGE_SEL(MILENAGE_F5SS), &args, out);
    } else {
        MilenageFuncs(ctx, temp, MILENAGE_SEL(MILENAGE_F1S) | MILENAGE_SEL(MILENAGE_F5S), &args, out);
    }
    DATA_XOR(sqnMs, out[f], token, sqnLen);
    (void)memcpy(token + sqnLen, out[MILENAGE_F1S], macLen);
    (void)memcpy(auts, token, autsLen);
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    MilenageDitLeave(dit);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_MilenageVerifyAuts(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                     const uint8_t *auts, uint32_t autsLen, uint8_t *sqnMs, uint32_t sqnLen)
{
    int32_t ret;
    uint8_t temp[MILENAGE_MAX_BLOCK];
    uint8_t out[MILENAGE_FUNC_NUM][MILENAGE_MAX_BLOCK];
    uint8_t sqnBuf[CRYPT_MILENAGE_256_MAX_SQN_LEN];
    MilenageArgs args = {0};
    uint32_t macLen;
    uint32_t match;
    uint32_t f = MILENAGE_F5S;

    RETURN_RET_IF_ERR_EX(MilenageCheckInput(ctx, rnd, rndLen), ret);
    RETURN_RET_IF(auts == NULL || sqnMs == NULL, CRYPT_NULL_INPUT);
    RETURN_RET_IF_ERR_EX(MilenageTokenMacLen(ctx, autsLen, sqnLen, 0, &macLen), ret);

    uint64_t dit = MilenageDitEnter();
    args.rndLen = rndLen;
    args.sqn = sqnBuf;
    args.sqnLen = sqnLen;
    args.amf = MILENAGE_RESYNC_AMF;
    args.macS = auts + sqnLen;
    args.macSLen = macLen;
    args.len[MILENAGE_F1S] = macLen;
    args.len[MILENAGE_F5S] = sqnLen;
    args.len[MILENAGE_F5SS] = sqnLen;
    if (ctx->autsAkFunc == CRYPT_MILENAGE_AUTS_F5STARSTAR) {
        f = MILENAGE_F5SS;
    }
    MilenageTemp(ctx, rnd, rndLen, temp);
    MilenageFuncs(ctx, temp, MILENAGE_SEL(f), &args, out);
    DATA_XOR(auts, out[f], sqnBuf, sqnLen);
    MilenageFuncs(ctx, temp, MILENAGE_SEL(MILENAGE_F1S), &args, out);
    match = ConstTimeMemcmp(out[MILENAGE_F1S], auts + sqnLen, macLen);
    /* The outcome of the verification is public. */
    HITLS_CT_SECRET_UNMARK(&match, sizeof(match));
    if (match != 0) {
        (void)memcpy(sqnMs, sqnBuf, sqnLen);
        ret = CRYPT_SUCCESS;
    } else {
        BSL_ERR_PUSH_ERROR(CRYPT_MILENAGE_ERR_MAC_VERIFY);
        ret = CRYPT_MILENAGE_ERR_MAC_VERIFY;
    }
    BSL_SAL_CleanseData(temp, sizeof(temp));
    BSL_SAL_CleanseData(out, sizeof(out));
    BSL_SAL_CleanseData(sqnBuf, sizeof(sqnBuf));
    MilenageDitLeave(dit);
    return ret;
}

#endif /* HITLS_CRYPTO_MILENAGE */
