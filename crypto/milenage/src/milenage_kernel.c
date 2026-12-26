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
#include <string.h>
#include "bsl_sal.h"
#include "crypt_utils.h"
#include "milenage_local.h"

/*
 * Portable constant-time kernel of MILENAGE (AES-128) and MILENAGE-256 (Rijndael with 256-bit block and key).
 *
 * The cipher state is bitsliced: plane b is a 64-bit word holding bit b of every state byte. SubBytes is evaluated
 * as a Boolean circuit, the linear layers are masked shifts and rotations by fixed amounts, and the key schedule
 * uses the same circuit, so there is no table lookup, branch or shift amount that depends on secret data.
 * A plane carries four AES-128 blocks or two Rijndael-256 blocks that are encrypted in parallel under one key.
 *
 * Bit position inside a plane of the state byte in row r, column c of block (slot) s:
 *     AES-128      : 16 * c + 4 * r + s
 *     Rijndael-256 :  8 * c + 2 * r + s
 * Every row therefore occupies a fixed bit field of each column group, which turns ShiftRows into masked word
 * rotations and the row rotations of MixColumns into masked shifts.
 */

#define BS_AES_SLOTS  4
#define BS_R256_SLOTS 2

#define BS_AES  0u
#define BS_R256 1u

/* Exchange the bits of x selected by (m << s) with the bits of y selected by m. */
#define BS_SWAP(x, y, m, s)                             \
    do {                                                \
        uint64_t swapBits = (((x) >> (s)) ^ (y)) & (m); \
        (y) ^= swapBits;                                \
        (x) ^= swapBits << (s);                         \
    } while (0)

static const uint8_t g_zeroBlock[MILENAGE_R256_BLOCK_SIZE] = {0};

/*
 * Transpose the 8x8 bit matrices spanned by the word index and the bit index inside each byte position:
 * bit j of byte k of the new word b is bit b of byte k of the old word j. The function is an involution.
 */
static void BsOrtho(uint64_t *q)
{
    BS_SWAP(q[0], q[1], 0x5555555555555555ULL, 1);
    BS_SWAP(q[2], q[3], 0x5555555555555555ULL, 1);
    BS_SWAP(q[4], q[5], 0x5555555555555555ULL, 1);
    BS_SWAP(q[6], q[7], 0x5555555555555555ULL, 1);

    BS_SWAP(q[0], q[2], 0x3333333333333333ULL, 2);
    BS_SWAP(q[1], q[3], 0x3333333333333333ULL, 2);
    BS_SWAP(q[4], q[6], 0x3333333333333333ULL, 2);
    BS_SWAP(q[5], q[7], 0x3333333333333333ULL, 2);

    BS_SWAP(q[0], q[4], 0x0F0F0F0F0F0F0F0FULL, 4);
    BS_SWAP(q[1], q[5], 0x0F0F0F0F0F0F0F0FULL, 4);
    BS_SWAP(q[2], q[6], 0x0F0F0F0F0F0F0F0FULL, 4);
    BS_SWAP(q[3], q[7], 0x0F0F0F0F0F0F0F0FULL, 4);
}

/*
 * Rijndael S-box as the depth-16 Boolean circuit of J. Boyar and R. Peralta, "A new combinational logic
 * minimization technique with applications to cryptology" (SEA 2010): 32 AND, 81 XOR/XNOR gates.
 * In the circuit notation x0 is the most significant input bit and s0 the most significant output bit.
 */
static void BsSubBytes(uint64_t *q)
{
    uint64_t x0 = q[7];
    uint64_t x1 = q[6];
    uint64_t x2 = q[5];
    uint64_t x3 = q[4];
    uint64_t x4 = q[3];
    uint64_t x5 = q[2];
    uint64_t x6 = q[1];
    uint64_t x7 = q[0];

    /* Top linear layer. */
    uint64_t y14 = x3 ^ x5;
    uint64_t y13 = x0 ^ x6;
    uint64_t y9 = x0 ^ x3;
    uint64_t y8 = x0 ^ x5;
    uint64_t t0 = x1 ^ x2;
    uint64_t y1 = t0 ^ x7;
    uint64_t y4 = y1 ^ x3;
    uint64_t y12 = y13 ^ y14;
    uint64_t y2 = y1 ^ x0;
    uint64_t y5 = y1 ^ x6;
    uint64_t y3 = y5 ^ y8;
    uint64_t t1 = x4 ^ y12;
    uint64_t y15 = t1 ^ x5;
    uint64_t y20 = t1 ^ x1;
    uint64_t y6 = y15 ^ x7;
    uint64_t y10 = y15 ^ t0;
    uint64_t y11 = y20 ^ y9;
    uint64_t y7 = x7 ^ y11;
    uint64_t y17 = y10 ^ y11;
    uint64_t y19 = y10 ^ y8;
    uint64_t y16 = t0 ^ y11;
    uint64_t y21 = y13 ^ y16;
    uint64_t y18 = x0 ^ y16;

    /* Shared non-linear layer: inversion in GF(2^8) over the tower field. */
    uint64_t t2 = y12 & y15;
    uint64_t t3 = y3 & y6;
    uint64_t t4 = t3 ^ t2;
    uint64_t t5 = y4 & x7;
    uint64_t t6 = t5 ^ t2;
    uint64_t t7 = y13 & y16;
    uint64_t t8 = y5 & y1;
    uint64_t t9 = t8 ^ t7;
    uint64_t t10 = y2 & y7;
    uint64_t t11 = t10 ^ t7;
    uint64_t t12 = y9 & y11;
    uint64_t t13 = y14 & y17;
    uint64_t t14 = t13 ^ t12;
    uint64_t t15 = y8 & y10;
    uint64_t t16 = t15 ^ t12;
    uint64_t t17 = t4 ^ t14;
    uint64_t t18 = t6 ^ t16;
    uint64_t t19 = t9 ^ t14;
    uint64_t t20 = t11 ^ t16;
    uint64_t t21 = t17 ^ y20;
    uint64_t t22 = t18 ^ y19;
    uint64_t t23 = t19 ^ y21;
    uint64_t t24 = t20 ^ y18;

    uint64_t t25 = t21 ^ t22;
    uint64_t t26 = t21 & t23;
    uint64_t t27 = t24 ^ t26;
    uint64_t t28 = t25 & t27;
    uint64_t t29 = t28 ^ t22;
    uint64_t t30 = t23 ^ t24;
    uint64_t t31 = t22 ^ t26;
    uint64_t t32 = t31 & t30;
    uint64_t t33 = t32 ^ t24;
    uint64_t t34 = t23 ^ t33;
    uint64_t t35 = t27 ^ t33;
    uint64_t t36 = t24 & t35;
    uint64_t t37 = t36 ^ t34;
    uint64_t t38 = t27 ^ t36;
    uint64_t t39 = t29 & t38;
    uint64_t t40 = t25 ^ t39;

    uint64_t t41 = t40 ^ t37;
    uint64_t t42 = t29 ^ t33;
    uint64_t t43 = t29 ^ t40;
    uint64_t t44 = t33 ^ t37;
    uint64_t t45 = t42 ^ t41;
    uint64_t z0 = t44 & y15;
    uint64_t z1 = t37 & y6;
    uint64_t z2 = t33 & x7;
    uint64_t z3 = t43 & y16;
    uint64_t z4 = t40 & y1;
    uint64_t z5 = t29 & y7;
    uint64_t z6 = t42 & y11;
    uint64_t z7 = t45 & y17;
    uint64_t z8 = t41 & y10;
    uint64_t z9 = t44 & y12;
    uint64_t z10 = t37 & y3;
    uint64_t z11 = t33 & y4;
    uint64_t z12 = t43 & y13;
    uint64_t z13 = t40 & y5;
    uint64_t z14 = t29 & y2;
    uint64_t z15 = t42 & y9;
    uint64_t z16 = t45 & y14;
    uint64_t z17 = t41 & y8;

    /* Bottom linear layer. */
    uint64_t t46 = z15 ^ z16;
    uint64_t t47 = z10 ^ z11;
    uint64_t t48 = z5 ^ z13;
    uint64_t t49 = z9 ^ z10;
    uint64_t t50 = z2 ^ z12;
    uint64_t t51 = z2 ^ z5;
    uint64_t t52 = z7 ^ z8;
    uint64_t t53 = z0 ^ z3;
    uint64_t t54 = z6 ^ z7;
    uint64_t t55 = z16 ^ z17;
    uint64_t t56 = z12 ^ t48;
    uint64_t t57 = t50 ^ t53;
    uint64_t t58 = z4 ^ t46;
    uint64_t t59 = z3 ^ t54;
    uint64_t t60 = t46 ^ t57;
    uint64_t t61 = z14 ^ t57;
    uint64_t t62 = t52 ^ t58;
    uint64_t t63 = t49 ^ t58;
    uint64_t t64 = z4 ^ t59;
    uint64_t t65 = t61 ^ t62;
    uint64_t t66 = z1 ^ t63;
    uint64_t s0 = t59 ^ t63;
    uint64_t s6 = t56 ^ ~t62;
    uint64_t s7 = t48 ^ ~t60;
    uint64_t t67 = t64 ^ t65;
    uint64_t s3 = t53 ^ t66;
    uint64_t s4 = t51 ^ t66;
    uint64_t s5 = t47 ^ t65;
    uint64_t s1 = t64 ^ ~s3;
    uint64_t s2 = t55 ^ ~t67;

    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

/* Row r is rotated by r columns in AES and by 0, 1, 3, 4 columns in Rijndael-256. */
static inline uint64_t BsShiftRows(uint64_t x, uint32_t kind)
{
    if (kind == BS_R256) {
        return (x & 0x0303030303030303ULL) | (ROTR64(x, 8) & 0x0C0C0C0C0C0C0C0CULL) |
               (ROTR64(x, 24) & 0x3030303030303030ULL) | (ROTR64(x, 32) & 0xC0C0C0C0C0C0C0C0ULL);
    }
    return (x & 0x000F000F000F000FULL) | (ROTR64(x, 16) & 0x00F000F000F000F0ULL) |
           (ROTR64(x, 32) & 0x0F000F000F000F00ULL) | (ROTR64(x, 48) & 0xF000F000F000F000ULL);
}

/* Move row r + 1 to row r inside every column. */
static inline uint64_t BsRotRow1(uint64_t x, uint32_t kind)
{
    if (kind == BS_R256) {
        return ((x >> 2) & 0x3F3F3F3F3F3F3F3FULL) | ((x << 6) & 0xC0C0C0C0C0C0C0C0ULL);
    }
    return ((x >> 4) & 0x0FFF0FFF0FFF0FFFULL) | ((x << 12) & 0xF000F000F000F000ULL);
}

/* Move row r + 2 to row r inside every column. */
static inline uint64_t BsRotRow2(uint64_t x, uint32_t kind)
{
    if (kind == BS_R256) {
        return ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL) | ((x << 4) & 0xF0F0F0F0F0F0F0F0ULL);
    }
    return ((x >> 8) & 0x00FF00FF00FF00FFULL) | ((x << 8) & 0xFF00FF00FF00FF00ULL);
}

/*
 * With t = a ^ RotRow1(a), MixColumns is 2 * t ^ RotRow1(a) ^ RotRow2(t); the doubling in GF(2^8) moves plane i to
 * plane i + 1 and folds plane 7 into planes 0, 1, 3 and 4.
 */
static inline void BsMixColumns(uint64_t *q, uint32_t kind)
{
    uint64_t r[MILENAGE_BS_PLANES];
    uint64_t t[MILENAGE_BS_PLANES];
    for (uint32_t i = 0; i < MILENAGE_BS_PLANES; i++) {
        r[i] = BsRotRow1(q[i], kind);
        t[i] = q[i] ^ r[i];
    }
    q[0] = t[7] ^ r[0] ^ BsRotRow2(t[0], kind);
    q[1] = t[0] ^ t[7] ^ r[1] ^ BsRotRow2(t[1], kind);
    q[2] = t[1] ^ r[2] ^ BsRotRow2(t[2], kind);
    q[3] = t[2] ^ t[7] ^ r[3] ^ BsRotRow2(t[3], kind);
    q[4] = t[3] ^ t[7] ^ r[4] ^ BsRotRow2(t[4], kind);
    q[5] = t[4] ^ r[5] ^ BsRotRow2(t[5], kind);
    q[6] = t[5] ^ r[6] ^ BsRotRow2(t[6], kind);
    q[7] = t[6] ^ r[7] ^ BsRotRow2(t[7], kind);
}

static inline void BsAddRoundKey(uint64_t *q, const uint64_t *rk)
{
    for (uint32_t i = 0; i < MILENAGE_BS_PLANES; i++) {
        q[i] ^= rk[i];
    }
}

static inline void BsEncrypt(uint64_t *q, const uint64_t (*rk)[MILENAGE_BS_PLANES], uint32_t rounds, uint32_t kind)
{
    BsAddRoundKey(q, rk[0]);
    for (uint32_t round = 1; round < rounds; round++) {
        BsSubBytes(q);
        for (uint32_t i = 0; i < MILENAGE_BS_PLANES; i++) {
            q[i] = BsShiftRows(q[i], kind);
        }
        BsMixColumns(q, kind);
        BsAddRoundKey(q, rk[round]);
    }
    BsSubBytes(q);
    for (uint32_t i = 0; i < MILENAGE_BS_PLANES; i++) {
        q[i] = BsShiftRows(q[i], kind) ^ rk[rounds][i];
    }
}

/* Before BsOrtho, word 4 * (r & 1) + s holds the bytes of rows r and r + 2 of slot s, column by column. */
static void BsAesLoad(uint64_t *q, const uint8_t *const *blk)
{
    for (uint32_t s = 0; s < BS_AES_SLOTS; s++) {
        uint64_t even = 0;
        uint64_t odd = 0;
        for (uint32_t c = 0; c < 4; c++) {
            even |= ((uint64_t)blk[s][4 * c] | ((uint64_t)blk[s][4 * c + 2] << 8)) << (16 * c);
            odd |= ((uint64_t)blk[s][4 * c + 1] | ((uint64_t)blk[s][4 * c + 3] << 8)) << (16 * c);
        }
        q[s] = even;
        q[BS_AES_SLOTS + s] = odd;
    }
    BsOrtho(q);
}

static void BsAesStore(uint64_t *q, uint8_t *out, uint32_t blocks)
{
    BsOrtho(q);
    for (uint32_t s = 0; s < blocks; s++) {
        uint8_t *blk = out + MILENAGE_AES128_BLOCK_SIZE * s;
        for (uint32_t c = 0; c < 4; c++) {
            blk[4 * c] = (uint8_t)(q[s] >> (16 * c));
            blk[4 * c + 2] = (uint8_t)(q[s] >> (16 * c + 8));
            blk[4 * c + 1] = (uint8_t)(q[BS_AES_SLOTS + s] >> (16 * c));
            blk[4 * c + 3] = (uint8_t)(q[BS_AES_SLOTS + s] >> (16 * c + 8));
        }
    }
}

/* Before BsOrtho, word 2 * r + s holds the eight bytes of row r of slot s. */
static void BsR256Load(uint64_t *q, const uint8_t *const *blk)
{
    for (uint32_t s = 0; s < BS_R256_SLOTS; s++) {
        for (uint32_t r = 0; r < 4; r++) {
            uint64_t row = 0;
            for (uint32_t c = 0; c < 8; c++) {
                row |= (uint64_t)blk[s][4 * c + r] << (8 * c);
            }
            q[2 * r + s] = row;
        }
    }
    BsOrtho(q);
}

static void BsR256Store(uint64_t *q, uint8_t *out, uint32_t blocks)
{
    BsOrtho(q);
    for (uint32_t s = 0; s < blocks; s++) {
        uint8_t *blk = out + MILENAGE_R256_BLOCK_SIZE * s;
        for (uint32_t r = 0; r < 4; r++) {
            for (uint32_t c = 0; c < 8; c++) {
                blk[4 * c + r] = (uint8_t)(q[2 * r + s] >> (8 * c));
            }
        }
    }
}

/* S-box of the four bytes of w; q is caller-owned scratch that ends up holding key-dependent data. */
static uint32_t BsSubWord(uint64_t *q, uint32_t w)
{
    (void)memset(q, 0, MILENAGE_BS_PLANES * sizeof(uint64_t));
    q[0] = w;
    BsOrtho(q);
    BsSubBytes(q);
    BsOrtho(q);
    return (uint32_t)q[0];
}

/*
 * Rijndael key expansion for Nb = Nk = keyLen / 4 on little-endian words, i.e. byte 0 of a word is its first key
 * byte. The round keys are then bitsliced with the same key material in every block slot.
 */
static void BsExpandKey(MILENAGE_RoundKey *rk, const uint8_t *key, uint32_t keyLen, uint32_t rounds, uint32_t kind)
{
    uint8_t w[MILENAGE_R256_RK_SIZE];
    uint64_t q[MILENAGE_BS_PLANES];
    const uint8_t *blk[BS_AES_SLOTS];
    uint32_t nk = keyLen / 4;
    uint32_t rcon = 1;

    (void)memcpy(w, key, keyLen);
    for (uint32_t i = nk; i < nk * (rounds + 1); i++) {
        uint32_t t = GET_UINT32_LE(w, 4 * (i - 1));
        if (i % nk == 0) {
            t = BsSubWord(q, (t >> 8) | (t << 24)) ^ rcon;
            rcon = ((rcon << 1) ^ ((rcon >> 7) * 0x11b)) & 0xff;
        } else if (nk > 6 && i % nk == 4) {
            t = BsSubWord(q, t);
        }
        t ^= GET_UINT32_LE(w, 4 * (i - nk));
        PUT_UINT32_LE(t, w, 4 * i);
    }
    for (uint32_t round = 0; round <= rounds; round++) {
        for (uint32_t s = 0; s < BS_AES_SLOTS; s++) {
            blk[s] = w + keyLen * round;
        }
        if (kind == BS_R256) {
            BsR256Load(rk->bs[round], blk);
        } else {
            BsAesLoad(rk->bs[round], blk);
        }
    }
    BSL_SAL_CleanseData(w, sizeof(w));
    BSL_SAL_CleanseData(q, sizeof(q));
}

void MILENAGE_Aes128SetKeyBs(MILENAGE_RoundKey *rk, const uint8_t *key)
{
    BsExpandKey(rk, key, MILENAGE_AES128_KEY_SIZE, MILENAGE_AES128_ROUNDS, BS_AES);
}

void MILENAGE_Aes128EncryptBs(const MILENAGE_RoundKey *rk, const uint8_t *in, uint8_t *out, uint32_t blocks)
{
    uint64_t q[MILENAGE_BS_PLANES];
    const uint8_t *blk[BS_AES_SLOTS];
    uint32_t left = blocks;
    const uint8_t *src = in;
    uint8_t *dst = out;

    while (left > 0) {
        uint32_t n = (left < BS_AES_SLOTS) ? left : BS_AES_SLOTS;
        for (uint32_t s = 0; s < BS_AES_SLOTS; s++) {
            blk[s] = (s < n) ? src + MILENAGE_AES128_BLOCK_SIZE * s : g_zeroBlock;
        }
        BsAesLoad(q, blk);
        BsEncrypt(q, rk->bs, MILENAGE_AES128_ROUNDS, BS_AES);
        BsAesStore(q, dst, n);
        src += MILENAGE_AES128_BLOCK_SIZE * n;
        dst += MILENAGE_AES128_BLOCK_SIZE * n;
        left -= n;
    }
    BSL_SAL_CleanseData(q, sizeof(q));
}

void MILENAGE_R256SetKeyBs(MILENAGE_RoundKey *rk, const uint8_t *key)
{
    BsExpandKey(rk, key, MILENAGE_R256_KEY_SIZE, MILENAGE_R256_ROUNDS, BS_R256);
}

void MILENAGE_R256EncryptBs(const MILENAGE_RoundKey *rk, const uint8_t *in, uint8_t *out, uint32_t blocks)
{
    uint64_t q[MILENAGE_BS_PLANES];
    const uint8_t *blk[BS_R256_SLOTS];
    uint32_t left = blocks;
    const uint8_t *src = in;
    uint8_t *dst = out;

    while (left > 0) {
        uint32_t n = (left < BS_R256_SLOTS) ? left : BS_R256_SLOTS;
        for (uint32_t s = 0; s < BS_R256_SLOTS; s++) {
            blk[s] = (s < n) ? src + MILENAGE_R256_BLOCK_SIZE * s : g_zeroBlock;
        }
        BsR256Load(q, blk);
        BsEncrypt(q, rk->bs, MILENAGE_R256_ROUNDS, BS_R256);
        BsR256Store(q, dst, n);
        src += MILENAGE_R256_BLOCK_SIZE * n;
        dst += MILENAGE_R256_BLOCK_SIZE * n;
        left -= n;
    }
    BSL_SAL_CleanseData(q, sizeof(q));
}

#endif /* HITLS_CRYPTO_MILENAGE */
