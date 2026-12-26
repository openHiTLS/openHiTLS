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
#ifdef HITLS_CRYPTO_MILENAGE_ARMV8

#include "crypt_arm.h"

CRYPT_AARCH64_ARCH_CRYPTO

/*
 * Kernel block ciphers of MILENAGE (AES-128) and MILENAGE-256 (Rijndael with 256-bit block and key) on the ARMv8
 * Crypto Extension. The code has no branch or memory address that depends on key or data and only uses
 * instructions whose timing is data-independent under FEAT_DIT, which the callers enable where the CPU has it, so
 * the kernels are constant-time. Vectors are only moved with byte-wise ld1/st1 and all constants are byte tables,
 * which keeps the code independent of the byte order.
 *
 * Rijndael-256 on the AES instructions: SubBytes commutes with every byte permutation and MixColumns works on
 * single columns, so a round on the 32-byte state S is, for each 16-byte half X of P(S),
 *     aesmc(aese(X, 0)) ^ rk        with P = InvShiftRows(AES, per half) o ShiftRows(Rijndael-256).
 * P is linear, hence P(S ^ rk) = P(S) ^ P(rk): the key schedule stores P(rk[i]) for every round key but the last,
 * the state is kept without the pending AddRoundKey and that AddRoundKey is done by the next aese for free:
 *     U[0] = plaintext, U[i + 1] = aesmc(aese(P(U[i]), P(rk[i]))),
 *     ciphertext = aese(P(U[Nr - 1]), P(rk[Nr - 1])) ^ rk[Nr].
 * P reads both halves, so it is one two-register tbl per half.
 */

CRYPT_AARCH64_RODATA_SECTION
.p2align  4
.Lmilenage_rot_word:
.byte   13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12
.Lmilenage_r256_perm:
.byte   0, 17, 22, 23, 4, 5, 26, 27, 8, 9, 14, 31, 12, 13, 18, 19
.byte   16, 1, 6, 7, 20, 21, 10, 11, 24, 25, 30, 15, 28, 29, 2, 3

/*
 *  Macro description: one step of the Rijndael key schedule on four consecutive words.
 *  Input register:
 *      w:    the four words w[i - Nk] .. w[i - Nk + 3]
 *      t:    SubWord result (already combined with the round constant where needed) in every column
 *      zero: all-zero vector
 *  Modify the register: w tmp
 *  Output register:
 *      w:    the four words w[i] .. w[i + 3]
 */
.macro KS_STEP w, t, tmp, zero
    ext     \tmp\().16b, \zero\().16b, \w\().16b, #12
    eor     \w\().16b, \w\().16b, \tmp\().16b
    ext     \tmp\().16b, \zero\().16b, \tmp\().16b, #12
    eor     \w\().16b, \w\().16b, \tmp\().16b
    ext     \tmp\().16b, \zero\().16b, \tmp\().16b, #12
    eor     \w\().16b, \w\().16b, \tmp\().16b
    eor     \w\().16b, \w\().16b, \t\().16b
.endm

/*
 *  Macro description: multiply the round constant by x in GF(2^8).
 *  Input register:
 *      rcon: round constant in the first byte of every column
 *      poly: 0x1b in every byte
 *  Modify the register: rcon tmp
 */
.macro KS_NEXT_RCON rcon, poly, tmp
    sshr    \tmp\().16b, \rcon\().16b, #7
    shl     \rcon\().16b, \rcon\().16b, #1
    and     \tmp\().16b, \tmp\().16b, \poly\().16b
    eor     \rcon\().16b, \rcon\().16b, \tmp\().16b
.endm

.macro AES_LOAD blk
    .ifnb \blk
    ld1     {\blk\().16b}, [x1], #16
    .endif
.endm

.macro AES_STORE blk
    .ifnb \blk
    st1     {\blk\().16b}, [x2], #16
    .endif
.endm

.macro AES_ROUND key, blk
    .ifnb \blk
    aese    \blk\().16b, \key\().16b
    aesmc   \blk\().16b, \blk\().16b
    .endif
.endm

.macro AES_ROUND_LAST key, last, blk
    .ifnb \blk
    aese    \blk\().16b, \key\().16b
    eor     \blk\().16b, \blk\().16b, \last\().16b
    .endif
.endm

/*
 *  Macro description: AES-128 encryption of up to eight blocks in parallel.
 *  Input register:
 *      x0: round keys
 *      x1: input, advanced by the macro
 *      x2: output, advanced by the macro
 *  Modify the register: x1 x2 x4 w5 v16 v17 and the block registers
 */
.macro AES128_ENC_BLOCKS b0, b1, b2, b3, b4, b5, b6, b7
    AES_LOAD \b0
    AES_LOAD \b1
    AES_LOAD \b2
    AES_LOAD \b3
    AES_LOAD \b4
    AES_LOAD \b5
    AES_LOAD \b6
    AES_LOAD \b7
    mov     x4, x0
    mov     w5, #9
1:
    ld1     {v16.16b}, [x4], #16
    subs    w5, w5, #1
    AES_ROUND v16, \b0
    AES_ROUND v16, \b1
    AES_ROUND v16, \b2
    AES_ROUND v16, \b3
    AES_ROUND v16, \b4
    AES_ROUND v16, \b5
    AES_ROUND v16, \b6
    AES_ROUND v16, \b7
    b.ne    1b
    ld1     {v16.16b, v17.16b}, [x4]
    AES_ROUND_LAST v16, v17, \b0
    AES_ROUND_LAST v16, v17, \b1
    AES_ROUND_LAST v16, v17, \b2
    AES_ROUND_LAST v16, v17, \b3
    AES_ROUND_LAST v16, v17, \b4
    AES_ROUND_LAST v16, v17, \b5
    AES_ROUND_LAST v16, v17, \b6
    AES_ROUND_LAST v16, v17, \b7
    AES_STORE \b0
    AES_STORE \b1
    AES_STORE \b2
    AES_STORE \b3
    AES_STORE \b4
    AES_STORE \b5
    AES_STORE \b6
    AES_STORE \b7
.endm

.macro R256_LOAD r0, r1
    .ifnb \r0
    ld1     {\r0\().16b, \r1\().16b}, [x1], #32
    .endif
.endm

.macro R256_STORE r0, r1
    .ifnb \r0
    st1     {\r0\().16b, \r1\().16b}, [x2], #32
    .endif
.endm

/*
 *  Macro description: Rijndael-256 round. A block owns three consecutive registers; the state moves from
 *                     (r0, r1) to (r1, r2) so that both tbl tables and the result are consecutive registers
 *                     and every aese/aesmc pair works in place.
 *  Input register:
 *      klo, khi: P(round key)
 *      v28, v29: P
 */
.macro R256_ROUND_UP klo, khi, r0, r1, r2
    .ifnb \r0
    tbl     \r2\().16b, {\r0\().16b, \r1\().16b}, v29.16b
    tbl     \r1\().16b, {\r0\().16b, \r1\().16b}, v28.16b
    aese    \r1\().16b, \klo\().16b
    aesmc   \r1\().16b, \r1\().16b
    aese    \r2\().16b, \khi\().16b
    aesmc   \r2\().16b, \r2\().16b
    .endif
.endm

/* Rijndael-256 round that moves the state from (r1, r2) back to (r0, r1). */
.macro R256_ROUND_DOWN klo, khi, r0, r1, r2
    .ifnb \r0
    tbl     \r0\().16b, {\r1\().16b, \r2\().16b}, v28.16b
    tbl     \r1\().16b, {\r1\().16b, \r2\().16b}, v29.16b
    aese    \r0\().16b, \klo\().16b
    aesmc   \r0\().16b, \r0\().16b
    aese    \r1\().16b, \khi\().16b
    aesmc   \r1\().16b, \r1\().16b
    .endif
.endm

/* Last Rijndael-256 round, from (r1, r2) to (r0, r1): no MixColumns, plain last round key in (llo, lhi). */
.macro R256_ROUND_LAST klo, khi, llo, lhi, r0, r1, r2
    .ifnb \r0
    tbl     \r0\().16b, {\r1\().16b, \r2\().16b}, v28.16b
    tbl     \r1\().16b, {\r1\().16b, \r2\().16b}, v29.16b
    aese    \r0\().16b, \klo\().16b
    eor     \r0\().16b, \r0\().16b, \llo\().16b
    aese    \r1\().16b, \khi\().16b
    eor     \r1\().16b, \r1\().16b, \lhi\().16b
    .endif
.endm

/*
 *  Macro description: Rijndael-256 encryption of up to six blocks in parallel.
 *  Input register:
 *      x0: round keys as written by MILENAGE_R256SetKeyArmv8
 *      x1: input, advanced by the macro
 *      x2: output, advanced by the macro
 *      v28, v29: P
 *  Modify the register: x1 x2 x4 w5 v6 v7 v30 v31 and the block registers
 */
.macro R256_ENC_BLOCKS a0, a1, a2, b0, b1, b2, c0, c1, c2, d0, d1, d2, e0, e1, e2, f0, f1, f2
    R256_LOAD \a0, \a1
    R256_LOAD \b0, \b1
    R256_LOAD \c0, \c1
    R256_LOAD \d0, \d1
    R256_LOAD \e0, \e1
    R256_LOAD \f0, \f1
    mov     x4, x0
    mov     w5, #6
1:
    ld1     {v30.16b, v31.16b}, [x4], #32
    R256_ROUND_UP v30, v31, \a0, \a1, \a2
    R256_ROUND_UP v30, v31, \b0, \b1, \b2
    R256_ROUND_UP v30, v31, \c0, \c1, \c2
    R256_ROUND_UP v30, v31, \d0, \d1, \d2
    R256_ROUND_UP v30, v31, \e0, \e1, \e2
    R256_ROUND_UP v30, v31, \f0, \f1, \f2
    ld1     {v30.16b, v31.16b}, [x4], #32
    subs    w5, w5, #1
    R256_ROUND_DOWN v30, v31, \a0, \a1, \a2
    R256_ROUND_DOWN v30, v31, \b0, \b1, \b2
    R256_ROUND_DOWN v30, v31, \c0, \c1, \c2
    R256_ROUND_DOWN v30, v31, \d0, \d1, \d2
    R256_ROUND_DOWN v30, v31, \e0, \e1, \e2
    R256_ROUND_DOWN v30, v31, \f0, \f1, \f2
    b.ne    1b
    ld1     {v30.16b, v31.16b}, [x4], #32
    R256_ROUND_UP v30, v31, \a0, \a1, \a2
    R256_ROUND_UP v30, v31, \b0, \b1, \b2
    R256_ROUND_UP v30, v31, \c0, \c1, \c2
    R256_ROUND_UP v30, v31, \d0, \d1, \d2
    R256_ROUND_UP v30, v31, \e0, \e1, \e2
    R256_ROUND_UP v30, v31, \f0, \f1, \f2
    ld1     {v30.16b, v31.16b}, [x4], #32
    ld1     {v6.16b, v7.16b}, [x4]
    R256_ROUND_LAST v30, v31, v6, v7, \a0, \a1, \a2
    R256_ROUND_LAST v30, v31, v6, v7, \b0, \b1, \b2
    R256_ROUND_LAST v30, v31, v6, v7, \c0, \c1, \c2
    R256_ROUND_LAST v30, v31, v6, v7, \d0, \d1, \d2
    R256_ROUND_LAST v30, v31, v6, v7, \e0, \e1, \e2
    R256_ROUND_LAST v30, v31, v6, v7, \f0, \f1, \f2
    R256_STORE \a0, \a1
    R256_STORE \b0, \b1
    R256_STORE \c0, \c1
    R256_STORE \d0, \d1
    R256_STORE \e0, \e1
    R256_STORE \f0, \f1
.endm

.text

/*
 *  Function description: AES-128 key expansion.
 *  Function prototype: void MILENAGE_Aes128SetKeyArmv8(uint8_t *rk, const uint8_t *key);
 *  Input register:
 *      x0: 176-byte round key buffer
 *      x1: 16-byte key
 *  Modify the register: x0 w2 x3 v0 v2-v7
 */
CRYPT_AARCH64_FUNC_START(MILENAGE_Aes128SetKeyArmv8)
AARCH64_PACIASP
    CRYPT_AARCH64_GET_RELA(x3, .Lmilenage_rot_word)
    ld1     {v0.16b}, [x1]
    ld1     {v4.16b}, [x3]
    movi    v2.16b, #0
    movi    v3.4s, #1
    movi    v5.16b, #0x1b
    mov     w2, #10
.Lmilenage_aes128_setkey_loop:
    st1     {v0.16b}, [x0], #16
    tbl     v6.16b, {v0.16b}, v4.16b
    aese    v6.16b, v2.16b
    eor     v6.16b, v6.16b, v3.16b
    KS_STEP v0, v6, v7, v2
    KS_NEXT_RCON v3, v5, v7
    subs    w2, w2, #1
    b.ne    .Lmilenage_aes128_setkey_loop
    st1     {v0.16b}, [x0]
    movi    v0.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(MILENAGE_Aes128SetKeyArmv8)

/*
 *  Function description: AES-128 encryption of whole blocks, up to eight blocks in parallel.
 *  Function prototype: void MILENAGE_Aes128EncryptArmv8(const uint8_t *rk, const uint8_t *in, uint8_t *out,
 *                                                       uint32_t blocks);
 *  Input register:
 *      x0: round keys
 *      x1: input
 *      x2: output, may be the same buffer as the input
 *      w3: number of blocks
 *  Modify the register: x1-x5 v0-v7 v16 v17
 */
CRYPT_AARCH64_FUNC_START(MILENAGE_Aes128EncryptArmv8)
AARCH64_PACIASP
    cbz     w3, .Lmilenage_aes128_ret
.Lmilenage_aes128_loop:
    cmp     w3, #8
    b.lo    .Lmilenage_aes128_tail
    AES128_ENC_BLOCKS v0, v1, v2, v3, v4, v5, v6, v7
    subs    w3, w3, #8
    b.ne    .Lmilenage_aes128_loop
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_tail:
    cmp     w3, #4
    b.lo    .Lmilenage_aes128_lt4
    b.eq    .Lmilenage_aes128_4
    cmp     w3, #6
    b.lo    .Lmilenage_aes128_5
    b.eq    .Lmilenage_aes128_6
    AES128_ENC_BLOCKS v0, v1, v2, v3, v4, v5, v6
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_6:
    AES128_ENC_BLOCKS v0, v1, v2, v3, v4, v5
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_5:
    AES128_ENC_BLOCKS v0, v1, v2, v3, v4
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_4:
    AES128_ENC_BLOCKS v0, v1, v2, v3
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_lt4:
    cmp     w3, #2
    b.lo    .Lmilenage_aes128_1
    b.eq    .Lmilenage_aes128_2
    AES128_ENC_BLOCKS v0, v1, v2
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_2:
    AES128_ENC_BLOCKS v0, v1
    b       .Lmilenage_aes128_done
.Lmilenage_aes128_1:
    AES128_ENC_BLOCKS v0
.Lmilenage_aes128_done:
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    movi    v3.16b, #0
    movi    v4.16b, #0
    movi    v5.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
    movi    v16.16b, #0
    movi    v17.16b, #0
.Lmilenage_aes128_ret:
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(MILENAGE_Aes128EncryptArmv8)

/*
 *  Function description: Rijndael-256 key expansion for a 256-bit key. The round keys 0..13 are stored as
 *                        P(round key), the last one is stored unchanged.
 *  Function prototype: void MILENAGE_R256SetKeyArmv8(uint8_t *rk, const uint8_t *key);
 *  Input register:
 *      x0: 480-byte round key buffer
 *      x1: 32-byte key
 *  Modify the register: x0 w2 x3 v0-v7 v16 v17 v28 v29
 */
CRYPT_AARCH64_FUNC_START(MILENAGE_R256SetKeyArmv8)
AARCH64_PACIASP
    CRYPT_AARCH64_GET_RELA(x3, .Lmilenage_rot_word)
    ld1     {v0.16b, v1.16b}, [x1]
    ld1     {v4.16b}, [x3], #16
    ld1     {v28.16b, v29.16b}, [x3]
    movi    v2.16b, #0
    movi    v3.4s, #1
    movi    v5.16b, #0x1b
    mov     w2, #14
.Lmilenage_r256_setkey_loop:
    tbl     v16.16b, {v0.16b, v1.16b}, v28.16b
    tbl     v17.16b, {v0.16b, v1.16b}, v29.16b
    st1     {v16.16b, v17.16b}, [x0], #32
    tbl     v6.16b, {v1.16b}, v4.16b
    aese    v6.16b, v2.16b
    eor     v6.16b, v6.16b, v3.16b
    KS_STEP v0, v6, v7, v2
    dup     v6.4s, v0.s[3]
    aese    v6.16b, v2.16b
    KS_STEP v1, v6, v7, v2
    KS_NEXT_RCON v3, v5, v7
    subs    w2, w2, #1
    b.ne    .Lmilenage_r256_setkey_loop
    st1     {v0.16b, v1.16b}, [x0]
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
    movi    v16.16b, #0
    movi    v17.16b, #0
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(MILENAGE_R256SetKeyArmv8)

/*
 *  Function description: Rijndael-256 encryption of whole blocks, up to six blocks in parallel.
 *  Function prototype: void MILENAGE_R256EncryptArmv8(const uint8_t *rk, const uint8_t *in, uint8_t *out,
 *                                                     uint32_t blocks);
 *  Input register:
 *      x0: round keys as written by MILENAGE_R256SetKeyArmv8
 *      x1: input
 *      x2: output, may be the same buffer as the input
 *      w3: number of blocks
 *  Modify the register: x1-x6 v0-v7 v16-v31
 */
CRYPT_AARCH64_FUNC_START(MILENAGE_R256EncryptArmv8)
AARCH64_PACIASP
    cbz     w3, .Lmilenage_r256_ret
    CRYPT_AARCH64_GET_RELA(x6, .Lmilenage_r256_perm)
    ld1     {v28.16b, v29.16b}, [x6]
.Lmilenage_r256_loop:
    cmp     w3, #6
    b.lo    .Lmilenage_r256_tail
    R256_ENC_BLOCKS v0, v1, v2, v3, v4, v5, v16, v17, v18, v19, v20, v21, v22, v23, v24, v25, v26, v27
    subs    w3, w3, #6
    b.ne    .Lmilenage_r256_loop
    b       .Lmilenage_r256_done
.Lmilenage_r256_tail:
    cmp     w3, #3
    b.lo    .Lmilenage_r256_lt3
    b.eq    .Lmilenage_r256_3
    cmp     w3, #5
    b.lo    .Lmilenage_r256_4
    R256_ENC_BLOCKS v0, v1, v2, v3, v4, v5, v16, v17, v18, v19, v20, v21, v22, v23, v24
    b       .Lmilenage_r256_done
.Lmilenage_r256_4:
    R256_ENC_BLOCKS v0, v1, v2, v3, v4, v5, v16, v17, v18, v19, v20, v21
    b       .Lmilenage_r256_done
.Lmilenage_r256_3:
    R256_ENC_BLOCKS v0, v1, v2, v3, v4, v5, v16, v17, v18
    b       .Lmilenage_r256_done
.Lmilenage_r256_lt3:
    cmp     w3, #2
    b.lo    .Lmilenage_r256_1
    R256_ENC_BLOCKS v0, v1, v2, v3, v4, v5
    b       .Lmilenage_r256_done
.Lmilenage_r256_1:
    R256_ENC_BLOCKS v0, v1, v2
.Lmilenage_r256_done:
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    movi    v3.16b, #0
    movi    v4.16b, #0
    movi    v5.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
    movi    v16.16b, #0
    movi    v17.16b, #0
    movi    v18.16b, #0
    movi    v19.16b, #0
    movi    v20.16b, #0
    movi    v21.16b, #0
    movi    v22.16b, #0
    movi    v23.16b, #0
    movi    v24.16b, #0
    movi    v25.16b, #0
    movi    v26.16b, #0
    movi    v27.16b, #0
    movi    v30.16b, #0
    movi    v31.16b, #0
.Lmilenage_r256_ret:
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(MILENAGE_R256EncryptArmv8)

/*
 * PSTATE.DIT of ARMv8.4 FEAT_DIT. The system register accesses are written as instruction words so that the file
 * also assembles for the ARMv8.0 baseline.
 */
#define MILENAGE_MRS_X0_DIT     .inst 0xd53b42a0
#define MILENAGE_MSR_DIT_X0     .inst 0xd51b42a0
#define MILENAGE_MSR_DIT_1      .inst 0xd503415f
#define MILENAGE_PSTATE_DIT     0x1000000

/*
 *  Function description: set PSTATE.DIT.
 *  Function prototype: uint64_t MILENAGE_DitEnableArmv8(void);
 *  Output register:
 *      x0: token for MILENAGE_DitRestoreArmv8, the previous PSTATE.DIT with bit 0 set
 */
CRYPT_AARCH64_FUNC_START(MILENAGE_DitEnableArmv8)
AARCH64_PACIASP
    MILENAGE_MRS_X0_DIT
    MILENAGE_MSR_DIT_1
    orr     x0, x0, #1
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(MILENAGE_DitEnableArmv8)

/*
 *  Function description: restore PSTATE.DIT.
 *  Function prototype: void MILENAGE_DitRestoreArmv8(uint64_t token);
 *  Input register:
 *      x0: token returned by MILENAGE_DitEnableArmv8
 *  Modify the register: x0
 */
CRYPT_AARCH64_FUNC_START(MILENAGE_DitRestoreArmv8)
AARCH64_PACIASP
    and     x0, x0, #MILENAGE_PSTATE_DIT
    MILENAGE_MSR_DIT_X0
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(MILENAGE_DitRestoreArmv8)

#ifndef __APPLE__
    .section .note.GNU-stack,"",@progbits
#endif

#endif
