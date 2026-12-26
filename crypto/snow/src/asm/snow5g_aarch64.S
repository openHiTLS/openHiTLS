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

#include "crypt_arm.h"
CRYPT_AARCH64_ARCH_CRYPTO

/*
 * SNOW 5G (3GPP TS 35.240) for ARMv8 with the AES extension.
 *
 * The two AES rounds of the FSM are computed with AESE/AESMC and everything else with NEON, so the code has
 * neither data dependent memory accesses nor data dependent branches.
 *
 * Offsets in CRYPT_SNOW5G_Ctx: lfsrA 0, lfsrB 32, r1 64, r2 80, r3 96, key 112.
 *
 *   x0          ctx
 *   x1, x2      in, out
 *   w3          number of 16-byte blocks
 *   v0, v1      (a0..a7), (a8..a15); the two registers swap their roles every round
 *   v2, v3      (b0..b7), (b8..b15); the two registers swap their roles every round
 *   v4, v5, v6  R1, R2, R3; the roles rotate every round
 *   v7          zero, used as the AES round key
 *   v16         byte permutation sigma
 *   v17, v18    feedback constants of LFSR-A and LFSR-B
 *   v19..v25    temporaries
 */

#define SNOW5G_CTX_FSM  64
#define SNOW5G_CTX_KEY  112

CRYPT_AARCH64_RODATA_SECTION
.balign 16
.Lsnow5g_sigma:
    .byte   0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15

.text

/*
 * One round of the cipher.
 * In:  AL = (a0..a7), AH = (a8..a15), BL = (b0..b7), BH = (b8..b15) and the FSM in R1, R2, R3.
 * Out: Z = (R1 + T1) ^ R2. The next state is AH = (a0..a7), AL = (a8..a15), BH = (b0..b7), BL = (b8..b15),
 *      R3 = next R1, R1 = next R2 and R2 = next R3.
 */
.macro SNOW5G_ROUND AL, AH, BL, BH, R1, R2, R3, Z
    add     \Z\().8h, \R1\().8h, \BH\().8h
    eor     \R3\().16b, \R3\().16b, \AH\().16b
    sshr    v19.8h, \AL\().8h, #15
    shl     v20.8h, \AL\().8h, #1
    eor     \Z\().16b, \Z\().16b, \R2\().16b
    add     \R3\().8h, \R3\().8h, \R2\().8h
    sshr    v21.8h, \BL\().8h, #15
    shl     v22.8h, \BL\().8h, #1
    aese    \R2\().16b, v7.16b
    aesmc   \R2\().16b, \R2\().16b
    tbl     \R3\().16b, {\R3\().16b}, v16.16b
    aese    \R1\().16b, v7.16b
    aesmc   \R1\().16b, \R1\().16b
    ext     v23.16b, \AL\().16b, \AH\().16b, #14        // (a7..a14)
    and     v19.16b, v19.16b, v17.16b
    and     v21.16b, v21.16b, v18.16b
    eor     v20.16b, v20.16b, \BL\().16b
    eor     v22.16b, v22.16b, \AL\().16b
    eor     v19.16b, v19.16b, v23.16b
    eor     v21.16b, v21.16b, \BH\().16b
    eor     \AL\().16b, v20.16b, v19.16b                // a[16 + i] = x * a[i] + b[i] + a[i + 7]
    eor     \BL\().16b, v22.16b, v21.16b                // b[16 + i] = x * b[i] + a[i] + b[i + 8]
.endm

// Initialization round: the FSM output is fed back to (a8..a15).
.macro SNOW5G_INIT_ROUND AL, AH, BL, BH, R1, R2, R3
    SNOW5G_ROUND \AL, \AH, \BL, \BH, \R1, \R2, \R3, v24
    eor     \AL\().16b, \AL\().16b, v24.16b
.endm

.macro SNOW5G_INIT_6ROUNDS
    SNOW5G_INIT_ROUND v0, v1, v2, v3, v4, v5, v6
    SNOW5G_INIT_ROUND v1, v0, v3, v2, v6, v4, v5
    SNOW5G_INIT_ROUND v0, v1, v2, v3, v5, v6, v4
    SNOW5G_INIT_ROUND v1, v0, v3, v2, v4, v5, v6
    SNOW5G_INIT_ROUND v0, v1, v2, v3, v6, v4, v5
    SNOW5G_INIT_ROUND v1, v0, v3, v2, v5, v6, v4
.endm

// Keystream round: out = in ^ z.
.macro SNOW5G_CRYPT_ROUND AL, AH, BL, BH, R1, R2, R3
    SNOW5G_ROUND \AL, \AH, \BL, \BH, \R1, \R2, \R3, v24
    ld1     {v25.16b}, [x1], #16
    eor     v25.16b, v25.16b, v24.16b
    st1     {v25.16b}, [x2], #16
.endm

.macro SNOW5G_LOAD_CONST
    CRYPT_AARCH64_GET_RELA(x4, .Lsnow5g_sigma)
    mov     w5, #0x4a6d
    mov     w6, #0xcc87
    ld1     {v16.16b}, [x4]
    dup     v17.8h, w5
    dup     v18.8h, w6
    movi    v7.16b, #0
.endm

.macro SNOW5G_LOAD_STATE
    mov     x4, x0
    ld1     {v0.8h, v1.8h, v2.8h, v3.8h}, [x4], #64
    ld1     {v4.4s, v5.4s, v6.4s}, [x4]
.endm

.macro SNOW5G_STORE_STATE AL, AH, BL, BH, R1, R2, R3
    mov     x4, x0
    st1     {\AL\().8h}, [x4], #16
    st1     {\AH\().8h}, [x4], #16
    st1     {\BL\().8h}, [x4], #16
    st1     {\BH\().8h}, [x4], #16
    st1     {\R1\().4s}, [x4], #16
    st1     {\R2\().4s}, [x4], #16
    st1     {\R3\().4s}, [x4]
.endm

// Do not leave the cipher state or the keystream in the registers.
.macro SNOW5G_CLEAR_REGS
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    movi    v3.16b, #0
    movi    v4.16b, #0
    movi    v5.16b, #0
    movi    v6.16b, #0
    movi    v19.16b, #0
    movi    v20.16b, #0
    movi    v21.16b, #0
    movi    v22.16b, #0
    movi    v23.16b, #0
    movi    v24.16b, #0
    movi    v25.16b, #0
.endm

/**
 * Function description: runs the 16 initialization rounds on the key/IV loaded state.
 * Function prototype: void SNOW5G_InitCore(CRYPT_SNOW5G_Ctx *ctx);
 * Input register:
 *        x0: Pointer to the context. The LFSRs are loaded, the FSM is zero and the key is stored.
 * Change register: x4-x6, v0-v7, v16-v25
 */
CRYPT_AARCH64_FUNC_START(SNOW5G_InitCore)
AARCH64_PACIASP
    SNOW5G_LOAD_CONST
    SNOW5G_LOAD_STATE
    add     x5, x0, #SNOW5G_CTX_KEY

    SNOW5G_INIT_6ROUNDS
    SNOW5G_INIT_6ROUNDS
    SNOW5G_INIT_ROUND v0, v1, v2, v3, v4, v5, v6
    SNOW5G_INIT_ROUND v1, v0, v3, v2, v6, v4, v5
    ld1     {v25.16b}, [x5], #16
    SNOW5G_INIT_ROUND v0, v1, v2, v3, v5, v6, v4
    eor     v4.16b, v4.16b, v25.16b                     // R1 ^= key[0..15] after the 15th round
    ld1     {v25.16b}, [x5]
    SNOW5G_INIT_ROUND v1, v0, v3, v2, v4, v5, v6
    eor     v6.16b, v6.16b, v25.16b                     // R1 ^= key[16..31] after the 16th round

    SNOW5G_STORE_STATE v0, v1, v2, v3, v6, v4, v5
    SNOW5G_CLEAR_REGS
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(SNOW5G_InitCore)

/**
 * Function description: out = in ^ keystream for whole blocks.
 * Function prototype: void SNOW5G_CryptBlocks(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *in, uint8_t *out,
 *                                             uint32_t blocks);
 * Input register:
 *        x0: Pointer to the context.
 *        x1: Pointer to the input.
 *        x2: Pointer to the output. It may overlap the input as long as it does not start behind it.
 *        w3: Number of 16-byte blocks.
 * Change register: x1-x6, v0-v7, v16-v25
 */
CRYPT_AARCH64_FUNC_START(SNOW5G_CryptBlocks)
AARCH64_PACIASP
    cbz     w3, .Lsnow5g_ret
    SNOW5G_LOAD_CONST
    SNOW5G_LOAD_STATE

.Lsnow5g_loop:
    SNOW5G_CRYPT_ROUND v0, v1, v2, v3, v4, v5, v6
    subs    w3, w3, #1
    b.eq    .Lsnow5g_end1
    SNOW5G_CRYPT_ROUND v1, v0, v3, v2, v6, v4, v5
    subs    w3, w3, #1
    b.eq    .Lsnow5g_end2
    SNOW5G_CRYPT_ROUND v0, v1, v2, v3, v5, v6, v4
    subs    w3, w3, #1
    b.eq    .Lsnow5g_end3
    SNOW5G_CRYPT_ROUND v1, v0, v3, v2, v4, v5, v6
    subs    w3, w3, #1
    b.eq    .Lsnow5g_end4
    SNOW5G_CRYPT_ROUND v0, v1, v2, v3, v6, v4, v5
    subs    w3, w3, #1
    b.eq    .Lsnow5g_end5
    SNOW5G_CRYPT_ROUND v1, v0, v3, v2, v5, v6, v4
    subs    w3, w3, #1
    b.ne    .Lsnow5g_loop

    SNOW5G_STORE_STATE v0, v1, v2, v3, v4, v5, v6
    b       .Lsnow5g_clear
.Lsnow5g_end1:
    SNOW5G_STORE_STATE v1, v0, v3, v2, v6, v4, v5
    b       .Lsnow5g_clear
.Lsnow5g_end2:
    SNOW5G_STORE_STATE v0, v1, v2, v3, v5, v6, v4
    b       .Lsnow5g_clear
.Lsnow5g_end3:
    SNOW5G_STORE_STATE v1, v0, v3, v2, v4, v5, v6
    b       .Lsnow5g_clear
.Lsnow5g_end4:
    SNOW5G_STORE_STATE v0, v1, v2, v3, v6, v4, v5
    b       .Lsnow5g_clear
.Lsnow5g_end5:
    SNOW5G_STORE_STATE v1, v0, v3, v2, v5, v6, v4
.Lsnow5g_clear:
    SNOW5G_CLEAR_REGS
.Lsnow5g_ret:
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(SNOW5G_CryptBlocks)

#endif // HITLS_CRYPTO_SNOW5G
