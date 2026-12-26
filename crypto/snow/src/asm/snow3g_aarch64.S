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

#include "crypt_arm.h"
CRYPT_AARCH64_ARCH_CRYPTO

/*
 * SNOW 3G for ARMv8 with the AES extension.
 *
 * The code has neither data dependent memory accesses nor data dependent branches:
 *   - S1 is AESE + AESMC on words whose bytes were arranged with the inverse ShiftRows permutation.
 *   - S2 looks the S-box SQ up with TBL in a 256-byte table that is held in v16-v31. The table stores
 *     SubBytes^-1(SQ(x)), so AESE turns the looked up bytes into SQ(x) and AESMC applies the MixColumn step. AESMC
 *     reduces by 0x1b where S2 reduces by 0x69, which is corrected with 0x72 wherever a doubled byte overflowed.
 *   - MULalpha and DIValpha are four multiplications by constants in GF(2^8) each. They are computed with PMULL
 *     and a Montgomery reduction modulo x^8 + x^7 + x^5 + x^3 + 1.
 *
 * The cipher is clocked three times per iteration. With R1, R2, R3 = a0, b0, c0 at clock t:
 *     a1 = b0 + (c0 ^ s[t+5])
 *     b1, b2 = S1(a0), S1(a1)
 *     c1, c2, c3 = S2(b0), S2(b1), S2(b2)
 *     a2, a3 = b1 + (c1 ^ s[t+6]), b2 + (c2 ^ s[t+7])
 *     b3 = S1(a2)
 * so that the three S2 evaluations share one table lookup.
 *
 * Offsets in CRYPT_SNOW3G_Ctx: lfsr 0, fsm 64.
 *
 *   x0          ctx
 *   x1, x2      in, out
 *   w3          number of 12-byte blocks
 *   x4, x5      constants and the cursor into them
 *   v0..v3      s[t]..s[t+15]
 *   v4          lane 3: R1 (after SNOW3G_FSM: R1 at clocks t..t+3)
 *   v6          R2 in every lane
 *   v8          lane 3: R3 ^ s[t+5]
 *   v15         zero
 *   v16..v31    S-box table
 *   v5, v7, v9..v14  temporaries (after SNOW3G_FSM v5 holds R2 at clocks t..t+2)
 */

#define SNOW3G_CTX_FSM  64
#define SNOW3G_CTX_S5   20

CRYPT_AARCH64_RODATA_SECTION
.balign 64
.Lsnow3g_sq:
    .byte   0xc2, 0xa6, 0x8f, 0x0a, 0x0d, 0xbe, 0xa7, 0x08, 0x1d, 0x99, 0x45, 0x59, 0x13, 0xd2, 0x11, 0x9f
    .byte   0xae, 0xe6, 0xd4, 0xa4, 0x92, 0x8d, 0x58, 0xc1, 0xd0, 0x97, 0xc8, 0x84, 0x9d, 0x4f, 0xbc, 0x3b
    .byte   0x2d, 0xeb, 0x27, 0x53, 0x72, 0x4e, 0xe3, 0xee, 0xda, 0x7f, 0xaa, 0x4d, 0x5c, 0x2f, 0x44, 0xdb
    .byte   0x3e, 0x3a, 0x67, 0xc5, 0xc3, 0x6a, 0x16, 0x4c, 0x38, 0xcc, 0xd7, 0xdd, 0x70, 0x62, 0xf2, 0x19
    .byte   0x10, 0x09, 0x98, 0x4b, 0x61, 0xc9, 0x86, 0x03, 0xa8, 0x6b, 0x5a, 0x33, 0x6e, 0x54, 0x5d, 0x8c
    .byte   0x41, 0x1a, 0xf7, 0xf6, 0x82, 0xc6, 0xf8, 0x80, 0xc0, 0xc7, 0xfe, 0xb3, 0x65, 0x2c, 0x7b, 0xba
    .byte   0xb4, 0xfc, 0x2a, 0x22, 0x0c, 0x73, 0xf5, 0x5f, 0x64, 0x68, 0x2e, 0x94, 0xb2, 0x24, 0x35, 0x14
    .byte   0x78, 0xfb, 0xbf, 0x48, 0xde, 0xed, 0x43, 0x07, 0xb6, 0x32, 0xe4, 0xbd, 0x74, 0x7d, 0x57, 0x46
    .byte   0x3c, 0x37, 0xc4, 0xb7, 0x51, 0x8a, 0xf3, 0x55, 0x6c, 0xcf, 0x79, 0xab, 0x77, 0xa3, 0xe1, 0x93
    .byte   0xd5, 0x6d, 0x81, 0x5b, 0x2b, 0x9a, 0x7e, 0x8b, 0x04, 0xb5, 0x85, 0xd3, 0x91, 0xa1, 0x47, 0x52
    .byte   0xa5, 0xec, 0xd6, 0xbb, 0x20, 0x87, 0x26, 0xf0, 0xaf, 0x4a, 0x89, 0xf4, 0xce, 0x25, 0xcb, 0x50
    .byte   0x00, 0x3f, 0xd9, 0x42, 0x90, 0x21, 0x3d, 0xa9, 0xe7, 0x29, 0x01, 0xf1, 0x36, 0x5e, 0xfa, 0xcd
    .byte   0xe5, 0x31, 0x1b, 0x05, 0xfd, 0x9e, 0xa0, 0x76, 0x30, 0xb1, 0x75, 0xb0, 0x9b, 0x56, 0xea, 0x1c
    .byte   0xef, 0x06, 0x69, 0x7a, 0x95, 0x88, 0x15, 0xff, 0xca, 0xac, 0x0e, 0x23, 0xd8, 0x0f, 0x28, 0x0b
    .byte   0x18, 0xf9, 0x63, 0x1e, 0x83, 0x66, 0x39, 0x9c, 0xe2, 0x49, 0x1f, 0xe8, 0xd1, 0x34, 0x7c, 0xa2
    .byte   0xb9, 0xe0, 0x02, 0x12, 0xe9, 0xdf, 0xad, 0x71, 0x96, 0x8e, 0x6f, 0xb8, 0x40, 0x60, 0x17, 0xdc
.Lsnow3g_const:
    // gather of R1 at clocks t, t+1 for S1 (with inverse ShiftRows)
    .byte   0x0c, 0x1d, 0x0e, 0x1f, 0x1c, 0x0d, 0x1e, 0x0f, 0x0c, 0x1d, 0x0e, 0x1f, 0x1c, 0x0d, 0x1e, 0x0f
    // gather of R2 at clocks t, t+1, t+2 for S2 (with inverse ShiftRows)
    .byte   0x0c, 0x0d, 0x16, 0x13, 0x10, 0x0d, 0x0e, 0x17, 0x14, 0x11, 0x0e, 0x0f, 0x0c, 0x15, 0x12, 0x0f
    // offsets of the four 64-byte quarters of the S-box table
    .byte   0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40
    .byte   0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
    .byte   0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0
    // rotation of every word by one byte
    .byte   0x01, 0x02, 0x03, 0x00, 0x05, 0x06, 0x07, 0x04, 0x09, 0x0a, 0x0b, 0x08, 0x0d, 0x0e, 0x0f, 0x0c
    // 0x1b ^ 0x69
    .byte   0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72, 0x72
    // most significant byte of s[t], s[t+1], s[t+2]
    .byte   0x03, 0x03, 0x03, 0x03, 0x07, 0x07, 0x07, 0x07, 0x0b, 0x0b, 0x0b, 0x0b, 0x0f, 0x0f, 0x0f, 0x0f
    // least significant byte of s[t+11], s[t+12], s[t+13]
    .byte   0x0c, 0x0c, 0x0c, 0x0c, 0x10, 0x10, 0x10, 0x10, 0x14, 0x14, 0x14, 0x14, 0x18, 0x18, 0x18, 0x18
    // coefficients of MULalpha in Montgomery form
    .byte   0x87, 0xb9, 0x6a, 0xa0, 0x87, 0xb9, 0x6a, 0xa0, 0x87, 0xb9, 0x6a, 0xa0, 0x87, 0xb9, 0x6a, 0xa0
    // coefficients of DIValpha in Montgomery form
    .byte   0x42, 0x06, 0xb3, 0x6b, 0x42, 0x06, 0xb3, 0x6b, 0x42, 0x06, 0xb3, 0x6b, 0x42, 0x06, 0xb3, 0x6b
    // (x^8 + x^7 + x^5 + x^3 + 1)^-1 mod x^8
    .byte   0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9, 0xe9
    // x^7 + x^5 + x^3 + 1
    .byte   0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9, 0xa9

.text

/*
 * Clocks the FSM three times.
 * Out: v4 = R1 at clocks t..t+3, v5 = R2 at clocks t..t+2 (lanes 0..2); v6 and v8 are advanced to clock t+3.
 */
.macro SNOW3G_FSM
    mov     x5, x4
    ld1     {v9.16b, v10.16b}, [x5], #32
    add     v5.4s, v6.4s, v8.4s                             // lane 3: a1
    tbl     v7.16b, {v4.16b, v5.16b}, v9.16b
    aese    v7.16b, v15.16b
    aesmc   v7.16b, v7.16b                                  // b1, b2
    ext     v5.16b, v6.16b, v7.16b, #12                     // b0, b1, b2
    tbl     v10.16b, {v6.16b, v7.16b}, v10.16b
    ld1     {v11.16b, v12.16b, v13.16b}, [x5], #48
    eor     v11.16b, v11.16b, v10.16b
    eor     v12.16b, v12.16b, v10.16b
    eor     v13.16b, v13.16b, v10.16b
    tbl     v10.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v10.16b
    tbl     v11.16b, {v20.16b, v21.16b, v22.16b, v23.16b}, v11.16b
    tbl     v12.16b, {v24.16b, v25.16b, v26.16b, v27.16b}, v12.16b
    tbl     v13.16b, {v28.16b, v29.16b, v30.16b, v31.16b}, v13.16b
    orr     v10.16b, v10.16b, v11.16b
    orr     v12.16b, v12.16b, v13.16b
    aese    v10.16b, v12.16b                                // SQ of the bytes of b0, b1, b2
    ld1     {v11.16b, v12.16b}, [x5], #32
    aesmc   v13.16b, v10.16b
    tbl     v11.16b, {v10.16b}, v11.16b
    ext     v9.16b, v1.16b, v2.16b, #8                      // s[t+6], s[t+7], s[t+8]
    eor     v11.16b, v11.16b, v10.16b
    eor     v13.16b, v13.16b, v9.16b
    cmlt    v11.16b, v11.16b, #0                            // bytes whose doubling overflowed
    eor     v12.16b, v12.16b, v13.16b
    bsl     v11.16b, v12.16b, v13.16b                       // c1 ^ s[t+6], c2 ^ s[t+7], c3 ^ s[t+8]
    add     v9.4s, v7.4s, v11.4s                            // lane 0: a2
    ext     v8.16b, v8.16b, v11.16b, #12
    dup     v6.4s, v9.s[0]
    add     v9.4s, v5.4s, v8.4s                             // a1, a2, a3
    aese    v6.16b, v15.16b
    aesmc   v6.16b, v6.16b                                  // b3
    ext     v4.16b, v4.16b, v9.16b, #12                     // a0, a1, a2, a3
.endm

/*
 * Out: v9 lanes 0..2 = alpha * s[t+i] ^ s[t+i+2] ^ alpha^-1 * s[t+i+11] for i = 0..2.
 * x5 has to point to the constants that follow those of SNOW3G_FSM.
 */
.macro SNOW3G_LFSR
    ld1     {v9.16b, v10.16b, v11.16b, v12.16b}, [x5], #64
    tbl     v9.16b, {v0.16b}, v9.16b
    tbl     v10.16b, {v2.16b, v3.16b}, v10.16b
    pmull   v13.8h, v9.8b, v11.8b
    pmull2  v9.8h, v9.16b, v11.16b
    pmull   v14.8h, v10.8b, v12.8b
    pmull2  v10.8h, v10.16b, v12.16b
    eor     v13.16b, v13.16b, v14.16b
    eor     v9.16b, v9.16b, v10.16b                         // v13, v9: the 16-bit products
    ld1     {v11.16b, v12.16b}, [x5]
    uzp1    v10.16b, v13.16b, v9.16b
    uzp2    v13.16b, v13.16b, v9.16b
    pmul    v10.16b, v10.16b, v11.16b                       // m = low * g^-1 mod x^8
    ext     v14.16b, v2.16b, v3.16b, #12                    // s[t+11], s[t+12], s[t+13]
    pmull   v9.8h, v10.8b, v12.8b
    pmull2  v11.8h, v10.16b, v12.16b
    eor     v13.16b, v13.16b, v10.16b
    ushr    v14.4s, v14.4s, #8
    uzp2    v9.16b, v9.16b, v11.16b
    ext     v10.16b, v0.16b, v1.16b, #8                     // s[t+2], s[t+3], s[t+4]
    shl     v11.4s, v0.4s, #8
    eor     v13.16b, v13.16b, v14.16b
    eor     v10.16b, v10.16b, v11.16b
    eor     v9.16b, v9.16b, v13.16b                         // (product + m * g) / x^8
    eor     v9.16b, v9.16b, v10.16b
.endm

// Keystream mode: z[i] = ((s[t+15+i] + R1) ^ R2) ^ s[t+i], out = in ^ z.
.macro SNOW3G_KEYSTREAM
    eor     v10.16b, v5.16b, v0.16b
    ext     v0.16b, v0.16b, v1.16b, #12
    ext     v1.16b, v1.16b, v2.16b, #12
    ext     v2.16b, v2.16b, v3.16b, #12
    ext     v3.16b, v3.16b, v9.16b, #12
    add     v11.4s, v3.4s, v4.4s
    eor     v11.16b, v11.16b, v10.16b
#ifndef HITLS_BIG_ENDIAN
    rev32   v11.16b, v11.16b
#endif
    ld1     {v12.2s}, [x1], #8
    ld1     {v12.s}[2], [x1], #4
    eor     v11.16b, v11.16b, v12.16b
    st1     {v11.2s}, [x2], #8
    st1     {v11.s}[2], [x2], #4
.endm

/*
 * Initialization mode: the FSM output is fed back, s[t+16+i] = v9[i] ^ ((s[t+15+i] + R1) ^ R2).
 * With last = 1 the third clock is the keystream mode clock that ends the initialization.
 */
.macro SNOW3G_INIT last
    eor     v5.16b, v5.16b, v9.16b
    ext     v0.16b, v0.16b, v1.16b, #12
    ext     v1.16b, v1.16b, v2.16b, #12
    ext     v2.16b, v2.16b, v3.16b, #12
    ext     v3.16b, v3.16b, v3.16b, #12                     // lane 0: s[t+15]
    add     v10.4s, v3.4s, v4.4s
    eor     v10.16b, v10.16b, v5.16b
    mov     v3.s[1], v10.s[0]                               // s[t+16]
    add     v10.4s, v3.4s, v4.4s
    eor     v10.16b, v10.16b, v5.16b
    mov     v3.s[2], v10.s[1]                               // s[t+17]
.if \last
    mov     v3.s[3], v9.s[2]
.else
    add     v10.4s, v3.4s, v4.4s
    eor     v10.16b, v10.16b, v5.16b
    mov     v3.s[3], v10.s[2]                               // s[t+18]
.endif
.endm

.macro SNOW3G_ENTER
    stp     d8, d9, [sp, #-64]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    CRYPT_AARCH64_GET_RELA(x5, .Lsnow3g_sq)
    ld1     {v16.16b, v17.16b, v18.16b, v19.16b}, [x5], #64
    ld1     {v20.16b, v21.16b, v22.16b, v23.16b}, [x5], #64
    ld1     {v24.16b, v25.16b, v26.16b, v27.16b}, [x5], #64
    ld1     {v28.16b, v29.16b, v30.16b, v31.16b}, [x5], #64
    mov     x4, x5                                          // .Lsnow3g_const
    ld1     {v0.4s, v1.4s, v2.4s, v3.4s}, [x0]
    ldp     w6, w7, [x0, #SNOW3G_CTX_FSM]
    ldr     w8, [x0, #SNOW3G_CTX_FSM + 8]
    ldr     w9, [x0, #SNOW3G_CTX_S5]
    movi    v15.16b, #0
    eor     w8, w8, w9
    dup     v4.4s, w6
    dup     v6.4s, w7
    dup     v8.4s, w8
.endm

// Stores the state and wipes everything that depends on it.
.macro SNOW3G_LEAVE
    mov     w6, v4.s[3]
    mov     w7, v6.s[3]
    mov     w8, v8.s[3]
    mov     w9, v1.s[1]
    st1     {v0.4s, v1.4s, v2.4s, v3.4s}, [x0]
    eor     w8, w8, w9
    stp     w6, w7, [x0, #SNOW3G_CTX_FSM]
    str     w8, [x0, #SNOW3G_CTX_FSM + 8]
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    movi    v3.16b, #0
    movi    v4.16b, #0
    movi    v5.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
    mov     x6, xzr
    mov     x7, xzr
    mov     x8, xzr
    mov     x9, xzr
    ldp     d10, d11, [sp, #16]
    ldp     d12, d13, [sp, #32]
    ldp     d14, d15, [sp, #48]
    ldp     d8, d9, [sp], #64
.endm

/**
 * Function description: runs the 32 initialization clocks and the keystream mode clock that follows them.
 * Function prototype: void SNOW3G_InitCore(CRYPT_SNOW3G_Ctx *ctx);
 * Input register:
 *        x0: Pointer to the context. The LFSR holds the key/IV loaded state and the FSM is zero.
 * Change register: x4-x9, v0-v7, v16-v31
 */
CRYPT_AARCH64_FUNC_START(SNOW3G_InitCore)
AARCH64_PACIASP
    SNOW3G_ENTER
    mov     w3, #10
.Lsnow3g_init_loop:
    SNOW3G_FSM
    SNOW3G_LFSR
    SNOW3G_INIT 0
    subs    w3, w3, #1
    b.ne    .Lsnow3g_init_loop
    SNOW3G_FSM
    SNOW3G_LFSR
    SNOW3G_INIT 1
    SNOW3G_LEAVE
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(SNOW3G_InitCore)

/**
 * Function description: out = in ^ keystream for whole blocks.
 * Function prototype: void SNOW3G_CryptBlocks(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *in, uint8_t *out,
 *                                             uint32_t blocks);
 * Input register:
 *        x0: Pointer to the context.
 *        x1: Pointer to the input.
 *        x2: Pointer to the output. It may overlap the input as long as it does not start behind it.
 *        w3: Number of 12-byte blocks.
 * Change register: x1-x9, v0-v7, v16-v31
 */
CRYPT_AARCH64_FUNC_START(SNOW3G_CryptBlocks)
AARCH64_PACIASP
    cbz     w3, .Lsnow3g_ret
    SNOW3G_ENTER
.Lsnow3g_loop:
    SNOW3G_FSM
    SNOW3G_LFSR
    SNOW3G_KEYSTREAM
    subs    w3, w3, #1
    b.ne    .Lsnow3g_loop
    SNOW3G_LEAVE
.Lsnow3g_ret:
AARCH64_AUTIASP
    ret
CRYPT_AARCH64_FUNC_END(SNOW3G_CryptBlocks)

#endif // HITLS_CRYPTO_SNOW3G
