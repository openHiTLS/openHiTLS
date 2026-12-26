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

#ifndef CRYPT_SNOW_H
#define CRYPT_SNOW_H

#include "hitls_build.h"
#if defined(HITLS_CRYPTO_SNOW3G) || defined(HITLS_CRYPTO_SNOW5G)

#include <stdint.h>
#include "crypt_types.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#ifdef HITLS_CRYPTO_SNOW3G

#define SNOW3G_KEYLEN     16
#define SNOW3G_IVLEN      16
#define SNOW3G_LFSR_WORDS 16
#define SNOW3G_FSM_WORDS  3
// The cipher core is clocked three times per call unit, giving three 32-bit keystream words.
#define SNOW3G_BLOCKSIZE 12

// The assembly code relies on the offsets of lfsr (0) and fsm (64).
typedef struct {
    uint32_t lfsr[SNOW3G_LFSR_WORDS]; // s0..s15
    uint32_t fsm[SNOW3G_FSM_WORDS]; // R1, R2, R3
    uint8_t key[SNOW3G_KEYLEN];
    uint8_t last[SNOW3G_BLOCKSIZE]; // keystream generated but not consumed yet, kept at the tail
    uint8_t lastLen;
    uint8_t set;
} CRYPT_SNOW3G_Ctx;

/**
 * @brief Set the 128-bit key. The key bytes are the 3GPP confidentiality/integrity key in transmission order
 *        (the first four bytes form the word k3 of the SNOW 3G specification).
 */
int32_t CRYPT_SNOW3G_SetKey(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *key, uint32_t keyLen);

/**
 * @brief XOR the keystream to the input. Consecutive calls continue the same keystream.
 */
int32_t CRYPT_SNOW3G_Update(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t len);

/**
 * @brief CRYPT_CTRL_SET_IV sets the 128-bit IV (IV3 || IV2 || IV1 || IV0, as built by UEA2/UIA2) and runs the
 *        initialization. The key must have been set before.
 */
int32_t CRYPT_SNOW3G_Ctrl(CRYPT_SNOW3G_Ctx *ctx, int32_t opt, void *val, uint32_t len);

void CRYPT_SNOW3G_Clean(CRYPT_SNOW3G_Ctx *ctx);

#endif // HITLS_CRYPTO_SNOW3G

#ifdef HITLS_CRYPTO_SNOW5G

#define SNOW5G_KEYLEN     32
#define SNOW5G_IVLEN      16
#define SNOW5G_LFSR_WORDS 16
#define SNOW5G_BLOCKSIZE  16

// The assembly code relies on the offsets of lfsrA (0), lfsrB (32), r1 (64), r2 (80), r3 (96) and key (112).
typedef struct {
    uint16_t lfsrA[SNOW5G_LFSR_WORDS]; // a0..a15
    uint16_t lfsrB[SNOW5G_LFSR_WORDS]; // b0..b15
    uint32_t r1[4]; // FSM registers, little-endian column words
    uint32_t r2[4];
    uint32_t r3[4];
    uint8_t key[SNOW5G_KEYLEN];
    uint64_t blocks; // number of keystream blocks generated with the current key and IV
    uint8_t last[SNOW5G_BLOCKSIZE]; // keystream generated but not consumed yet, kept at the tail
    uint8_t lastLen;
    uint8_t set;
} CRYPT_SNOW5G_Ctx;

/**
 * @brief Set the 256-bit key.
 */
int32_t CRYPT_SNOW5G_SetKey(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *key, uint32_t keyLen);

/**
 * @brief XOR the keystream to the input. Consecutive calls continue the same keystream, which is limited to
 *        2^64 bits for one key and IV pair.
 */
int32_t CRYPT_SNOW5G_Update(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t len);

/**
 * @brief CRYPT_CTRL_SET_IV sets the 128-bit IV and runs the initialization. The key must have been set before.
 */
int32_t CRYPT_SNOW5G_Ctrl(CRYPT_SNOW5G_Ctx *ctx, int32_t opt, void *val, uint32_t len);

void CRYPT_SNOW5G_Clean(CRYPT_SNOW5G_Ctx *ctx);

#endif // HITLS_CRYPTO_SNOW5G

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // HITLS_CRYPTO_SNOW3G || HITLS_CRYPTO_SNOW5G

#endif // CRYPT_SNOW_H
