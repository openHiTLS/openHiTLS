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

#ifndef MILENAGE_LOCAL_H
#define MILENAGE_LOCAL_H

#include "hitls_build.h"
#ifdef HITLS_CRYPTO_MILENAGE

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#define MILENAGE_AES128_BLOCK_SIZE 16
#define MILENAGE_AES128_KEY_SIZE   16
#define MILENAGE_AES128_ROUNDS     10
#define MILENAGE_R256_BLOCK_SIZE   32
#define MILENAGE_R256_KEY_SIZE     32
#define MILENAGE_R256_ROUNDS       14

#define MILENAGE_AES128_RK_SIZE (MILENAGE_AES128_BLOCK_SIZE * (MILENAGE_AES128_ROUNDS + 1))
#define MILENAGE_R256_RK_SIZE   (MILENAGE_R256_BLOCK_SIZE * (MILENAGE_R256_ROUNDS + 1))

#define MILENAGE_BS_PLANES 8

/*
 * Round keys of the kernel block cipher. The portable kernel keeps them bitsliced (one row of planes per round key,
 * replicated into every block slot); the ARMv8 Crypto Extension kernel keeps them as bytes.
 */
typedef union {
    uint64_t bs[MILENAGE_R256_ROUNDS + 1][MILENAGE_BS_PLANES];
    uint8_t bytes[MILENAGE_R256_RK_SIZE];
} MILENAGE_RoundKey;

/* Portable constant-time (bitsliced) kernel. The input and output buffers may overlap only if they are identical. */
void MILENAGE_Aes128SetKeyBs(MILENAGE_RoundKey *rk, const uint8_t *key);
void MILENAGE_Aes128EncryptBs(const MILENAGE_RoundKey *rk, const uint8_t *in, uint8_t *out, uint32_t blocks);
void MILENAGE_R256SetKeyBs(MILENAGE_RoundKey *rk, const uint8_t *key);
void MILENAGE_R256EncryptBs(const MILENAGE_RoundKey *rk, const uint8_t *in, uint8_t *out, uint32_t blocks);

#ifdef HITLS_CRYPTO_MILENAGE_ARMV8
/* ARMv8 Crypto Extension kernel, only callable when the CPU implements FEAT_AES. */
void MILENAGE_Aes128SetKeyArmv8(uint8_t *rk, const uint8_t *key);
void MILENAGE_Aes128EncryptArmv8(const uint8_t *rk, const uint8_t *in, uint8_t *out, uint32_t blocks);
void MILENAGE_R256SetKeyArmv8(uint8_t *rk, const uint8_t *key);
void MILENAGE_R256EncryptArmv8(const uint8_t *rk, const uint8_t *in, uint8_t *out, uint32_t blocks);

/*
 * Data independent timing, only callable when the CPU implements FEAT_DIT. The first function sets PSTATE.DIT and
 * returns a non-zero token, the second one restores the PSTATE.DIT value that the token records.
 */
uint64_t MILENAGE_DitEnableArmv8(void);
void MILENAGE_DitRestoreArmv8(uint64_t token);
#endif

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* HITLS_CRYPTO_MILENAGE */

#endif /* MILENAGE_LOCAL_H */
