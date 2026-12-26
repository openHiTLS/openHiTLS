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

#ifndef SNOW_LOCAL_H
#define SNOW_LOCAL_H

#include "hitls_build.h"
#if defined(HITLS_CRYPTO_SNOW3G) || defined(HITLS_CRYPTO_SNOW5G)

#include <stdint.h>
#include "crypt_snow.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#ifdef HITLS_CRYPTO_SNOW3G
/**
 * @brief Run the 32 initialization clocks and the first keystream-mode clock whose output is discarded.
 *        ctx->lfsr holds the key/IV loaded state and ctx->fsm is zero on entry.
 */
void SNOW3G_InitCore(CRYPT_SNOW3G_Ctx *ctx);

/**
 * @brief out = in XOR keystream for blocks * SNOW3G_BLOCKSIZE bytes. Every block is read before it is written, so
 *        out may overlap in as long as it does not start behind it.
 */
void SNOW3G_CryptBlocks(CRYPT_SNOW3G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t blocks);
#endif

#ifdef HITLS_CRYPTO_SNOW5G
/**
 * @brief Run the 16 initialization rounds. The LFSRs hold the key/IV loaded state, the FSM is zero and
 *        ctx->key holds the key on entry.
 */
void SNOW5G_InitCore(CRYPT_SNOW5G_Ctx *ctx);

/**
 * @brief out = in XOR keystream for blocks * SNOW5G_BLOCKSIZE bytes. Every block is read before it is written, so
 *        out may overlap in as long as it does not start behind it.
 */
void SNOW5G_CryptBlocks(CRYPT_SNOW5G_Ctx *ctx, const uint8_t *in, uint8_t *out, uint32_t blocks);
#endif

#if (defined(HITLS_CRYPTO_SNOW3G) && !defined(HITLS_CRYPTO_SNOW3G_ARMV8)) || \
    (defined(HITLS_CRYPTO_SNOW5G) && !defined(HITLS_CRYPTO_SNOW5G_ARMV8))
#define SNOW_BITSLICE_SBOX
/**
 * @brief Bitsliced Rijndael S-box. q[i] carries bit i of every byte instance; every bit position of the words is an
 *        independent instance. Bit positions that hold no instance come out with unspecified values.
 */
void SNOW_AesSubBytes(uint32_t q[8]);
#endif

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // HITLS_CRYPTO_SNOW3G || HITLS_CRYPTO_SNOW5G

#endif // SNOW_LOCAL_H
