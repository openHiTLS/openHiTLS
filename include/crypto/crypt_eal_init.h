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

/**
 * @defgroup crypt_method
 * @ingroup crypt
 * @brief methods of crypto
 */

#ifndef CRYPT_EAL_INIT_H
#define CRYPT_EAL_INIT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/* Detects and caches CPU instruction-set support (GetCpuInstrSupportState).
 * No dynamic resource are allocated. */
#define CRYPT_EAL_INIT_CPU              0x01
/* Calls BSL_GLOBAL_Init, which initializes the BSL error module: create the
 * error-stack thread lock (g_errLock via BSL_ERR_Init) and prepares the
 * per-thread error AVL tree. Cleanup calls BSL_GLOBAL_DeInit, which frees the
 * error string batch, removes all error stacks, and frees g_errLock. */
#define CRYPT_EAL_INIT_BSL              0x02
/* Creates and instantiates the global DRBG (g_globalRandCtx via
 * CRYPT_EAL_RandInit): allocates a CRYPT_EAL_RandCtx, its method struct, a
 * DRBG instance, and an internal lock; registers CRYPT_EAL_Randbytes as the
 * BigNum random source. Cleanup calls CRYPT_EAL_RandDeinit, which frees the
 * DRBG instance, method, lock, and context, then clears g_globalRndCtx. */
#define CRYPT_EAL_INIT_RAND             0x04
/* Creates the predefined provider (CRYPT_EAL_InitPreDefinedProviders):
 * allocates a global CRYPT_EAL_LibCtx (g_libCtx) containing a provider list
 * and a read-write lock, then registers the default provider into it.
 * Cleanup calls CRYPT_EAL_FreePreDefinedProviders, which frees every
 * provider manager context, the provider list, the libCtx lock, and g_libCtx. */
#define CRYPT_EAL_INIT_PROVIDER         0x08
/* Creates the entropy seed lock (g_seedLock via EAL_SeedDrbgLockInit).
 * This lock must exist before DRBG instantiation, because
 * EAL_GetDefaultSeed() can be called during DRBG instantiate and acquires
 * this lock. Cleanup calls EAL_SeedDrbgLockDeInit, which frees g_seedLock. */
#define CRYPT_EAL_INIT_LOCK             0x10
/* Instantiates the provider-scoped DRBG (CRYPT_EAL_ProviderRandInitCtx):
 * allocates a CRYPT_EAL_RndCtx with its method, a DRBG instance, and an
 * internal lock, then stores it in g_libCtx->drbg; registers
 * CRYPT_EAL_RandbytesEx as the BigNum random source.
 * if the predefined provider does not yet exist, it is created implicitly
 * (same resources as CRYPT_EAL_INIT_PROVIDER) and the PROVIDER bit is set.
 * Cleanup with CRYPT_EAL_INIT_PROVIDER_RAND alone only deinitializes the
 * provider DRBG (CRYPT_EAL_RandDeinitEx); it does NOT free the provider.
 * To fully release all resources, call Cleanup with
 * CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND, or simply
 * CRYPT_EAL_INIT_ALL. */
#define CRYPT_EAL_INIT_PROVIDER_RAND    0x20

#define CRYPT_EAL_INIT_ALL (CRYPT_EAL_INIT_CPU | CRYPT_EAL_INIT_BSL | CRYPT_EAL_INIT_RAND | \
    CRYPT_EAL_INIT_PROVIDER | CRYPT_EAL_INIT_PROVIDER_RAND | CRYPT_EAL_INIT_LOCK)
/**
 * @ingroup crypt_method
 * @brief CRYPTO initialization
 *
 * @param opts   [IN] Bit information to be initialized, the first three bits are used at present.
 *                    The first bit is CRYPT_EAL_INIT_CPU marked as "CPU ", the second bit is BSL
 *                    CRYPT_EAL_INIT_BSL marked as "BSL", and the third bit is CRYPT_EAL_INIT_RAND
 *                    marked as "RAND".
 * @retval #CRYPT_SUCCESS, if successful.
 *         For other error codes, see the crypt_errno.h file.
 * @attention Init calls may run concurrently, but must not overlap Cleanup.
 *         The init lock is created through BSL_SAL_ThreadRunOnce and released by Cleanup.
 *         Lock creation failure returns CRYPT_MEM_ALLOC_FAIL until Cleanup resets the lock state.
 *         Register SAL lock callbacks before calling CRYPT_EAL_Init or CRYPT_EAL_Cleanup;
 *         do not re-register them afterward, even after cleanup.
 *         Automatic initialization creates the init lock before main.
 *         Without POSIX threads, call CRYPT_EAL_Init once before other threads start.
 */
int32_t CRYPT_EAL_Init(uint64_t opts);

/**
 * @ingroup crypt_method
 * @brief   release the CRYPTO initialization memory.
 * @attention The caller must exclude all other library calls, including Init and Cleanup,
 *         until this call returns. Cleanup releases the init lock even for partial cleanup;
 *         the next Init recreates it.
 *
 * @param opts   [IN] information about the bits to be deinitialized, which is the same as that of CRYPT_EAL_Init.
 */
void CRYPT_EAL_Cleanup(uint64_t opts);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // CRYPT_EAL_INIT_H
