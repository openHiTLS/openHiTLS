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
#if defined(HITLS_CRYPTO_EAL) && defined(HITLS_CRYPTO_DRBG)
#include "crypt_local_types.h"
#include "crypt_drbg.h"
#include "crypt_utils.h"
#include "crypt_params_key.h"
#include "eal_rand_local.h"

static void *DRBG_NewWrapper(void *libCtx, int32_t algId, CRYPT_RandSeedMethod *seedMethod, void *seedCtx)
{
    return DRBG_New(libCtx, algId, seedMethod, seedCtx);
}

int32_t DRBG_InstantiateWrapper(void *ctx, const uint8_t *person, uint32_t persLen, BSL_Param *params)
{
    (void)params;
    return DRBG_Instantiate((DRBG_Ctx *)ctx, person, persLen);
}

static int32_t DRBG_UninstantiateWrapper(void *ctx)
{
    return DRBG_Uninstantiate((DRBG_Ctx *)ctx);
}

int32_t DRBG_ReSeedWrapper(void *ctx, const uint8_t *adin, uint32_t adinLen, BSL_Param *params)
{
    (void)params;
    return DRBG_Reseed((DRBG_Ctx *)ctx, adin, adinLen);
}

int32_t DRBG_GenerateBytesWrapper(void *ctx, uint8_t *out, uint32_t outLen,
    const uint8_t *adin, uint32_t adinLen, BSL_Param *params)
{
    (void)params;
    return DRBG_GenerateBytes((DRBG_Ctx *)ctx, out, outLen, adin, adinLen);
}

static int32_t DRBG_CtrlWrapper(void *ctx, int32_t cmd, void *val, uint32_t valLen)
{
    return DRBG_Ctrl((DRBG_Ctx *)ctx, cmd, val, valLen);
}

static void DRBG_FreeWrapper(void *ctx)
{
    DRBG_Free((DRBG_Ctx *)ctx);
}

static EAL_RandUnitaryMethod g_randMethod = {
    .newCtx = DRBG_NewWrapper,
    .inst = DRBG_InstantiateWrapper,
    .unInst = DRBG_UninstantiateWrapper,
    .gen = DRBG_GenerateBytesWrapper,
    .reSeed = DRBG_ReSeedWrapper,
    .ctrl = DRBG_CtrlWrapper,
    .freeCtx = DRBG_FreeWrapper,
};

EAL_RandUnitaryMethod* EAL_RandGetMethod(void)
{
    return &g_randMethod;
}

#endif
