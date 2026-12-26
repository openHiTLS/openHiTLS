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

#ifdef HITLS_CRYPTO_PAKE_CORE

#include "crypt_eal_pake.h"
#include "spake2plus.h"
#include "crypt_errno.h"
#include "bsl_errno.h"
#include "bsl_params.h"
#include <string.h>
#include "crypt_params_key.h"
#include "crypt_utils.h"
#include "bsl_err_internal.h"
#include "bsl_sal.h"

typedef struct CRYPT_EAL_PakeCtx {
    CRYPT_EAL_LibCtx *libCtx;
    const char *attrName;
    CRYPT_PAKE_Type type;
    CRYPT_PAKE_Role role;
    BSL_Buffer password;
    BSL_Buffer prover;
    BSL_Buffer verifier;
    BSL_Buffer context;
    CRYPT_PAKE_CipherSuite cipherSuite;
    void *ctx;
} CRYPT_EAL_PakeCtx;

void CRYPT_EAL_PakeFreeCtx(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    
    BSL_SAL_ClearFree(ctx->password.data, ctx->password.dataLen);
    BSL_SAL_ClearFree(ctx->prover.data, ctx->prover.dataLen);
    BSL_SAL_ClearFree(ctx->verifier.data, ctx->verifier.dataLen);
    BSL_SAL_ClearFree(ctx->context.data, ctx->context.dataLen);
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            if (ctx->ctx != NULL) {
                Spake2PlusFreeCtx(ctx->ctx);
            }
            break;
#endif
        default:
            break;
    }

    BSL_SAL_ClearFree(ctx, sizeof(CRYPT_EAL_PakeCtx));
}

CRYPT_EAL_PakeCtx *CRYPT_EAL_PakeNewCtx(CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    CRYPT_PAKE_Type type, CRYPT_PAKE_Role role,
    CRYPT_PAKE_CipherSuite cipherSuite, BSL_Buffer password, BSL_Buffer prover,
    BSL_Buffer verifier, BSL_Buffer context )
{
#ifdef HITLS_CRYPTO_SPAKE2PLUS
    int32_t ret;
#endif
    if (role != CRYPT_PAKE_REQ && role != CRYPT_PAKE_RESP) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_PARAM);
        return NULL;
    }
    
    CRYPT_EAL_PakeCtx *ctx = (CRYPT_EAL_PakeCtx *)BSL_SAL_Calloc(1, sizeof(CRYPT_EAL_PakeCtx));
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_MEMORY_ALLOC_FAIL);
        return NULL;
    }

    ctx->libCtx = libCtx;
    ctx->attrName = attrName;
    ctx->type = type;
    ctx->role = role;
    ctx->cipherSuite = cipherSuite;

    switch (cipherSuite.type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ctx->ctx = Spake2PlusNewCtx(cipherSuite.params.spake2plus.curve);
            if (ctx->ctx == NULL) {
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_MEMORY_ALLOC_FAIL);
                CRYPT_EAL_PakeFreeCtx(ctx);
                return NULL;
            }
            ret = Spake2PlusInitCipherSuite(ctx->ctx, &cipherSuite);
            if (ret != CRYPT_SUCCESS) {
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_MEMORY_ALLOC_FAIL);
                CRYPT_EAL_PakeFreeCtx(ctx);
                return NULL;
            }
            break;
#endif
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ALG_TYPE);
            CRYPT_EAL_PakeFreeCtx(ctx);
            return NULL;
    }

    ctx->password = (BSL_Buffer){.data = BSL_SAL_Malloc(password.dataLen), .dataLen = password.dataLen};
    ctx->prover = (BSL_Buffer){.data = BSL_SAL_Malloc(prover.dataLen), .dataLen = prover.dataLen};
    ctx->verifier = (BSL_Buffer){.data = BSL_SAL_Malloc(verifier.dataLen), .dataLen = verifier.dataLen};
    ctx->context = (BSL_Buffer){.data = BSL_SAL_Malloc(context.dataLen), .dataLen = context.dataLen};
    if (ctx->password.data == NULL || ctx->prover.data == NULL ||
        ctx->verifier.data == NULL || ctx->context.data == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_MEMORY_ALLOC_FAIL);
        CRYPT_EAL_PakeFreeCtx(ctx);
        return NULL;
    }
    memcpy(ctx->password.data, password.data, password.dataLen);
    memcpy(ctx->prover.data, prover.data, prover.dataLen);
    memcpy(ctx->verifier.data, verifier.data, verifier.dataLen);
    memcpy(ctx->context.data, context.data, context.dataLen);

    return ctx;
}
 
static int32_t CRYPT_PAKE_ReqRegister(CRYPT_EAL_PakeCtx *ctx, CRYPT_EAL_KdfCtx* kdfctx,
    BSL_Buffer in0, BSL_Buffer in1, BSL_Buffer in2)
{
#ifndef HITLS_CRYPTO_SPAKE2PLUS
    (void)in0;
    (void)in1;
    (void)in2;
#endif
    if (ctx == NULL || kdfctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }

    if (ctx->role != CRYPT_PAKE_REQ) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
        return CRYPT_PAKE_INVALID_ROLE;
    }

    int32_t ret = CRYPT_SUCCESS;
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ret=CRYPT_SPAKE2PLUS_ReqRegister(ctx, kdfctx, in0, in1, in2);
            break;
#endif
        default:
            ret=CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

static int32_t CRYPT_PAKE_RespRegister(CRYPT_EAL_PakeCtx *ctx, CRYPT_EAL_KdfCtx *kdfctx,
    BSL_Buffer in0, BSL_Buffer in1, BSL_Buffer in2)
{
#ifndef HITLS_CRYPTO_SPAKE2PLUS
    (void)in0;
    (void)in2;
#endif
    (void)kdfctx;
    (void)in1;
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }

    if (ctx->role != CRYPT_PAKE_RESP) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
        return CRYPT_PAKE_INVALID_ROLE;
    }

    int32_t ret = CRYPT_SUCCESS;
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ret = CRYPT_SPAKE2PLUS_RespRegister(ctx, in0, in2);
            break;
#endif
        default:
            ret=CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

int32_t CRYPT_EAL_PakeCtrl(CRYPT_EAL_PakeCtx *ctx, CRYPT_PAKE_CtrlCmd cmd, CRYPT_EAL_KdfCtx *kdfctx,
    BSL_Buffer in0, BSL_Buffer in1, BSL_Buffer in2)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }

    int32_t ret = CRYPT_SUCCESS;
    switch (cmd) {
        case CRYPT_PAKE_REQ_REGISTER:
            if (ctx->role != CRYPT_PAKE_REQ) {
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
                return CRYPT_PAKE_INVALID_ROLE;
            }
            ret=CRYPT_PAKE_ReqRegister(ctx, kdfctx, in0, in1, in2);
            break;
        case CRYPT_PAKE_RESP_REGISTER:
            if (ctx->role != CRYPT_PAKE_RESP) {
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
                return CRYPT_PAKE_INVALID_ROLE;
            }
            ret = CRYPT_PAKE_RespRegister(ctx, kdfctx, in0, in1, in2);
            break;
        default:
            ret = CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

int32_t CRYPT_EAL_PakeReqSetup(CRYPT_EAL_PakeCtx *ctx, BSL_Buffer in, BSL_Buffer *out)
{
#ifndef HITLS_CRYPTO_SPAKE2PLUS
    (void)in;
    (void)out;
#endif
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }

    if (ctx->role != CRYPT_PAKE_REQ) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
        return CRYPT_PAKE_INVALID_ROLE;
    }
    
    int32_t ret = CRYPT_SUCCESS;
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ret = CRYPT_SPAKE2PLUS_ReqSetup(ctx, in, out);
            break;
#endif
        default:
            ret = CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

int32_t CRYPT_EAL_PakeRespSetup(CRYPT_EAL_PakeCtx *ctx, BSL_Buffer in0, BSL_Buffer in1,
    BSL_Buffer *out0, BSL_Buffer *out1)
{
#ifndef HITLS_CRYPTO_SPAKE2PLUS
    (void)in0;
    (void)in1;
    (void)out0;
    (void)out1;
#endif
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }
    
    if (ctx->role != CRYPT_PAKE_RESP) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
        return CRYPT_PAKE_INVALID_ROLE;
    }
    
    int32_t ret = CRYPT_SUCCESS;
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ret = CRYPT_SPAKE2PLUS_RespSetup(ctx, in0, in1, out0, out1);
            break;
#endif
        default:
            ret=CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

int32_t CRYPT_EAL_PakeReqDerive(CRYPT_EAL_PakeCtx *ctx, BSL_Buffer in0, BSL_Buffer in1,
    BSL_Buffer *out0, BSL_Buffer *out1)
{
#ifndef HITLS_CRYPTO_SPAKE2PLUS
    (void)in0;
    (void)in1;
    (void)out0;
    (void)out1;
#endif
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }

    if (ctx->role != CRYPT_PAKE_REQ) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
        return CRYPT_PAKE_INVALID_ROLE;
    }
    
    int32_t ret = CRYPT_SUCCESS;
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ret=CRYPT_SPAKE2PLUS_ReqDerive(ctx, in0, in1, out0, out1);
            break;
#endif
        default:
            ret = CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

int32_t CRYPT_EAL_PakeRespDerive(CRYPT_EAL_PakeCtx *ctx, BSL_Buffer in0, BSL_Buffer *out0)
{
#ifndef HITLS_CRYPTO_SPAKE2PLUS
    (void)in0;
    (void)out0;
#endif
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return CRYPT_PAKE_NULL_INPUT;
    }

    if (ctx->role != CRYPT_PAKE_RESP) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ROLE);
        return CRYPT_PAKE_INVALID_ROLE;
    }

    int32_t ret = CRYPT_SUCCESS;
    switch (ctx->type) {
#ifdef HITLS_CRYPTO_SPAKE2PLUS
        case CRYPT_PAKE_SPAKE2PLUS:
            ret = CRYPT_SPAKE2PLUS_RespDerive(ctx, in0, out0);
            break;
#endif
        default:
            ret = CRYPT_PAKE_INVALID_ARG;
            break;
    }
    return ret;
}

CRYPT_EAL_KdfCtx* CRYPT_EAL_PakeGetKdfCtx(CRYPT_EAL_PakeCtx* ctx, CRYPT_PAKE_KDF kdf)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_PAKE_NULL_INPUT);
        return NULL;
    }

    switch (kdf.algId) {
        case CRYPT_KDF_PBKDF2: {
            const BSL_Buffer fields[] = {ctx->password, ctx->prover, ctx->verifier};
            const uint32_t fieldCount = sizeof(fields) / sizeof(fields[0]);
            uint64_t totalLen64 = 0;
            for (uint32_t i = 0; i < fieldCount; i++) {
                totalLen64 += sizeof(uint64_t) + (uint64_t)fields[i].dataLen;
            }
            if (totalLen64 > UINT32_MAX) {
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ARG);
                return NULL;
            }
            uint32_t totalLen = (uint32_t)totalLen64;
            uint8_t *buffer = BSL_SAL_Malloc(totalLen);
            if (buffer == NULL) {
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_MEMORY_ALLOC_FAIL);
                return NULL;
            }

            CRYPT_MAC_AlgId algId = kdf.param.pbkdf2.mac;
            uint32_t it = kdf.param.pbkdf2.iteration;
            uint32_t saltLen = kdf.param.pbkdf2.salt.dataLen;
            uint8_t *salt = kdf.param.pbkdf2.salt.data;
            int32_t ret = CRYPT_SUCCESS;

            uint32_t offset = 0;
            for (uint32_t i = 0; i < fieldCount; i++) {
                PUT_UINT64_LE(fields[i].dataLen, buffer, offset);
                offset += sizeof(uint64_t);
                memcpy(buffer + offset, fields[i].data, fields[i].dataLen);
                offset += fields[i].dataLen;
            }
            CRYPT_EAL_KdfCtx *kdfCtx = CRYPT_EAL_KdfNewCtx(kdf.algId);
            if (kdfCtx == NULL) {
                BSL_SAL_ClearFree(buffer, totalLen);
                BSL_ERR_PUSH_ERROR(CRYPT_PAKE_MEMORY_ALLOC_FAIL);
                return NULL;
            }
            BSL_Param params[5] = {{0}, {0}, {0}, {0}, BSL_PARAM_END};
            ret = BSL_PARAM_InitValue(&params[0], CRYPT_PARAM_KDF_MAC_ID, BSL_PARAM_TYPE_UINT32, &algId, sizeof(algId));
            if (ret != CRYPT_SUCCESS) {
                goto ERR;
            }
            ret = BSL_PARAM_InitValue(&params[1], CRYPT_PARAM_KDF_PASSWORD, BSL_PARAM_TYPE_OCTETS, buffer, totalLen);
            if (ret != CRYPT_SUCCESS) {
                goto ERR;
            }
            ret = BSL_PARAM_InitValue(&params[2], CRYPT_PARAM_KDF_SALT, BSL_PARAM_TYPE_OCTETS, salt, saltLen);
            if (ret!=CRYPT_SUCCESS) {
                goto ERR;
            }
            ret = BSL_PARAM_InitValue(&params[3], CRYPT_PARAM_KDF_ITER, BSL_PARAM_TYPE_UINT32, &it, sizeof(it));
            if (ret != CRYPT_SUCCESS) {
                goto ERR;
            }
            ret = CRYPT_EAL_KdfSetParam(kdfCtx, params);
            if (ret != CRYPT_SUCCESS) {
                goto ERR;
            }
            BSL_SAL_ClearFree(buffer, totalLen);
            return kdfCtx;
ERR:
            BSL_SAL_ClearFree(buffer, totalLen);
            CRYPT_EAL_KdfFreeCtx(kdfCtx);
            return NULL;
        }
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_PAKE_INVALID_ALG_TYPE);
            return NULL;
    }
}

void *CRYPT_PAKE_GetInternalCtx(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL)
        return NULL;
    return ctx->ctx;
}

BSL_Buffer CRYPT_PAKE_GetPassword(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL)
        return (BSL_Buffer){0};
    return ctx->password;
}

BSL_Buffer CRYPT_PAKE_GetProver(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL)
        return (BSL_Buffer){0};
    return ctx->prover;
}

BSL_Buffer CRYPT_PAKE_GetVerifier(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL)
        return (BSL_Buffer){0};
    return ctx->verifier;
}

CRYPT_PAKE_CipherSuite CRYPT_PAKE_GetCipherSuite(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL)
        return (CRYPT_PAKE_CipherSuite){0};
    return ctx->cipherSuite;
}

BSL_Buffer CRYPT_PAKE_GetContext(CRYPT_EAL_PakeCtx *ctx)
{
    if (ctx == NULL)
        return (BSL_Buffer){0};
    return ctx->context;
}

#endif
