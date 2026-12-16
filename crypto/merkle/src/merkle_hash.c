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
#ifdef HITLS_CRYPTO_MERKLE

#include <stdint.h>
#include "bsl_err_internal.h"
#include "crypt_errno.h"
#include "crypt_utils.h"
#include "crypt_eal_md.h"
#include "crypt_merkle.h"
#include "merkle_local.h"

static int32_t MerkleMdNewCtxError(void *libCtx, const char *attrName, uint64_t previousId)
{
#ifdef HITLS_BSL_ERR
    uint64_t currentId = 0;
    int32_t err = BSL_ERR_PeekLastErrorWithId(&currentId);
    if (currentId != 0 && currentId != previousId) {
        return err;
    }
#else
    (void)previousId;
#endif
    int32_t errRet = (libCtx != NULL || attrName != NULL) ? CRYPT_PROVIDER_NOT_FOUND : CRYPT_MEM_ALLOC_FAIL;
    BSL_ERR_PUSH_ERROR(errRet);
    return errRet;
}

/**
 * @brief Internal helper: compute a hash with a domain-separation prefix byte.
 *
 * Computes H(prefix || data1 || data2) where data2 may be NULL.
 */
static int32_t MerkleHashWithPrefix(CRYPT_MD_AlgId mdAlgId, void *libCtx, const char *attrName,
                                    uint8_t prefix,
                                    const uint8_t *data1, uint32_t data1Len,
                                    const uint8_t *data2, uint32_t data2Len,
                                    uint8_t *out, uint32_t outLen)
{
    if ((data1 == NULL && data1Len > 0) || (data2 == NULL && data2Len > 0)) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

#ifndef HITLS_CRYPTO_PROVIDER
    if (libCtx != NULL || attrName != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return CRYPT_NOT_SUPPORT;
    }
#endif
    if (libCtx == NULL && attrName == NULL && !CRYPT_EAL_MdIsValidAlgId(mdAlgId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_EAL_ERR_ALGID);
        return CRYPT_EAL_ERR_ALGID;
    }

    uint64_t previousId = 0;
#ifdef HITLS_BSL_ERR
    (void)BSL_ERR_PeekLastErrorWithId(&previousId);
#endif

    CRYPT_EAL_MdCtx *mdCtx = NULL;
#ifdef HITLS_CRYPTO_PROVIDER
    if (libCtx != NULL || attrName != NULL) {
        mdCtx = CRYPT_EAL_ProviderMdNewCtx(libCtx, mdAlgId, attrName);
    } else {
        mdCtx = CRYPT_EAL_MdNewCtx(mdAlgId);
    }
#else
    mdCtx = CRYPT_EAL_MdNewCtx(mdAlgId);
#endif
    if (mdCtx == NULL) {
        return MerkleMdNewCtxError(libCtx, attrName, previousId);
    }

    int32_t ret;
    uint32_t finalLen = outLen;
    GOTO_ERR_IF_EX(CRYPT_EAL_MdInit(mdCtx), ret);
    GOTO_ERR_IF_EX(CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1), ret);
    if (data1Len > 0) {
        GOTO_ERR_IF_EX(CRYPT_EAL_MdUpdate(mdCtx, data1, data1Len), ret);
    }
    if (data2Len > 0) {
        GOTO_ERR_IF_EX(CRYPT_EAL_MdUpdate(mdCtx, data2, data2Len), ret);
    }
    GOTO_ERR_IF_EX(CRYPT_EAL_MdFinal(mdCtx, out, &finalLen), ret);

ERR:
#if defined(HITLS_BSL_ERR) && !defined(HITLS_CRYPTO_EAL_REPORT)
    if (ret != CRYPT_SUCCESS) {
        uint64_t currentId = 0;
        if (BSL_ERR_PeekLastErrorWithId(&currentId) != ret || currentId == previousId) {
            BSL_ERR_PUSH_ERROR(ret);
        }
    }
#endif
    CRYPT_EAL_MdFreeCtx(mdCtx);
    return ret;
}

int32_t MerkleHashLeaf(CRYPT_MD_AlgId mdAlgId, void *libCtx, const char *attrName,
                       const uint8_t *data, uint32_t dataLen,
                       uint8_t *out, uint32_t outLen)
{
    if (out == NULL || outLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    /* data may be NULL when dataLen == 0 (empty leaf), which is valid */
    return MerkleHashWithPrefix(mdAlgId, libCtx, attrName,
                                CRYPT_MERKLE_LEAF_PREFIX,
                                data, dataLen,
                                NULL, 0,
                                out, outLen);
}

int32_t MerkleHashNode(CRYPT_MD_AlgId mdAlgId, void *libCtx, const char *attrName,
                       const uint8_t *left, const uint8_t *right,
                       uint32_t hashLen, uint8_t *out, uint32_t outLen)
{
    if (left == NULL || right == NULL || out == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (hashLen == 0 || outLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    return MerkleHashWithPrefix(mdAlgId, libCtx, attrName,
                                CRYPT_MERKLE_NODE_PREFIX,
                                left, hashLen,
                                right, hashLen,
                                out, outLen);
}

#endif /* HITLS_CRYPTO_MERKLE */
