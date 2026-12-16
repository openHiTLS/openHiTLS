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
#if defined(HITLS_CRYPTO_CODECS) && defined(HITLS_CRYPTO_PROVIDER)
#include <stdint.h>
#include "crypt_eal_codecs.h"
#include "crypt_eal_implprovider.h"
#include "crypt_provider.h"
#include "crypt_params_key.h"
#include "crypt_types.h"
#include "crypt_errno.h"
#include "decode_local.h"
#include "bsl_list.h"
#include "bsl_errno.h"
#include "bsl_err_internal.h"

static CRYPT_DECODER_Node *CreateDecoderNode(const char *format, const char *type, const char *targetFormat,
    const char *targetType, const BSL_Param *input)
{
    CRYPT_DECODER_Node *decoderNode = BSL_SAL_Calloc(1, sizeof(CRYPT_DECODER_Node));
    if (decoderNode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }

    decoderNode->inData.format = format;
    decoderNode->inData.type = type;
    decoderNode->inData.data = (BSL_Param *)(uintptr_t)input;
    decoderNode->outData.format = targetFormat;
    decoderNode->outData.type = targetType;
    return decoderNode;
}

static void FreeDecoderNode(CRYPT_DECODER_Node *decoderNode)
{
    if (decoderNode == NULL) {
        return;
    }
    CRYPT_DECODE_FreeOutData(decoderNode->decoderCtx, decoderNode->outData.data);
    BSL_SAL_Free(decoderNode);
}

CRYPT_DECODER_PoolCtx *CRYPT_DECODE_PoolNewCtx(CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    int32_t pkeyAlgId, const char *format, const char *type)
{
    CRYPT_DECODER_PoolCtx *poolCtx = BSL_SAL_Calloc(1, sizeof(CRYPT_DECODER_PoolCtx));
    if (poolCtx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }
    
    poolCtx->libCtx = libCtx;
    poolCtx->attrName = attrName;
    poolCtx->decoders = BSL_LIST_New(sizeof(CRYPT_DECODER_Ctx));
    if (poolCtx->decoders == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        BSL_SAL_Free(poolCtx);
        return NULL;
    }

    poolCtx->decoderPath = BSL_LIST_New(sizeof(CRYPT_DECODER_Node));
    if (poolCtx->decoderPath == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        goto ERR;
    }
    poolCtx->inputFormat = format;
    poolCtx->inputType = type;
    poolCtx->inputPkeyAlgId = pkeyAlgId;
    poolCtx->targetFormat = NULL;
    poolCtx->targetType = NULL;
    return poolCtx;
ERR:
    BSL_LIST_FREE(poolCtx->decoders, NULL);
    BSL_SAL_Free(poolCtx);
    return NULL;
}

void CRYPT_DECODE_PoolFreeCtx(CRYPT_DECODER_PoolCtx *poolCtx)
{
    if (poolCtx == NULL) {
        return;
    }
    
    /* Free decoder path list and all decoder nodes */
    if (poolCtx->decoderPath != NULL) {
        BSL_LIST_FREE(poolCtx->decoderPath, (BSL_LIST_PFUNC_FREE)FreeDecoderNode);
    }
    /* Free decoder list and all decoder contexts */
    if (poolCtx->decoders != NULL) {
        BSL_LIST_FREE(poolCtx->decoders, (BSL_LIST_PFUNC_FREE)CRYPT_DECODE_Free);
    }

    BSL_SAL_Free(poolCtx);
}

static int32_t SetDecodeType(void *val, int32_t valLen, const char **targetValue)
{
    if (valLen <= 0 || valLen > MAX_CRYPT_DECODE_FORMAT_TYPE_SIZE) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    *targetValue = val;
    return CRYPT_SUCCESS;
}

static int32_t SetFlagFreeOutData(CRYPT_DECODER_PoolCtx *poolCtx, void *val, int32_t valLen)
{
    if (valLen != sizeof(bool)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (poolCtx->decoderPath == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    BslListNode *lastNode = BSL_LIST_LastNode(poolCtx->decoderPath);
    if (lastNode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    CRYPT_DECODER_Node *currNode = (CRYPT_DECODER_Node *)BSL_LIST_GetData(lastNode);
    if (currNode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    BslListNode *prevListNode = BSL_LIST_GetPrevNode(lastNode);
    /*
     * decoderPath tail is the current search node. Its input comes from the
     * previous path node's outData
     */
    CRYPT_DECODER_Node *prevNode = (CRYPT_DECODER_Node *)BSL_LIST_GetData(prevListNode);
    if (prevNode == NULL) {
        return CRYPT_SUCCESS;
    }
    bool isFreeOutData = *(bool *)val;
    if (prevNode->outData.data != currNode->inData.data) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (!isFreeOutData) {
        prevNode->outData.data = NULL;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_DECODE_PoolCtrl(CRYPT_DECODER_PoolCtx *poolCtx, int32_t cmd, void *val, int32_t valLen)
{
    if (poolCtx == NULL || val == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    
    switch (cmd) {
        case CRYPT_DECODE_POOL_CMD_SET_TARGET_TYPE:
            return SetDecodeType(val, valLen, &poolCtx->targetType);
        case CRYPT_DECODE_POOL_CMD_SET_TARGET_FORMAT:
            return SetDecodeType(val, valLen, &poolCtx->targetFormat);
        case CRYPT_DECODE_POOL_CMD_SET_FLAG_FREE_OUT_DATA:
            return SetFlagFreeOutData(poolCtx, val, valLen);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
    }
}

static int32_t CollectDecoder(CRYPT_DECODER_Ctx *decoderCtx, void *args)
{
    int32_t ret;
    CRYPT_DECODER_PoolCtx *poolCtx = (CRYPT_DECODER_PoolCtx *)args;
    if (poolCtx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    // TODO: Filter the decoder by input format and type According to poolCtx
    BSL_Param param[3] = {
        {CRYPT_PARAM_DECODE_LIB_CTX, BSL_PARAM_TYPE_CTX_PTR, poolCtx->libCtx, 0, 0},
        {CRYPT_PARAM_DECODE_TARGET_ATTR_NAME, BSL_PARAM_TYPE_OCTETS_PTR, (void *)(uintptr_t)poolCtx->attrName, 0, 0},
        BSL_PARAM_END
    };
#ifdef HITLS_BSL_ERR
    uint64_t beforeErrId = 0;
    (void)BSL_ERR_PeekLastErrorWithId(&beforeErrId);
#endif
    ret = CRYPT_DECODE_SetParam(decoderCtx, param);
    if (ret != CRYPT_SUCCESS) {
#ifdef HITLS_BSL_ERR
        uint64_t afterErrId = 0;
        (void)BSL_ERR_PeekLastErrorWithId(&afterErrId);
        if (afterErrId == beforeErrId) {
            BSL_ERR_PUSH_ERROR(ret);
        }
#endif
        return ret;
    }
    ret = BSL_LIST_AddElement(poolCtx->decoders, decoderCtx, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        return ret;
    }

    return CRYPT_SUCCESS;
}

static CRYPT_DECODER_Ctx *GetUsableDecoderFromPool(CRYPT_DECODER_PoolCtx *poolCtx, CRYPT_DECODER_Node *currNode)
{
    const char *curFormat = currNode->inData.format;
    const char *curType = currNode->inData.type;
    for (BslListNode *decoderNode = BSL_LIST_FirstNode(poolCtx->decoders); decoderNode != NULL;
        decoderNode = BSL_LIST_GetNextNode(poolCtx->decoders, decoderNode)) {
        CRYPT_DECODER_Ctx *decoderCtx = (CRYPT_DECODER_Ctx *)BSL_LIST_GetData(decoderNode);
        bool isMatch = false;
        if (decoderCtx == NULL || decoderCtx->decoderState != CRYPT_DECODER_STATE_UNTRIED) {
            continue;
        }
        /* Check if decoder matches the current node's input format and type */
        if (curFormat != NULL && curType != NULL) {
            if ((decoderCtx->inFormat != NULL && BSL_SAL_StrcaseCmp(decoderCtx->inFormat, curFormat) == 0) &&
                (decoderCtx->inType == NULL || BSL_SAL_StrcaseCmp(decoderCtx->inType, curType) == 0)) {
                isMatch = true;
            }
        } else if (curFormat == NULL && curType != NULL) {
            if (decoderCtx->inType == NULL || BSL_SAL_StrcaseCmp(decoderCtx->inType, curType) == 0) {
                isMatch = true;
            }
        } else if (curFormat != NULL && curType == NULL) {
            if (decoderCtx->inFormat != NULL && BSL_SAL_StrcaseCmp(decoderCtx->inFormat, curFormat) == 0) {
                isMatch = true;
            }
        } else {
            isMatch = true;
        }
        if (!isMatch) {
            continue;
        }
        decoderCtx->decoderState = CRYPT_DECODER_STATE_TRING;
        return decoderCtx;
    }
    return NULL;
}

static int32_t UpdateDecoderPath(CRYPT_DECODER_PoolCtx *poolCtx, CRYPT_DECODER_Node *currNode)
{
    /* Create new node */
    CRYPT_DECODER_Node *newNode = CreateDecoderNode(currNode->outData.format, currNode->outData.type,
        poolCtx->targetFormat, poolCtx->targetType, currNode->outData.data);
    if (newNode == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = BSL_LIST_AddElement(poolCtx->decoderPath, newNode, BSL_LIST_POS_END);
    if (ret != BSL_SUCCESS) {
        BSL_SAL_FREE(newNode);
        return ret;
    }
    return CRYPT_SUCCESS;
}

typedef struct {
    uint64_t entryId;
    bool valid;
} DecodeChainErrSnapshot;

static void DecodeChainErrSave(DecodeChainErrSnapshot *snap)
{
    snap->entryId = 0;
    snap->valid = false;
#ifdef HITLS_BSL_ERR
    int32_t err = BSL_ERR_PeekLastErrorWithId(&snap->entryId);
    snap->valid = (err == BSL_SUCCESS || snap->entryId != 0u);
#endif
}

static void DecodeChainErrRestore(const DecodeChainErrSnapshot *snap)
{
    if (!snap->valid) {
        return;
    }
#ifdef HITLS_BSL_ERR
    uint64_t prevId = UINT64_MAX;
    for (;;) {
        uint64_t curId = 0;
        int32_t curErr = BSL_ERR_PeekLastErrorWithId(&curId);
        if (curErr == BSL_SUCCESS || curId == 0u || curId <= snap->entryId || curId >= prevId) {
            break;
        }
        prevId = curId;
        (void)BSL_ERR_GetLastError();
    }
#endif
}

static int32_t TryDecodeWithDecoder(CRYPT_DECODER_PoolCtx *poolCtx, CRYPT_DECODER_Node *currNode)
{
    /* Convert password buffer to parameter if provided */
    DecodeChainErrSnapshot errSnap;
    DecodeChainErrSave(&errSnap);
#ifdef HITLS_BSL_ERR
    bool suppressed = BSL_ERR_PushSuppressBegin();
#endif
    BSL_Param *decoderParam = NULL;
    int32_t ret = CRYPT_DECODE_Decode(currNode->decoderCtx, currNode->inData.data, &decoderParam);
#ifdef HITLS_BSL_ERR
    BSL_ERR_PushSuppressEnd(suppressed);
#endif
    if (ret == CRYPT_SUCCESS) {
        /* Get output format and type from decoder */
        BSL_Param outParam[3] = {
            {CRYPT_PARAM_DECODE_OUTPUT_FORMAT, BSL_PARAM_TYPE_OCTETS_PTR, NULL, 0, 0},
            {CRYPT_PARAM_DECODE_OUTPUT_TYPE, BSL_PARAM_TYPE_OCTETS_PTR, NULL, 0, 0},
            BSL_PARAM_END
        };
#ifdef HITLS_BSL_ERR
        uint64_t beforeGetErrId = 0;
        (void)BSL_ERR_PeekLastErrorWithId(&beforeGetErrId);
#endif
        ret = CRYPT_DECODE_GetParam(currNode->decoderCtx, outParam);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_DECODE_FreeOutData(currNode->decoderCtx, decoderParam);
#ifdef HITLS_BSL_ERR
            uint64_t afterGetErrId = 0;
            (void)BSL_ERR_PeekLastErrorWithId(&afterGetErrId);
            if (afterGetErrId == beforeGetErrId) {
                BSL_ERR_PUSH_ERROR(ret);
            }
#endif
            return ret;
        }
        
        currNode->outData.data = decoderParam;
        currNode->outData.format = outParam[0].value;
        currNode->outData.type = outParam[1].value;
        currNode->decoderCtx->decoderState = CRYPT_DECODER_STATE_SUCCESS;
        ret = UpdateDecoderPath(poolCtx, currNode);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_DECODE_FreeOutData(currNode->decoderCtx, decoderParam);
            currNode->outData.data = NULL;
            return ret;
        }

        return CRYPT_SUCCESS;
    } else {
        DecodeChainErrRestore(&errSnap);
        /* Mark the node as tried */
        currNode->decoderCtx->decoderState = CRYPT_DECODER_STATE_TRIED;
        return CRYPT_DECODE_RETRY;
    }
}

static void ResetLastNode(CRYPT_DECODER_PoolCtx *poolCtx)
{
    BslListNode *currListNode = BSL_LIST_LastNode(poolCtx->decoderPath);
    BslListNode *prevListNode = BSL_LIST_GetPrevNode(currListNode);
    CRYPT_DECODER_Node *prevNode = (CRYPT_DECODER_Node *)BSL_LIST_GetData(prevListNode);
    /* Reset the out data of previous node if found */
    if (prevNode != NULL) {
        CRYPT_DECODE_FreeOutData(prevNode->decoderCtx, prevNode->outData.data);
        prevNode->outData.data = NULL;
        prevNode->decoderCtx = NULL;
        prevNode->outData.format = poolCtx->targetFormat;
        prevNode->outData.type = poolCtx->targetType;
    }
    if (currListNode != NULL) {
        BSL_LIST_DeleteNode(poolCtx->decoderPath, currListNode, (BSL_LIST_PFUNC_FREE)FreeDecoderNode);
    }
}

static int32_t BackToLastLayerDecodeNode(CRYPT_DECODER_PoolCtx *poolCtx, CRYPT_DECODER_Node *currNode)
{
    if (poolCtx == NULL || currNode == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    ResetLastNode(poolCtx);
    /*
     * After popping one path node, restart candidate selection for the new tail.
     * then rescanned decoders from the beginning for that layer.
     */
    for (BslListNode *decoderNode = BSL_LIST_FirstNode(poolCtx->decoders); decoderNode != NULL;
        decoderNode = BSL_LIST_GetNextNode(poolCtx->decoders, decoderNode)) {
        CRYPT_DECODER_Ctx *decoderCtx = (CRYPT_DECODER_Ctx *)BSL_LIST_GetData(decoderNode);
        if (decoderCtx->decoderState == CRYPT_DECODER_STATE_TRIED) {
            decoderCtx->decoderState = CRYPT_DECODER_STATE_UNTRIED;
        }
    }

    return CRYPT_SUCCESS;
}

static bool IsStrMatch(const char *source, const char *target)
{
    if (source == NULL && target == NULL) {
        return true;
    }
    if (source == NULL || target == NULL) {
        return false;
    }
    return BSL_SAL_StrcaseCmp(source, target) == 0;
}

static int32_t DecodeWithKeyChain(CRYPT_DECODER_PoolCtx *poolCtx, BSL_Param **outParam)
{
    int32_t ret;
    CRYPT_DECODER_Ctx *decoderCtx = NULL;
    BslListNode *currPathNode = BSL_LIST_FirstNode(poolCtx->decoderPath);
    /*
     * decoderPath acts as an explicit DFS stack. The active search node is
     * always the tail: successful decode appends a child and moves to the new
     * tail; backtracking removes the tail and resumes from the new tail.
     */
    while (currPathNode != NULL) {
        CRYPT_DECODER_Node *currNode = (CRYPT_DECODER_Node *)BSL_LIST_GetData(currPathNode);
        if (IsStrMatch(currNode->inData.format, poolCtx->targetFormat) &&
            IsStrMatch(currNode->inData.type, poolCtx->targetType)) {
            *outParam = currNode->inData.data;
            return CRYPT_SUCCESS;
        }
        /* Get the usable decoder from the pool */
        decoderCtx = GetUsableDecoderFromPool(poolCtx, currNode);
        /* If the decoder is found, try to decode */
        if (decoderCtx != NULL) {
            currNode->decoderCtx = decoderCtx;
            ret = TryDecodeWithDecoder(poolCtx, currNode);
            if (ret == CRYPT_DECODE_RETRY) {
                /* Stay on the same tail node and try the next decoder candidate. */
                continue;
            }
            currPathNode = BSL_LIST_LastNode(poolCtx->decoderPath);
        } else {
            ret = BackToLastLayerDecodeNode(poolCtx, currNode);
            currPathNode = BSL_LIST_LastNode(poolCtx->decoderPath);
        }
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }

    BSL_ERR_PUSH_ERROR(CRYPT_DECODE_ERR_NO_USABLE_DECODER);
    return CRYPT_DECODE_ERR_NO_USABLE_DECODER;
}

typedef int32_t (*CRYPT_DECODE_ProviderProcessCb)(CRYPT_DECODER_Ctx *decoderCtx, void *args);
typedef struct {
    CRYPT_DECODE_ProviderProcessCb cb;
    void *args;
} CRYPT_DECODE_ProviderProcessArgs;

static int32_t ProcessEachProviderDecoder(CRYPT_EAL_ProvMgrCtx *ctx, void *args)
{
    CRYPT_DECODE_ProviderProcessArgs *processArgs = (CRYPT_DECODE_ProviderProcessArgs *)args;
    CRYPT_DECODER_Ctx *decoderCtx = NULL;
    CRYPT_EAL_AlgInfo *algInfos = NULL;
    int32_t ret;

    if (ctx == NULL || args == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    ret = CRYPT_EAL_ProviderQuery(ctx, CRYPT_EAL_OPERAID_DECODER, &algInfos);
    if (algInfos == NULL) {
        return CRYPT_SUCCESS;
    }
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    for (int32_t i = 0; algInfos != NULL && algInfos[i].algId != 0; i++) {
        decoderCtx = CRYPT_DECODE_NewDecoderCtxByMethod(algInfos[i].implFunc, ctx, algInfos[i].attr);
        if (decoderCtx == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }
#ifdef HITLS_BSL_ERR
        uint64_t beforeCbErrId = 0;
        (void)BSL_ERR_PeekLastErrorWithId(&beforeCbErrId);
#endif
        ret = processArgs->cb(decoderCtx, processArgs->args);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_DECODE_Free(decoderCtx);
#ifdef HITLS_BSL_ERR
            uint64_t afterCbErrId = 0;
            (void)BSL_ERR_PeekLastErrorWithId(&afterCbErrId);
            if (afterCbErrId == beforeCbErrId) {
                BSL_ERR_PUSH_ERROR(ret);
            }
#endif
            return ret;
        }
    }

    return CRYPT_SUCCESS;
}

int32_t CRYPT_DECODE_ProviderProcessAll(CRYPT_EAL_LibCtx *ctx, CRYPT_DECODE_ProviderProcessCb cb, void *args)
{
    if (cb == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    CRYPT_DECODE_ProviderProcessArgs processArgs = {
        .cb = cb,
        .args = args
    };
    return CRYPT_EAL_ProviderProcessAll(ctx, ProcessEachProviderDecoder, &processArgs);
}

int32_t CRYPT_DECODE_PoolDecode(CRYPT_DECODER_PoolCtx *poolCtx, const BSL_Param *inParam, BSL_Param **outParam)
{
    if (poolCtx == NULL || inParam == NULL || outParam == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (*outParam != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    int32_t ret = CRYPT_DECODE_ProviderProcessAll(poolCtx->libCtx, CollectDecoder, poolCtx);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (BSL_LIST_COUNT(poolCtx->decoders) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_DECODE_ERR_NO_DECODER);
        return CRYPT_DECODE_ERR_NO_DECODER;
    }
    CRYPT_DECODER_Node *initialNode = CreateDecoderNode(poolCtx->inputFormat, poolCtx->inputType,
        poolCtx->targetFormat, poolCtx->targetType, inParam);
    if (initialNode == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    ret = BSL_LIST_AddElement(poolCtx->decoderPath, initialNode, BSL_LIST_POS_END);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(initialNode);
        return ret;
    }
    return DecodeWithKeyChain(poolCtx, outParam);
}

#endif /* HITLS_CRYPTO_CODECS && HITLS_CRYPTO_PROVIDER */
