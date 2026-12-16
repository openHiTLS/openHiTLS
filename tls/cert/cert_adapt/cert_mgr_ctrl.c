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

#include <stdint.h>
#include <string.h>
#include "tls_binlog_id.h"
#include "bsl_log_internal.h"
#include "bsl_log.h"
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "hitls_error.h"
#ifdef HITLS_TLS_FEATURE_SECURITY
#include "hitls_security.h"
#include "security.h"
#endif
#include "cert_method.h"
#include "cert.h"
#include "cert_mgr_ctx.h"

int32_t SAL_CERT_SetCertStore(CERT_MgrCtx *mgrCtx, HITLS_CERT_Store *store)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    SAL_CERT_StoreFree(mgrCtx, mgrCtx->certStore);
    mgrCtx->certStore = store;
    return HITLS_SUCCESS;
}

int32_t SAL_CERT_SetChainStore(CERT_MgrCtx *mgrCtx, HITLS_CERT_Store *store)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    SAL_CERT_StoreFree(mgrCtx, mgrCtx->chainStore);
    mgrCtx->chainStore = store;
    return HITLS_SUCCESS;
}

int32_t SAL_CERT_SetVerifyStore(CERT_MgrCtx *mgrCtx, HITLS_CERT_Store *store)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    SAL_CERT_StoreFree(mgrCtx, mgrCtx->verifyStore);
    mgrCtx->verifyStore = store;
    return HITLS_SUCCESS;
}

static int32_t GetOrInsertCertPair(CERT_MgrCtx *mgrCtx, HITLS_CERT_KeyType keyType, CERT_Pair **certPair)
{
    CERT_Pair *newCertPair = NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&newCertPair);
    if (ret != HITLS_SUCCESS || newCertPair == NULL) {
        newCertPair = BSL_SAL_Calloc(1u, sizeof(CERT_Pair));
        if (newCertPair == NULL) {
            return RETURN_ERROR_NUMBER_PROCESS(HITLS_MEMALLOC_FAIL, BINLOG_ID16102, "certPair calloc fail");
        }
        ret = BSL_HASH_Insert(mgrCtx->certPairs, keyType, 0, (uintptr_t)newCertPair, sizeof(CERT_Pair));
        if (ret != HITLS_SUCCESS) {
            BSL_SAL_FREE(newCertPair);
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID17339, "insert fail");
        }
    }
    *certPair = newCertPair;
    return HITLS_SUCCESS;
}

typedef struct {
    uint64_t entryId;
    bool valid;
} CertMgrErrSnapshot;

static void CertMgrErrSave(CertMgrErrSnapshot *snap)
{
    snap->entryId = 0;
    snap->valid = false;
#ifdef HITLS_BSL_ERR
    int32_t err = BSL_ERR_PeekLastErrorWithId(&snap->entryId);
    snap->valid = (err == BSL_SUCCESS || snap->entryId != 0u);
#endif
}

static void CertMgrErrRestore(const CertMgrErrSnapshot *snap)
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

/* Store a device certificate into the CERT_Pair identified by keyType. The keyType is
 * provided by the caller so that MTC certs can be stored under synthetic hash keys
 * (see HITLS_CERT_KeyType) instead of their key-derived type. */
static int32_t StoreCertUnderKeyType(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isTlcpEncCert,
    uint32_t keyType)
{
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    CERT_Pair *certPair = NULL;
    int32_t ret = GetOrInsertCertPair(mgrCtx, keyType, &certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }

    HITLS_CERT_Key **privateKey = &certPair->privateKey;
    HITLS_CERT_X509 **certPairCert = &certPair->cert;
#ifdef HITLS_TLS_PROTO_TLCP11
    if (isTlcpEncCert) {
        privateKey = &certPair->encPrivateKey;
        certPairCert = &certPair->encCert;
    }
#else
    (void)isTlcpEncCert;
#endif
    if (*privateKey != NULL) {
        CertMgrErrSnapshot errSnap;
        CertMgrErrSave(&errSnap);
#ifdef HITLS_BSL_ERR
        bool suppressed = BSL_ERR_PushSuppressBegin();
#endif
        ret = SAL_CERT_CheckPrivateKey(config, cert, *privateKey);
#ifdef HITLS_BSL_ERR
        BSL_ERR_PushSuppressEnd(suppressed);
#endif
        if (ret != HITLS_SUCCESS) {
            CertMgrErrRestore(&errSnap);
            /* If the certificate does not match the private key, release the private key. */
            SAL_CERT_KeyFree(mgrCtx, *privateKey);
            *privateKey = NULL;
        }
    }
    SAL_CERT_X509Free(*certPairCert);
    *certPairCert = cert;
    mgrCtx->currentCertKeyType = keyType;
    return HITLS_SUCCESS;
}

int32_t SAL_CERT_SetCurrentCert(HITLS_Config *config, HITLS_CERT_X509 *cert, bool isTlcpEncCert)
{
    if (cert == NULL || config == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_UNREGISTERED_CALLBACK);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16286, "unregistered callback");
    }

    HITLS_CERT_Key *pubkey = NULL;
    int32_t ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_PUB_KEY, NULL, (void *)&pubkey);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16099, "GET PUB KEY fail");
    }

    uint32_t keyType = TLS_CERT_KEY_TYPE_UNKNOWN;
    (void)SAL_CERT_KeyCtrl(config, pubkey, CERT_KEY_CTRL_GET_TYPE, NULL, (void *)&keyType);
    SAL_CERT_KeyFree(mgrCtx, pubkey);

    if (keyType == TLS_CERT_KEY_TYPE_UNKNOWN) {
        return HITLS_CERT_ERR_INVALID_KEY_TYPE;
    }
    return StoreCertUnderKeyType(config, cert, isTlcpEncCert, keyType);
}

#ifdef HITLS_TLS_MTC
static void MtcClearPairProperties(CERT_Pair *pair)
{
    BSL_SAL_FREE(pair->mtcAnchorId);
    TLS_MtcFreePatterns(pair->mtcPatterns, pair->mtcPatternCount);
    pair->mtcAnchorId = NULL;
    pair->mtcAnchorIdLen = 0;
    pair->mtcPatterns = NULL;
    pair->mtcPatternCount = 0;
}

#ifdef HITLS_TLS_FEATURE_SECURITY
static int32_t CheckMtcCertKeySecbits(HITLS_Config *config, HITLS_CERT_X509 *cert)
{
    HITLS_CERT_Key *pubkey = NULL;
    int32_t ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_PUB_KEY, NULL, (void *)&pubkey);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16318, "GET_PUB_KEY fail");
    }
    int32_t secBits = 0;
    (void)SAL_CERT_KeyCtrl(config, pubkey, CERT_KEY_CTRL_GET_SECBITS, NULL, (void *)&secBits);
    SAL_CERT_KeyFree(config->certMgrCtx, pubkey);

    if (SECURITY_CfgCheck(config, HITLS_SECURITY_SECOP_EE_KEY, secBits, 0, cert) != SECURITY_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_EE_KEY_WITH_INSECURE_SECBITS);
        return HITLS_CERT_ERR_EE_KEY_WITH_INSECURE_SECBITS;
    }
    return HITLS_SUCCESS;
}
#endif

HITLS_MTC_LOCAL int32_t SAL_CERT_SetMtcCertAndKey(HITLS_Config *config, HITLS_MtcCertMode mode,
    HITLS_CERT_X509 *cert, HITLS_CERT_Key *privateKey,
    const uint8_t *properties, uint32_t propertiesLen, bool isClone)
{
    if (config == NULL || cert == NULL || privateKey == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_UNREGISTERED_CALLBACK);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16286, "unregistered callback");
    }
    if (mode != HITLS_MTC_CERT_MODE_STANDALONE && mode != HITLS_MTC_CERT_MODE_LANDMARK) {
        BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
        return HITLS_INVALID_INPUT;
    }
    if ((properties == NULL) != (propertiesLen == 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
        return HITLS_INVALID_INPUT;
    }
    if (!SAL_CERT_IsMtcCertificate(config, cert)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_NOT_MTC_CERT);
        return HITLS_MTC_ERR_NOT_MTC_CERT;
    }

    int32_t ret = HITLS_SUCCESS;
    uint8_t *caId = NULL;
    uint32_t caIdLen = 0;
    uint16_t certLogNumber = 0;
    TLS_MtcCertProperties parsedProps = {0};
    HITLS_CERT_X509 *newCert = NULL;
    HITLS_CERT_Key *newKey = NULL;
    HITLS_CERT_KeyType keyType = (mode == HITLS_MTC_CERT_MODE_LANDMARK) ?
        TLS_CERT_KEY_TYPE_MTC_LANDMARK : TLS_CERT_KEY_TYPE_MTC_STANDALONE;
    CERT_Pair *certPair = NULL;

#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = CheckMtcCertKeySecbits(config, cert);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif

    ret = SAL_CERT_CheckPrivateKey(config, cert, privateKey);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    ret = TLS_MtcExtractCertIdentity(config, cert, &caId, &caIdLen, &certLogNumber);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    if (properties != NULL && propertiesLen > 0) {
        ret = TLS_MtcParseCertProperties(properties, propertiesLen, &parsedProps);
        if (ret != HITLS_PKI_SUCCESS) {
            goto ERR;
        }
        ret = TLS_MtcValidateCertPropertiesForCert(mode, caId, caIdLen, certLogNumber, &parsedProps);
        if (ret != HITLS_SUCCESS) {
            goto ERR;
        }
    } else if (mode == HITLS_MTC_CERT_MODE_STANDALONE) {
        /* Standalone MTC without explicit CERTIFICATE PROPERTIES derives its anchor ID from issuer CA ID. */
        parsedProps.anchorId = caId;
        parsedProps.anchorIdLen = caIdLen;
        caId = NULL;
        caIdLen = 0;
    } else {
        /* Landmark-relative MTC requires explicit CERTIFICATE PROPERTIES carrying trust_anchor_id. */
        ret = HITLS_MTC_ERR_PROPS_ABSENT;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    if (isClone) {
        newCert = SAL_CERT_X509Dup(mgrCtx, cert);
        if (newCert == NULL) {
            ret = HITLS_CERT_ERR_X509_DUP;
            BSL_ERR_PUSH_ERROR(ret);
            goto ERR;
        }
        newKey = SAL_CERT_KeyDup(mgrCtx, privateKey);
        if (newKey == NULL) {
            ret = HITLS_CERT_ERR_KEY_DUP;
            BSL_ERR_PUSH_ERROR(ret);
            goto ERR;
        }
    } else {
        newCert = cert;
        newKey = privateKey;
    }

    ret = GetOrInsertCertPair(mgrCtx, keyType, &certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        ret = (ret != HITLS_SUCCESS) ? ret : HITLS_MEMALLOC_FAIL;
        goto ERR;
    }

    /* Atomic commit: no fallible operations after this point. */
    SAL_CERT_X509Free(certPair->cert);
    SAL_CERT_KeyFree(mgrCtx, certPair->privateKey);
    SAL_CERT_ChainFree(certPair->chain);
    MtcClearPairProperties(certPair);

    certPair->cert = newCert;
    certPair->privateKey = newKey;
    certPair->chain = NULL;
    certPair->mtcAnchorId = parsedProps.anchorId;
    certPair->mtcAnchorIdLen = parsedProps.anchorIdLen;
    certPair->mtcPatterns = parsedProps.patterns;
    certPair->mtcPatternCount = parsedProps.patternCount;
    BSL_SAL_FREE(caId);
    return HITLS_SUCCESS;

ERR:
    BSL_SAL_FREE(caId);
    TLS_MtcCertPropertiesClear(&parsedProps);
    if (isClone) {
        SAL_CERT_X509Free(newCert);
        SAL_CERT_KeyFree(mgrCtx, newKey);
    }
    return ret;
}

static bool MtcClientIdsMatchCandidate(const uint8_t *ids, uint32_t idsLen,
    const uint8_t *anchor, uint32_t anchorLen,
    const TLS_MtcTrustAnchorPattern *patterns, uint32_t patternCount,
    const uint8_t *excludedId, uint32_t excludedIdLen)
{
    uint32_t off = 0;
    while (off < idsLen) {
        uint8_t len = ids[off++];
        if (len == 0 || len > idsLen - off) {
            break;
        }
        const uint8_t *id = ids + off;
        off += len;
        if (len > TLS_MTC_TA_ID_MAX_LEN || !TLS_MtcIsCanonicalOid(id, len)) {
            continue;
        }
        if (anchorLen > 0 && len == anchorLen && memcmp(id, anchor, anchorLen) == 0) {
            return true;
        }
        bool excluded = excludedId != NULL && len == excludedIdLen &&
            memcmp(id, excludedId, excludedIdLen) == 0;
        if (!excluded) {
            for (uint32_t i = 0; i < patternCount; i++) {
                if (TLS_MtcTrustAnchorPatternContains(&patterns[i], id, len)) {
                    return true;
                }
            }
        }
    }
    return false;
}

static bool MtcSlotReady(CERT_MgrCtx *mgrCtx, uint32_t keyType, CERT_Pair **out)
{
    CERT_Pair *pair = NULL;
    if (BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&pair) != HITLS_SUCCESS || pair == NULL) {
        *out = NULL;
        return false;
    }
    *out = pair;
    return pair->cert != NULL && pair->privateKey != NULL;
}

HITLS_MTC_LOCAL uint32_t SAL_CERT_MtcSelectSlot(CERT_MgrCtx *mgrCtx, uint32_t usableSlotMask,
    const uint8_t *clientIds, uint32_t clientIdsLen)
{
    if (mgrCtx == NULL || usableSlotMask == 0 || clientIds == NULL || clientIdsLen == 0) {
        return 0;
    }
    CERT_Pair *lmPair = NULL;
    CERT_Pair *saPair = NULL;
    bool lmReady = ((usableSlotMask & TLS_MTC_SLOT_BIT_LANDMARK) != 0) &&
        MtcSlotReady(mgrCtx, (uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK, &lmPair);
    bool saReady = ((usableSlotMask & TLS_MTC_SLOT_BIT_STANDALONE) != 0) &&
        MtcSlotReady(mgrCtx, (uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE, &saPair);

    const uint8_t *lmAnchor = (lmPair != NULL) ? lmPair->mtcAnchorId : NULL;
    uint32_t lmAnchorLen = (lmPair != NULL) ? lmPair->mtcAnchorIdLen : 0;
    const TLS_MtcTrustAnchorPattern *lmPatterns = (lmPair != NULL) ? lmPair->mtcPatterns : NULL;
    uint32_t lmPatternCount = (lmPair != NULL) ? lmPair->mtcPatternCount : 0;

    const uint8_t *saAnchor = (saPair != NULL) ? saPair->mtcAnchorId : NULL;
    uint32_t saAnchorLen = (saPair != NULL) ? saPair->mtcAnchorIdLen : 0;
    const TLS_MtcTrustAnchorPattern *saPatterns = (saPair != NULL) ? saPair->mtcPatterns : NULL;
    uint32_t saPatternCount = (saPair != NULL) ? saPair->mtcPatternCount : 0;

    const uint8_t *caId = NULL;
    uint32_t caIdLen = 0;
    if (!TLS_MtcGetLandmarkCaId(lmAnchor, lmAnchorLen, &caId, &caIdLen) && saAnchorLen > 0) {
        caId = saAnchor;
        caIdLen = saAnchorLen;
    }

    if (lmReady && (lmAnchorLen > 0 || lmPatternCount > 0) &&
        MtcClientIdsMatchCandidate(clientIds, clientIdsLen, lmAnchor, lmAnchorLen,
            lmPatterns, lmPatternCount, caId, caIdLen)) {
        return (uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK;
    }
    if (saReady && (saAnchorLen > 0 || saPatternCount > 0) &&
        MtcClientIdsMatchCandidate(clientIds, clientIdsLen, saAnchor, saAnchorLen,
            saPatterns, saPatternCount, NULL, 0)) {
        return (uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE;
    }
    return 0;
}

HITLS_MTC_LOCAL int32_t SAL_CERT_BuildMtcAnchorList(CERT_MgrCtx *mgrCtx, uint32_t usableSlotMask,
    uint8_t *out, uint32_t *outLen)
{
    if (mgrCtx == NULL || out == NULL || outLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    static const struct {
        uint32_t keyType;
        uint32_t slotBit;
    } kPrefOrder[] = {
        {(uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK, TLS_MTC_SLOT_BIT_LANDMARK},
        {(uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE, TLS_MTC_SLOT_BIT_STANDALONE},
    };
    uint32_t cap = *outLen;
    *outLen = 0;
    if (usableSlotMask == 0) {
        return HITLS_SUCCESS;
    }

    uint32_t off = 0;
    const uint8_t *prevId = NULL;
    uint32_t prevIdLen = 0;
    for (uint32_t s = 0; s < sizeof(kPrefOrder) / sizeof(kPrefOrder[0]); s++) {
        if ((usableSlotMask & kPrefOrder[s].slotBit) == 0) {
            continue;
        }
        CERT_Pair *pair = NULL;
        if (!MtcSlotReady(mgrCtx, kPrefOrder[s].keyType, &pair) ||
            pair->mtcAnchorId == NULL || pair->mtcAnchorIdLen == 0) {
            continue;
        }
        if (prevId != NULL && prevIdLen == pair->mtcAnchorIdLen &&
            memcmp(prevId, pair->mtcAnchorId, prevIdLen) == 0) {
            continue;
        }
        if (pair->mtcAnchorIdLen > TLS_MTC_TA_ID_MAX_LEN ||
            (uint64_t)off + 1u + pair->mtcAnchorIdLen > TLS_MTC_TA_LIST_MAX_LEN ||
            (uint64_t)off + 1u + pair->mtcAnchorIdLen > cap) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
        out[off++] = (uint8_t)pair->mtcAnchorIdLen;
        (void)memcpy(out + off, pair->mtcAnchorId, pair->mtcAnchorIdLen);
        off += pair->mtcAnchorIdLen;
        prevId = pair->mtcAnchorId;
        prevIdLen = pair->mtcAnchorIdLen;
    }
    *outLen = off;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_MTC */

HITLS_CERT_X509 *SAL_CERT_GetCurrentCert(CERT_MgrCtx *mgrCtx)
{
    if (mgrCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16287, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "mgrCtx null", 0, 0, 0, 0);
        return NULL;
    }
    uint32_t keyType = mgrCtx->currentCertKeyType;
    CERT_Pair *certPair = NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16288, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "idx err", 0, 0, 0, 0);
        return NULL;
    }
    return certPair->cert;
}

HITLS_CERT_X509 *SAL_CERT_GetCert(CERT_MgrCtx *mgrCtx, HITLS_CERT_KeyType keyType)
{
    if (mgrCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16289, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "mgrCtx null", 0, 0, 0, 0);
        return NULL;
    }

    CERT_Pair *certPair = NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16290, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "idx err", 0, 0, 0, 0);
        return NULL;
    }
    return certPair->cert;
}

/* Store a private key into the CERT_Pair identified by keyType (caller-provided so MTC
 * keys land in the same synthetic slot as their MTC cert). */
static int32_t StoreKeyUnderKeyType(HITLS_Config *config, HITLS_CERT_Key *key, bool isTlcpEncCertPriKey,
    uint32_t keyType)
{
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    CERT_Pair *certPair = NULL;
    int32_t ret = GetOrInsertCertPair(mgrCtx, keyType, &certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }

    HITLS_CERT_Key **certPairPrivateKey = NULL;
    HITLS_CERT_X509 **cert = NULL;
#ifdef HITLS_TLS_PROTO_TLCP11
    if (isTlcpEncCertPriKey) {
        certPairPrivateKey = &certPair->encPrivateKey;
        cert = &certPair->encCert;
    } else
#endif
    {
        (void)isTlcpEncCertPriKey;
        certPairPrivateKey = &certPair->privateKey;
        cert = &certPair->cert;
    }
    if (*cert != NULL) {
        ret = SAL_CERT_CheckPrivateKey(config, *cert, key);
        if (ret != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16107, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "set private key error: cert and key mismatch, key type = %u.", keyType, 0, 0, 0);
            /* The certificate does not match the private key. */
            return ret;
        }
    }
    SAL_CERT_KeyFree(mgrCtx, *certPairPrivateKey);
    *certPairPrivateKey = key;
    mgrCtx->currentCertKeyType = keyType;
    return HITLS_SUCCESS;
}

int32_t SAL_CERT_SetCurrentPrivateKey(HITLS_Config *config, HITLS_CERT_Key *key, bool isTlcpEncCertPriKey)
{
    if (key == NULL || config == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_UNREGISTERED_CALLBACK);
        return HITLS_UNREGISTERED_CALLBACK;
    }

    uint32_t keyType = TLS_CERT_KEY_TYPE_UNKNOWN;
    (void)SAL_CERT_KeyCtrl(config, key, CERT_KEY_CTRL_GET_TYPE, NULL, (void *)&keyType);

    if (keyType == TLS_CERT_KEY_TYPE_UNKNOWN) {
        return HITLS_CERT_ERR_INVALID_KEY_TYPE;
    }
    return StoreKeyUnderKeyType(config, key, isTlcpEncCertPriKey, keyType);
}

HITLS_CERT_Key *SAL_CERT_GetCurrentPrivateKey(CERT_MgrCtx *mgrCtx, bool isTlcpEncCert)
{
    (void)isTlcpEncCert;
    if (mgrCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16291, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "mgrCtx null", 0, 0, 0, 0);
        return NULL;
    }
    uint32_t keyType = mgrCtx->currentCertKeyType;
    CERT_Pair *certPair = NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16292, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "certPair null", 0, 0, 0, 0);
        return NULL;
    }
#ifdef HITLS_TLS_PROTO_TLCP11
    if (isTlcpEncCert) {
        return certPair->encPrivateKey;
    }
#endif
    return certPair->privateKey;
}

HITLS_CERT_Key *SAL_CERT_GetPrivateKey(CERT_MgrCtx *mgrCtx, HITLS_CERT_KeyType keyType)
{
    if (mgrCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16293, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "mgrCtx null", 0, 0, 0, 0);
        return NULL;
    }
    CERT_Pair *certPair =  NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16294, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "certPair null", 0, 0, 0, 0);
        return NULL;
    }

    return certPair->privateKey;
}

int32_t SAL_CERT_AddChainCert(CERT_MgrCtx *mgrCtx, HITLS_CERT_X509 *cert)
{
    if (mgrCtx == NULL || cert == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_NULL_INPUT, BINLOG_ID16392, "null input");
    }

    uint32_t keyType = mgrCtx->currentCertKeyType;
    if (keyType == TLS_CERT_KEY_TYPE_UNKNOWN) {
        BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_ADD_CHAIN_CERT);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_CERT_ERR_ADD_CHAIN_CERT, BINLOG_ID16390, "keyType unknown");
    }
    CERT_Pair *certPair =  NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)keyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        /* the certificate has not been loaded yet */
        BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_ADD_CHAIN_CERT);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_CERT_ERR_ADD_CHAIN_CERT, BINLOG_ID16391, "certPair null");
    }

    HITLS_CERT_Chain *newChain = NULL;
    HITLS_CERT_Chain *chain = certPair->chain;
    if (chain == NULL) {
        newChain = SAL_CERT_ChainNew();
        if (newChain == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            return RETURN_ERROR_NUMBER_PROCESS(HITLS_MEMALLOC_FAIL, BINLOG_ID16295, "ChainNew fail");
        }
        chain = newChain;
    }

    ret = SAL_CERT_ChainAppend(chain, cert);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_FREE(newChain);
        return ret;
    }
    certPair->chain = chain;
    return HITLS_SUCCESS;
}

HITLS_CERT_Chain *SAL_CERT_GetCurrentChainCerts(CERT_MgrCtx *mgrCtx)
{
    if (mgrCtx == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16296, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "mgrCtx null", 0, 0, 0, 0);
        return NULL;
    }

    CERT_Pair *certPair =  NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)mgrCtx->currentCertKeyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16297, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "certPair null", 0, 0, 0, 0);
        return NULL;
    }

    return certPair->chain;
}

void SAL_CERT_ClearCurrentChainCerts(CERT_MgrCtx *mgrCtx)
{
    if (mgrCtx == NULL) {
        return;
    }

    CERT_Pair *certPair =  NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)mgrCtx->currentCertKeyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL || certPair->chain == NULL) {
        return;
    }
    SAL_CERT_ChainFree(certPair->chain);
    certPair->chain = NULL;
    return;
}

void SAL_CERT_ClearCertAndKey(CERT_MgrCtx *mgrCtx)
{
    if (mgrCtx == NULL) {
        return;
    }

    BSL_HASH_Hash *certPairs = mgrCtx->certPairs;
    for (BSL_HASH_Iterator it = BSL_HASH_IterBegin(certPairs); it != BSL_HASH_IterEnd(certPairs);) {
        uint32_t keyType = (uint32_t)BSL_HASH_HashIterKey(certPairs, it);
        uintptr_t ptr = BSL_HASH_IterValue(certPairs, it);
        CERT_Pair *certPair = (CERT_Pair *)ptr;
        SAL_CERT_PairClear(mgrCtx, certPair);
        BSL_SAL_FREE(certPair);
        it = BSL_HASH_Erase(certPairs, keyType);
    }
    mgrCtx->currentCertKeyType = TLS_CERT_KEY_TYPE_UNKNOWN;
    return;
}

int32_t SAL_CERT_AddExtraChainCert(CERT_MgrCtx *mgrCtx, HITLS_CERT_X509 *cert)
{
    if (mgrCtx == NULL || cert == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }

    HITLS_CERT_Chain *newChain = NULL;
    HITLS_CERT_Chain *chain = mgrCtx->extraChain;
    if (chain == NULL) {
        newChain = SAL_CERT_ChainNew();
        if (newChain == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            return RETURN_ERROR_NUMBER_PROCESS(HITLS_MEMALLOC_FAIL, BINLOG_ID16298, "ChainNew fail");
        }
        chain = newChain;
    }

    int32_t ret = SAL_CERT_ChainAppend(chain, cert);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_FREE(newChain);
        return ret;
    }
    mgrCtx->extraChain = chain;
    return HITLS_SUCCESS;
}

HITLS_CERT_Chain *SAL_CERT_GetExtraChainCerts(CERT_MgrCtx *mgrCtx, bool isExtraChainCertsOnly)
{
    if (mgrCtx == NULL) {
        return NULL;
    }
    if (mgrCtx->extraChain == NULL && !isExtraChainCertsOnly) {
        return SAL_CERT_GetCurrentChainCerts(mgrCtx);
    }

    return mgrCtx->extraChain;
}

void SAL_CERT_ClearExtraChainCerts(CERT_MgrCtx *mgrCtx)
{
    if (mgrCtx == NULL) {
        return;
    }

    HITLS_CERT_Chain *chain = mgrCtx->extraChain;
    if (chain == NULL) {
        return;
    }
    SAL_CERT_ChainFree(chain);
    mgrCtx->extraChain = NULL;
    return;
}

int32_t SAL_CERT_CtrlVerifyParams(HITLS_Config *config, HITLS_CERT_Store *store, uint32_t cmd, void *in, void *out)
{
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    HITLS_CERT_Store *tempStore = store;
    if (tempStore == NULL) {
        tempStore = (mgrCtx->verifyStore != NULL) ? mgrCtx->verifyStore : mgrCtx->certStore;
        if (tempStore == NULL) {
            return RETURN_ERROR_NUMBER_PROCESS(HITLS_NULL_INPUT, BINLOG_ID15327, "store is null");
        }
    }
    int32_t ret = SAL_CERT_StoreCtrl(config, tempStore, cmd, in, out);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID15326, "SAL_CERT_StoreCtrl fail");
    }
    return HITLS_SUCCESS;
}

int32_t SAL_CERT_SetDefaultPasswordCb(CERT_MgrCtx *mgrCtx, HITLS_PasswordCb cb)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    mgrCtx->defaultPasswdCb = cb;
    return HITLS_SUCCESS;
}

int32_t SAL_CERT_SetDefaultPasswordCbUserdata(CERT_MgrCtx *mgrCtx, void *userdata)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    mgrCtx->defaultPasswdCbUserData = userdata;
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_CONFIG_CERT_CALLBACK
int32_t SAL_CERT_SetVerifyCb(CERT_MgrCtx *mgrCtx, HITLS_VerifyCb cb)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    mgrCtx->verifyCb = cb;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_CONFIG_CERT_CALLBACK */

int32_t SAL_CERT_SetActiveCert(CERT_MgrCtx *mgrCtx, long option)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    BSL_HASH_Hash *certPairs = mgrCtx->certPairs;
    BSL_HASH_Iterator it = NULL;
    if (option == HITLS_CERT_SET_FIRST) {
        it = BSL_HASH_IterBegin(certPairs);
    } else if (option == HITLS_CERT_SET_NEXT) {
        it = BSL_HASH_Find(certPairs, mgrCtx->currentCertKeyType);
        if (it == BSL_HASH_IterEnd(certPairs)) {
            BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_INVALID_KEY_TYPE);
            return HITLS_CERT_ERR_INVALID_KEY_TYPE;
        }
        it = BSL_HASH_IterNext(certPairs, it);
        if (it == BSL_HASH_IterEnd(certPairs)) {
            BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_INVALID_KEY_TYPE);
            return HITLS_CERT_ERR_INVALID_KEY_TYPE;
        }
    } else {
        return HITLS_INVALID_INPUT;
    }

    for (; it != BSL_HASH_IterEnd(certPairs); it = BSL_HASH_IterNext(certPairs, it)) {
        uint32_t keyType = (uint32_t)BSL_HASH_HashIterKey(certPairs, it);
        uintptr_t ptr = BSL_HASH_IterValue(certPairs, it);
        CERT_Pair *certPair = (CERT_Pair *)ptr;
        if (certPair->cert && certPair->privateKey) {
            mgrCtx->currentCertKeyType = keyType;
            return HITLS_SUCCESS;
        }
    }
    BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_SET_CERT);
    return HITLS_CERT_ERR_SET_CERT;
}

#ifdef HITLS_TLS_FEATURE_CERT_CB
int32_t SAL_CERT_SetCertCb(CERT_MgrCtx *mgrCtx, HITLS_CertCb certCb, void *arg)
{
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    mgrCtx->certCb = certCb;
    mgrCtx->certCbArg = arg;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERT_CB */
