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
#ifdef HITLS_PKI_MTC

#include <string.h>
#include "bsl_sal.h"
#include "bsl_bytes.h"
#include "bsl_err_internal.h"
#include "bsl_obj_internal.h"
#include "sal_atomic.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_merkle.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_mtc.h"
#include "hitls_mtc_common.h"
#include "hitls_mtc_proof.h"
#ifdef HITLS_PKI_X509_VFY
#include "hitls_x509_verify.h"
#endif

typedef struct {
    HITLS_MTC_CaInfo info;
    HITLS_MTC_TrustedSubtree *subtrees;
    uint32_t subtreeCount;
    uint32_t subtreeCap;
    HITLS_MTC_SerialRange *revokedRanges;
    uint32_t revokedRangeCount;
    uint32_t revokedRangeCap;
} MtcCaEntry;

typedef struct {
    uint8_t *cosignerId;
    uint32_t cosignerIdLen;
    CRYPT_EAL_PkeyCtx *pubKey;
    CRYPT_MD_AlgId mdAlg;
} MtcCosignerEntry;

struct HitlsMtcTrustStore {
    BSL_SAL_RefCount references;
    MtcCaEntry *cas;
    uint32_t caCount;
    uint32_t caCap;
    MtcCosignerEntry *cosigners;
    uint32_t cosignerCount;
    uint32_t cosignerCap;
    uint32_t minCosignerCount;
    bool allowWithoutCaCosigner;
};

static void FreeCaEntry(MtcCaEntry *entry)
{
    if (entry == NULL) {
        return;
    }
    HITLS_MTC_CaInfoClean(&entry->info);
    if (entry->subtrees != NULL) {
        for (uint32_t i = 0; i < entry->subtreeCount; i++) {
            BSL_SAL_FREE(entry->subtrees[i].logId.id);
        }
        BSL_SAL_FREE(entry->subtrees);
    }
    BSL_SAL_FREE(entry->revokedRanges);
    (void)memset(entry, 0, sizeof(*entry));
}

static void FreeCosignerEntry(MtcCosignerEntry *entry)
{
    if (entry == NULL) {
        return;
    }
    BSL_SAL_FREE(entry->cosignerId);
    if (entry->pubKey != NULL) {
        CRYPT_EAL_PkeyFreeCtx(entry->pubKey);
    }
    (void)memset(entry, 0, sizeof(*entry));
}

static bool IsSupportedMtcHashAlg(CRYPT_MD_AlgId hashAlg)
{
    if (hashAlg != CRYPT_MD_SHA256 && hashAlg != CRYPT_MD_SHA384 && hashAlg != CRYPT_MD_SHA512) {
        return false;
    }
    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(hashAlg);
    return digestLen > 0 && digestLen <= CRYPT_MERKLE_MAX_DIGEST_LEN;
}

static MtcCaEntry *FindCaById(const HITLS_MTC_TrustStore *store, const uint8_t *caId, uint32_t caIdLen)
{
    if (store == NULL || caId == NULL || caIdLen == 0) {
        return NULL;
    }
    for (uint32_t i = 0; i < store->caCount; i++) {
        if (store->cas[i].info.caId.idLen == caIdLen &&
            memcmp(store->cas[i].info.caId.id, caId, caIdLen) == 0) {
            return &store->cas[i];
        }
    }
    return NULL;
}

static MtcCaEntry *ResolveTargetCa(const HITLS_MTC_TrustStore *store, const uint8_t *caId, uint32_t caIdLen)
{
    if (store == NULL) {
        return NULL;
    }
    if (caId == NULL && caIdLen == 0) {
        return (store->caCount == 1u) ? &store->cas[0] : NULL;
    }
    if (caId == NULL || caIdLen == 0) {
        return NULL;
    }
    return FindCaById(store, caId, caIdLen);
}

static bool ValidateExplicitCosignerKey(const CRYPT_EAL_PkeyCtx *pubKey, CRYPT_MD_AlgId mdAlg)
{
    if (pubKey == NULL) {
        return false;
    }
    CRYPT_PKEY_AlgId keyAlg = CRYPT_EAL_PkeyGetId(pubKey);
    if (keyAlg == CRYPT_PKEY_MAX) {
        return false;
    }
#ifdef HITLS_CRYPTO_RSA
    if (keyAlg == CRYPT_PKEY_RSA) {
        CRYPT_EAL_PkeyCtx *rsaKey = (CRYPT_EAL_PkeyCtx *)(uintptr_t)pubKey;
        int32_t pad = 0;
        int32_t padMd = (int32_t)CRYPT_MD_MAX;
        if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_PADDING, &pad, sizeof(pad)) != CRYPT_SUCCESS ||
            (pad != (int32_t)CRYPT_EMSA_PKCSV15 && pad != (int32_t)CRYPT_EMSA_PSS) ||
            CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MD, &padMd, sizeof(padMd)) != CRYPT_SUCCESS ||
            padMd == 0 || padMd == (int32_t)CRYPT_MD_MAX ||
            CRYPT_EAL_MdGetDigestSize((CRYPT_MD_AlgId)padMd) == 0) {
            return false;
        }
        if (pad == (int32_t)CRYPT_EMSA_PSS) {
            int32_t padMgf = (int32_t)CRYPT_MD_MAX;
            int32_t padSaltLen = -1;
            int32_t rawSaltLen = (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
            if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MGF, &padMgf, sizeof(padMgf)) != CRYPT_SUCCESS ||
                CRYPT_EAL_MdGetDigestSize((CRYPT_MD_AlgId)padMgf) == 0 ||
                CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_SALTLEN, &padSaltLen,
                                   sizeof(padSaltLen)) != CRYPT_SUCCESS ||
                padSaltLen < 0 ||
                CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_SALT, &rawSaltLen,
                                   sizeof(rawSaltLen)) != CRYPT_SUCCESS ||
                rawSaltLen == (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN ||
                rawSaltLen < (int32_t)CRYPT_RSA_SALTLEN_TYPE_MAXLEN) {
                return false;
            }
        }
        if (mdAlg != 0 && mdAlg != CRYPT_MD_MAX && (int32_t)mdAlg != padMd) {
            return false;
        }
        return true;
    }
#endif
    if (keyAlg == CRYPT_PKEY_COMPOSITE) {
#ifdef HITLS_CRYPTO_COMPOSITE_SIGN
        int32_t paraId = BSL_CID_UNKNOWN;
        int32_t reqMd = BSL_CID_UNKNOWN;
        if (CRYPT_EAL_PkeyCtrl((CRYPT_EAL_PkeyCtx *)(uintptr_t)pubKey, CRYPT_CTRL_GET_PARAID,
                               &paraId, sizeof(paraId)) != CRYPT_SUCCESS ||
            paraId < BSL_CID_MLDSA44_RSA2048_PSS_SHA256 ||
            paraId > BSL_CID_MLDSA87_ECDSA_P521_SHA512 ||
            OBJ_GetHashIdFromSignId((BslCid)paraId, &reqMd) != BSL_SUCCESS ||
            reqMd == BSL_CID_UNKNOWN) {
            return false;
        }
        if (mdAlg != 0 && mdAlg != CRYPT_MD_MAX && (int32_t)mdAlg != reqMd) {
            return false;
        }
        return true;
#else
        return false;
#endif
    }
#if !defined(HITLS_CRYPTO_RSA) && !defined(HITLS_CRYPTO_COMPOSITE_SIGN)
    (void)mdAlg;
#endif
    return true;
}

#ifdef HITLS_CRYPTO_RSA
static bool RsaExplicitPadEquals(const CRYPT_EAL_PkeyCtx *a, const CRYPT_EAL_PkeyCtx *b)
{
    CRYPT_EAL_PkeyCtx *ka = (CRYPT_EAL_PkeyCtx *)(uintptr_t)a;
    CRYPT_EAL_PkeyCtx *kb = (CRYPT_EAL_PkeyCtx *)(uintptr_t)b;
    int32_t padA = 0;
    int32_t padB = 0;
    if (CRYPT_EAL_PkeyCtrl(ka, CRYPT_CTRL_GET_RSA_PADDING, &padA, sizeof(padA)) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyCtrl(kb, CRYPT_CTRL_GET_RSA_PADDING, &padB, sizeof(padB)) != CRYPT_SUCCESS ||
        padA != padB) {
        return false;
    }
    if (padA != (int32_t)CRYPT_EMSA_PKCSV15 && padA != (int32_t)CRYPT_EMSA_PSS) {
        return false;
    }
    int32_t mdA = 0;
    int32_t mdB = 0;
    if (CRYPT_EAL_PkeyCtrl(ka, CRYPT_CTRL_GET_RSA_MD, &mdA, sizeof(mdA)) != CRYPT_SUCCESS ||
        CRYPT_EAL_PkeyCtrl(kb, CRYPT_CTRL_GET_RSA_MD, &mdB, sizeof(mdB)) != CRYPT_SUCCESS ||
        mdA != mdB) {
        return false;
    }
    if (padA == (int32_t)CRYPT_EMSA_PSS) {
        int32_t mgfA = 0;
        int32_t mgfB = 0;
        int32_t saltA = -1;
        int32_t saltB = -1;
        int32_t rawSaltA = (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
        int32_t rawSaltB = (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
        if (CRYPT_EAL_PkeyCtrl(ka, CRYPT_CTRL_GET_RSA_MGF, &mgfA, sizeof(mgfA)) != CRYPT_SUCCESS ||
            CRYPT_EAL_PkeyCtrl(kb, CRYPT_CTRL_GET_RSA_MGF, &mgfB, sizeof(mgfB)) != CRYPT_SUCCESS ||
            mgfA != mgfB ||
            CRYPT_EAL_PkeyCtrl(ka, CRYPT_CTRL_GET_RSA_SALTLEN, &saltA, sizeof(saltA)) != CRYPT_SUCCESS ||
            CRYPT_EAL_PkeyCtrl(kb, CRYPT_CTRL_GET_RSA_SALTLEN, &saltB, sizeof(saltB)) != CRYPT_SUCCESS ||
            saltA != saltB ||
            CRYPT_EAL_PkeyCtrl(ka, CRYPT_CTRL_GET_RSA_SALT, &rawSaltA, sizeof(rawSaltA)) != CRYPT_SUCCESS ||
            CRYPT_EAL_PkeyCtrl(kb, CRYPT_CTRL_GET_RSA_SALT, &rawSaltB, sizeof(rawSaltB)) != CRYPT_SUCCESS ||
            rawSaltA == (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN ||
            rawSaltB == (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN ||
            rawSaltA < (int32_t)CRYPT_RSA_SALTLEN_TYPE_MAXLEN ||
            rawSaltB < (int32_t)CRYPT_RSA_SALTLEN_TYPE_MAXLEN) {
            return false;
        }
    }
    return true;
}
#endif

static bool MtcCaInfoEquals(const HITLS_MTC_CaInfo *a, const HITLS_MTC_CaInfo *b)
{
    if (a->caId.idLen != b->caId.idLen ||
        memcmp(a->caId.id, b->caId.id, a->caId.idLen) != 0) {
        return false;
    }
    if (a->hashAlg != b->hashAlg || a->sigAlgCid != b->sigAlgCid ||
        a->sigMdAlg != b->sigMdAlg || a->sigMgfMdAlg != b->sigMgfMdAlg ||
        a->hasPssSaltLen != b->hasPssSaltLen || a->pssSaltLen != b->pssSaltLen ||
        a->minSerial != b->minSerial || a->maxSerial != b->maxSerial ||
        a->canSignCrl != b->canSignCrl || a->skiLen != b->skiLen ||
        (a->skiLen > 0 && (a->ski == NULL || b->ski == NULL || memcmp(a->ski, b->ski, a->skiLen) != 0))) {
        return false;
    }
    if (a->pubKey == NULL && b->pubKey == NULL) {
        return true;
    }
    if (a->pubKey == NULL || b->pubKey == NULL) {
        return false;
    }
    if (CRYPT_EAL_PkeyCmp(a->pubKey, b->pubKey) != CRYPT_SUCCESS) {
        return false;
    }
#ifdef HITLS_CRYPTO_RSA
    if (a->sigAlgCid == 0 && b->sigAlgCid == 0 &&
        CRYPT_EAL_PkeyGetId(a->pubKey) == CRYPT_PKEY_RSA &&
        !RsaExplicitPadEquals(a->pubKey, b->pubKey)) {
        return false;
    }
#endif
    return true;
}

static int32_t GrowArray(void **arr, uint32_t *cap, uint32_t count, uint32_t elemSize)
{
    if (count < *cap) {
        return HITLS_PKI_SUCCESS;
    }
    uint32_t newCap = (*cap == 0) ? 4u : ((*cap <= UINT32_MAX / 2u) ? (*cap * 2u) : 0u);
    if (newCap == 0 || newCap > UINT32_MAX / elemSize) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    void *newBuf = BSL_SAL_Calloc(newCap, elemSize);
    if (newBuf == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    if (*arr != NULL && count > 0) {
        (void)memcpy(newBuf, *arr, (size_t)count * elemSize);
    }
    BSL_SAL_Free(*arr);
    *arr = newBuf;
    *cap = newCap;
    return HITLS_PKI_SUCCESS;
}

static int32_t DupCaInfo(const HITLS_MTC_CaInfo *src, HITLS_MTC_CaInfo *dst)
{
    (void)memset(dst, 0, sizeof(*dst));
    if (src->caId.id != NULL && src->caId.idLen > 0) {
        dst->caId.id = (uint8_t *)BSL_SAL_Dump(src->caId.id, src->caId.idLen);
        if (dst->caId.id == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        dst->caId.idLen = src->caId.idLen;
    }
    if (src->pubKey != NULL) {
        dst->pubKey = CRYPT_EAL_PkeyDupCtx(src->pubKey);
        if (dst->pubKey == NULL) {
            HITLS_MTC_CaInfoClean(dst);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
    }
    if (src->ski != NULL && src->skiLen > 0) {
        dst->ski = (uint8_t *)BSL_SAL_Dump(src->ski, src->skiLen);
        if (dst->ski == NULL) {
            HITLS_MTC_CaInfoClean(dst);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        dst->skiLen = src->skiLen;
    }
    dst->hashAlg = src->hashAlg;
    dst->sigAlgCid = src->sigAlgCid;
    dst->sigMdAlg = src->sigMdAlg;
    dst->sigMgfMdAlg = src->sigMgfMdAlg;
    dst->pssSaltLen = src->pssSaltLen;
    dst->hasPssSaltLen = src->hasPssSaltLen;
    dst->canSignCrl = src->canSignCrl;
    dst->minSerial = src->minSerial;
    dst->maxSerial = src->maxSerial;
    return HITLS_PKI_SUCCESS;
}

static int32_t DupCaEntry(const MtcCaEntry *src, MtcCaEntry *dst)
{
    (void)memset(dst, 0, sizeof(*dst));
    int32_t ret = DupCaInfo(&src->info, &dst->info);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    if (src->subtreeCount > 0) {
        dst->subtrees = (HITLS_MTC_TrustedSubtree *)BSL_SAL_Calloc(
            src->subtreeCount, sizeof(HITLS_MTC_TrustedSubtree));
        if (dst->subtrees == NULL) {
            FreeCaEntry(dst);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        dst->subtreeCap = src->subtreeCount;
        for (uint32_t i = 0; i < src->subtreeCount; i++) {
            dst->subtrees[i] = src->subtrees[i];
            dst->subtrees[i].logId.id = NULL;
            if (src->subtrees[i].logId.id != NULL && src->subtrees[i].logId.idLen > 0) {
                dst->subtrees[i].logId.id = (uint8_t *)BSL_SAL_Dump(
                    src->subtrees[i].logId.id, src->subtrees[i].logId.idLen);
                if (dst->subtrees[i].logId.id == NULL) {
                    dst->subtreeCount = i;
                    FreeCaEntry(dst);
                    BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
                    return BSL_MALLOC_FAIL;
                }
            }
            dst->subtreeCount = i + 1u;
        }
    }
    if (src->revokedRangeCount > 0) {
        dst->revokedRanges = (HITLS_MTC_SerialRange *)BSL_SAL_Calloc(
            src->revokedRangeCount, sizeof(HITLS_MTC_SerialRange));
        if (dst->revokedRanges == NULL) {
            FreeCaEntry(dst);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        (void)memcpy(dst->revokedRanges, src->revokedRanges,
                     (size_t)src->revokedRangeCount * sizeof(HITLS_MTC_SerialRange));
        dst->revokedRangeCount = src->revokedRangeCount;
        dst->revokedRangeCap = src->revokedRangeCount;
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t InsertCaInfo(HITLS_MTC_TrustStore *store, HITLS_MTC_CaInfo *caInfo)
{
    MtcCaEntry *existing = FindCaById(store, caInfo->caId.id, caInfo->caId.idLen);
    if (existing != NULL) {
        if (MtcCaInfoEquals(&existing->info, caInfo)) {
            HITLS_MTC_CaInfoClean(caInfo);
            return HITLS_PKI_SUCCESS;
        }
        HITLS_MTC_CaInfoClean(caInfo);
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_CA_CERT_INVALID);
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    int32_t ret = GrowArray((void **)&store->cas, &store->caCap, store->caCount,
                            (uint32_t)sizeof(MtcCaEntry));
    if (ret != HITLS_PKI_SUCCESS) {
        HITLS_MTC_CaInfoClean(caInfo);
        return ret;
    }
    (void)memset(&store->cas[store->caCount], 0, sizeof(MtcCaEntry));
    store->cas[store->caCount].info = *caInfo;
    (void)memset(caInfo, 0, sizeof(*caInfo));
    store->caCount++;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_PUBLIC_API HITLS_MTC_TrustStore *HITLS_MTC_TrustStoreNew(void)
{
    HITLS_MTC_TrustStore *store = (HITLS_MTC_TrustStore *)BSL_SAL_Calloc(
        1, sizeof(HITLS_MTC_TrustStore));
    if (store == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return NULL;
    }
    if (BSL_SAL_ReferencesInit(&store->references) != BSL_SUCCESS) {
        BSL_SAL_Free(store);
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return NULL;
    }
    store->minCosignerCount = 1u;
    store->allowWithoutCaCosigner = false;
    return store;
}

HITLS_MTC_PUBLIC_API HITLS_MTC_TrustStore *HITLS_MTC_TrustStoreDup(const HITLS_MTC_TrustStore *store)
{
    if (store == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return NULL;
    }
    HITLS_MTC_TrustStore *copy = HITLS_MTC_TrustStoreNew();
    if (copy == NULL) {
        return NULL;
    }
    copy->minCosignerCount = store->minCosignerCount;
    copy->allowWithoutCaCosigner = store->allowWithoutCaCosigner;

    if (store->caCount > 0) {
        copy->cas = (MtcCaEntry *)BSL_SAL_Calloc(store->caCount, sizeof(MtcCaEntry));
        if (copy->cas == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            HITLS_MTC_TrustStoreFree(copy);
            return NULL;
        }
        copy->caCap = store->caCount;
        for (uint32_t i = 0; i < store->caCount; i++) {
            if (DupCaEntry(&store->cas[i], &copy->cas[i]) != HITLS_PKI_SUCCESS) {
                HITLS_MTC_TrustStoreFree(copy);
                return NULL;
            }
            copy->caCount = i + 1u;
        }
    }

    if (store->cosignerCount > 0) {
        copy->cosigners = (MtcCosignerEntry *)BSL_SAL_Calloc(
            store->cosignerCount, sizeof(MtcCosignerEntry));
        if (copy->cosigners == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            HITLS_MTC_TrustStoreFree(copy);
            return NULL;
        }
        copy->cosignerCap = store->cosignerCount;
        for (uint32_t i = 0; i < store->cosignerCount; i++) {
            copy->cosigners[i].cosignerId = (uint8_t *)BSL_SAL_Dump(
                store->cosigners[i].cosignerId, store->cosigners[i].cosignerIdLen);
            if (copy->cosigners[i].cosignerId == NULL) {
                BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
                HITLS_MTC_TrustStoreFree(copy);
                return NULL;
            }
            copy->cosigners[i].cosignerIdLen = store->cosigners[i].cosignerIdLen;
            copy->cosigners[i].pubKey = CRYPT_EAL_PkeyDupCtx(store->cosigners[i].pubKey);
            if (copy->cosigners[i].pubKey == NULL) {
                BSL_SAL_FREE(copy->cosigners[i].cosignerId);
                BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
                HITLS_MTC_TrustStoreFree(copy);
                return NULL;
            }
            copy->cosigners[i].mdAlg = store->cosigners[i].mdAlg;
            copy->cosignerCount = i + 1u;
        }
    }

    return copy;
}

int32_t HitlsMtcTrustStoreUpRef(HITLS_MTC_TrustStore *store)
{
    if (store == NULL) {
        return HITLS_PKI_SUCCESS;
    }
    int ref = 0;
    int32_t ret = BSL_SAL_AtomicUpReferences(&store->references, &ref);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_PUBLIC_API void HITLS_MTC_TrustStoreFree(HITLS_MTC_TrustStore *store)
{
    if (store == NULL) {
        return;
    }
    int ref = 0;
    (void)BSL_SAL_AtomicDownReferences(&store->references, &ref);
    if (ref > 0) {
        return;
    }
    for (uint32_t i = 0; i < store->caCount; i++) {
        FreeCaEntry(&store->cas[i]);
    }
    BSL_SAL_FREE(store->cas);
    for (uint32_t i = 0; i < store->cosignerCount; i++) {
        FreeCosignerEntry(&store->cosigners[i]);
    }
    BSL_SAL_FREE(store->cosigners);
    BSL_SAL_ReferencesFree(&store->references);
    BSL_SAL_Free(store);
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreAddCaCert(
    HITLS_MTC_TrustStore *store, const HITLS_X509_Cert *caCert)
{
    if (store == NULL || caCert == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    HITLS_MTC_CaInfo caInfo = {0};
    int32_t ret = HITLS_MTC_ParseCaCert(caCert, &caInfo);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    return InsertCaInfo(store, &caInfo);
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreLoadCaFile(
    HITLS_MTC_TrustStore *store, const char *path, int32_t format)
{
#ifdef HITLS_BSL_SAL_FILE
    if (store == NULL || path == NULL ||
        (format != BSL_FORMAT_PEM && format != BSL_FORMAT_ASN1)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    HITLS_X509_Cert *caCert = NULL;
    int32_t ret = HITLS_X509_CertParseFile(format, path, &caCert);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_MTC_TrustStoreAddCaCert(store, caCert);
    HITLS_X509_CertFree(caCert);
    return ret;
#else
    (void)store;
    (void)path;
    (void)format;
    BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_FUNC_UNSUPPORT);
    return HITLS_X509_ERR_FUNC_UNSUPPORT;
#endif
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreLoadCaBuff(
    HITLS_MTC_TrustStore *store, const BSL_Buffer *encode, int32_t format)
{
    if (store == NULL || encode == NULL || encode->data == NULL || encode->dataLen == 0 ||
        (format != BSL_FORMAT_PEM && format != BSL_FORMAT_ASN1)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    HITLS_X509_Cert *caCert = NULL;
    int32_t ret = HITLS_X509_CertParseBuff(format, encode, &caCert);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = HITLS_MTC_TrustStoreAddCaCert(store, caCert);
    HITLS_X509_CertFree(caCert);
    return ret;
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreAddCa(HITLS_MTC_TrustStore *store,
    const uint8_t *caId, uint32_t caIdLen, CRYPT_MD_AlgId hashAlg,
    const CRYPT_EAL_PkeyCtx *cosignerPubKey, uint64_t minSerial, uint64_t maxSerial)
{
    if (store == NULL || caId == NULL || caIdLen == 0 || caIdLen > MTC_TA_ID_CERT_MAX_LEN ||
        !HITLS_MTC_IsCanonicalOid(caId, caIdLen) || !IsSupportedMtcHashAlg(hashAlg) ||
        (minSerial != 0 && maxSerial != 0 && minSerial > maxSerial) ||
        (cosignerPubKey != NULL && !ValidateExplicitCosignerKey(cosignerPubKey, (CRYPT_MD_AlgId)0))) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    HITLS_MTC_CaInfo caInfo = {0};
    caInfo.caId.id = (uint8_t *)BSL_SAL_Dump(caId, caIdLen);
    if (caInfo.caId.id == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    caInfo.caId.idLen = caIdLen;
    caInfo.hashAlg = hashAlg;
    caInfo.minSerial = minSerial;
    caInfo.maxSerial = maxSerial;

    if (cosignerPubKey != NULL) {
        caInfo.canSignCrl = true;
        caInfo.pubKey = CRYPT_EAL_PkeyDupCtx(cosignerPubKey);
        if (caInfo.pubKey == NULL) {
            HITLS_MTC_CaInfoClean(&caInfo);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
    }
    return InsertCaInfo(store, &caInfo);
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreAddTrustedSubtree(HITLS_MTC_TrustStore *store,
    const uint8_t *caId, uint32_t caIdLen, uint16_t logNumber,
    uint64_t start, uint64_t end, const uint8_t *rootHash, uint32_t rootHashLen)
{
    if (store == NULL || rootHash == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    MtcCaEntry *ca = ResolveTargetCa(store, caId, caIdLen);
    if (ca == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (logNumber == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_NUMBER_ZERO);
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    if (start >= end || end >= (UINT64_C(1) << 48) || !HITLS_MTC_IsValidSubtree(start, end)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    uint32_t expectedHashLen = CRYPT_EAL_MdGetDigestSize(ca->info.hashAlg);
    if (expectedHashLen == 0 || expectedHashLen > sizeof(ca->subtrees[0].hash) ||
        rootHashLen != expectedHashLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    /* C24: enforce unique root hash per canonical (caId, logNumber, start, end). */
    for (uint32_t i = 0; i < ca->subtreeCount; i++) {
        const HITLS_MTC_TrustedSubtree *existing = &ca->subtrees[i];
        if (existing->logNumber == logNumber && existing->start == start && existing->end == end) {
            if (existing->hashLen == rootHashLen &&
                ConstTimeMemcmp(existing->hash, rootHash, rootHashLen) == UINT32_MAX) {
                return HITLS_PKI_SUCCESS;
            }
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LANDMARK_MISMATCH);
            return HITLS_MTC_ERR_LANDMARK_MISMATCH;
        }
    }

    uint8_t logIdBuf[MTC_TA_ID_MAX_LEN];
    uint32_t logIdLen = sizeof(logIdBuf);
    int32_t ret = HITLS_MTC_BuildLogId(ca->info.caId.id, ca->info.caId.idLen,
                                       logNumber, logIdBuf, &logIdLen);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    uint8_t *logIdCopy = (uint8_t *)BSL_SAL_Dump(logIdBuf, logIdLen);
    if (logIdCopy == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }

    ret = GrowArray((void **)&ca->subtrees, &ca->subtreeCap, ca->subtreeCount,
                    (uint32_t)sizeof(HITLS_MTC_TrustedSubtree));
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_SAL_Free(logIdCopy);
        return ret;
    }

    HITLS_MTC_TrustedSubtree *dst = &ca->subtrees[ca->subtreeCount];
    (void)memset(dst, 0, sizeof(*dst));
    dst->logNumber = logNumber;
    dst->logId.id = logIdCopy;
    dst->logId.idLen = logIdLen;
    dst->start = start;
    dst->end = end;
    (void)memcpy(dst->hash, rootHash, rootHashLen);
    dst->hashLen = rootHashLen;
    ca->subtreeCount++;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreAddCosigner(HITLS_MTC_TrustStore *store,
    const uint8_t *cosignerId, uint32_t cosignerIdLen,
    const CRYPT_EAL_PkeyCtx *pubKey, CRYPT_MD_AlgId mdAlg)
{
    if (store == NULL || cosignerId == NULL || cosignerIdLen == 0 ||
        cosignerIdLen > MTC_TA_ID_CERT_MAX_LEN ||
        !HITLS_MTC_IsCanonicalOid(cosignerId, cosignerIdLen) || pubKey == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (mdAlg != 0 && mdAlg != CRYPT_MD_MAX && CRYPT_EAL_MdGetDigestSize(mdAlg) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (!ValidateExplicitCosignerKey(pubKey, mdAlg)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    for (uint32_t i = 0; i < store->cosignerCount; i++) {
        if (store->cosigners[i].cosignerIdLen == cosignerIdLen &&
            memcmp(store->cosigners[i].cosignerId, cosignerId, cosignerIdLen) == 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
    }

    uint8_t *idCopy = (uint8_t *)BSL_SAL_Dump(cosignerId, cosignerIdLen);
    if (idCopy == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    CRYPT_EAL_PkeyCtx *keyCopy = CRYPT_EAL_PkeyDupCtx(pubKey);
    if (keyCopy == NULL) {
        BSL_SAL_Free(idCopy);
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }

    int32_t ret = GrowArray((void **)&store->cosigners, &store->cosignerCap,
                            store->cosignerCount, (uint32_t)sizeof(MtcCosignerEntry));
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_SAL_Free(idCopy);
        CRYPT_EAL_PkeyFreeCtx(keyCopy);
        return ret;
    }

    MtcCosignerEntry *dst = &store->cosigners[store->cosignerCount];
    dst->cosignerId = idCopy;
    dst->cosignerIdLen = cosignerIdLen;
    dst->pubKey = keyCopy;
    dst->mdAlg = (mdAlg == CRYPT_MD_MAX) ? (CRYPT_MD_AlgId)0 : mdAlg;
    store->cosignerCount++;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreSetCosignerPolicy(
    HITLS_MTC_TrustStore *store, uint32_t minCosignerCount, bool allowWithoutCaCosigner)
{
    if (store == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    store->minCosignerCount = (minCosignerCount == 0) ? 1u : minCosignerCount;
    store->allowWithoutCaCosigner = allowWithoutCaCosigner;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_TrustStoreAddRevokedRange(HITLS_MTC_TrustStore *store,
    const uint8_t *caId, uint32_t caIdLen, uint64_t startSerial, uint64_t endSerial)
{
    if (store == NULL || startSerial > endSerial) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    MtcCaEntry *ca = ResolveTargetCa(store, caId, caIdLen);
    if (ca == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    for (uint32_t i = 0; i < ca->revokedRangeCount; i++) {
        if (ca->revokedRanges[i].start == startSerial && ca->revokedRanges[i].end == endSerial) {
            return HITLS_PKI_SUCCESS;
        }
    }
    int32_t ret = GrowArray((void **)&ca->revokedRanges, &ca->revokedRangeCap,
                            ca->revokedRangeCount, (uint32_t)sizeof(HITLS_MTC_SerialRange));
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ca->revokedRanges[ca->revokedRangeCount].start = startSerial;
    ca->revokedRanges[ca->revokedRangeCount].end = endSerial;
    ca->revokedRangeCount++;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_PUBLIC_API int32_t HITLS_MTC_StoreCtxSetTrustStore(
    HITLS_X509_StoreCtx *storeCtx, const HITLS_MTC_TrustStore *trustStore)
{
#ifdef HITLS_PKI_X509_VFY
    if (storeCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (trustStore == NULL) {
        HITLS_MTC_TrustStoreFree(storeCtx->mtcTrustStore);
        storeCtx->mtcTrustStore = NULL;
        return HITLS_PKI_SUCCESS;
    }
    HITLS_MTC_TrustStore *snap = HITLS_MTC_TrustStoreDup(trustStore);
    if (snap == NULL) {
        return BSL_MALLOC_FAIL;
    }
    HITLS_MTC_TrustStoreFree(storeCtx->mtcTrustStore);
    storeCtx->mtcTrustStore = snap;
    return HITLS_PKI_SUCCESS;
#else
    (void)storeCtx;
    (void)trustStore;
    BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_FUNC_UNSUPPORT);
    return HITLS_X509_ERR_FUNC_UNSUPPORT;
#endif
}

int32_t HITLS_MTC_VerifyCertWithStore(
    int32_t signAlgCid,
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *sigValue, uint32_t sigValueLen,
    const HITLS_MTC_TrustStore *store,
    const HITLS_MTC_VerifyOpts *opts)
{
    if (tbsRawData == NULL || sigValue == NULL || store == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (signAlgCid != BSL_CID_MTC_PROOF) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_NOT_MTC_CERT);
        return HITLS_MTC_ERR_NOT_MTC_CERT;
    }
    int32_t ret = HITLS_MTC_CheckTbsSigAlgIsMtcProof(tbsRawData, tbsRawDataLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint8_t *issuerCaId = NULL;
    uint32_t issuerCaIdLen = 0;
    ret = HITLS_MTC_ExtractAuthorityIdFromTbs(tbsRawData, tbsRawDataLen, &issuerCaId, &issuerCaIdLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    const MtcCaEntry *ca = FindCaById(store, issuerCaId, issuerCaIdLen);
    BSL_SAL_FREE(issuerCaId);
    if (ca == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    uint32_t maxCosigners = store->cosignerCount + ((ca->info.pubKey != NULL) ? 1u : 0u);
    HITLS_MTC_Cosigner *cosigners = NULL;
    uint32_t cosignerCount = 0;
    if (maxCosigners > 0) {
        cosigners = (HITLS_MTC_Cosigner *)BSL_SAL_Calloc(maxCosigners, sizeof(HITLS_MTC_Cosigner));
        if (cosigners == NULL) {
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        if (ca->info.pubKey != NULL) {
            cosigners[cosignerCount].cosignerId = ca->info.caId;
            cosigners[cosignerCount].pubKey = ca->info.pubKey;
            cosigners[cosignerCount].sigAlgCid = ca->info.sigAlgCid;
            cosigners[cosignerCount].mdAlg = ca->info.sigMdAlg;
            cosigners[cosignerCount].mgfMdAlg = ca->info.sigMgfMdAlg;
            cosigners[cosignerCount].pssSaltLen = ca->info.pssSaltLen;
            cosigners[cosignerCount].hasPssSaltLen = ca->info.hasPssSaltLen;
            cosignerCount++;
        }
        for (uint32_t i = 0; i < store->cosignerCount; i++) {
            if (ca->info.pubKey != NULL &&
                store->cosigners[i].cosignerIdLen == ca->info.caId.idLen &&
                memcmp(store->cosigners[i].cosignerId, ca->info.caId.id, ca->info.caId.idLen) == 0) {
                continue;
            }
            cosigners[cosignerCount].cosignerId.id = store->cosigners[i].cosignerId;
            cosigners[cosignerCount].cosignerId.idLen = store->cosigners[i].cosignerIdLen;
            cosigners[cosignerCount].pubKey = store->cosigners[i].pubKey;
            cosigners[cosignerCount].mdAlg = store->cosigners[i].mdAlg;
            cosignerCount++;
        }
    }

    HITLS_MTC_VerifyParam param = {0};
    param.caId = ca->info.caId;
    param.hashAlg = ca->info.hashAlg;
    param.cosigners = cosigners;
    param.cosignerCount = cosignerCount;
    param.minCosignerCount = store->minCosignerCount;
    param.allowWithoutCaCosigner = store->allowWithoutCaCosigner;
    param.trustedSubtrees = ca->subtrees;
    param.trustedSubtreeCount = ca->subtreeCount;
    param.minSerial = ca->info.minSerial;
    param.maxSerial = ca->info.maxSerial;
    param.revokedRanges = ca->revokedRanges;
    param.revokedRangeCount = ca->revokedRangeCount;

    ret = HITLS_MTC_VerifyCertPlantsEx(signAlgCid, tbsRawData, tbsRawDataLen,
                                       sigValue, sigValueLen, &param, opts);
    BSL_SAL_FREE(cosigners);

    if (ret == BSL_MALLOC_FAIL || opts == NULL || opts->crlIssuerOut == NULL || ca->info.pubKey == NULL) {
        return ret;
    }
    HITLS_MTC_CrlIssuer issuer = {0};
    issuer.canSignCrl = ca->info.canSignCrl;
    issuer.pubKey = CRYPT_EAL_PkeyDupCtx(ca->info.pubKey);
    if (issuer.pubKey == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    if (ca->info.skiLen > 0) {
        issuer.ski.data = BSL_SAL_Dump(ca->info.ski, ca->info.skiLen);
        if (issuer.ski.data == NULL) {
            CRYPT_EAL_PkeyFreeCtx(issuer.pubKey);
            BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
            return BSL_MALLOC_FAIL;
        }
        issuer.ski.dataLen = ca->info.skiLen;
    }
    *opts->crlIssuerOut = issuer;
    return ret;
}

#endif /* HITLS_PKI_MTC */
