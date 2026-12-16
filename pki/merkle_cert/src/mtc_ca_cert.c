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
#include "bsl_err_internal.h"
#include "bsl_asn1.h"
#include "bsl_der_internal.h"
#include "bsl_list.h"
#include "bsl_obj.h"
#include "bsl_obj_internal.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_types.h"
#include "hitls_pki_mtc.h"
#include "hitls_x509_local.h"
#include "hitls_cert_local.h"
#include "hitls_mtc_common.h"
#include "hitls_mtc_proof.h"

static int32_t ParseMtcCaExtensionValue(const uint8_t *der, uint32_t derLen,
                                        HITLS_X509_Asn1AlgId *sigAlg,
                                        uint64_t *minSerial, uint64_t *maxSerial)
{
    const uint8_t *p = NULL;
    uint32_t rem = 0;
    int32_t ret = HITLS_MTC_ParseDerSequence(der, derLen, &p, &rem);
    if (ret != HITLS_PKI_SUCCESS) {
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    /* Field 1: sigAlg AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL } */
    uint32_t hdr = 0;
    uint32_t valLen = 0;
    uint32_t totLen = 0;
    if (!BSL_ASN1_ReadDerTlv(p, rem, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              &hdr, &valLen, &totLen)) {
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    const uint8_t *algBody = p + hdr;
    uint32_t algRem = valLen;
    uint32_t oidHdr = 0;
    uint32_t oidLen = 0;
    uint32_t oidTot = 0;
    if (!BSL_ASN1_ReadDerTlv(algBody, algRem, BSL_ASN1_TAG_OBJECT_ID, &oidHdr, &oidLen, &oidTot)) {
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    BSL_ASN1_Buffer oidBuf = {
        .tag = BSL_ASN1_TAG_OBJECT_ID,
        .len = oidLen,
        .buff = (uint8_t *)(uintptr_t)(algBody + oidHdr)
    };
    BSL_ASN1_Buffer paramBuf = {0};
    algBody += oidTot;
    algRem -= oidTot;
    if (algRem > 0) {
        uint8_t paramTag = algBody[0];
        uint32_t paramHdr = 0;
        uint32_t paramValLen = 0;
        uint32_t paramTot = 0;
        if (!BSL_ASN1_ReadDerTlv(algBody, algRem, 0, &paramHdr, &paramValLen, &paramTot) ||
            paramTot != algRem) {
            return HITLS_MTC_ERR_CA_CERT_INVALID;
        }
        paramBuf.tag = paramTag;
        paramBuf.len = paramValLen;
        paramBuf.buff = (uint8_t *)(uintptr_t)(algBody + paramHdr);
    }

    (void)memset(sigAlg, 0, sizeof(*sigAlg));
    ret = HITLS_X509_ParseSignAlgInfo(&oidBuf, &paramBuf, sigAlg);
    if (ret != HITLS_PKI_SUCCESS ||
        sigAlg->algId == BSL_CID_MTC_PROOF ||
        sigAlg->algId == BSL_CID_ALG_UNSIGNED) {
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }
    if (sigAlg->algId == BSL_CID_RSASSAPSS) {
#ifdef HITLS_CRYPTO_RSA
        if (sigAlg->rsaPssParam.saltLen < 0 ||
            CRYPT_EAL_MdGetDigestSize(sigAlg->rsaPssParam.mdId) == 0 ||
            CRYPT_EAL_MdGetDigestSize(sigAlg->rsaPssParam.mgfId) == 0) {
            return HITLS_MTC_ERR_CA_CERT_INVALID;
        }
#else
        return HITLS_MTC_ERR_CA_CERT_INVALID;
#endif
    }

    p += totLen;
    rem -= totLen;

    /* Field 2: minSerial INTEGER (2^48 .. 2^64-1) */
    uint32_t consumed = 0;
    if (HITLS_MTC_ReadDerU64(p, rem, minSerial, &consumed) != HITLS_PKI_SUCCESS ||
        *minSerial < MTC_MIN_SERIAL) {
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }
    p += consumed;
    rem -= consumed;

    /* Field 3: maxSerial INTEGER (2^48 .. 2^64-1), minSerial <= maxSerial */
    if (HITLS_MTC_ReadDerU64(p, rem, maxSerial, &consumed) != HITLS_PKI_SUCCESS ||
        *maxSerial < MTC_MIN_SERIAL || *minSerial > *maxSerial || consumed != rem) {
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    return HITLS_PKI_SUCCESS;
}

void HITLS_MTC_CaInfoClean(HITLS_MTC_CaInfo *info)
{
    if (info == NULL) {
        return;
    }
    BSL_SAL_FREE(info->caId.id);
    BSL_SAL_FREE(info->ski);
    if (info->pubKey != NULL) {
        CRYPT_EAL_PkeyFreeCtx(info->pubKey);
    }
    (void)memset(info, 0, sizeof(*info));
}

int32_t HITLS_MTC_ParseCaCert(const HITLS_X509_Cert *caCert, HITLS_MTC_CaInfo *info)
{
    if (caCert == NULL || info == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    /* RFC 9925 unsigned CA cert check: if id-alg-unsigned, both algorithms must match
     * and signatureValue must be an empty bit string (0 bytes, 0 unused bits). */
    if (caCert->signAlgId.algId == BSL_CID_ALG_UNSIGNED ||
        caCert->tbs.signAlgId.algId == BSL_CID_ALG_UNSIGNED) {
        if (caCert->signAlgId.algId != BSL_CID_ALG_UNSIGNED ||
            caCert->tbs.signAlgId.algId != BSL_CID_ALG_UNSIGNED ||
            caCert->signature.len != 0 || caCert->signature.unusedBits != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_CA_CERT_INVALID);
            return HITLS_MTC_ERR_CA_CERT_INVALID;
        }
    }

    /* BasicConstraints MUST be present with cA=TRUE, KeyUsage MUST assert keyCertSign. */
    const HITLS_X509_CertExt *certExt = (const HITLS_X509_CertExt *)caCert->tbs.ext.extData;
    if (certExt == NULL ||
        (certExt->extFlags & HITLS_X509_EXT_FLAG_BCONS) == 0 || !certExt->isCa ||
        (certExt->extFlags & HITLS_X509_EXT_FLAG_KUSAGE) == 0 ||
        (certExt->keyUsage & HITLS_X509_EXT_KU_KEY_CERT_SIGN) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_CA_CERT_INVALID);
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    HITLS_MTC_CaInfo tmp = {0};
    tmp.canSignCrl = (certExt->keyUsage & HITLS_X509_EXT_KU_CRL_SIGN) != 0;

    /* Locate critical id-pe-mtcCertificationAuthority-SHA256 extension. */
    const HITLS_X509_ExtEntry *mtcExt = NULL;
    if (caCert->tbs.ext.extList != NULL) {
        for (BslListNode *n = BSL_LIST_FirstNode(caCert->tbs.ext.extList); n != NULL;
             n = BSL_LIST_GetNextNode(caCert->tbs.ext.extList, n)) {
            const HITLS_X509_ExtEntry *entry = (const HITLS_X509_ExtEntry *)BSL_LIST_GetData(n);
            if (entry != NULL && entry->cid == BSL_CID_PE_MTC_CA_SHA256) {
                mtcExt = entry;
                break;
            }
        }
    }
    if (mtcExt == NULL || !mtcExt->critical) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_CA_CERT_INVALID);
        return HITLS_MTC_ERR_CA_CERT_INVALID;
    }

    /* Extract CA ID from subject DN (single-RDN id-rdna-trustAnchorID, 1..32 bytes). */
    HITLS_X509_Asn1AlgId sigAlg = {0};
    HITLS_X509_ExtSki skiExt = {0};
    int32_t ret = HITLS_MTC_ExtractCaIdFromNameList(caCert->tbs.subjectName,
                                                    &tmp.caId.id, &tmp.caId.idLen);
    if (ret != HITLS_PKI_SUCCESS) {
        ret = (ret == BSL_MALLOC_FAIL) ? BSL_MALLOC_FAIL : HITLS_MTC_ERR_CA_CERT_INVALID;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    /* Parse MTCCertificationAuthority extension value. */
    ret = ParseMtcCaExtensionValue(mtcExt->extnValue.buff, mtcExt->extnValue.len,
                                   &sigAlg, &tmp.minSerial, &tmp.maxSerial);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    /* Duplicate subjectPublicKeyInfo and check compatibility with sigAlg. */
    if (caCert->tbs.ealPubKey == NULL) {
        ret = HITLS_MTC_ERR_CA_CERT_INVALID;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }
    tmp.pubKey = CRYPT_EAL_PkeyDupCtx((const CRYPT_EAL_PkeyCtx *)caCert->tbs.ealPubKey);
    if (tmp.pubKey == NULL) {
        ret = BSL_MALLOC_FAIL;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }
    if (HITLS_X509_CheckAlg(tmp.pubKey, &sigAlg) != HITLS_PKI_SUCCESS) {
        ret = HITLS_MTC_ERR_CA_CERT_INVALID;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    /* Retain optional SubjectKeyIdentifier from the CA X.509 cert for CRL AKI/SKI matching. */
    ret = X509_ExtCtrl((HITLS_X509_Ext *)(uintptr_t)&caCert->tbs.ext, HITLS_X509_EXT_GET_SKI,
                       &skiExt, sizeof(skiExt));
    if (ret == HITLS_PKI_SUCCESS) {
        if (skiExt.kid.data != NULL && skiExt.kid.dataLen > 0) {
            tmp.ski = (uint8_t *)BSL_SAL_Dump(skiExt.kid.data, skiExt.kid.dataLen);
            if (tmp.ski == NULL) {
                ret = BSL_MALLOC_FAIL;
                BSL_ERR_PUSH_ERROR(ret);
                goto ERR;
            }
            tmp.skiLen = skiExt.kid.dataLen;
        }
    } else if (ret != HITLS_X509_ERR_EXT_NOT_FOUND) {
        ret = HITLS_MTC_ERR_CA_CERT_INVALID;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    tmp.hashAlg = CRYPT_MD_SHA256;
    tmp.sigAlgCid = (int32_t)sigAlg.algId;
    if (sigAlg.algId == BSL_CID_RSASSAPSS) {
        tmp.sigMdAlg = (CRYPT_MD_AlgId)sigAlg.rsaPssParam.mdId;
        tmp.sigMgfMdAlg = (CRYPT_MD_AlgId)sigAlg.rsaPssParam.mgfId;
        tmp.pssSaltLen = sigAlg.rsaPssParam.saltLen;
        tmp.hasPssSaltLen = true;
    } else {
        int32_t mdId = BSL_CID_UNKNOWN;
        if (OBJ_GetHashIdFromSignId(sigAlg.algId, &mdId) == BSL_SUCCESS &&
            mdId != BSL_CID_UNKNOWN) {
            tmp.sigMdAlg = (CRYPT_MD_AlgId)mdId;
        }
    }
    *info = tmp;
    return HITLS_PKI_SUCCESS;

ERR:
    HITLS_MTC_CaInfoClean(&tmp);
    return ret;
}

#endif /* HITLS_PKI_MTC */
