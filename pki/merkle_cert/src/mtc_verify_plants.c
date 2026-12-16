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
 * @file mtc_verify_plants.c
 * @brief MTC certificate verification per draft-ietf-plants-merkle-tree-certs-09
 *        §Verifying Certificate Signatures (steps 1-12).
 */

#include "hitls_build.h"
#ifdef HITLS_PKI_MTC

#include <string.h>
#include "bsl_sal.h"
#include "bsl_err_internal.h"
#include "bsl_log_internal.h"
#include "bsl_log.h"
#include "bsl_binlog_id.h"
#include "bsl_obj.h"
#include "bsl_obj_internal.h"
#include "bsl_asn1.h"
#include "bsl_der_internal.h"
#include "hitls_pki_errno.h"
#include "hitls_x509_local.h"
#include "crypt_errno.h"
#include "crypt_eal_pkey.h"
#include "crypt_merkle.h"
#include "hitls_mtc_proof.h"
#include "hitls_mtc_common.h"

/**
 * Extract serialNumber from raw TBSCertificate DER with strict DER INTEGER checks
 * (draft-09 §Certificate Malleability, §Verifying Certificate Signatures step 3).
 */
static int32_t ExtractSerialNumber(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
                                   uint64_t *serialNumber)
{
    const uint8_t *p = NULL;
    uint32_t remaining = 0;
    int32_t ret = HITLS_MTC_ParseDerSequence(tbsRawData, tbsRawDataLen, &p, &remaining);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    /* Skip optional [0] EXPLICIT version */
    if (remaining > 0 && p[0] == (BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED)) {
        uint32_t vLen = 0;
        if (!BSL_ASN1_ReadDerTlv(p, remaining, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED,
                                  NULL, NULL, &vLen)) {
            return HITLS_MTC_ERR_INVALID_FORMAT;
        }
        p += vLen;
        remaining -= vLen;
    }

    return HITLS_MTC_ReadDerU64(p, remaining, serialNumber, NULL);
}

int32_t HITLS_MTC_SplitSerial(uint64_t serial, uint16_t *logNumber, uint64_t *index)
{
    if (logNumber == NULL || index == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    uint16_t ln = (uint16_t)(serial >> 48);
    if (ln == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_NUMBER_ZERO);
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    *logNumber = ln;
    *index = serial & ((UINT64_C(1) << 48) - 1u);
    return HITLS_PKI_SUCCESS;
}

static int32_t CheckSerialRevocation(const HITLS_MTC_VerifyParam *param, uint64_t serialNumber)
{
    if (param->minSerial != 0 && serialNumber < param->minSerial) {
        return HITLS_MTC_ERR_REVOKED;
    }
    if (param->maxSerial != 0 && serialNumber > param->maxSerial) {
        return HITLS_MTC_ERR_REVOKED;
    }
    if (param->revokedRanges != NULL) {
        for (uint32_t i = 0; i < param->revokedRangeCount; i++) {
            if (param->revokedRanges[i].start <= param->revokedRanges[i].end &&
                serialNumber >= param->revokedRanges[i].start &&
                serialNumber <= param->revokedRanges[i].end) {
                return HITLS_MTC_ERR_REVOKED;
            }
        }
    }
    return HITLS_PKI_SUCCESS;
}

static bool TrustAnchorIdEqual(const HITLS_MTC_TrustAnchorId *a, const HITLS_MTC_TrustAnchorId *b)
{
    if (a == NULL || b == NULL || a->id == NULL || b->id == NULL) {
        return false;
    }
    return a->idLen == b->idLen && memcmp(a->id, b->id, a->idLen) == 0;
}

static const HITLS_MTC_Cosigner *FindCosigner(
    const HITLS_MTC_VerifyParam *param,
    const HITLS_MTC_TrustAnchorId *cosignerId)
{
    if (param->cosigners == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < param->cosignerCount; i++) {
        if (TrustAnchorIdEqual(&param->cosigners[i].cosignerId, cosignerId)) {
            return &param->cosigners[i];
        }
    }
    return NULL;
}

static bool CheckCosignerSecBits(const HITLS_MTC_Cosigner *cosigner,
                                 CRYPT_MD_AlgId defaultMdAlg,
                                 uint32_t minSecurityBits)
{
    if (minSecurityBits == 0) {
        return true;
    }
    if (cosigner == NULL || cosigner->pubKey == NULL) {
        return false;
    }
    uint32_t keyBits = CRYPT_EAL_PkeyGetSecurityBits(cosigner->pubKey);
    if (keyBits < minSecurityBits) {
        return false;
    }

    if (cosigner->sigAlgCid == BSL_CID_RSASSAPSS) {
        CRYPT_MD_AlgId effMd = (cosigner->mdAlg != 0 && cosigner->mdAlg != CRYPT_MD_MAX) ?
                               cosigner->mdAlg : defaultMdAlg;
        if (HITLS_X509_GetHashAlgSecBits((int32_t)effMd) < minSecurityBits) {
            return false;
        }
        CRYPT_MD_AlgId effMgf = (cosigner->mgfMdAlg != 0 && cosigner->mgfMdAlg != CRYPT_MD_MAX) ?
                                cosigner->mgfMdAlg : effMd;
        if (HITLS_X509_GetHashAlgSecBits((int32_t)effMgf) < minSecurityBits) {
            return false;
        }
    } else if (cosigner->sigAlgCid != 0) {
        int32_t mdId = BSL_CID_UNKNOWN;
        if (OBJ_GetHashIdFromSignId((BslCid)cosigner->sigAlgCid, &mdId) == BSL_SUCCESS &&
            mdId != BSL_CID_UNKNOWN) {
            if (HITLS_X509_GetHashAlgSecBits(mdId) < minSecurityBits) {
                return false;
            }
        }
    } else {
        CRYPT_PKEY_AlgId keyAlg = CRYPT_EAL_PkeyGetId(cosigner->pubKey);
        if (keyAlg == CRYPT_PKEY_ED25519 || keyAlg == CRYPT_PKEY_ML_DSA ||
            keyAlg == CRYPT_PKEY_SLH_DSA || keyAlg == CRYPT_PKEY_XMSS ||
            keyAlg == CRYPT_PKEY_XMSSMT || keyAlg == CRYPT_PKEY_HSS_LMS) {
            return true;
        }
#ifdef HITLS_CRYPTO_COMPOSITE_SIGN
        if (keyAlg == CRYPT_PKEY_COMPOSITE) {
            int32_t paraId = BSL_CID_UNKNOWN;
            int32_t mdId = BSL_CID_UNKNOWN;
            if (CRYPT_EAL_PkeyCtrl((CRYPT_EAL_PkeyCtx *)(uintptr_t)cosigner->pubKey,
                                   CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId)) == CRYPT_SUCCESS &&
                paraId >= BSL_CID_MLDSA44_RSA2048_PSS_SHA256 &&
                paraId <= BSL_CID_MLDSA87_ECDSA_P521_SHA512 &&
                OBJ_GetHashIdFromSignId((BslCid)paraId, &mdId) == BSL_SUCCESS &&
                mdId != BSL_CID_UNKNOWN) {
                return HITLS_X509_GetHashAlgSecBits(mdId) >= minSecurityBits;
            }
            return true;
        }
#endif
#ifdef HITLS_CRYPTO_RSA
        if (keyAlg == CRYPT_PKEY_RSA) {
            CRYPT_EAL_PkeyCtx *rsaKey = (CRYPT_EAL_PkeyCtx *)(uintptr_t)cosigner->pubKey;
            int32_t pad = 0;
            if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_PADDING, &pad, sizeof(pad)) != CRYPT_SUCCESS) {
                return true;
            }
            if (pad == (int32_t)CRYPT_EMSA_PKCSV15) {
                int32_t padMd = (int32_t)CRYPT_MD_MAX;
                if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MD, &padMd, sizeof(padMd)) == CRYPT_SUCCESS &&
                    padMd != 0 && padMd != (int32_t)CRYPT_MD_MAX) {
                    return HITLS_X509_GetHashAlgSecBits(padMd) >= minSecurityBits;
                }
                return true;
            }
            if (pad == (int32_t)CRYPT_EMSA_PSS) {
                int32_t padMd = (int32_t)CRYPT_MD_MAX;
                int32_t padMgf = (int32_t)CRYPT_MD_MAX;
                if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MD, &padMd, sizeof(padMd)) == CRYPT_SUCCESS &&
                    padMd != 0 && padMd != (int32_t)CRYPT_MD_MAX &&
                    HITLS_X509_GetHashAlgSecBits(padMd) < minSecurityBits) {
                    return false;
                }
                if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MGF, &padMgf, sizeof(padMgf)) == CRYPT_SUCCESS &&
                    padMgf != 0 && padMgf != (int32_t)CRYPT_MD_MAX &&
                    HITLS_X509_GetHashAlgSecBits(padMgf) < minSecurityBits) {
                    return false;
                }
                return true;
            }
            /* Bare unpadded RSA fails during signature verification without assuming padding. */
            return true;
        }
#endif
        CRYPT_MD_AlgId effMd = (cosigner->mdAlg != 0 && cosigner->mdAlg != CRYPT_MD_MAX) ?
                               cosigner->mdAlg : defaultMdAlg;
        if (HITLS_X509_GetHashAlgSecBits((int32_t)effMd) < minSecurityBits) {
            return false;
        }
    }
    return true;
}

static int32_t VerifyCosignatures(
    const HITLS_MTC_Proof *proof,
    const HITLS_MTC_VerifyParam *param,
    const uint8_t *logId, uint32_t logIdLen,
    const uint8_t *subtreeHash, uint32_t subtreeHashLen,
    const HITLS_MTC_VerifyOpts *opts)
{
    uint32_t minSecBits = (opts != NULL) ? opts->minSecurityBits : 0;
    HITLS_MTC_TrustAnchorId *strongVerifiedIds = NULL;
    HITLS_MTC_TrustAnchorId *allVerifiedIds = NULL;
    if (proof->signatureCount > 0 && param->cosignerPolicyCb != NULL) {
        strongVerifiedIds = (HITLS_MTC_TrustAnchorId *)BSL_SAL_Calloc(
            proof->signatureCount, sizeof(HITLS_MTC_TrustAnchorId));
        if (strongVerifiedIds == NULL) {
            return BSL_MALLOC_FAIL;
        }
        if (minSecBits > 0) {
            allVerifiedIds = (HITLS_MTC_TrustAnchorId *)BSL_SAL_Calloc(
                proof->signatureCount, sizeof(HITLS_MTC_TrustAnchorId));
            if (allVerifiedIds == NULL) {
                BSL_SAL_FREE(strongVerifiedIds);
                return BSL_MALLOC_FAIL;
            }
        }
    }

    uint32_t strongVerifiedCount = 0;
    uint32_t allVerifiedCount = 0;
    bool strongCaVerified = false;
    bool allCaVerified = false;
    uint32_t minRequired = (param->minCosignerCount > 0) ? param->minCosignerCount : 1u;

    for (uint32_t i = 0; i < proof->signatureCount; i++) {
        const HITLS_MTC_Cosigner *cosigner = FindCosigner(param, &proof->signatures[i].cosignerId);
        if (cosigner == NULL) {
            continue; /* draft-09 step 12: unrecognized cosigners (including GREASE) MUST be ignored */
        }
        int32_t ret = HITLS_MTC_VerifyCosignerSigEx(
            cosigner, logId, logIdLen,
            proof->start, proof->end,
            subtreeHash, subtreeHashLen,
            proof->signatures[i].signature, proof->signatures[i].signatureLen,
            param->hashAlg, opts);
        if (ret == BSL_MALLOC_FAIL) {
            BSL_SAL_FREE(strongVerifiedIds);
            BSL_SAL_FREE(allVerifiedIds);
            return ret;
        }
        if (ret != HITLS_PKI_SUCCESS) {
            continue;
        }

        bool isCaCosigner = TrustAnchorIdEqual(&proof->signatures[i].cosignerId, &param->caId);
        bool meetsSecBits = (minSecBits == 0) || CheckCosignerSecBits(cosigner, param->hashAlg, minSecBits);
        if (allVerifiedIds != NULL) {
            allVerifiedIds[allVerifiedCount] = proof->signatures[i].cosignerId;
        }
        allVerifiedCount++;
        if (isCaCosigner) {
            allCaVerified = true;
        }
        if (meetsSecBits) {
            if (strongVerifiedIds != NULL) {
                strongVerifiedIds[strongVerifiedCount] = proof->signatures[i].cosignerId;
            }
            strongVerifiedCount++;
            if (isCaCosigner) {
                strongCaVerified = true;
            }
            if (param->cosignerPolicyCb == NULL &&
                strongVerifiedCount >= minRequired &&
                (param->allowWithoutCaCosigner || strongCaVerified)) {
                break;
            }
        }
    }

    bool strongSatisfied;
    if (param->cosignerPolicyCb != NULL) {
        strongSatisfied = param->cosignerPolicyCb(strongVerifiedIds, strongVerifiedCount, param->cosignerPolicyArg);
    } else {
        strongSatisfied = (strongVerifiedCount >= minRequired) &&
                          (param->allowWithoutCaCosigner || strongCaVerified);
    }

    if (strongSatisfied) {
        BSL_SAL_FREE(strongVerifiedIds);
        BSL_SAL_FREE(allVerifiedIds);
        return HITLS_PKI_SUCCESS;
    }

    bool allSatisfied = false;
    if (minSecBits > 0 && allVerifiedCount > strongVerifiedCount) {
        if (param->cosignerPolicyCb != NULL) {
            allSatisfied = param->cosignerPolicyCb(allVerifiedIds, allVerifiedCount, param->cosignerPolicyArg);
        } else {
            allSatisfied = (allVerifiedCount >= minRequired) &&
                           (param->allowWithoutCaCosigner || allCaVerified);
        }
    }

    BSL_SAL_FREE(strongVerifiedIds);
    BSL_SAL_FREE(allVerifiedIds);
    return allSatisfied ? HITLS_X509_ERR_VFY_CHECK_SECBITS : HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL;
}

int32_t HITLS_MTC_VerifyCertPlantsEx(
    int32_t signAlgCid,
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *sigValue, uint32_t sigValueLen,
    const HITLS_MTC_VerifyParam *param,
    const HITLS_MTC_VerifyOpts *opts)
{
    if (tbsRawData == NULL || sigValue == NULL || param == NULL ||
        param->caId.id == NULL || param->caId.idLen == 0 ||
        param->caId.idLen > MTC_TA_ID_CERT_MAX_LEN ||
        !HITLS_MTC_IsCanonicalOid(param->caId.id, param->caId.idLen)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    /* Step 1: Verify outer signatureAlgorithm and inner TBSCertificate.signature are id-alg-mtcProof */
    if (signAlgCid != BSL_CID_MTC_PROOF) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_NOT_MTC_CERT);
        return HITLS_MTC_ERR_NOT_MTC_CERT;
    }
    int32_t ret = HITLS_MTC_CheckTbsSigAlgIsMtcProof(tbsRawData, tbsRawDataLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    /* Step 2: Decode signatureValue as MTCProof */
    HITLS_MTC_Proof proof = {0};
    ret = HITLS_MTC_ProofDecode(sigValue, sigValueLen, &proof);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    uint64_t serialNumber = 0;
    uint16_t logNumber = 0;
    uint64_t index = 0;
    uint8_t *issuerCaId = NULL;
    uint32_t issuerCaIdLen = 0;
    bool caIdMatched = false;
    uint8_t logId[MTC_TA_ID_MAX_LEN];
    uint32_t logIdLen = sizeof(logId);
    uint8_t entryHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t entryHashLen = sizeof(entryHash);
    uint8_t subtreeHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t subtreeHashLen = sizeof(subtreeHash);
    bool subtreeTrusted = false;
    HITLS_MTC_SubtreeMatchStatus matchStatus = MTC_SUBTREE_NOT_FOUND;
    uint32_t minSecBits = (opts != NULL) ? opts->minSecurityBits : 0;
    CRYPT_EAL_LibCtx *libCtx = (opts != NULL) ? opts->libCtx : NULL;
    const char *attrName = (opts != NULL) ? opts->attrName : NULL;

    /* Step 3: Extract and validate serialNumber in [0, 2^64 - 1] */
    ret = ExtractSerialNumber(tbsRawData, tbsRawDataLen, &serialNumber);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    /* Step 4: Check full 64-bit serial against minSerial, maxSerial, and revokedRanges */
    ret = CheckSerialRevocation(param, serialNumber);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    /* Step 5: Split serial into log_number (high 16 bits, non-zero) and index (low 48 bits) */
    ret = HITLS_MTC_SplitSerial(serialNumber, &logNumber, &index);
    if (ret != HITLS_PKI_SUCCESS) {
        goto ERR;
    }

    /* Step 6: Extract CA ID from issuer DN, verify match with param->caId, derive log_id = caId || 0 || log_number */
    ret = HITLS_MTC_ExtractAuthorityIdFromTbs(tbsRawData, tbsRawDataLen, &issuerCaId, &issuerCaIdLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }
    caIdMatched = (issuerCaIdLen == param->caId.idLen &&
                   memcmp(issuerCaId, param->caId.id, issuerCaIdLen) == 0);
    BSL_SAL_FREE(issuerCaId);
    if (!caIdMatched) {
        ret = HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    ret = HITLS_MTC_BuildLogId(param->caId.id, param->caId.idLen, logNumber, logId, &logIdLen);
    if (ret != HITLS_PKI_SUCCESS) {
        goto ERR;
    }

    /* Steps 7-9: Single-pass entry_hash = H(0x00 || MTCLogEntry) */
    ret = HITLS_MTC_ComputeEntryHashDirectEx(tbsRawData, tbsRawDataLen,
                                             proof.extensions, proof.extensionsLen,
                                             param->hashAlg, libCtx, attrName,
                                             entryHash, &entryHashLen);
    if (ret != HITLS_PKI_SUCCESS) {
        goto ERR;
    }

    /* Step 10: Evaluate inclusion proof -> expected_subtree_hash */
    ret = HITLS_MTC_EvalInclusionProofEx(
        entryHash, entryHashLen,
        proof.inclusionProof, proof.inclusionProofLen,
        index, proof.start, proof.end,
        param->hashAlg, libCtx, attrName,
        subtreeHash, &subtreeHashLen);
    if (ret != HITLS_PKI_SUCCESS) {
        goto ERR;
    }

    /* Step 11: Check trusted subtrees by (log_number, start, end) with strict 3-state outcome. */
    if (param->trustedSubtrees != NULL && param->trustedSubtreeCount > 0) {
        ret = HITLS_MTC_MatchTrustedSubtreeEx(
            param->trustedSubtrees, param->trustedSubtreeCount,
            param->caId.id, param->caId.idLen,
            logNumber, logId, logIdLen,
            proof.start, proof.end,
            subtreeHash, subtreeHashLen, &matchStatus);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            goto ERR;
        }
        if (matchStatus == MTC_SUBTREE_MATCH) {
            subtreeTrusted = true;
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID05100, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
                "MTC trusted subtree match succeeded.", 0, 0, 0, 0);
        } else if (matchStatus == MTC_SUBTREE_HASH_MISMATCH) {
            ret = HITLS_MTC_ERR_LANDMARK_MISMATCH;
            BSL_ERR_PUSH_ERROR(ret);
            goto ERR;
        } else {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID05101, BSL_LOG_LEVEL_WARN, BSL_LOG_BINLOG_TYPE_RUN,
                "MTC trusted subtree not found, checking cosigners.", 0, 0, 0, 0);
        }
    }

    /* Step 12: Otherwise verify cosignatures against relying party cosigner policy */
    if (!subtreeTrusted) {
        ret = VerifyCosignatures(&proof, param, logId, logIdLen, subtreeHash, subtreeHashLen, opts);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            goto ERR;
        }
    }

    /* Enforce issuance log hash security bits after cryptographic proof verification so a
     * verifyCb overriding SECBITS cannot bypass inclusion-proof or cosignature authentication. */
    if (minSecBits > 0 && HITLS_X509_GetHashAlgSecBits((int32_t)param->hashAlg) < minSecBits) {
        ret = HITLS_X509_ERR_VFY_CHECK_SECBITS;
        BSL_ERR_PUSH_ERROR(ret);
        goto ERR;
    }

    ret = HITLS_PKI_SUCCESS;
ERR:
    HITLS_MTC_ProofClean(&proof);
    return ret;
}

int32_t HITLS_MTC_VerifyCertPlants(
    int32_t signAlgCid,
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *sigValue, uint32_t sigValueLen,
    const HITLS_MTC_VerifyParam *param)
{
    return HITLS_MTC_VerifyCertPlantsEx(signAlgCid, tbsRawData, tbsRawDataLen,
                                        sigValue, sigValueLen, param, NULL);
}

#endif /* HITLS_PKI_MTC */
