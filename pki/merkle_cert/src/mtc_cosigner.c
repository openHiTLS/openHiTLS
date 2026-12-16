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
#include "bsl_bytes.h"
#include "bsl_obj.h"
#include "bsl_obj_internal.h"
#include "hitls_pki_errno.h"
#include "hitls_x509_local.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_merkle.h"
#include "hitls_mtc_proof.h"

/*
 * Format a trust anchor ID (canonical binary relative-OID) as the draft-09 §Signature Format
 * name string: "oid/1.3.6.1.4.1." + ASCII dotted-decimal representation.
 * Rejects non-minimal components (0x80 start) and values >= 2^64.
 */
static int32_t FormatOidName(const uint8_t *id, uint32_t idLen, uint8_t *out, uint32_t outCap)
{
    static const char prefix[] = "oid/1.3.6.1.4.1.";
    uint32_t pfxLen = (uint32_t)(sizeof(prefix) - 1u);
    if (!HITLS_MTC_IsCanonicalOid(id, idLen) || pfxLen > outCap) {
        return -1;
    }
    (void)memcpy(out, prefix, pfxLen);
    uint32_t off = pfxLen;

    uint32_t inOff = 0;
    bool first = true;
    while (inOff < idLen) {
        uint64_t v = 0;
        if (!HITLS_MTC_ReadOidU64(id, idLen, &inOff, &v)) {
            return -1;
        }
        if (!first) {
            if (off >= outCap) {
                return -1;
            }
            out[off++] = '.';
        }
        uint8_t tmp[20];
        int t = 0;
        if (v == 0) {
            tmp[t++] = '0';
        }
        while (v > 0) {
            tmp[t++] = (uint8_t)('0' + (v % 10u));
            v /= 10u;
        }
        if (off + (uint32_t)t > outCap) {
            return -1;
        }
        for (int k = t - 1; k >= 0; k--) {
            out[off++] = tmp[k];
        }
        first = false;
    }
    return (int32_t)off;
}

int32_t HITLS_MTC_BuildCosignedSubtree(
    const uint8_t *cosignerId, uint32_t cosignerIdLen,
    uint64_t timestamp,
    const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *subtreeHash, uint32_t hashLen,
    uint8_t *out, uint32_t *outLen)
{
    if (cosignerId == NULL || logId == NULL || subtreeHash == NULL ||
        hashLen == 0 || hashLen > CRYPT_MERKLE_MAX_DIGEST_LEN || outLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    /* draft-09 §Signature Format:
     *   - [start, end) MUST be a valid subtree
     *   - if timestamp != 0, start MUST be 0 */
    if (!HITLS_MTC_IsValidSubtree(start, end) || (timestamp != 0 && start != 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    uint8_t cosignerName[MTC_TA_ID_MAX_LEN];
    uint8_t logOrigin[MTC_TA_ID_MAX_LEN];
    int32_t cnLen = FormatOidName(cosignerId, cosignerIdLen, cosignerName, sizeof(cosignerName));
    int32_t loLen = FormatOidName(logId, logIdLen, logOrigin, sizeof(logOrigin));
    if (cnLen <= 0 || loLen <= 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    uint32_t totalLen = MTC_COSIGN_LABEL_SIZE +
                        MTC_PROOF_LEN_PREFIX_1 + (uint32_t)cnLen +
                        MTC_PROOF_UINT64_SIZE +
                        MTC_PROOF_LEN_PREFIX_1 + (uint32_t)loLen +
                        MTC_PROOF_UINT64_SIZE + MTC_PROOF_UINT64_SIZE +
                        hashLen;
    if (out == NULL) {
        *outLen = totalLen;
        return HITLS_PKI_SUCCESS;
    }
    if (totalLen > *outLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    uint32_t offset = 0;
    (void)memcpy(&out[offset], MTC_COSIGN_LABEL, MTC_COSIGN_LABEL_SIZE);
    offset += MTC_COSIGN_LABEL_SIZE;

    out[offset++] = (uint8_t)cnLen;
    (void)memcpy(&out[offset], cosignerName, (uint32_t)cnLen);
    offset += (uint32_t)cnLen;

    BSL_Uint64ToByte(timestamp, &out[offset]);
    offset += MTC_PROOF_UINT64_SIZE;

    out[offset++] = (uint8_t)loLen;
    (void)memcpy(&out[offset], logOrigin, (uint32_t)loLen);
    offset += (uint32_t)loLen;

    BSL_Uint64ToByte(start, &out[offset]);
    offset += MTC_PROOF_UINT64_SIZE;
    BSL_Uint64ToByte(end, &out[offset]);
    offset += MTC_PROOF_UINT64_SIZE;

    (void)memcpy(&out[offset], subtreeHash, hashLen);
    offset += hashLen;

    *outLen = offset;
    return HITLS_PKI_SUCCESS;
}

static int32_t VerifyCosignerRaw(
    const HITLS_MTC_Cosigner *cosigner,
    uint8_t *signInput, uint32_t signInputLen,
    const uint8_t *signature, uint32_t signatureLen,
    CRYPT_MD_AlgId defaultMdAlg,
    const HITLS_MTC_VerifyOpts *opts)
{
#ifndef HITLS_CRYPTO_SM2
    (void)opts;
#endif
    if (cosigner->sigAlgCid != 0) {
        HITLS_X509_Asn1AlgId alg = {0};
        alg.algId = (BslCid)cosigner->sigAlgCid;
#ifdef HITLS_CRYPTO_RSA
        if (alg.algId == BSL_CID_RSASSAPSS) {
            if (cosigner->pssSaltLen < 0) {
                return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
            }
            CRYPT_MD_AlgId md = (cosigner->mdAlg != 0 && cosigner->mdAlg != CRYPT_MD_MAX) ?
                                cosigner->mdAlg : defaultMdAlg;
            CRYPT_MD_AlgId mgfMd = (cosigner->mgfMdAlg != 0 && cosigner->mgfMdAlg != CRYPT_MD_MAX) ?
                                   cosigner->mgfMdAlg : md;
            uint32_t mdSize = CRYPT_EAL_MdGetDigestSize(md);
            if (mdSize == 0 || CRYPT_EAL_MdGetDigestSize(mgfMd) == 0) {
                return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
            }
            alg.rsaPssParam.mdId = md;
            alg.rsaPssParam.mgfId = mgfMd;
            if (cosigner->hasPssSaltLen) {
                alg.rsaPssParam.saltLen = cosigner->pssSaltLen;
            } else {
                alg.rsaPssParam.saltLen = (cosigner->pssSaltLen > 0) ?
                    cosigner->pssSaltLen : (int32_t)mdSize;
            }
        }
#endif
#ifdef HITLS_CRYPTO_SM2
        if (alg.algId == BSL_CID_SM2DSAWITHSM3 && opts != NULL &&
            opts->sm2UserId != NULL && opts->sm2UserId->data != NULL) {
            alg.sm2UserId = *opts->sm2UserId;
        }
#endif
        BSL_ASN1_BitString sigBits = {
            .buff = (uint8_t *)(uintptr_t)signature,
            .len = signatureLen,
            .unusedBits = 0
        };
        int32_t ret = HITLS_X509_CheckSignature(cosigner->pubKey, signInput, signInputLen,
                                                &alg, &sigBits);
        return (ret == HITLS_PKI_SUCCESS) ? HITLS_PKI_SUCCESS : HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    CRYPT_PKEY_AlgId keyAlg = CRYPT_EAL_PkeyGetId(cosigner->pubKey);
    CRYPT_MD_AlgId signMd;
    switch (keyAlg) {
        case CRYPT_PKEY_ED25519:
            signMd = CRYPT_MD_SHA512;
            break;
        case CRYPT_PKEY_ML_DSA:
        case CRYPT_PKEY_SLH_DSA:
        case CRYPT_PKEY_XMSS:
        case CRYPT_PKEY_XMSSMT:
        case CRYPT_PKEY_HSS_LMS:
            signMd = (CRYPT_MD_AlgId)BSL_CID_UNKNOWN;
            break;
        case CRYPT_PKEY_COMPOSITE: {
#ifdef HITLS_CRYPTO_COMPOSITE_SIGN
            int32_t paraId = BSL_CID_UNKNOWN;
            int32_t mdId = BSL_CID_UNKNOWN;
            if (CRYPT_EAL_PkeyCtrl((CRYPT_EAL_PkeyCtx *)(uintptr_t)cosigner->pubKey,
                                   CRYPT_CTRL_GET_PARAID, &paraId, sizeof(paraId)) != CRYPT_SUCCESS ||
                paraId < BSL_CID_MLDSA44_RSA2048_PSS_SHA256 ||
                paraId > BSL_CID_MLDSA87_ECDSA_P521_SHA512 ||
                OBJ_GetHashIdFromSignId((BslCid)paraId, &mdId) != BSL_SUCCESS ||
                mdId == BSL_CID_UNKNOWN) {
                return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
            }
            if (cosigner->mdAlg != 0 && cosigner->mdAlg != CRYPT_MD_MAX &&
                (int32_t)cosigner->mdAlg != mdId) {
                return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
            }
            signMd = (CRYPT_MD_AlgId)mdId;
            break;
#else
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
#endif
        }
        case CRYPT_PKEY_RSA: {
#ifdef HITLS_CRYPTO_RSA
            /* Never assume RSA padding when sigAlgCid == 0; require explicit key padding. */
            CRYPT_EAL_PkeyCtx *rsaKey = (CRYPT_EAL_PkeyCtx *)(uintptr_t)cosigner->pubKey;
            int32_t pad = 0;
            int32_t padMd = (int32_t)CRYPT_MD_MAX;
            if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_PADDING, &pad, sizeof(pad)) != CRYPT_SUCCESS ||
                (pad != (int32_t)CRYPT_EMSA_PKCSV15 && pad != (int32_t)CRYPT_EMSA_PSS) ||
                CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MD, &padMd, sizeof(padMd)) != CRYPT_SUCCESS ||
                padMd == 0 || padMd == (int32_t)CRYPT_MD_MAX ||
                CRYPT_EAL_MdGetDigestSize((CRYPT_MD_AlgId)padMd) == 0) {
                return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
            }
            if (pad == (int32_t)CRYPT_EMSA_PSS) {
                int32_t padMgf = (int32_t)CRYPT_MD_MAX;
                int32_t padSaltLen = -1;
                int32_t rawSaltLen = (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN;
                if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_MGF, &padMgf, sizeof(padMgf)) != CRYPT_SUCCESS ||
                    CRYPT_EAL_MdGetDigestSize((CRYPT_MD_AlgId)padMgf) == 0 ||
                    CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_SALTLEN, &padSaltLen,
                                       sizeof(padSaltLen)) != CRYPT_SUCCESS ||
                    padSaltLen < 0) {
                    return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
                }
                if (CRYPT_EAL_PkeyCtrl(rsaKey, CRYPT_CTRL_GET_RSA_SALT, &rawSaltLen,
                                       sizeof(rawSaltLen)) != CRYPT_SUCCESS ||
                    rawSaltLen == (int32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN ||
                    rawSaltLen < (int32_t)CRYPT_RSA_SALTLEN_TYPE_MAXLEN) {
                    return HITLS_MTC_ERR_INVALID_PARAM;
                }
            }
            if (cosigner->mdAlg != 0 && cosigner->mdAlg != CRYPT_MD_MAX &&
                (int32_t)cosigner->mdAlg != padMd) {
                return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
            }
            signMd = (CRYPT_MD_AlgId)padMd;
            break;
#else
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
#endif
        }
        default:
            signMd = (cosigner->mdAlg != 0 && cosigner->mdAlg != CRYPT_MD_MAX) ?
                     cosigner->mdAlg : defaultMdAlg;
            break;
    }

#ifdef HITLS_CRYPTO_SM2
    if (keyAlg == CRYPT_PKEY_SM2 && opts != NULL &&
        opts->sm2UserId != NULL && opts->sm2UserId->data != NULL) {
        CRYPT_EAL_PkeyCtx *dupKey = CRYPT_EAL_PkeyDupCtx(cosigner->pubKey);
        if (dupKey == NULL) {
            return BSL_MALLOC_FAIL;
        }
        int32_t sm2Ret = CRYPT_EAL_PkeyCtrl(dupKey, CRYPT_CTRL_SET_SM2_USER_ID,
                                            opts->sm2UserId->data, opts->sm2UserId->dataLen);
        if (sm2Ret == CRYPT_SUCCESS) {
            sm2Ret = CRYPT_EAL_PkeyVerify(dupKey, signMd, signInput, signInputLen,
                                          signature, signatureLen);
        }
        CRYPT_EAL_PkeyFreeCtx(dupKey);
        return (sm2Ret == CRYPT_SUCCESS) ? HITLS_PKI_SUCCESS : HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }
#endif

    int32_t ret = CRYPT_EAL_PkeyVerify(cosigner->pubKey, signMd,
                                       signInput, signInputLen,
                                       signature, signatureLen);
    return (ret == CRYPT_SUCCESS) ? HITLS_PKI_SUCCESS : HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
}

int32_t HITLS_MTC_VerifyCosignerSigEx(
    const HITLS_MTC_Cosigner *cosigner,
    const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *subtreeHash, uint32_t hashLen,
    const uint8_t *signature, uint32_t signatureLen,
    CRYPT_MD_AlgId defaultMdAlg,
    const HITLS_MTC_VerifyOpts *opts)
{
    if (cosigner == NULL || cosigner->pubKey == NULL || logId == NULL || subtreeHash == NULL) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (signature == NULL || signatureLen == 0) {
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    /* Max CosignedSubtree: 12(label) + 1+255(name) + 8(ts) + 1+255(origin) + 8 + 8 + 64 = 612 */
    uint8_t signInput[700];
    uint32_t signInputLen = sizeof(signInput);
    int32_t ret = HITLS_MTC_BuildCosignedSubtree(
        cosigner->cosignerId.id, cosigner->cosignerId.idLen,
        0,
        logId, logIdLen, start, end,
        subtreeHash, hashLen, signInput, &signInputLen);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    return VerifyCosignerRaw(cosigner, signInput, signInputLen,
                             signature, signatureLen, defaultMdAlg, opts);
}

int32_t HITLS_MTC_VerifyCosignerSig(
    const HITLS_MTC_Cosigner *cosigner,
    const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *subtreeHash, uint32_t hashLen,
    const uint8_t *signature, uint32_t signatureLen,
    CRYPT_MD_AlgId defaultMdAlg)
{
    return HITLS_MTC_VerifyCosignerSigEx(cosigner, logId, logIdLen, start, end,
                                         subtreeHash, hashLen, signature, signatureLen,
                                         defaultMdAlg, NULL);
}

int32_t HITLS_MTC_MatchTrustedSubtreeEx(
    const HITLS_MTC_TrustedSubtree *subtrees, uint32_t subtreeCount,
    const uint8_t *caId, uint32_t caIdLen,
    uint16_t logNumber, const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *computedHash, uint32_t hashLen,
    HITLS_MTC_SubtreeMatchStatus *status)
{
    if (status == NULL || computedHash == NULL || hashLen == 0 || logNumber == 0 ||
        (subtrees == NULL && subtreeCount > 0)) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    bool hasQueryCaId = (caId != NULL && caIdLen > 0);
    bool hasQueryLogId = (logId != NULL && logIdLen > 0);
    if ((caId != NULL && caIdLen == 0) || (caId == NULL && caIdLen > 0) ||
        (logId != NULL && logIdLen == 0) || (logId == NULL && logIdLen > 0) ||
        (!hasQueryCaId && !hasQueryLogId)) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (hasQueryCaId &&
        (caIdLen > MTC_TA_ID_CERT_MAX_LEN || !HITLS_MTC_IsCanonicalOid(caId, caIdLen))) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (hasQueryLogId &&
        (logIdLen > MTC_TA_ID_MAX_LEN || !HITLS_MTC_IsCanonicalOid(logId, logIdLen))) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (hasQueryCaId && hasQueryLogId) {
        uint16_t parsedQueryLogNum = 0;
        if (HITLS_MTC_ParseLogIdForCa(caId, caIdLen, logId, logIdLen,
                                      &parsedQueryLogNum) != HITLS_PKI_SUCCESS ||
            parsedQueryLogNum != logNumber) {
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
    }

    *status = MTC_SUBTREE_NOT_FOUND;
    if (subtreeCount == 0) {
        return HITLS_PKI_SUCCESS;
    }

    /* Full-scan defensive check: never early-return MATCH so conflicting duplicates fail closed. */
    bool anyMatch = false;
    bool anyMismatch = false;
    for (uint32_t i = 0; i < subtreeCount; i++) {
        const HITLS_MTC_TrustedSubtree *ts = &subtrees[i];
        if (ts->start != start || ts->end != end) {
            continue;
        }
        bool hasLogNum = (ts->logNumber != 0);
        bool hasLogId = (ts->logId.id != NULL && ts->logId.idLen > 0);
        if (!hasLogNum && !hasLogId) {
            continue;
        }
        if (hasLogNum && ts->logNumber != logNumber) {
            continue;
        }
        if (hasLogId) {
            bool logIdMatched = false;
            if (hasQueryLogId) {
                logIdMatched = (ts->logId.idLen == logIdLen &&
                                memcmp(ts->logId.id, logId, logIdLen) == 0);
            } else if (hasQueryCaId) {
                uint16_t parsedLogNum = 0;
                if (HITLS_MTC_ParseLogIdForCa(caId, caIdLen, ts->logId.id, ts->logId.idLen,
                                              &parsedLogNum) == HITLS_PKI_SUCCESS &&
                    parsedLogNum == logNumber) {
                    logIdMatched = true;
                }
            }
            if (!logIdMatched) {
                continue;
            }
        } else if (!hasQueryCaId) {
            /* Bare logNumber matching is only allowed when CA ownership is unambiguous via caId. */
            continue;
        }

        if (ts->hashLen == hashLen &&
            ConstTimeMemcmp(ts->hash, computedHash, hashLen) == UINT32_MAX) {
            anyMatch = true;
        } else {
            anyMismatch = true;
        }
    }

    if (anyMismatch) {
        *status = MTC_SUBTREE_HASH_MISMATCH;
    } else if (anyMatch) {
        *status = MTC_SUBTREE_MATCH;
    }
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_MatchTrustedSubtree(
    const HITLS_MTC_TrustedSubtree *subtrees, uint32_t subtreeCount,
    uint16_t logNumber, const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *computedHash, uint32_t hashLen)
{
    if (subtrees == NULL || logId == NULL || logIdLen == 0) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    HITLS_MTC_SubtreeMatchStatus status = MTC_SUBTREE_NOT_FOUND;
    int32_t ret = HITLS_MTC_MatchTrustedSubtreeEx(
        subtrees, subtreeCount, NULL, 0,
        logNumber, logId, logIdLen,
        start, end, computedHash, hashLen, &status);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    if (status == MTC_SUBTREE_MATCH) {
        return HITLS_PKI_SUCCESS;
    }
    if (status == MTC_SUBTREE_HASH_MISMATCH) {
        return HITLS_MTC_ERR_LANDMARK_MISMATCH;
    }
    return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
}

#endif /* HITLS_PKI_MTC */
