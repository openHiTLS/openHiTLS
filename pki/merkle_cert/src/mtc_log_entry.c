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
#include "bsl_asn1.h"
#include "bsl_der_internal.h"
#if defined(HITLS_BSL_PEM)
#include "bsl_pem_internal.h"
#endif
#include "hitls_pki_errno.h"
#include "hitls_pki_mtc.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_merkle.h"
#include "hitls_mtc_common.h"
#include "hitls_mtc_proof.h"

typedef struct {
    const uint8_t *tlv;
    uint32_t tlvLen;
} DerField;

/* TBSCertificate field indices (RFC 5280 Section 4.1) */
enum {
    TBS_FIELD_VERSION = 0,     /* [0] EXPLICIT Version DEFAULT v1 */
    TBS_FIELD_SERIAL,          /* INTEGER */
    TBS_FIELD_SIG_ALG,         /* AlgorithmIdentifier */
    TBS_FIELD_ISSUER,          /* Name */
    TBS_FIELD_VALIDITY,        /* Validity */
    TBS_FIELD_SUBJECT,         /* Name */
    TBS_FIELD_SPKI,            /* SubjectPublicKeyInfo */
    TBS_FIELD_ISSUER_UID,      /* [1] IMPLICIT UniqueIdentifier (OPTIONAL) */
    TBS_FIELD_SUBJECT_UID,     /* [2] IMPLICIT UniqueIdentifier (OPTIONAL) */
    TBS_FIELD_EXTENSIONS,      /* [3] EXPLICIT Extensions (OPTIONAL) */
    TBS_FIELD_MAX
};

/* Exact DER encoding of AlgorithmIdentifier { id-alg-mtcProof (1.3.6.1.5.5.7.6.67), params omitted } */
static const uint8_t g_mtcProofAlgIdDer[] = {
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43
};

int32_t HITLS_MTC_ParseDerSequence(const uint8_t *der, uint32_t derLen,
    const uint8_t **contents, uint32_t *contentsLen)
{
    if (der == NULL || contents == NULL || contentsLen == NULL) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *contents = NULL;
    *contentsLen = 0;

    uint32_t headerLen = 0;
    uint32_t valueLen = 0;
    uint32_t totalLen = 0;
    if (!BSL_ASN1_ReadDerTlv(der, derLen, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              &headerLen, &valueLen, &totalLen) || totalLen != derLen) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }
    *contents = der + headerLen;
    *contentsLen = valueLen;
    return HITLS_PKI_SUCCESS;
}

/**
 * Walk TBSCertificate SEQUENCE contents with strict DER tag/order/consumption checks
 * (draft-09 §Certificate Malleability).
 */
static int32_t WalkTbsFields(const uint8_t *seqValue, uint32_t seqValueLen,
                             DerField fields[TBS_FIELD_MAX])
{
    (void)memset(fields, 0, sizeof(DerField) * TBS_FIELD_MAX);

    uint32_t offset = 0;

    /* Optional [0] EXPLICIT Version */
    if (offset < seqValueLen &&
        seqValue[offset] == (BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED)) {
        uint32_t tlvLen = 0;
        if (!BSL_ASN1_ReadDerTlv(&seqValue[offset], seqValueLen - offset,
                                  BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED,
                                  NULL, NULL, &tlvLen)) {
            return 0;
        }
        fields[TBS_FIELD_VERSION].tlv = &seqValue[offset];
        fields[TBS_FIELD_VERSION].tlvLen = tlvLen;
        offset += tlvLen;
    }

    /* Mandatory fields: serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo */
    static const uint8_t expectedTags[] = {
        BSL_ASN1_TAG_INTEGER,
        BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
        BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
    };

    for (uint32_t i = 0; i < sizeof(expectedTags); i++) {
        uint32_t tlvLen = 0;
        if (offset >= seqValueLen ||
            !BSL_ASN1_ReadDerTlv(&seqValue[offset], seqValueLen - offset,
                                  expectedTags[i], NULL, NULL, &tlvLen)) {
            return 0;
        }
        uint32_t fieldIdx = TBS_FIELD_SERIAL + i;
        fields[fieldIdx].tlv = &seqValue[offset];
        fields[fieldIdx].tlvLen = tlvLen;
        offset += tlvLen;
    }

    /* Optional tagged fields [1], [2], [3] strictly in order, no duplicates, no trailing data */
    uint8_t minOptTag = 1;
    while (offset < seqValueLen) {
        uint8_t tag = seqValue[offset];
        uint32_t tlvLen = 0;
        if (!BSL_ASN1_ReadDerTlv(&seqValue[offset], seqValueLen - offset, 0,
                                  NULL, NULL, &tlvLen)) {
            return 0;
        }
        if (tag == (BSL_ASN1_CLASS_CTX_SPECIFIC | 1u) && minOptTag <= 1u) {
            fields[TBS_FIELD_ISSUER_UID].tlv = &seqValue[offset];
            fields[TBS_FIELD_ISSUER_UID].tlvLen = tlvLen;
            minOptTag = 2u;
        } else if (tag == (BSL_ASN1_CLASS_CTX_SPECIFIC | 2u) && minOptTag <= 2u) {
            fields[TBS_FIELD_SUBJECT_UID].tlv = &seqValue[offset];
            fields[TBS_FIELD_SUBJECT_UID].tlvLen = tlvLen;
            minOptTag = 3u;
        } else if (tag == (BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED | 3u) &&
                   minOptTag <= 3u) {
            fields[TBS_FIELD_EXTENSIONS].tlv = &seqValue[offset];
            fields[TBS_FIELD_EXTENSIONS].tlvLen = tlvLen;
            minOptTag = 4u;
        } else {
            return 0;
        }
        offset += tlvLen;
    }

    return TBS_FIELD_MAX;
}

int32_t HITLS_MTC_CheckTbsSigAlgIsMtcProof(const uint8_t *tbsRawData, uint32_t tbsRawDataLen)
{
    if (tbsRawData == NULL) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    const uint8_t *seqValue = NULL;
    uint32_t seqValueLen = 0;
    int32_t ret = HITLS_MTC_ParseDerSequence(tbsRawData, tbsRawDataLen, &seqValue, &seqValueLen);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    DerField fields[TBS_FIELD_MAX];
    if (WalkTbsFields(seqValue, seqValueLen, fields) == 0) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }
    if (fields[TBS_FIELD_SIG_ALG].tlvLen != sizeof(g_mtcProofAlgIdDer) ||
        memcmp(fields[TBS_FIELD_SIG_ALG].tlv, g_mtcProofAlgIdDer, sizeof(g_mtcProofAlgIdDer)) != 0) {
        return HITLS_MTC_ERR_NOT_MTC_CERT;
    }
    return HITLS_PKI_SUCCESS;
}

/**
 * Extract the AlgorithmIdentifier from SubjectPublicKeyInfo.
 * SPKI = SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
 */
static int32_t ExtractSpkiAlgorithm(const DerField *spkiField,
                                    const uint8_t **algTlv, uint32_t *algTlvLen)
{
    const uint8_t *seqValue = NULL;
    uint32_t seqValueLen = 0;
    int32_t ret = HITLS_MTC_ParseDerSequence(spkiField->tlv, spkiField->tlvLen,
                                             &seqValue, &seqValueLen);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    uint32_t algLen = 0;
    if (!BSL_ASN1_ReadDerTlv(seqValue, seqValueLen, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              NULL, NULL, &algLen) || algLen >= seqValueLen) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    /* Second child must be a complete BIT STRING consuming the remainder of SPKI. */
    const uint8_t *pubKey = seqValue + algLen;
    uint32_t pubKeyRem = seqValueLen - algLen;
    uint32_t pubKeyLen = 0;
    if (!BSL_ASN1_ReadDerTlv(pubKey, pubKeyRem, BSL_ASN1_TAG_BITSTRING,
                              NULL, NULL, &pubKeyLen) || pubKeyLen != pubKeyRem) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    *algTlv = seqValue;
    *algTlvLen = algLen;
    return HITLS_PKI_SUCCESS;
}

static uint32_t EncodeDerLength(uint8_t *buf, uint32_t len)
{
    if (len < 0x80u) {
        buf[0] = (uint8_t)len;
        return 1;
    } else if (len <= 0xFFu) {
        buf[0] = 0x81u;
        buf[1] = (uint8_t)len;
        return 2;
    } else if (len <= 0xFFFFu) {
        buf[0] = 0x82u;
        BSL_Uint16ToByte((uint16_t)len, &buf[1]);
        return 3;
    }
    buf[0] = 0x83u;
    BSL_Uint24ToByte(len, &buf[1]);
    return 4;
}

static uint32_t DerLengthSize(uint32_t len)
{
    if (len < 0x80u) {
        return 1;
    }
    if (len <= 0xFFu) {
        return 2;
    }
    if (len <= 0xFFFFu) {
        return 3;
    }
    return 4;
}

static int32_t WrapOctetString(const uint8_t *data, uint32_t dataLen,
                               uint8_t **out, uint32_t *outLen)
{
    uint32_t lenSize = DerLengthSize(dataLen);
    uint32_t totalLen = 1u + lenSize + dataLen;
    uint8_t *buf = BSL_SAL_Malloc(totalLen);
    if (buf == NULL) {
        return BSL_MALLOC_FAIL;
    }
    buf[0] = BSL_ASN1_TAG_OCTETSTRING;
    EncodeDerLength(&buf[1], dataLen);
    (void)memcpy(&buf[1u + lenSize], data, dataLen);
    *out = buf;
    *outLen = totalLen;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_BuildLogEntryEx(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
                                  CRYPT_MD_AlgId hashAlg,
                                  CRYPT_EAL_LibCtx *libCtx, const char *attrName,
                                  uint8_t **entryDer, uint32_t *entryDerLen)
{
    if (tbsRawData == NULL || entryDer == NULL || entryDerLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *entryDer = NULL;
    *entryDerLen = 0;

    const uint8_t *seqValue = NULL;
    uint32_t seqValueLen = 0;
    int32_t parseRet = HITLS_MTC_ParseDerSequence(tbsRawData, tbsRawDataLen, &seqValue, &seqValueLen);
    if (parseRet != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(parseRet);
        return parseRet;
    }

    DerField fields[TBS_FIELD_MAX];
    if (WalkTbsFields(seqValue, seqValueLen, fields) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_FORMAT);
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(hashAlg);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    uint8_t spkiHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t spkiHashOutLen = sizeof(spkiHash);
    int32_t ret = HITLS_MTC_MdOneshot(libCtx, hashAlg, attrName,
                                      fields[TBS_FIELD_SPKI].tlv,
                                      fields[TBS_FIELD_SPKI].tlvLen,
                                      spkiHash, &spkiHashOutLen);
    if (ret != CRYPT_SUCCESS || spkiHashOutLen != digestLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    const uint8_t *spkiAlgTlv = NULL;
    uint32_t spkiAlgTlvLen = 0;
    ret = ExtractSpkiAlgorithm(&fields[TBS_FIELD_SPKI], &spkiAlgTlv, &spkiAlgTlvLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint8_t *hashOctetString = NULL;
    uint32_t hashOctetStringLen = 0;
    ret = WrapOctetString(spkiHash, digestLen, &hashOctetString, &hashOctetStringLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint64_t contentLen64 = 0;
    if (fields[TBS_FIELD_VERSION].tlv != NULL) {
        contentLen64 += fields[TBS_FIELD_VERSION].tlvLen;
    }
    contentLen64 += fields[TBS_FIELD_ISSUER].tlvLen;
    contentLen64 += fields[TBS_FIELD_VALIDITY].tlvLen;
    contentLen64 += fields[TBS_FIELD_SUBJECT].tlvLen;
    contentLen64 += spkiAlgTlvLen;
    contentLen64 += hashOctetStringLen;
    if (fields[TBS_FIELD_ISSUER_UID].tlv != NULL) {
        contentLen64 += fields[TBS_FIELD_ISSUER_UID].tlvLen;
    }
    if (fields[TBS_FIELD_SUBJECT_UID].tlv != NULL) {
        contentLen64 += fields[TBS_FIELD_SUBJECT_UID].tlvLen;
    }
    if (fields[TBS_FIELD_EXTENSIONS].tlv != NULL) {
        contentLen64 += fields[TBS_FIELD_EXTENSIONS].tlvLen;
    }

    /* Even with empty extensions, MTCLogEntry = 2 + 0 + 2 + contentLen <= 65535 */
    if (contentLen64 > MTC_LOG_ENTRY_MAX_SIZE - 4u) {
        BSL_SAL_FREE(hashOctetString);
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE);
        return HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE;
    }

    uint32_t contentLen = (uint32_t)contentLen64;
    uint32_t seqLenSize = DerLengthSize(contentLen);
    uint32_t totalLen = 1u + seqLenSize + contentLen;

    uint8_t *result = BSL_SAL_Malloc(totalLen);
    if (result == NULL) {
        BSL_SAL_FREE(hashOctetString);
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }

    uint32_t pos = 0;
    result[pos++] = BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE;
    pos += EncodeDerLength(&result[pos], contentLen);

#define APPEND_FIELD(f) do { \
    if ((f).tlv != NULL) { \
        (void)memcpy(&result[pos], (f).tlv, (f).tlvLen); \
        pos += (f).tlvLen; \
    } \
} while (0)

#define APPEND_BUF(p, l) do { \
    (void)memcpy(&result[pos], (p), (l)); \
    pos += (l); \
} while (0)

    APPEND_FIELD(fields[TBS_FIELD_VERSION]);
    APPEND_FIELD(fields[TBS_FIELD_ISSUER]);
    APPEND_FIELD(fields[TBS_FIELD_VALIDITY]);
    APPEND_FIELD(fields[TBS_FIELD_SUBJECT]);
    APPEND_BUF(spkiAlgTlv, spkiAlgTlvLen);
    APPEND_BUF(hashOctetString, hashOctetStringLen);
    APPEND_FIELD(fields[TBS_FIELD_ISSUER_UID]);
    APPEND_FIELD(fields[TBS_FIELD_SUBJECT_UID]);
    APPEND_FIELD(fields[TBS_FIELD_EXTENSIONS]);

#undef APPEND_FIELD
#undef APPEND_BUF

    BSL_SAL_FREE(hashOctetString);

    *entryDer = result;
    *entryDerLen = pos;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_BuildLogEntry(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
                                CRYPT_MD_AlgId hashAlg,
                                uint8_t **entryDer, uint32_t *entryDerLen)
{
    return HITLS_MTC_BuildLogEntryEx(tbsRawData, tbsRawDataLen, hashAlg, NULL, NULL,
                                     entryDer, entryDerLen);
}

int32_t HITLS_MTC_ComputeEntryHashEx(const uint8_t *entryDer, uint32_t entryDerLen,
                                     const uint8_t *ext, uint32_t extLen,
                                     CRYPT_MD_AlgId hashAlg,
                                     CRYPT_EAL_LibCtx *libCtx, const char *attrName,
                                     uint8_t *hash, uint32_t *hashLen)
{
    if (entryDer == NULL || hash == NULL || hashLen == NULL ||
        (ext == NULL && extLen > 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    int32_t extRet = HITLS_MTC_ValidateLogEntryExtensions(ext, extLen);
    if (extRet != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(extRet);
        return extRet;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(hashAlg);
    if (digestLen == 0 || digestLen > *hashLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    const uint8_t *contentsOctets = NULL;
    uint32_t contentsLen = 0;
    int32_t parseRet = HITLS_MTC_ParseDerSequence(entryDer, entryDerLen, &contentsOctets, &contentsLen);
    if (parseRet != HITLS_PKI_SUCCESS || contentsLen == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_FORMAT);
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    /* draft-09 §Log Entries: MTCLogEntry size MUST NOT exceed 65535 bytes */
    uint64_t totalEntryLen = 2u + (uint64_t)extLen + 2u + (uint64_t)contentsLen;
    if (totalEntryLen > MTC_LOG_ENTRY_MAX_SIZE) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE);
        return HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE;
    }

    CRYPT_EAL_MdCtx *mdCtx = HITLS_MTC_MdNewCtx(libCtx, hashAlg, attrName);
    if (mdCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    int32_t ret = CRYPT_EAL_MdInit(mdCtx);
    uint8_t prefix = CRYPT_MERKLE_LEAF_PREFIX;
    uint8_t extLenBuf[2];
    uint8_t entryType[2];
    BSL_Uint16ToByte((uint16_t)extLen, extLenBuf);
    BSL_Uint16ToByte(MTC_ENTRY_TYPE_TBS_CERT, entryType);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }

    ret = CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, extLenBuf, sizeof(extLenBuf));
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    if (extLen > 0) {
        ret = CRYPT_EAL_MdUpdate(mdCtx, ext, extLen);
        if (ret != CRYPT_SUCCESS) {
            goto ERR;
        }
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, entryType, sizeof(entryType));
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, contentsOctets, contentsLen);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }

    ret = CRYPT_EAL_MdFinal(mdCtx, hash, hashLen);

ERR:
    CRYPT_EAL_MdFreeCtx(mdCtx);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_ComputeEntryHash(const uint8_t *entryDer, uint32_t entryDerLen,
                                   const uint8_t *ext, uint32_t extLen,
                                   CRYPT_MD_AlgId hashAlg,
                                   uint8_t *hash, uint32_t *hashLen)
{
    return HITLS_MTC_ComputeEntryHashEx(entryDer, entryDerLen, ext, extLen,
                                        hashAlg, NULL, NULL, hash, hashLen);
}

int32_t HITLS_MTC_ComputeEntryHashDirectEx(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
                                           const uint8_t *ext, uint32_t extLen,
                                           CRYPT_MD_AlgId hashAlg,
                                           CRYPT_EAL_LibCtx *libCtx, const char *attrName,
                                           uint8_t *hash, uint32_t *hashLen)
{
    if (tbsRawData == NULL || hash == NULL || hashLen == NULL ||
        (ext == NULL && extLen > 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    int32_t extRet = HITLS_MTC_ValidateLogEntryExtensions(ext, extLen);
    if (extRet != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(extRet);
        return extRet;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(hashAlg);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN || digestLen > *hashLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    const uint8_t *seqValue = NULL;
    uint32_t seqValueLen = 0;
    int32_t parseRet = HITLS_MTC_ParseDerSequence(tbsRawData, tbsRawDataLen, &seqValue, &seqValueLen);
    if (parseRet != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(parseRet);
        return parseRet;
    }

    DerField fields[TBS_FIELD_MAX];
    if (WalkTbsFields(seqValue, seqValueLen, fields) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_FORMAT);
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    uint8_t spkiHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint32_t spkiHashOutLen = sizeof(spkiHash);
    int32_t ret = HITLS_MTC_MdOneshot(libCtx, hashAlg, attrName,
                                      fields[TBS_FIELD_SPKI].tlv,
                                      fields[TBS_FIELD_SPKI].tlvLen,
                                      spkiHash, &spkiHashOutLen);
    if (ret != CRYPT_SUCCESS || spkiHashOutLen != digestLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    const uint8_t *spkiAlgTlv = NULL;
    uint32_t spkiAlgTlvLen = 0;
    ret = ExtractSpkiAlgorithm(&fields[TBS_FIELD_SPKI], &spkiAlgTlv, &spkiAlgTlvLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    /* Enforce MTCLogEntry max size (65535 bytes) per draft-09 §Log Entries */
    uint64_t totalEntryLen = 2u + (uint64_t)extLen + 2u;
    totalEntryLen += fields[TBS_FIELD_VERSION].tlvLen;
    totalEntryLen += fields[TBS_FIELD_ISSUER].tlvLen;
    totalEntryLen += fields[TBS_FIELD_VALIDITY].tlvLen;
    totalEntryLen += fields[TBS_FIELD_SUBJECT].tlvLen;
    totalEntryLen += spkiAlgTlvLen;
    totalEntryLen += 2u + (uint64_t)digestLen; /* OCTET STRING tag + 1-byte len + digest */
    totalEntryLen += fields[TBS_FIELD_ISSUER_UID].tlvLen;
    totalEntryLen += fields[TBS_FIELD_SUBJECT_UID].tlvLen;
    totalEntryLen += fields[TBS_FIELD_EXTENSIONS].tlvLen;
    if (totalEntryLen > MTC_LOG_ENTRY_MAX_SIZE) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE);
        return HITLS_MTC_ERR_LOG_ENTRY_TOO_LARGE;
    }

    uint8_t octetHdr[2] = { BSL_ASN1_TAG_OCTETSTRING, (uint8_t)digestLen };

    CRYPT_EAL_MdCtx *mdCtx = HITLS_MTC_MdNewCtx(libCtx, hashAlg, attrName);
    if (mdCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    ret = CRYPT_EAL_MdInit(mdCtx);
    uint8_t prefix = CRYPT_MERKLE_LEAF_PREFIX;
    uint8_t extLenBuf[2];
    uint8_t entryType[2];
    BSL_Uint16ToByte((uint16_t)extLen, extLenBuf);
    BSL_Uint16ToByte(MTC_ENTRY_TYPE_TBS_CERT, entryType);
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    ret = CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1);
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    ret = CRYPT_EAL_MdUpdate(mdCtx, extLenBuf, sizeof(extLenBuf));
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    if (extLen > 0) {
        ret = CRYPT_EAL_MdUpdate(mdCtx, ext, extLen);
        if (ret != CRYPT_SUCCESS) {
            goto CLEANUP;
        }
    }

    ret = CRYPT_EAL_MdUpdate(mdCtx, entryType, sizeof(entryType));
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

#define HASH_FIELD(f) do { \
    if ((f).tlv != NULL) { \
        ret = CRYPT_EAL_MdUpdate(mdCtx, (f).tlv, (f).tlvLen); \
        if (ret != CRYPT_SUCCESS) { goto CLEANUP; } \
    } \
} while (0)

    HASH_FIELD(fields[TBS_FIELD_VERSION]);
    HASH_FIELD(fields[TBS_FIELD_ISSUER]);
    HASH_FIELD(fields[TBS_FIELD_VALIDITY]);
    HASH_FIELD(fields[TBS_FIELD_SUBJECT]);

    ret = CRYPT_EAL_MdUpdate(mdCtx, spkiAlgTlv, spkiAlgTlvLen);
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, octetHdr, sizeof(octetHdr));
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, spkiHash, digestLen);
    if (ret != CRYPT_SUCCESS) {
        goto CLEANUP;
    }

    HASH_FIELD(fields[TBS_FIELD_ISSUER_UID]);
    HASH_FIELD(fields[TBS_FIELD_SUBJECT_UID]);
    HASH_FIELD(fields[TBS_FIELD_EXTENSIONS]);

#undef HASH_FIELD

    ret = CRYPT_EAL_MdFinal(mdCtx, hash, hashLen);

CLEANUP:
    CRYPT_EAL_MdFreeCtx(mdCtx);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_ComputeEntryHashDirect(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
                                         const uint8_t *ext, uint32_t extLen,
                                         CRYPT_MD_AlgId hashAlg,
                                         uint8_t *hash, uint32_t *hashLen)
{
    return HITLS_MTC_ComputeEntryHashDirectEx(tbsRawData, tbsRawDataLen, ext, extLen,
                                              hashAlg, NULL, NULL, hash, hashLen);
}

#if defined(HITLS_BSL_PEM)

int32_t HITLS_MTC_EncodeLogEntryPem(const uint8_t *entryDer, uint32_t entryDerLen,
                                    uint8_t **pem, uint32_t *pemLen)
{
    if (entryDer == NULL || entryDerLen == 0 || pem == NULL || pemLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *pem = NULL;
    *pemLen = 0;

    const uint8_t *contents = NULL;
    uint32_t contentsLen = 0;
    int32_t parseRet = HITLS_MTC_ParseDerSequence(entryDer, entryDerLen, &contents, &contentsLen);
    if (parseRet != HITLS_PKI_SUCCESS || contentsLen == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_FORMAT);
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    BSL_PEM_Symbol sym = {
        BSL_PEM_TBS_CERT_LOG_ENTRY_BEGIN_STR,
        BSL_PEM_TBS_CERT_LOG_ENTRY_END_STR
    };
    char *pemStr = NULL;
    uint32_t outLen = 0;
    int32_t ret = BSL_PEM_EncodeAsn1ToPem((uint8_t *)(uintptr_t)entryDer, entryDerLen,
                                          &sym, &pemStr, &outLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *pem = (uint8_t *)pemStr;
    *pemLen = outLen;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_DecodeLogEntryPem(uint8_t *pem, uint32_t pemLen,
                                    uint8_t **entryDer, uint32_t *entryDerLen)
{
    if (pem == NULL || pemLen == 0 || entryDer == NULL || entryDerLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *entryDer = NULL;
    *entryDerLen = 0;

    BSL_PEM_Symbol sym = {
        BSL_PEM_TBS_CERT_LOG_ENTRY_BEGIN_STR,
        BSL_PEM_TBS_CERT_LOG_ENTRY_END_STR
    };
    char *cursor = (char *)pem;
    uint32_t cursorLen = pemLen;
    uint8_t *der = NULL;
    uint32_t derLen = 0;
    int32_t ret = BSL_PEM_DecodePemToAsn1(&cursor, &cursorLen, &sym, &der, &derLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PARSE_FAIL);
        return HITLS_MTC_ERR_PARSE_FAIL;
    }

    const uint8_t *contents = NULL;
    uint32_t contentsLen = 0;
    if (HITLS_MTC_ParseDerSequence(der, derLen, &contents, &contentsLen) != HITLS_PKI_SUCCESS ||
        contentsLen == 0) {
        BSL_SAL_FREE(der);
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_FORMAT);
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    *entryDer = der;
    *entryDerLen = derLen;
    return HITLS_PKI_SUCCESS;
}

#endif /* HITLS_BSL_PEM */

#endif /* HITLS_PKI_MTC */
