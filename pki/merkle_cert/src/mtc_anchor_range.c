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
#include <stdint.h>
#include <stdbool.h>
#include "bsl_asn1.h"
#include "bsl_der_internal.h"
#include "bsl_bytes.h"
#include "bsl_err_internal.h"
#include "bsl_list.h"
#include "bsl_sal.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_mtc.h"
#include "hitls_x509_local.h"
#include "hitls_mtc_common.h"

/* id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3, draft-ietf-tls-trust-anchor-ids §4.1) */
static const uint8_t g_trustAnchorIdOid[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03
};

bool HITLS_MTC_IsCanonicalOid(const uint8_t *id, uint32_t idLen)
{
    if (id == NULL || idLen == 0) {
        return false;
    }
    uint32_t i = 0;
    while (i < idLen) {
        if (id[i] == 0x80u) {
            return false; /* non-minimal component start */
        }
        while (i < idLen && (id[i] & 0x80u) != 0) {
            i++;
        }
        if (i >= idLen) {
            return false; /* unterminated component */
        }
        i++;
    }
    return true;
}

int32_t HITLS_MTC_ReadDerU64(const uint8_t *buf, uint32_t bufLen,
                             uint64_t *outVal, uint32_t *consumed)
{
    if (outVal == NULL) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    uint32_t header = 0;
    uint32_t valueLen = 0;
    uint32_t total = 0;
    if (!BSL_ASN1_ReadDerTlv(buf, bufLen, BSL_ASN1_TAG_INTEGER, &header, &valueLen, &total) ||
        valueLen == 0) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }
    const uint8_t *data = buf + header;
    uint32_t len = valueLen;
    if ((data[0] & 0x80u) != 0) {
        return HITLS_MTC_ERR_SERIAL_RANGE; /* negative */
    }
    if (len > 1u && data[0] == 0x00u) {
        if ((data[1] & 0x80u) == 0) {
            return HITLS_MTC_ERR_INVALID_FORMAT; /* non-minimal leading zero */
        }
        data++;
        len--;
    }
    if (len > sizeof(uint64_t)) {
        return HITLS_MTC_ERR_SERIAL_RANGE;
    }
    uint8_t padded[sizeof(uint64_t)] = {0};
    (void)memcpy(padded + (sizeof(uint64_t) - len), data, len);
    *outVal = BSL_ByteToUint64(padded);
    if (consumed != NULL) {
        *consumed = total;
    }
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_ExtractTrustAnchorIdFromName(
    const uint8_t *nameDer, uint32_t nameDerLen,
    uint8_t **idOut, uint32_t *idOutLen)
{
    if (nameDer == NULL || idOut == NULL || idOutLen == NULL) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *idOut = NULL;
    *idOutLen = 0;

    uint32_t header = 0;
    uint32_t valueLen = 0;
    uint32_t totalLen = 0;
    if (!BSL_ASN1_ReadDerTlv(nameDer, nameDerLen, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              &header, &valueLen, &totalLen) || totalLen != nameDerLen) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    const uint8_t *name = nameDer + header;
    uint32_t nameRemaining = valueLen;
    if (!BSL_ASN1_ReadDerTlv(name, nameRemaining, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET,
                              &header, &valueLen, &totalLen) || totalLen != nameRemaining) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }
    const uint8_t *attr = name + header;
    uint32_t attrRemaining = valueLen;
    if (!BSL_ASN1_ReadDerTlv(attr, attrRemaining, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              &header, &valueLen, &totalLen) || totalLen != attrRemaining) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }
    const uint8_t *attrField = attr + header;
    uint32_t attrFieldRemaining = valueLen;
    if (!BSL_ASN1_ReadDerTlv(attrField, attrFieldRemaining, BSL_ASN1_TAG_OBJECT_ID,
                              &header, &valueLen, &totalLen) || valueLen != sizeof(g_trustAnchorIdOid) ||
        memcmp(attrField + header, g_trustAnchorIdOid, valueLen) != 0) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }
    attrField += totalLen;
    attrFieldRemaining -= totalLen;
    if (!BSL_ASN1_ReadDerTlv(attrField, attrFieldRemaining, BSL_ASN1_TAG_RALATIVE_ID,
                              &header, &valueLen, &totalLen) || totalLen != attrFieldRemaining ||
        valueLen == 0 || valueLen > MTC_TA_ID_CERT_MAX_LEN ||
        !HITLS_MTC_IsCanonicalOid(attrField + header, valueLen)) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }

    *idOut = (uint8_t *)BSL_SAL_Dump(attrField + header, valueLen);
    if (*idOut == NULL) {
        return BSL_MALLOC_FAIL;
    }
    *idOutLen = valueLen;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_ExtractAuthorityIdFromTbs(
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    uint8_t **caId, uint32_t *caIdLen)
{
    if (tbsRawData == NULL || caId == NULL || caIdLen == NULL) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *caId = NULL;
    *caIdLen = 0;

    uint32_t tbsHeader = 0;
    uint32_t tbsValueLen = 0;
    uint32_t tbsTotalLen = 0;
    if (!BSL_ASN1_ReadDerTlv(tbsRawData, tbsRawDataLen, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              &tbsHeader, &tbsValueLen, &tbsTotalLen) || tbsTotalLen != tbsRawDataLen) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    const uint8_t *p = tbsRawData + tbsHeader;
    uint32_t remaining = tbsValueLen;
    uint32_t header = 0;
    uint32_t valueLen = 0;
    uint32_t totalLen = 0;

    if (remaining > 0 && p[0] == (BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED)) {
        if (!BSL_ASN1_ReadDerTlv(p, remaining, BSL_ASN1_CLASS_CTX_SPECIFIC | BSL_ASN1_TAG_CONSTRUCTED,
                                  &header, &valueLen, &totalLen)) {
            return HITLS_MTC_ERR_INVALID_FORMAT;
        }
        p += totalLen;
        remaining -= totalLen;
    }

    static const uint8_t preIssuerTags[] = {
        BSL_ASN1_TAG_INTEGER,
        BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
    };
    for (uint32_t i = 0; i < sizeof(preIssuerTags); i++) {
        if (!BSL_ASN1_ReadDerTlv(p, remaining, preIssuerTags[i], &header, &valueLen, &totalLen)) {
            return HITLS_MTC_ERR_INVALID_FORMAT;
        }
        p += totalLen;
        remaining -= totalLen;
    }

    if (!BSL_ASN1_ReadDerTlv(p, remaining, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
                              &header, &valueLen, &totalLen)) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }
    return HITLS_MTC_ExtractTrustAnchorIdFromName(p, totalLen, caId, caIdLen);
}

int32_t HITLS_MTC_ExtractCaIdFromNameList(const void *dnList, uint8_t **caId, uint32_t *caIdLen)
{
    const BslList *dn = (const BslList *)dnList;
    if (dn == NULL) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }
    uint32_t rdnCount = 0;
    uint32_t attrCount = 0;
    HITLS_X509_NameNode *attr = NULL;
    for (BslListNode *n = BSL_LIST_FirstNode(dn); n != NULL;
         n = BSL_LIST_GetNextNode(dn, n)) {
        HITLS_X509_NameNode *node = (HITLS_X509_NameNode *)BSL_LIST_GetData(n);
        if (node == NULL) {
            return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
        }
        if (node->layer == 1) {
            rdnCount++;
        } else if (node->layer == 2) {
            attrCount++;
            attr = node;
        }
    }
    if (rdnCount != 1 || attrCount != 1 || attr == NULL ||
        attr->nameType.len != sizeof(g_trustAnchorIdOid) ||
        memcmp(attr->nameType.buff, g_trustAnchorIdOid, sizeof(g_trustAnchorIdOid)) != 0 ||
        attr->nameValue.tag != BSL_ASN1_TAG_RALATIVE_ID ||
        attr->nameValue.len == 0 || attr->nameValue.len > MTC_TA_ID_CERT_MAX_LEN ||
        !HITLS_MTC_IsCanonicalOid(attr->nameValue.buff, attr->nameValue.len)) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }

    *caId = (uint8_t *)BSL_SAL_Dump(attr->nameValue.buff, attr->nameValue.len);
    if (*caId == NULL) {
        return BSL_MALLOC_FAIL;
    }
    *caIdLen = attr->nameValue.len;
    return HITLS_PKI_SUCCESS;
}

/* ── Trust-anchor-ID construction (draft-09 §CA IDs) ─────────────── */

static int32_t AppendOidComponent(uint8_t *buf, uint32_t bufCap, uint32_t *off, uint64_t v)
{
    uint8_t tmp[10];
    int n = 0;
    do {
        tmp[n++] = (uint8_t)(v & 0x7Fu);
        v >>= 7;
    } while (v > 0);
    if (*off + (uint32_t)n > bufCap) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    for (int i = n - 1; i >= 0; i--) {
        buf[(*off)++] = (uint8_t)(tmp[i] | (i != 0 ? 0x80u : 0x00u));
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t BuildTai(const uint8_t *caId, uint32_t caIdLen,
                        const uint64_t *components, uint32_t componentCount,
                        uint8_t *out, uint32_t *outLen)
{
    if (caId == NULL || caIdLen == 0 || out == NULL || outLen == NULL ||
        !HITLS_MTC_IsCanonicalOid(caId, caIdLen)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (caIdLen > *outLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    (void)memcpy(out, caId, caIdLen);
    uint32_t off = caIdLen;
    for (uint32_t i = 0; i < componentCount; i++) {
        int32_t ret = AppendOidComponent(out, *outLen, &off, components[i]);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }
    *outLen = off;
    return HITLS_PKI_SUCCESS;
}

/* log id = caID || 0 || N (N >= 1) */
int32_t HITLS_MTC_BuildLogId(const uint8_t *caId, uint32_t caIdLen, uint16_t logNum,
                             uint8_t *out, uint32_t *outLen)
{
    if (logNum == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_NUMBER_ZERO);
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    uint64_t comps[2] = { 0, (uint64_t)logNum };
    return BuildTai(caId, caIdLen, comps, 2, out, outLen);
}

/* single landmark id = caID || 1 || N || L (N >= 1) */
int32_t HITLS_MTC_BuildLandmarkId(const uint8_t *caId, uint32_t caIdLen, uint16_t logNum,
                                  uint64_t landmark, uint8_t *out, uint32_t *outLen)
{
    if (logNum == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_NUMBER_ZERO);
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    uint64_t comps[3] = { 1, (uint64_t)logNum, landmark };
    return BuildTai(caId, caIdLen, comps, 3, out, outLen);
}

/* single-log landmark group id = caID || 2 || N || L (N >= 1) */
int32_t HITLS_MTC_BuildLandmarkGroupId(const uint8_t *caId, uint32_t caIdLen, uint16_t logNum,
                                       uint64_t landmark, uint8_t *out, uint32_t *outLen)
{
    if (logNum == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_NUMBER_ZERO);
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    uint64_t comps[3] = { 2, (uint64_t)logNum, landmark };
    return BuildTai(caId, caIdLen, comps, 3, out, outLen);
}

bool HITLS_MTC_ReadOidU64(const uint8_t *buf, uint32_t bufLen, uint32_t *off, uint64_t *val)
{
    if (buf == NULL || off == NULL || val == NULL || *off >= bufLen || buf[*off] == 0x80u) {
        return false;
    }
    uint64_t v = 0;
    while (*off < bufLen) {
        uint8_t byte = buf[(*off)++];
        if (v > (UINT64_MAX >> 7)) {
            return false;
        }
        v = (v << 7) | (uint8_t)(byte & 0x7Fu);
        if ((byte & 0x80u) == 0) {
            *val = v;
            return true;
        }
    }
    return false;
}

/* Parse canonical log ID = caId || 0 || N (1 <= N <= 65535) for a given CA ID. */
int32_t HITLS_MTC_ParseLogIdForCa(const uint8_t *caId, uint32_t caIdLen,
                                  const uint8_t *logId, uint32_t logIdLen,
                                  uint16_t *logNumber)
{
    if (caId == NULL || caIdLen == 0 || caIdLen > MTC_TA_ID_CERT_MAX_LEN ||
        logId == NULL || logIdLen <= caIdLen || logIdLen > MTC_TA_ID_MAX_LEN ||
        logNumber == NULL ||
        !HITLS_MTC_IsCanonicalOid(caId, caIdLen) ||
        !HITLS_MTC_IsCanonicalOid(logId, logIdLen)) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (memcmp(logId, caId, caIdLen) != 0) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    uint32_t off = caIdLen;
    uint64_t marker = 0;
    uint64_t num = 0;
    if (!HITLS_MTC_ReadOidU64(logId, logIdLen, &off, &marker) || marker != 0 ||
        !HITLS_MTC_ReadOidU64(logId, logIdLen, &off, &num) ||
        num == 0 || num > UINT16_MAX || off != logIdLen) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *logNumber = (uint16_t)num;
    return HITLS_PKI_SUCCESS;
}

#endif /* HITLS_PKI_MTC */
