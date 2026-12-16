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
#ifdef HITLS_TLS_MTC

#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "bsl_sal.h"
#include "bsl_bytes.h"
#include "bsl_asn1.h"
#include "bsl_der_internal.h"
#include "bsl_err_internal.h"
#ifdef HITLS_BSL_PEM
#include "bsl_pem_internal.h"
#endif
#include "hitls_error.h"
#include "hitls_pki_errno.h"
#include "cert_method.h"
#include "cert.h"
#include "cert_mtc_props.h"

/* CertificatePropertyType values (draft-ietf-tls-trust-anchor-ids) */
#define TLS_MTC_PROP_TRUST_ANCHOR_ID     0u
#define TLS_MTC_PROP_TRUST_ANCHOR_GROUPS 1u

/* id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3) */
static const uint8_t g_trustAnchorIdOid[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03
};

typedef struct {
    const uint8_t *data;
    uint32_t len;
} MtcEncodedComponent;

static bool MtcNextComponent(const uint8_t *buf, uint32_t bufLen, uint32_t *off,
    MtcEncodedComponent *component)
{
    if (*off >= bufLen || buf[*off] == 0x80u) {
        return false;
    }
    uint32_t start = *off;
    while (*off < bufLen) {
        uint8_t byte = buf[(*off)++];
        if ((byte & 0x80u) == 0) {
            component->data = buf + start;
            component->len = *off - start;
            return true;
        }
    }
    return false;
}

static int MtcCompareComponents(const MtcEncodedComponent *left, const MtcEncodedComponent *right)
{
    if (left->len != right->len) {
        return (left->len < right->len) ? -1 : 1;
    }
    return memcmp(left->data, right->data, left->len);
}

static bool MtcReadOidComponentU64(const uint8_t *id, uint32_t idLen, uint32_t *off, uint64_t *value)
{
    if (*off >= idLen || id[*off] == 0x80u) {
        return false;
    }
    uint64_t v = 0;
    while (*off < idLen) {
        uint8_t byte = id[(*off)++];
        if (v > (UINT64_MAX >> 7)) {
            return false;
        }
        v = (v << 7) | (byte & 0x7Fu);
        if ((byte & 0x80u) == 0) {
            *value = v;
            return true;
        }
    }
    return false;
}

HITLS_MTC_LOCAL bool TLS_MtcIsCanonicalOid(const uint8_t *id, uint32_t idLen)
{
    if (id == NULL || idLen == 0) {
        return false;
    }
    uint32_t off = 0;
    while (off < idLen) {
        MtcEncodedComponent comp;
        if (!MtcNextComponent(id, idLen, &off, &comp)) {
            return false;
        }
    }
    return true;
}

HITLS_MTC_LOCAL int32_t TLS_MtcValidateTrustAnchorIdList(const uint8_t *ids, uint32_t idsLen,
    bool checkCanonicalOid)
{
    if (idsLen > TLS_MTC_TA_LIST_MAX_LEN) {
        return HITLS_INVALID_INPUT;
    }
    if (idsLen == 0) {
        return HITLS_SUCCESS;
    }
    if (ids == NULL) {
        return HITLS_NULL_INPUT;
    }
    uint32_t off = 0;
    while (off < idsLen) {
        uint8_t idLen = ids[off++];
        if (idLen == 0 || idLen > TLS_MTC_TA_ID_MAX_LEN || idLen > idsLen - off) {
            return HITLS_INVALID_INPUT;
        }
        if (checkCanonicalOid && !TLS_MtcIsCanonicalOid(ids + off, idLen)) {
            return HITLS_INVALID_INPUT;
        }
        off += idLen;
    }
    return HITLS_SUCCESS;
}

HITLS_MTC_LOCAL int32_t TLS_MtcValidateTrustAnchorPattern(const uint8_t *data, uint32_t dataLen)
{
    if (data == NULL || dataLen == 0 || dataLen > TLS_MTC_TA_PATTERN_MAX_LEN) {
        return HITLS_MTC_ERR_PROPS_RANGE;
    }
    uint32_t off = 0;
    while (off < dataLen) {
        MtcEncodedComponent minComp;
        MtcEncodedComponent maxComp;
        if (!MtcNextComponent(data, dataLen, &off, &minComp) || off >= dataLen) {
            return HITLS_MTC_ERR_PROPS_RANGE;
        }
        if (data[off] == 0x80u) {
            off++;
            continue;
        }
        if (!MtcNextComponent(data, dataLen, &off, &maxComp) ||
            MtcCompareComponents(&minComp, &maxComp) > 0) {
            return HITLS_MTC_ERR_PROPS_RANGE;
        }
    }
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_LOCAL bool TLS_MtcTrustAnchorPatternContains(const TLS_MtcTrustAnchorPattern *pattern,
    const uint8_t *id, uint32_t idLen)
{
    if (pattern == NULL || pattern->data == NULL || pattern->dataLen == 0 ||
        pattern->dataLen > TLS_MTC_TA_PATTERN_MAX_LEN ||
        id == NULL || idLen == 0 || idLen > TLS_MTC_TA_ID_MAX_LEN) {
        return false;
    }
    uint32_t patternOff = 0;
    uint32_t idOff = 0;
    while (idOff < idLen) {
        MtcEncodedComponent value;
        MtcEncodedComponent minComp;
        MtcEncodedComponent maxComp;
        if (!MtcNextComponent(id, idLen, &idOff, &value) ||
            !MtcNextComponent(pattern->data, pattern->dataLen, &patternOff, &minComp) ||
            MtcCompareComponents(&value, &minComp) < 0) {
            return false;
        }
        if (patternOff >= pattern->dataLen) {
            return false;
        }
        if (pattern->data[patternOff] == 0x80u) {
            patternOff++;
            continue;
        }
        if (!MtcNextComponent(pattern->data, pattern->dataLen, &patternOff, &maxComp) ||
            MtcCompareComponents(&value, &maxComp) > 0) {
            return false;
        }
    }
    return patternOff == pattern->dataLen;
}

HITLS_MTC_LOCAL void TLS_MtcFreePatterns(TLS_MtcTrustAnchorPattern *patterns, uint32_t count)
{
    if (patterns == NULL) {
        return;
    }
    for (uint32_t i = 0; i < count; i++) {
        BSL_SAL_FREE(patterns[i].data);
    }
    BSL_SAL_FREE(patterns);
}

HITLS_MTC_LOCAL int32_t TLS_MtcDupPatterns(const TLS_MtcTrustAnchorPattern *patterns, uint32_t count,
    TLS_MtcTrustAnchorPattern **out)
{
    if (out == NULL || (patterns == NULL && count > 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *out = NULL;
    if (count == 0) {
        return HITLS_PKI_SUCCESS;
    }
    TLS_MtcTrustAnchorPattern *copy = (TLS_MtcTrustAnchorPattern *)BSL_SAL_Calloc(
        count, sizeof(TLS_MtcTrustAnchorPattern));
    if (copy == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }
    for (uint32_t i = 0; i < count; i++) {
        int32_t ret = TLS_MtcValidateTrustAnchorPattern(patterns[i].data, patterns[i].dataLen);
        if (ret != HITLS_PKI_SUCCESS) {
            TLS_MtcFreePatterns(copy, count);
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        copy[i].data = (uint8_t *)BSL_SAL_Dump(patterns[i].data, patterns[i].dataLen);
        if (copy[i].data == NULL) {
            TLS_MtcFreePatterns(copy, count);
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            return HITLS_MEMALLOC_FAIL;
        }
        copy[i].dataLen = patterns[i].dataLen;
    }
    *out = copy;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_LOCAL void TLS_MtcCertPropertiesClear(TLS_MtcCertProperties *props)
{
    if (props == NULL) {
        return;
    }
    BSL_SAL_FREE(props->anchorId);
    TLS_MtcFreePatterns(props->patterns, props->patternCount);
    (void)memset(props, 0, sizeof(*props));
}

static int32_t PropsParseAnchorId(const uint8_t *data, uint32_t dataLen, TLS_MtcCertProperties *props)
{
    if (dataLen == 0 || dataLen > TLS_MTC_TA_ID_MAX_LEN || !TLS_MtcIsCanonicalOid(data, dataLen)) {
        return HITLS_MTC_ERR_PROPS_OID;
    }
    props->anchorId = (uint8_t *)BSL_SAL_Dump(data, dataLen);
    if (props->anchorId == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    props->anchorIdLen = dataLen;
    return HITLS_PKI_SUCCESS;
}

static int32_t PropsCountPatterns(const uint8_t *data, uint32_t dataLen, uint32_t *count)
{
    if (dataLen < sizeof(uint16_t)) {
        return HITLS_MTC_ERR_PROPS_LEN;
    }
    uint32_t listLen = BSL_ByteToUint16(data);
    if (listLen == 0 || listLen != dataLen - sizeof(uint16_t)) {
        return HITLS_MTC_ERR_PROPS_LEN;
    }
    uint32_t off = sizeof(uint16_t);
    uint32_t n = 0;
    while (off < dataLen) {
        uint32_t patternLen = data[off++];
        if (patternLen > dataLen - off) {
            return HITLS_MTC_ERR_PROPS_LEN;
        }
        off += patternLen;
        n++;
    }
    *count = n;
    return HITLS_PKI_SUCCESS;
}

static int32_t PropsParsePatterns(const uint8_t *data, uint32_t dataLen, TLS_MtcCertProperties *props)
{
    int32_t ret = PropsCountPatterns(data, dataLen, &props->patternCount);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    props->patterns = (TLS_MtcTrustAnchorPattern *)BSL_SAL_Calloc(
        props->patternCount, sizeof(TLS_MtcTrustAnchorPattern));
    if (props->patterns == NULL) {
        props->patternCount = 0;
        return HITLS_MEMALLOC_FAIL;
    }
    uint32_t off = sizeof(uint16_t);
    for (uint32_t i = 0; i < props->patternCount; i++) {
        uint32_t patternLen = data[off++];
        ret = TLS_MtcValidateTrustAnchorPattern(data + off, patternLen);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        props->patterns[i].data = (uint8_t *)BSL_SAL_Dump(data + off, patternLen);
        if (props->patterns[i].data == NULL) {
            return HITLS_MEMALLOC_FAIL;
        }
        props->patterns[i].dataLen = patternLen;
        off += patternLen;
    }
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_LOCAL int32_t TLS_MtcParseCertProperties(const uint8_t *blob, uint32_t blobLen,
    TLS_MtcCertProperties *props)
{
    if (props == NULL || blob == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (blobLen < sizeof(uint16_t)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_LEN);
        return HITLS_MTC_ERR_PROPS_LEN;
    }
    uint32_t totalLen = BSL_ByteToUint16(blob);
    if (totalLen != blobLen - sizeof(uint16_t)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_LEN);
        return HITLS_MTC_ERR_PROPS_LEN;
    }

    TLS_MtcCertProperties tmp = {0};
    uint32_t off = sizeof(uint16_t);
    uint16_t lastType = 0;
    bool first = true;
    int32_t ret = HITLS_PKI_SUCCESS;
    while (off < blobLen) {
        if (blobLen - off < 2u * sizeof(uint16_t)) {
            ret = HITLS_MTC_ERR_PROPS_LEN;
            break;
        }
        uint16_t type = BSL_ByteToUint16(&blob[off]);
        uint16_t dataLen = BSL_ByteToUint16(&blob[off + sizeof(uint16_t)]);
        off += 2u * sizeof(uint16_t);
        if (dataLen > blobLen - off) {
            ret = HITLS_MTC_ERR_PROPS_LEN;
            break;
        }
        if (!first && type <= lastType) {
            ret = HITLS_MTC_ERR_PROPS_TYPE;
            break;
        }
        first = false;
        lastType = type;

        const uint8_t *data = &blob[off];
        switch (type) {
            case TLS_MTC_PROP_TRUST_ANCHOR_ID:
                ret = PropsParseAnchorId(data, dataLen, &tmp);
                break;
            case TLS_MTC_PROP_TRUST_ANCHOR_GROUPS:
                ret = PropsParsePatterns(data, dataLen, &tmp);
                break;
            default:
                ret = HITLS_PKI_SUCCESS;
                break;
        }
        if (ret != HITLS_PKI_SUCCESS) {
            break;
        }
        off += dataLen;
    }

    if (ret != HITLS_PKI_SUCCESS) {
        TLS_MtcCertPropertiesClear(&tmp);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *props = tmp;
    return HITLS_PKI_SUCCESS;
}

#ifdef HITLS_BSL_PEM
static const char g_propsPemBegin[] = "-----BEGIN CERTIFICATE PROPERTIES-----";
static const char g_propsPemEnd[] = "-----END CERTIFICATE PROPERTIES-----";

static const uint8_t *PropsMemFind(const uint8_t *hay, uint32_t hayLen,
    const char *needle, uint32_t needleLen)
{
    if (needleLen == 0 || hayLen < needleLen) {
        return NULL;
    }
    for (uint32_t i = 0; i + needleLen <= hayLen; i++) {
        if (memcmp(hay + i, needle, needleLen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

HITLS_MTC_LOCAL int32_t TLS_MtcExtractCertPropertiesPem(const uint8_t *pem, uint32_t pemLen,
    uint8_t **props, uint32_t *propsLen)
{
    if (pem == NULL || props == NULL || propsLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    *props = NULL;
    *propsLen = 0;

    const uint32_t beginLen = (uint32_t)strlen(g_propsPemBegin);
    const uint8_t *found = PropsMemFind(pem, pemLen, g_propsPemBegin, beginLen);
    if (found == NULL) {
        return HITLS_MTC_ERR_PROPS_ABSENT;
    }

    const uint8_t *first = pem;
    uint32_t firstLen = pemLen;
    while (firstLen > 0 && (*first == ' ' || *first == '\t' || *first == '\r' || *first == '\n')) {
        first++;
        firstLen--;
    }
    if (first != found) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_FORMAT);
        return HITLS_MTC_ERR_PROPS_FORMAT;
    }

    uint32_t foundOff = (uint32_t)(found - pem);
    uint32_t afterFound = pemLen - foundOff - beginLen;
    if (PropsMemFind(found + beginLen, afterFound, g_propsPemBegin, beginLen) != NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_FORMAT);
        return HITLS_MTC_ERR_PROPS_FORMAT;
    }

    uint32_t sliceLen = pemLen - foundOff;
    char *pemCopy = (char *)BSL_SAL_Malloc(sliceLen + 1u);
    if (pemCopy == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return HITLS_MEMALLOC_FAIL;
    }
    (void)memcpy(pemCopy, found, sliceLen);
    pemCopy[sliceLen] = '\0';

    BSL_PEM_Symbol sym = {g_propsPemBegin, g_propsPemEnd};
    char *cursor = pemCopy;
    uint32_t cursorLen = sliceLen;
    int32_t ret = BSL_PEM_DecodePemToAsn1(&cursor, &cursorLen, &sym, props, propsLen);
    BSL_SAL_FREE(pemCopy);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_FORMAT);
        return HITLS_MTC_ERR_PROPS_FORMAT;
    }
    return HITLS_PKI_SUCCESS;
}
#endif /* HITLS_BSL_PEM */

static int32_t ExtractTrustAnchorIdFromIssuerDnDer(const uint8_t *nameDer, uint32_t nameDerLen,
    uint8_t **idOut, uint32_t *idOutLen)
{
    uint32_t header = 0;
    uint32_t valueLen = 0;
    uint32_t totalLen = 0;
    if (!BSL_ASN1_ReadDerTlv(nameDer, nameDerLen, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
            &header, &valueLen, &totalLen) || totalLen != nameDerLen) {
        return HITLS_MTC_ERR_INVALID_FORMAT;
    }

    const uint8_t *name = nameDer + header;
    uint32_t nameRem = valueLen;
    if (!BSL_ASN1_ReadDerTlv(name, nameRem, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SET,
            &header, &valueLen, &totalLen) || totalLen != nameRem) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }

    const uint8_t *attr = name + header;
    uint32_t attrRem = valueLen;
    if (!BSL_ASN1_ReadDerTlv(attr, attrRem, BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE,
            &header, &valueLen, &totalLen) || totalLen != attrRem) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }

    const uint8_t *field = attr + header;
    uint32_t fieldRem = valueLen;
    if (!BSL_ASN1_ReadDerTlv(field, fieldRem, BSL_ASN1_TAG_OBJECT_ID,
            &header, &valueLen, &totalLen) || valueLen != sizeof(g_trustAnchorIdOid) ||
        memcmp(field + header, g_trustAnchorIdOid, valueLen) != 0) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }
    field += totalLen;
    fieldRem -= totalLen;
    if (!BSL_ASN1_ReadDerTlv(field, fieldRem, BSL_ASN1_TAG_RALATIVE_ID,
            &header, &valueLen, &totalLen) || totalLen != fieldRem ||
        valueLen == 0 || valueLen > TLS_MTC_TA_ID_MAX_LEN ||
        !TLS_MtcIsCanonicalOid(field + header, valueLen)) {
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }

    *idOut = (uint8_t *)BSL_SAL_Dump(field + header, valueLen);
    if (*idOut == NULL) {
        return HITLS_MEMALLOC_FAIL;
    }
    *idOutLen = valueLen;
    return HITLS_PKI_SUCCESS;
}

static int32_t ParseMtcSerialLogNumber(const uint8_t *data, uint32_t len, uint16_t *logNumber)
{
    /* CERT_CTRL_GET_SERIALNUM returns unsigned big-endian magnitude bytes from openHiTLS
     * (BSL_ASN1_DecodeInteger strips the DER sign-padding 0x00 and rejects negative/non-minimal
     * integers). Also tolerate a single canonical DER sign-padding 0x00 from external adapters,
     * while rejecting redundant leading 0x00, values > 64 bits, and log_number == 0. */
    if (data == NULL || len == 0) {
        return HITLS_MTC_ERR_SERIAL_RANGE;
    }
    const uint8_t *p = data;
    uint32_t n = len;
    if (n > 1u && p[0] == 0x00u) {
        if ((p[1] & 0x80u) == 0) {
            return HITLS_MTC_ERR_INVALID_FORMAT;
        }
        p++;
        n--;
    }
    if (n > sizeof(uint64_t)) {
        return HITLS_MTC_ERR_SERIAL_RANGE;
    }
    uint8_t serialBytes[sizeof(uint64_t)] = {0};
    (void)memcpy(serialBytes + (sizeof(uint64_t) - n), p, n);
    uint16_t logNum = BSL_ByteToUint16(serialBytes);
    if (logNum == 0) {
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    *logNumber = logNum;
    return HITLS_PKI_SUCCESS;
}

HITLS_MTC_LOCAL int32_t TLS_MtcExtractCertIdentity(HITLS_Config *config, HITLS_CERT_X509 *cert,
    uint8_t **caId, uint32_t *caIdLen, uint16_t *logNumber)
{
    if (config == NULL || cert == NULL || caId == NULL || caIdLen == NULL || logNumber == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_NULL_INPUT);
        return HITLS_NULL_INPUT;
    }
    *caId = NULL;
    *caIdLen = 0;
    *logNumber = 0;

    uint16_t parsedLogNum = 0;
    BSL_Buffer serialBuf = {0};
    int32_t ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_SERIALNUM, NULL, (void *)&serialBuf);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    ret = ParseMtcSerialLogNumber(serialBuf.data, serialBuf.dataLen, &parsedLogNum);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    BSL_Buffer issuerDn = {0};
    ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_ENCODE_ISSUER_DN, NULL, (void *)&issuerDn);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_FREE(issuerDn.data);
        return ret;
    }
    ret = ExtractTrustAnchorIdFromIssuerDnDer(issuerDn.data, issuerDn.dataLen, caId, caIdLen);
    BSL_SAL_FREE(issuerDn.data);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *logNumber = parsedLogNum;
    return HITLS_SUCCESS;
}

/* Check if a landmark group pattern is rooted under caId and covers single-landmark (1) or
 * single-log landmark-group (2) markers; if so, its log_number component must strictly pin
 * certLogNumber (no unbounded or multi-log range, C10). */
static bool LandmarkPatternMatchesCertLog(const TLS_MtcTrustAnchorPattern *pattern,
    const uint8_t *caId, uint32_t caIdLen, uint16_t certLogNumber)
{
    uint32_t caOff = 0;
    uint32_t patOff = 0;
    while (caOff < caIdLen) {
        MtcEncodedComponent caComp;
        MtcEncodedComponent minComp;
        MtcEncodedComponent maxComp;
        if (!MtcNextComponent(caId, caIdLen, &caOff, &caComp) ||
            !MtcNextComponent(pattern->data, pattern->dataLen, &patOff, &minComp)) {
            return true; /* Not rooted under this caId (e.g. external root-program group) */
        }
        if (patOff >= pattern->dataLen) {
            return false;
        }
        if (MtcCompareComponents(&caComp, &minComp) < 0) {
            return true; /* Disjoint: caComp < minComp */
        }
        if (pattern->data[patOff] == 0x80u) {
            patOff++;
            continue; /* Unbounded [minComp, +inf) with caComp >= minComp overlaps caComp */
        }
        if (!MtcNextComponent(pattern->data, pattern->dataLen, &patOff, &maxComp)) {
            return false;
        }
        if (MtcCompareComponents(&caComp, &maxComp) > 0) {
            return true; /* Disjoint: caComp > maxComp */
        }
    }
    if (patOff >= pattern->dataLen) {
        /* Pattern matches bare caId only, which is invalid for a landmark certificate */
        return false;
    }
    /* Read marker [min, max] (or [min, +inf)) */
    MtcEncodedComponent markerMin;
    MtcEncodedComponent markerMax;
    if (!MtcNextComponent(pattern->data, pattern->dataLen, &patOff, &markerMin) ||
        patOff >= pattern->dataLen) {
        return false;
    }
    uint32_t tmpOff = 0;
    uint64_t markerMinVal = 0;
    if (!MtcReadOidComponentU64(markerMin.data, markerMin.len, &tmpOff, &markerMinVal) ||
        markerMinVal > 2u) {
        /* Canonical component > 2 cannot match single-landmark (1) or single-log group (2). */
        return true;
    }
    if (pattern->data[patOff] == 0x80u) {
        patOff++;
    } else {
        if (!MtcNextComponent(pattern->data, pattern->dataLen, &patOff, &markerMax)) {
            return false;
        }
        uint64_t markerMaxVal = 0;
        tmpOff = 0;
        if (MtcReadOidComponentU64(markerMax.data, markerMax.len, &tmpOff, &markerMaxVal) &&
            markerMaxVal == 0u) {
            /* Marker [0, 0] does not overlap 1 or 2. */
            return true;
        }
    }
    /* Marker range overlaps 1 (single-landmark) and/or 2 (single-log landmark-group):
     * log_number must be strictly pinned to [certLogNumber, certLogNumber]. */
    if (patOff >= pattern->dataLen) {
        return false;
    }
    MtcEncodedComponent logMin;
    MtcEncodedComponent logMax;
    if (!MtcNextComponent(pattern->data, pattern->dataLen, &patOff, &logMin) ||
        patOff >= pattern->dataLen || pattern->data[patOff] == 0x80u) {
        return false;
    }
    if (!MtcNextComponent(pattern->data, pattern->dataLen, &patOff, &logMax)) {
        return false;
    }
    uint64_t logMinVal = 0;
    uint64_t logMaxVal = 0;
    tmpOff = 0;
    if (!MtcReadOidComponentU64(logMin.data, logMin.len, &tmpOff, &logMinVal)) {
        return false;
    }
    tmpOff = 0;
    if (!MtcReadOidComponentU64(logMax.data, logMax.len, &tmpOff, &logMaxVal)) {
        return false;
    }
    return logMinVal == (uint64_t)certLogNumber && logMaxVal == (uint64_t)certLogNumber;
}

HITLS_MTC_LOCAL int32_t TLS_MtcValidateCertPropertiesForCert(HITLS_MtcCertMode mode,
    const uint8_t *caId, uint32_t caIdLen, uint16_t certLogNumber,
    const TLS_MtcCertProperties *props)
{
    if (caId == NULL || caIdLen == 0 || props == NULL ||
        (props->patternCount > 0 && props->patterns == NULL)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (certLogNumber == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LOG_NUMBER_ZERO);
        return HITLS_MTC_ERR_LOG_NUMBER_ZERO;
    }
    if (props->anchorId == NULL || props->anchorIdLen == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_ID_MISMATCH);
        return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
    }
    if (props->anchorIdLen > TLS_MTC_TA_ID_MAX_LEN ||
        !TLS_MtcIsCanonicalOid(props->anchorId, props->anchorIdLen)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_OID);
        return HITLS_MTC_ERR_PROPS_OID;
    }

    for (uint32_t i = 0; i < props->patternCount; i++) {
        int32_t ret = TLS_MtcValidateTrustAnchorPattern(props->patterns[i].data,
            props->patterns[i].dataLen);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }

    if (mode == HITLS_MTC_CERT_MODE_STANDALONE) {
        if (props->anchorIdLen != caIdLen || memcmp(props->anchorId, caId, caIdLen) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_ID_MISMATCH);
            return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
        }
        return HITLS_SUCCESS;
    }

    if (mode == HITLS_MTC_CERT_MODE_LANDMARK) {
        if (props->anchorIdLen <= caIdLen || memcmp(props->anchorId, caId, caIdLen) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_ID_MISMATCH);
            return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
        }
        uint32_t off = caIdLen;
        uint64_t marker = 0;
        uint64_t propLogNum = 0;
        uint64_t landmark = 0;
        if (!MtcReadOidComponentU64(props->anchorId, props->anchorIdLen, &off, &marker) ||
            !MtcReadOidComponentU64(props->anchorId, props->anchorIdLen, &off, &propLogNum) ||
            !MtcReadOidComponentU64(props->anchorId, props->anchorIdLen, &off, &landmark) ||
            off != props->anchorIdLen || marker != 1u ||
            propLogNum != (uint64_t)certLogNumber || landmark == 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_ID_MISMATCH);
            return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
        }
        for (uint32_t i = 0; i < props->patternCount; i++) {
            if (!LandmarkPatternMatchesCertLog(&props->patterns[i], caId, caIdLen, certLogNumber)) {
                BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROPS_ID_MISMATCH);
                return HITLS_MTC_ERR_PROPS_ID_MISMATCH;
            }
        }
        return HITLS_SUCCESS;
    }

    BSL_ERR_PUSH_ERROR(HITLS_INVALID_INPUT);
    return HITLS_INVALID_INPUT;
}

HITLS_MTC_LOCAL bool TLS_MtcGetLandmarkCaId(const uint8_t *anchor, uint32_t anchorLen,
    const uint8_t **caId, uint32_t *caIdLen)
{
    if (anchor == NULL || anchorLen == 0 || caId == NULL || caIdLen == NULL) {
        return false;
    }
    uint32_t thirdLast = 0;
    uint32_t secondLast = 0;
    uint32_t last = 0;
    uint32_t componentCount = 0;
    uint32_t off = 0;
    while (off < anchorLen) {
        uint32_t start = off;
        MtcEncodedComponent comp;
        if (!MtcNextComponent(anchor, anchorLen, &off, &comp)) {
            return false;
        }
        thirdLast = secondLast;
        secondLast = last;
        last = start;
        componentCount++;
    }
    if (componentCount < 4u || secondLast != thirdLast + 1u || anchor[thirdLast] != 1u) {
        return false;
    }
    *caId = anchor;
    *caIdLen = thirdLast;
    return true;
}

#endif /* HITLS_TLS_MTC */
