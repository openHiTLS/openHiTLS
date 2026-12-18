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

#ifndef CERT_MTC_PROPS_H
#define CERT_MTC_PROPS_H

#include "hitls_build.h"
#ifdef HITLS_TLS_MTC

#include <stdint.h>
#include <stdbool.h>
#include "hitls_cert_type.h"
#include "tls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
#define HITLS_MTC_LOCAL __attribute__((visibility("hidden")))
#else
#define HITLS_MTC_LOCAL
#endif

#define TLS_MTC_TA_ID_MAX_LEN 32u
#define TLS_MTC_TA_PATTERN_MAX_LEN 255u
#define TLS_MTC_TA_LIST_MAX_LEN (UINT16_MAX - 4u - sizeof(uint16_t))

#define TLS_MTC_SLOT_BIT_STANDALONE (1u << 0)
#define TLS_MTC_SLOT_BIT_LANDMARK   (1u << 1)

typedef struct {
    uint8_t *data;
    uint32_t dataLen;
} TLS_MtcTrustAnchorPattern;

typedef struct {
    uint8_t *anchorId;
    uint32_t anchorIdLen;
    TLS_MtcTrustAnchorPattern *patterns;
    uint32_t patternCount;
} TLS_MtcCertProperties;

HITLS_MTC_LOCAL bool TLS_MtcIsCanonicalOid(const uint8_t *id, uint32_t idLen);

HITLS_MTC_LOCAL int32_t TLS_MtcValidateTrustAnchorIdList(const uint8_t *ids, uint32_t idsLen,
    bool checkCanonicalOid);

HITLS_MTC_LOCAL int32_t TLS_MtcValidateTrustAnchorPattern(const uint8_t *data, uint32_t dataLen);

HITLS_MTC_LOCAL bool TLS_MtcTrustAnchorPatternContains(const TLS_MtcTrustAnchorPattern *pattern,
    const uint8_t *id, uint32_t idLen);

HITLS_MTC_LOCAL int32_t TLS_MtcDupPatterns(const TLS_MtcTrustAnchorPattern *patterns, uint32_t count,
    TLS_MtcTrustAnchorPattern **out);

HITLS_MTC_LOCAL void TLS_MtcFreePatterns(TLS_MtcTrustAnchorPattern *patterns, uint32_t count);

/**
 * @brief   Release all allocations owned by a TLS_MtcCertProperties struct and zero it.
 *
 * @param   props [IN/OUT] Properties struct to clear (NULL is a no-op).
 */
HITLS_MTC_LOCAL void TLS_MtcCertPropertiesClear(TLS_MtcCertProperties *props);

/**
 * @brief   Parse a wire-encoded CertificatePropertyList blob into props.
 *
 * @attention Output contract (C22): @p props MUST be empty (zero-initialized or cleared with
 *            TLS_MtcCertPropertiesClear) before each call. Callers reusing an existing struct
 *            MUST call TLS_MtcCertPropertiesClear(props) prior to calling this function so
 *            previous allocations are not leaked. Parsing builds into a temporary struct, frees
 *            all temporary allocations without modifying @p *props on failure, and commits to
 *            @p *props only on success. (If direct overwrite semantics are ever added in the
 *            future, old allocations must be freed only upon successful commit while preserving
 *            @p *props on failure.)
 *
 * @param   blob    [IN]  Wire-encoded CertificatePropertyList bytes.
 * @param   blobLen [IN]  Byte length of @p blob.
 * @param   props   [OUT] Empty output struct populated on HITLS_PKI_SUCCESS.
 *
 * @return  HITLS_PKI_SUCCESS on success, or an error code on failure.
 */
HITLS_MTC_LOCAL int32_t TLS_MtcParseCertProperties(const uint8_t *blob, uint32_t blobLen,
    TLS_MtcCertProperties *props);

#ifdef HITLS_BSL_PEM
HITLS_MTC_LOCAL int32_t TLS_MtcExtractCertPropertiesPem(const uint8_t *pem, uint32_t pemLen,
    uint8_t **props, uint32_t *propsLen);
#endif

HITLS_MTC_LOCAL int32_t TLS_MtcExtractCertIdentity(HITLS_Config *config, HITLS_CERT_X509 *cert,
    uint8_t **caId, uint32_t *caIdLen, uint16_t *logNumber);

HITLS_MTC_LOCAL int32_t TLS_MtcValidateCertPropertiesForCert(HITLS_MtcCertMode mode,
    const uint8_t *caId, uint32_t caIdLen, uint16_t certLogNumber,
    const TLS_MtcCertProperties *props);

HITLS_MTC_LOCAL bool TLS_MtcGetLandmarkCaId(const uint8_t *anchor, uint32_t anchorLen,
    const uint8_t **caId, uint32_t *caIdLen);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_TLS_MTC */
#endif /* CERT_MTC_PROPS_H */
