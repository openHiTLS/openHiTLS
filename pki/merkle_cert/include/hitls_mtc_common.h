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

#ifndef HITLS_MTC_COMMON_H
#define HITLS_MTC_COMMON_H

#include "hitls_build.h"
#ifdef HITLS_PKI_MTC

#include <stdint.h>
#include <stdbool.h>
#include "hitls_pki_cert.h"

#ifdef __cplusplus
extern "C" {
#endif

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
#define HITLS_MTC_PUBLIC_API __attribute__((visibility("default")))
#define HITLS_MTC_LOCAL      __attribute__((visibility("hidden")))
#else
#define HITLS_MTC_PUBLIC_API
#define HITLS_MTC_LOCAL
#endif

/* TrustAnchorID wire length cap (opaque<1..2^8-1>) and cert/CA cap (1..32 bytes). */
#define MTC_TA_ID_MAX_LEN      255u
#define MTC_TA_ID_CERT_MAX_LEN 32u

/* MTCLogEntryType values (draft-09 §Log Entries) */
#define MTC_ENTRY_TYPE_NULL     0
#define MTC_ENTRY_TYPE_TBS_CERT 1

/* Maximum serialized MTCLogEntry byte length (draft-09 §Log Entries) */
#define MTC_LOG_ENTRY_MAX_SIZE 65535u

/* Valid MTC serial number bounds: [2^48, 2^64 - 1] (draft-09 §Representing Certification Authorities) */
#define MTC_MIN_SERIAL (UINT64_C(1) << 48)
#define MTC_MAX_SERIAL UINT64_MAX

typedef struct {
    uint8_t *id;
    uint32_t idLen;
} HITLS_MTC_TrustAnchorId;

typedef enum {
    MTC_SUBTREE_NOT_FOUND = 0,
    MTC_SUBTREE_MATCH = 1,
    MTC_SUBTREE_HASH_MISMATCH = 2,
} HITLS_MTC_SubtreeMatchStatus;

/* Strict DER unsigned 64-bit INTEGER parser (minimal encoding, non-negative, <= 2^64-1).
 * Returns HITLS_PKI_SUCCESS, HITLS_MTC_ERR_INVALID_FORMAT (malformed/non-minimal DER),
 * or HITLS_MTC_ERR_SERIAL_RANGE (negative or > UINT64_MAX). */
int32_t HITLS_MTC_ReadDerU64(const uint8_t *buf, uint32_t bufLen,
    uint64_t *outVal, uint32_t *consumed);

/* Strict Base-128 relative-OID component decoder (minimal encoding, uint64 bounds). */
bool HITLS_MTC_ReadOidU64(const uint8_t *buf, uint32_t bufLen, uint32_t *off, uint64_t *val);

/* Parse one complete DER SEQUENCE (minimal DER lengths) and return its contents. */
int32_t HITLS_MTC_ParseDerSequence(const uint8_t *der, uint32_t derLen,
    const uint8_t **contents, uint32_t *contentsLen);

/* Check that TBSCertificate.signature is exact DER id-alg-mtcProof with omitted params. */
int32_t HITLS_MTC_CheckTbsSigAlgIsMtcProof(const uint8_t *tbsRawData, uint32_t tbsRawDataLen);

/* Extract the CA ID (canonical relative-OID, 1..32 bytes) from TBSCertificate.issuer.
 * Caller frees *caId with BSL_SAL_Free. */
int32_t HITLS_MTC_ExtractAuthorityIdFromTbs(
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    uint8_t **caId, uint32_t *caIdLen);

/* Extract a canonical relative-OID (1..32 bytes) from a single-RDN id-rdna-trustAnchorID
 * Name SEQUENCE contents (used for both issuer DN and CA cert subject DN). */
int32_t HITLS_MTC_ExtractTrustAnchorIdFromName(
    const uint8_t *nameDer, uint32_t nameDerLen,
    uint8_t **idOut, uint32_t *idOutLen);

/* Extract a canonical relative-OID (1..32 bytes) from a parsed X.509 Name BslList. */
int32_t HITLS_MTC_ExtractCaIdFromNameList(const void *dnList, uint8_t **caId, uint32_t *caIdLen);

/* Canonical relative-OID check: every component terminates in-buffer; no 0x80 start. */
bool HITLS_MTC_IsCanonicalOid(const uint8_t *id, uint32_t idLen);

/* Validate MTCLogEntryExtension list: exact framing, strictly ascending unique extension_type. */
int32_t HITLS_MTC_ValidateLogEntryExtensions(const uint8_t *ext, uint32_t extLen);

/* Trust-anchor ID construction & parsing (draft-09 §CA IDs) */
int32_t HITLS_MTC_BuildLogId(const uint8_t *caId, uint32_t caIdLen, uint16_t logNum,
    uint8_t *out, uint32_t *outLen);
int32_t HITLS_MTC_BuildLandmarkId(const uint8_t *caId, uint32_t caIdLen, uint16_t logNum,
    uint64_t landmark, uint8_t *out, uint32_t *outLen);
int32_t HITLS_MTC_BuildLandmarkGroupId(const uint8_t *caId, uint32_t caIdLen, uint16_t logNum,
    uint64_t landmark, uint8_t *out, uint32_t *outLen);
int32_t HITLS_MTC_ParseLogIdForCa(const uint8_t *caId, uint32_t caIdLen,
    const uint8_t *logId, uint32_t logIdLen, uint16_t *logNumber);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_PKI_MTC */
#endif /* HITLS_MTC_COMMON_H */
