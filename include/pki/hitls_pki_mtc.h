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
 * @file hitls_pki_mtc.h
 * @brief Public PKI API for Merkle Tree Certificate (MTC) trust configuration.
 *
 * Implements relying party trust configuration for draft-ietf-plants-merkle-tree-certs-09.
 * MTC certificates are standard X.509 certificates with
 * signatureAlgorithm = id-alg-mtcProof (1.3.6.1.5.5.7.6.67).
 */

#ifndef HITLS_PKI_MTC_H
#define HITLS_PKI_MTC_H

#if defined(__has_include)
#if __has_include("hitls_feature_config.h")
#include "hitls_feature_config.h"
#elif __has_include("../bsl/hitls_feature_config.h")
#include "../bsl/hitls_feature_config.h"
#endif
#endif

#ifdef HITLS_PKI_MTC

#include <stdint.h>
#include <stdbool.h>
#include "bsl_types.h"
#include "crypt_algid.h"
#include "crypt_eal_pkey.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_x509.h"
#include "hitls_pki_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef HITLS_MTC_TRUST_STORE_TYPEDEF
#define HITLS_MTC_TRUST_STORE_TYPEDEF
/**
 * @brief Opaque trust store for Merkle Tree Certificate (MTC) verification.
 */
typedef struct HitlsMtcTrustStore HITLS_MTC_TrustStore;
#endif

/**
 * @brief Create a new empty MTC trust store.
 *
 * Default cosigner policy: minCosignerCount = 1, allowWithoutCaCosigner = false.
 *
 * @return Newly allocated trust store, or NULL on allocation failure.
 */
HITLS_MTC_TrustStore *HITLS_MTC_TrustStoreNew(void);

/**
 * @brief Deep-copy an existing MTC trust store.
 *
 * @param store [IN] Source MTC trust store.
 * @return Deep copy of the trust store, or NULL on invalid input / allocation failure.
 */
HITLS_MTC_TrustStore *HITLS_MTC_TrustStoreDup(const HITLS_MTC_TrustStore *store);

/**
 * @brief Free an MTC trust store (NULL-safe).
 *
 * @param store [IN] MTC trust store to free.
 */
void HITLS_MTC_TrustStoreFree(HITLS_MTC_TrustStore *store);

/**
 * @brief Register a trusted MTC CA from a parsed MTC CA X.509 certificate
 *        (draft-09 §Representing Certification Authorities, RFC 9925 compatible).
 *
 * Idempotent if an identical CA entry is already registered; rejects conflicting
 * parameters for the same CA ID with HITLS_MTC_ERR_CA_CERT_INVALID.
 *
 * @param store  [IN] Target MTC trust store.
 * @param caCert [IN] Parsed MTC CA X.509 certificate.
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreAddCaCert(HITLS_MTC_TrustStore *store, const HITLS_X509_Cert *caCert);

/**
 * @brief Load and register a trusted MTC CA certificate from a file.
 * @note Uses the default crypto provider to parse the certificate. Applications using a custom
 *       provider (libCtx/attrName) should parse via HITLS_X509_ProviderCertParseFile and call
 *       HITLS_MTC_TrustStoreAddCaCert.
 *
 * @param store  [IN] Target MTC trust store.
 * @param path   [IN] Path to PEM or DER MTC CA certificate file.
 * @param format [IN] Encoding format (BSL_FORMAT_PEM or BSL_FORMAT_ASN1).
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreLoadCaFile(HITLS_MTC_TrustStore *store, const char *path, int32_t format);

/**
 * @brief Load and register a trusted MTC CA certificate from a memory buffer.
 * @note Uses the default crypto provider to parse the certificate. Applications using a custom
 *       provider (libCtx/attrName) should parse via HITLS_X509_ProviderCertParseBuff and call
 *       HITLS_MTC_TrustStoreAddCaCert.
 *
 * @param store  [IN] Target MTC trust store.
 * @param encode [IN] Buffer containing PEM or DER MTC CA certificate data.
 * @param format [IN] Encoding format (BSL_FORMAT_PEM or BSL_FORMAT_ASN1).
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreLoadCaBuff(HITLS_MTC_TrustStore *store, const BSL_Buffer *encode, int32_t format);

/**
 * @brief Register a trusted MTC CA directly from explicit parameters.
 *
 * @param store          [IN] Target MTC trust store.
 * @param caId           [IN] Canonical relative-OID CA ID (1..32 bytes).
 * @param caIdLen        [IN] Length of caId in bytes.
 * @param hashAlg        [IN] Issuance log hash algorithm (SHA-256, SHA-384, or SHA-512).
 * @param cosignerPubKey [IN] Optional CA cosigner public key (internally duplicated; may be NULL for landmark-only).
 * @param minSerial      [IN] Minimum allowed serial number (0 = no lower bound).
 * @param maxSerial      [IN] Maximum allowed serial number (0 = no upper bound).
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreAddCa(HITLS_MTC_TrustStore *store,
    const uint8_t *caId, uint32_t caIdLen, CRYPT_MD_AlgId hashAlg,
    const CRYPT_EAL_PkeyCtx *cosignerPubKey, uint64_t minSerial, uint64_t maxSerial);

/**
 * @brief Add a pre-distributed trusted subtree root for landmark verification.
 *
 * Enforces a single unique trusted root hash per (caId, logNumber, start, end):
 * identical re-import is idempotent success; a conflicting hash is rejected atomically
 * with HITLS_MTC_ERR_LANDMARK_MISMATCH.
 *
 * @param store       [IN] Target MTC trust store.
 * @param caId        [IN] Registered CA ID, or NULL (with caIdLen == 0) when exactly one CA is registered.
 * @param caIdLen     [IN] Length of caId in bytes.
 * @param logNumber   [IN] Issuance log number (1..65535).
 * @param start       [IN] Inclusive subtree start index.
 * @param end         [IN] Exclusive subtree end index (start < end < 2^48, valid subtree).
 * @param rootHash    [IN] Subtree root hash matching the CA's hashAlg digest length.
 * @param rootHashLen [IN] Length of rootHash in bytes.
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreAddTrustedSubtree(HITLS_MTC_TrustStore *store,
    const uint8_t *caId, uint32_t caIdLen, uint16_t logNumber,
    uint64_t start, uint64_t end, const uint8_t *rootHash, uint32_t rootHashLen);

/**
 * @brief Register an external witness/mirror cosigner key.
 *
 * @param store         [IN] Target MTC trust store.
 * @param cosignerId    [IN] Canonical relative-OID cosigner ID (1..32 bytes).
 * @param cosignerIdLen [IN] Length of cosignerId in bytes.
 * @param pubKey        [IN] Cosigner public key (internally duplicated).
 * @param mdAlg         [IN] Digest algorithm (0 or CRYPT_MD_MAX uses key-inherent / CA default).
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreAddCosigner(HITLS_MTC_TrustStore *store,
    const uint8_t *cosignerId, uint32_t cosignerIdLen,
    const CRYPT_EAL_PkeyCtx *pubKey, CRYPT_MD_AlgId mdAlg);

/**
 * @brief Configure the built-in cosigner quorum policy.
 *
 * @param store                  [IN] Target MTC trust store.
 * @param minCosignerCount       [IN] Minimum valid cosignatures required (0 normalizes to 1).
 * @param allowWithoutCaCosigner [IN] If false (default), requires a valid CA cosignature.
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreSetCosignerPolicy(HITLS_MTC_TrustStore *store,
    uint32_t minCosignerCount, bool allowWithoutCaCosigner);

/**
 * @brief Add an inclusive revoked 64-bit serial number range [startSerial, endSerial].
 *
 * @param store       [IN] Target MTC trust store.
 * @param caId        [IN] Registered CA ID, or NULL (with caIdLen == 0) when exactly one CA is registered.
 * @param caIdLen     [IN] Length of caId in bytes.
 * @param startSerial [IN] Inclusive lower bound of revoked serial range.
 * @param endSerial   [IN] Inclusive upper bound of revoked serial range (startSerial <= endSerial).
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_TrustStoreAddRevokedRange(HITLS_MTC_TrustStore *store,
    const uint8_t *caId, uint32_t caIdLen, uint64_t startSerial, uint64_t endSerial);

/**
 * @brief Attach an immutable deep-copy snapshot of an MTC trust store to an X.509 StoreCtx.
 *
 * Pass trustStore == NULL to detach and clear any previously attached MTC trust store.
 * Caller retains ownership of trustStore and remains responsible for freeing it.
 *
 * @param storeCtx   [IN] Target X.509 verification store context.
 * @param trustStore [IN] Source MTC trust store (or NULL to clear).
 * @retval HITLS_PKI_SUCCESS on success, or an error code from hitls_pki_errno.h.
 */
int32_t HITLS_MTC_StoreCtxSetTrustStore(HITLS_X509_StoreCtx *storeCtx,
    const HITLS_MTC_TrustStore *trustStore);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_PKI_MTC */
#endif /* HITLS_PKI_MTC_H */
