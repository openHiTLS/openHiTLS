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

#ifndef CERT_METHOD_H
#define CERT_METHOD_H

#include <stdint.h>
#include "hitls_cert_type.h"
#include "tls_config.h"
#ifdef HITLS_TLS_MTC
#include "cert_mtc_props.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Create a certificate store.
 *
 * @param mgrCtx [IN] Certificate management struct
 *
 * @return Certificate store
 */
HITLS_CERT_Store *SAL_CERT_StoreNew(const CERT_MgrCtx *mgrCtx);

/**
 * @brief Copy the certificate store.
 *
 * @param mgrCtx [IN] Certificate management struct
 * @param store  [IN] Certificate store
 *
 * @return Certificate store
 */
HITLS_CERT_Store *SAL_CERT_StoreDup(const CERT_MgrCtx *mgrCtx, HITLS_CERT_Store *store);

/**
 * @brief Release the certificate store.
 *
 * @param mgrCtx [IN] Certificate management struct
 * @param store  [IN] Certificate store
 *
 * @return  void
 */
void SAL_CERT_StoreFree(const CERT_MgrCtx *mgrCtx, HITLS_CERT_Store *store);

/**
 * @brief Construct the certificate chain.
 *
 * @param config   [IN] TLS link configuration
 * @param store    [IN] Certificate store
 * @param cert     [IN] Device certificate
 * @param certList [OUT] Certificate chain
 * @param num      [IN/OUT] IN: length of array OUT: length of certificate chain
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_BuildChain(HITLS_Config *config, HITLS_CERT_Store *store, HITLS_CERT_X509 *cert,
    HITLS_CERT_X509 **certList, uint32_t *num);

/**
 * @brief Verify the certificate chain.
 *
 * @param config   [IN] TLS link configuration
 * @param store    [IN] Certificate store
 * @param certList [IN] Certificate chain
 * @param num      [IN] length of certificate chain
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_VerifyChain(HITLS_Ctx *ctx, HITLS_CERT_Store *store, HITLS_CERT_X509 **certList, uint32_t num);

/**
 * @brief Encode the certificate in ASN.1 DER format.
 *
 * @param ctx     [IN] TLS link object
 * @param cert    [IN] Certificate
 * @param buf     [OUT] Certificate encoding data
 * @param len     [IN] buffer length
 * @param usedLen [OUT] Data length
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_X509Encode(HITLS_Ctx *ctx, HITLS_CERT_X509 *cert, uint8_t *buf, uint32_t len, uint32_t *usedLen);

/**
 * @brief Parse the bundle certificate to list.
 *
 * @param config [IN] TLS link configuration
 * @param buf    [IN] Certificate encoding data
 * @param len    [IN] Data length
 * @param type   [IN] Data type
 * @param format [IN] Data format
 *
 * @return certificate list
 */
HITLS_CERT_Chain *SAL_CERT_X509ParseBundleFile(HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, HITLS_ParseFormat format);

/**
 * @brief Parse the certificate.
 *
 * @param libCtx [IN] library context for provider
 * @param attrName [IN] attribute name of the provider, maybe NULL
 * @param config [IN] TLS link configuration
 * @param buf    [IN] Certificate encoding data
 * @param len    [IN] Data length
 * @param type   [IN] Data type
 * @param format [IN] Data format
 *
 * @return Certificate
 */
HITLS_CERT_X509 *SAL_CERT_X509Parse(HITLS_Lib_Ctx *libCtx, const char *attrName,
    HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, HITLS_ParseFormat format);

/**
 * @brief Copy the certificate.
 *
 * @param mgrCtx [IN] Certificate management struct
 * @param cert   [IN] Certificate
 *
 * @return Certificate
 */
HITLS_CERT_X509 *SAL_CERT_X509Dup(const CERT_MgrCtx *mgrCtx, HITLS_CERT_X509 *cert);

/**
 * @brief Certificate reference increments by one.
 *
 * @param mgrCtx [IN] Certificate management struct
 * @param cert   [IN] Certificate
 *
 * @return Certificate
 */
HITLS_CERT_X509 *SAL_CERT_X509Ref(const CERT_MgrCtx *mgrCtx, HITLS_CERT_X509 *cert);

/**
 * @brief   Release the certificate.
 *
 * @param   cert [IN] Certificate
 *
 * @return  void
 */
void SAL_CERT_X509Free(HITLS_CERT_X509 *cert);

/**
 * @brief Parse the key.
 *
 * @param config [IN] TLS link configuration
 * @param buf    [IN] Key coded data
 * @param len    [IN] Data length
 * @param type   [IN] Data type
 * @param format [IN] Data format
 * @param encodeType [IN] Data encode type
 *
 * @return Key
 */
HITLS_CERT_Key *SAL_CERT_KeyParse(HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, const char *format, const char *encodeType);

/**
 * @brief Get the parse format string.
 *
 * @param format [IN] Data format
 *
 * @return Parse format string
 */
const char *SAL_CERT_GetParseFormatStr(HITLS_ParseFormat format);

/**
 * @brief   Copy the key.
 *
 * @param   mgrCtx [IN] Certificate management struct
 * @param   key [IN] Key
 *
 * @return  Key
 */
HITLS_CERT_Key *SAL_CERT_KeyDup(const CERT_MgrCtx *mgrCtx, HITLS_CERT_Key *key);

/**
 * @brief   Release the key.
 *
 * @param   mgrCtx [IN] Certificate management struct
 * @param   cert [IN] Key
 *
 * @return  void
 */
void SAL_CERT_KeyFree(const CERT_MgrCtx *mgrCtx, HITLS_CERT_Key *key);

/**
 * @brief Certificate store operation function
 *
 * @param config [IN] TLS link configuration
 * @param store  [IN] Certificate store
 * @param cmd    [IN] Operation command
 * @param in     [IN] Input parameter
 * @param out    [OUT] Output parameter
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_StoreCtrl(HITLS_Config *config, HITLS_CERT_Store *store, HITLS_CERT_CtrlCmd cmd, void *in, void *out);

/**
 * @brief Certificate operation function
 *
 * @param config [IN] TLS link configuration
 * @param cert   [IN] Certificate
 * @param cmd    [IN] Operation command
 * @param in     [IN] Input parameter
 * @param out    [OUT] Output parameter
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_X509Ctrl(HITLS_Config *config, HITLS_CERT_X509 *cert, HITLS_CERT_CtrlCmd cmd, void *in, void *out);

/**
 * @brief Key operation function
 *
 * @param config [IN] TLS link configuration
 * @param key    [IN] Key
 * @param cmd    [IN] Operation command
 * @param in     [IN] Input parameter
 * @param out    [OUT] Output parameter
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_KeyCtrl(HITLS_Config *config, HITLS_CERT_Key *key, HITLS_CERT_CtrlCmd cmd, void *in, void *out);

#ifdef HITLS_TLS_MTC
typedef struct {
    uint64_t entryId;
    bool valid;
} SAL_CERT_ErrSnapshot;

HITLS_MTC_LOCAL void SAL_CERT_ErrStackSave(SAL_CERT_ErrSnapshot *snap);
HITLS_MTC_LOCAL void SAL_CERT_ErrStackRestore(const SAL_CERT_ErrSnapshot *snap);
HITLS_MTC_LOCAL int32_t SAL_CERT_X509CtrlSilent(HITLS_Config *config, HITLS_CERT_X509 *cert,
    HITLS_CERT_CtrlCmd cmd, void *in, void *out);
HITLS_MTC_LOCAL int32_t SAL_CERT_KeyCtrlSilent(HITLS_Config *config, HITLS_CERT_Key *key,
    HITLS_CERT_CtrlCmd cmd, void *in, void *out);
#endif /* HITLS_TLS_MTC */

/**
 * @brief Verify the certificate private key pair.
 *
 * @param config [IN] TLS link configuration
 * @param cert   [IN] Certificate
 * @param key    [IN] Key
 *
 * @retval HITLS_SUCCESS                succeeded.
 */
int32_t SAL_CERT_CheckPrivateKey(HITLS_Config *config, HITLS_CERT_X509 *cert, HITLS_CERT_Key *key);

/**
 * @brief Parse CRL from data.
 *
 * @param config [IN] TLS link configuration
 * @param buf    [IN] CRL data buffer
 * @param len    [IN] Data length
 * @param type   [IN] Parse type (file or buffer)
 * @param format [IN] Data format
 *
 * @retval HITLS_CERT_CRLList * CRL list, NULL on failure
 */
HITLS_CERT_CRLList *SAL_CERT_CrlParse(HITLS_Config *config, const uint8_t *buf, uint32_t len,
    HITLS_ParseType type, HITLS_ParseFormat format);

/**
 * @brief Free CRL list.
 *
 * @param crlList [IN] CRL list to be freed
 */
void SAL_CERT_CrlFree(HITLS_CERT_CRLList *crlList);

/* ===== OCSP stapling support (SAL wrapper; keeps pki out of feature code) ===== */

/**
 * @brief Parse a DER-encoded OCSPResponse into an opaque response handle.
 *
 * @param ctx   [IN] TLS connection context
 * @param der   [IN] DER bytes of the OCSPResponse
 * @param resp  [OUT] Parsed OCSP response (owned by the caller)
 *
 * @retval HITLS_SUCCESS on success, error code otherwise
 */
int32_t SAL_CERT_OcspRespParseBuff(const HITLS_Ctx *ctx, const BSL_Buffer *der, HITLS_CERT_OcspResp **resp);

/**
 * @brief Encode an OCSP response handle back to DER.
 *
 * @param resp [IN] OCSP response handle
 * @param der  [OUT] Freshly allocated DER bytes (caller frees der->data)
 *
 * @retval HITLS_SUCCESS on success, error code otherwise
 */
int32_t SAL_CERT_OcspRespGenBuff(const HITLS_CERT_OcspResp *resp, BSL_Buffer *der);

/**
 * @brief Free an OCSP response handle.
 *
 * @param resp [IN] OCSP response handle (NULL is a no-op)
 */
void SAL_CERT_OcspRespFree(HITLS_CERT_OcspResp *resp);

/**
 * @brief Check whether an OCSP response belongs to the given certificate.
 *
 * A response that cannot be validated against the certificate is treated as a
 * match (the response is still delivered); only a valid response carrying a
 * CertID for another certificate is reported as a non-match.
 *
 * @param ctx   [IN] TLS connection context
 * @param resp  [IN] OCSP response handle
 * @param cert  [IN] Certificate to match against
 *
 * @retval true when the response matches (or cannot be validated), false when it
 *         is valid but carries no CertID for this certificate.
 */
bool SAL_CERT_OcspRespMatchCert(const HITLS_Ctx *ctx, const HITLS_CERT_OcspResp *resp, HITLS_CERT_X509 *cert);

/**
 * @brief Validate the request_extensions field of a TLS status_request offer.
 *
 * RFC 6066 section 8: a zero-length value means "no extensions"; otherwise the
 * value must be a well-formed RFC 5280 Extensions SEQUENCE, parsed with the
 * X509 extension parser. The extensions are not interpreted here (they are
 * meant for the OCSP responder the server may consult), so no criticality
 * policy is applied.
 *
 * @param ext   [IN] request_extensions DER (borrowed; not kept)
 *
 * @retval HITLS_SUCCESS when the value is a valid Extensions (or empty),
 *         an error code otherwise
 */
int32_t SAL_CERT_StatusReqCheckExtensions(const BSL_Buffer *ext);

/**
 * @brief Validate the byName Name of a TLS status_request ResponderID.
 *
 * RFC 6960 section 4.2.1 / RFC 5280 section 4.1.2.4: byName carries a Name. The
 * value is parsed with the X509 name parser so a structurally invalid name
 * (non-SET RDN, bad OID/string) is rejected. The parser's own semantics apply:
 * an empty RDNSequence is accepted (RFC 5280 allows it), and an empty RDN is not
 * constrained here, matching the OCSP response parser.
 *
 * @param name     [IN] Name content (RDNSequence, without the outer SEQUENCE
 *                      tag/length; borrowed, not kept)
 * @param nameLen  [IN] length of name
 *
 * @retval true when the name is structurally valid, false otherwise
 */
bool SAL_CERT_StatusReqCheckByName(const uint8_t *name, uint32_t nameLen);

#ifdef __cplusplus
}
#endif
#endif