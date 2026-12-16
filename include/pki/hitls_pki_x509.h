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

#ifndef HITLS_PKI_X509_H
#define HITLS_PKI_X509_H

#include "hitls_pki_cert.h"
#include "hitls_pki_crl.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _HITLS_X509_StoreCtx HITLS_X509_StoreCtx;
#define HITLS_GEN_DNS 1
#define HITLS_GEN_IP 2
#define HITLS_GEN_URI 3
#define HITLS_GEN_SRV 4

/**
 * @ingroup pki
 * @brief Certificate chain build function.
 * @attention
 *
 * @param int32_t [IN] Current error code for the current error.
 * @param HITLS_X509_StoreCtx [IN] X509store handle.

 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
typedef int32_t (*X509_STORECTX_VerifyCb)(int32_t, HITLS_X509_StoreCtx *);

/**
 * @ingroup pki
 * @brief Allocate a StoreCtx.
 *
 * @retval HITLS_X509_StoreCtx *
 */
HITLS_X509_StoreCtx *HITLS_X509_StoreCtxNew(void);

/**
 * @ingroup pki
 * @brief Duplicate a StoreCtx, sharing store contents and initializing fresh session state.
 * @attention The duplicate borrows the same provider library context and attribute string as the original.
 *            Keep both valid until the original and all duplicates have been freed.
 *
 * @param ctx [IN] The StoreCtx to duplicate.
 * @retval HITLS_X509_StoreCtx *
 */
HITLS_X509_StoreCtx *HITLS_X509_StoreCtxDup(const HITLS_X509_StoreCtx *ctx);

/**
 * @ingroup pki
 * @brief Create a new X509 store object using the provider mechanism
 *
 * @attention The store borrows libCtx and attrName. Keep the context valid and the string unchanged
 *            until the store and all copies created by HITLS_X509_StoreCtxDup have been freed.
 * @param libCtx [IN] Library context from CRYPT_EAL
 * @param attrName [IN] Provider attribute name for capability matching
 *
 * @return HITLS_X509_StoreCtx* Store object or NULL on failure
 */
HITLS_X509_StoreCtx *HITLS_X509_ProviderStoreCtxNew(HITLS_PKI_LibCtx *libCtx, const char *attrName);

/**
 * @ingroup pki
 * @brief Release the StoreCtx.
 *
 * @param storeCtx    [IN] StoreCtx.
 * @retval void
 */
void HITLS_X509_StoreCtxFree(HITLS_X509_StoreCtx *storeCtx);

/**
 * @ingroup pki
 * @brief Generic function to process StoreCtx.
 *
 * @param storeCtx [IN] StoreCtx.
 * @param cmd [IN] HITLS_X509_StoreCtxCmd               data type             data length
 *        HITLS_X509_STORECTX_SET_PARAM_DEPTH           int32_t               sizeof(int32_t)
 *        HITLS_X509_STORECTX_SET_PARAM_FLAGS           uint64_t              sizeof(uint64_t)
 *        HITLS_X509_STORECTX_SET_PURPOSE               uint64_t              sizeof(uint64_t)
 *        HITLS_X509_STORECTX_SET_TIME                  int64_t               sizeof(int64_t)
 *        HITLS_X509_STORECTX_SET_SECBITS               uint32_t              sizeof(uint32_t)
 *        HITLS_X509_STORECTX_CLR_PARAM_FLAGS           uint64_t              sizeof(uint64_t)
 *        HITLS_X509_STORECTX_DEEP_COPY_SET_CA          HITLS_X509_Cert       -
 *        HITLS_X509_STORECTX_SHALLOW_COPY_SET_CA       HITLS_X509_Cert       -
 *        HITLS_X509_STORECTX_SET_CRL                   HITLS_X509_Crl        -
 *        HITLS_X509_STORECTX_SET_VFY_SM2_USERID        buffer                > 0
 *        HITLS_X509_STORECTX_SET_VERIFY_CB             callback function     sizeof(callback function)
 *        HITLS_X509_STORECTX_SET_USR_DATA              void *                sizeof(void *)
 *        HITLS_X509_STORECTX_ADD_CA_PATH               char *                string length
 *        HITLS_X509_STORECTX_CLEAR_CRL                 NULL                  0
 *        HITLS_X509_STORECTX_REF_UP                    int                   sizeof(int)
 *        HITLS_X509_STORECTX_GET_PARAM_DEPTH           int32_t *             sizeof(int32_t)
 *        HITLS_X509_STORECTX_GET_VERIFY_CB             callback function *   sizeof(callback function)
 *        HITLS_X509_STORECTX_GET_USR_DATA              void **               sizeof(void *)
 *        HITLS_X509_STORECTX_GET_PARAM_FLAGS           uint64_t *            sizeof(uint64_t)
 *        HITLS_X509_STORECTX_SET_ERROR                 int32_t               sizeof(int32_t)
 *        HITLS_X509_STORECTX_GET_ERROR                 int32_t *             sizeof(int32_t)
 *        HITLS_X509_STORECTX_GET_CUR_CERT              HITLS_X509_Cert **    sizeof(HITLS_X509_Cert *)
 *        HITLS_X509_STORECTX_SET_CUR_DEPTH             int32_t               sizeof(int32_t)
 *        HITLS_X509_STORECTX_GET_CUR_DEPTH             int32_t *             sizeof(int32_t)
 *        HITLS_X509_STORECTX_GET_CERT_CHAIN            HITLS_X509_List **    sizeof(HITLS_X509_List *)
 *        HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN       const int32_t *       sizeof(int32_t)
 *        HITLS_X509_STORECTX_SET_PEER_CERT_CHAIN       HITLS_X509_List *     sizeof(HITLS_X509_List *)
 *        HITLS_X509_STORECTX_GET_PEER_CERT_CHAIN       HITLS_X509_List **    sizeof(HITLS_X509_List *)
 *        HITLS_X509_STORECTX_SET_URI_ID                char *                string length
 *        HITLS_X509_STORECTX_ADD_URI_ID                char *                string length
 *        HITLS_X509_STORECTX_SET_SRV_ID                char *                string length
 *        HITLS_X509_STORECTX_ADD_SRV_ID                char *                string length
 * @param val [IN/OUT] input and output value.
 * @param valLen [IN] value length.
 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_X509_StoreCtxCtrl(HITLS_X509_StoreCtx *storeCtx, int32_t cmd, void *val, uint32_t valLen);

/**
 * @ingroup pki
 * @brief Certificate chain verify function.
 *
 * @param storeCtx [IN] StoreCtx.
 * @param chain [IN] certificate chain.
 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_X509_CertVerify(HITLS_X509_StoreCtx *storeCtx, HITLS_X509_List *chain);

/**
 * @ingroup pki
 * @brief Verify a single certificate's signature using an external public key.
 *
 * @param cert   [IN] Certificate to be verified.
 * @param pubKey [IN] Public key context used to verify the certificate.
 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_X509_CertVerifyByPubKey(HITLS_X509_Cert *cert, CRYPT_EAL_PkeyCtx *pubKey);

/**
 * @ingroup pki
 * @brief Certificate chain build function.
 *
 * @param storeCtx [IN] StoreCtx.
 * @param isWithRoot [IN] whether the root cert is included and from trusted store.
 *  It is not affected by the partial certificate chain verification flag.
 * @param cert [IN] certificate.
 * @param chain [OUT] certificate chain.
 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_X509_CertChainBuild(HITLS_X509_StoreCtx *storeCtx, bool isWithRoot, HITLS_X509_Cert *cert,
    HITLS_X509_List **chain);

/**
 * @ingroup pki
 * @brief Verifies a certificate's hostname according to RFC6125 and RFC9525.
 *        It first checks for a matching dNSName in the Subject Alternative Name (SAN) extension.
 *        If, and only if, no dNSName entries are present, it falls back to check the Common Name (CN).
 *          flags:
 *        - # if no flag, default mode with '*.example.com' as RFC9525, we will check CN name if SAN is not present.
 *        - # if flag contains HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD:
 *               more flexible wildcard matching as RFC6125 like 'fo*.example.com' matches
 *              'foo.example.com', we also will check CN name if SAN is not present.
 *
 * @param cert [IN] The certificate to verify, type : HITLS_X509_Cert *.
 * @param flags [IN] A flag controlling wildcard matching behavior, type : uint32_t.
 * @param hostname [IN] A UTF-8 encoded, null-terminated hostname to match against, type : const char *.
 * @param hostnameLen [IN] The length of the hostname, type : uint32_t.
 * @retval #HITLS_PKI_SUCCESS if the hostname is successfully verified.
 * @retval #HITLS_X509_ERR_VFY_HOSTNAME_FAIL if the hostname does not match.
 * @retval Other error codes for parsing or parameter errors.
 */
#define HITLS_X509_VerifyHostname(cert, flags, hostname, hostnameLen) HITLS_X509_VerifyIdentity(cert, flags, \
    HITLS_GEN_DNS, hostname, hostnameLen)

/**
 * @ingroup pki
 * @brief Verify the IP address in certificate extension San.

 * @param cert [IN] The certificate to verify, type : HITLS_X509_Cert *.
 * @param ip [IN] A string of ipv4 or ipv6, type : const char *.
 * @param ipLen [IN] The length of the ip string, type : uint32_t.
 * @retval #HITLS_PKI_SUCCESS if the hostname is successfully verified.
 * @retval #HITLS_X509_ERR_VFY_IP_FAIL if the ip does not match.
 * @retval Other error codes for parsing or parameter errors.
 */
#define HITLS_X509_VerifyIp(cert, ip, ipLen) HITLS_X509_VerifyIdentity(cert, 0, \
    HITLS_GEN_IP, ip, ipLen)

/**
 * @ingroup pki
 * @brief Verify URI-ID in certificate extension SAN.
 * URI-IDs are parsed uniformly as scheme://authority with optional path, query, and fragment components.
 *
 * @param cert [IN] The certificate to verify, type : HITLS_X509_Cert *.
 * @param flags [IN] A flag controlling wildcard matching behavior for the host portion, type : uint32_t.
 * @param uri [IN] URI reference identifier, type : const char *.
 * @param uriLen [IN] The length of the uri string, type : uint32_t.
 * @retval #HITLS_PKI_SUCCESS if a URI-ID is successfully verified.
 * @retval #HITLS_X509_ERR_VFY_URI_ID_FAIL if no URI-ID exists or URI-ID does not match.
 * @retval Other error codes for parsing or parameter errors.
 */
#define HITLS_X509_VerifyUriId(cert, flags, uri, uriLen) HITLS_X509_VerifyIdentity(cert, flags, \
    HITLS_GEN_URI, uri, uriLen)

/**
 * @ingroup pki
 * @brief Verify SRV-ID in certificate extension SAN.
 *
 * @param cert [IN] The certificate to verify, type : HITLS_X509_Cert *.
 * @param flags [IN] A flag controlling wildcard matching behavior for the DNS domain portion, type : uint32_t.
 * @param srv [IN] SRV reference identifier like "_imaps.example.net", type : const char *.
 * @param srvLen [IN] The length of the srv string, type : uint32_t.
 * @retval #HITLS_PKI_SUCCESS if an SRV-ID is successfully verified.
 * @retval #HITLS_X509_ERR_VFY_SRV_ID_FAIL if no SRV-ID exists or SRV-ID does not match.
 * @retval Other error codes for parsing or parameter errors.
 */
#define HITLS_X509_VerifySrvId(cert, flags, srv, srvLen) HITLS_X509_VerifyIdentity(cert, flags, \
    HITLS_GEN_SRV, srv, srvLen)

/**
 * @ingroup pki
 * @brief Certificate verification, supports verifying hostname, IP address, URI-ID and SRV-ID.

 * @param cert [IN] The certificate to verify, type : HITLS_X509_Cert *.
 * @param flags [IN] A flag controlling wildcard matching behavior, type : uint32_t.
 * @param type [IN] Types that need to be verified, type : uint32_t.
 * @param val [IN] An IP address, hostname, URI-ID or SRV-ID, type : const char *.
 *                 For hostname verification, supply a UTF-8 encoded, null-terminated string.
 * @param valLen [IN] The length of the val, type : uint32_t.
 * @retval #HITLS_PKI_SUCCESS if the value is successfully verified.
 * @retval #HITLS_X509_ERR_VFY_IP_FAIL if the value is ip and does not match.
 * @retval #HITLS_X509_ERR_VFY_HOSTNAME_FAIL if the value is hostanme and does not match.
 * @retval Other error codes for parsing or parameter errors.
 */
int32_t HITLS_X509_VerifyIdentity(HITLS_X509_Cert *cert, uint32_t flags, uint32_t type,
    const char *val, uint32_t valLen);

/**
 * @ingroup pki
 * @brief Verify that a certificate's public key matches a given private key.
 * @par Description:
 * This function checks whether the public key in the certificate corresponds to the
 * provided private key by performing a sign-verify operation with test data.
 *
 * @attention This function performs cryptographic operations (sign and verify) which
 *            may be computationally expensive.
 *
 * @param cert [IN] Certificate containing the public key to check
 * @param prvKey [IN] Private key to verify against the certificate
 * @retval #HITLS_PKI_SUCCESS if the private key matches the certificate's public key.
 * @retval #HITLS_X509_ERR_CERT_INVALID_PUBKEY if the keys do not match or signing/verification fails.
 * @retval Other error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_X509_CheckKey(HITLS_X509_Cert *cert, CRYPT_EAL_PkeyCtx *prvKey);

#ifdef __cplusplus
}
#endif

#endif // HITLS_PKI_X509_H
