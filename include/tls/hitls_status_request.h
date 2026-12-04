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
 * @defgroup hitls_status_request
 * @ingroup tls
 * @brief Certificate status request / stapling (RFC 6066) client and server interfaces.
 *
 * The mechanism-level interfaces (status request type, status/stapling callbacks)
 * are status-type agnostic. The OCSP data interfaces (OCSP response list set/get)
 * operate on HITLS_CERT_OcspResp opaque handles, which is the only status type
 * defined by RFC 6066.
 *
 * @note Built only with HITLS_TLS_FEATURE_STATUS_REQUEST; TLS 1.2 and 1.3 only (a
 *       DTLS or TLCP config stores the setting but never uses it).
 */

#ifndef HITLS_STATUS_REQUEST_H
#define HITLS_STATUS_REQUEST_H

#include <stdint.h>
#include "hitls_type.h"
#include "hitls_cert_type.h"

#ifdef __cplusplus
extern "C" {
#endif

/** OCSP certificate status type (RFC 6066). */
#define HITLS_STATUS_REQUEST_TYPE_OCSP 1

/** Disable the certificate status request. Never sent on the wire. */
#define HITLS_STATUS_REQUEST_TYPE_DISABLE (-1)

/* Client status callback (HITLS_StatusCb) return values. */
#define HITLS_STATUS_OK      0 /* The response is satisfactory; continue the handshake. */
#define HITLS_STATUS_REJECT  1 /* The response failed to parse or the certificate is revoked (fatal alert). */
#define HITLS_STATUS_ERROR   2 /* An internal error occurred (fatal alert). */

/* Server per-certificate stapling callback (HITLS_StaplingOneCertCb) return values. */
#define HITLS_STAPLING_SEND  1 /* Send the status (acknowledge and send CertificateStatus / embed). */
#define HITLS_STAPLING_SKIP  0 /* Do not send the status; the handshake continues without stapling. */
#define HITLS_STAPLING_ERROR 2 /* Internal error; the handshake is aborted with the fatal internal_error alert. */

/**
 * @ingroup hitls_status_request
 * @brief Client notification callback. Invoked when the peer certificate status
 *        responses are ready. The application can call HITLS_GetPeerOcspResponseList
 *        in the callback to obtain the raw responses, validate them, and report the
 *        result through the return value. No response data is passed in.
 *
 * @param ctx [IN] TLS connection handle
 * @param arg [IN] User data registered with the callback
 * @retval HITLS_STATUS_OK, the response is satisfactory; continue.
 * @retval HITLS_STATUS_REJECT, the response failed to parse or the certificate is revoked;
 *         the library aborts with bad_certificate_status_response.
 * @retval HITLS_STATUS_ERROR, an internal error occurred; the library aborts with internal_error.
 *
 * @note The library only parses the OCSPResponse; signature, freshness and status
 *       are not verified, and without a callback nothing is checked.
 * @note It also runs when the peer sent no response (the list is then empty), so
 *       enforcing mandatory stapling is up to the application.
 * @note A resumed session never invokes it (there is no Certificate or
 *       CertificateStatus flight), so mandatory stapling cannot be enforced for
 *       resumed connections through this callback alone.
 */
typedef int32_t (*HITLS_StatusCb)(HITLS_Ctx *ctx, void *arg);

/**
 * @ingroup hitls_status_request
 * @brief Server per-certificate stapling callback, invoked only when the client
 *        requested a status: the EE certificate on TLS 1.2, and each
 *        non-self-signed chain certificate on TLS 1.3 (chainidx 0 = EE).
 *
 * @param ctx      [IN] TLS connection handle
 * @param cert     [IN] The certificate whose response is requested (borrowed)
 * @param chainidx [IN] Certificate chain depth (0 = EE, 1+ = intermediate CA)
 * @param outResp  [OUT] Receives the OCSP response to staple for this certificate;
 *                      the library borrows it for the handshake and the application
 *                      must keep it alive until the handshake completes; NULL means
 *                      no response for this certificate
 * @param arg      [IN] User data registered with the callback
 * @retval HITLS_STAPLING_SEND, staple the response in *outResp. A NULL or
 *         CertID-mismatched response is dropped; an unverifiable one is sent.
 * @retval HITLS_STAPLING_SKIP, do not staple this certificate; the handshake continues.
 * @retval HITLS_STAPLING_ERROR, an internal error occurred; the handshake is aborted.
 */
typedef int32_t (*HITLS_StaplingOneCertCb)(HITLS_Ctx *ctx, const HITLS_CERT_X509 *cert, uint32_t chainidx,
                                           HITLS_CERT_OcspResp **outResp, void *arg);

/**
 * @ingroup hitls_status_request
 * @brief Enable or disable the certificate status request on a client config.
 *
 * @param config [IN] TLS config handle
 * @param type   [IN] HITLS_STATUS_REQUEST_TYPE_OCSP(1) to enable,
 *                    HITLS_STATUS_REQUEST_TYPE_DISABLE(-1) to disable.
 *                    Other values are rejected. The default is disabled.
 * @retval HITLS_SUCCESS, success.
 * @retval HITLS_NULL_INPUT, config is NULL.
 * @retval HITLS_INVALID_INPUT, type is outside the supported set.
 */
int32_t HITLS_CFG_SetStatusRequestType(HITLS_Config *config, int32_t type);

/**
 * @ingroup hitls_status_request
 * @brief Register a client certificate status notification callback at the
 *        config level.
 *
 * @param config [IN] TLS config handle
 * @param cb     [IN] Client status callback
 * @param arg    [IN] User data passed to the callback
 * @retval HITLS_SUCCESS, success.
 * @retval HITLS_NULL_INPUT, config is NULL.
 * @note cb == NULL unregisters a previously set callback.
 */
int32_t HITLS_CFG_SetStatusCb(HITLS_Config *config, HITLS_StatusCb cb, void *arg);

/**
 * @ingroup hitls_status_request
 * @brief Register a client certificate status notification callback for a
 *        connection. The callback is stored in the connection's config copy
 *        (the same storage as HITLS_CFG_SetStatusCb); a later registration
 *        overwrites the earlier one.
 *
 * @param ctx [IN] TLS connection handle
 * @param cb  [IN] Client status callback
 * @param arg [IN] User data passed to the callback
 * @retval HITLS_SUCCESS, success.
 * @retval HITLS_NULL_INPUT, ctx is NULL.
 * @note cb == NULL unregisters a previously set callback.
 * @note Call it before the handshake: the callback is read from the config during it.
 */
int32_t HITLS_SetStatusCb(HITLS_Ctx *ctx, HITLS_StatusCb cb, void *arg);

/**
 * @ingroup hitls_status_request
 * @brief Register a server per-certificate stapling callback at the config
 *        level.
 *
 * @param config [IN] TLS config handle
 * @param cb     [IN] Server per-certificate stapling callback
 * @param arg    [IN] User data passed to the callback
 * @retval HITLS_SUCCESS, success.
 * @retval HITLS_NULL_INPUT, config is NULL.
 * @note cb == NULL unregisters a previously set callback.
 */
int32_t HITLS_CFG_SetStaplingOneCertCb(HITLS_Config *config, HITLS_StaplingOneCertCb cb, void *arg);

/**
 * @ingroup hitls_status_request
 * @brief Register a server per-certificate stapling callback for a
 *        connection. The callback is stored in the connection's config copy
 *        (the same storage as HITLS_CFG_SetStaplingOneCertCb); a later
 *        registration overwrites the earlier one.
 *
 * @param ctx [IN] TLS connection handle
 * @param cb  [IN] Server per-certificate stapling callback
 * @param arg [IN] User data passed to the callback
 * @retval HITLS_SUCCESS, success.
 * @retval HITLS_NULL_INPUT, ctx is NULL.
 * @note cb == NULL unregisters a previously set callback.
 * @note Call it before the handshake: the callback is read from the config during it.
 */
int32_t HITLS_SetStaplingOneCertCb(HITLS_Ctx *ctx, HITLS_StaplingOneCertCb cb, void *arg);

/**
 * @ingroup hitls_status_request
 * @brief Obtain the OCSP responses stapled by the peer.
 *        TLS 1.2 returns one entry; TLS 1.3 indexes by chain depth up to the
 *        deepest certificate that carried a response (0 = EE). The array is
 *        borrowed ctx state, valid only while the handshake runs; a later call
 *        returns *list = NULL and *count = 0. The application must not free the
 *        array or its elements. Each element is a parsed HITLS_CERT_OcspResp
 *        (an opaque handle, cast to the pki HITLS_OCSP_Resp if the pki module is
 *        used); a NULL element means that certificate carried no status_request
 *        extension.
 *
 * @param ctx   [IN] TLS connection handle
 * @param list  [OUT] Peer OCSP response array (HITLS_CERT_OcspResp * entries);
 *                    *list is NULL and *count is 0 when the peer sent no response
 * @param count [OUT] Number of entries in the array
 * @retval HITLS_SUCCESS, success.
 * @retval HITLS_NULL_INPUT, ctx, list or count is NULL.
 */
int32_t HITLS_GetPeerOcspResponseList(const HITLS_Ctx *ctx, HITLS_CERT_OcspResp ***list, uint32_t *count);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_STATUS_REQUEST_H */
