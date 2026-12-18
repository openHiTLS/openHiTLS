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
 * @defgroup pki_ocsp_http
 * @ingroup pki
 * @brief OCSP-over-HTTP transport. Creates a generic HTTP Client context
 *        (bsl/http) carrying the DER-encoded OCSPRequest, and decodes the
 *        received OCSPResponse. All further configuration (extra headers,
 *        security limits, timeout, Host header) is done through the bsl_http.h
 *        API on the returned HITLS_HTTP_ReqCtx.
 */

#ifndef HITLS_PKI_OCSP_HTTP_H
#define HITLS_PKI_OCSP_HTTP_H

#include <stdint.h>
#include "bsl_uio.h"
#include "bsl_http.h"
#include "hitls_pki_ocsp.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @ingroup pki_ocsp_http
 * @brief Create an OCSP-over-HTTP request context (a generic HTTP Client ctx).
 * @param uio  [IN] Connected UIO handle (TCP).
 * @param path [IN] Request path (e.g. "/responder/ocsp"); non-empty, at most 1024 bytes,
 *                  and free of SP and CTL (incl. DEL). Other bytes are sent as-is, so the
 *                  caller must percent-encode.
 * @param req  [IN] OCSPRequest object (DER-encoded into the request body).
 * @retval HITLS_HTTP_ReqCtx * on success, NULL on failure (any NULL parameter,
 *         an invalid path, or an internal error such as DER encoding failure / OOM).
 * @note The returned context is a bsl/http HITLS_HTTP_ReqCtx. Continue with the
 *       bsl_http.h API for further steps - e.g. HITLS_HTTP_ReqCtxAddHeader to add
 *       extra headers (including Host), HITLS_HTTP_ReqCtxCtrl to set parameters
 *       (max response length, header-line limit, timeout), then drive the transfer
 *       with HITLS_OCSP_HttpReqCtxExchange. Free it with HITLS_OCSP_HttpReqCtxFree (the uio stays owned by the caller).
 */
HITLS_HTTP_ReqCtx *HITLS_OCSP_HttpReqCtxNew(BSL_UIO *uio, const char *path, const HITLS_OCSP_Req *req);

/**
 * @ingroup pki_ocsp_http
 * @brief Drive one non-blocking step of the HTTP exchange and, on completion,
 *        decode the OCSP response.
 * @param ctx  [IN] OCSP-over-HTTP context (from HITLS_OCSP_HttpReqCtxNew).
 * @param resp [OUT] Decoded OCSPResponse (caller releases). *resp is cleared to NULL on each
 *               call and filled only when ret == HITLS_PKI_SUCCESS.
 * @retval HITLS_PKI_SUCCESS = complete (*resp filled).
 * @retval #HITLS_OCSP_ERR_NULL_POINTER = ctx or resp is NULL.
 * @retval BSL_UIO_IO_BUSY = would block (non-blocking I/O); call again, typically
 *         sleeping between attempts.
 * @retval #HITLS_OCSP_ERR_LENGTH_MISMATCH = the HTTP response body is empty or its
 *         ASN.1 DER length disagrees with the received body length.
 * @retval other error codes: the transport and HTTP layer errors are passed
 *         through unchanged (e.g. BSL_HTTP_ERR_RESP_STATUS when the responder
 *         returned a non-200 HTTP status, BSL_UIO_IO_EOF when the peer closes
 *         the connection before a complete response); DER decode failures
 *         return the codec error.
 */
int32_t HITLS_OCSP_HttpReqCtxExchange(HITLS_HTTP_ReqCtx *ctx, HITLS_OCSP_Resp **resp);

/**
 * @ingroup pki_ocsp_http
 * @brief Release the OCSP-over-HTTP context.
 * @param ctx [IN] Context (from HITLS_OCSP_HttpReqCtxNew); NULL safe.
 * @note Alias of HITLS_HTTP_ReqCtxFree: the OCSP-over-HTTP context IS a
 *       bsl/http HITLS_HTTP_ReqCtx (the uio stays owned by the caller).
 */
#define HITLS_OCSP_HttpReqCtxFree(ctx) HITLS_HTTP_ReqCtxFree(ctx)

#ifdef __cplusplus
}
#endif

#endif /* HITLS_PKI_OCSP_HTTP_H */
