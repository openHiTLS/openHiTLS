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
 * @defgroup bsl_http HTTP Client
 * @ingroup bsl
 * @brief Generic HTTP/1.x client (request construction, send/receive state machine,
 *        response parsing and security limits). Used by the OCSP-HTTP adapter layer.
 * @note A context is not thread-safe and must be driven by one thread at a time;
 *       the caller-owned uio must stay valid until HITLS_HTTP_ReqCtxFree.
 */

#ifndef BSL_HTTP_H
#define BSL_HTTP_H

#include <stdint.h>
#include "bsl_uio.h"
#include "bsl_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @ingroup bsl_http */
typedef struct HITLS_HTTP_ReqCtx_St HITLS_HTTP_ReqCtx;

/**
 * @ingroup bsl_http
 * @brief HTTP request methods supported by the client. Only POST is currently
 *        supported; other methods (e.g. GET) can be added later by extending
 *        this enum, widening the check in HITLS_HTTP_ReqCtxNew and extending
 *        the request-line formatting.
 */
typedef enum {
    HITLS_HTTP_METHOD_POST = 0,
} HITLS_HTTP_Method;

/**
 * @ingroup bsl_http
 * @brief Ctrl commands for HITLS_HTTP_ReqCtx.
 * @note valLen must match the command: SET_MAX_RESP_LEN, SET_MAX_RESP_HDR_LINES,
 *       SET_MAX_LINE_LEN, SET_TIMEOUT and every GET_* require valLen == sizeof(uint32_t);
 *       SET_EXP_CONTENT_TYPE requires valLen == 0.
 */
typedef enum {
    HITLS_HTTP_CTRL_SET_MAX_RESP_LEN = 0x0100, /**< val = uint32_t*, set max response body size.
                                                    Default 100KB; 0 rejected; max UINT32_MAX. */
    HITLS_HTTP_CTRL_GET_MAX_RESP_LEN, /**< val = uint32_t*, get max response body size. */
    HITLS_HTTP_CTRL_SET_MAX_RESP_HDR_LINES, /**< val = uint32_t*, set max response header lines.
                                                    Default 256; 0 rejected; max UINT32_MAX. */
    HITLS_HTTP_CTRL_GET_MAX_RESP_HDR_LINES, /**< val = uint32_t*, get max response header lines. */
    HITLS_HTTP_CTRL_SET_MAX_LINE_LEN, /**< val = uint32_t*, set max response line length.
                                                    Default 4096; range [256, 4096]. */
    HITLS_HTTP_CTRL_GET_MAX_LINE_LEN, /**< val = uint32_t*, get max response line length. */
    HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE, /**< val = const char* (valLen = 0), expected Content-Type
                                                              (NULL clears it and skips the expected-type check;
                                                              max 128 bytes, no leading/trailing OWS).
                                                              Case-insensitive. If the expected value has no
                                                              parameters, only the media type is compared and
                                                              response parameters are ignored; otherwise the
                                                              whole value is compared as a string, with no OWS
                                                              normalization around ';'. */
    HITLS_HTTP_CTRL_SET_TIMEOUT, /**< val = uint32_t*, transfer time budget in seconds, counted from
                                      this ctrl call until the transfer completes; 0 disables it. */
    HITLS_HTTP_CTRL_GET_RESP_STATUS, /**< val = uint32_t*, get the HTTP response status code
                                        (valid after the status line was parsed). */
} HITLS_HTTP_CtrlCmd;

/**
 * @brief Create the HTTP request context. A memory UIO is initialized for the
 *        request header: the request line and headers added via
 *        HITLS_HTTP_ReqCtxAddHeader are accumulated there and sent at the first
 *        HITLS_HTTP_ReqCtxExchange call.
 * @param uio    [IN] Connected UIO handle (TCP).
 * @param method [IN] HTTP method; only HITLS_HTTP_METHOD_POST is currently
 *                    accepted (other methods are reserved for future extension
 *                    and are rejected).
 * @param path   [IN] Request path (e.g. "/responder/ocsp"); non-empty, at most
 *                    1024 bytes, and free of SP and CTL (incl. DEL). Other bytes
 *                    are sent as-is, so the caller must percent-encode.
 * @retval HITLS_HTTP_ReqCtx * on success, NULL on failure (uio/path is NULL, path is empty or
 *         invalid, an unsupported method, or OOM).
 * @note No Host header is sent by default (HTTP/1.0, RFC 1945); set one with
 *       HITLS_HTTP_ReqCtxAddHeader(ctx, "Host", ...) before the transfer when needed.
 */
HITLS_HTTP_ReqCtx *HITLS_HTTP_ReqCtxNew(BSL_UIO *uio, int32_t method, const char *path);

/**
 * @brief Free the context.
 * @param ctx [IN] Context to free (NULL safe). uio is managed by the caller.
 */
void HITLS_HTTP_ReqCtxFree(HITLS_HTTP_ReqCtx *ctx);

/**
 * @brief Set the request body and append its framing headers (Content-Type and
 *        Content-Length) to the request header memory UIO. Custom headers added
 *        with HITLS_HTTP_ReqCtxAddHeader are order-independent: they may be
 *        added before or after this call, all before the transfer starts.
 *        Can be called only once, before the transfer starts; a repeated call
 *        (the request body cannot be replaced) is rejected.
 * @param ctx         [IN] Context.
 * @param contentType [IN] Content-Type (e.g. "application/ocsp-request"); non-NULL,
 *                    not empty or all-OWS, at most 128 bytes and free of CTL
 *                    (HTAB excepted) and DEL characters.
 * @param req         [IN] Request body data (DER encoded); may be NULL for an empty body.
 * @param reqLen      [IN] Request body length (must be 0 when req is NULL).
 * @retval BSL_SUCCESS / error code (BSL_HTTP_ERR_PARAM for an invalid contentType).
 */
int32_t HITLS_HTTP_ReqCtxSetReq(HITLS_HTTP_ReqCtx *ctx, const char *contentType, const uint8_t *req, uint32_t reqLen);

/**
 * @brief Add a custom request header, written directly into the request header
 *        memory UIO. Order-independent with HITLS_HTTP_ReqCtxSetReq (may be
 *        called before or after it), but only while the context is in the INIT
 *        (configuration) state, i.e. before the first HITLS_HTTP_ReqCtxExchange call.
 *        The Host header is added here like any other header (no Host header is
 *        sent unless it is added). Reserved headers (Content-Type/Content-Length
 *        generated internally, plus Transfer-Encoding/Connection which would
 *        conflict with the fixed Content-Length + raw body framing) are rejected.
 *        The count shares the max_hdr_lines limit (default 256), which also caps
 *        the response header lines.
 * @param ctx   [IN] Context.
 * @param name  [IN] Header name, must be a valid RFC 7230 token (e.g. "Accept"),
 *                  at most 128 bytes.
 * @param value [IN] Header value (e.g. "application/ocsp-response"), at most 4096
 *                  bytes and free of CTL (HTAB excepted) and DEL characters.
 * @retval BSL_SUCCESS / error code (invalid parameter / over-long name or value /
 *         reserved header / header count overflow).
 */
int32_t HITLS_HTTP_ReqCtxAddHeader(HITLS_HTTP_ReqCtx *ctx, const char *name, const char *value);

/**
 * @brief Drive the HTTP send/receive state machine.
 * @param ctx       [IN] Context.
 * @param respBody  [OUT] Response body (filled when ret == BSL_SUCCESS as a shallow reference into the ctx
 *                        internal buffer whose lifetime follows ctx; NULL when the body is empty.
 *                        Must be non-NULL with *respBody == NULL on input).
 * @param respLen   [OUT] Response body length (filled when ret == BSL_SUCCESS. Must be non-NULL
 *                        with *respLen == 0 on input).
 * @retval BSL_SUCCESS = complete (respBody/respLen filled). A body without a
 *         Content-Length is complete when the peer closes the connection, so an
 *         EOF that ends such a body is reported as success, not as an error.
 * @retval BSL_UIO_IO_BUSY = would block (non-blocking I/O); call again.
 * @retval BSL_HTTP_ERR_RESP_STATUS = the response status code is not 200 (the
 *         transfer stops at the status line; the code is available via
 *         HITLS_HTTP_CTRL_GET_RESP_STATUS).
 * @retval BSL_UIO_IO_EOF = the peer closed the connection before the response
 *         status line, the header block or the declared Content-Length body was
 *         complete (the uio code is reported unchanged).
 * @retval other BSL_UIO_* codes = a hard uio error, reported unchanged.
 * @retval BSL_HTTP_ERR_TIMEOUT = the transfer deadline was reached.
 * @retval BSL_HTTP_ERR_RESP_PARSE / _RESP_HDR_LINES / _RESP_LINE_TOO_LONG / _RESP_TOO_LARGE /
 *         _CONTENT_TYPE / _STATE / BSL_HTTP_ERR_PARAM / BSL_MALLOC_FAIL = error (pushed once; later calls
 *         return the same code unchanged).
 *         BSL_HTTP_ERR_PARAM is also returned when *respBody is non-NULL or *respLen is non-zero on input.
 * @retval BSL_HTTP_ERR_REQ_NOT_SET = the request body has not been set with
 *         HITLS_HTTP_ReqCtxSetReq yet (a POST always carries a body).
 * @note Response status/header lines containing NUL or another CTL (HTAB is
 *       allowed in field values) are rejected with BSL_HTTP_ERR_RESP_PARSE, as
 *       are empty Content-Length/Content-Type values. A non-empty Content-Type
 *       is compared only when HITLS_HTTP_CTRL_SET_EXP_CONTENT_TYPE is set; its
 *       media-type syntax is not validated otherwise.
 *       This follows RFC 9110 Section 5.5 and RFC 9112 Section 6.3.
 * @note When ret == BSL_SUCCESS, *respBody points to the ctx internal buffer (shallow reference).
 *       When ret != BSL_SUCCESS, *respBody = NULL, *respLen = 0.
 * @note Only identity framing is supported: a response carrying Transfer-Encoding
 *       (e.g. chunked) is rejected with BSL_HTTP_ERR_RESP_PARSE; the body must be
 *       framed by Content-Length or by connection close.
 */
int32_t HITLS_HTTP_ReqCtxExchange(HITLS_HTTP_ReqCtx *ctx, const uint8_t **respBody, uint32_t *respLen);

/**
 * @brief Ctrl command dispatch: set/get security limits and expected Content-Type.
 *        SET_* commands (HITLS_HTTP_CTRL_SET_MAX_RESP_LEN, _SET_MAX_RESP_HDR_LINES,
 *        _SET_MAX_LINE_LEN, _SET_EXP_CONTENT_TYPE, _SET_TIMEOUT) apply only while the
 *        context is in the INIT (configuration) state, before the first
 *        HITLS_HTTP_ReqCtxExchange call; the GET_* commands may be called at any time.
 * @param ctx    [IN] Context.
 * @param cmd    [IN] Ctrl command (see HITLS_HTTP_CtrlCmd).
 * @param val    [IN/OUT] Data pointer (type depends on cmd; only the GET_* commands
 *               write through it, to a uint32_t). For SET_EXP_CONTENT_TYPE it is a
 *               string and valLen must be 0; NULL clears the expectation and
 *               disables the response Content-Type check. In C++ a string literal
 *               has to be cast explicitly.
 * @param valLen [IN] Data length (see the per-command rules in HITLS_HTTP_CtrlCmd).
 * @retval BSL_SUCCESS / error code.
 */
int32_t HITLS_HTTP_ReqCtxCtrl(HITLS_HTTP_ReqCtx *ctx, int32_t cmd, void *val, uint32_t valLen);

#ifdef __cplusplus
}
#endif

#endif /* BSL_HTTP_H */
